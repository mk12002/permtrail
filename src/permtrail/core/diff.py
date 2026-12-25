"""Comparing two manifest snapshots: what did this change *introduce*?

This is the highest-value signal Permtrail produces in CI, and the one no
live-cluster tool can give you: a live scanner tells you what your cluster looks
like now, but by then the change is already deployed. Comparing the base branch
to the pull request answers the question a reviewer actually has -

    "does this change create a new route to cluster-admin?"

Identity is by fingerprint, not by file and line. Adding a comment above a Role
shifts every line beneath it, and a diff that reported those as new findings
would be noise a team learns to ignore within a week.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from permtrail.core.graph import PrivilegeGraph, is_critical_terminal
from permtrail.core.models import Finding, NodeType, Path, Priority, Report


def score_text(score: int | None) -> str:
    return "not scored" if score is None else str(score)


@dataclass
class DiffReport:
    """What changed between a baseline scan and a candidate scan."""

    baseline_target: str
    candidate_target: str
    timestamp: str
    version: str

    introduced_paths: list[Path] = field(default_factory=list)
    resolved_paths: list[Path] = field(default_factory=list)
    unchanged_path_count: int = 0

    introduced_findings: list[Finding] = field(default_factory=list)
    resolved_findings: list[Finding] = field(default_factory=list)
    unchanged_finding_count: int = 0
    #: Present before and after, but more urgent now: (previous priority, finding).
    worsened_findings: list[tuple[Priority, Finding]] = field(default_factory=list)
    #: New paths covered by a suppression. Counted, so they are never invisible.
    accepted_paths: list[Path] = field(default_factory=list)

    #: ``None`` when that side had nothing to score.
    baseline_score: int | None = 100
    candidate_score: int | None = 100
    baseline_coverage: str = "complete"
    candidate_coverage: str = "complete"
    #: What the candidate scan could not analyze. Empty when it read everything.
    candidate_note: str = ""

    @property
    def score_delta(self) -> int | None:
        """Positive means the change improved posture. ``None`` without two scores."""
        if self.candidate_score is None or self.baseline_score is None:
            return None
        return self.candidate_score - self.baseline_score

    @property
    def introduced_critical_paths(self) -> list[Path]:
        return [p for p in self.introduced_paths if _is_critical(p)]

    def worst_introduced(self) -> Priority | None:
        if not self.introduced_findings:
            return None
        return min((f.priority for f in self.introduced_findings), key=lambda p: p.rank)

    def is_regression(self, threshold: Priority | None = None) -> bool:
        """Did this change make things worse at or above ``threshold``?

        With no threshold, any newly introduced critical path or finding counts.
        """
        if threshold is None:
            return bool(
                self.introduced_findings
                or self.introduced_critical_paths
                or self.worsened_findings
            )
        return bool(self.tripping(threshold))

    def tripping(self, threshold: Priority) -> list[Finding]:
        """Findings this change is responsible for at or above ``threshold``."""
        candidates = self.introduced_findings + [f for _, f in self.worsened_findings]
        return sorted(
            (f for f in candidates if f.priority.rank <= threshold.rank),
            key=lambda f: f.sort_key,
        )

    def headline(self) -> str:
        """One sentence for a pull-request comment, after any warning about unread input."""
        notes = [self.candidate_note] if self.candidate_note else []
        if self.baseline_coverage == "partial":
            notes.append(
                "The baseline was read only in part, so some of what is listed as new may not be."
            )
        return " ".join([*notes, self._change()])

    def _change(self) -> str:
        new_critical = self.introduced_critical_paths
        if new_critical:
            shortest = min(new_critical, key=lambda p: p.sort_key)
            return (
                f"This change introduces {len(new_critical)} new escalation path(s). "
                f"The shortest: {shortest.source.label()} can reach "
                f"{shortest.terminal.label()} in {shortest.length} step(s)."
            )
        worst = self.worst_introduced()
        if worst is not None:
            routes = (
                f"and {len(self.accepted_paths)} new escalation path(s) that your "
                "configuration accepts."
                if self.accepted_paths
                else "but no new escalation path to a critical terminal."
            )
            return (
                f"This change introduces {len(self.introduced_findings)} new finding(s), "
                f"the most serious at {worst.value}, {routes}"
            )
        if self.worsened_findings:
            return (
                f"This change makes {len(self.worsened_findings)} existing finding(s) more "
                "urgent, and introduces none."
            )
        if self.resolved_paths or self.resolved_findings:
            return (
                f"This change removes {len(self.resolved_paths)} escalation path(s) and "
                f"{len(self.resolved_findings)} finding(s), and introduces none."
            )
        return "No change to escalation paths or findings."

    def to_dict(self) -> dict[str, Any]:
        worst = self.worst_introduced()
        return {
            "schema": "permtrail-diff/1",
            "tool": {"name": "permtrail", "version": self.version},
            "comparison": {
                "baseline": self.baseline_target,
                "candidate": self.candidate_target,
                "timestamp": self.timestamp,
            },
            "summary": {
                "headline": self.headline(),
                "postureScoreBaseline": self.baseline_score,
                "postureScoreCandidate": self.candidate_score,
                "postureScoreDelta": self.score_delta,
                "coverageBaseline": self.baseline_coverage,
                "coverageCandidate": self.candidate_coverage,
                "introducedPathCount": len(self.introduced_paths),
                "introducedCriticalPathCount": len(self.introduced_critical_paths),
                "resolvedPathCount": len(self.resolved_paths),
                "unchangedPathCount": self.unchanged_path_count,
                "introducedFindingCount": len(self.introduced_findings),
                "worsenedFindingCount": len(self.worsened_findings),
                "acceptedPathCount": len(self.accepted_paths),
                "resolvedFindingCount": len(self.resolved_findings),
                "unchangedFindingCount": self.unchanged_finding_count,
                "worstIntroducedPriority": worst.value if worst is not None else None,
            },
            "introducedPaths": [p.to_dict() for p in self.introduced_paths],
            "resolvedPaths": [p.to_dict() for p in self.resolved_paths],
            "acceptedPaths": [p.to_dict() for p in self.accepted_paths],
            "worsenedFindings": [
                {"previousPriority": before.value, "finding": f.to_dict()}
                for before, f in self.worsened_findings
            ],
            "introducedFindings": [f.to_dict() for f in self.introduced_findings],
            "resolvedFindings": [f.to_dict() for f in self.resolved_findings],
        }


def _is_critical(path: Path) -> bool:
    return is_critical_terminal(path.terminal)


def _edge_keys(graph: PrivilegeGraph) -> set[tuple[str, str, str]]:
    return {(e.source.id, e.edge_type.value, e.target.id) for e in graph.edges()}


def _walkable(path: Path, edges: set[tuple[str, str, str]]) -> bool:
    return all((e.source.id, e.edge_type.value, e.target.id) in edges for e in path.edges)


def compare(
    baseline: Report,
    candidate: Report,
    timestamp: str | None = None,
    *,
    baseline_graph: PrivilegeGraph | None = None,
    candidate_graph: PrivilegeGraph | None = None,
) -> DiffReport:
    """Compare two reports. Deterministic, and order-independent by construction.

    Pass the graphs when you have them. A report lists only the first few
    alternates per route, so closing one can promote a path that was always there
    into the list; the graph is what shows it is not new.
    """
    baseline.sort()
    candidate.sort()

    baseline_paths = {p.id: p for p in baseline.paths}
    candidate_paths = {p.id: p for p in candidate.paths}
    baseline_findings = _by_fingerprint(baseline.findings)
    candidate_findings = _by_fingerprint(candidate.findings)

    introduced_paths = [candidate_paths[k] for k in sorted(candidate_paths.keys() - baseline_paths)]
    resolved_paths = [baseline_paths[k] for k in sorted(baseline_paths.keys() - candidate_paths)]
    if baseline_graph is not None:
        known = _edge_keys(baseline_graph)
        # A workload is only a starting point while it is exposed, so one that had
        # no path before is new even though every step of it already existed.
        started = {p.source.id for p in baseline.paths}
        introduced_paths = [
            p
            for p in introduced_paths
            if not _walkable(p, known)
            or (p.source.node_type is NodeType.WORKLOAD and p.source.id not in started)
        ]
    if candidate_graph is not None:
        remaining = _edge_keys(candidate_graph)
        started = {p.source.id for p in candidate.paths}
        resolved_paths = [
            p
            for p in resolved_paths
            if not _walkable(p, remaining)
            or (p.source.node_type is NodeType.WORKLOAD and p.source.id not in started)
        ]
    introduced_findings = [
        candidate_findings[k] for k in sorted(candidate_findings.keys() - baseline_findings)
    ]
    resolved_findings = [
        baseline_findings[k] for k in sorted(baseline_findings.keys() - candidate_findings)
    ]

    worsened = [
        (baseline_findings[k].priority, candidate_findings[k])
        for k in sorted(candidate_findings.keys() & baseline_findings.keys())
        if candidate_findings[k].priority.rank < baseline_findings[k].priority.rank
    ]
    worsened.sort(key=lambda pair: pair[1].sort_key)

    introduced_paths.sort(key=lambda p: p.sort_key)
    resolved_paths.sort(key=lambda p: p.sort_key)
    introduced_findings.sort(key=lambda f: f.sort_key)
    resolved_findings.sort(key=lambda f: f.sort_key)

    return DiffReport(
        baseline_target=baseline.target,
        candidate_target=candidate.target,
        timestamp=timestamp or candidate.timestamp,
        version=candidate.version,
        introduced_paths=introduced_paths,
        resolved_paths=resolved_paths,
        unchanged_path_count=len(candidate_paths) - len(introduced_paths),
        worsened_findings=worsened,
        introduced_findings=introduced_findings,
        resolved_findings=resolved_findings,
        unchanged_finding_count=len(candidate_findings.keys() & baseline_findings.keys()),
        baseline_score=baseline.score,
        candidate_score=candidate.score,
        baseline_coverage=baseline.coverage,
        candidate_coverage=candidate.coverage,
        candidate_note=candidate.coverage_note(),
    )


def _by_fingerprint(findings: list[Finding]) -> dict[str, Finding]:
    """Keep the first finding per fingerprint, in already-sorted order.

    Two findings sharing a fingerprint are the same problem reported at two
    locations; for diff purposes they are one thing.
    """
    result: dict[str, Finding] = {}
    for finding in findings:
        result.setdefault(finding.fingerprint, finding)
    return result
