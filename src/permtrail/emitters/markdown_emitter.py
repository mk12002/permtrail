"""GitHub-flavoured Markdown, for pull-request comments and job summaries.

Every name in here comes from a manifest, which in a pull request means from
whoever opened it. Text is therefore escaped so a resource name cannot become a
link, an image, an ``@mention`` or a fake heading in a comment posted by your
bot. Output is also bounded: GitHub rejects a comment over 65,536 characters.
"""

from __future__ import annotations

import html
import re

from permtrail.core.diff import DiffReport, score_text
from permtrail.core.models import Finding, Path, Report
from permtrail.core.redaction import redact_text
from permtrail.emitters.json_emitter import headline_sentence

MAX_PATHS = 5
MAX_FINDINGS = 20
MAX_TEXT = 900

_SPECIAL = re.compile(r"([\\`*_\[\]|~$])")


#: GitHub linkifies these in rendered text, so an HTML entity does not stop it;
#: an invisible break between the characters does.
_BREAK = "\u200b"


def safe_html(text: object) -> str:
    """Escape untrusted text for use inside an HTML element."""
    flat = " ".join(redact_text(str(text)).split())
    if len(flat) > MAX_TEXT:
        flat = flat[: MAX_TEXT - 3] + "..."
    flat = flat.replace("://", f":{_BREAK}//").replace("www.", f"www{_BREAK}.")
    return html.escape(flat.replace("@", f"@{_BREAK}"), quote=False)


def md(text: object) -> str:
    """Escape untrusted text for use in Markdown prose or a table cell."""
    return _SPECIAL.sub(r"\\\1", safe_html(text))


def _path(path: Path) -> list[str]:
    lines = [
        "<details>",
        # Markdown is not processed inside <summary>, so backslashes would show.
        f"<summary><b>{safe_html(path.source.label())}</b> can reach "
        f"<b>{safe_html(path.terminal.label())}</b> in {path.length} step(s) "
        f"({path.confidence.value.lower()} confidence)</summary>",
        "",
    ]
    for index, edge in enumerate(path.edges, start=1):
        lines.append(
            f"{index}. **{md(edge.edge_type.value)}** to {md(edge.target.label())}. "
            f"{md(edge.justification)} <br>Evidence: {md(edge.evidence.location())}, "
            f"{md(edge.evidence.resource_ref)}"
        )
    return [*lines, "", "</details>", ""]


def _paths(title: str, paths: list[Path]) -> list[str]:
    if not paths:
        return []
    lines = [f"### {title} ({len(paths)})", ""]
    for path in paths[:MAX_PATHS]:
        lines += _path(path)
    if len(paths) > MAX_PATHS:
        lines += [f"... and {len(paths) - MAX_PATHS} more.", ""]
    return lines


def _findings(title: str, rows: list[tuple[str, Finding]]) -> list[str]:
    if not rows:
        return []
    lines = [
        f"### {title} ({len(rows)})",
        "",
        "| Priority | Rule | Resource | Location | What |",
        "|---|---|---|---|---|",
    ]
    for priority, finding in rows[:MAX_FINDINGS]:
        namespace = finding.resource_namespace or "cluster"
        resource = f"{finding.resource_kind} {namespace}/{finding.resource_name}"
        lines.append(
            f"| {priority} | {md(finding.rule_id)} | {md(resource)} "
            f"| {md(finding.evidence.location())} | {md(finding.title)} |"
        )
    if len(rows) > MAX_FINDINGS:
        lines += ["", f"... and {len(rows) - MAX_FINDINGS} more."]
    return [*lines, ""]


def _footer(version: str) -> list[str]:
    return [
        f"<sub>Permtrail {md(version)}. Read from manifests only; a clean result is evidence, "
        "not proof.</sub>",
        "",
    ]


def render_markdown(report: Report) -> str:
    report.sort()
    counts = report.counts_by_priority()
    lines = [
        "## Permtrail: " + ("not scored" if report.score is None else f"{report.score}/100"),
        "",
        f"**{md(headline_sentence(report))}**",
        "",
    ]
    if report.coverage == "partial" and report.headline_path():
        lines += [md(report.coverage_note()), ""]
    lines += [
        " | ".join(counts),
        " | ".join("---" for _ in counts),
        " | ".join(str(n) for n in counts.values()),
        "",
    ]
    lines += _paths("Escalation paths", report.critical_paths())
    if report.fix_plan:
        lines += [
            "### Where to start",
            "",
            "| Step | Binding | Role | Routes closed | Routes left |",
            "|---|---|---|---|---|",
        ]
        lines += [
            f"| {i} | {md(s.binding)} | {md(s.role)} | {s.routes_closed} | {s.routes_remaining} |"
            for i, s in enumerate(report.fix_plan, start=1)
        ]
        lines.append("")
    lines += _findings("Findings", [(f.priority.value, f) for f in report.findings])
    if report.suppressed:
        lines += [f"{len(report.suppressed)} finding(s) suppressed by configuration.", ""]
    lines += [f"> {md(w)}" for w in report.warnings if w != headline_sentence(report)]
    return "\n".join([*lines, "", *_footer(report.version)])


def render_diff_markdown(result: DiffReport) -> str:
    delta = result.score_delta
    change = "" if delta is None else " (no change)" if delta == 0 else f" ({delta:+d})"
    lines = [
        "## Permtrail: what this change does to privilege",
        "",
        f"**{md(result.headline())}**",
        "",
        f"Posture score: {score_text(result.baseline_score)} to "
        f"{score_text(result.candidate_score)}{change}",
        "",
    ]
    lines += _paths("New escalation paths", result.introduced_paths)
    lines += _findings(
        "New findings", [(f.priority.value, f) for f in result.introduced_findings]
    )
    lines += _findings(
        "More urgent than before",
        [(f"{before.value} to {f.priority.value}", f) for before, f in result.worsened_findings],
    )
    if result.accepted_paths:
        lines += [f"{len(result.accepted_paths)} new path(s) accepted by configuration.", ""]
    if result.resolved_paths or result.resolved_findings:
        lines += [
            f"Resolved: {len(result.resolved_paths)} path(s) and "
            f"{len(result.resolved_findings)} finding(s).",
            "",
        ]
    return "\n".join([*lines, *_footer(result.version)])
