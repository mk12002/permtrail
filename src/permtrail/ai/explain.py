"""Turn a deterministic Permtrail report into a plain-English briefing.

The flow is deliberately narrow:

1. Take a report that the offline engine already produced (a parsed
   ``--format json`` document).
2. Reduce it to a compact, already-redacted digest -- findings, paths, fix plan
   and the posture score. Raw manifests are never sent.
3. Ask the configured model to *explain and prioritise what is there*, under a
   system prompt that forbids inventing findings.
4. Return the prose. The report, its score and the exit code are untouched.

What leaves your machine is exactly the digest built here, and only when you run
``permtrail explain`` and confirm. This module builds no network connection
itself; it hands the digest to :mod:`permtrail.ai.providers`.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from permtrail.ai.providers import (
    AIConfigError,
    AIError,
    AIRequestError,
    AIResponse,
    Settings,
    complete,
)

__all__ = [
    "AIConfigError",
    "AIError",
    "AIRequestError",
    "build_digest",
    "build_prompt",
    "explain_report",
    "SYSTEM_PROMPT",
]

SYSTEM_PROMPT = (
    "You are a Kubernetes security advisor. You are given the JSON output of "
    "Permtrail, a static analyzer that has already computed every RBAC and "
    "pod-security privilege-escalation path in a set of manifests. Your job is "
    "to explain that output to an engineer in clear prose and help them decide "
    "what to fix first.\n\n"
    "Hard rules:\n"
    "- Rely ONLY on the findings, paths and fix plan in the JSON. Do not invent "
    "findings, CVEs, resources or paths that are not present.\n"
    "- Permtrail reports escalation *paths*; it never walks them. A path is a "
    "possibility given the manifests, not proof that a live cluster is breached. "
    "Keep that distinction in your wording.\n"
    "- If the report is clean (no findings), say so plainly and do not manufacture risk.\n"
    "- Be specific: name the subjects, roles and namespaces from the data.\n"
    "- Prefer the fix plan's own ordering when recommending what to close first, "
    "and explain why each step helps.\n\n"
    "Structure your answer in Markdown: a two or three sentence executive summary, "
    "then the most important paths, then a prioritised 'fix first' list. Be concise."
)

# How many of each kind to include, worst first. A digest, not a dump: enough to
# reason about, small enough to keep egress and token cost low.
_MAX_FINDINGS = 25
_MAX_PATHS = 12
_MAX_FIX = 8

_PRIORITY_RANK = {"P0": 0, "P1": 1, "P2": 2, "P3": 3, "P4": 4}


def _finding_digest(finding: Mapping[str, Any]) -> dict[str, Any]:
    resource = finding.get("resource")
    where = ""
    if isinstance(resource, Mapping):
        ns = resource.get("namespace")
        name = resource.get("name")
        kind = resource.get("kind")
        where = "/".join(str(p) for p in (ns, kind, name) if p)
    return {
        "ruleId": finding.get("ruleId"),
        "title": finding.get("title"),
        "severity": finding.get("severity"),
        "confidence": finding.get("confidence"),
        "priority": finding.get("priority"),
        "resource": where or None,
        "remediation": finding.get("remediation"),
    }


def build_digest(report: Mapping[str, Any]) -> dict[str, Any]:
    """Reduce a full JSON report to the compact structure sent to the model.

    Pure and offline. Nothing here opens a connection; it only selects and
    trims fields from a report Permtrail already wrote and redacted.
    """
    summary = report.get("summary")
    summary = summary if isinstance(summary, Mapping) else {}

    findings = [f for f in report.get("findings", []) if isinstance(f, Mapping)]
    findings.sort(key=lambda f: _PRIORITY_RANK.get(str(f.get("priority")), 9))

    paths = [p for p in report.get("escalationPaths", []) if isinstance(p, Mapping)]

    fix_plan = [s for s in report.get("fixPlan", []) if isinstance(s, Mapping)]

    digest: dict[str, Any] = {
        "target": (report.get("scan") or {}).get("target")
        if isinstance(report.get("scan"), Mapping)
        else None,
        "postureScore": summary.get("postureScore"),
        "coverage": report["scan"].get("coverage")
        if isinstance(report.get("scan"), Mapping)
        else None,
        "headline": summary.get("headlineSentence"),
        "counts": {
            "findings": summary.get("findingCount"),
            "paths": summary.get("pathCount"),
            "criticalPaths": summary.get("criticalPathCount"),
            "byPriority": summary.get("findingsByPriority"),
        },
        "findings": [_finding_digest(f) for f in findings[:_MAX_FINDINGS]],
        "paths": [
            {
                "sentence": p.get("sentence") or p.get("headlineSentence"),
                "terminal": p.get("terminal"),
                "priority": p.get("priority"),
            }
            for p in paths[:_MAX_PATHS]
        ],
        "fixPlan": [
            {
                "binding": s.get("binding"),
                "role": s.get("role"),
                "subjects": s.get("subjects"),
                "routesClosed": s.get("routesClosed"),
                "routesRemaining": s.get("routesRemaining"),
                "postureScoreAfter": s.get("postureScoreAfter"),
            }
            for s in fix_plan[:_MAX_FIX]
        ],
    }
    if len(findings) > _MAX_FINDINGS:
        digest["findingsTruncated"] = len(findings) - _MAX_FINDINGS
    return digest


def build_prompt(report: Mapping[str, Any], question: str | None = None) -> str:
    """The user-turn text: the digest as JSON, plus an optional question."""
    import json

    digest = build_digest(report)
    parts = [
        "Here is the Permtrail report to explain (JSON):",
        "```json",
        json.dumps(digest, indent=2, sort_keys=True),
        "```",
    ]
    if question:
        parts.append("")
        parts.append(f"The engineer also asks: {question}")
    return "\n".join(parts)


def explain_report(
    report: Mapping[str, Any],
    settings: Settings,
    *,
    question: str | None = None,
    opener: object | None = None,
) -> AIResponse:
    """Build the prompt and call the provider. Returns the narrative response.

    Raises :class:`AIConfigError` or :class:`AIRequestError` on failure; the
    caller is expected to turn those into a clean exit, never a traceback.
    """
    user = build_prompt(report, question=question)
    return complete(settings, SYSTEM_PROMPT, user, opener=opener)
