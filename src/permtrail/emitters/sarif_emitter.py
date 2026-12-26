"""SARIF 2.1.0 output, for GitHub code scanning and any SARIF-aware viewer.

An honest limitation, stated here and in the docs: **SARIF has no native graph
type.** An escalation path is the whole point of Permtrail and SARIF cannot
represent one structurally. Permtrail therefore encodes each path twice - as a
readable chain in the result message, and as ordered ``relatedLocations`` so a
viewer can jump from hop to hop - and puts the structured form in
``properties.escalationPath`` for anything that wants to parse it.

If you need the graph, read the JSON. The SARIF is for the merge gate.
"""

from __future__ import annotations

import posixpath
from typing import Any

from permtrail.core.models import Finding, Path, Report, Severity
from permtrail.core.redaction import redact_value
from permtrail.emitters.json_emitter import html_safe_dumps, rule_specs

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://github.com/mk12002/permtrail"

#: SARIF has three useful levels; Permtrail has five severities.
_LEVEL_BY_SEVERITY = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

#: GitHub reads this to sort code-scanning alerts.
_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.0",
    Severity.LOW: "3.0",
    Severity.INFO: "1.0",
}


def _rule_descriptors(report: Report) -> list[dict[str, Any]]:
    return [
        {
            "id": spec.id,
            "name": spec.title.replace(" ", ""),
            "shortDescription": {"text": spec.title},
            "fullDescription": {"text": spec.description},
            "help": {
                "text": (
                    f"{spec.description}\n\nRemediation: {spec.remediation}\n\n"
                    f"False positives: {spec.false_positive_note}"
                ),
                "markdown": (
                    f"{spec.description}\n\n"
                    f"**Remediation.** {spec.remediation}\n\n"
                    f"**False positives.** {spec.false_positive_note}"
                ),
            },
            "defaultConfiguration": {"level": _LEVEL_BY_SEVERITY[spec.severity]},
            "properties": {
                "tags": ["security", "kubernetes", "rbac", spec.family],
                "security-severity": _SECURITY_SEVERITY[spec.severity],
                "family": spec.family,
                "precision": spec.confidence.value.lower(),
            },
        }
        for spec in rule_specs(report)
    ]


def _location(file: str, line: int) -> dict[str, Any]:
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": file, "uriBaseId": "%SRCROOT%"},
            "region": {"startLine": max(1, line)},
        }
    }


def _shortest_path_by_node(report: Report) -> dict[str, Path]:
    """The shortest path through each node. ``report.paths`` is sorted."""
    index: dict[str, Path] = {}
    for path in report.paths:
        for node in path.nodes:
            index.setdefault(node.id, path)
    return index


def _message(finding: Finding, path: Path | None) -> str:
    text = f"[{finding.priority.value}] {finding.title}: {finding.description}"
    if path is not None:
        chain = " -> ".join(node.label() for node in path.nodes)
        prefix = (
            "The ServiceAccount this workload runs as is on an escalation path"
            if finding.path_context.cross_linked
            else "This resource is on an escalation path"
        )
        text += (
            f" {prefix}: {chain}. "
            f"({path.length} step{'s' if path.length != 1 else ''} to "
            f"{path.terminal.label()}.)"
        )
    return text


def _related_locations(path: Path | None, prefix: str) -> list[dict[str, Any]]:
    if path is None:
        return []
    related: list[dict[str, Any]] = []
    for index, edge in enumerate(path.edges, start=1):
        location = _location(prefix + edge.evidence.file, edge.evidence.line)
        location["message"] = {
            "text": f"Step {index} ({edge.edge_type.value}): {edge.justification}"
        }
        location["id"] = index
        related.append(location)
    return related


def _from_root(prefix: str, file: str) -> str:
    """``infra/../ci/x.yml`` as ``ci/x.yml``: files given besides the scanned folder."""
    return posixpath.normpath(prefix + file) if "../" in file else prefix + file


def build_document(report: Report) -> dict[str, Any]:
    report.sort()
    rule_index = {spec.id: i for i, spec in enumerate(rule_specs(report))}

    by_node = _shortest_path_by_node(report)
    prefix = report.source_prefix

    results: list[dict[str, Any]] = []
    for finding in report.findings:
        path = (
            by_node.get(finding.node.id)
            if finding.node is not None and finding.path_context.on_path
            else None
        )
        result: dict[str, Any] = {
            "ruleId": finding.rule_id,
            "level": _LEVEL_BY_SEVERITY[finding.severity],
            "message": {"text": _message(finding, path)},
            "locations": [_location(_from_root(prefix, finding.evidence.file), finding.evidence.line)],
            "partialFingerprints": {"permtrailFindingId/v2": finding.fingerprint},
            "properties": {
                "priority": finding.priority.value,
                "severity": finding.severity.value,
                "confidence": finding.confidence.value,
                "resource": finding.evidence.resource_ref,
                "onEscalationPath": finding.path_context.on_path,
                "crossLinked": finding.path_context.cross_linked,
                "escalationPath": path.to_dict() if path else None,
            },
        }
        if finding.rule_id in rule_index:
            result["ruleIndex"] = rule_index[finding.rule_id]
        related = _related_locations(path, prefix)
        if related:
            result["relatedLocations"] = related
        results.append(result)

    document: dict[str, Any] = {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Permtrail",
                        "version": report.version,
                        "semanticVersion": report.version,
                        "informationUri": INFORMATION_URI,
                        "rules": _rule_descriptors(report),
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "toolExecutionNotifications": [
                            {"level": "warning", "message": {"text": w}} for w in report.warnings
                        ],
                        "commandLine": f"permtrail scan {report.target}",
                        "endTimeUtc": report.timestamp,
                    }
                ],
                "results": results,
                "properties": {
                    "postureScore": report.score,
                    "coverage": report.coverage,
                    "postureFormula": report.posture_formula,
                    "criticalPathCount": len(report.critical_paths()),
                    "assumptions": list(report.assumptions),
                    # Not emitted as results: code-scanning viewers would open an
                    # alert for each, which is what the suppression was for.
                    "suppressed": [s.to_dict() for s in report.suppressed],
                    "limitation": (
                        "SARIF has no native graph type. Escalation paths are represented in "
                        "result messages and ordered relatedLocations; the structured graph is "
                        "in the JSON report."
                    ),
                },
            }
        ],
    }
    return redact_value(document)  # type: ignore[return-value]


def render_sarif(report: Report, indent: int = 2) -> str:
    # HTML-safe escaping too: SARIF is often rendered inside web UIs (GitHub code
    # scanning), and a resource name that looks like markup must not be able to
    # break out of an embedding. Still valid JSON.
    return html_safe_dumps(build_document(report), indent=indent) + "\n"
