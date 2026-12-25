#!/usr/bin/env python3
"""Scan manifests from Python and read the results programmatically.

The whole engine is one call: ``engine.scan(ScanOptions(...))`` returns a
``ScanResult`` whose ``.report`` holds findings, escalation paths, and the
posture score. Nothing here touches a cluster or the network.

Run:
    python examples/python_api.py
"""

from __future__ import annotations

import pathlib

from permtrail.core import engine
from permtrail.rules.context import AnalysisOptions

HERE = pathlib.Path(__file__).parent


def main() -> None:
    result = engine.scan(
        engine.ScanOptions(
            target=HERE / "manifests" / "vulnerable.yaml",
            analysis=AnalysisOptions(include_system=False),
            # A fixed timestamp makes output byte-identical across runs.
            timestamp="2026-01-01T00:00:00Z",
        )
    )
    report = result.report

    # score is None when nothing could be analyzed; coverage_note() says why.
    print(f"Posture score: {report.score}/100" if report.score is not None else report.coverage_note())
    print(f"Findings: {len(report.findings)}   Escalation paths: {len(report.paths)}\n")

    print("Findings (priority, rule, resource):")
    for finding in sorted(report.findings, key=lambda f: f.priority.value):
        print(
            f"  {finding.priority.name}  {finding.rule_id}  "
            f"{finding.resource_namespace or '-'}/{finding.resource_name}  "
            f"- {finding.title}"
        )

    print("\nEscalation paths (each edge is explained and cites file:line):")
    for path in report.paths:
        print(f"\n  {path.source.name} -> {path.terminal.name}  "
              f"({path.length} hop, {path.confidence.name} confidence)")
        for i, edge in enumerate(path.edges, 1):
            print(f"    {i}. [{edge.rule_id}] {edge.justification}")
            print(f"       evidence: {edge.evidence.file}:{edge.evidence.line}")


if __name__ == "__main__":
    main()
