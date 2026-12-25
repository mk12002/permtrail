"""CLI contract: exit codes, the paths command, scoping flags, robustness."""

from __future__ import annotations

import io
import json
import re

import pytest

from permtrail.cli import EXIT_GATE, EXIT_OK, EXIT_USAGE, main
from permtrail.rules import catalog

from .conftest import FIXTURES


def run(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = main(list(argv), out=out, err=err)
    return code, out.getvalue(), err.getvalue()


def fixture_arg(name: str) -> str:
    return str(FIXTURES / name)


# --------------------------------------------------------------------------
# Basics
# --------------------------------------------------------------------------


def test_version():
    code, out, _ = run("version")
    assert code == EXIT_OK
    assert out.startswith("permtrail ")


def test_no_command_prints_help():
    code, out, _ = run()
    assert code == EXIT_USAGE
    assert "escalation" in out.lower() or "usage" in out.lower()


def test_missing_path_is_a_usage_error():
    code, _, err = run("scan", "does/not/exist")
    assert code == EXIT_USAGE
    assert "does not exist" in err


# --------------------------------------------------------------------------
# scan
# --------------------------------------------------------------------------


def test_scan_writes_all_three_formats(tmp_path):
    code, out, _ = run(
        "scan", fixture_arg("escalation"), "--format", "all", "--out", str(tmp_path)
    )
    assert code == EXIT_OK
    written = sorted(p.name for p in tmp_path.iterdir())
    assert written == ["permtrail-report.html", "permtrail-report.json", "permtrail-report.sarif.json"]
    assert (tmp_path / "permtrail-report.json").read_text(encoding="utf-8").startswith("{")
    assert (tmp_path / "permtrail-report.html").read_text(encoding="utf-8").startswith("<!DOCTYPE")
    assert "Wrote:" in out


def test_scan_quiet_suppresses_the_summary(tmp_path):
    code, out, _ = run("scan", fixture_arg("escalation"), "--out", str(tmp_path), "--quiet")
    assert code == EXIT_OK
    assert out == ""


def test_scan_to_stdout():
    code, out, _ = run("scan", fixture_arg("escalation"), "--format", "json", "--stdout")
    assert code == EXIT_OK
    assert json.loads(out)["schema"] == "permtrail-report/1"


def test_stdout_rejects_format_all():
    code, _, err = run("scan", fixture_arg("escalation"), "--format", "all", "--stdout")
    assert code == EXIT_USAGE
    assert "single --format" in err


def test_scan_prints_a_path_with_justifications(tmp_path):
    code, out, _ = run("scan", fixture_arg("chain"), "--out", str(tmp_path))
    assert code == EXIT_OK
    assert "Escalation paths" in out
    assert "CAN_CREATE" in out
    assert "Posture score" in out


# --------------------------------------------------------------------------
# --fail-on gate
# --------------------------------------------------------------------------


@pytest.mark.parametrize("threshold,expected", [("P0", EXIT_GATE), ("P1", EXIT_GATE), ("P3", EXIT_GATE)])
def test_fail_on_trips_on_the_escalation_fixture(tmp_path, threshold, expected):
    code, _, err = run(
        "scan",
        fixture_arg("escalation"),
        "--out", str(tmp_path),
        "--quiet",
        "--fail-on", threshold,
    )
    assert code == expected
    assert "Gate failed" in err


def test_fail_on_passes_on_the_hardened_fixture(tmp_path):
    code, out, err = run(
        "scan", fixture_arg("hardened"), "--out", str(tmp_path), "--fail-on", "P0"
    )
    assert code == EXIT_OK
    assert "Gate passed" in out
    assert err == ""


def test_no_fail_on_never_fails(tmp_path):
    code, _, _ = run("scan", fixture_arg("hygiene"), "--out", str(tmp_path), "--quiet")
    assert code == EXIT_OK


def test_gate_lists_the_offending_findings(tmp_path):
    _, _, err = run(
        "scan", fixture_arg("hygiene"), "--out", str(tmp_path), "--quiet", "--fail-on", "P0"
    )
    assert re.search(r"P0 H[25] ", err), "the gate must name what tripped it"


# --------------------------------------------------------------------------
# Scoping flags
# --------------------------------------------------------------------------


def test_namespace_flag_restricts_scope():
    _, wide, _ = run("scan", fixture_arg("chain"), "--format", "json", "--stdout")
    _, narrow, _ = run(
        "scan", fixture_arg("chain"), "--format", "json", "--stdout", "--namespace", "app"
    )
    wide_findings = json.loads(wide)["summary"]["findingCount"]
    narrow_findings = json.loads(narrow)["summary"]["findingCount"]
    assert narrow_findings < wide_findings
    namespaces = {
        f["resource"]["namespace"]
        for f in json.loads(narrow)["findings"]
        if f["resource"]["namespace"]
    }
    assert namespaces <= {"app"}


def test_max_depth_truncates_long_chains():
    _, deep, _ = run(
        "scan", fixture_arg("chain"), "--format", "json", "--stdout", "--max-depth", "6"
    )
    _, shallow, _ = run(
        "scan", fixture_arg("chain"), "--format", "json", "--stdout", "--max-depth", "2"
    )
    deep_lengths = [p["length"] for p in json.loads(deep)["escalationPaths"]]
    shallow_lengths = [p["length"] for p in json.loads(shallow)["escalationPaths"]]
    assert max(deep_lengths) == 4
    assert shallow_lengths and max(shallow_lengths) <= 2
    assert json.loads(shallow)["scan"]["maxDepth"] == 2


def test_no_ignore_system_includes_system_subjects(tmp_path):
    _, default, _ = run("scan", fixture_arg("hygiene"), "--format", "json", "--stdout")
    _, everything, _ = run(
        "scan", fixture_arg("hygiene"), "--format", "json", "--stdout", "--no-ignore-system"
    )
    assert (
        json.loads(everything)["summary"]["findingCount"]
        >= json.loads(default)["summary"]["findingCount"]
    )


# --------------------------------------------------------------------------
# paths
# --------------------------------------------------------------------------


def test_paths_returns_the_expected_chain():
    code, out, _ = run(
        "paths", fixture_arg("chain"), "--from", "app/ci-runner", "--to", "cluster-admin"
    )
    assert code == EXIT_OK
    assert "1 path(s) to cluster-admin" in out
    assert "4 step(s)" in out
    for edge_type in ("CAN_CREATE", "CAN_EXEC", "RUNS_AS", "CAN_BIND"):
        assert edge_type in out
    assert "evidence:" in out


@pytest.mark.parametrize(
    "query", ["ci-runner", "app/ci-runner", "system:serviceaccount:app:ci-runner"]
)
def test_paths_accepts_several_subject_spellings(query):
    code, out, _ = run("paths", fixture_arg("chain"), "--from", query, "--to", "cluster-admin")
    assert code == EXIT_OK
    assert "4 step(s)" in out


def test_paths_json_output():
    code, out, _ = run(
        "paths", fixture_arg("chain"), "--from", "ci-runner", "--to", "cluster-admin", "--json"
    )
    assert code == EXIT_OK
    document = json.loads(out)
    assert document["pathCount"] == 1
    assert len(document["paths"][0]["edges"]) == 4


def test_paths_with_no_route_says_so_honestly():
    code, out, _ = run(
        "paths", fixture_arg("hardened"), "--from", "reporting", "--to", "cluster-admin"
    )
    assert code == EXIT_OK
    assert "No path from" in out
    assert "evidence, not proof" in out


def test_paths_lists_known_subjects_when_the_query_matches_nothing():
    code, out, _ = run("paths", fixture_arg("chain"), "--from", "typo-here")
    assert code == EXIT_OK
    assert "no subject matching" in out
    assert "ServiceAccount app/ci-runner" in out


def test_paths_rejects_an_unknown_terminal():
    code, _, err = run("paths", fixture_arg("chain"), "--to", "the-moon")
    assert code == EXIT_USAGE
    assert "unknown terminal selector" in err


def test_paths_without_from_searches_every_subject():
    code, out, _ = run("paths", fixture_arg("chain"), "--to", "cluster-admin")
    assert code == EXIT_OK
    assert "path(s) to cluster-admin" in out


def test_paths_agrees_with_scan():
    """Both must come from the same graph; a second implementation would drift."""
    _, scan_out, _ = run("scan", fixture_arg("chain"), "--format", "json", "--stdout")
    _, paths_out, _ = run("paths", fixture_arg("chain"), "--to", "cluster-admin", "--json")
    scan_admin = {
        p["id"]
        for p in json.loads(scan_out)["escalationPaths"]
        if p["terminal"]["type"] == "ClusterAdmin"
    }
    assert {p["id"] for p in json.loads(paths_out)["paths"]} == scan_admin


# --------------------------------------------------------------------------
# rules
# --------------------------------------------------------------------------


def test_rules_list_prints_every_rule_with_a_false_positive_note():
    code, out, _ = run("rules", "list")
    assert code == EXIT_OK
    for spec in catalog.ALL_RULES:
        assert spec.id in out
        assert spec.title in out
    assert out.count("False positives:") == len(catalog.ALL_RULES)


def test_rules_json_matches_the_catalog():
    code, out, _ = run("rules", "list", "--json")
    assert code == EXIT_OK
    entries = json.loads(out)
    assert {e["id"] for e in entries} == {s.id for s in catalog.ALL_RULES}


# --------------------------------------------------------------------------
# Robustness
# --------------------------------------------------------------------------


def test_malformed_manifest_warns_and_continues(tmp_path):
    code, out, _ = run("scan", fixture_arg("edgecases"), "--out", str(tmp_path))
    assert code == EXIT_OK, "one bad file must never kill a scan"
    assert "warning:" in out
    assert "could not be parsed" in out


def test_helm_template_is_skipped_with_guidance():
    _, out, _ = run("scan", fixture_arg("edgecases"), "--format", "json", "--stdout")
    warnings = " ".join(json.loads(out)["warnings"])
    assert "unrendered Helm template markers" in warnings
    assert "helm template" in warnings


def test_empty_directory_is_not_a_clean_scan(tmp_path):
    code, out, _ = run("scan", fixture_arg("empty"), "--out", str(tmp_path))
    assert code == EXIT_OK
    assert "Nothing was analyzed" in out and "100/100" not in out


def test_scanning_a_single_file_works():
    code, out, _ = run("scan", fixture_arg("chain/chain.yaml"), "--format", "json", "--stdout")
    assert code == EXIT_OK
    assert json.loads(out)["summary"]["criticalPathCount"] > 0
