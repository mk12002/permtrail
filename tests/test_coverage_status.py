"""A result that did not see everything must never look like a clean one."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from permtrail.cli import main
from permtrail.core import engine
from permtrail.emitters.html_emitter import render_html
from permtrail.emitters.markdown_emitter import render_markdown
from permtrail.emitters.sarif_emitter import build_document as sarif
from permtrail.parsers import loader

FIXTURES = Path(__file__).parent / "fixtures"
CHAIN = str(FIXTURES / "chain")
GOOD = "apiVersion: v1\nkind: ServiceAccount\nmetadata: {name: a, namespace: b}\n"
BROKEN = "kind: [unclosed"


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    code = main([str(a) for a in argv], out=out, err=err)
    return code, out.getvalue(), err.getvalue()


@pytest.fixture
def folder(tmp_path):
    def make(**files):
        root = tmp_path / "in"
        root.mkdir(exist_ok=True)
        for name, text in files.items():
            (root / f"{name}.yaml").write_text(text, encoding="utf-8")
        return root

    return make


def report_of(path):
    return engine.scan(engine.ScanOptions(target=path)).report


@pytest.mark.parametrize(
    ("files", "coverage", "scored"),
    [
        ({}, "none", False),
        ({"bad": BROKEN}, "none", False),
        ({"map": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c}\n"}, "none", False),
        ({"good": GOOD}, "complete", True),
        ({"good": GOOD, "bad": BROKEN}, "partial", False),
        ({"good": GOOD, "tpl": GOOD.replace("name: a", 'name: "{{ .Values.x }}"')}, "partial", False),
    ],
)
def test_every_output_agrees_on_coverage(folder, files, coverage, scored):
    report = report_of(folder(**files))
    assert (report.coverage, report.score is not None) == (coverage, scored)
    html, markdown, document = render_html(report), render_markdown(report), sarif(report)
    properties = document["runs"][0]["properties"]
    assert (properties["coverage"], properties["postureScore"]) == (coverage, report.score)
    assert ("not scored" in html, "not scored" in markdown) == (not scored, not scored)
    assert ("No complete escalation path" in html) == (coverage == "complete")
    if coverage != "complete":
        assert html.count(report.coverage_note()[:40]) >= 1
        assert "100/100" not in markdown


def test_a_partial_result_with_problems_keeps_its_score(folder):
    root = folder(chain=(FIXTURES / "chain/chain.yaml").read_text(encoding="utf-8"), bad=BROKEN)
    _, out, _ = run("scan", root, "--stdout", "--format", "markdown")
    assert "/100" in out and "Partial result" in out and "can reach" in out


def test_a_partial_result_never_scores_100(folder, monkeypatch):
    root = folder(good=GOOD, big=GOOD + "#" * 500)
    files = loader.discover_manifests(root)
    loaded = loader.load_documents(files, root, max_bytes=200)
    report = engine.analyse(loaded, engine.ScanOptions(target=root)).report
    assert (loaded.unread, report.coverage) == (["big.yaml"], "partial")
    assert report.score is None or report.score < 100


def test_a_file_is_listed_as_unread_once(folder):
    tpl = GOOD.replace("name: a", 'name: "{{ .Values.x }}"')
    root = folder(both=f"{tpl}---\n{tpl}---\n{BROKEN}\n")
    assert report_of(root).unread == ["both.yaml"]


@pytest.mark.parametrize("command", ["scan", "paths", "fix", "graph"])
@pytest.mark.parametrize("files", [{}, {"good": GOOD, "bad": BROKEN}])
def test_require_complete_reports_and_then_fails(folder, tmp_path, command, files):
    root = folder(**files)
    extra = ["--out", tmp_path / "out"] if command == "scan" else []
    assert run(command, root, *extra)[0] == 0, "the default exit code does not change"
    code, out, err = run(command, root, "--require-complete", *extra)
    assert code == 1 and "--require-complete" in err and out


def test_require_complete_accepts_a_complete_result():
    assert run("paths", CHAIN, "--require-complete")[0] == 0


def test_diff_accepts_an_empty_baseline_but_not_an_unread_one(folder, tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    code, out, _ = run("diff", empty, CHAIN, "--require-complete")
    assert code == 0 and "not scored" in out
    broken = folder(bad=BROKEN)
    assert run("diff", broken, CHAIN, "--require-complete")[0] == 1
    assert run("diff", CHAIN, broken, "--require-complete")[0] == 1


def test_diff_says_when_the_new_version_was_not_read(folder):
    root = folder(bad=BROKEN)
    for flag in ("--markdown", "--json"):
        out = run("diff", CHAIN, root, flag)[1]
        assert "Nothing was analyzed" in out
    assert json.loads(out)["summary"]["postureScoreDelta"] is None


def test_paths_does_not_call_an_empty_folder_safe(tmp_path):
    _, out, err = run("paths", tmp_path)
    assert "Nothing was analyzed" in out and "No path from" not in out
    assert "warning:" in err


def test_scan_shows_one_line_per_path_and_verbose_explains(tmp_path):
    _, brief, _ = run("scan", CHAIN, "--out", tmp_path)
    _, full, _ = run("scan", CHAIN, "--out", tmp_path, "--verbose")
    why = "Executing a process inside Deployment core/controller"
    assert why not in brief and why in " ".join(full.split())
    assert "CAN_CREATE > CAN_EXEC > RUNS_AS > CAN_BIND" in brief
    assert brief.count("through ") == 1, "three paths, one cause"
    assert len(full.splitlines()) > len(brief.splitlines()) + 25


def test_a_repeated_step_is_explained_once():
    out = " ".join(run("paths", CHAIN)[1].split())
    assert out.count("may reference any ClusterRole, including cluster-admin") == 1
    assert "explained above, under ServiceAccount" in out


@pytest.mark.parametrize(
    ("typed", "hint"), [("sacn", "Did you mean 'scan'?"), (CHAIN, f"permtrail scan {CHAIN}")]
)
def test_a_mistyped_command_gets_a_hint(capsys, typed, hint):
    with pytest.raises(SystemExit) as stopped:
        run(typed)
    assert stopped.value.code == 2
    assert hint in capsys.readouterr().err.replace("\\\\", "\\")
