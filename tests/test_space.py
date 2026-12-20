"""The browser demo in ``space/`` must match the released package and its own examples."""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

import pytest

from permtrail import __version__

REPO = Path(__file__).resolve().parent.parent
SPACE = REPO / "space"


@pytest.fixture(scope="module")
def demo():
    spec = importlib.util.spec_from_file_location("permtrail_demo", SPACE / "permtrail_demo.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _scan(demo, text: str) -> dict[str, str]:
    return json.loads(demo.scan_text(text))


def test_worker_installs_this_version():
    pinned = re.search(r'PERMTRAIL = "([^"]+)"', (SPACE / "worker.js").read_text(encoding="utf-8"))
    assert pinned and pinned[1] == __version__


@pytest.mark.parametrize(
    ("copy", "original"),
    [
        ("example-chain.yaml", "tests/fixtures/chain/chain.yaml"),
        ("example-hardened.yaml", "examples/manifests/hardened.yaml"),
    ],
)
def test_examples_match_the_tested_manifests(copy, original):
    assert (SPACE / copy).read_text(encoding="utf-8") == (REPO / original).read_text(
        encoding="utf-8"
    )


def test_chain_example_reaches_cluster_admin_and_has_a_fix_plan(demo):
    html = _scan(demo, (SPACE / "example-chain.yaml").read_text(encoding="utf-8"))["html"]
    assert "ci-runner" in html and "cluster-admin" in html
    assert "Where to start" in html
    assert "<code>manifests.yaml</code>" in html  # no temporary directory leaks into the report


def test_hardened_example_has_no_path(demo):
    html = _scan(demo, (SPACE / "example-hardened.yaml").read_text(encoding="utf-8"))["html"]
    assert 'class="path"' not in html


def test_the_report_needs_no_scripts_and_escapes_input(demo):
    """The page shows it in a sandboxed frame, so it must work without JavaScript."""
    html = _scan(
        demo,
        "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n"
        "  name: '<script>alert(1)</script>'\n  namespace: default\n",
    )["html"]
    assert "<script" not in html.lower()


@pytest.mark.parametrize("text", ["", "  \n", "just words", "a: 1\n"])
def test_input_without_resources_gets_a_message(demo, text):
    assert set(_scan(demo, text)) == {"message"}


def test_oversized_input_is_refused(demo):
    assert "2 MB" in _scan(demo, "#" * (demo.MAX_INPUT_BYTES + 1))["message"]


def test_malformed_yaml_is_reported_rather_than_called_clean(demo):
    result = _scan(demo, "apiVersion: v1\nkind: [unclosed\n")
    assert "L1" in result["html"]
    assert "incomplete" in result["message"]
