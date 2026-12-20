"""``action.yml`` must keep meeting the GitHub Marketplace's listing rules."""

from __future__ import annotations

from pathlib import Path

from ruamel.yaml import YAML

ACTION = Path(__file__).resolve().parent.parent / "action.yml"


def test_marketplace_accepts_the_metadata():
    action = YAML(typ="safe").load(ACTION.read_text(encoding="utf-8"))
    assert action["name"]
    assert 0 < len(action["description"]) < 125
    assert action["branding"]["icon"] and action["branding"]["color"]
