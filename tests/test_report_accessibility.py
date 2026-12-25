"""Report colors must keep the 4.5:1 contrast that WCAG 2 AA asks for, in every color scheme."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from permtrail.core.engine import ScanOptions, scan
from permtrail.core.plan import build_fix_plan
from permtrail.emitters.html_emitter import _CSS, _NODE_FILL, render_html

FIXTURES = Path(__file__).parent / "fixtures"
_BLOCKS = [
    dict(re.findall(r"--([\w-]+):(#\w+)", block))
    for block in re.findall(r":root\{(--.*?)\}", _CSS, re.S)
]
SCHEMES = {
    "light": _BLOCKS[0],
    "dark": {**_BLOCKS[0], **_BLOCKS[1]},
    "print": {**_BLOCKS[0], **_BLOCKS[2]},
}
TEXT = ("ink", "muted", "accent", "warn", "bad", "crit")


def _luminance(color: str) -> float:
    digits = color.lstrip("#")
    digits = "".join(c * 2 for c in digits) if len(digits) == 3 else digits
    channels = [int(digits[i : i + 2], 16) / 255 for i in (0, 2, 4)]
    linear = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def contrast(a: str, b: str) -> float:
    high, low = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (high + 0.05) / (low + 0.05)


@pytest.mark.parametrize("scheme", SCHEMES)
def test_text_contrast(scheme):
    colors = SCHEMES[scheme]
    low = {
        (text, back): round(contrast(colors[text], colors[back]), 2)
        for text in TEXT
        for back in ("bg", "panel")
    }
    assert not {pair: ratio for pair, ratio in low.items() if ratio < 4.5}


@pytest.mark.parametrize("scheme", SCHEMES)
def test_pill_contrast(scheme):
    colors = SCHEMES[scheme]
    fills = ("crit", "bad", "warn", "muted", "accent")
    assert all(contrast(colors["onfill"], colors[fill]) >= 4.5 for fill in fills)


def test_diagram_contrast():
    assert all(contrast(text, fill) >= 4.5 for fill, _, text in _NODE_FILL.values())


def test_no_color_bypasses_the_checked_variables():
    assert not re.findall(r"#[0-9a-f]{3,8}\b", re.sub(r":root\{--.*?\}", "", _CSS, flags=re.S))


def test_structure(tmp_path):
    result = scan(ScanOptions(target=FIXTURES / "chain"))
    result.report.fix_plan = build_fix_plan(result)
    for html in (render_html(result.report), render_html(scan(ScanOptions(target=tmp_path)).report)):
        assert html.count("<main>") == html.count("</main>") == 1
        assert "<th>" not in html
        scrolling = html.count('class="tablewrap"') + html.count('class="diagram"')
        assert html.count('tabindex="0" role="region" aria-label="') == scrolling
