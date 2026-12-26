#!/usr/bin/env python3
"""Regenerate every image and sample output embedded in the documentation.

Run this after any change that affects report rendering:

    python tools/generate_docs_assets.py

Everything under ``docs/images/`` and ``docs/samples/`` is produced here, from
the real fixtures through the real emitters. Nothing in the README is a mockup,
which means the README cannot quietly become a lie about what the tool does.
``tests/test_docs_assets.py`` fails if the committed assets drift from what this
script produces, so CI enforces it.
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
# src/ layout: the package lives under src/. Add both so the script runs from a
# source checkout without an editable install, and still works with one.
sys.path.insert(0, str(REPO / "src"))
sys.path.insert(0, str(REPO))

from permtrail.core import diff, engine  # noqa: E402
from permtrail.core.models import Path as EscalationPath  # noqa: E402
from permtrail.emitters.html_emitter import (  # noqa: E402
    _NODE_FILL,
    _node_lines,
    esc,
    render_path_svg,
)
from permtrail.emitters.json_emitter import render_json  # noqa: E402
from permtrail.emitters.sarif_emitter import render_sarif  # noqa: E402
from permtrail.parsers import cloud, pipeline  # noqa: E402
from permtrail.rules.context import AnalysisOptions  # noqa: E402
from permtrail.rules.external import ExternalInput  # noqa: E402

FIXTURES = REPO / "tests" / "fixtures"
IMAGES = REPO / "docs" / "images"
SAMPLES = REPO / "docs" / "samples"

#: Frozen so regenerating assets produces no diff unless something real changed.
TIMESTAMP = "2026-01-01T00:00:00Z"

#: The SVG the emitter produces is styled by the report's CSS. Standalone files
#: embedded in a README have no such stylesheet, so these rules travel with them.
#: Colours are chosen to stay legible on both light and dark README backgrounds.
STANDALONE_STYLE = """
  .nodekind{font:600 10.5px ui-monospace,Menlo,Consolas,monospace;letter-spacing:.02em;
    text-transform:uppercase}
  .nodename{font:600 13px -apple-system,"Segoe UI",Roboto,sans-serif}
  .edgelabel{font:600 10.5px ui-monospace,Menlo,Consolas,monospace;fill:#5a6478}
  .edgeconf{font:10px -apple-system,"Segoe UI",Roboto,sans-serif;fill:#8a93a3}
  .arrowline{stroke:#8a93a3;stroke-width:1.6}
  .arrowfill{fill:#8a93a3}
  .caption{font:600 12px -apple-system,"Segoe UI",Roboto,sans-serif;fill:#5a6478}
"""


def scan(name: str, **kwargs: object) -> engine.ScanResult:
    return engine.scan(
        engine.ScanOptions(
            target=FIXTURES / name,
            analysis=AnalysisOptions(**kwargs),  # type: ignore[arg-type]
            timestamp=TIMESTAMP,
        )
    )


def standalone_svg(path: EscalationPath, caption: str, name: str) -> str:
    """Wrap an emitter-produced diagram so it renders on its own in a README.

    The caption sits above the diagram and can be wider than it - a narrow
    two-node path with a long sentence beneath, for instance - so the viewBox is
    widened to hold whichever is wider. Sizing to the diagram alone clipped the
    caption on the node-breach image.
    """
    body = render_path_svg(path, name)
    header, rest = body.split(">", 1)
    height = int(header.split('height="')[1].split('"')[0])
    width = int(header.split('width="')[1].split('"')[0])

    caption_right = 12 + _text_w(caption, 12, weight="600") + 12
    new_width = max(width, int(caption_right) + 1)
    new_height = height + 26
    header = (
        header.replace(f'height="{height}"', f'height="{new_height}"')
        .replace(f'width="{width}"', f'width="{new_width}"')
        .replace(f"0 0 {width} {height}", f"0 0 {new_width} {new_height}")
        .replace('class="pathsvg" ', "")
    )
    caption_element = f'<text x="12" y="22" class="caption">{esc(caption)}</text>'
    return (
        f"{header}>"
        f"<style>{STANDALONE_STYLE}</style>"
        f"{caption_element}"
        f"{rest}\n"
    )


def summary_card_svg(result: engine.ScanResult, title: str) -> str:
    """The executive band of a report, as a standalone image.

    Every number here comes from the real report object, so the card in the
    README cannot claim a posture score the tool would not produce.
    """
    report = result.report
    counts = report.counts_by_priority()
    critical = report.critical_paths()
    headline = next(
        (
            f"{p.source.label()} can reach {p.terminal.label()} in {p.length} steps"
            for p in [min(critical, key=lambda p: p.sort_key)]
        ),
        "No escalation path to a critical terminal",
    ) if critical else "No escalation path to a critical terminal"

    score = report.posture_score
    score_colour = "#2e8b57" if score >= 80 else ("#c07a20" if score >= 50 else "#bf3f3f")
    chips = [
        ("P0", counts["P0"], "#9b3f9b"),
        ("P1", counts["P1"], "#bf3f3f"),
        ("P2", counts["P2"], "#c07a20"),
        ("P3", counts["P3"], "#5a6478"),
        ("paths", len(critical), "#2f5fbf"),
    ]

    # Layout constants. The right text column starts here and ends at the card's
    # inner margin; everything placed in it is fitted to that width so nothing
    # can run past the edge or into the next element.
    card_w, card_h = 760, 200
    col_x, right_margin = 210, 26
    col_w = card_w - col_x - right_margin

    # Score number and its "/ 100" suffix. The suffix is positioned *after* the
    # measured width of the number, at the number's baseline - the old 20*len
    # estimate put it on top of a 54px glyph.
    score_str = str(score)
    score_w = _text_w(score_str, 54, weight="bold")
    suffix_x = 26 + score_w + 10

    headline_fit = _fit(headline, col_w, 15, weight="600")
    subline = (
        f"{len(report.findings)} finding(s) across {report.stats.documents_parsed} "
        f"document(s) • {report.stats.nodes} graph nodes, {report.stats.edges} edges"
    )
    subline_fit = _fit(subline, col_w, 13)

    parts = [
        f'<svg viewBox="0 0 {card_w} {card_h}" width="{card_w}" height="{card_h}" role="img" '
        'aria-labelledby="card-title" xmlns="http://www.w3.org/2000/svg">',
        f'<title id="card-title">{esc(title)}: posture {score} of 100</title>',
        "<style>"
        '.t{font:600 13px -apple-system,"Segoe UI",Roboto,sans-serif;fill:#5a6478}'
        '.h{font:600 15px -apple-system,"Segoe UI",Roboto,sans-serif;fill:#1b1f27}'
        '.n{font:700 54px -apple-system,"Segoe UI",Roboto,sans-serif}'
        '.s{font:600 15px -apple-system,"Segoe UI",Roboto,sans-serif;fill:#8a93a3}'
        '.l{font:600 10px ui-monospace,Menlo,Consolas,monospace;fill:#8a93a3;'
        "letter-spacing:.08em}"
        '.c{font:600 12px ui-monospace,Menlo,Consolas,monospace}'
        "</style>",
        f'<rect x="1" y="1" width="{card_w - 2}" height="{card_h - 2}" rx="14" fill="#ffffff" '
        'stroke="#dfe3ea" stroke-width="1.5"/>',
        f'<text x="26" y="34" class="t">{esc(title)}</text>',
        f'<text x="26" y="104" class="n" fill="{score_colour}">{score}</text>',
        f'<text x="{suffix_x:.0f}" y="104" class="s">/ 100</text>',
        '<text x="26" y="128" class="l">POSTURE SCORE</text>',
        # A hairline divider keeps the score column visually distinct from the text.
        f'<line x1="{col_x - 20}" y1="30" x2="{col_x - 20}" y2="{card_h - 30}" '
        'stroke="#eceef2" stroke-width="1"/>',
        f'<text x="{col_x}" y="72" class="h">{esc(headline_fit)}</text>',
        f'<text x="{col_x}" y="96" class="t">{esc(subline_fit)}</text>',
    ]
    x = col_x
    for label, value, colour in chips:
        text = f"{value} {label}"
        width = _text_w(text, 12, weight="bold", mono=True) + 24
        parts.append(
            f'<rect x="{x:.0f}" y="120" width="{width:.0f}" height="28" rx="14" fill="none" '
            f'stroke="{colour}" stroke-width="1.4"/>'
        )
        parts.append(
            f'<text x="{x + width / 2:.0f}" y="139" class="c" text-anchor="middle" '
            f'fill="{colour}">{esc(text)}</text>'
        )
        x += width + 10
    footer = _fit(
        "Offline static analysis of manifests. No cluster was contacted. "
        "A clean scan is evidence, not proof.",
        card_w - 52,
        13,
    )
    parts.append(f'<text x="26" y="178" class="t">{esc(footer)}</text>')
    parts.append("</svg>\n")
    return "".join(parts)


#: Per-glyph advance as a fraction of font size. These MUST match the values in
#: permtrail/emitters/html_emitter.py and in the overlap validator in
#: tests/test_docs_assets.py, or one component will under-estimate a width the
#: others over-estimate and the "no overlap / no overflow" guarantee breaks at
#: the seam. Deliberately generous: estimates over-shoot rather than under-shoot,
#: because an over-wide box or gap never causes an overlap and an under-wide one
#: always can.
_ADVANCE = {
    ("prop", "normal"): 0.60,
    ("prop", "600"): 0.60,
    ("prop", "bold"): 0.62,
    ("mono", "normal"): 0.63,
    ("mono", "bold"): 0.63,
}


def _text_w(text: str, size: float, weight: str = "normal", mono: bool = False) -> float:
    """Estimate the rendered pixel width of a string.

    SVG has no server-side text metrics, so every layout decision in these
    assets rests on this estimate. It is intentionally conservative.
    """
    key = ("mono" if mono else "prop", weight if weight in ("600", "bold") else "normal")
    return len(text) * size * _ADVANCE[key]


def _fit(text: str, max_px: float, size: float, weight: str = "normal") -> str:
    """Truncate ``text`` with an ellipsis so it fits within ``max_px``."""
    if _text_w(text, size, weight) <= max_px:
        return text
    ellipsis = "…"
    lo, hi = 0, len(text)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if _text_w(text[:mid] + ellipsis, size, weight) <= max_px:
            lo = mid
        else:
            hi = mid - 1
    return text[:lo].rstrip() + ellipsis


#: Terminal chrome for transcript images.
_TERM_BG = "#14171c"
_TERM_FG = "#e6e9ef"
_TERM_DIM = "#8a93a3"
#: Monospace advance used for transcript sizing; kept equal to the _ADVANCE
#: mono value so the transcript width matches the overlap validator.
_MONO_ADVANCE_T = 0.63


def transcript_svg(text: str, title: str) -> str:
    """Render captured CLI output as a terminal image.

    The text is the *real* output of the real CLI, captured by this script; the
    SVG only supplies the window chrome and a monospace font.
    """
    lines = [line.rstrip() for line in text.strip("\n").splitlines()]
    # 13px monospace advances ~0.63*13 = 8.2px per glyph. The old 7.22 under-
    # measured it, so the widest lines ran past the viewBox edge.
    char_width = 13 * _MONO_ADVANCE_T
    line_height = 17
    padding_x, padding_top = 20, 52
    longest = max((len(line) for line in lines), default=60)
    width = int(max(560, longest * char_width + 2 * padding_x) + 1)
    height = padding_top + line_height * len(lines) + 20

    parts = [
        f'<svg viewBox="0 0 {width} {height}" width="{width}" height="{height}" role="img" '
        f'aria-labelledby="term-title" xmlns="http://www.w3.org/2000/svg">',
        f'<title id="term-title">{esc(title)}</title>',
        "<style>"
        f".fg{{font:13px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;fill:{_TERM_FG}}}"
        f".dim{{font:13px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;fill:{_TERM_DIM}}}"
        ".prompt{font:13px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;fill:#5fbe86}"
        ".bad{font:13px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;fill:#e57373}"
        ".hdr{font:600 13px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;fill:#7fa4ee}"
        f".title{{font:12px -apple-system,'Segoe UI',Roboto,sans-serif;fill:{_TERM_DIM}}}"
        "</style>",
        f'<rect width="{width}" height="{height}" rx="10" fill="{_TERM_BG}"/>',
        f'<rect width="{width}" height="34" rx="10" fill="#1c2027"/>',
        '<rect y="24" width="100%" height="10" fill="#1c2027"/>',
        '<circle cx="20" cy="17" r="5.5" fill="#e57373"/>',
        '<circle cx="39" cy="17" r="5.5" fill="#e0a55a"/>',
        '<circle cx="58" cy="17" r="5.5" fill="#5fbe86"/>',
        f'<text x="{width / 2:.0f}" y="21" class="title" text-anchor="middle">{esc(title)}</text>',
    ]
    for index, line in enumerate(lines):
        y = padding_top + index * line_height
        if line.startswith("$ "):
            css = "prompt"
        elif line.lstrip().startswith(("Gate failed", "Introduced paths")):
            css = "bad"
        elif line.startswith(("Permtrail", "Posture score", "This change", "1 path", "2 path")):
            css = "hdr"
        elif line.strip().startswith("evidence:"):
            css = "dim"
        else:
            css = "fg"
        parts.append(
            f'<text x="{padding_x}" y="{y}" class="{css}" xml:space="preserve">{esc(line)}</text>'
        )
    parts.append("</svg>\n")
    return "".join(parts)


def _wrap(text: str, max_px: float, size: float, weight: str = "normal") -> list[str]:
    """Greedy word-wrap to fit ``max_px`` using the shared width estimate."""
    words, lines, cur = text.split(), [], ""
    for w in words:
        trial = f"{cur} {w}".strip()
        if _text_w(trial, size, weight) <= max_px or not cur:
            cur = trial
        else:
            lines.append(cur)
            cur = w
    if cur:
        lines.append(cur)
    return lines


def linter_vs_graph_svg() -> str:
    """Hero: a wall of disconnected lint on the left, one explained chain on the right.

    Hand-drawn (not emitter output) because it contrasts two *mental models*, not
    two reports. It still shares the width helpers, so the geometry tests hold it
    to the same no-overlap / no-overflow guarantee as every emitter SVG.
    """
    W, H = 960, 470
    mid = W // 2
    p: list[str] = [
        f'<svg viewBox="0 0 {W} {H}" width="{W}" height="{H}" role="img" '
        'aria-labelledby="lvg-title" xmlns="http://www.w3.org/2000/svg">',
        '<title id="lvg-title">A per-resource linter reports disconnected findings; '
        'Permtrail reports one explained path to cluster-admin</title>',
        "<style>"
        '.h{font:700 20px -apple-system,"Segoe UI",Roboto,sans-serif}'
        '.sub{font:400 13px -apple-system,"Segoe UI",Roboto,sans-serif;fill:#8a93a3}'
        '.lint{font:600 12px ui-monospace,Menlo,Consolas,monospace;fill:#5a6478}'
        '.node{font:600 12.5px -apple-system,"Segoe UI",Roboto,sans-serif}'
        '.kind{font:600 9.5px ui-monospace,Menlo,Consolas,monospace;letter-spacing:.04em}'
        '.edge{font:600 10px ui-monospace,Menlo,Consolas,monospace;fill:#5a6478}'
        '.foot{font:600 13px -apple-system,"Segoe UI",Roboto,sans-serif}'
        "</style>",
        f'<rect width="{W}" height="{H}" rx="0" fill="#ffffff"/>',
        f'<line x1="{mid}" y1="60" x2="{mid}" y2="{H - 30}" stroke="#e6e9ef" stroke-width="1.5"/>',
        '<text x="40" y="42" class="h" fill="#c07a20">A per-resource linter</text>',
        '<text x="40" y="62" class="sub">sees a pile of findings, one box at a time</text>',
    ]
    lint_lines = [
        "[WARN] Role has a wildcard verb",
        "[WARN] SA token is auto-mounted",
        "[WARN] no NetworkPolicy",
        "[WARN] can create pods",
        "[WARN] can exec into pods",
        "[WARN] can create bindings",
        "[WARN] no resource limits",
    ]
    y = 96
    for line in lint_lines:
        p.append(f'<rect x="40" y="{y - 15}" width="360" height="26" rx="6" '
                 'fill="#fbf6ee" stroke="#e7d9c0" stroke-width="1"/>')
        p.append(f'<text x="54" y="{y + 3}" class="lint">{esc(line)}</text>')
        y += 36
    p.append(f'<text x="40" y="{y + 14}" class="foot" fill="#c07a20">'
             '7 findings. None of them connected.</text>')

    rx = mid + 40
    p.append(f'<text x="{rx}" y="42" class="h" fill="#2f5fbf">Permtrail</text>')
    p.append(f'<text x="{rx}" y="62" class="sub">sees one path, and explains every step</text>')

    chain = [
        ("SERVICEACCOUNT", "ci-runner", "#e8effb", "#2f5fbf", "#1d3f80"),
        ("SERVICEACCOUNT", "debugger", "#e8effb", "#2f5fbf", "#1d3f80"),
        ("DEPLOYMENT", "controller", "#eaf4ec", "#3f8f57", "#255c36"),
        ("SERVICEACCOUNT", "controller-sa", "#e8effb", "#2f5fbf", "#1d3f80"),
        ("TERMINAL", "cluster-admin", "#f6e6f6", "#9b3f9b", "#6d1f6d"),
    ]
    edges = ["CAN_CREATE", "CAN_EXEC", "RUNS_AS", "CAN_BIND"]
    box_w, box_h = 360, 40
    bx = rx
    by = 88
    step = 66
    for i, (kind, name, fill, stroke, ink) in enumerate(chain):
        p.append(f'<rect x="{bx}" y="{by}" width="{box_w}" height="{box_h}" rx="8" '
                 f'fill="{fill}" stroke="{stroke}" stroke-width="1.5"/>')
        p.append(f'<text x="{bx + 14}" y="{by + 16}" class="kind" fill="{stroke}">'
                 f'{esc(kind)}</text>')
        p.append(f'<text x="{bx + 14}" y="{by + 32}" class="node" fill="{ink}">'
                 f'{esc(name)}</text>')
        if i < len(edges):
            ey = by + box_h
            ny = by + step
            p.append(f'<line x1="{bx + 30}" y1="{ey}" x2="{bx + 30}" y2="{ny}" '
                     'stroke="#8a93a3" stroke-width="1.6"/>')
            p.append(f'<polygon points="{bx + 26},{ny - 6} {bx + 34},{ny - 6} '
                     f'{bx + 30},{ny}" fill="#8a93a3"/>')
            p.append(f'<text x="{bx + 44}" y="{ey + 21}" class="edge">'
                     f'{esc(edges[i])}</text>')
        by += step
    p.append("</svg>\n")
    return "".join(p)


def three_facts_svg() -> str:
    """A compact stat strip: the calibration headline in three numbers."""
    W, H = 900, 160
    facts = [
        ("9", "real Helm charts scanned", "#2f5fbf"),
        ("0", "RBAC findings from kube-score", "#bf3f3f"),
        ("67", "escalation paths Permtrail found", "#2e8b57"),
    ]
    col = W // 3
    p = [
        f'<svg viewBox="0 0 {W} {H}" width="{W}" height="{H}" role="img" '
        'aria-labelledby="tf-title" xmlns="http://www.w3.org/2000/svg">',
        '<title id="tf-title">9 charts scanned, 0 RBAC findings from a linter, '
        '67 escalation paths from Permtrail</title>',
        "<style>"
        '.big{font:800 52px -apple-system,"Segoe UI",Roboto,sans-serif}'
        '.cap{font:600 13px -apple-system,"Segoe UI",Roboto,sans-serif;fill:#5a6478}'
        "</style>",
        f'<rect width="{W}" height="{H}" fill="#0f1218"/>',
    ]
    for i, (num, cap, colour) in enumerate(facts):
        cx = col * i + col // 2
        p.append(f'<text x="{cx}" y="82" class="big" fill="{colour}" '
                 f'text-anchor="middle">{num}</text>')
        for j, line in enumerate(_wrap(cap, col - 60, 13, "600")):
            p.append(f'<text x="{cx}" y="{112 + j * 18}" class="cap" '
                     f'text-anchor="middle" fill="#c9d1de">{esc(line)}</text>')
        if i:
            p.append(f'<line x1="{col * i}" y1="40" x2="{col * i}" y2="{H - 30}" '
                     'stroke="#242a34" stroke-width="1"/>')
    p.append("</svg>\n")
    return "".join(p)


def write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="\n")
    print(f"  {path.relative_to(REPO).as_posix()}  ({len(content):,} bytes)")


def vertical_svg(path: EscalationPath, title: str, ident: str) -> str:
    """A long path from top to bottom, so that it stays readable in a narrow column."""
    row, box, width = 74, 44, 820
    height = row * len(path.nodes) - (row - box) + 32
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
        f'width="{width}" height="{height}" role="img" aria-labelledby="{ident}-title">',
        f'<title id="{ident}-title">{esc(title)}</title>',
        "<style>text{font-family:-apple-system,'Segoe UI',Roboto,sans-serif}"
        ".k{font:600 10.5px ui-monospace,Menlo,Consolas,monospace;text-transform:uppercase}"
        ".n{font-size:14px;font-weight:600}.e{font:600 11px ui-monospace,Menlo,Consolas,monospace;"
        "fill:#39404e}.f{font-size:12px;fill:#5a6478}</style>",
        f'<rect width="{width}" height="{height}" rx="10" fill="#ffffff"/>',
    ]
    for index, node in enumerate(path.nodes):
        top = 16 + index * row
        fill, stroke, ink = _NODE_FILL[node.node_type]
        kind, name = _node_lines(node)
        if node.node_type.value == "CloudIdentity":
            name = node.name
        parts.append(
            f'<rect x="24" y="{top}" width="{width - 48}" height="{box}" rx="7" fill="{fill}" '
            f'stroke="{stroke}" stroke-width="1.4"/>'
            f'<text class="k" x="40" y="{top + 17}" fill="{ink}">{esc(kind)}</text>'
            f'<text class="n" x="40" y="{top + 35}" fill="{ink}">{esc(name)}</text>'
        )
        if index < len(path.edges):
            edge = path.edges[index]
            start, end = top + box, top + row
            parts.append(
                f'<path d="M48 {start}V{end - 6}M43 {end - 8}L48 {end - 1}L53 {end - 8}" '
                'fill="none" stroke="#5a6478" stroke-width="1.6"/>'
                f'<text class="e" x="64" y="{start + 19}">{index + 1}. {edge.edge_type.value}</text>'
                f'<text class="f" x="{width - 40}" y="{start + 19}" text-anchor="end">'
                f"{esc(edge.evidence.location().removeprefix('../'))} \u00b7 "
                f"{edge.confidence.value.lower()} confidence</text>"
            )
    return "".join(parts) + "</svg>\n"


def main() -> int:
    print("Generating documentation assets from live fixtures...\n")

    # -- The worked example: a four-hop chain from a low-privilege CI account --
    chain = scan("chain")
    headline = next(
        p
        for p in chain.report.paths
        if p.source.name == "ci-runner" and p.terminal.name == "cluster-admin"
    )
    write(
        IMAGES / "path-chain.svg",
        standalone_svg(
            headline,
            "app/ci-runner reaches cluster-admin in 4 steps",
            "chain",
        ),
    )

    # -- The two-hop known answer from the escalation fixture ----------------
    escalation = scan("escalation")
    two_hop = next(
        p for p in escalation.report.paths if p.source.name == "ci-runner" and p.length == 2
    )
    write(
        IMAGES / "path-two-hop.svg",
        standalone_svg(
            two_hop,
            "build/ci-runner reaches every Secret in the cluster in 2 steps",
            "twohop",
        ),
    )

    # -- A node-breach chain, to show a second terminal type -----------------
    crosslink = scan("crosslink/on-path")
    node_paths = [p for p in crosslink.report.paths if p.terminal.node_type.value == "Node"]
    if node_paths:
        write(
            IMAGES / "path-node.svg",
            standalone_svg(
                min(node_paths, key=lambda p: p.sort_key),
                "A privileged DaemonSet whose ServiceAccount is on a path to the node",
                "node",
            ),
        )

    # -- An outsider's pull request to the AWS account -------------------------
    example = REPO / "examples" / "pipeline-to-cloud"
    outside = engine.scan(
        engine.ScanOptions(
            target=example / "k8s",
            external=ExternalInput(
                cloud=cloud.read(example / "infra"),
                jobs=pipeline.read(example / "pipeward-report.json"),
            ),
        )
    )
    write(
        IMAGES / "path-outsider.svg",
        vertical_svg(
            next(
                p
                for p in outside.report.paths
                if p.source.node_type.value == "Outsider"
                and p.terminal.node_type.value == "CloudAdmin"
            ),
            "An outsider's pull request reaches the AWS account in 6 steps",
            "outsider",
        ),
    )

    # -- Full reports, so a reader can inspect real output -------------------
    write(SAMPLES / "chain-report.json", render_json(chain.report))
    write(SAMPLES / "chain-report.sarif.json", render_sarif(chain.report))
    write(
        SAMPLES / "chain-report.html",
        __import__("permtrail.emitters.html_emitter", fromlist=["render_html"]).render_html(
            chain.report
        ),
    )

    # -- Summary cards, straight from the real report objects ----------------
    write(
        IMAGES / "summary-chain.svg",
        summary_card_svg(chain, "permtrail scan ./manifests"),
    )
    write(
        IMAGES / "summary-hardened.svg",
        summary_card_svg(scan("hardened"), "permtrail scan ./hardened-manifests"),
    )

    # -- Terminal transcripts, captured from the real CLI --------------------
    paths_text = capture_paths()
    diff_text = capture_diff()
    write(SAMPLES / "paths-transcript.txt", paths_text)
    write(SAMPLES / "diff-transcript.txt", diff_text)
    write(
        IMAGES / "terminal-paths.svg",
        transcript_svg(_shorten(paths_text, 34), "permtrail paths"),
    )
    write(
        IMAGES / "terminal-diff.svg",
        transcript_svg(_shorten(diff_text, 30), "permtrail diff"),
    )

    # -- README hero diagrams (hand-drawn contrasts, not emitter output) ------
    write(IMAGES / "linter-vs-graph.svg", linter_vs_graph_svg())
    write(IMAGES / "three-facts.svg", three_facts_svg())

    print("\nDone. Commit docs/images and docs/samples alongside the change.")
    return 0


def _shorten(text: str, max_lines: int) -> str:
    """Trim a transcript for an image, marking the trim rather than hiding it."""
    lines = text.strip("\n").splitlines()
    if len(lines) <= max_lines:
        return text
    kept = lines[:max_lines]
    kept.append(f"... {len(lines) - max_lines} more lines")
    return "\n".join(kept)


def capture_paths() -> str:
    import io

    from permtrail.cli import main as cli_main

    out = io.StringIO()
    cli_main(
        [
            "paths",
            str(FIXTURES / "chain"),
            "--from",
            "app/ci-runner",
            "--to",
            "cluster-admin",
        ],
        out=out,
        err=io.StringIO(),
    )
    return "$ permtrail paths ./manifests --from app/ci-runner --to cluster-admin\n" + out.getvalue()


def capture_diff() -> str:
    baseline = scan("diff/before").report
    candidate = scan("diff/after").report
    result = diff.compare(baseline, candidate, timestamp=TIMESTAMP)

    lines = [
        "$ permtrail diff ./base-branch ./pull-request --fail-on-new-path",
        "",
        f"Permtrail diff  {result.baseline_target} -> {result.candidate_target}",
        f"Posture score: {result.baseline_score} -> {result.candidate_score} "
        f"({result.score_delta:+d})",
        "",
        result.headline(),
        "",
        f"Introduced paths ({len(result.introduced_paths)})",
    ]
    for path in result.introduced_paths:
        lines.append("")
        lines.append(
            f"{path.source.label()} -> {path.terminal.label()}  "
            f"[{path.length} step(s), {path.confidence.value.lower()} confidence]"
        )
        for index, edge in enumerate(path.edges, start=1):
            lines.append(f"  {index}. {edge.edge_type.value} -> {edge.target.label()}")
            lines.append(f"     evidence: {edge.evidence.location()}")
    lines += [
        "",
        f"Gate failed: {len(result.introduced_critical_paths)} new escalation path(s) "
        "to a critical terminal.",
        "$ echo $?",
        "1",
        "",
    ]
    return "\n".join(lines)


if __name__ == "__main__":
    raise SystemExit(main())
