"""Self-contained HTML report with hand-generated inline SVG path diagrams.

One file, inline CSS, no CDN, no JavaScript libraries, no external requests of
any kind - a security report that phones home is a contradiction, and one that
needs a network to render is useless in the environments where it matters.

The attack-path section is the centrepiece. Each critical chain is drawn as a
left-to-right node-and-arrow diagram with every edge labelled, followed by the
edge justifications in full. The test for this section is not whether it is
pretty: it is whether somebody who does not know Kubernetes RBAC can read a
diagram and explain the escalation back to you.
"""

from __future__ import annotations

import html
from collections.abc import Sequence

from permtrail.core.display import inert
from permtrail.core.models import (
    ALL_SECRETS,
    FUTURE_SECRETS,
    Edge,
    Finding,
    NodeRef,
    NodeType,
    Path,
    Priority,
    Report,
)
from permtrail.core.redaction import redact_text
from permtrail.emitters.json_emitter import headline_sentence
from permtrail.rules import catalog

#: Paths drawn in full before the rest are summarised.
MAX_RENDERED_PATHS = 12

_NODE_FILL = {
    NodeType.SUBJECT: ("#e8effb", "#2f5fbf", "#1d3f80"),
    NodeType.WORKLOAD: ("#eaf4ec", "#3f8f57", "#255c36"),
    NodeType.SECRET: ("#fdf0e3", "#c07a20", "#8a5514"),
    NodeType.NODE: ("#fbeaea", "#bf3f3f", "#8a2323"),
    NodeType.CLUSTER_ADMIN: ("#f6e6f6", "#9b3f9b", "#6d1f6d"),
    NodeType.CLOUD_IDENTITY: ("#e4f3f6", "#2b8296", "#195766"),
    NodeType.CLOUD_ADMIN: ("#f6e6f6", "#9b3f9b", "#6d1f6d"),
    NodeType.CI_JOB: ("#f1ecfb", "#6b4fb3", "#46337a"),
    NodeType.OUTSIDER: ("#fbeaea", "#bf3f3f", "#8a2323"),
    NodeType.ROLE: ("#eef0f4", "#5a6478", "#39404e"),
    NodeType.NAMESPACE: ("#eef0f4", "#5a6478", "#39404e"),
}

_PRIORITY_CLASS = {
    Priority.P0: "p0",
    Priority.P1: "p1",
    Priority.P2: "p2",
    Priority.P3: "p3",
}


def esc(text: object) -> str:
    return html.escape(inert(redact_text(str(text))), quote=True)


# --------------------------------------------------------------------------
# SVG path diagram
# --------------------------------------------------------------------------


def _node_lines(node: NodeRef) -> tuple[str, str]:
    """(kind line, name line) for a node box.

    The kind goes on top in small caps and the qualified name underneath, so a
    reader scanning a diagram sees the *shape* of the chain first - identity,
    workload, identity, terminal - and only then reads the names.
    """
    if node.node_type is NodeType.CLUSTER_ADMIN:
        return ("terminal", "cluster-admin")
    if node.node_type is NodeType.NODE:
        return ("terminal", "cluster node")
    if node.node_type is NodeType.CLOUD_ADMIN:
        return ("terminal", "AWS account administrator")
    if node.node_type is NodeType.OUTSIDER:
        return ("outsider", "no access to the project")
    if node.node_type is NodeType.CI_JOB:
        job, _, file = node.name.partition(" (")
        file = file.rstrip(")").rsplit("/", 1)[-1]
        return (f"CI job in {file}", job)
    if node.node_type is NodeType.CLOUD_IDENTITY:
        # ARNs are long and their tail is the informative end.
        name = node.name if len(node.name) <= 42 else "..." + node.name[-39:]
        return (f"{node.subkind} identity", name)
    if node.node_type is NodeType.SECRET:
        scope = node.namespace or "cluster-wide"
        name = {
            ALL_SECRETS: "every secret",
            FUTURE_SECRETS: "secrets written from now on",
        }.get(node.name, node.name)
        return ("secrets", f"{scope}: {name}")
    if node.node_type is NodeType.WORKLOAD:
        return (str(node.subkind), f"{node.namespace}/{node.name}")
    if node.node_type is NodeType.SUBJECT:
        if node.namespace:
            return (str(node.subkind), f"{node.namespace}/{node.name}")
        return (str(node.subkind), node.name)
    return (node.subkind or node.node_type.value, node.name)


# Per-glyph advance as a fraction of font size. Deliberately generous, so a
# width estimate over-shoots rather than under-shoots: an over-wide box or gap
# never causes an overlap, an under-wide one always can. There is no server-side
# text measurement in SVG, so every layout number below rests on this.
_MONO_ADVANCE = 0.63
_SANS_ADVANCE = 0.60


def _mono_px(text: str, size: float) -> float:
    return len(text) * size * _MONO_ADVANCE


def _sans_px(text: str, size: float) -> float:
    return len(text) * size * _SANS_ADVANCE


def _box_width(kind_line: str, name_line: str) -> int:
    """Width that holds both the 10.5px uppercase kind line and the 13px name.

    The two lines use different fonts, so the width is the max of the two
    measured independently, plus horizontal padding - not a single char count.
    """
    kind_px = _mono_px(kind_line, 10.5)
    name_px = _sans_px(name_line, 13)
    return max(120, min(340, int(max(kind_px, name_px)) + 34))


def render_path_svg(path: Path, diagram_id: str) -> str:
    """Draw one escalation chain as a left-to-right SVG diagram."""
    nodes = path.nodes

    # The gap between boxes must hold the widest edge label, or a long label
    # such as "2. CAN_READ_SECRET" (~120px) bleeds into the adjacent node box.
    # Sizing it to the widest label keeps every diagram overlap-free.
    label_px = [
        max(
            _mono_px(f"{i + 1}. {edge.edge_type.value}", 10.5),
            _mono_px(f"{edge.confidence.value.lower()} confidence", 10),
        )
        for i, edge in enumerate(path.edges)
    ]
    gap = max(96, int(max(label_px, default=0)) + 26)

    boxes = []
    x = 8
    for node in nodes:
        kind_line, name_line = _node_lines(node)
        width = _box_width(kind_line, name_line)
        boxes.append((node, x, width, kind_line, name_line))
        x += width + gap
    total_width = x - gap + 8
    height = 132

    parts: list[str] = [
        f'<svg class="pathsvg" viewBox="0 0 {total_width} {height}" width="{total_width}" '
        f'height="{height}" role="img" '
        f'aria-labelledby="{diagram_id}-title" xmlns="http://www.w3.org/2000/svg">',
        f'<title id="{diagram_id}-title">{esc(path.narrative())}</title>',
        '<defs><marker id="arrowhead" markerWidth="9" markerHeight="7" refX="8" refY="3.5" '
        'orient="auto"><polygon points="0 0, 9 3.5, 0 7" class="arrowfill"/></marker></defs>',
    ]

    for index, edge in enumerate(path.edges):
        _, left_x, left_w, _, _ = boxes[index]
        _, right_x, _, _, _ = boxes[index + 1]
        start = left_x + left_w + 4
        end = right_x - 6
        mid = (start + end) / 2
        parts.append(
            f'<line x1="{start}" y1="{74}" x2="{end}" y2="{74}" class="arrowline" '
            'marker-end="url(#arrowhead)"/>'
        )
        parts.append(
            f'<text x="{mid:.1f}" y="{62}" class="edgelabel" text-anchor="middle">'
            f"{esc(str(index + 1))}. {esc(edge.edge_type.value)}</text>"
        )
        parts.append(
            f'<text x="{mid:.1f}" y="{92}" class="edgeconf" text-anchor="middle">'
            f"{esc(edge.confidence.value.lower())} confidence</text>"
        )

    for node, box_x, width, kind_line, name_line in boxes:
        fill, stroke, text_colour = _NODE_FILL.get(
            node.node_type, ("#eef0f4", "#5a6478", "#39404e")
        )
        parts.append(
            f'<rect x="{box_x}" y="{46}" width="{width}" height="{56}" rx="8" '
            f'fill="{fill}" stroke="{stroke}" stroke-width="1.5"/>'
        )
        centre = box_x + width / 2
        parts.append(
            f'<text x="{centre:.1f}" y="{68}" text-anchor="middle" class="nodekind" '
            f'fill="{text_colour}">{esc(kind_line)}</text>'
        )
        parts.append(
            f'<text x="{centre:.1f}" y="{88}" text-anchor="middle" class="nodename" '
            f'fill="{text_colour}">{esc(name_line)}</text>'
        )

    parts.append("</svg>")
    return "".join(parts)


def _edge_list(edges: Sequence[Edge]) -> str:
    rows = []
    for index, edge in enumerate(edges, start=1):
        rows.append(
            "<li>"
            f'<div class="stephead"><span class="stepnum">{index}</span>'
            f'<code>{esc(edge.edge_type.value)}</code>'
            f'<span class="conf conf-{edge.confidence.value.lower()}">'
            f"{esc(edge.confidence.value)}</span>"
            f'<span class="stepnodes">{esc(edge.source.label())} &rarr; '
            f"{esc(edge.target.label())}</span></div>"
            f'<p class="just">{esc(edge.justification)}</p>'
            f'<p class="evidence">Evidence: <code>{esc(edge.evidence.location())}</code> '
            f"&middot; {esc(edge.evidence.resource_ref)}"
            + (f" &middot; rule {esc(edge.rule_id)}" if edge.rule_id else "")
            + "</p></li>"
        )
    return "<ol class='steps'>" + "".join(rows) + "</ol>"


def render_path_block(path: Path, index: int) -> str:
    diagram_id = f"path-{index}"
    return (
        f'<article class="path" id="{diagram_id}">'
        f'<h3>{esc(path.source.label())} &rarr; {esc(path.terminal.label())}'
        f'<span class="hops">{path.length} step{"s" if path.length != 1 else ""}</span>'
        f'<span class="conf conf-{path.confidence.value.lower()}">'
        f"{esc(path.confidence.value)} confidence</span></h3>"
        f'<div class="diagram" tabindex="0" role="region" aria-label="Diagram of path {index}">'
        f"{render_path_svg(path, diagram_id)}</div>"
        f"{_edge_list(path.edges)}"
        "</article>"
    )


# --------------------------------------------------------------------------
# Findings tables
# --------------------------------------------------------------------------


def _finding_row(finding: Finding) -> str:
    context = finding.path_context
    if context.on_path:
        marker = "cross-linked" if context.cross_linked else "on path"
        path_cell = (
            f'<span class="onpath">{marker}</span><br><span class="muted">'
            f"{esc(context.shortest_path_length)} step(s) to "
            f"{esc(context.terminal_label)}</span>"
        )
    else:
        path_cell = '<span class="muted">&mdash;</span>'

    details = "".join(f"<li>{esc(d)}</li>" for d in finding.details)
    corroborating = (
        f'<p class="muted">Also flagged here: {esc(", ".join(context.corroborating_rules))}</p>'
        if context.corroborating_rules
        else ""
    )
    return (
        "<tr>"
        f'<td><span class="pri {_PRIORITY_CLASS[finding.priority]}">'
        f"{esc(finding.priority.value)}</span></td>"
        f"<td><code>{esc(finding.rule_id)}</code></td>"
        f"<td><strong>{esc(finding.resource_kind)}</strong><br>"
        f'<span class="muted">{esc(finding.place)}</span></td>'
        f'<td><code class="loc">{esc(finding.evidence.location())}</code></td>'
        f'<td><span class="sev sev-{finding.severity.value.lower()}">'
        f"{esc(finding.severity.value)}</span><br>"
        f'<span class="conf conf-{finding.confidence.value.lower()}">'
        f"{esc(finding.confidence.value)}</span></td>"
        f"<td>{path_cell}</td>"
        f"<td><strong>{esc(finding.title)}</strong>"
        f"<p>{esc(finding.description)}</p>"
        + (f"<ul class='details'>{details}</ul>" if details else "")
        + corroborating
        + f'<p class="fix"><strong>Fix:</strong> {esc(finding.remediation)}</p></td>'
        "</tr>"
    )


def _findings_table(findings: Sequence[Finding], title: str) -> str:
    if not findings:
        return '<p class="muted">No findings in this category.</p>'
    rows = "".join(_finding_row(f) for f in findings)
    return (
        f'<div class="tablewrap" tabindex="0" role="region" aria-label="{esc(title)}"><table>'
        + _table_head("Priority", "Rule", "Resource", "Location", "Severity", "Graph", "Detail")
        + f"<tbody>{rows}</tbody></table></div>"
    )


def _table_head(*names: str) -> str:
    cells = "".join(f'<th scope="col">{name}</th>' for name in names)
    return f"<thead><tr>{cells}</tr></thead>"


def _family_of(rule_id: str) -> str:
    spec = catalog.RULES_BY_ID.get(rule_id)
    return spec.family if spec else "custom"


def _fix_plan_section(report: Report) -> str:
    if not report.fix_plan:
        return ""
    total = report.fix_plan[0].routes_closed + report.fix_plan[0].routes_remaining
    rows = "".join(
        f"<tr><td>{index}</td>"
        f"<td><strong>{esc(step.binding)}</strong><br>"
        f'<code class="loc">{esc(step.evidence.location())}</code></td>'
        f"<td>{esc(step.role)}<br>"
        f'<span class="muted">{esc(", ".join(step.subjects))}</span></td>'
        f"<td>{step.routes_closed}</td><td>{step.routes_remaining}</td>"
        f"<td>{step.score_after}</td></tr>"
        for index, step in enumerate(report.fix_plan, start=1)
    )
    return (
        "<h2>Where to start</h2>"
        f'<p class="muted">There are {total} distinct route(s) from a starting point to '
        "cluster-admin, a node or every Secret. These bindings close the most of them, in this "
        "order. Each figure was measured by running the whole analysis again without the "
        "binding. Removing a binding also removes whatever the subject legitimately used it "
        "for, so the usual fix is to narrow the role rather than delete the binding.</p>"
        '<div class="tablewrap" tabindex="0" role="region" aria-label="Where to start"><table>'
        + _table_head(
            "Step", "Binding", "Role and subjects", "Routes closed", "Routes left", "Score after"
        )
        + f"<tbody>{rows}</tbody></table></div>"
    )


def _suppressed_section(report: Report) -> str:
    if not report.suppressed:
        return ""
    items = "".join(
        f"<li><code>{esc(s.finding.rule_id)}</code> {esc(s.finding.evidence.resource_ref)} "
        f"({esc(s.finding.priority.value)}): {esc(s.reason)}"
        + (f' <span class="muted">until {esc(s.expires)}</span>' if s.expires else "")
        + "</li>"
        for s in report.suppressed
    )
    return (
        f"<h2>Accepted risks ({len(report.suppressed)})</h2>"
        '<div class="panel"><p class="muted">Suppressed by configuration. They are still '
        f"counted in the posture score.</p><ul>{items}</ul></div>"
    )


# --------------------------------------------------------------------------
# Page
# --------------------------------------------------------------------------

_CSS = """
:root{--bg:#f7f8fa;--panel:#ffffff;--ink:#1b1f27;--muted:#586273;--line:#dfe3ea;
--accent:#2f5fbf;--warn:#8a5514;--bad:#b03434;--crit:#8a358a;--onfill:#ffffff;}
@media(prefers-color-scheme:dark){:root{--bg:#14171c;--panel:#1c2027;--ink:#e6e9ef;
--muted:#a3adbc;--line:#2c323c;--accent:#7fa4ee;--warn:#e0a55a;
--bad:#ee8080;--crit:#d49ad4;--onfill:#14171c;}}
*{box-sizing:border-box}
:focus-visible{outline:3px solid var(--accent);outline-offset:2px}
body{margin:0;overflow-wrap:anywhere;background:var(--bg);color:var(--ink);
font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
.wrap{max-width:1180px;margin:0 auto;padding:28px 20px 72px}
h1{font-size:26px;margin:0 0 4px}
h2{font-size:19px;margin:36px 0 12px;padding-bottom:6px;border-bottom:1px solid var(--line)}
h3{font-size:15px;margin:0 0 10px;display:flex;flex-wrap:wrap;gap:10px;align-items:center}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px}
.muted{color:var(--muted)}
header .sub{color:var(--muted);font-size:13.5px}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:18px}
.exec{display:grid;grid-template-columns:180px 1fr;gap:22px;align-items:center;margin-top:18px}
.exec>*{min-width:0}
@media(max-width:720px){.exec{grid-template-columns:1fr}}
.warnnote{color:var(--warn);font-weight:600;margin:0 0 8px}
.score{text-align:center}
.score .num{font-size:52px;font-weight:700;line-height:1}
.score .lbl{font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:var(--muted)}
.headline{font-size:17px;font-weight:600;margin:0 0 8px}
.formula{font-size:12px;color:var(--muted);margin:10px 0 0}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0 0}
.chip{background:var(--bg);border:1px solid var(--line);border-radius:999px;
padding:3px 11px;font-size:12px}
.path{background:var(--panel);border:1px solid var(--line);border-radius:12px;
padding:16px 18px;margin:14px 0}
.hops,.conf{font-size:11px;font-weight:600;letter-spacing:.03em;border-radius:999px;
padding:2px 9px;border:1px solid var(--line);color:var(--muted)}
.conf-high{color:var(--bad);border-color:var(--bad)}
.conf-medium{color:var(--warn);border-color:var(--warn)}
.conf-low{color:var(--muted)}
.diagram{overflow-x:auto;padding:4px 0 10px;margin-bottom:6px}
.pathsvg{display:block}
.pathsvg .nodekind{font:600 10.5px ui-monospace,Menlo,Consolas,monospace;
letter-spacing:.02em;text-transform:uppercase}
.pathsvg .nodename{font:600 13px -apple-system,"Segoe UI",Roboto,sans-serif}
.pathsvg .edgelabel{font:600 10.5px ui-monospace,Menlo,Consolas,monospace;fill:var(--ink)}
.pathsvg .edgeconf{font:10px -apple-system,"Segoe UI",Roboto,sans-serif;fill:var(--muted)}
.pathsvg .arrowline{stroke:var(--muted);stroke-width:1.6}
.pathsvg .arrowfill{fill:var(--muted)}
ol.steps{list-style:none;margin:8px 0 0;padding:0;
border-top:1px solid var(--line)}
ol.steps li{padding:11px 0;border-bottom:1px solid var(--line)}
ol.steps li:last-child{border-bottom:none}
.stephead{display:flex;flex-wrap:wrap;gap:9px;align-items:center;margin-bottom:5px}
.stepnum{background:var(--accent);color:var(--onfill);border-radius:50%;width:20px;height:20px;
display:inline-flex;align-items:center;justify-content:center;font-size:11px;font-weight:700}
.stepnodes{color:var(--muted);font-size:12.5px}
.just{margin:0 0 4px}
.evidence{margin:0;font-size:12px;color:var(--muted)}
.tablewrap{overflow-x:auto;background:var(--panel);border:1px solid var(--line);
border-radius:12px}
table{border-collapse:collapse;width:100%;min-width:900px}
th,td{text-align:left;padding:10px 12px;border-bottom:1px solid var(--line);
vertical-align:top;font-size:13.5px}
th{font-size:11px;letter-spacing:.06em;text-transform:uppercase;color:var(--muted);
background:var(--bg);position:sticky;top:0}
td p{margin:5px 0 0}
ul.details{margin:6px 0 0;padding-left:18px;font-size:12.5px;color:var(--muted)}
.fix{font-size:12.5px}
.pri{font-weight:700;font-size:12px;border-radius:5px;padding:2px 7px;color:var(--onfill)}
.pri.p0{background:var(--crit)}.pri.p1{background:var(--bad)}
.pri.p2{background:var(--warn)}.pri.p3{background:var(--muted)}
.sev{font-size:11px;font-weight:600}
.sev-critical{color:var(--crit)}.sev-high{color:var(--bad)}
.sev-medium{color:var(--warn)}.sev-low,.sev-info{color:var(--muted)}
.onpath{font-size:11px;font-weight:700;color:var(--bad)}
.loc{font-size:12px;word-break:break-all}
footer{margin-top:44px;font-size:13px;color:var(--muted)}
footer ol{padding-left:20px}
.callout{border-left:3px solid var(--accent);padding:2px 0 2px 14px;margin:14px 0}
@media print{:root{--bg:#ffffff;--panel:#ffffff;--ink:#1b1f27;--muted:#586273;--line:#c8ced8;
--accent:#2f5fbf;--warn:#8a5514;--bad:#b03434;--crit:#8a358a;--onfill:#ffffff;}
body{font-size:11px}.wrap{max-width:none;padding:0}
*{-webkit-print-color-adjust:exact;print-color-adjust:exact}
.diagram,.tablewrap{overflow:visible}.pathsvg{max-width:100%;height:auto}
table{min-width:0}th{position:static}th,td{font-size:9px;padding:4px 5px}
h2,h3{break-after:avoid}tr,ol.steps li,.diagram{break-inside:avoid}}
"""


def _summary_chips(report: Report) -> str:
    counts = report.counts_by_priority()
    chips = [
        f"{counts['P0']} P0",
        f"{counts['P1']} P1",
        f"{counts['P2']} P2",
        f"{counts['P3']} P3",
        f"{len(report.critical_paths())} critical path(s)",
        f"{report.stats.nodes} graph nodes",
        f"{report.stats.edges} graph edges",
        f"max depth {report.max_depth}",
    ]
    return "".join(f'<span class="chip">{esc(c)}</span>' for c in chips)


def _resource_summary(report: Report) -> str:
    if not report.stats.resources_by_kind:
        return '<span class="muted">No Kubernetes resources found in the scan path.</span>'
    return ", ".join(
        f"{esc(count)} {esc(kind)}" for kind, count in report.stats.resources_by_kind.items()
    )


def _paths_section(report: Report) -> str:
    critical = report.critical_paths()
    if not critical and report.coverage != "complete":
        return f'<div class="panel"><p>{esc(report.coverage_note())}</p></div>'
    if not critical:
        return (
            '<div class="panel"><p>No complete escalation path to cluster-admin, node access or '
            "cluster-wide secrets was found in the scanned manifests. That is evidence, not "
            "proof - see the limitations below.</p></div>"
        )
    shown = critical[:MAX_RENDERED_PATHS]
    blocks = "".join(render_path_block(p, i) for i, p in enumerate(shown, start=1))
    remainder = ""
    if len(critical) > len(shown):
        rest = critical[len(shown) :]
        items = "".join(
            f"<li>{esc(p.source.label())} &rarr; {esc(p.terminal.label())} "
            f"({p.length} steps, {esc(p.confidence.value.lower())} confidence)</li>"
            for p in rest
        )
        remainder = (
            f'<div class="panel"><p><strong>{len(rest)} further critical path(s)</strong> are '
            "not drawn here to keep this section readable. The full set, with every edge "
            f"justification, is in the JSON report.</p><ul>{items}</ul></div>"
        )
    return blocks + remainder


def _findings_sections(report: Report) -> str:
    grouped: dict[str, list[Finding]] = {}
    for finding in report.findings:
        grouped.setdefault(_family_of(finding.rule_id), []).append(finding)
    sections = []
    for family in catalog.FAMILY_TITLES:
        findings = grouped.get(family, [])
        if not findings:
            continue
        title = catalog.FAMILY_TITLES.get(family, family)
        sections.append(
            f'<h2 id="f-{family}">{esc(title)} '
            f'<span class="muted">({len(findings)})</span></h2>'
            + _findings_table(findings, title)
        )
    return "".join(sections) or '<p class="muted">No findings.</p>'


def _warnings_section(report: Report) -> str:
    # The coverage note is already at the top of the report.
    warnings = [w for w in report.warnings if w != report.coverage_note()]
    if not warnings:
        return ""
    items = "".join(f"<li>{esc(w)}</li>" for w in warnings)
    return f'<h2>Scan warnings</h2><div class="panel"><ul>{items}</ul></div>'


def _methodology(report: Report) -> str:
    assumptions = "".join(f"<li>{esc(a)}</li>" for a in report.assumptions)
    return (
        "<h2>Methodology, assumptions and limitations</h2>"
        '<div class="panel">'
        "<p>Permtrail parses the manifests in the scan path, builds a directed privilege graph of "
        "subjects, roles, workloads and high-value terminals, derives escalation edges from "
        "Kubernetes permission semantics, and searches for the shortest chain from every "
        "non-system subject to cluster-admin, node access or cluster-wide secret access. "
        "Traversal sorts nodes and edges before every expansion, so path output is identical "
        "across runs. It reads files only: no cluster is contacted, no kubeconfig is read, and "
        "no network call is made at scan time.</p>"
        f'<div class="callout"><strong>Posture score.</strong> {esc(report.posture_formula)}</div>'
        "<p><strong>This report assumes:</strong></p>"
        f"<ol>{assumptions}</ol>"
        "<p>Permtrail reports escalation paths. It does not walk them, and it contains no code "
        "that acts on a cluster.</p>"
        "</div>"
    )


def render_html(report: Report) -> str:
    """Render the whole report as one self-contained HTML document."""
    report.sort()
    headline = headline_sentence(report)
    worst = report.worst_priority()
    score = "&ndash;" if report.score is None else esc(report.score)
    label = "not scored" if report.score is None else "posture / 100"
    note = report.coverage_note()
    partial = f'<p class="warnnote">{esc(note)}</p>' if note and note != headline else ""

    body = (
        '<div class="wrap">'
        "<header>"
        "<h1>Permtrail &mdash; Kubernetes escalation-path report</h1>"
        f'<p class="sub">Target <code>{esc(report.target)}</code> &middot; '
        f"scanned {esc(report.timestamp)} &middot; permtrail {esc(report.version)} &middot; "
        f"{esc(report.stats.files_scanned)} file(s), "
        f"{esc(report.stats.documents_parsed)} document(s)</p>"
        f'<p class="sub">Resources: {_resource_summary(report)}</p>'
        "</header><main>"
        f'<section class="panel exec">'
        f'<div class="score"><div class="num">{score}</div>'
        f'<div class="lbl">{label}</div></div>'
        "<div>"
        f'<p class="headline">{esc(headline)}</p>{partial}'
        f'<p class="muted">Highest priority finding: '
        f"{esc(worst.value) if worst else 'none'} &middot; "
        f"{len(report.findings)} finding(s) total</p>"
        f'<div class="chips">{_summary_chips(report)}</div>'
        f'<p class="formula">Posture formula: {esc(report.posture_formula)}</p>'
        "</div></section>"
        f"<h2>Escalation paths</h2>{_paths_section(report)}"
        f"{_fix_plan_section(report)}"
        f"{_findings_sections(report)}"
        f"{_suppressed_section(report)}"
        f"{_warnings_section(report)}"
        f"{_methodology(report)}"
        "</main><footer><p>Generated by Permtrail, an offline Kubernetes RBAC and pod-security "
        "attack-path analyser. A clean scan is evidence, not proof.</p></footer>"
        "</div>"
    )

    return (
        "<!DOCTYPE html>\n"
        '<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>Permtrail report &mdash; {esc(report.target)}</title>"
        f"<style>{_CSS}</style></head><body>{body}</body></html>\n"
    )


__all__ = ["render_html", "render_path_svg", "MAX_RENDERED_PATHS"]
