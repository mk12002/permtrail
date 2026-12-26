"""The privilege graph itself, for tools that want to query or draw it.

Three formats: BloodHound OpenGraph (load it into BloodHound CE next to your AD
and cloud data), Graphviz DOT, and plain JSON.
"""

from __future__ import annotations

import json
import re
from typing import Any

from permtrail.core.graph import PrivilegeGraph
from permtrail.core.models import NodeRef, NodeType
from permtrail.core.redaction import redact_value

GRAPH_FORMATS = ("bloodhound", "dot", "json")
SOURCE_KIND = "Permtrail"

_KIND_BY_TYPE = {
    NodeType.CLUSTER_ADMIN: "ClusterAdmin",
    NodeType.NODE: "Node",
    NodeType.SECRET: "Secret",
    NodeType.NAMESPACE: "Namespace",
    NodeType.CLOUD_IDENTITY: "CloudIdentity",
    NodeType.CLOUD_ADMIN: "CloudAdmin",
    NodeType.CI_JOB: "CIJob",
    NodeType.OUTSIDER: "Outsider",
}


def _kind(node: NodeRef) -> str:
    name = _KIND_BY_TYPE.get(node.node_type) or node.subkind or node.node_type.value
    return "K8s" + re.sub(r"[^A-Za-z0-9]", "", name)


def render_bloodhound(graph: PrivilegeGraph) -> str:
    """BloodHound OpenGraph JSON. Properties must be flat, so evidence is split."""
    document = {
        "metadata": {"source_kind": SOURCE_KIND},
        "graph": {
            "nodes": [
                {
                    "id": node.id,
                    "kinds": [_kind(node), SOURCE_KIND],
                    "properties": {
                        "name": node.label(),
                        "displayname": node.name,
                        "namespace": node.namespace or "",
                    },
                }
                for node in graph.nodes()
            ],
            "edges": [
                {
                    "kind": "K8s_" + edge.edge_type.value,
                    "start": {"value": edge.source.id, "match_by": "id"},
                    "end": {"value": edge.target.id, "match_by": "id"},
                    "properties": {
                        "justification": edge.justification,
                        "confidence": edge.confidence.value,
                        "rule": edge.rule_id or "",
                        "evidence": edge.evidence.location(),
                        "resource": edge.evidence.resource_ref,
                        "traversable": edge.traversable,
                    },
                }
                for edge in graph.edges()
            ],
        },
    }
    return _dump(document)


def render_graph_json(graph: PrivilegeGraph) -> str:
    return _dump(
        {
            "schema": "permtrail-graph/1",
            "nodes": [node.to_dict() for node in graph.nodes()],
            "edges": [edge.to_dict() for edge in graph.edges()],
        }
    )


def _dump(document: dict[str, Any]) -> str:
    return json.dumps(redact_value(document), indent=2, ensure_ascii=False) + "\n"


def _quote(text: str) -> str:
    flat = " ".join(str(redact_value(text)).split())
    return '"' + flat.replace("\\", "\\\\").replace('"', '\\"') + '"'


def render_dot(graph: PrivilegeGraph) -> str:
    """Traversable edges only: this one is for looking at."""
    edges = [edge for edge in graph.edges() if edge.traversable]
    nodes = {node.id: node for edge in edges for node in (edge.source, edge.target)}
    lines = ["digraph permtrail {", "  rankdir=LR;", "  node [shape=box, fontname=Helvetica];"]
    for node in sorted(nodes.values(), key=lambda n: n.sort_key):
        shape = ", shape=doubleoctagon" if node.node_type is NodeType.CLUSTER_ADMIN else ""
        lines.append(f"  {_quote(node.id)} [label={_quote(node.label())}{shape}];")
    for edge in edges:
        lines.append(
            f"  {_quote(edge.source.id)} -> {_quote(edge.target.id)} "
            f"[label={_quote(edge.edge_type.value)}];"
        )
    return "\n".join([*lines, "}", ""])


def render_graph(graph: PrivilegeGraph, fmt: str) -> str:
    return {
        "bloodhound": render_bloodhound,
        "dot": render_dot,
        "json": render_graph_json,
    }[fmt](graph)
