"""E1-E9 end-to-end, plus the two headline chains.

Gate 2 is `test_two_hop_known_answer`. Gate 3 is
`test_four_hop_chain_uses_four_distinct_edge_types`.
"""

from __future__ import annotations

import pytest

from permtrail.core.models import Confidence, EdgeType, NodeType, Priority, Severity

from .conftest import findings_for, graph_edges, report, rule_ids

# --------------------------------------------------------------------------
# Gate 2 - the smallest real escalation, end to end
# --------------------------------------------------------------------------


def test_two_hop_known_answer(escalation_report):
    """SA-A can create pods; SA-B in the same namespace reads cluster secrets.

    The known answer is a two-hop chain, in this exact order, with a
    human-readable justification on every edge.
    """
    matches = [
        p
        for p in escalation_report.paths
        if p.source.name == "ci-runner" and p.terminal.namespace is None
    ]
    assert len(matches) == 1, "expected exactly one path from ci-runner to cluster secrets"
    path = matches[0]

    assert path.length == 2
    assert [e.edge_type for e in path.edges] == [
        EdgeType.CAN_CREATE,
        EdgeType.CAN_READ_SECRET,
    ]
    assert [n.label() for n in path.nodes] == [
        "ServiceAccount build/ci-runner",
        "ServiceAccount build/deployer",
        "secrets(cluster-wide): <all secrets>",
    ]

    for edge in path.edges:
        assert len(edge.justification.split()) >= 20, "justification must be a real explanation"
        assert edge.evidence.line > 0
        assert edge.evidence.file.endswith(".yaml")
    assert "may name any ServiceAccount in its own namespace" in path.edges[0].justification
    assert "ServiceAccount token" in path.edges[1].justification


def test_two_hop_path_is_p0(escalation_report):
    ci_runner = [
        f
        for f in escalation_report.findings
        if f.resource_name == "ci-runner" and f.rule_id == "E1"
    ]
    assert ci_runner and ci_runner[0].priority is Priority.P0


def test_escalation_fixture_suppresses_e2_because_podsecurity_is_enforced(escalation_report):
    """Both namespaces carry an enforcing PodSecurity label, so the node-breach
    rule must stay quiet. This is the assumption model working."""
    assert "E2" not in rule_ids(escalation_report)


# --------------------------------------------------------------------------
# Gate 3 - a multi-hop chain across several edge types
# --------------------------------------------------------------------------


def test_four_hop_chain_uses_four_distinct_edge_types(chain_report):
    matches = [
        p
        for p in chain_report.paths
        if p.source.name == "ci-runner" and p.terminal.node_type.value == "ClusterAdmin"
    ]
    assert matches, "ci-runner must reach cluster-admin"
    path = matches[0]

    assert path.length == 4
    assert [e.edge_type for e in path.edges] == [
        EdgeType.CAN_CREATE,
        EdgeType.CAN_EXEC,
        EdgeType.RUNS_AS,
        EdgeType.CAN_BIND,
    ]
    assert len({e.edge_type for e in path.edges}) == 4
    assert [n.label() for n in path.nodes] == [
        "ServiceAccount app/ci-runner",
        "ServiceAccount app/debugger",
        "Deployment core/controller",
        "ServiceAccount core/controller-sa",
        "cluster-admin",
    ]
    for edge in path.edges:
        assert edge.justification.strip()
        assert edge.rule_id


def test_chain_confidence_is_the_weakest_link(chain_report):
    path = next(p for p in chain_report.paths if p.source.name == "ci-runner")
    assert path.confidence is Confidence.MEDIUM, (
        "E6 without the escalate verb is MEDIUM, so the whole chain is MEDIUM"
    )


# --------------------------------------------------------------------------
# Per-rule fixtures
# --------------------------------------------------------------------------


def test_e1_derives_an_edge_to_every_account_in_scope(escalation_report):
    e1 = findings_for(escalation_report, "E1")
    assert e1, "E1 must fire on the escalation fixture"
    assert e1[0].severity is Severity.HIGH
    assert e1[0].confidence is Confidence.HIGH


def test_e2_fires_only_without_admission_enforcement():
    rep = report("rules/e2")
    e2 = findings_for(rep, "E2")
    assert e2, "E2 must fire when no PodSecurity label or admission policy is present"
    assert e2[0].confidence is Confidence.MEDIUM
    assert any("assumption" in d.lower() for d in e2[0].details)
    node_paths = [p for p in rep.paths if p.terminal.node_type.value == "Node"]
    assert node_paths, "E2 must produce a path to the node"
    assert "assumes no admission controller" in node_paths[0].edges[-1].justification


def test_e3_targets_the_workload_then_its_service_account():
    rep = report("rules/e3")
    assert findings_for(rep, "E3")
    exec_edges = [e for e in graph_edges("rules/e3") if e.edge_type is EdgeType.CAN_EXEC]
    assert exec_edges
    assert exec_edges[0].target.node_type.value == "Workload"
    assert "transferring the pod's identity" in exec_edges[0].justification


def test_e4_distinguishes_cluster_wide_from_narrowed():
    rep = report("rules/e4")
    e4 = findings_for(rep, "E4")
    by_subject = {f.resource_name: f for f in e4}

    assert by_subject["broad-reader"].severity is Severity.CRITICAL
    assert by_subject["broad-reader"].cluster_scoped is True
    assert by_subject["broad-reader"].priority is Priority.P0

    assert by_subject["namespace-reader"].severity is Severity.HIGH
    assert by_subject["namespace-reader"].cluster_scoped is False

    narrowed = by_subject["narrow-reader"]
    assert narrowed.severity is Severity.HIGH
    assert "narrowed by resourceNames" in narrowed.description


def test_e4_narrowed_rule_does_not_reach_the_cluster_terminal():
    rep = report("rules/e4")
    sources = {p.source.name for p in rep.paths if p.terminal.namespace is None}
    assert "broad-reader" in sources
    assert "narrow-reader" not in sources, "a narrowed rule must not look like total compromise"


def test_e5_wildcard_impersonation_reaches_cluster_admin():
    rep = report("rules/e5")
    e5 = findings_for(rep, "E5")
    wildcard = next(f for f in e5 if f.resource_name == "auth-proxy")
    assert wildcard.severity is Severity.CRITICAL
    assert wildcard.priority is Priority.P0
    admin_paths = [
        p for p in rep.paths if p.source.name == "auth-proxy" and p.terminal.name == "cluster-admin"
    ]
    assert admin_paths and admin_paths[0].length == 1
    assert "system:masters" in admin_paths[0].edges[0].justification


def test_e5_narrowed_impersonation_targets_only_the_named_account():
    rep = report("rules/e5")
    scoped = next(f for f in findings_for(rep, "E5") if f.resource_name == "scoped-proxy")
    assert scoped.severity is Severity.HIGH
    assert "narrowed to" in scoped.description


def test_e6_confidence_depends_on_the_escalate_verb():
    rep = report("rules/e6")
    by_subject = {f.resource_name: f for f in findings_for(rep, "E6")}
    assert by_subject["tenant-operator"].confidence is Confidence.MEDIUM
    assert by_subject["platform-operator"].confidence is Confidence.HIGH
    caveats = " ".join(by_subject["tenant-operator"].details)
    assert "privilege-escalation prevention" in caveats


def test_e6_is_p0_when_cluster_scoped():
    rep = report("rules/e6")
    assert all(f.priority is Priority.P0 for f in findings_for(rep, "E6"))


def test_e7_role_write_reaches_cluster_admin():
    rep = report("rules/e7")
    e7 = findings_for(rep, "E7")
    assert e7 and e7[0].priority is Priority.P0
    admin = [p for p in rep.paths if p.terminal.name == "cluster-admin"]
    assert admin
    assert "Rewriting a ClusterRole" in admin[0].edges[-1].justification


def test_e8_patching_a_deployment_leads_through_runs_as():
    rep = report("rules/e8")
    assert findings_for(rep, "E8")
    matches = [p for p in rep.paths if p.source.name == "deploy-bot"]
    assert matches, "deploy-bot must reach cluster secrets through the ledger workload"
    types = [e.edge_type for e in matches[0].edges]
    assert types == [EdgeType.CAN_ESCALATE, EdgeType.RUNS_AS, EdgeType.CAN_READ_SECRET]
    assert "rewrites the pod template" in matches[0].edges[0].justification


def test_e9_token_request_mints_another_identity():
    rep = report("rules/e9")
    assert findings_for(rep, "E9")
    matches = [p for p in rep.paths if p.source.name == "token-broker"]
    assert matches
    assert matches[0].edges[0].edge_type is EdgeType.CAN_IMPERSONATE
    assert "TokenRequest API mints" in matches[0].edges[0].justification


# --------------------------------------------------------------------------
# Structural edges
# --------------------------------------------------------------------------


def test_runs_as_edge_is_omitted_when_the_token_is_not_mounted():
    """automountServiceAccountToken: false means the pod cannot authenticate.
    Deriving RUNS_AS anyway would invent a path."""
    edges = [e for e in graph_edges("escalation") if e.edge_type is EdgeType.RUNS_AS]
    assert not any(e.source.name == "payments-api" for e in edges)


def test_runs_as_edge_exists_when_the_token_is_mounted():
    edges = [e for e in graph_edges("chain") if e.edge_type is EdgeType.RUNS_AS]
    assert any(e.source.name == "controller" for e in edges)


def test_binds_to_edges_exist_for_provenance():
    edges = [e for e in graph_edges("escalation") if e.edge_type is EdgeType.BINDS_TO]
    assert edges, "provenance edges must be recorded even though they are not traversed"
    assert all(not e.traversable for e in edges)


def test_admin_equivalence_creates_a_one_hop_path():
    """A subject bound to cluster-admin is already there; the graph must say so."""
    rep = report("hygiene")
    matches = [
        p
        for p in rep.paths
        if p.source.name == "helm-installer" and p.terminal.name == "cluster-admin"
    ]
    assert matches and matches[0].length == 1

    admin_edges = [
        e
        for e in graph_edges("hygiene")
        if e.rule_id == "H2"
        and e.source.name == "helm-installer"
        and e.target.node_type is NodeType.CLUSTER_ADMIN
    ]
    assert admin_edges, "admin equivalence must produce its own edge"
    assert "no escalation is required" in admin_edges[0].justification


# --------------------------------------------------------------------------
# The clean baseline
# --------------------------------------------------------------------------


def test_no_escalation_rule_fires_on_the_hardened_fixture(hardened_report):
    fired = rule_ids(hardened_report)
    assert not fired, f"hardened fixture must be silent, got {sorted(fired)}"
    assert hardened_report.paths == []
    assert hardened_report.posture_score >= 95


@pytest.mark.parametrize("rule_id", [f"E{i}" for i in range(1, 10)])
def test_every_escalation_rule_has_a_fixture_that_fires_it(rule_id):
    """A rule with no fixture is a rule nobody has checked."""
    directories = [
        "escalation",
        "chain",
        "hygiene",
        "crosslink/on-path",
        *[f"rules/e{i}" for i in range(2, 10)],
    ]
    fired = set()
    for directory in directories:
        fired |= rule_ids(report(directory))
    assert rule_id in fired, f"{rule_id} does not fire on any fixture"


# --------------------------------------------------------------------------
# E6/E7 - privilege-escalation prevention stated as a COMPUTED result
# (turns the old heuristic hedge into a decided statement; additive, never
# suppresses a finding). See _subject_holds_admin_equivalent.
# --------------------------------------------------------------------------


def test_e6_prevention_caveat_is_computed_not_a_hedge():
    """The chain fixture's controller-sa can create ClusterRoleBindings but holds
    neither escalate nor admin, so Permtrail must *compute* that prevention applies
    and mark the edge MEDIUM — not merely ask the reader to 'confirm'."""
    e6 = [e for e in graph_edges("chain") if e.rule_id == "E6"]
    assert e6, "the chain fixture must produce an E6 edge"
    edge = e6[0]
    assert edge.confidence is Confidence.MEDIUM
    assert "Permtrail computed that the subject does not already hold" in edge.justification
    # the old heuristic hedge must be gone
    assert "confirm whether that check applies" not in edge.justification


@pytest.mark.parametrize(
    ("verb", "expected"), [("bind", Confidence.HIGH), ("escalate", Confidence.MEDIUM)]
)
def test_e6_is_unconditional_only_with_the_bind_verb(tmp_path, verb, expected):
    """``bind`` lifts the check for bindings. ``escalate`` lifts it for roles."""
    (tmp_path / "m.yaml").write_text(
        """
apiVersion: v1
kind: ServiceAccount
metadata: {name: promoter, namespace: app}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: rbac-writer}
rules:
  - apiGroups: ["rbac.authorization.k8s.io"]
    resources: ["clusterrolebindings", "clusterroles"]
    verbs: ["create", "VERB"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: promoter-writes-rbac}
subjects: [{kind: ServiceAccount, name: promoter, namespace: app}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: rbac-writer}
""".replace("VERB", verb),
        encoding="utf-8",
    )
    from permtrail.core import engine
    from permtrail.rules.context import AnalysisOptions

    rep = engine.scan(
        engine.ScanOptions(
            target=tmp_path,
            analysis=AnalysisOptions(include_system=False),
            timestamp="2026-01-01T00:00:00Z",
        )
    ).report
    e6 = [f for f in rep.findings if f.rule_id == "E6"]
    assert e6, "E6 must fire"
    assert e6[0].confidence is expected
    assert any("switches off" in d for d in e6[0].details) is (verb == "bind")
