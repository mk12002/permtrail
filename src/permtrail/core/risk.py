"""Path-aware risk scoring.

The core idea, and the reason Permtrail exists: **an isolated misconfiguration
ranks below an identical misconfiguration that is provably part of a chain.**
A privileged pod is a problem. A privileged pod whose ServiceAccount can create
pods cluster-wide is a *path*, and it outranks the first one every time.

Priority is a deterministic function of

1. terminal criticality - where the chain ends,
2. path length - a 2-hop chain is worse than a 5-hop chain,
3. the rule's base priority (its intrinsic seriousness),
4. confidence, which can only *lower* a promoted priority, never raise it.

Corroboration (several rules firing on the same resource) is a tie-breaker in
report ordering rather than an input to priority, so the truth table in
``tests/test_risk.py`` stays exactly predictable.

All arithmetic in :func:`posture_score` is integer arithmetic in tenths of a
point, so the score is bit-identical on every platform.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence

from permtrail.core.models import (
    FUTURE_SECRETS,
    Confidence,
    Finding,
    NodeRef,
    NodeType,
    Path,
    PathContext,
    Priority,
    Report,
    TerminalCriticality,
)

# --------------------------------------------------------------------------
# Base priorities - a rule's priority with no graph context at all.
# --------------------------------------------------------------------------

#: Rules that grant administrative power outright. No path is needed; the
#: manifest *is* the compromise.
DIRECT_ADMIN_RULES: frozenset[str] = frozenset({"H2", "H5"})

#: Rules about an attacker who needs no credential at all, so the length of the path
#: does not make it less urgent.
OUTSIDER_RULES: frozenset[str] = frozenset({"X2"})

#: Workload rules that describe hardening rather than a step in a chain. Being on
#: a path makes them one level more urgent, never a P0: a missing memory limit on
#: a pod two hops from cluster-admin is not a reason to stop a merge.
CONTEXT_ONLY_RULES: frozenset[str] = frozenset(
    {"P4", "P5", "P6", "P7", "P8", "N3", "H3"}
)

#: Escalation rules that become P0 when their grant is cluster-scoped, because
#: the subject can rewrite cluster RBAC itself, mint an arbitrary identity, or
#: intercept every request to the API server.
CLUSTER_SCOPED_P0_RULES: frozenset[str] = frozenset({"E5", "E6", "E7", "E11", "E12"})

BASE_PRIORITY: dict[str, Priority] = {
    # Escalation - a local escalation primitive is serious even when Permtrail
    # cannot prove a complete chain from the manifests it was given.
    "E1": Priority.P1,
    "E2": Priority.P1,
    "E3": Priority.P1,
    "E4": Priority.P1,
    "E5": Priority.P1,
    "E6": Priority.P1,
    "E7": Priority.P1,
    "E8": Priority.P1,
    "E9": Priority.P1,
    "E10": Priority.P1,
    "E11": Priority.P1,
    "E12": Priority.P1,
    "E13": Priority.P1,
    "E14": Priority.P1,
    "E15": Priority.P2,
    "E16": Priority.P2,
    # Boundary - X1 only fires on a complete path, so the path decides.
    "X1": Priority.P1,
    "C1": Priority.P1,
    "C2": Priority.P1,
    "X2": Priority.P1,
    # Pod security - serious misconfiguration, but not a chain on its own.
    "P1": Priority.P2,
    "P2": Priority.P2,
    "P3": Priority.P2,
    "P4": Priority.P3,
    "P5": Priority.P2,
    "P6": Priority.P3,
    "P7": Priority.P3,
    "P8": Priority.P3,
    # Isolation.
    "N1": Priority.P2,
    "N2": Priority.P2,
    "N3": Priority.P3,
    # Hygiene.
    "H1": Priority.P2,
    "H2": Priority.P0,
    "H3": Priority.P3,
    "H4": Priority.P3,
    "H5": Priority.P0,
    # Loader.
    "L1": Priority.P3,
    "L2": Priority.P3,
}

#: Path-length bands for a chain ending at a CRITICAL terminal.
CRITICAL_PATH_PRIORITY: tuple[tuple[int, Priority], ...] = (
    (2, Priority.P0),  # 1-2 hops: short chain to total compromise
    (4, Priority.P1),  # 3-4 hops: real chain, more conditions
)
CRITICAL_PATH_PRIORITY_LONG = Priority.P2  # 5+ hops within max-depth

#: Same, for a HIGH (namespace-scoped) terminal.
HIGH_PATH_PRIORITY: tuple[tuple[int, Priority], ...] = ((2, Priority.P1),)
HIGH_PATH_PRIORITY_LONG = Priority.P2

#: Cross-linkage (a workload finding whose ServiceAccount sits on a path) is
#: worth exactly one priority level and is capped here. It is corroborating
#: context, not proof that the workload itself is the chain.
CROSS_LINK_PROMOTION = 1
CROSS_LINK_CEILING = Priority.P1


def base_priority(rule_id: str) -> Priority:
    """Priority of a rule before any graph context is applied."""
    return BASE_PRIORITY.get(rule_id, Priority.P3)


def path_priority(length: int, criticality: TerminalCriticality) -> Priority:
    """Priority implied by standing ``length`` hops from a terminal."""
    bands = (
        CRITICAL_PATH_PRIORITY
        if criticality is TerminalCriticality.CRITICAL
        else HIGH_PATH_PRIORITY
    )
    fallback = (
        CRITICAL_PATH_PRIORITY_LONG
        if criticality is TerminalCriticality.CRITICAL
        else HIGH_PATH_PRIORITY_LONG
    )
    for max_len, priority in bands:
        if length <= max_len:
            return priority
    return fallback


def terminal_criticality(node: NodeRef) -> TerminalCriticality:
    """Arriving at cluster-admin, a node, cluster-wide secrets or a cloud account is CRITICAL.

    Secrets that only arrive when somebody writes them (a validating webhook) are HIGH.
    """
    if node.node_type in (NodeType.CLUSTER_ADMIN, NodeType.NODE, NodeType.CLOUD_ADMIN):
        return TerminalCriticality.CRITICAL
    if (
        node.node_type is NodeType.SECRET
        and node.namespace is None
        and node.name != FUTURE_SECRETS
    ):
        return TerminalCriticality.CRITICAL
    return TerminalCriticality.HIGH


def _worse(a: Priority, b: Priority) -> Priority:
    """The more urgent of two priorities (P0 is most urgent)."""
    return a if a.rank <= b.rank else b


def assess_finding(finding: Finding) -> Priority:
    """Compute the priority of a single finding from its own path context.

    Precedence, in order: direct-admin rules, then terminal criticality and path
    length, then the rule's base priority, then a confidence cap.
    """
    base = finding.base_priority or base_priority(finding.rule_id)

    ctx = finding.path_context

    # 1. Rules that hand over administrative power directly. These *are* the
    #    finding to act on, so they outrank everything, including the redundancy
    #    rule below.
    if finding.rule_id in DIRECT_ADMIN_RULES and finding.base_priority is None:
        return Priority.P0

    # 2. Redundancy: an escalation rule firing on a subject that *already holds*
    #    cluster-admin is arithmetically true and practically meaningless. Argo
    #    CD's application controller is bound to a `*`/`*`/`*` ClusterRole, so
    #    all fourteen escalation rules fire on it and every one of them buries
    #    the single finding that matters - the binding itself (H2).
    #
    #    This check must come *before* the cluster-scoped shortcut below, or the
    #    E5/E6/E7/E11/E12 findings take the P0 exit and escape demotion. Found by
    #    scanning argo-cd: nine P0s survived the first version of this rule.
    #
    #    Demote, never suppress: the finding stays in the report with an
    #    explanation, it just stops competing for attention.
    if ctx.already_admin and finding.rule_id.startswith("E"):
        return Priority.P3

    # 3. Cluster-scoped grants that permit rewriting cluster RBAC.
    #    A rule that set its own base priority has already judged its reach:
    #    impersonating one named user is not impersonating everyone.
    if (
        finding.rule_id in CLUSTER_SCOPED_P0_RULES
        and finding.cluster_scoped
        and finding.base_priority is None
        and finding.confidence is not Confidence.LOW
    ):
        return Priority.P0

    priority = base

    # 4. Graph context.
    if ctx.on_path and ctx.shortest_path_length is not None:
        criticality = ctx.terminal_criticality or TerminalCriticality.HIGH
        if ctx.cross_linked or finding.rule_id in CONTEXT_ONLY_RULES:
            # Cross-linkage: promote one level, capped. The workload is not
            # itself the escalation primitive; its ServiceAccount is.
            promoted = Priority.from_rank(base.rank - CROSS_LINK_PROMOTION)
            if promoted.rank < CROSS_LINK_CEILING.rank:
                promoted = CROSS_LINK_CEILING
            priority = _worse(base, promoted)
        elif finding.rule_id in OUTSIDER_RULES and criticality is TerminalCriticality.CRITICAL:
            priority = Priority.P0
        else:
            priority = _worse(base, path_priority(ctx.shortest_path_length, criticality))

    # 5. Confidence cap: a LOW-confidence finding never reaches P0, because P0
    #    means "stop the merge" and we are not certain enough to say that.
    if finding.confidence is Confidence.LOW and priority is Priority.P0:
        priority = Priority.P1

    return priority


# --------------------------------------------------------------------------
# Graph context construction
# --------------------------------------------------------------------------


def build_path_index(
    paths: Sequence[Path],
) -> dict[str, tuple[int, TerminalCriticality, str]]:
    """Map node id -> (shortest remaining hops to a terminal, criticality, label).

    "Remaining hops" is the honest measure for a finding sitting on a node
    mid-chain: it answers *how many steps from here to total compromise*.
    """
    index: dict[str, tuple[int, TerminalCriticality, str]] = {}
    for path in sorted(paths, key=lambda p: p.sort_key):
        criticality = terminal_criticality(path.terminal)
        label = path.terminal.label()
        nodes = path.nodes
        for position, node in enumerate(nodes):
            remaining = path.length - position
            if remaining <= 0:
                continue
            current = index.get(node.id)
            candidate = (remaining, criticality, label)
            if current is None:
                index[node.id] = candidate
                continue
            # Prefer the more critical terminal, then the shorter remainder.
            if (criticality.rank, remaining) < (current[1].rank, current[0]):
                index[node.id] = candidate
    return index


def attach_path_context(
    findings: Iterable[Finding],
    paths: Sequence[Path],
    sa_of_workload: dict[str, str] | None = None,
    admin_equivalent: set[str] | None = None,
) -> None:
    """Populate each finding's :class:`PathContext` in place.

    ``sa_of_workload`` maps a workload node id to its ServiceAccount node id.
    That mapping is what makes cross-linkage possible: a pod-security finding on
    a workload inherits path context from the identity the workload runs as.
    """
    index = build_path_index(paths)
    sa_of_workload = sa_of_workload or {}
    admin_equivalent = admin_equivalent or set()

    findings = list(findings)
    corroboration: dict[tuple[str, str, str], set[str]] = {}
    for f in findings:
        key = (f.resource_kind, f.resource_namespace or "", f.resource_name)
        corroboration.setdefault(key, set()).add(f.rule_id)

    for finding in findings:
        ctx = PathContext()
        node = finding.node
        if node is not None:
            direct = index.get(node.id)
            if direct is not None:
                ctx.on_path = True
                ctx.shortest_path_length = direct[0]
                ctx.terminal_criticality = direct[1]
                ctx.terminal_label = direct[2]
            else:
                sa_id = sa_of_workload.get(node.id)
                linked = index.get(sa_id) if sa_id else None
                if linked is not None:
                    ctx.on_path = True
                    ctx.cross_linked = True
                    ctx.shortest_path_length = linked[0]
                    ctx.terminal_criticality = linked[1]
                    ctx.terminal_label = linked[2]

        if node is not None and node.id in admin_equivalent:
            ctx.already_admin = True

        key = (finding.resource_kind, finding.resource_namespace or "", finding.resource_name)
        ctx.corroborating_rules = tuple(sorted(corroboration.get(key, set()) - {finding.rule_id}))
        finding.path_context = ctx
        finding.priority = assess_finding(finding)

        if ctx.already_admin and finding.rule_id.startswith("E"):
            finding.details = finding.details + (
                "Demoted: this subject is already bound to a role granting cluster-admin "
                "(see the H2 finding on the same subject), so this escalation grants it "
                "nothing it does not already hold. Fix the binding, not this rule.",
            )


# --------------------------------------------------------------------------
# Posture score
# --------------------------------------------------------------------------

#: Penalty in tenths of a point for one path to a CRITICAL terminal, by length.
_PATH_PENALTY_TENTHS: tuple[tuple[int, int], ...] = ((2, 300), (4, 180))
_PATH_PENALTY_TENTHS_LONG = 100

#: Confidence multiplier, in tenths (HIGH = 1.0x, MEDIUM = 0.7x, LOW = 0.4x).
_CONFIDENCE_MULTIPLIER: dict[Confidence, int] = {
    Confidence.HIGH: 10,
    Confidence.MEDIUM: 7,
    Confidence.LOW: 4,
}

#: Penalty in tenths per finding, by priority.
_FINDING_PENALTY_TENTHS: dict[Priority, int] = {
    Priority.P0: 100,
    Priority.P1: 50,
    Priority.P2: 20,
    Priority.P3: 5,
}

#: Paths beyond this many count at a quarter weight - a cluster with 40 routes
#: to admin is not four times worse than one with 10; it is already at zero.
_FULL_WEIGHT_PATHS = 5

POSTURE_FORMULA = (
    "score = round(100 / (1 + penalty/100)), where penalty is the sum of: "
    "per critical-terminal path, 30 points at 1-2 hops, 18 at 3-4, 10 at 5+, "
    "scaled by confidence (HIGH 1.0 / MEDIUM 0.7 / LOW 0.4) and halved when the "
    "terminal is less than the whole cluster; paths after the 5 highest-penalty ones count at "
    "25%. Plus per finding: P0 10, P1 5, P2 2, P3 0.5. "
    "The curve saturates rather than clamping, so a comprehensively compromised "
    "cluster scores in the low teens rather than flat zero - which keeps the score "
    "useful for tracking whether remediation is working."
)


def _path_penalty_tenths(path: Path) -> int:
    criticality = terminal_criticality(path.terminal)
    penalty = _PATH_PENALTY_TENTHS_LONG
    for max_len, tenths in _PATH_PENALTY_TENTHS:
        if path.length <= max_len:
            penalty = tenths
            break
    penalty = penalty * _CONFIDENCE_MULTIPLIER[path.confidence] // 10
    if criticality is TerminalCriticality.HIGH:
        penalty //= 2
    return penalty


def posture_score(findings: Sequence[Finding], paths: Sequence[Path]) -> int:
    """Cluster posture, 0-100. Transparent, integer-only, deterministic.

    The curve is hyperbolic, not linear. An earlier linear version subtracted
    penalties from 100 and clamped at zero; run over nine real Helm charts, six
    of them scored exactly 0, which made the number useless for comparing charts
    or for telling whether a fix had helped. Saturating preserves the ordering
    and keeps the whole range meaningful:

        penalty      0    50   100   200   400   800
        score      100    67    50    33    20    11

    All arithmetic is integer arithmetic in tenths of a point, so the result is
    bit-identical on every platform.
    """
    path_penalties = sorted((_path_penalty_tenths(p) for p in paths), reverse=True)
    total = 0
    for i, penalty in enumerate(path_penalties):
        total += penalty if i < _FULL_WEIGHT_PATHS else penalty * 25 // 100
    for finding in findings:
        total += _FINDING_PENALTY_TENTHS[finding.priority]

    # score = 100 / (1 + penalty/100), in integer arithmetic. `total` is in
    # tenths, so the denominator is (1000 + total) tenths.
    denominator = 1000 + total
    return max(0, min(100, (100 * 1000 + denominator // 2) // denominator))


def assess_report(
    report: Report,
    sa_of_workload: dict[str, str] | None = None,
    admin_equivalent: set[str] | None = None,
) -> Report:
    """Attach path context, assign priorities, score posture, sort. In place."""
    attach_path_context(report.findings, report.paths, sa_of_workload, admin_equivalent)
    report.posture_score = posture_score(report.findings, report.paths)
    report.posture_formula = POSTURE_FORMULA
    report.sort()
    return report
