"""E1-E14 (E15 and E16 are in delegation.py): the escalation rule set. This is the product.

Each rule reads Kubernetes permission semantics - what ``create pods`` *actually*
grants - and derives one or more graph edges from them. Every edge carries a
plain-language justification that appears verbatim in the report, because an
escalation path a human cannot follow step by step is a defect, not a finding.

Two semantics worth stating explicitly, because getting them wrong is how these
tools lose trust:

* A **``create`` rule narrowed by ``resourceNames`` grants nothing on its own**. An
  ordinary create request carries no object name when it is authorised, so no
  listed name can match it. The exception is server-side apply, which names the
  object and needs ``patch`` as well. Subresources such as ``pods/exec`` always
  carry a name. ``_create_is_usable`` applies this to every rule.
* Kubernetes' **privilege-escalation prevention** stops a subject granting
  permissions it does not already hold, unless it also holds ``escalate``. E6
  and E7 lower their confidence and say so in the justification when
  ``escalate`` is absent, rather than quietly asserting cluster-admin.

Permtrail reports these paths. It never walks them, and this module contains no
code that acts on a cluster.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, TypeVar

from permtrail.core.models import (
    ALL_SECRETS,
    FUTURE_SECRETS,
    Confidence,
    Edge,
    EdgeType,
    NodeRef,
    Priority,
    Severity,
)
from permtrail.parsers.rbac import (
    MASTERS_GROUP,
    SERVICE_ACCOUNT_USER_PREFIX,
    Grant,
    is_cluster_admin_role,
)
from permtrail.rules import catalog, remediation
from permtrail.rules.context import AnalysisContext

T = TypeVar("T")

RBAC_GROUP = "rbac.authorization.k8s.io"
APPS_GROUP = "apps"
BATCH_GROUP = "batch"
CORE_GROUP = ""

#: (verb, resource, apiGroup) triples that let a subject supply a podSpec.
POD_SPAWNING_COMBOS: tuple[tuple[str, str, str], ...] = (
    ("create", "pods", CORE_GROUP),
    ("create", "replicationcontrollers", CORE_GROUP),
    ("create", "deployments", APPS_GROUP),
    ("create", "statefulsets", APPS_GROUP),
    ("create", "daemonsets", APPS_GROUP),
    ("create", "replicasets", APPS_GROUP),
    ("create", "jobs", BATCH_GROUP),
    ("create", "cronjobs", BATCH_GROUP),
)

#: Triples that let a subject rewrite an existing workload's podSpec.
#: ``pods`` is included: patching a Pod cannot change its image, but it can
#: change the ephemeral containers and labels, and the controller resources are
#: where the real rewrite happens.
WORKLOAD_WRITE_COMBOS: tuple[tuple[str, str, str], ...] = tuple(
    (verb, resource, group)
    for verb in ("update", "patch")
    for _, resource, group in POD_SPAWNING_COMBOS
)

#: Workload kinds each controller resource produces, for E8 targeting.
RESOURCE_TO_KIND: dict[str, str] = {
    "pods": "Pod",
    "deployments": "Deployment",
    "statefulsets": "StatefulSet",
    "daemonsets": "DaemonSet",
    "replicasets": "ReplicaSet",
    "replicationcontrollers": "ReplicationController",
    "jobs": "Job",
    "cronjobs": "CronJob",
}

EXEC_COMBOS: tuple[tuple[str, str, str], ...] = (
    ("create", "pods/exec", CORE_GROUP),
    ("get", "pods/exec", CORE_GROUP),
    ("create", "pods/attach", CORE_GROUP),
    ("get", "pods/attach", CORE_GROUP),
    ("create", "pods/ephemeralcontainers", CORE_GROUP),
    ("update", "pods/ephemeralcontainers", CORE_GROUP),
    ("patch", "pods/ephemeralcontainers", CORE_GROUP),
)

SECRET_READ_COMBOS: tuple[tuple[str, str, str], ...] = (
    ("get", "secrets", CORE_GROUP),
    ("list", "secrets", CORE_GROUP),
    ("watch", "secrets", CORE_GROUP),
)

IMPERSONATE_COMBOS: tuple[tuple[str, str, str], ...] = (
    ("impersonate", "users", CORE_GROUP),
    ("impersonate", "groups", CORE_GROUP),
    ("impersonate", "serviceaccounts", CORE_GROUP),
)

WRITE_VERBS = ("create", "update", "patch")

BINDING_COMBOS: tuple[tuple[str, str, str], ...] = tuple(
    (verb, resource, RBAC_GROUP)
    for verb in WRITE_VERBS
    for resource in ("clusterrolebindings", "rolebindings")
) + (
    ("bind", "clusterroles", RBAC_GROUP),
    ("bind", "roles", RBAC_GROUP),
    ("escalate", "clusterroles", RBAC_GROUP),
    ("escalate", "roles", RBAC_GROUP),
)

ROLE_WRITE_COMBOS: tuple[tuple[str, str, str], ...] = tuple(
    (verb, resource, RBAC_GROUP)
    for verb in ("update", "patch")
    for resource in ("roles", "clusterroles")
)

TOKEN_COMBOS: tuple[tuple[str, str, str], ...] = (
    ("create", "serviceaccounts/token", CORE_GROUP),
)

CERTIFICATES_GROUP = "certificates.k8s.io"
ADMISSION_GROUP = "admissionregistration.k8s.io"

#: The kubelet API, reachable through the node proxy subresource.
NODE_PROXY_COMBOS: tuple[tuple[str, str, str], ...] = tuple(
    (verb, "nodes/proxy", CORE_GROUP) for verb in ("get", "create", "update", "patch", "*")
)

CSR_CREATE_COMBOS: tuple[tuple[str, str, str], ...] = (
    ("create", "certificatesigningrequests", CERTIFICATES_GROUP),
)
CSR_APPROVE_COMBOS: tuple[tuple[str, str, str], ...] = tuple(
    (verb, resource, CERTIFICATES_GROUP)
    for verb in ("update", "patch")
    for resource in ("certificatesigningrequests/approval", "certificatesigningrequests/status")
) + (("approve", "signers", CERTIFICATES_GROUP),)

WEBHOOK_COMBOS: tuple[tuple[str, str, str], ...] = tuple(
    (verb, resource, ADMISSION_GROUP)
    for verb in ("create", "update", "patch")
    for resource in (
        "mutatingwebhookconfigurations",
        "validatingwebhookconfigurations",
        "mutatingadmissionpolicies",
    )
)

CONFIGMAP_WRITE_COMBOS: tuple[tuple[str, str, str], ...] = tuple(
    (verb, "configmaps", CORE_GROUP) for verb in ("update", "patch")
)

#: ConfigMaps that managed Kubernetes providers use to map external identities
#: onto cluster users and groups.
PROVIDER_AUTH_CONFIGMAPS: frozenset[str] = frozenset(
    {"aws-auth", "gke-auth", "azure-auth", "oidc-auth", "user-authentication"}
)

#: The namespace those ConfigMaps live in.
PROVIDER_AUTH_NAMESPACE = "kube-system"

PV_CREATE_COMBOS: tuple[tuple[str, str, str], ...] = (
    ("create", "persistentvolumes", CORE_GROUP),
)


# --------------------------------------------------------------------------
# Shared helpers
# --------------------------------------------------------------------------


def _cap(ctx: AnalysisContext, items: list[T]) -> tuple[list[T], int]:
    """Drop surplus *dead-end* targets. The finding records the uncapped total.

    Every target that leads anywhere is kept however many there are. Cutting by
    position alone hid the one ServiceAccount that mattered whenever its name
    sorted after the first 25.
    """
    kept: list[T] = []
    room = ctx.options.fan_out_cap
    for item in items:
        target: Any = item[1] if isinstance(item, tuple) else item
        if target_matters(ctx, target):
            kept.append(item)
        elif room > 0:
            kept.append(item)
            room -= 1
    return kept, len(items)


def target_matters(ctx: AnalysisContext, target: Any) -> bool:
    # A Secret node is either a terminal or a link to a legacy token.
    if isinstance(target, NodeRef) and target.subkind != "ServiceAccount":
        return True
    return ctx.leads_somewhere(target)


def _create_is_usable(ctx: AnalysisContext, grant: Grant, resource: str, group: str) -> bool:
    """Can a ``create`` grant narrowed by ``resourceNames`` create anything?

    The API server compares the listed names with the name in the request, which
    is empty for a plain create. Server-side apply sends a patch that names the
    object, and is authorised for ``patch`` and ``create`` under that name.
    """
    if not grant.rule.is_narrowed or "/" in resource:
        return True
    names = set(grant.rule.resource_names)
    return any(
        other.namespace in (None, grant.namespace)
        and other.matches("patch", resource, group)
        and (not other.rule.is_narrowed or not names.isdisjoint(other.rule.resource_names))
        for other in ctx.rbac.grants_for(grant.subject)
    )


def _matched_combos(
    ctx: AnalysisContext,
    grant: Grant, combos: Sequence[tuple[str, str, str]]
) -> list[tuple[str, str, str]]:
    """Combos this grant permits *in its own scope*.

    Deliberately goes through :meth:`Grant.matches` rather than
    ``Grant.rule.matches``, so the namespaced-binding-cannot-reach-a-
    cluster-scoped-resource rule is enforced for every escalation rule at once.
    """
    return [
        (verb, resource, group)
        for verb, resource, group in combos
        if grant.matches(verb, resource, group)
        and (verb != "create" or _create_is_usable(ctx, grant, resource, group))
    ]


def _grants_matching(
    ctx: AnalysisContext, combos: Sequence[tuple[str, str, str]]
) -> list[tuple[Grant, list[tuple[str, str, str]]]]:
    """In-scope grants matching any combo, with the combos each one matched.

    Deterministically ordered: the graph must not depend on dict iteration.
    """
    results: list[tuple[Grant, list[tuple[str, str, str]]]] = []
    for grant in ctx.rbac.grants:
        if not ctx.grant_in_scope(grant):
            continue
        matched = _matched_combos(ctx, grant, combos)
        if matched:
            results.append((grant, matched))
    results.sort(
        key=lambda pair: (
            pair[0].subject.key,
            pair[0].namespace or "",
            pair[0].evidence.file,
            pair[0].evidence.line,
            pair[0].rule.line,
            pair[0].role_name,
        )
    )
    return results


def _describe_permission(matched: Sequence[tuple[str, str, str]]) -> str:
    """"create pods, create deployments.apps" - readable, deterministic."""
    parts = sorted({f"{verb} {resource}" + (f".{group}" if group else "") for verb, resource, group in matched})
    return ", ".join(parts)


def _bypass_verb_held(ctx: AnalysisContext, grant: Grant, verb: str, cluster: bool) -> bool:
    """Does this subject hold the verb that switches escalation prevention off?

    ``bind`` is what lifts the check for bindings, and ``escalate`` for roles;
    one does not stand in for the other. The API server authorises both in the
    namespace being written to, so a namespaced grant counts there - but only a
    cluster-wide one counts for a cluster-wide write. A grant narrowed to named
    roles counts only if one of those roles is itself cluster-admin.
    """
    for other in ctx.rbac.grants_for(grant.subject):
        if not _applies_to(other, grant, cluster):
            continue
        for resource in ("clusterroles",) if cluster else ("clusterroles", "roles"):
            if not other.rule.matches(verb, resource, RBAC_GROUP):
                continue
            if not other.rule.is_narrowed or _names_an_admin_role(ctx, other):
                return True
    return False


def _applies_to(other: Grant, grant: Grant, cluster: bool) -> bool:
    """Does ``other`` hold over the scope ``grant`` writes to?"""
    return other.cluster_wide or (not cluster and other.namespace == grant.namespace)


def _names_an_admin_role(ctx: AnalysisContext, grant: Grant) -> bool:
    for name in grant.rule.resource_names:
        role = ctx.rbac.role("ClusterRole", name, None)
        if role is not None and is_cluster_admin_role(role):
            return True
    return False


def _can_write(
    ctx: AnalysisContext,
    grant: Grant,
    resource: str,
    cluster: bool,
    verbs: Sequence[str] = WRITE_VERBS,
) -> bool:
    return any(
        _applies_to(other, grant, cluster)
        and other.rule.matches(verb, resource, RBAC_GROUP)
        and (verb != "create" or _create_is_usable(ctx, other, resource, RBAC_GROUP))
        for other in ctx.rbac.grants_for(grant.subject)
        for verb in verbs
    )


def _subject_holds_admin_equivalent(ctx: AnalysisContext, grant: Grant, cluster: bool) -> bool:
    """Does the subject already hold ``*``/``*``/``*`` over the scope it writes to?

    This is the one part of Kubernetes' privilege-escalation-prevention *delta*
    Permtrail can compute soundly: the API server permits a binding without the
    ``bind`` verb only when the subject already holds the permissions being
    granted, and for a binding that reaches cluster-admin those permissions are
    everything. So an admin-equivalent subject faces no prevention; any other
    subject does (unless permissions outside the manifests grant them). The
    general rule-by-rule delta against an arbitrary target role remains future
    work - see docs/ROADMAP.md - because getting it wrong would hide a finding.
    """
    for other in ctx.rbac.grants_for(grant.subject):
        rule = other.rule
        if (
            _applies_to(other, grant, cluster)
            and rule.has_wildcard_verb
            and rule.has_wildcard_resource
            and "*" in rule.api_groups
        ):
            return True
    return False


def _prevention_caveat(
    has_bypass: bool, holds_admin: bool, verb: str = "bind", operation: str = "binding"
) -> str:
    """The privilege-escalation-prevention note, stated as a *computed* result.

    Turns the old heuristic hedge ("confirm whether that check applies") into a
    definite statement for the two cases Permtrail can decide soundly, and an
    honest, scoped assumption for the third.
    """
    if has_bypass:
        return (
            f"The subject also holds the {verb} verb, which switches off Kubernetes' "
            "privilege-escalation prevention, so this is unconditional."
        )
    if holds_admin:
        return (
            "Permtrail computed that the subject already holds cluster-admin-equivalent "
            "permissions (a */*/* rule) in the scanned manifests, so privilege-escalation "
            f"prevention does not apply to this {operation} and it is unconditional."
        )
    return (
        "Permtrail computed that the subject does not already hold cluster-admin-equivalent "
        f"permissions and lacks the {verb} verb, so Kubernetes' privilege-escalation prevention "
        f"would refuse this {operation} - unless permissions outside the scanned manifests grant "
        "them. Confidence is therefore MEDIUM."
    )


def _fanout_note(kept: int, total: int, cap: int) -> tuple[str, ...]:
    if total <= cap:
        return ()
    return (
        f"Fan-out capped: {kept} of {total} reachable targets have graph edges. "
        "Only targets that lead nowhere are dropped, so no path is affected; the full count "
        "is reported here.",
    )


def _fix_hint(grant: Grant) -> tuple[str, ...]:
    """The concrete edit that removes this edge.

    Every escalation finding names the exact rule and the exact binding, so a
    reviewer can act on it without first reverse-engineering which of five
    ClusterRoles the permission came from.
    """
    if grant.role_builtin:
        return (
            f"To remove this edge: remove {grant.binding_kind} {grant.binding_name}, or point it "
            f"at a purpose-built role. {grant.role_name} is a role Kubernetes ships, so the "
            "binding is the thing to change, not the role. The rule that matters here is "
            f"`{grant.rule.describe()}`.",
        )
    hint = (
        f"To remove this edge: delete the rule `{grant.rule.describe()}` from "
        f"{grant.role_kind} {grant.role_name}, or remove {grant.binding_kind} "
        f"{grant.binding_name}. Check first whether other subjects rely on the same role.",
    )
    tips = remediation.suggest_narrowing(grant.rule)
    if not tips:
        return hint
    snippet = remediation.render_suggested_rule(grant.rule)
    suggestion = "Suggested least-privilege change (a starting point, not a drop-in): " + "; ".join(
        tips
    ) + "."
    if snippet:
        suggestion += f"\nSuggested narrowed rule:\n{snippet}"
    return hint + (suggestion,)


def _parse_sa_resource_name(value: str, default_namespace: str | None) -> tuple[str, str] | None:
    """``system:serviceaccount:ns:name`` or a bare name -> (namespace, name)."""
    if value.startswith(SERVICE_ACCOUNT_USER_PREFIX):
        parts = value.split(":")
        if len(parts) >= 4:
            return (parts[2], parts[3])
        return None
    if default_namespace is None:
        return None
    return (default_namespace, value)


# --------------------------------------------------------------------------
# Structural edges: what a workload *is*
# --------------------------------------------------------------------------


def derive_workload_identity_edges(ctx: AnalysisContext) -> None:
    """RUNS_AS and MOUNTS - the edges that make workloads part of the graph.

    A ``RUNS_AS`` edge is only emitted when the token is actually projected into
    the pod. With ``automountServiceAccountToken: false`` on the pod, or on the
    ServiceAccount and not overridden, the pod still *has* an identity but cannot
    authenticate with it, so treating that as an escalation step would invent a
    path. An explicit projected token volume puts the credential back.
    """
    for workload in ctx.workloads:
        if not ctx.options.in_scope(workload.namespace):
            continue
        workload_node = workload.to_node()
        ctx.graph.add_node(workload_node)
        sa_node = workload.service_account_node()

        if workload_node.id not in ctx.token_bearing:
            ctx.notes.append(
                f"{workload.kind} {workload.namespace}/{workload.name} has no ServiceAccount "
                "token mounted; no RUNS_AS edge derived."
            )
        else:
            ctx.add_edge(
                Edge(
                    source=workload_node,
                    target=sa_node,
                    edge_type=EdgeType.RUNS_AS,
                    justification=(
                        f"{workload.kind} {workload.namespace}/{workload.name} runs its pods as "
                        f"ServiceAccount {workload.namespace}/{workload.service_account_name}, and "
                        "projects that account's API token into every container at "
                        "/var/run/secrets/kubernetes.io/serviceaccount/token. Code executing in "
                        "this workload can therefore call the Kubernetes API as that account."
                    ),
                    confidence=Confidence.HIGH,
                    evidence=workload.evidence_for("serviceAccountName"),
                    rule_id="E8" if workload.service_account_explicit else "H3",
                )
            )

        for volume in workload.secret_volumes():
            ctx.add_edge(
                Edge(
                    source=workload_node,
                    target=NodeRef.secret(volume.secret_name or "", workload.namespace),
                    edge_type=EdgeType.MOUNTS,
                    justification=(
                        f"{workload.kind} {workload.namespace}/{workload.name} mounts Secret "
                        f"{workload.namespace}/{volume.secret_name} as volume {volume.name}, so its "
                        "contents are readable by any process in the pod."
                    ),
                    confidence=Confidence.HIGH,
                    evidence=volume.evidence,
                    rule_id="E4",
                )
            )

        for container in workload.containers:
            for secret_name in container.secret_refs:
                ctx.add_edge(
                    Edge(
                        source=workload_node,
                        target=NodeRef.secret(secret_name, workload.namespace),
                        edge_type=EdgeType.MOUNTS,
                        justification=(
                            f"Container {container.name} of {workload.kind} "
                            f"{workload.namespace}/{workload.name} reads Secret "
                            f"{workload.namespace}/{secret_name} into its environment, so the value "
                            "is present in the process environment of every process it starts."
                        ),
                        confidence=Confidence.HIGH,
                        evidence=container.evidence,
                        rule_id="E4",
                    )
                )


def derive_binding_provenance_edges(ctx: AnalysisContext) -> None:
    """BINDS_TO and GRANTS: not traversed, but they show where power came from."""
    seen: set[tuple[str, str, str]] = set()
    for grant in ctx.rbac.grants:
        if not ctx.grant_in_scope(grant):
            continue
        key = (grant.subject.key[0] + grant.subject.key[2], grant.role_kind, grant.role_name)
        if key in seen:
            continue
        seen.add(key)
        role_node = NodeRef.role(
            grant.role_name,
            None if grant.role_kind == "ClusterRole" else grant.namespace,
            grant.role_kind == "ClusterRole",
        )
        ctx.add_edge(
            Edge(
                source=grant.subject.to_node(),
                target=role_node,
                edge_type=EdgeType.BINDS_TO,
                justification=(
                    f"{grant.subject.label()} is bound to {grant.role_kind} {grant.role_name} by "
                    f"{grant.binding_kind} {grant.binding_name}, which applies "
                    f"{grant.scope_label()}."
                ),
                confidence=Confidence.HIGH,
                evidence=grant.evidence,
                rule_id="",
            )
        )


def derive_admin_equivalence(ctx: AnalysisContext) -> None:
    """A subject holding ``*`` on ``*`` cluster-wide *is* cluster-admin.

    Emitted as an edge (rule H2) so that such a subject has a one-hop path to
    the CLUSTER_ADMIN terminal, exactly as the risk truth table expects.
    """
    admin_node = NodeRef.cluster_admin()
    seen: set[str] = set()
    for grant in ctx.rbac.grants:
        if not ctx.grant_in_scope(grant):
            continue
        if not grant.cluster_wide:
            continue
        rule = grant.rule
        is_admin_rule = (
            rule.has_wildcard_verb and rule.has_wildcard_resource and "*" in rule.api_groups
        )
        if not (is_admin_rule or grant.role_name == "cluster-admin"):
            continue
        subject_node = grant.subject.to_node()
        if subject_node.id in seen:
            continue
        seen.add(subject_node.id)
        ctx.add_edge(
            Edge(
                source=subject_node,
                target=admin_node,
                edge_type=EdgeType.CAN_ESCALATE,
                justification=(
                    f"{grant.subject.label()} is bound cluster-wide to {grant.role_kind} "
                    f"{grant.role_name} by {grant.binding_kind} {grant.binding_name}, which grants "
                    "every verb on every resource in every apiGroup. The subject already holds "
                    "full cluster administrative rights; no escalation is required."
                ),
                confidence=Confidence.HIGH,
                evidence=grant.evidence,
                rule_id="H2",
            )
        )


# --------------------------------------------------------------------------
# E1 - pod creation permits ServiceAccount takeover
# --------------------------------------------------------------------------


def e1_pod_creation(ctx: AnalysisContext) -> None:
    spec = catalog.rule("E1")
    for grant, matched in _grants_matching(ctx, POD_SPAWNING_COMBOS):
        subject_node = grant.subject.to_node()
        permission = _describe_permission(matched)
        targets: list[tuple[str, NodeRef]] = []
        for namespace in ctx.scoped_namespaces(grant):
            for sa_node in ctx.service_accounts_in(namespace):
                if sa_node.id == subject_node.id:
                    continue
                targets.append((namespace, sa_node))
        _add_secret_mount_edges(ctx, grant, permission)
        if not targets and not grant.cluster_wide:
            continue

        kept, total = _cap(ctx, targets)
        for namespace, sa_node in kept:
            ctx.add_edge(
                Edge(
                    source=subject_node,
                    target=sa_node,
                    edge_type=EdgeType.CAN_CREATE,
                    justification=(
                        f"{grant.subject.label()} can {permission} in namespace {namespace}, "
                        f"granted by {grant.provenance()}. A pod specification may name any "
                        f"ServiceAccount in its own namespace, so the subject can schedule a pod "
                        f"that runs as {sa_node.label()} and use that account's projected API "
                        "token - inheriting every permission it holds."
                    ),
                    confidence=Confidence.HIGH,
                    evidence=grant.evidence,
                    rule_id="E1",
                )
            )

        narrowed_note: tuple[str, ...] = ()
        if grant.rule.is_narrowed:
            narrowed_note = (
                "This rule sets resourceNames, which blocks an ordinary create request. The "
                "subject can also patch these names, and server-side apply creates an object "
                "that way, with any ServiceAccount in its specification.",
            )

        ctx.add_finding(
            spec.finding(
                resource_kind=grant.subject.kind,
                resource_name=grant.subject.name,
                resource_namespace=grant.subject.namespace,
                evidence=grant.evidence,
                description=(
                    f"{grant.subject.label()} can {permission} {grant.scope_label()} via "
                    f"{grant.provenance()}. That permission allows running a pod as any of "
                    f"{total} ServiceAccount(s) in scope, inheriting their permissions, and "
                    "mounting any Secret in the same namespace."
                ),
                node=subject_node,
                cluster_scoped=grant.cluster_wide,
                details=(
                    (f"Grant: {grant.rule.describe()}", *_fix_hint(grant))
                    + narrowed_note
                    + _fanout_note(len(kept), total, ctx.options.fan_out_cap)
                    + (
                        "Reachable ServiceAccounts (first 5): "
                        + (", ".join(n.label() for _, n in targets[:5]) or "none in the input"),
                    )
                ),
            )
        )


def _add_secret_mount_edges(ctx: AnalysisContext, grant: Grant, permission: str) -> None:
    """A pod may mount any Secret in its namespace, so creating one reads them all.

    Unlike node breach this survives an enforced ``restricted`` pod-security
    policy: a Secret volume is allowed at every level.
    """
    targets = (
        [NodeRef.secret(ALL_SECRETS, None)]
        if grant.cluster_wide
        else [NodeRef.secret(ALL_SECRETS, ns) for ns in ctx.scoped_namespaces(grant)]
    )
    for target in targets:
        scope_text = (
            "in every namespace" if target.namespace is None else f"in namespace {target.namespace}"
        )
        ctx.add_edge(
            Edge(
                source=grant.subject.to_node(),
                target=target,
                edge_type=EdgeType.CAN_READ_SECRET,
                justification=(
                    f"{grant.subject.label()} can {permission} {scope_text}, granted by "
                    f"{grant.provenance()}. A pod may mount any Secret in its own namespace as a "
                    "volume, so a pod the subject creates can read every Secret "
                    f"{scope_text} without the subject holding any permission on Secrets."
                ),
                confidence=Confidence.HIGH,
                evidence=grant.evidence,
                rule_id="E1",
            )
        )


# --------------------------------------------------------------------------
# E2 - pod creation permits node breach
# --------------------------------------------------------------------------


def e2_node_breach(ctx: AnalysisContext) -> None:
    spec = catalog.rule("E2")
    node_target = NodeRef.node_host()
    for grant, matched in _grants_matching(ctx, POD_SPAWNING_COMBOS):
        namespaces = ctx.scoped_namespaces(grant)
        unenforced = [ns for ns in namespaces if not ctx.admission.enforces(ns)]
        if not unenforced and not (grant.cluster_wide and not namespaces):
            continue
        subject_node = grant.subject.to_node()
        permission = _describe_permission(matched)
        scope_text = (
            "cluster-wide"
            if grant.cluster_wide
            else f"in namespace {grant.namespace}"
        )
        absence = ctx.admission.absence_note(unenforced)
        ctx.add_edge(
            Edge(
                source=subject_node,
                target=node_target,
                edge_type=EdgeType.CAN_CREATE,
                justification=(
                    f"{grant.subject.label()} can {permission} {scope_text}, granted by "
                    f"{grant.provenance()}. {absence.capitalize()}, so nothing in "
                    "the scanned input prevents that pod from being privileged, sharing the host "
                    "PID namespace, or mounting a host path. Such a pod can read and write the "
                    "node filesystem, which holds the kubelet credentials and the projected "
                    "tokens of every other pod on that node. This edge assumes no admission "
                    "controller outside the scanned manifests blocks it."
                ),
                confidence=Confidence.MEDIUM,
                evidence=grant.evidence,
                rule_id="E2",
            )
        )
        ctx.add_finding(
            spec.finding(
                resource_kind=grant.subject.kind,
                resource_name=grant.subject.name,
                resource_namespace=grant.subject.namespace,
                evidence=grant.evidence,
                description=(
                    f"{grant.subject.label()} can {permission} {grant.scope_label()} via "
                    f"{grant.provenance()}, and {absence}."
                ),
                node=subject_node,
                cluster_scoped=grant.cluster_wide,
                details=(
                    f"Grant: {grant.rule.describe()}",
                    f"Assumption: {absence}.",
                    "Confidence is MEDIUM because an enforcing pod-security admission policy "
                    "may exist in the cluster without appearing in the scanned manifests.",
                    *_fix_hint(grant),
                ),
            )
        )


# --------------------------------------------------------------------------
# E3 - exec/attach inherits the target pod's identity
# --------------------------------------------------------------------------


def e3_exec(ctx: AnalysisContext) -> None:
    spec = catalog.rule("E3")
    for grant, matched in _grants_matching(ctx, EXEC_COMBOS):
        subject_node = grant.subject.to_node()
        permission = _describe_permission(matched)
        namespaces = ctx.scoped_namespaces(grant)

        workload_targets = []
        for namespace in namespaces:
            for workload in ctx.workloads_in(namespace):
                if grant.rule.is_narrowed and not _name_allowed(
                    workload.name, grant.rule.resource_names
                ):
                    continue
                workload_targets.append(workload)

        if workload_targets:
            kept, total = _cap(ctx, workload_targets)
            for workload in kept:
                ctx.add_edge(
                    Edge(
                        source=subject_node,
                        target=workload.to_node(),
                        edge_type=EdgeType.CAN_EXEC,
                        justification=(
                            f"{grant.subject.label()} can {permission} in namespace "
                            f"{workload.namespace}, granted by {grant.provenance()}. Executing a "
                            f"process inside {workload.kind} {workload.namespace}/{workload.name} "
                            "gives that process the pod's mounted ServiceAccount token and every "
                            "secret the pod mounts, transferring the pod's identity to the subject."
                        ),
                        confidence=Confidence.HIGH,
                        evidence=grant.evidence,
                        rule_id="E3",
                    )
                )
            detail_targets = (
                "Reachable workloads (first 5): "
                + ", ".join(f"{w.kind} {w.namespace}/{w.name}" for w in workload_targets[:5]),
            ) + _fanout_note(len(kept), total, ctx.options.fan_out_cap)
        else:
            # No workloads visible in the input: the permission is still real,
            # but Permtrail cannot name what it reaches. Say so, and drop confidence.
            total = 0
            fallback_targets = [
                (ns, sa) for ns in namespaces for sa in ctx.service_accounts_in(ns)
                if sa.id != subject_node.id
            ]
            kept_fallback, fallback_total = _cap(ctx, fallback_targets)
            for namespace, sa_node in kept_fallback:
                ctx.add_edge(
                    Edge(
                        source=subject_node,
                        target=sa_node,
                        edge_type=EdgeType.CAN_EXEC,
                        justification=(
                            f"{grant.subject.label()} can {permission} in namespace {namespace}, "
                            f"granted by {grant.provenance()}. No workload in that namespace is "
                            f"present in the scanned manifests, so Permtrail cannot name the pod; if "
                            f"any pod there runs as {sa_node.label()}, exec into it transfers that "
                            "account's identity to the subject."
                        ),
                        confidence=Confidence.MEDIUM,
                        evidence=grant.evidence,
                        rule_id="E3",
                    )
                )
            detail_targets = (
                "No workloads for this namespace are present in the scanned manifests; edges "
                f"were derived against {fallback_total} ServiceAccount(s) at MEDIUM confidence.",
            )

        ctx.add_finding(
            spec.finding(
                resource_kind=grant.subject.kind,
                resource_name=grant.subject.name,
                resource_namespace=grant.subject.namespace,
                evidence=grant.evidence,
                description=(
                    f"{grant.subject.label()} can {permission} {grant.scope_label()} via "
                    f"{grant.provenance()}, inheriting the identity of any pod it execs into."
                ),
                node=subject_node,
                cluster_scoped=grant.cluster_wide,
                details=(f"Grant: {grant.rule.describe()}", *_fix_hint(grant)) + detail_targets,
            )
        )


def _name_allowed(name: str, resource_names: Sequence[str]) -> bool:
    """Honour ``resourceNames``, allowing for generated pod-name suffixes."""
    return any(name == allowed or name.startswith(allowed + "-") for allowed in resource_names)


# --------------------------------------------------------------------------
# E4 - secret read permits credential and token takeover
# --------------------------------------------------------------------------


def e4_secret_read(ctx: AnalysisContext) -> None:
    spec = catalog.rule("E4")
    for grant, matched in _grants_matching(ctx, SECRET_READ_COMBOS):
        subject_node = grant.subject.to_node()
        permission = _describe_permission(matched)
        targets = _secret_targets(ctx, grant)
        if not targets:
            continue
        kept, total = _cap(ctx, targets)
        for target in kept:
            scope_text = (
                "in every namespace in the cluster"
                if target.namespace is None
                else f"in namespace {target.namespace}"
            )
            what = (
                "every Secret"
                if target.name == ALL_SECRETS
                else f"Secret {target.name}"
            )
            ctx.add_edge(
                Edge(
                    source=subject_node,
                    target=target,
                    edge_type=EdgeType.CAN_READ_SECRET,
                    justification=(
                        f"{grant.subject.label()} can {permission} {scope_text}, granted by "
                        f"{grant.provenance()}. Reading {what} {scope_text} yields its decoded "
                        "contents - including any ServiceAccount token, database credential or "
                        "signing key stored there."
                    ),
                    confidence=Confidence.HIGH,
                    evidence=grant.evidence,
                    rule_id="E4",
                )
            )

        severity = Severity.HIGH
        if grant.cluster_wide and not grant.rule.is_narrowed:
            severity = Severity.CRITICAL

        ctx.add_finding(
            spec.finding(
                resource_kind=grant.subject.kind,
                resource_name=grant.subject.name,
                resource_namespace=grant.subject.namespace,
                evidence=grant.evidence,
                severity=severity,
                description=(
                    f"{grant.subject.label()} can {permission} {grant.scope_label()} via "
                    f"{grant.provenance()}."
                    + (
                        " The rule is narrowed by resourceNames, which genuinely limits it."
                        if grant.rule.is_narrowed
                        else " The rule is not narrowed, so it covers every Secret in scope."
                    )
                ),
                node=subject_node,
                cluster_scoped=grant.cluster_wide,
                details=(f"Grant: {grant.rule.describe()}", *_fix_hint(grant))
                + _fanout_note(len(kept), total, ctx.options.fan_out_cap),
            )
        )

    _link_token_secrets_to_accounts(ctx)


def _secret_targets(ctx: AnalysisContext, grant: Grant) -> list[NodeRef]:
    """Secret nodes a grant reaches.

    An un-narrowed cluster-wide read reaches the synthetic *cluster-wide secrets*
    node, which is a critical terminal. A narrowed rule reaches only the named
    Secrets in each namespace, which are ordinary intermediate nodes - narrow
    rules must not produce critical terminals.
    """
    if not grant.rule.is_narrowed:
        if grant.cluster_wide:
            return [NodeRef.secret(ALL_SECRETS, None)]
        return [NodeRef.secret(ALL_SECRETS, ns) for ns in ctx.scoped_namespaces(grant)]
    namespaces = ctx.scoped_namespaces(grant)
    return [
        NodeRef.secret(name, ns) for ns in namespaces for name in sorted(grant.rule.resource_names)
    ]


def _link_token_secrets_to_accounts(ctx: AnalysisContext) -> None:
    """A ServiceAccount-token Secret *is* its ServiceAccount, if you can read it."""
    for (namespace, secret_name), sa_name in sorted(ctx.rbac.sa_token_secrets.items()):
        if not ctx.options.in_scope(namespace):
            continue
        sa_node = NodeRef.service_account(sa_name, namespace)
        justification = (
            f"Secret {namespace}/{secret_name} is of type kubernetes.io/service-account-token and "
            f"holds the API token for ServiceAccount {namespace}/{sa_name}. Reading it is "
            "equivalent to authenticating as that account."
        )
        evidence = ctx.rbac.service_accounts.get((namespace, sa_name))
        for source in (
            NodeRef.secret(secret_name, namespace),
            NodeRef.secret(ALL_SECRETS, namespace),
        ):
            ctx.add_edge(
                Edge(
                    source=source,
                    target=sa_node,
                    edge_type=EdgeType.CAN_IMPERSONATE,
                    justification=justification,
                    confidence=Confidence.HIGH,
                    evidence=evidence.evidence
                    if evidence
                    else ctx.rbac.service_accounts[(namespace, "default")].evidence,
                    rule_id="E4",
                )
            )


# --------------------------------------------------------------------------
# E5 - impersonation
# --------------------------------------------------------------------------


def e5_impersonate(ctx: AnalysisContext) -> None:
    spec = catalog.rule("E5")
    admin_node = NodeRef.cluster_admin()
    for grant, matched in _grants_matching(ctx, IMPERSONATE_COMBOS):
        subject_node = grant.subject.to_node()
        rule = grant.rule
        matched_resources = {resource for _, resource, _ in matched}
        wildcard_identity = ("users" in matched_resources or "groups" in matched_resources) and (
            not rule.is_narrowed
        )

        if wildcard_identity:
            ctx.add_edge(
                Edge(
                    source=subject_node,
                    target=admin_node,
                    edge_type=EdgeType.CAN_IMPERSONATE,
                    justification=(
                        f"{grant.subject.label()} can impersonate any user or group "
                        f"{grant.scope_label()}, granted by {grant.provenance()}. That includes "
                        "the system:masters group, whose members bypass RBAC entirely, so the "
                        "subject can act with full cluster administrative rights."
                    ),
                    confidence=Confidence.HIGH,
                    evidence=grant.evidence,
                    rule_id="E5",
                )
            )
        elif "serviceaccounts" in matched_resources and not rule.is_narrowed:
            targets = [
                (ns, sa)
                for ns in ctx.scoped_namespaces(grant)
                for sa in ctx.service_accounts_in(ns)
                if sa.id != subject_node.id
            ]
            kept, _total = _cap(ctx, targets)
            for namespace, sa_node in kept:
                ctx.add_edge(
                    Edge(
                        source=subject_node,
                        target=sa_node,
                        edge_type=EdgeType.CAN_IMPERSONATE,
                        justification=(
                            f"{grant.subject.label()} can impersonate any ServiceAccount in "
                            f"namespace {namespace}, granted by {grant.provenance()}. Every API "
                            f"request it makes can be attributed to {sa_node.label()} and carries "
                            "that account's permissions."
                        ),
                        confidence=Confidence.HIGH,
                        evidence=grant.evidence,
                        rule_id="E5",
                    )
                )
        else:
            for name in sorted(rule.resource_names):
                for target in _impersonation_targets(ctx, name, matched_resources, grant):
                    ctx.add_edge(
                        Edge(
                            source=subject_node,
                            target=target,
                            edge_type=EdgeType.CAN_IMPERSONATE,
                            justification=(
                                f"{grant.subject.label()} can impersonate {name} "
                                f"{grant.scope_label()}, granted by {grant.provenance()}. Requests it "
                                "makes carry that identity's permissions."
                            ),
                            confidence=Confidence.HIGH,
                            evidence=grant.evidence,
                            rule_id="E5",
                        )
                    )

        ctx.add_finding(
            spec.finding(
                resource_kind=grant.subject.kind,
                resource_name=grant.subject.name,
                resource_namespace=grant.subject.namespace,
                evidence=grant.evidence,
                severity=Severity.CRITICAL if wildcard_identity else Severity.HIGH,
                base_priority=None if wildcard_identity else Priority.P1,
                description=(
                    f"{grant.subject.label()} holds the impersonate verb on "
                    f"{', '.join(sorted(matched_resources))} {grant.scope_label()} via "
                    f"{grant.provenance()}."
                    + (
                        " It is not narrowed by resourceNames, so any identity may be assumed."
                        if not rule.is_narrowed
                        else f" It is narrowed to: {', '.join(sorted(rule.resource_names))}."
                    )
                ),
                node=subject_node,
                cluster_scoped=grant.cluster_wide,
                details=(f"Grant: {rule.describe()}", *_fix_hint(grant)),
            )
        )


def _impersonation_targets(
    ctx: AnalysisContext, name: str, matched_resources: set[str], grant: Grant
) -> list[NodeRef]:
    """Who one ``resourceNames`` entry lets the subject become.

    A rule may list users, groups and serviceaccounts together, and then the same
    name applies to each kind separately.
    """
    if name.startswith(SERVICE_ACCOUNT_USER_PREFIX):
        parsed = _parse_sa_resource_name(name, None)
        return [NodeRef.service_account(parsed[1], parsed[0])] if parsed else []
    targets: list[NodeRef] = []
    if "users" in matched_resources:
        targets.append(NodeRef.user(name))
    if "groups" in matched_resources:
        targets.append(
            NodeRef.cluster_admin() if name == MASTERS_GROUP else NodeRef.group(name)
        )
    if "serviceaccounts" in matched_resources:
        targets += [
            node
            for namespace in ctx.scoped_namespaces(grant)
            for node in ctx.service_accounts_in(namespace)
            if node.name == name
        ]
    return targets


# --------------------------------------------------------------------------
# E6 - binding creation / bind / escalate
# --------------------------------------------------------------------------


def e6_binding_creation(ctx: AnalysisContext) -> None:
    spec = catalog.rule("E6")
    admin_node = NodeRef.cluster_admin()
    for grant, matched in _grants_matching(ctx, BINDING_COMBOS):
        subject_node = grant.subject.to_node()
        matched_resources = {resource for _, resource, _ in matched}
        matched_verbs = {verb for verb, _, _ in matched}
        writes_cluster = "clusterrolebindings" in matched_resources
        if writes_cluster or "rolebindings" in matched_resources:
            cluster_reach = writes_cluster
            has_bind = _bypass_verb_held(ctx, grant, "bind", cluster_reach)
            holds_admin = _subject_holds_admin_equivalent(ctx, grant, cluster_reach)
            confidence = Confidence.HIGH if (has_bind or holds_admin) else Confidence.MEDIUM
            caveat = _prevention_caveat(has_bind, holds_admin)
            reaches_anything = True
        else:
            cluster_reach, possible, caveat = _bypass_verb_alone(ctx, grant, matched_verbs)
            reaches_anything = possible is not None
            confidence = possible or Confidence.LOW

        if cluster_reach:
            ctx.add_edge(
                Edge(
                    source=subject_node,
                    target=admin_node,
                    edge_type=EdgeType.CAN_BIND,
                    justification=(
                        f"{grant.subject.label()} can {_describe_permission(matched)} "
                        f"{grant.scope_label()}, granted by {grant.provenance()}. A "
                        "ClusterRoleBinding may reference any ClusterRole, including cluster-admin, "
                        f"so the subject can grant itself the whole cluster. {caveat}"
                    ),
                    confidence=confidence,
                    evidence=grant.evidence,
                    rule_id="E6",
                )
            )
        elif reaches_anything:
            targets = [
                (ns, sa)
                for ns in ctx.scoped_namespaces(grant)
                for sa in ctx.service_accounts_in(ns)
                if sa.id != subject_node.id
            ]
            kept, _total = _cap(ctx, targets)
            for namespace, sa_node in kept:
                ctx.add_edge(
                    Edge(
                        source=subject_node,
                        target=sa_node,
                        edge_type=EdgeType.CAN_BIND,
                        justification=(
                            f"{grant.subject.label()} can {_describe_permission(matched)} in "
                            f"namespace {namespace}, granted by {grant.provenance()}. A RoleBinding "
                            "may reference any ClusterRole, so the subject can grant itself pod "
                            f"creation in {namespace} and then run a pod as {sa_node.label()}. "
                            f"{caveat}"
                        ),
                        confidence=confidence,
                        evidence=grant.evidence,
                        rule_id="E6",
                    )
                )

        ctx.add_finding(
            spec.finding(
                resource_kind=grant.subject.kind,
                resource_name=grant.subject.name,
                resource_namespace=grant.subject.namespace,
                evidence=grant.evidence,
                confidence=confidence,
                severity=None if reaches_anything else Severity.MEDIUM,
                base_priority=None if reaches_anything else Priority.P3,
                description=(
                    f"{grant.subject.label()} holds {', '.join(sorted(matched_verbs))} on "
                    f"{', '.join(sorted(matched_resources))} {grant.scope_label()} via "
                    f"{grant.provenance()}."
                ),
                node=subject_node,
                cluster_scoped=cluster_reach,
                details=(f"Grant: {grant.rule.describe()}", caveat, *_fix_hint(grant)),
            )
        )


def _bypass_verb_alone(
    ctx: AnalysisContext, grant: Grant, verbs: set[str]
) -> tuple[bool, Confidence | None, str]:
    """A rule holding only ``bind`` or ``escalate``: (cluster reach, confidence, why).

    Those verbs lift a check on a *write*. Without the write they do nothing, so
    it has to be found on the same subject. Confidence None means no edge at all.

    ``escalate`` needs an update, not a create: it lets the subject rewrite a role
    it is already bound to. A brand new role would still have to be bound, and
    that check is lifted by ``bind``.
    """
    if grant.rule.is_narrowed and not _names_an_admin_role(ctx, grant):
        return (
            False,
            None,
            f"The rule is narrowed by resourceNames to "
            f"{', '.join(sorted(grant.rule.resource_names))}, none of which Permtrail can see to "
            "be cluster-admin-equivalent, so no path is derived.",
        )
    for verb, resource, cluster, writes in (
        ("bind", "clusterrolebindings", True, WRITE_VERBS),
        ("escalate", "clusterroles", True, ("update", "patch")),
        ("bind", "rolebindings", False, WRITE_VERBS),
        ("escalate", "roles", False, ("update", "patch")),
    ):
        if verb not in verbs or (cluster and not grant.cluster_wide):
            continue
        if _can_write(ctx, grant, resource, cluster, writes):
            return (
                cluster,
                Confidence.HIGH,
                f"The subject can also write {resource}, so it holds both halves: the write, and "
                f"the {verb} verb that switches off Kubernetes' privilege-escalation prevention "
                "for it.",
            )
    return (
        False,
        None,
        "Permtrail found no matching write permission on bindings or roles for this subject. "
        "These verbs do nothing without one, so no path is derived and confidence is LOW.",
    )


# --------------------------------------------------------------------------
# E7 - role modification
# --------------------------------------------------------------------------


def e7_role_modification(ctx: AnalysisContext) -> None:
    spec = catalog.rule("E7")
    admin_node = NodeRef.cluster_admin()
    for grant, matched in _grants_matching(ctx, ROLE_WRITE_COMBOS):
        subject_node = grant.subject.to_node()
        matched_resources = {resource for _, resource, _ in matched}
        cluster_reach = "clusterroles" in matched_resources
        has_escalate = _bypass_verb_held(ctx, grant, "escalate", cluster_reach)
        holds_admin = _subject_holds_admin_equivalent(ctx, grant, cluster_reach)
        confidence = Confidence.HIGH if (has_escalate or holds_admin) else Confidence.MEDIUM
        caveat = _prevention_caveat(
            has_escalate, holds_admin, verb="escalate", operation="role write"
        )

        if cluster_reach:
            ctx.add_edge(
                Edge(
                    source=subject_node,
                    target=admin_node,
                    edge_type=EdgeType.CAN_ESCALATE,
                    justification=(
                        f"{grant.subject.label()} can {_describe_permission(matched)} "
                        f"{grant.scope_label()}, granted by {grant.provenance()}. Rewriting a "
                        "ClusterRole it is already bound to lets the subject give itself any "
                        f"permission in the cluster. {caveat}"
                    ),
                    confidence=confidence,
                    evidence=grant.evidence,
                    rule_id="E7",
                )
            )
        else:
            targets = [
                (ns, sa)
                for ns in ctx.scoped_namespaces(grant)
                for sa in ctx.service_accounts_in(ns)
                if sa.id != subject_node.id
            ]
            kept, _total = _cap(ctx, targets)
            for namespace, sa_node in kept:
                ctx.add_edge(
                    Edge(
                        source=subject_node,
                        target=sa_node,
                        edge_type=EdgeType.CAN_ESCALATE,
                        justification=(
                            f"{grant.subject.label()} can {_describe_permission(matched)} in "
                            f"namespace {namespace}, granted by {grant.provenance()}. Rewriting a "
                            "Role bound to itself gives the subject any namespaced permission "
                            f"there - including pod creation, and so the identity of "
                            f"{sa_node.label()}. {caveat}"
                        ),
                        confidence=confidence,
                        evidence=grant.evidence,
                        rule_id="E7",
                    )
                )

        ctx.add_finding(
            spec.finding(
                resource_kind=grant.subject.kind,
                resource_name=grant.subject.name,
                resource_namespace=grant.subject.namespace,
                evidence=grant.evidence,
                confidence=confidence,
                description=(
                    f"{grant.subject.label()} can write "
                    f"{', '.join(sorted(matched_resources))} {grant.scope_label()} via "
                    f"{grant.provenance()}, which permits rewriting its own permissions."
                ),
                node=subject_node,
                cluster_scoped=cluster_reach,
                details=(f"Grant: {grant.rule.describe()}", caveat, *_fix_hint(grant)),
            )
        )


# --------------------------------------------------------------------------
# E8 - workload controller write
# --------------------------------------------------------------------------


def e8_workload_write(ctx: AnalysisContext) -> None:
    spec = catalog.rule("E8")
    for grant, matched in _grants_matching(ctx, WORKLOAD_WRITE_COMBOS):
        subject_node = grant.subject.to_node()
        kinds = {RESOURCE_TO_KIND[resource] for _, resource, _ in matched if resource in RESOURCE_TO_KIND}
        permission = _describe_permission(matched)
        targets = [
            workload
            for namespace in ctx.scoped_namespaces(grant)
            for workload in ctx.workloads_in(namespace)
            if workload.kind in kinds
            and not (grant.rule.is_narrowed and not _name_allowed(workload.name, grant.rule.resource_names))
        ]
        if not targets:
            continue
        kept, total = _cap(ctx, targets)
        for workload in kept:
            ctx.add_edge(
                Edge(
                    source=subject_node,
                    target=workload.to_node(),
                    edge_type=EdgeType.CAN_ESCALATE,
                    justification=(
                        f"{grant.subject.label()} can {permission} in namespace "
                        f"{workload.namespace}, granted by {grant.provenance()}. Patching "
                        f"{workload.kind} {workload.namespace}/{workload.name} rewrites the pod "
                        "template - its image, command and node placement - so the subject can "
                        "run its own code inside that workload."
                    ),
                    confidence=Confidence.HIGH,
                    evidence=grant.evidence,
                    rule_id="E8",
                )
            )
        ctx.add_finding(
            spec.finding(
                resource_kind=grant.subject.kind,
                resource_name=grant.subject.name,
                resource_namespace=grant.subject.namespace,
                evidence=grant.evidence,
                description=(
                    f"{grant.subject.label()} can {permission} {grant.scope_label()} via "
                    f"{grant.provenance()}, reaching {total} workload(s) whose podSpec it can "
                    "rewrite."
                ),
                node=subject_node,
                cluster_scoped=grant.cluster_wide,
                details=(f"Grant: {grant.rule.describe()}", *_fix_hint(grant))
                + (
                    "Reachable workloads (first 5): "
                    + ", ".join(f"{w.kind} {w.namespace}/{w.name}" for w in targets[:5]),
                )
                + _fanout_note(len(kept), total, ctx.options.fan_out_cap),
            )
        )


# --------------------------------------------------------------------------
# E9 - TokenRequest creation
# --------------------------------------------------------------------------


def e9_token_request(ctx: AnalysisContext) -> None:
    spec = catalog.rule("E9")
    for grant, matched in _grants_matching(ctx, TOKEN_COMBOS):
        subject_node = grant.subject.to_node()
        permission = _describe_permission(matched)
        targets: list[tuple[str, NodeRef]] = []
        for namespace in ctx.scoped_namespaces(grant):
            for sa_node in ctx.service_accounts_in(namespace):
                if sa_node.id == subject_node.id:
                    continue
                if grant.rule.is_narrowed and sa_node.name not in grant.rule.resource_names:
                    continue
                targets.append((namespace, sa_node))
        if not targets:
            continue
        kept, total = _cap(ctx, targets)
        for namespace, sa_node in kept:
            ctx.add_edge(
                Edge(
                    source=subject_node,
                    target=sa_node,
                    edge_type=EdgeType.CAN_IMPERSONATE,
                    justification=(
                        f"{grant.subject.label()} can {permission} in namespace {namespace}, "
                        f"granted by {grant.provenance()}. The TokenRequest API mints a valid, "
                        f"signed API token for {sa_node.label()}, so the subject can authenticate "
                        "as that account directly."
                    ),
                    confidence=Confidence.HIGH,
                    evidence=grant.evidence,
                    rule_id="E9",
                )
            )
        ctx.add_finding(
            spec.finding(
                resource_kind=grant.subject.kind,
                resource_name=grant.subject.name,
                resource_namespace=grant.subject.namespace,
                evidence=grant.evidence,
                description=(
                    f"{grant.subject.label()} can {permission} {grant.scope_label()} via "
                    f"{grant.provenance()}, minting tokens for {total} ServiceAccount(s)."
                ),
                node=subject_node,
                cluster_scoped=grant.cluster_wide,
                details=(f"Grant: {grant.rule.describe()}", *_fix_hint(grant))
                + _fanout_note(len(kept), total, ctx.options.fan_out_cap),
            )
        )


# --------------------------------------------------------------------------
# E10 - nodes/proxy reaches the kubelet API
# --------------------------------------------------------------------------


def e10_node_proxy(ctx: AnalysisContext) -> None:
    spec = catalog.rule("E10")
    node_target = NodeRef.node_host()
    for grant, matched in _grants_matching(ctx, NODE_PROXY_COMBOS):
        subject_node = grant.subject.to_node()
        permission = _describe_permission(matched)
        ctx.add_edge(
            Edge(
                source=subject_node,
                target=node_target,
                edge_type=EdgeType.CAN_EXEC,
                justification=(
                    f"{grant.subject.label()} can {permission}, granted by {grant.provenance()}. "
                    "The nodes/proxy subresource forwards arbitrary requests to that node's "
                    "kubelet, and the kubelet API can list every pod on the node, read their "
                    "logs and run commands inside their containers. The subject therefore has "
                    "the equivalent of exec access on every workload scheduled there, and to "
                    "each of their projected ServiceAccount tokens."
                ),
                confidence=Confidence.HIGH,
                evidence=grant.evidence,
                rule_id="E10",
            )
        )
        ctx.add_finding(
            spec.finding(
                resource_kind=grant.subject.kind,
                resource_name=grant.subject.name,
                resource_namespace=grant.subject.namespace,
                evidence=grant.evidence,
                description=(
                    f"{grant.subject.label()} can {permission} {grant.scope_label()} via "
                    f"{grant.provenance()}, reaching the kubelet API on every node."
                ),
                node=subject_node,
                cluster_scoped=grant.cluster_wide,
                details=(f"Grant: {grant.rule.describe()}", *_fix_hint(grant)),
            )
        )


# --------------------------------------------------------------------------
# E11 - CertificateSigningRequest approval mints arbitrary identities
# --------------------------------------------------------------------------


def e11_csr_approval(ctx: AnalysisContext) -> None:
    """Modelled as a conjunction: creating a CSR and approving it are separate
    permissions, and only holding both is a complete escalation on its own.

    Permtrail's graph is an ordinary digraph, so the conjunction is collapsed into
    one edge whose justification names both preconditions and whose confidence
    reflects whether both were actually found.
    """
    spec = catalog.rule("E11")
    admin_node = NodeRef.cluster_admin()
    creators = {g.subject.key for g, _ in _grants_matching(ctx, CSR_CREATE_COMBOS)}

    for grant, matched in _grants_matching(ctx, CSR_APPROVE_COMBOS):
        subject_node = grant.subject.to_node()
        permission = _describe_permission(matched)
        can_create = grant.subject.key in creators
        confidence = Confidence.HIGH if can_create else Confidence.MEDIUM
        precondition = (
            "The same subject can also create CertificateSigningRequests, so it holds both "
            "halves of the sequence."
            if can_create
            else "Permtrail did not find a matching create grant on "
            "certificatesigningrequests for this subject, so the subject would need another "
            "party to submit the request; confidence is lowered accordingly."
        )
        ctx.add_edge(
            Edge(
                source=subject_node,
                target=admin_node,
                edge_type=EdgeType.CAN_ESCALATE,
                justification=(
                    f"{grant.subject.label()} can {permission} {grant.scope_label()}, granted by "
                    f"{grant.provenance()}. An approved CertificateSigningRequest is signed by "
                    "the cluster CA, and the certificate's subject fields become the client's "
                    "username and groups. The standard client signer refuses the system:masters "
                    "group, but accepts any other name, so a request for an identity that is "
                    "already bound to cluster-admin (such as the kubeadm:cluster-admins group) "
                    "yields its credential. " + precondition
                ),
                confidence=confidence,
                evidence=grant.evidence,
                rule_id="E11",
            )
        )
        ctx.add_finding(
            spec.finding(
                resource_kind=grant.subject.kind,
                resource_name=grant.subject.name,
                resource_namespace=grant.subject.namespace,
                evidence=grant.evidence,
                confidence=confidence,
                description=(
                    f"{grant.subject.label()} can {permission} {grant.scope_label()} via "
                    f"{grant.provenance()}."
                ),
                node=subject_node,
                cluster_scoped=grant.cluster_wide,
                details=(f"Grant: {grant.rule.describe()}", precondition) + _fix_hint(grant),
            )
        )


# --------------------------------------------------------------------------
# E12 - admission webhook control
# --------------------------------------------------------------------------


#: Webhook kinds that can read and reject objects but not change them.
_READ_ONLY_WEBHOOKS = {"validatingwebhookconfigurations"}


def _validating_webhook_only(
    ctx: AnalysisContext, grant: Grant, matched: Sequence[tuple[str, str, str]]
) -> None:
    """A validating webhook sees every Secret as it is written. It cannot rewrite anything."""
    permission = _describe_permission(matched)
    limits = (
        "A ValidatingWebhookConfiguration can read and reject objects but not change them, so "
        "Permtrail derives a path to the Secrets written from now on, and none to cluster-admin."
    )
    ctx.add_edge(
        Edge(
            source=grant.subject.to_node(),
            target=NodeRef.secret(FUTURE_SECRETS, None),
            edge_type=EdgeType.CAN_READ_SECRET,
            justification=(
                f"{grant.subject.label()} can {permission} {grant.scope_label()}, granted by "
                f"{grant.provenance()}. The API server sends each matching object to the webhook "
                "before storing it, so a webhook on Secrets receives every Secret that is created "
                "or updated from then on. Secrets that nobody writes again stay hidden. Carrying "
                "this out also requires a service the API server can reach."
            ),
            confidence=Confidence.MEDIUM,
            evidence=grant.evidence,
            rule_id="E12",
        )
    )
    ctx.add_finding(
        catalog.rule("E12").finding(
            resource_kind=grant.subject.kind,
            resource_name=grant.subject.name,
            resource_namespace=grant.subject.namespace,
            evidence=grant.evidence,
            severity=Severity.HIGH,
            confidence=Confidence.MEDIUM,
            description=(
                f"{grant.subject.label()} can {permission} {grant.scope_label()} via "
                f"{grant.provenance()}. {limits}"
            ),
            node=grant.subject.to_node(),
            cluster_scoped=True,
            base_priority=Priority.P1,  # not the P0 of a webhook that can rewrite objects
            details=(f"Grant: {grant.rule.describe()}", limits, *_fix_hint(grant)),
        )
    )


def e12_admission_webhooks(ctx: AnalysisContext) -> None:
    spec = catalog.rule("E12")
    admin_node = NodeRef.cluster_admin()
    for grant, matched in _grants_matching(ctx, WEBHOOK_COMBOS):
        subject_node = grant.subject.to_node()
        permission = _describe_permission(matched)
        narrowed = grant.rule.is_narrowed
        if {resource for _, resource, _ in matched} <= _READ_ONLY_WEBHOOKS:
            _validating_webhook_only(ctx, grant, matched)
            continue
        if {resource for _, resource, _ in matched} == {"mutatingadmissionpolicies"}:
            mechanism = (
                "A MutatingAdmissionPolicy rewrites objects inside the API server on their way "
                "to storage, with no webhook service to run. Once bound, it can change any "
                "workload as it is created - its image, its command, the ServiceAccount it "
                "runs as."
            )
        else:
            mechanism = (
                "A MutatingWebhookConfiguration is consulted on every matching write to the API "
                "server and may rewrite the object before it is persisted, so the subject can "
                "read Secrets as they are created and inject changes into any resource - "
                "including the RBAC objects that would otherwise constrain it. Carrying this out "
                "also requires the subject to run a service the API server can reach."
            )
        confidence = Confidence.MEDIUM if narrowed else Confidence.HIGH
        narrowing_note = (
            f"The rule is narrowed by resourceNames to "
            f"{', '.join(sorted(grant.rule.resource_names))}, which limits it to those "
            "configurations - much weaker evidence than an unrestricted grant."
            if narrowed
            else "The rule is not narrowed, so any webhook configuration can be created or "
            "rewritten."
        )
        ctx.add_edge(
            Edge(
                source=subject_node,
                target=admin_node,
                edge_type=EdgeType.CAN_ESCALATE,
                justification=(
                    f"{grant.subject.label()} can {permission} {grant.scope_label()}, granted by "
                    f"{grant.provenance()}. {mechanism} {narrowing_note}"
                ),
                confidence=confidence,
                evidence=grant.evidence,
                rule_id="E12",
            )
        )
        ctx.add_finding(
            spec.finding(
                resource_kind=grant.subject.kind,
                resource_name=grant.subject.name,
                resource_namespace=grant.subject.namespace,
                evidence=grant.evidence,
                confidence=confidence,
                description=(
                    f"{grant.subject.label()} can {permission} {grant.scope_label()} via "
                    f"{grant.provenance()}."
                ),
                node=subject_node,
                cluster_scoped=True,
                details=(f"Grant: {grant.rule.describe()}", narrowing_note) + _fix_hint(grant),
            )
        )


# --------------------------------------------------------------------------
# E13 - the provider's identity-mapping ConfigMap
# --------------------------------------------------------------------------


def e13_provider_auth_configmap(ctx: AnalysisContext) -> None:
    spec = catalog.rule("E13")
    admin_node = NodeRef.cluster_admin()
    for grant, matched in _grants_matching(ctx, CONFIGMAP_WRITE_COMBOS):
        # A cluster-wide grant covers kube-system whether or not anything in the
        # scanned files happens to live there. With nothing there to see, it is
        # reported at low confidence and draws no path.
        seen = PROVIDER_AUTH_NAMESPACE in ctx.scoped_namespaces(grant)
        if not seen and not (grant.cluster_wide and not ctx.options.namespaces):
            continue
        # A rule narrowed away from the auth ConfigMaps cannot reach them.
        if grant.rule.is_narrowed and not (
            set(grant.rule.resource_names) & PROVIDER_AUTH_CONFIGMAPS
        ):
            continue
        targeted = (
            sorted(set(grant.rule.resource_names) & PROVIDER_AUTH_CONFIGMAPS)
            if grant.rule.is_narrowed
            else sorted(PROVIDER_AUTH_CONFIGMAPS)
        )
        subject_node = grant.subject.to_node()
        permission = _describe_permission(matched)
        if seen:
            ctx.add_edge(
                Edge(
                    source=subject_node,
                    target=admin_node,
                    edge_type=EdgeType.CAN_ESCALATE,
                    justification=(
                        f"{grant.subject.label()} can {permission} in namespace "
                        f"{PROVIDER_AUTH_NAMESPACE}, granted by {grant.provenance()}. On managed "
                        "clusters the provider's authenticator reads an identity-mapping ConfigMap "
                        "from that namespace - the aws-auth ConfigMap on EKS is the "
                        "widely-documented example - and maps external identities onto Kubernetes "
                        "users and groups. Writing to it maps an identity the subject controls into "
                        "the system:masters group. This edge only applies if the cluster runs on a "
                        "provider that uses such a ConfigMap, which Permtrail cannot determine from "
                        "manifests alone."
                    ),
                    confidence=Confidence.MEDIUM,
                    evidence=grant.evidence,
                    rule_id="E13",
                )
            )
        confidence = Confidence.MEDIUM if seen else Confidence.LOW
        ctx.add_finding(
            spec.finding(
                confidence=confidence,
                base_priority=None if seen else Priority.P2,
                resource_kind=grant.subject.kind,
                resource_name=grant.subject.name,
                resource_namespace=grant.subject.namespace,
                evidence=grant.evidence,
                description=(
                    f"{grant.subject.label()} can {permission} in namespace "
                    f"{PROVIDER_AUTH_NAMESPACE} via {grant.provenance()}, which on a managed "
                    "cluster includes the provider's identity-mapping ConfigMap."
                ),
                node=subject_node,
                cluster_scoped=grant.cluster_wide,
                details=(
                    f"Grant: {grant.rule.describe()}",
                    f"ConfigMaps of concern: {', '.join(targeted)}",
                    "Precondition: the cluster uses a ConfigMap-based identity mapping. "
                    f"Confidence is {confidence.value} because Permtrail cannot see which provider "
                    "this is"
                    + (
                        "."
                        if seen
                        else ", and nothing in the scanned files is in kube-system, so no path "
                        "is drawn."
                    ),
                )
                + _fix_hint(grant),
            )
        )


# --------------------------------------------------------------------------
# E14 - PersistentVolume creation
# --------------------------------------------------------------------------


def e14_persistent_volume(ctx: AnalysisContext) -> None:
    """Another conjunction: the volume is only useful if a pod can bind it."""
    spec = catalog.rule("E14")
    node_target = NodeRef.node_host()
    pod_creators = {g.subject.key for g, _ in _grants_matching(ctx, POD_SPAWNING_COMBOS)}

    for grant, matched in _grants_matching(ctx, PV_CREATE_COMBOS):
        subject_node = grant.subject.to_node()
        permission = _describe_permission(matched)
        can_schedule = grant.subject.key in pod_creators
        confidence = Confidence.MEDIUM if can_schedule else Confidence.LOW
        precondition = (
            "The same subject can also create pods, so it can bind the volume it created."
            if can_schedule
            else "Permtrail did not find a pod-creation grant for this subject, so completing "
            "the sequence needs another workload to bind the volume; confidence is LOW."
        )
        ctx.add_edge(
            Edge(
                source=subject_node,
                target=node_target,
                edge_type=EdgeType.CAN_CREATE,
                justification=(
                    f"{grant.subject.label()} can {permission} {grant.scope_label()}, granted by "
                    f"{grant.provenance()}. PersistentVolumes are cluster-scoped and may declare "
                    "a hostPath backend, which is not subject to the pod-level hostPath "
                    "restrictions an admission policy would apply. A pod that binds such a "
                    f"volume reads and writes the node filesystem directly. {precondition}"
                ),
                confidence=confidence,
                evidence=grant.evidence,
                rule_id="E14",
            )
        )
        ctx.add_finding(
            spec.finding(
                resource_kind=grant.subject.kind,
                resource_name=grant.subject.name,
                resource_namespace=grant.subject.namespace,
                evidence=grant.evidence,
                confidence=confidence,
                description=(
                    f"{grant.subject.label()} can {permission} {grant.scope_label()} via "
                    f"{grant.provenance()}."
                ),
                node=subject_node,
                cluster_scoped=True,
                details=(f"Grant: {grant.rule.describe()}", precondition) + _fix_hint(grant),
            )
        )


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------

#: Ordered so the graph is built identically on every run.
ESCALATION_RULE_FUNCTIONS: tuple = (
    e1_pod_creation,
    e2_node_breach,
    e3_exec,
    e4_secret_read,
    e5_impersonate,
    e6_binding_creation,
    e7_role_modification,
    e8_workload_write,
    e9_token_request,
    e10_node_proxy,
    e11_csr_approval,
    e12_admission_webhooks,
    e13_provider_auth_configmap,
    e14_persistent_volume,
)


def derive_all(ctx: AnalysisContext) -> None:
    """Run every escalation rule, in a fixed order."""
    derive_workload_identity_edges(ctx)
    derive_binding_provenance_edges(ctx)
    derive_admin_equivalence(ctx)
    for rule_fn in ESCALATION_RULE_FUNCTIONS:
        rule_fn(ctx)
