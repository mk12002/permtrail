"""Power a subject holds without any rule saying so directly.

:mod:`permtrail.rules.escalation` reads what a grant permits. The rules here cover
what arrives *indirectly*: through a group the API server assigns by itself,
through a label that configures an admission plugin, through a controller that
acts on a custom resource with its own permissions, or through a cloud identity
attached to a ServiceAccount.

:func:`prepare` must run before the escalation rules: it decides which
ServiceAccounts are worth becoming, which is what the fan-out cap relies on to
never drop a target that matters.
"""

from __future__ import annotations

from permtrail.core.graph import admin_equivalent_subjects
from permtrail.core.models import Confidence, Edge, EdgeType, NodeRef, Severity
from permtrail.parsers.rbac import Grant, PolicyRule, SubjectRef, implicit_groups
from permtrail.rules import catalog
from permtrail.rules import escalation as esc
from permtrail.rules.context import AnalysisContext

NAMESPACE_WRITE_COMBOS: tuple[tuple[str, str, str], ...] = tuple(
    (verb, "namespaces", esc.CORE_GROUP) for verb in ("update", "patch")
)

#: Custom resources whose controller starts a pod from a user-supplied spec,
#: including its serviceAccountName. Creating one is creating a pod.
POD_RUNNING_CUSTOM_RESOURCES: frozenset[tuple[str, str]] = frozenset(
    {
        ("argoproj.io", "workflows"),
        ("argoproj.io", "cronworkflows"),
        ("tekton.dev", "taskruns"),
        ("tekton.dev", "pipelineruns"),
        ("serving.knative.dev", "services"),
        ("batch.volcano.sh", "jobs"),
        ("ray.io", "rayclusters"),
        ("ray.io", "rayjobs"),
        ("sparkoperator.k8s.io", "sparkapplications"),
        ("monitoring.coreos.com", "prometheuses"),
        ("monitoring.coreos.com", "alertmanagers"),
        ("apps.openshift.io", "deploymentconfigs"),
    }
)

#: Custom resources that tell a GitOps controller to apply arbitrary manifests
#: with *its own* permissions -> (how its ServiceAccount's name ends, whether the
#: resource must live in the controller's own namespace to be acted on).
GITOPS_CUSTOM_RESOURCES: dict[tuple[str, str], tuple[str, bool]] = {
    ("argoproj.io", "applications"): ("argocd-application-controller", True),
    ("argoproj.io", "applicationsets"): ("argocd-application-controller", True),
    ("kustomize.toolkit.fluxcd.io", "kustomizations"): ("kustomize-controller", False),
    ("helm.toolkit.fluxcd.io", "helmreleases"): ("helm-controller", False),
}

CUSTOM_RESOURCE_COMBOS: tuple[tuple[str, str, str], ...] = tuple(
    ("create", resource, group) for group, resource in sorted(POD_RUNNING_CUSTOM_RESOURCES)
) + tuple(
    (verb, resource, group)
    for group, resource in sorted(GITOPS_CUSTOM_RESOURCES)
    for verb in ("create", "update", "patch")
)

# --------------------------------------------------------------------------
# Which permissions are worth having
# --------------------------------------------------------------------------

#: Every permission some rule turns into an edge. Must stay a superset of them:
#: an omission would let the fan-out cap drop a target that matters.
EDGE_PRODUCING_COMBOS: tuple[tuple[str, str, str], ...] = (
    esc.POD_SPAWNING_COMBOS
    + esc.WORKLOAD_WRITE_COMBOS
    + esc.EXEC_COMBOS
    + esc.SECRET_READ_COMBOS
    + esc.IMPERSONATE_COMBOS
    + esc.BINDING_COMBOS
    + esc.ROLE_WRITE_COMBOS
    + esc.TOKEN_COMBOS
    + esc.NODE_PROXY_COMBOS
    + esc.CSR_APPROVE_COMBOS
    + esc.WEBHOOK_COMBOS
    + esc.CONFIGMAP_WRITE_COMBOS
    + esc.PV_CREATE_COMBOS
    + NAMESPACE_WRITE_COMBOS
    + CUSTOM_RESOURCE_COMBOS
)


def _is_powerful(rule: PolicyRule) -> bool:
    return any(rule.matches(*combo) for combo in EDGE_PRODUCING_COMBOS)


def prepare(ctx: AnalysisContext) -> None:
    """Find the ServiceAccounts worth becoming, directly or through a group."""
    verdicts: dict[PolicyRule, bool] = {}
    powerful: set[tuple[str, str, str]] = set()
    for grant in ctx.rbac.grants:
        if grant.rule not in verdicts:
            verdicts[grant.rule] = _is_powerful(grant.rule)
        if verdicts[grant.rule]:
            powerful.add(grant.subject.key)
    for account in ctx.rbac.service_accounts.values():
        ref = account.to_ref()
        groups = {SubjectRef("Group", name).key for name in implicit_groups(ref)}
        if account.cloud_identities or ref.key in powerful or groups & powerful:
            ctx.useful_accounts.add(account.to_node().id)


# --------------------------------------------------------------------------
# Structural edges
# --------------------------------------------------------------------------


def derive_group_membership_edges(ctx: AnalysisContext) -> None:
    """MEMBER_OF: the groups the API server adds an identity to by itself.

    Only for groups that hold a permission worth having, so an ordinary cluster
    export - where every identity can read discovery endpoints through
    ``system:authenticated`` - does not gain thousands of inert edges.
    """
    powerful: dict[str, Grant] = {}
    for grant in ctx.rbac.grants:
        if (
            grant.subject.kind == "Group"
            and ctx.grant_in_scope(grant)
            and _is_powerful(grant.rule)
        ):
            powerful.setdefault(grant.subject.name, grant)
    if not powerful:
        return
    for subject in ctx.rbac.subjects(include_system=True):
        for name in implicit_groups(subject):
            held = powerful.get(name)
            if held is None:
                continue
            ctx.add_edge(
                Edge(
                    source=subject.to_node(),
                    target=NodeRef.group(name),
                    edge_type=EdgeType.MEMBER_OF,
                    justification=(
                        f"The API server places {subject.label()} in the group {name} on every "
                        "request, without any binding saying so. Whatever is granted to that "
                        f"group - here {held.provenance()} - is therefore granted to it."
                    ),
                    confidence=Confidence.HIGH,
                    evidence=held.evidence,
                )
            )


def derive_cloud_identity_edges(ctx: AnalysisContext) -> None:
    """ASSUMES_CLOUD_IDENTITY: workload identity carries a path out of the cluster."""
    for key in sorted(ctx.rbac.service_accounts):
        account = ctx.rbac.service_accounts[key]
        if not ctx.options.in_scope(account.namespace):
            continue
        for provider, identity in account.cloud_identities:
            ctx.add_edge(
                Edge(
                    source=account.to_node(),
                    target=NodeRef.cloud_identity(provider, identity),
                    edge_type=EdgeType.ASSUMES_CLOUD_IDENTITY,
                    justification=(
                        f"ServiceAccount {account.namespace}/{account.name} is annotated for "
                        f"workload identity as {provider} {identity}. Anything holding this "
                        "account's token can exchange it for that cloud identity's credentials, "
                        "provided the cloud side trusts the account. What the identity may do is "
                        "decided by cloud IAM, which Permtrail does not read."
                    ),
                    confidence=Confidence.MEDIUM,
                    evidence=account.evidence,
                    rule_id="C1",
                )
            )


# --------------------------------------------------------------------------
# E15 - namespace labels decide pod security
# --------------------------------------------------------------------------


def e15_namespace_labels(ctx: AnalysisContext) -> None:
    """Pod Security admission is configured by labels on the Namespace object.

    This only *adds* a path where E2 was silenced by such a label. Where nothing
    enforces pod security there is nothing to switch off, and E2 already fires.
    """
    spec = catalog.rule("E15")
    for grant in ctx.rbac.grants:
        if not ctx.grant_in_scope(grant):
            continue
        # Not Grant.matches: a request on namespaces/foo is authorised *in* foo,
        # so unlike other cluster-scoped objects a RoleBinding there does reach it.
        matched = [c for c in NAMESPACE_WRITE_COMBOS if grant.rule.matches(*c)]
        if not matched:
            continue
        subject_node = grant.subject.to_node()
        permission = esc._describe_permission(matched)
        breakable = [
            ns
            for ns in ctx.scoped_namespaces(grant)
            if ns in ctx.admission.enforcing_namespaces
            and not ctx.admission.policies_enforce(ns)
            and (not grant.rule.is_narrowed or ns in grant.rule.resource_names)
            and _creates_pods_in(ctx, grant.subject, ns)
        ]
        if breakable:
            ctx.add_edge(
                Edge(
                    source=subject_node,
                    target=NodeRef.node_host(),
                    edge_type=EdgeType.CAN_CREATE,
                    justification=(
                        f"{grant.subject.label()} can {permission} {grant.scope_label()}, granted "
                        f"by {grant.provenance()}, and can also create pods in {breakable[0]}. "
                        "That namespace is protected only by its "
                        "pod-security.kubernetes.io/enforce label, which is an ordinary label on "
                        "the Namespace object. The subject can remove it and then create a "
                        "privileged pod."
                    ),
                    confidence=Confidence.MEDIUM,
                    evidence=grant.evidence,
                    rule_id="E15",
                )
            )
            note = (
                f"It can also create pods in {', '.join(breakable[:5])}, where that label is the "
                "only pod-security control, so it can switch the control off and then breach the "
                "node."
            )
        else:
            note = (
                "Permtrail found no namespace in the input where this subject can both remove an "
                "enforcing label and create pods, so no path is derived."
            )
        ctx.add_finding(
            spec.finding(
                resource_kind=grant.subject.kind,
                resource_name=grant.subject.name,
                resource_namespace=grant.subject.namespace,
                evidence=grant.evidence,
                severity=Severity.HIGH if breakable else Severity.MEDIUM,
                description=(
                    f"{grant.subject.label()} can {permission} {grant.scope_label()} via "
                    f"{grant.provenance()}. {note}"
                ),
                node=subject_node,
                cluster_scoped=grant.cluster_wide,
                details=(f"Grant: {grant.rule.describe()}", *esc._fix_hint(grant)),
            )
        )


def _creates_pods_in(ctx: AnalysisContext, subject: SubjectRef, namespace: str) -> bool:
    return any(
        other.namespace in (None, namespace)
        and esc._matched_combos(ctx, other, esc.POD_SPAWNING_COMBOS)
        for other in ctx.rbac.grants_for(subject)
    )


# --------------------------------------------------------------------------
# E16 - custom resources that act with someone else's permissions
# --------------------------------------------------------------------------


def e16_custom_resources(ctx: AnalysisContext) -> None:
    """Creating some custom resources is creating pods, or deploying as GitOps.

    Only an apiGroup the rule *names* counts. A wildcard group would match every
    entry here in every cluster, including the ones without the operator.
    """
    spec = catalog.rule("E16")
    for grant, all_matched in esc._grants_matching(ctx, CUSTOM_RESOURCE_COMBOS):
        matched = [c for c in all_matched if c[2] in grant.rule.api_groups]
        if not matched:
            continue
        subject_node = grant.subject.to_node()
        targets: dict[str, tuple[NodeRef, str]] = {}
        _pod_runner_targets(ctx, grant, matched, targets)
        missing = _gitops_targets(ctx, grant, matched, targets)
        targets.pop(subject_node.id, None)

        for _, (target, justification) in sorted(targets.items()):
            ctx.add_edge(
                Edge(
                    source=subject_node,
                    target=target,
                    edge_type=EdgeType.CAN_CREATE,
                    justification=justification,
                    confidence=Confidence.MEDIUM,
                    evidence=grant.evidence,
                    rule_id="E16",
                )
            )
        unseen = (
            (
                "The controller's ServiceAccount is not in the scanned manifests for: "
                + ", ".join(missing),
            )
            if missing
            else ()
        )
        ctx.add_finding(
            spec.finding(
                resource_kind=grant.subject.kind,
                resource_name=grant.subject.name,
                resource_namespace=grant.subject.namespace,
                evidence=grant.evidence,
                confidence=Confidence.MEDIUM if targets else Confidence.LOW,
                description=(
                    f"{grant.subject.label()} can {esc._describe_permission(matched)} "
                    f"{grant.scope_label()} via {grant.provenance()}, which acts through a "
                    "controller with permissions the subject may not hold itself."
                ),
                node=subject_node,
                cluster_scoped=grant.cluster_wide,
                details=(f"Grant: {grant.rule.describe()}", *esc._fix_hint(grant), *unseen),
            )
        )


def _pod_runner_targets(
    ctx: AnalysisContext,
    grant: Grant,
    matched: list[tuple[str, str, str]],
    targets: dict[str, tuple[NodeRef, str]],
) -> None:
    runs_pods = [c for c in matched if (c[2], c[1]) in POD_RUNNING_CUSTOM_RESOURCES]
    if not runs_pods:
        return
    candidates = [
        sa for ns in ctx.scoped_namespaces(grant) for sa in ctx.service_accounts_in(ns)
    ]
    for sa_node in esc._cap(ctx, candidates)[0]:
        targets[sa_node.id] = (
            sa_node,
            f"{grant.subject.label()} can {esc._describe_permission(runs_pods)} in namespace "
            f"{sa_node.namespace}, granted by {grant.provenance()}. The controller for that "
            "resource starts a pod from the spec it is given, and the spec names the "
            "ServiceAccount, so this is pod creation under another name: the pod can run as "
            f"{sa_node.label()}.",
        )


def _gitops_targets(
    ctx: AnalysisContext,
    grant: Grant,
    matched: list[tuple[str, str, str]],
    targets: dict[str, tuple[NodeRef, str]],
) -> list[str]:
    """Add the controllers this grant can steer; return resources with none."""
    namespaces = ctx.scoped_namespaces(grant)
    missing: set[str] = set()
    for resource, group in sorted({(c[1], c[2]) for c in matched}):
        entry = GITOPS_CUSTOM_RESOURCES.get((group, resource))
        if entry is None:
            continue
        name_ending, same_namespace = entry
        controllers = [
            account.to_node()
            for account in ctx.rbac.all_service_accounts(include_system=True)
            if account.name.endswith(name_ending)
            and (not same_namespace or account.namespace in namespaces)
        ]
        if not controllers:
            missing.add(f"{resource}.{group}")
        for controller in controllers:
            targets[controller.id] = (
                controller,
                f"{grant.subject.label()} can write {resource}.{group} {grant.scope_label()}, "
                f"granted by {grant.provenance()}. That resource tells the GitOps controller "
                f"running as {controller.label()} what to deploy, and it applies the manifests "
                "with its own permissions, not the author's. A project or tenancy restriction "
                "configured in the controller would limit this; Permtrail does not read those.",
            )
    return sorted(missing)


# --------------------------------------------------------------------------
# C1 / X1 - where a path leaves the cluster, and where it starts
# --------------------------------------------------------------------------


def c1_cloud_identity(ctx: AnalysisContext) -> None:
    """A cloud identity somebody *other* than its own workload can reach.

    An annotated ServiceAccount is how workload identity is meant to work and is
    not a finding. Another subject being able to become that account is.
    """
    spec = catalog.rule("C1")
    already_admin = admin_equivalent_subjects(ctx.graph)
    in_scope = {node.id: node for node in ctx.source_subjects()}
    for key in sorted(ctx.rbac.service_accounts):
        account = ctx.rbac.service_accounts[key]
        if not account.cloud_identities or not ctx.options.in_scope(account.namespace):
            continue
        node = account.to_node()
        reaching = sorted(
            (hops, in_scope[node_id].label())
            for node_id, hops in ctx.graph.sources_reaching(node, ctx.options.max_depth).items()
            if node_id in in_scope and node_id not in already_admin
        )
        if not reaching:
            continue
        hops, closest = reaching[0]
        identities = ", ".join(f"{provider} {name}" for provider, name in account.cloud_identities)
        ctx.add_finding(
            spec.finding(
                resource_kind="ServiceAccount",
                resource_name=account.name,
                resource_namespace=account.namespace,
                evidence=account.evidence,
                description=(
                    f"ServiceAccount {account.namespace}/{account.name} maps to {identities}, and "
                    f"{len(reaching)} other subject(s) can become it. The closest is {closest}, "
                    f"in {hops} step(s)."
                ),
                node=node,
                details=(
                    "Subjects that can reach it (first 5): "
                    + ", ".join(label for _, label in reaching[:5]),
                ),
            )
        )


def exposed_sources(ctx: AnalysisContext) -> list[NodeRef]:
    """Internet-facing workloads: places a path can start without a credential."""
    return [
        w.to_node()
        for w in ctx.workloads
        if w.to_node().id in ctx.exposures and ctx.options.in_scope(w.namespace)
    ]


def x1_exposed_entry_point(ctx: AnalysisContext, reaching: dict[str, str]) -> None:
    """``reaching`` maps an exposed workload's node id to its chain, as text."""
    spec = catalog.rule("X1")
    for workload in ctx.workloads:
        node = workload.to_node()
        chain = reaching.get(node.id)
        if chain is None:
            continue
        exposure = ctx.exposures[node.id]
        ctx.add_finding(
            spec.finding(
                resource_kind=workload.kind,
                resource_name=workload.name,
                resource_namespace=workload.namespace,
                evidence=workload.evidence,
                description=(
                    f"{workload.kind} {workload.namespace}/{workload.name} is reachable from "
                    f"outside the cluster through {exposure.reason}, and it starts an escalation "
                    f"path: {chain}. A single exploitable bug in this application is enough to "
                    "begin it."
                ),
                node=node,
                details=(f"Exposed by: {exposure.reason} ({exposure.evidence.location()})",),
            )
        )


def derive_all(ctx: AnalysisContext) -> None:
    """Run after the escalation rules, whose edges C1 reads."""
    derive_group_membership_edges(ctx)
    derive_cloud_identity_edges(ctx)
    e15_namespace_labels(ctx)
    e16_custom_resources(ctx)
