"""RBAC parsing and resolution - where correctness actually lives.

The subtle parts, each of which has a dedicated unit test:

* **Scope.** A ``RoleBinding`` in namespace *N* grants its role's rules *inside N
  only*, and that is true whether the ``roleRef`` names a ``Role`` or a
  ``ClusterRole``. Only a ``ClusterRoleBinding`` grants cluster-wide.
* **Wildcards.** ``*`` in ``verbs``/``resources``/``apiGroups`` matches
  everything. ``pods`` does **not** match ``pods/exec`` - subresources are
  distinct resources, and getting that wrong invents escalation paths that do
  not exist.
* **resourceNames.** A rule narrowed to specific object names is genuinely
  narrower, and the escalation rules must honour it or they over-report. A
  top-level ``create`` rule with names matches no ordinary create request.
* **Aggregation.** ``aggregationRule`` unions in rules from matching
  ClusterRoles - but only from ClusterRoles present in the provided manifests,
  plus the ones Kubernetes ships, which is stated as an assumption in every
  report.
* **Built-in roles.** ``cluster-admin``, ``admin``, ``edit`` and ``view`` exist in
  every cluster and in almost no repository. Their upstream definitions are
  vendored, so a binding to one resolves instead of looking like dead config.
* **Implicit groups.** Every ServiceAccount belongs to ``system:serviceaccounts``,
  its namespace's group and ``system:authenticated`` without any binding saying so.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field, replace
from functools import cache
from importlib import resources
from typing import Any

from permtrail.core.models import Evidence, NodeRef
from permtrail.parsers.loader import LoadedDocument, index_line, line_of

CORE_GROUP = ""
WILDCARD = "*"

#: Namespaces whose contents are cluster infrastructure rather than workload.
SYSTEM_NAMESPACES = frozenset({"kube-system", "kube-public", "kube-node-lease"})

#: Built-in ClusterRole that is exactly cluster-admin.
CLUSTER_ADMIN_ROLE = "cluster-admin"

#: Subjects that represent unauthenticated or anonymous access.
ANONYMOUS_SUBJECTS = frozenset({"system:anonymous", "system:unauthenticated"})

#: Every ServiceAccount is a member of this group...
ALL_SERVICE_ACCOUNTS_GROUP = "system:serviceaccounts"
#: ...and of this one, suffixed with its namespace.
SERVICE_ACCOUNT_GROUP_PREFIX = "system:serviceaccounts:"
#: Every authenticated identity - ServiceAccounts and users alike - is in here.
AUTHENTICATED_GROUP = "system:authenticated"

#: Username of a ServiceAccount: this prefix, then ``namespace:name``.
SERVICE_ACCOUNT_USER_PREFIX = "system:serviceaccount:"
#: Members of this group bypass RBAC entirely.
MASTERS_GROUP = "system:masters"

#: Built-in roles it is normal (and safe) for anonymous subjects to hold.
DISCOVERY_ROLES = frozenset({"system:public-info-viewer", "system:discovery"})

#: Resources that exist outside any namespace.
#:
#: A RoleBinding can name a ClusterRole containing rules about these, and it is
#: a common way to write RBAC, but the resulting grant is *inert*: the API server
#: only applies a namespaced binding to namespaced resources. Treating such a
#: grant as real is how a static analyser invents escalation paths that cannot
#: happen, so :meth:`Grant.matches` refuses them.
CLUSTER_SCOPED_RESOURCES: frozenset[str] = frozenset(
    {
        "nodes",
        "nodes/proxy",
        "nodes/status",
        "nodes/metrics",
        "nodes/stats",
        "nodes/log",
        "persistentvolumes",
        "namespaces",
        "namespaces/status",
        "namespaces/finalize",
        "clusterroles",
        "clusterrolebindings",
        "certificatesigningrequests",
        "certificatesigningrequests/approval",
        "certificatesigningrequests/status",
        "signers",
        "mutatingwebhookconfigurations",
        "validatingwebhookconfigurations",
        "validatingadmissionpolicies",
        "validatingadmissionpolicybindings",
        "mutatingadmissionpolicies",
        "mutatingadmissionpolicybindings",
        "customresourcedefinitions",
        "apiservices",
        "storageclasses",
        "volumeattachments",
        "csidrivers",
        "csinodes",
        "priorityclasses",
        "runtimeclasses",
        "ingressclasses",
        "podsecuritypolicies",
        # Impersonating a user or a group is not a namespaced operation;
        # impersonating a ServiceAccount is, so it is deliberately absent here.
        "users",
        "groups",
    }
)

#: Workload controller resources whose podSpec a subject can supply.
POD_CONTROLLER_RESOURCES = frozenset(
    {
        "deployments",
        "statefulsets",
        "daemonsets",
        "replicasets",
        "replicationcontrollers",
        "jobs",
        "cronjobs",
    }
)


# --------------------------------------------------------------------------
# Value objects
# --------------------------------------------------------------------------


def is_implicit_group(name: str) -> bool:
    """A group the API server adds identities to by itself.

    These carry a ``system:`` prefix but are not infrastructure: binding a role
    to one hands it to every workload (or every user) it covers, which is the
    opposite of a subject it would be safe to ignore.
    """
    return name in (
        ALL_SERVICE_ACCOUNTS_GROUP,
        AUTHENTICATED_GROUP,
    ) or name.startswith(SERVICE_ACCOUNT_GROUP_PREFIX)


def _str_list(value: object) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, (list, tuple)):
        return tuple(str(v) for v in value)
    return ()


@dataclass(frozen=True)
class PolicyRule:
    """One entry in a Role's or ClusterRole's ``rules`` list."""

    api_groups: tuple[str, ...] = ()
    resources: tuple[str, ...] = ()
    verbs: tuple[str, ...] = ()
    resource_names: tuple[str, ...] = ()
    non_resource_urls: tuple[str, ...] = ()
    line: int = 1
    #: Set when the rule came from another file than the role it was merged into.
    file: str | None = None

    @staticmethod
    def from_mapping(raw: object, line: int) -> PolicyRule:
        if not isinstance(raw, dict):
            return PolicyRule(line=line)
        return PolicyRule(
            api_groups=_str_list(raw.get("apiGroups")),
            resources=_str_list(raw.get("resources")),
            verbs=_str_list(raw.get("verbs")),
            resource_names=_str_list(raw.get("resourceNames")),
            non_resource_urls=_str_list(raw.get("nonResourceURLs")),
            line=line,
        )

    # -- matching ---------------------------------------------------------

    def matches_verb(self, verb: str) -> bool:
        return WILDCARD in self.verbs or verb in self.verbs

    def matches_resource(self, resource: str) -> bool:
        for pattern in self.resources:
            if pattern in (WILDCARD, resource):
                return True
            # Not standard Kubernetes, but some generators emit `pods/*`.
            # Honouring it is strictly safer than ignoring it.
            if pattern.endswith("/*") and resource.startswith(pattern[:-1]):
                return True
        return False

    def matches_api_group(self, api_group: str) -> bool:
        if not self.api_groups:
            # A rule with no apiGroups grants nothing on resources; only
            # nonResourceURLs rules legitimately omit it.
            return False
        return WILDCARD in self.api_groups or api_group in self.api_groups

    def matches(self, verb: str, resource: str, api_group: str = CORE_GROUP) -> bool:
        return (
            self.matches_verb(verb)
            and self.matches_resource(resource)
            and self.matches_api_group(api_group)
        )

    @property
    def is_narrowed(self) -> bool:
        """True when ``resourceNames`` restricts this rule to named objects."""
        return bool(self.resource_names)

    @property
    def has_wildcard_verb(self) -> bool:
        return WILDCARD in self.verbs

    @property
    def has_wildcard_resource(self) -> bool:
        return WILDCARD in self.resources

    def describe(self) -> str:
        verbs = ",".join(self.verbs) or "-"
        resources = ",".join(self.resources) or "-"
        groups = ",".join(g or '""' for g in self.api_groups) or "-"
        text = f"verbs=[{verbs}] resources=[{resources}] apiGroups=[{groups}]"
        if self.resource_names:
            text += f" resourceNames=[{','.join(self.resource_names)}]"
        return text


@dataclass(frozen=True)
class SubjectRef:
    """A ServiceAccount, User or Group named by a binding."""

    kind: str
    name: str
    namespace: str | None = None

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.kind, self.namespace or "", self.name)

    @property
    def is_system(self) -> bool:
        if self.is_anonymous or (self.kind == "Group" and is_implicit_group(self.name)):
            return False
        if self.name.startswith("system:"):
            return True
        return self.kind == "ServiceAccount" and (self.namespace or "") in SYSTEM_NAMESPACES

    @property
    def is_anonymous(self) -> bool:
        return self.name in ANONYMOUS_SUBJECTS

    def to_node(self) -> NodeRef:
        if self.kind == "ServiceAccount":
            return NodeRef.service_account(self.name, self.namespace or "default")
        if self.kind == "Group":
            return NodeRef.group(self.name)
        return NodeRef.user(self.name)

    def label(self) -> str:
        if self.kind == "ServiceAccount":
            return f"ServiceAccount {self.namespace or 'default'}/{self.name}"
        return f"{self.kind} {self.name}"


@dataclass(frozen=True)
class LabelSelector:
    """A Kubernetes label selector: ``matchLabels`` plus ``matchExpressions``."""

    match_labels: tuple[tuple[str, str], ...] = ()
    #: (key, operator, values)
    match_expressions: tuple[tuple[str, str, tuple[str, ...]], ...] = ()

    @staticmethod
    def from_mapping(raw: object) -> LabelSelector:
        raw = raw if isinstance(raw, dict) else {}
        labels = raw.get("matchLabels")
        labels = labels if isinstance(labels, dict) else {}
        expressions = raw.get("matchExpressions")
        expressions = expressions if isinstance(expressions, list) else []
        return LabelSelector(
            tuple(sorted((str(k), str(v)) for k, v in labels.items())),
            tuple(
                (str(e.get("key", "")), str(e.get("operator", "")), _str_list(e.get("values")))
                for e in expressions
                if isinstance(e, dict)
            ),
        )

    def matches(self, labels: dict[str, str]) -> bool:
        if any(labels.get(k) != v for k, v in self.match_labels):
            return False
        for key, operator, values in self.match_expressions:
            if operator == "In" and labels.get(key) not in values:
                return False
            if operator == "NotIn" and labels.get(key) in values:
                return False
            if operator == "Exists" and key not in labels:
                return False
            if operator == "DoesNotExist" and key in labels:
                return False
        return True


@dataclass
class RoleDef:
    """A Role or ClusterRole."""

    name: str
    namespace: str | None  # None => ClusterRole
    rules: tuple[PolicyRule, ...]
    evidence: Evidence
    is_cluster_role: bool
    labels: dict[str, str] = field(default_factory=dict)
    aggregation_selectors: tuple[LabelSelector, ...] = ()
    #: Rules pulled in by an ``aggregationRule``, kept separate for reporting.
    aggregated_rules: tuple[PolicyRule, ...] = ()
    #: True for a ClusterRole Kubernetes ships itself, resolved from the vendored
    #: upstream definitions because the scanned manifests do not declare it.
    builtin: bool = False

    @property
    def kind(self) -> str:
        return "ClusterRole" if self.is_cluster_role else "Role"

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.kind, "" if self.is_cluster_role else (self.namespace or ""), self.name)

    @property
    def all_rules(self) -> tuple[PolicyRule, ...]:
        return self.rules + self.aggregated_rules

    @property
    def is_system(self) -> bool:
        return self.name.startswith("system:")

    def to_node(self) -> NodeRef:
        return NodeRef.role(self.name, self.namespace, self.is_cluster_role)

    def grants_everything(self) -> bool:
        """True when this role is cluster-admin in all but name."""
        return any(
            rule.has_wildcard_verb and rule.has_wildcard_resource and WILDCARD in rule.api_groups
            for rule in self.all_rules
        )


@dataclass
class BindingDef:
    """A RoleBinding or ClusterRoleBinding."""

    name: str
    namespace: str | None  # None => ClusterRoleBinding
    role_kind: str
    role_name: str
    subjects: tuple[SubjectRef, ...]
    evidence: Evidence
    is_cluster_binding: bool

    @property
    def kind(self) -> str:
        return "ClusterRoleBinding" if self.is_cluster_binding else "RoleBinding"

    @property
    def scope(self) -> str | None:
        """Namespace the granted rules apply in; None means cluster-wide."""
        return None if self.is_cluster_binding else self.namespace


@dataclass
class ServiceAccountDef:
    """A ServiceAccount, real or implied."""

    name: str
    namespace: str
    evidence: Evidence
    automount_token: bool | None = None
    #: True for the ``default`` ServiceAccount Kubernetes creates in every
    #: namespace, which is not usually present in a manifest set but always
    #: exists in the cluster.
    synthetic: bool = False
    #: True for an account no manifest declares but a binding or workload names.
    #: It is a real takeover target; it is also what rule H4 reports.
    undeclared: bool = False
    #: (provider, identity) pairs from workload-identity annotations.
    cloud_identities: tuple[tuple[str, str], ...] = ()

    def to_node(self) -> NodeRef:
        return NodeRef.service_account(self.name, self.namespace)

    def to_ref(self) -> SubjectRef:
        return SubjectRef("ServiceAccount", self.name, self.namespace)

    @property
    def is_system(self) -> bool:
        return self.namespace in SYSTEM_NAMESPACES


@dataclass(frozen=True)
class Grant:
    """One PolicyRule, granted to one subject, in one scope.

    This is the flattened form the escalation rules query. ``namespace`` is the
    namespace the permission applies in; ``None`` means cluster-wide.
    """

    subject: SubjectRef
    namespace: str | None
    rule: PolicyRule
    role_kind: str
    role_name: str
    binding_kind: str
    binding_name: str
    evidence: Evidence
    #: The role is one Kubernetes ships, so the fix is the binding, not the role.
    role_builtin: bool = False

    @property
    def cluster_wide(self) -> bool:
        return self.namespace is None

    def matches(self, verb: str, resource: str, api_group: str = CORE_GROUP) -> bool:
        """Does this grant actually permit the operation *in its own scope*?

        A namespaced binding never grants access to a cluster-scoped resource,
        however permissive the ClusterRole it references. Enforcing that here
        rather than in each rule means no rule can forget it.
        """
        if self.namespace is not None and resource in CLUSTER_SCOPED_RESOURCES:
            return False
        return self.rule.matches(verb, resource, api_group)

    def scope_label(self) -> str:
        return "cluster-wide" if self.cluster_wide else f"in namespace {self.namespace}"

    def provenance(self) -> str:
        builtin = "built-in " if self.role_builtin else ""
        return (
            f"{builtin}{self.role_kind} {self.role_name} via "
            f"{self.binding_kind} {self.binding_name}"
        )


# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------


def parse_policy_rules(doc: LoadedDocument) -> tuple[PolicyRule, ...]:
    raw_rules = doc.body.get("rules")
    if not isinstance(raw_rules, list):
        return ()
    fallback = line_of(doc.body, "rules") or doc.line
    return tuple(
        PolicyRule.from_mapping(raw, index_line(raw_rules, i, fallback))
        for i, raw in enumerate(raw_rules)
    )


def parse_role(doc: LoadedDocument) -> RoleDef:
    is_cluster_role = doc.kind == "ClusterRole"
    aggregation = doc.body.get("aggregationRule")
    selectors: list[LabelSelector] = []
    if isinstance(aggregation, dict):
        raw_selectors = aggregation.get("clusterRoleSelectors")
        for selector in raw_selectors if isinstance(raw_selectors, list) else []:
            if isinstance(selector, dict):
                selectors.append(LabelSelector.from_mapping(selector))
    return RoleDef(
        name=doc.name,
        namespace=None if is_cluster_role else (doc.namespace or "default"),
        rules=parse_policy_rules(doc),
        evidence=doc.evidence,
        is_cluster_role=is_cluster_role,
        labels=doc.labels,
        aggregation_selectors=tuple(selectors),
    )


def parse_subjects(doc: LoadedDocument) -> tuple[SubjectRef, ...]:
    raw = doc.body.get("subjects")
    if not isinstance(raw, list):
        return ()
    subjects: list[SubjectRef] = []
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        kind = str(entry.get("kind", "")).strip()
        name = str(entry.get("name", "")).strip()
        if not kind or not name:
            continue
        namespace_raw = entry.get("namespace")
        namespace = str(namespace_raw) if namespace_raw else None
        if kind == "ServiceAccount" and namespace is None:
            namespace = doc.namespace or "default"
        if kind == "User" and name.startswith(SERVICE_ACCOUNT_USER_PREFIX):
            # A token authenticates as this username, so the binding is to the
            # ServiceAccount itself, spelled differently.
            account_namespace, _, account = name[len(SERVICE_ACCOUNT_USER_PREFIX) :].partition(":")
            if account_namespace and account:
                kind, name, namespace = "ServiceAccount", account, account_namespace
        subjects.append(SubjectRef(kind, name, namespace))
    return tuple(dict.fromkeys(subjects))


def parse_binding(doc: LoadedDocument) -> BindingDef:
    is_cluster_binding = doc.kind == "ClusterRoleBinding"
    role_ref = doc.body.get("roleRef")
    role_ref = role_ref if isinstance(role_ref, dict) else {}
    return BindingDef(
        name=doc.name,
        namespace=None if is_cluster_binding else (doc.namespace or "default"),
        role_kind=str(role_ref.get("kind", "")) or "ClusterRole",
        role_name=str(role_ref.get("name", "")),
        subjects=parse_subjects(doc),
        evidence=doc.evidence,
        is_cluster_binding=is_cluster_binding,
    )


#: Annotation -> provider for the managed-Kubernetes workload identity schemes.
CLOUD_IDENTITY_ANNOTATIONS: dict[str, str] = {
    "eks.amazonaws.com/role-arn": "AWS IAM role",
    "iam.gke.io/gcp-service-account": "GCP service account",
    "azure.workload.identity/client-id": "Azure client ID",
}


def _cloud_identities(doc: LoadedDocument) -> tuple[tuple[str, str], ...]:
    metadata = doc.body.get("metadata")
    annotations = metadata.get("annotations") if isinstance(metadata, dict) else None
    if not isinstance(annotations, dict):
        return ()
    return tuple(
        (provider, str(annotations[key]))
        for key, provider in CLOUD_IDENTITY_ANNOTATIONS.items()
        if annotations.get(key)
    )


def parse_service_account(doc: LoadedDocument) -> ServiceAccountDef:
    automount = doc.body.get("automountServiceAccountToken")
    return ServiceAccountDef(
        name=doc.name,
        namespace=doc.namespace or "default",
        evidence=doc.evidence,
        automount_token=bool(automount) if isinstance(automount, bool) else None,
        cloud_identities=_cloud_identities(doc),
    )


# --------------------------------------------------------------------------
# The resolved index
# --------------------------------------------------------------------------


@dataclass
class RBACIndex:
    """Parsed RBAC, resolved into flat :class:`Grant` records."""

    #: Roles the scanned manifests declare.
    roles: dict[tuple[str, str, str], RoleDef] = field(default_factory=dict)
    #: ClusterRoles Kubernetes ships, by name, minus any the manifests declare.
    builtin_roles: dict[str, RoleDef] = field(default_factory=dict)
    bindings: list[BindingDef] = field(default_factory=list)
    service_accounts: dict[tuple[str, str], ServiceAccountDef] = field(default_factory=dict)
    grants: list[Grant] = field(default_factory=list)
    namespaces: set[str] = field(default_factory=set)
    #: Bindings whose roleRef or subject does not resolve - rule H4.
    dangling: list[tuple[BindingDef, str]] = field(default_factory=list)
    #: Secrets of type kubernetes.io/service-account-token, mapping to their SA.
    sa_token_secrets: dict[tuple[str, str], str] = field(default_factory=dict)
    #: Things about the input the reader has to know, shown in the report.
    warnings: list[str] = field(default_factory=list)
    _grant_index: tuple[int, dict[tuple[str, str, str], list[Grant]]] | None = None

    # -- lookups ----------------------------------------------------------

    def role(self, kind: str, name: str, namespace: str | None) -> RoleDef | None:
        if kind == "ClusterRole":
            declared = self.roles.get(("ClusterRole", "", name))
            return declared if declared is not None else self.builtin_roles.get(name)
        return self.roles.get(("Role", namespace or "", name))

    def subjects(self, include_system: bool = False) -> list[SubjectRef]:
        seen: dict[tuple[str, str, str], SubjectRef] = {}
        for grant in self.grants:
            seen.setdefault(grant.subject.key, grant.subject)
        for sa in self.service_accounts.values():
            ref = sa.to_ref()
            seen.setdefault(ref.key, ref)
        subjects = list(seen.values())
        if not include_system:
            subjects = [s for s in subjects if not s.is_system]
        return sorted(subjects, key=lambda s: s.key)

    def service_accounts_in(self, namespace: str) -> list[ServiceAccountDef]:
        return sorted(
            (sa for (ns, _), sa in self.service_accounts.items() if ns == namespace),
            key=lambda sa: sa.name,
        )

    def all_service_accounts(self, include_system: bool = False) -> list[ServiceAccountDef]:
        accounts = sorted(self.service_accounts.values(), key=lambda sa: (sa.namespace, sa.name))
        if not include_system:
            accounts = [sa for sa in accounts if not sa.is_system]
        return accounts

    def grants_for(self, subject: SubjectRef) -> list[Grant]:
        """Every grant this subject holds, directly or through an implicit group."""
        keys = {subject.key} | {("Group", "", name) for name in implicit_groups(subject)}
        return [g for key in sorted(keys) for g in self._grants_by_subject().get(key, ())]

    def _grants_by_subject(self) -> dict[tuple[str, str, str], list[Grant]]:
        if self._grant_index is None or self._grant_index[0] != len(self.grants):
            by_subject: dict[tuple[str, str, str], list[Grant]] = {}
            for grant in self.grants:
                by_subject.setdefault(grant.subject.key, []).append(grant)
            self._grant_index = (len(self.grants), by_subject)
        return self._grant_index[1]

    def scope_namespaces(self, grant: Grant) -> list[str]:
        """Namespaces a grant reaches: its own, or all known ones if cluster-wide."""
        if grant.namespace is not None:
            return [grant.namespace]
        return sorted(self.namespaces)


def implicit_groups(subject: SubjectRef) -> tuple[str, ...]:
    """Groups the API server places this subject in without any binding."""
    if subject.kind == "ServiceAccount":
        return (
            ALL_SERVICE_ACCOUNTS_GROUP,
            f"{SERVICE_ACCOUNT_GROUP_PREFIX}{subject.namespace or 'default'}",
            AUTHENTICATED_GROUP,
        )
    if subject.kind == "User":
        return ("system:unauthenticated",) if subject.is_anonymous else (AUTHENTICATED_GROUP,)
    return ()


@cache
def _builtin_payload() -> dict[str, Any]:
    source = resources.files("permtrail.data").joinpath("builtin_cluster_roles.json")
    payload: dict[str, Any] = json.loads(source.read_text(encoding="utf-8"))
    return payload


def builtin_roles_version() -> str:
    """The Kubernetes release the vendored ClusterRoles were taken from."""
    return str(_builtin_payload()["kubernetesVersion"])


def _load_builtin_roles(declared: Iterable[str]) -> dict[str, RoleDef]:
    """Fresh :class:`RoleDef` objects for every built-in role not in ``declared``.

    A manifest that declares its own ``edit`` wins: it is what the cluster has.
    """
    skip = set(declared)
    result: dict[str, RoleDef] = {}
    for raw in _builtin_payload()["clusterRoles"]:
        name = raw["name"]
        if name in skip:
            continue
        aggregation = raw.get("aggregationRule") or {}
        result[name] = RoleDef(
            name=name,
            namespace=None,
            rules=tuple(PolicyRule.from_mapping(rule, 1) for rule in raw["rules"]),
            evidence=Evidence(
                file="<built-in>", line=1, resource_ref=f"ClusterRole/{name}"
            ),
            is_cluster_role=True,
            labels=dict(raw.get("labels") or {}),
            aggregation_selectors=tuple(
                LabelSelector.from_mapping(s)
                for s in aggregation.get("clusterRoleSelectors") or []
            ),
            builtin=True,
        )
    return result


def build_rbac_index(
    documents: Sequence[LoadedDocument],
    extra_namespaces: Iterable[str] = (),
    workload_accounts: Iterable[tuple[str, str, Evidence]] = (),
) -> RBACIndex:
    """Parse RBAC documents and resolve every binding into flat grants."""
    index = RBACIndex()

    for doc in documents:
        if doc.namespace:
            index.namespaces.add(doc.namespace)
    index.namespaces.update(extra_namespaces)

    for doc in documents:
        if doc.kind == "Namespace":
            index.namespaces.add(doc.name)
        elif doc.kind in ("Role", "ClusterRole"):
            role = parse_role(doc)
            key = (
                ("ClusterRole", "", role.name)
                if role.is_cluster_role
                else ("Role", role.namespace or "", role.name)
            )
            earlier = index.roles.get(key)
            index.roles[key] = role if earlier is None else _merge_roles(earlier, role, index)
        elif doc.kind in ("RoleBinding", "ClusterRoleBinding"):
            index.bindings.append(parse_binding(doc))
        elif doc.kind == "ServiceAccount":
            sa = parse_service_account(doc)
            known = index.service_accounts.get((sa.namespace, sa.name))
            index.service_accounts[(sa.namespace, sa.name)] = (
                sa if known is None else _merge_accounts(known, sa)
            )
        elif doc.kind == "Secret":
            _record_sa_token_secret(doc, index)

    index.builtin_roles = _load_builtin_roles(
        role.name for role in index.roles.values() if role.is_cluster_role
    )
    _resolve_aggregation(index)
    _synthesise_referenced_service_accounts(index, workload_accounts)
    _synthesise_default_service_accounts(index)
    _resolve_bindings(index)
    index.grants.sort(
        key=lambda g: (
            g.subject.key,
            g.namespace or "",
            g.role_kind,
            g.role_name,
            g.evidence.file,
            g.evidence.line,
            g.rule.line,
        )
    )
    return index


def _merge_roles(first: RoleDef, second: RoleDef, index: RBACIndex) -> RoleDef:
    """Two manifests for one role, usually an overlay next to its base.

    Which one is applied cannot be known from the files, so the role gets the
    rules of both. Letting the last file win made a cluster-admin role vanish
    behind a harmless one, with nothing in the report to say so.
    """
    seen = {_rule_identity(rule) for rule in first.rules}
    extra = tuple(
        replace(rule, file=second.evidence.file)
        for rule in second.rules
        if _rule_identity(rule) not in seen
    )
    missing = {_rule_identity(rule) for rule in second.rules} != seen
    if missing:
        scope = f" in namespace {first.namespace}" if first.namespace else ""
        index.warnings.append(
            f"{first.kind} {first.name}{scope} is defined differently in "
            f"{first.evidence.file}:{first.evidence.line} and "
            f"{second.evidence.file}:{second.evidence.line}. Which one is applied is not "
            "knowable from the files, so the rules of both are assumed. Scan one rendered "
            "environment at a time for an exact answer."
        )
    return replace(
        first,
        rules=first.rules + extra,
        labels={**second.labels, **first.labels},
        aggregation_selectors=tuple(
            dict.fromkeys(first.aggregation_selectors + second.aggregation_selectors)
        ),
    )


def _merge_accounts(first: ServiceAccountDef, second: ServiceAccountDef) -> ServiceAccountDef:
    """Keep the more permissive reading: a token is mounted unless both say no."""
    both_off = first.automount_token is False and second.automount_token is False
    return replace(
        first,
        automount_token=False if both_off else None,
        cloud_identities=tuple(dict.fromkeys(first.cloud_identities + second.cloud_identities)),
    )


def _record_sa_token_secret(doc: LoadedDocument, index: RBACIndex) -> None:
    if str(doc.body.get("type", "")) != "kubernetes.io/service-account-token":
        return
    metadata = doc.body.get("metadata")
    annotations = metadata.get("annotations") if isinstance(metadata, dict) else None
    sa_name = ""
    if isinstance(annotations, dict):
        sa_name = str(annotations.get("kubernetes.io/service-account.name", ""))
    if sa_name:
        index.sa_token_secrets[(doc.namespace or "default", doc.name)] = sa_name


def _resolve_aggregation(index: RBACIndex) -> None:
    """Union rules from ClusterRoles matching an aggregationRule's selectors.

    Resolved from the manifests plus the roles Kubernetes ships, and followed
    transitively: ``admin`` aggregates ``edit``, which itself aggregates every
    role labelled ``aggregate-to-edit`` - including one a manifest adds.
    """
    cluster_roles = sorted(
        [r for r in index.roles.values() if r.is_cluster_role] + list(index.builtin_roles.values()),
        key=lambda r: r.name,
    )
    resolved: dict[str, tuple[PolicyRule, ...]] = {}

    def effective(role: RoleDef, active: frozenset[str]) -> tuple[PolicyRule, ...]:
        if role.name in resolved:
            return resolved[role.name]
        if not role.aggregation_selectors:
            return role.rules
        active = active | {role.name}
        # A live export already carries the controller's aggregated rules, so
        # identical ones are collected once.
        seen = {_rule_identity(rule) for rule in role.rules}
        collected: list[PolicyRule] = []
        for candidate in cluster_roles:
            if candidate.name in active:
                continue
            if not any(s.matches(candidate.labels) for s in role.aggregation_selectors):
                continue
            for rule in effective(candidate, active):
                identity = _rule_identity(rule)
                if identity not in seen:
                    seen.add(identity)
                    collected.append(rule)
        role.aggregated_rules = tuple(collected)
        combined = role.rules + role.aggregated_rules
        if len(active) == 1:  # complete: no cycle was cut to get here
            resolved[role.name] = combined
        return combined

    for role in cluster_roles:
        effective(role, frozenset())


def _rule_identity(rule: PolicyRule) -> tuple[tuple[str, ...], ...]:
    return (rule.api_groups, rule.resources, rule.verbs, rule.resource_names, rule.non_resource_urls)


def _synthesise_referenced_service_accounts(
    index: RBACIndex, workload_accounts: Iterable[tuple[str, str, Evidence]]
) -> None:
    """Accounts a binding or a workload names but no manifest declares.

    They are as reachable as declared ones. Leaving them out meant a pod creator
    in the same namespace was reported as unable to become them.
    """
    referenced = [
        (subject.namespace or "default", subject.name, binding.evidence)
        for binding in index.bindings
        for subject in binding.subjects
        if subject.kind == "ServiceAccount"
    ]
    for namespace, name, evidence in [*referenced, *workload_accounts]:
        index.namespaces.add(namespace)
        if (namespace, name) in index.service_accounts:
            continue
        index.service_accounts[(namespace, name)] = ServiceAccountDef(
            name=name,
            namespace=namespace,
            evidence=evidence,
            synthetic=True,
            undeclared=name != "default",
        )


def _synthesise_default_service_accounts(index: RBACIndex) -> None:
    """Every namespace has a ``default`` ServiceAccount, declared or not."""
    for namespace in sorted(index.namespaces):
        key = (namespace, "default")
        if key in index.service_accounts:
            continue
        index.service_accounts[key] = ServiceAccountDef(
            name="default",
            namespace=namespace,
            evidence=Evidence(
                file="<implied>",
                line=1,
                resource_ref=f"ServiceAccount/{namespace}/default",
            ),
            synthetic=True,
        )


def _resolve_bindings(index: RBACIndex) -> None:
    for binding in sorted(
        index.bindings, key=lambda b: (b.evidence.file, b.evidence.line, b.name)
    ):
        # Checked before the lookup: the combination is invalid regardless of
        # whether the named Role happens to exist somewhere.
        if binding.is_cluster_binding and binding.role_kind == "Role":
            # Kubernetes rejects this; a manifest containing it is dead config.
            index.dangling.append(
                (binding, "a ClusterRoleBinding cannot reference a namespaced Role")
            )
            continue
        role = index.role(binding.role_kind, binding.role_name, binding.namespace)
        if role is None:
            index.dangling.append(
                (
                    binding,
                    f"roleRef {binding.role_kind}/{binding.role_name} is not defined in the "
                    "scanned manifests and is not a role Kubernetes ships",
                )
            )
            continue
        if not binding.subjects:
            index.dangling.append((binding, "binding has no subjects"))
            continue

        scope = binding.scope
        for subject in binding.subjects:
            for rule in role.all_rules:
                index.grants.append(
                    Grant(
                        subject=subject,
                        namespace=scope,
                        rule=rule,
                        role_kind=role.kind,
                        role_name=role.name,
                        binding_kind=binding.kind,
                        binding_name=binding.name,
                        evidence=binding.evidence,
                        role_builtin=role.builtin,
                    )
                )


def is_cluster_admin_role(role: RoleDef) -> bool:
    """cluster-admin by name, or by granting ``*`` on ``*`` in ``*``."""
    return (role.is_cluster_role and role.name == CLUSTER_ADMIN_ROLE) or role.grants_everything()
