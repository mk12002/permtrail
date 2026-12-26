"""The shared analysis context every rule receives.

One object holds the parsed resources, the graph under construction, the scan
options and a set of pre-built indices. Rules read from it and append edges and
findings to it; they never re-parse and never reach outside it.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from permtrail.core.graph import PrivilegeGraph
from permtrail.core.models import Confidence, Edge, Evidence, Finding, NodeRef
from permtrail.parsers.cloud import CloudRole
from permtrail.parsers.exposure import Exposure
from permtrail.parsers.loader import LoadedDocument
from permtrail.parsers.network import (
    AdmissionEnforcement,
    NetworkCoverage,
    NetworkPolicyDef,
)
from permtrail.parsers.rbac import Grant, RBACIndex, SubjectRef
from permtrail.parsers.workloads import WorkloadDef


@dataclass(frozen=True)
class AnalysisOptions:
    """Scan-time knobs. All defaults are the CLI defaults."""

    #: ``--ignore-system`` is on by default, i.e. system subjects are excluded.
    include_system: bool = False
    #: Empty means every namespace.
    namespaces: tuple[str, ...] = ()
    max_depth: int = 6
    alternates: int = 2
    #: Cap on edges from one grant to targets that lead nowhere. A ``create pods``
    #: grant in a namespace with 400 powerless ServiceAccounts should not add 400
    #: edges. Targets that can lead somewhere are never capped, so the limit
    #: cannot hide a path; the finding records the full count.
    fan_out_cap: int = 25

    def in_scope(self, namespace: str | None) -> bool:
        if not self.namespaces:
            return True
        if namespace is None:
            return True  # cluster-scoped resources are always in scope
        return namespace in self.namespaces


def _about_system_subject(finding: Finding) -> bool:
    if finding.resource_kind not in ("ServiceAccount", "User", "Group"):
        return False
    return SubjectRef(
        finding.resource_kind, finding.resource_name, finding.resource_namespace
    ).is_system


@dataclass(frozen=True)
class CloudLink:
    """A ServiceAccount that becomes a cloud identity."""

    node: NodeRef
    justification: str
    confidence: Confidence
    evidence: Evidence
    role: CloudRole | None = None


@dataclass
class AnalysisContext:
    """Everything a rule needs, and nothing it does not."""

    graph: PrivilegeGraph
    rbac: RBACIndex
    workloads: list[WorkloadDef]
    policies: list[NetworkPolicyDef]
    coverage: NetworkCoverage
    admission: AdmissionEnforcement
    documents: list[LoadedDocument]
    exposures: dict[str, Exposure] = field(default_factory=dict)
    options: AnalysisOptions = field(default_factory=AnalysisOptions)
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    # -- derived indices, built once in __post_init__ ----------------------
    workloads_by_namespace: dict[str, list[WorkloadDef]] = field(default_factory=dict)
    workloads_by_sa: dict[str, list[WorkloadDef]] = field(default_factory=dict)
    sa_of_workload: dict[str, str] = field(default_factory=dict)
    #: Node ids of workloads whose containers hold a usable API token.
    token_bearing: set[str] = field(default_factory=set)
    #: Node ids of ServiceAccounts worth becoming. Filled by delegation.prepare,
    #: which knows which permissions produce an edge.
    useful_accounts: set[str] = field(default_factory=set)
    #: (namespace, name) of an account -> the cloud identities it can become. Filled by
    #: rules.external before any other rule runs.
    cloud_links: dict[tuple[str, str], list[CloudLink]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for workload in self.workloads:
            self.workloads_by_namespace.setdefault(workload.namespace, []).append(workload)
            sa_node = workload.service_account_node()
            self.workloads_by_sa.setdefault(sa_node.id, []).append(workload)
            self.sa_of_workload[workload.to_node().id] = sa_node.id
            if self.token_mounted(workload) or workload.mounts_projected_token():
                self.token_bearing.add(workload.to_node().id)
        for bucket in self.workloads_by_namespace.values():
            bucket.sort(key=lambda w: (w.kind, w.name))
        for bucket in self.workloads_by_sa.values():
            bucket.sort(key=lambda w: (w.namespace, w.kind, w.name))

    # -- helpers -----------------------------------------------------------

    def add_edge(self, edge: Edge) -> bool:
        return self.graph.add_edge(edge)

    def add_finding(self, finding: Finding) -> None:
        """Record a finding, unless it is about an ignored system subject.

        System subjects still take part in the graph - a path *through* a
        kube-system controller is as real as any other - they are just not
        reported on in their own right.
        """
        if not self.options.include_system and _about_system_subject(finding):
            return
        self.findings.append(finding)

    # -- tokens and targets ------------------------------------------------

    def token_mounted(self, workload: WorkloadDef) -> bool:
        """Does the ServiceAccount token reach this workload's containers?

        The pod spec wins; the ServiceAccount's own setting is the fallback, and
        Kubernetes' default is yes.
        """
        if workload.automount_token is not None:
            return workload.automount_token
        account = self.rbac.service_accounts.get(
            (workload.namespace, workload.service_account_name)
        )
        return account is None or account.automount_token is not False

    def leads_somewhere(self, target: NodeRef | WorkloadDef) -> bool:
        """Can anything at all be reached from this target?

        Used to decide which targets the fan-out cap may drop, so it must never
        say no when the answer is yes.
        """
        if isinstance(target, NodeRef):
            return target.id in self.useful_accounts
        return bool(
            target.service_account_node().id in self.useful_accounts
            or target.reaches_node()
            or target.secret_volumes()
            or any(c.secret_refs for c in target.containers)
        )

    def scoped_namespaces(self, grant: Grant) -> list[str]:
        """Namespaces a grant reaches, filtered by ``--namespace``."""
        namespaces = self.rbac.scope_namespaces(grant)
        if self.options.namespaces:
            namespaces = [ns for ns in namespaces if ns in self.options.namespaces]
        return namespaces

    def subject_in_scope(self, subject: SubjectRef) -> bool:
        if not self.options.include_system and subject.is_system:
            return False
        if subject.kind == "ServiceAccount":
            return self.options.in_scope(subject.namespace)
        return True

    def grant_in_scope(self, grant: Grant) -> bool:
        """In scope for the *graph*. System subjects are: see add_finding."""
        subject = grant.subject
        if subject.kind == "ServiceAccount" and not self.options.in_scope(subject.namespace):
            return False
        return grant.namespace is None or self.options.in_scope(grant.namespace)

    def service_accounts_in(self, namespace: str) -> list[NodeRef]:
        """Every account a subject could become here, system ones included."""
        return [sa.to_node() for sa in self.rbac.service_accounts_in(namespace)]

    def workloads_in(self, namespace: str) -> list[WorkloadDef]:
        return self.workloads_by_namespace.get(namespace, [])

    def source_subjects(self) -> list[NodeRef]:
        """Every subject worth starting a path search from."""
        nodes: dict[str, NodeRef] = {}
        for subject in self.rbac.subjects(include_system=self.options.include_system):
            if not self.subject_in_scope(subject):
                continue
            node = subject.to_node()
            nodes[node.id] = node
        for sa in self.rbac.all_service_accounts(include_system=self.options.include_system):
            if not self.options.in_scope(sa.namespace):
                continue
            node = sa.to_node()
            nodes[node.id] = node
        return sorted(nodes.values(), key=lambda n: n.sort_key)
