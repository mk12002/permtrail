"""The node, edge, path and finding vocabulary of Permtrail.

Everything in this module is deliberately small, immutable where practical, and
carries a **stable sort key**. Determinism is a product property: two scans of
the same input must produce byte-identical reports, which means every collection
Permtrail emits is sorted by an explicit key defined here rather than by insertion
order.

Nothing in this module imports anything else from Permtrail.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from functools import cached_property
from typing import Any

# --------------------------------------------------------------------------
# Enumerations
# --------------------------------------------------------------------------


class NodeType(enum.StrEnum):
    """Kinds of node in the privilege graph."""

    SUBJECT = "Subject"
    ROLE = "Role"
    WORKLOAD = "Workload"
    NAMESPACE = "Namespace"
    SECRET = "Secret"
    NODE = "Node"
    CLUSTER_ADMIN = "ClusterAdmin"
    CLOUD_IDENTITY = "CloudIdentity"
    #: Everything in the cloud account a role belongs to.
    CLOUD_ADMIN = "CloudAdmin"
    CI_JOB = "CIJob"
    #: Somebody who can only open a pull request, an issue or a comment.
    OUTSIDER = "Outsider"



class EdgeType(enum.StrEnum):
    """Kinds of edge in the privilege graph.

    ``BINDS_TO`` and ``GRANTS`` are *provenance* edges: they record where a
    subject's permissions came from so a report can cite them. They are not
    traversed during path finding (see :data:`TRAVERSABLE_EDGE_TYPES`), because
    every capability they express is already re-expressed as a derived ``CAN_*``
    edge, and traversing both would emit the same escalation twice.
    """

    BINDS_TO = "BINDS_TO"
    GRANTS = "GRANTS"
    RUNS_AS = "RUNS_AS"
    MOUNTS = "MOUNTS"
    CAN_CREATE = "CAN_CREATE"
    CAN_EXEC = "CAN_EXEC"
    CAN_READ_SECRET = "CAN_READ_SECRET"
    CAN_IMPERSONATE = "CAN_IMPERSONATE"
    CAN_BIND = "CAN_BIND"
    CAN_ESCALATE = "CAN_ESCALATE"
    REACHES_NODE = "REACHES_NODE"
    #: Membership of a group the API server assigns implicitly.
    MEMBER_OF = "MEMBER_OF"
    #: Cloud workload identity: the ServiceAccount maps to a cloud IAM identity.
    ASSUMES_CLOUD_IDENTITY = "ASSUMES_CLOUD_IDENTITY"
    #: An outsider gets their code or commands into a CI job.
    CAN_TRIGGER = "CAN_TRIGGER"
    #: The cluster takes this identity for that subject.
    AUTHENTICATES_AS = "AUTHENTICATES_AS"
    #: Holds everything in the cluster, or in the cloud account.
    ADMINISTERS = "ADMINISTERS"



#: Edge types that path finding walks. See :class:`EdgeType` for why the
#: provenance edges are excluded.
TRAVERSABLE_EDGE_TYPES: frozenset[EdgeType] = frozenset(
    {
        EdgeType.RUNS_AS,
        EdgeType.MOUNTS,
        EdgeType.CAN_CREATE,
        EdgeType.CAN_EXEC,
        EdgeType.CAN_READ_SECRET,
        EdgeType.CAN_IMPERSONATE,
        EdgeType.CAN_BIND,
        EdgeType.CAN_ESCALATE,
        EdgeType.REACHES_NODE,
        EdgeType.MEMBER_OF,
        EdgeType.ASSUMES_CLOUD_IDENTITY,
        EdgeType.CAN_TRIGGER,
        EdgeType.AUTHENTICATES_AS,
        EdgeType.ADMINISTERS,
    }
)


class Confidence(enum.StrEnum):
    """How certain Permtrail is that an edge or finding is real.

    ``HIGH``   - follows directly from the manifests (a RoleBinding grants
                 exactly what the Role says).
    ``MEDIUM`` - depends on a stated assumption (e.g. no admission controller
                 blocking privileged pods was found in the input).
    ``LOW``    - depends on cluster state Permtrail cannot see.
    """

    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @property
    def rank(self) -> int:
        return {"HIGH": 0, "MEDIUM": 1, "LOW": 2}[self.value]



class Severity(enum.StrEnum):
    """Intrinsic seriousness of a finding, independent of any path."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        return {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}[self.value]



class Priority(enum.StrEnum):
    """Action priority: severity *after* graph context is taken into account."""

    P0 = "P0"
    P1 = "P1"
    P2 = "P2"
    P3 = "P3"

    @property
    def rank(self) -> int:
        return int(self.value[1])

    @classmethod
    def from_rank(cls, rank: int) -> Priority:
        return cls(f"P{max(0, min(3, rank))}")



class TerminalCriticality(enum.StrEnum):
    """How bad it is to arrive at a given terminal node."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"

    @property
    def rank(self) -> int:
        return {"CRITICAL": 0, "HIGH": 1}[self.value]


# --------------------------------------------------------------------------
# Graph vocabulary
# --------------------------------------------------------------------------

#: Namespace sentinel meaning "cluster scope" (no namespace).
CLUSTER_SCOPE = "*cluster*"

#: Name used for the synthetic secret node representing "every secret in scope".
ALL_SECRETS = "<all secrets>"

#: Name of the node for Secrets a validating webhook would be sent: those created or
#: updated after it is installed. Less than :data:`ALL_SECRETS`, so never critical.
FUTURE_SECRETS = "<secrets written from now on>"


@dataclass(frozen=True, order=True)
class NodeRef:
    """A node in the privilege graph.

    ``subkind`` distinguishes varieties within a node type: ``ServiceAccount`` /
    ``User`` / ``Group`` for subjects, ``Deployment`` / ``Pod`` / ... for
    workloads, ``Role`` / ``ClusterRole`` for roles.
    """

    node_type: NodeType
    name: str
    namespace: str | None = None
    subkind: str | None = None

    @cached_property
    def id(self) -> str:
        """Stable, human-readable identifier. Used as the graph key."""
        ns = self.namespace if self.namespace is not None else CLUSTER_SCOPE
        sub = self.subkind or "-"
        return f"{self.node_type.value}/{sub}/{ns}/{self.name}"

    @property
    def sort_key(self) -> tuple[str, str, str, str]:
        return (
            self.node_type.value,
            self.namespace if self.namespace is not None else CLUSTER_SCOPE,
            self.subkind or "",
            self.name,
        )

    def label(self) -> str:
        """Short label for reports and diagrams."""
        if self.node_type is NodeType.CLUSTER_ADMIN:
            return "cluster-admin"
        if self.node_type is NodeType.CLOUD_IDENTITY:
            return f"{self.subkind} {self.name}"
        if self.node_type is NodeType.CLOUD_ADMIN:
            return "AWS account administrator"
        if self.node_type is NodeType.OUTSIDER:
            return "outsider"
        if self.node_type is NodeType.NODE:
            return f"node:{self.name}" if self.name != "*" else "cluster nodes"
        if self.node_type is NodeType.SECRET:
            scope = self.namespace or "cluster-wide"
            return f"secrets({scope}): {self.name}"
        if self.namespace:
            return f"{self.subkind or self.node_type.value} {self.namespace}/{self.name}"
        return f"{self.subkind or self.node_type.value} {self.name}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "type": self.node_type.value,
            "kind": self.subkind,
            "name": self.name,
            "namespace": self.namespace,
            "label": self.label(),
        }

    # -- constructors for the common node shapes ---------------------------

    @staticmethod
    def service_account(name: str, namespace: str) -> NodeRef:
        return NodeRef(NodeType.SUBJECT, name, namespace, "ServiceAccount")

    @staticmethod
    def user(name: str) -> NodeRef:
        return NodeRef(NodeType.SUBJECT, name, None, "User")

    @staticmethod
    def group(name: str) -> NodeRef:
        return NodeRef(NodeType.SUBJECT, name, None, "Group")

    @staticmethod
    def role(name: str, namespace: str | None, cluster_role: bool = False) -> NodeRef:
        return NodeRef(
            NodeType.ROLE, name, namespace, "ClusterRole" if cluster_role else "Role"
        )

    @staticmethod
    def workload(kind: str, name: str, namespace: str) -> NodeRef:
        return NodeRef(NodeType.WORKLOAD, name, namespace, kind)

    @staticmethod
    def secret(name: str, namespace: str | None) -> NodeRef:
        return NodeRef(NodeType.SECRET, name, namespace, "Secret")

    @staticmethod
    def node_host(name: str = "*") -> NodeRef:
        return NodeRef(NodeType.NODE, name, None, "Node")

    @staticmethod
    def cloud_identity(provider: str, name: str) -> NodeRef:
        return NodeRef(NodeType.CLOUD_IDENTITY, name, None, provider)

    @staticmethod
    def cloud_admin() -> NodeRef:
        return NodeRef(NodeType.CLOUD_ADMIN, "administrator", None, "AWS account")

    @staticmethod
    def ci_job(name: str, file: str) -> NodeRef:
        return NodeRef(NodeType.CI_JOB, f"{name} ({file})", None, "CI job")

    @staticmethod
    def outsider() -> NodeRef:
        return NodeRef(NodeType.OUTSIDER, "anyone outside the project", None, "Outsider")

    @staticmethod
    def cluster_admin() -> NodeRef:
        return NodeRef(NodeType.CLUSTER_ADMIN, "cluster-admin", None, "ClusterAdmin")


@dataclass(frozen=True, order=True)
class Evidence:
    """Where a claim came from: a real file, a real line, a real resource."""

    file: str
    line: int
    resource_ref: str

    def to_dict(self) -> dict[str, Any]:
        return {"file": self.file, "line": self.line, "resourceRef": self.resource_ref}

    def location(self) -> str:
        return f"{self.file}:{self.line}"


@dataclass(frozen=True)
class Edge:
    """A directed privilege relation.

    ``justification`` is mandatory and appears **verbatim** in every report.
    An edge a reader cannot follow is a defect, not a finding.
    """

    source: NodeRef
    target: NodeRef
    edge_type: EdgeType
    justification: str
    confidence: Confidence
    evidence: Evidence
    rule_id: str = ""

    def __post_init__(self) -> None:
        if not self.justification.strip():
            raise ValueError(
                f"edge {self.source.id} -> {self.target.id} has no justification; "
                "every edge must be explainable"
            )

    @property
    def key(self) -> str:
        return f"{self.source.id}|{self.edge_type.value}|{self.target.id}|{self.rule_id}"

    @property
    def sort_key(self) -> tuple[Any, ...]:
        return (
            self.target.sort_key,
            self.edge_type.value,
            self.rule_id,
            self.confidence.rank,
            self.evidence.file,
            self.evidence.line,
        )

    @property
    def traversable(self) -> bool:
        return self.edge_type in TRAVERSABLE_EDGE_TYPES

    def to_dict(self) -> dict[str, Any]:
        return {
            "from": self.source.to_dict(),
            "to": self.target.to_dict(),
            "edgeType": self.edge_type.value,
            "justification": self.justification,
            "confidence": self.confidence.value,
            "ruleId": self.rule_id,
            "evidence": self.evidence.to_dict(),
        }


@dataclass(frozen=True)
class Path:
    """An ordered chain of edges from a source subject to a terminal node."""

    edges: tuple[Edge, ...]

    def __post_init__(self) -> None:
        if not self.edges:
            raise ValueError("a Path must contain at least one edge")

    @property
    def source(self) -> NodeRef:
        return self.edges[0].source

    @property
    def terminal(self) -> NodeRef:
        return self.edges[-1].target

    @property
    def length(self) -> int:
        """Number of hops. A two-hop path is worse than a five-hop path."""
        return len(self.edges)

    @property
    def nodes(self) -> tuple[NodeRef, ...]:
        return (self.source,) + tuple(e.target for e in self.edges)

    @property
    def confidence(self) -> Confidence:
        """A chain is only as certain as its least certain link."""
        worst = max(e.confidence.rank for e in self.edges)
        return {0: Confidence.HIGH, 1: Confidence.MEDIUM, 2: Confidence.LOW}[worst]

    @property
    def id(self) -> str:
        return "->".join([self.source.id] + [f"{e.edge_type.value}:{e.target.id}" for e in self.edges])

    @property
    def sort_key(self) -> tuple[Any, ...]:
        return (
            self.length,
            self.confidence.rank,
            self.terminal.sort_key,
            self.source.sort_key,
            self.id,
        )

    def narrative(self) -> str:
        """One plain-English sentence describing the whole chain."""
        hops = " -> ".join(n.label() for n in self.nodes)
        return f"{hops} ({self.length} step{'s' if self.length != 1 else ''})"

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "source": self.source.to_dict(),
            "terminal": self.terminal.to_dict(),
            "length": self.length,
            "confidence": self.confidence.value,
            "summary": self.narrative(),
            "edges": [e.to_dict() for e in self.edges],
        }


# --------------------------------------------------------------------------
# Findings and report
# --------------------------------------------------------------------------


@dataclass
class PathContext:
    """What the graph knows about the resource a finding sits on."""

    on_path: bool = False
    shortest_path_length: int | None = None
    terminal_criticality: TerminalCriticality | None = None
    terminal_label: str | None = None
    #: True when the finding is on a *workload* whose ServiceAccount is on a
    #: path, rather than on the path-walking subject itself. This is the
    #: cross-linkage case.
    cross_linked: bool = False
    corroborating_rules: tuple[str, ...] = ()
    #: True when this finding's subject already holds cluster-admin. An
    #: escalation rule firing on such a subject is arithmetically true and
    #: practically meaningless - there is nothing left to escalate to - so it is
    #: demoted rather than allowed to bury the binding that granted admin.
    already_admin: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "onPath": self.on_path,
            "shortestPathLength": self.shortest_path_length,
            "terminalCriticality": (
                self.terminal_criticality.value if self.terminal_criticality else None
            ),
            "terminal": self.terminal_label,
            "crossLinked": self.cross_linked,
            "alreadyClusterAdmin": self.already_admin,
            "corroboratingRules": list(self.corroborating_rules),
        }


@dataclass
class Finding:
    """One detection against one concrete resource."""

    rule_id: str
    title: str
    description: str
    severity: Severity
    confidence: Confidence
    resource_kind: str
    resource_name: str
    resource_namespace: str | None
    evidence: Evidence
    remediation: str
    #: The graph node this finding is *about*, when there is one. Used for
    #: cross-linkage and for the on-path flag.
    node: NodeRef | None = None
    #: Whether the offending grant is cluster-scoped. Feeds the risk model.
    cluster_scoped: bool = False
    priority: Priority = Priority.P3
    path_context: PathContext = field(default_factory=PathContext)
    #: Free-form, already-redacted detail shown in reports.
    details: tuple[str, ...] = ()
    #: Overrides the rule's base priority, for custom rules and for the cases
    #: where one rule covers grants of very different reach.
    base_priority: Priority | None = None

    @property
    def place(self) -> str:
        """``namespace/name``, ``cluster/name``, or the name of a thing outside the cluster."""
        if self.node is not None and self.node.node_type in (
            NodeType.CI_JOB,
            NodeType.CLOUD_IDENTITY,
        ):
            return self.resource_name
        return f"{self.resource_namespace or 'cluster'}/{self.resource_name}"

    @property
    def id(self) -> str:
        ns = self.resource_namespace or CLUSTER_SCOPE
        return f"{self.rule_id}:{self.resource_kind}/{ns}/{self.resource_name}:{self.evidence.location()}"

    @property
    def fingerprint(self) -> str:
        """Line-independent identity, for comparing two scans.

        Deliberately excludes the file and line: adding a comment above a Role
        shifts every line below it, and a diff that called that a *new* finding
        would be useless in a pull request.
        """
        ns = self.resource_namespace or CLUSTER_SCOPE
        # A grant widened from one namespace to the whole cluster is a change
        # worth reporting, even though the rule and the subject are the same.
        scope = "@cluster" if self.cluster_scoped else ""
        return f"{self.rule_id}:{self.resource_kind}/{ns}/{self.resource_name}{scope}"

    @property
    def sort_key(self) -> tuple[Any, ...]:
        return (
            self.priority.rank,
            self.severity.rank,
            self.confidence.rank,
            self.rule_id,
            self.resource_namespace or CLUSTER_SCOPE,
            self.resource_kind,
            self.resource_name,
            self.evidence.file,
            self.evidence.line,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "fingerprint": self.fingerprint,
            "ruleId": self.rule_id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "priority": self.priority.value,
            "resource": {
                "kind": self.resource_kind,
                "name": self.resource_name,
                "namespace": self.resource_namespace,
                "clusterScoped": self.cluster_scoped,
            },
            "evidence": self.evidence.to_dict(),
            "remediation": self.remediation,
            "details": list(self.details),
            "graph": self.path_context.to_dict(),
        }


@dataclass(frozen=True)
class SuppressedFinding:
    """A finding someone accepted in writing. Reported, never counted by a gate."""

    finding: Finding
    reason: str
    expires: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding": self.finding.to_dict(),
            "reason": self.reason,
            "expires": self.expires,
        }


@dataclass(frozen=True)
class FixStep:
    """One binding to remove or narrow, and what that was measured to achieve."""

    binding: str
    evidence: Evidence
    role: str
    subjects: tuple[str, ...]
    routes_closed: int
    routes_remaining: int
    score_after: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "binding": self.binding,
            "evidence": self.evidence.to_dict(),
            "role": self.role,
            "subjects": list(self.subjects),
            "routesClosed": self.routes_closed,
            "routesRemaining": self.routes_remaining,
            "postureScoreAfter": self.score_after,
        }


@dataclass
class ScanStats:
    """Counts, so a reader can tell what Permtrail actually saw."""

    files_scanned: int = 0
    documents_parsed: int = 0
    documents_failed: int = 0
    resources_by_kind: dict[str, int] = field(default_factory=dict)
    unknown_kinds: dict[str, int] = field(default_factory=dict)
    nodes: int = 0
    edges: int = 0
    traversal_truncated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "filesScanned": self.files_scanned,
            "documentsParsed": self.documents_parsed,
            "documentsFailed": self.documents_failed,
            "resourcesByKind": dict(sorted(self.resources_by_kind.items())),
            "unknownKinds": dict(sorted(self.unknown_kinds.items())),
            "graphNodes": self.nodes,
            "graphEdges": self.edges,
            "traversalTruncated": self.traversal_truncated,
        }


#: Appendix D - stated verbatim in every report, because silently assuming
#: these would be dishonest.
ASSUMPTIONS: tuple[str, ...] = (
    "Analysis covers only the manifests provided. RBAC or workloads that exist "
    "in the cluster but are absent from this input are invisible to Permtrail.",
    "Admission enforcement (PodSecurity, Kyverno, Gatekeeper) is assumed absent "
    "unless a policy resource is present in the input. Rule E2's confidence "
    "reflects this assumption.",
    "ClusterRoles Kubernetes ships (cluster-admin, admin, edit, view and the system: "
    "roles) are resolved from their upstream definitions unless the manifests declare "
    "their own. Aggregated ClusterRoles are resolved from those plus the provided "
    "manifests; a ClusterRole that exists only in the cluster is not seen.",
    "Paths describe permission-derived possibility, not observed activity. "
    "Permtrail reports the path; it never walks it.",
    "A clean scan is evidence, not proof.",
)


@dataclass
class Report:
    """The complete result of one scan."""

    target: str
    version: str
    timestamp: str
    findings: list[Finding] = field(default_factory=list)
    paths: list[Path] = field(default_factory=list)
    stats: ScanStats = field(default_factory=ScanStats)
    posture_score: int = 100
    posture_formula: str = ""
    warnings: list[str] = field(default_factory=list)
    assumptions: tuple[str, ...] = ASSUMPTIONS
    max_depth: int = 6
    #: Where the scanned tree sits relative to the working directory. Evidence is
    #: relative to the scan target; SARIF viewers need it relative to the repo.
    source_prefix: str = ""
    suppressed: list[SuppressedFinding] = field(default_factory=list)
    #: The fewest bindings found to close the most routes. Empty when not asked for.
    fix_plan: list[FixStep] = field(default_factory=list)
    #: Rule specs from user configuration, so emitters can describe them.
    custom_rules: tuple[Any, ...] = ()
    #: Files that were not read, or only in part.
    unread: list[str] = field(default_factory=list)

    @property
    def coverage(self) -> str:
        """``complete``, ``partial`` (something was not read) or ``none``.

        ``none`` means there was nothing to judge: no resource of a kind
        Permtrail analyzes. Such a result must never look like a clean one.
        """
        if self.stats.documents_parsed <= sum(self.stats.unknown_kinds.values()):
            return "none"
        return "partial" if self.unread else "complete"

    @property
    def score(self) -> int | None:
        """The posture score to show, or ``None`` when one would mislead."""
        if self.coverage == "none" or (self.coverage == "partial" and self.posture_score == 100):
            return None
        return self.posture_score

    def coverage_note(self) -> str:
        """What was not analyzed, in one or two sentences. Empty when complete."""
        if self.coverage == "complete":
            return ""
        named = ", ".join(self.unread[:3])
        if len(self.unread) > 3:
            named += f" and {len(self.unread) - 3} more"
        if self.coverage == "partial":
            return (
                f"Partial result: {len(self.unread)} file(s) could not be read in full "
                f"({named}), so escalation paths may be missing."
            )
        if self.unread:
            return f"Nothing was analyzed: {len(self.unread)} file(s) could not be read ({named})."
        if self.stats.documents_parsed:
            return (
                f"Nothing was analyzed: none of the {self.stats.documents_parsed} resource(s) "
                "found is a kind Permtrail checks, such as roles, bindings and workloads."
            )
        return (
            "Nothing was analyzed. No Kubernetes resources were found: Permtrail reads .yaml, "
            ".yml and .json manifests, so check the path, or render the chart first "
            "(helm template)."
        )

    def sort(self) -> None:
        """Impose the canonical ordering. Called before every emit."""
        self.findings.sort(key=lambda f: f.sort_key)
        self.paths.sort(key=lambda p: p.sort_key)
        self.warnings.sort()

    def counts_by_priority(self) -> dict[str, int]:
        counts = {p.value: 0 for p in Priority}
        for f in self.findings:
            counts[f.priority.value] += 1
        return counts

    def counts_by_severity(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts

    def critical_paths(self) -> list[Path]:
        """Paths that terminate at a CRITICAL terminal."""
        return [
            p
            for p in self.paths
            if p.terminal.node_type
            in (NodeType.CLUSTER_ADMIN, NodeType.NODE, NodeType.CLOUD_ADMIN)
            or (
                p.terminal.node_type is NodeType.SECRET
                and p.terminal.namespace is None
                and p.terminal.name != FUTURE_SECRETS
            )
        ]

    def headline_path(self) -> Path | None:
        """The path a report should lead with: one that an outsider can start, else the
        shortest and most certain."""
        criticals = self.critical_paths()
        if not criticals:
            return self.paths[0] if self.paths else None
        return min(
            criticals, key=lambda p: (p.source.node_type is not NodeType.OUTSIDER, p.sort_key)
        )

    def worst_priority(self) -> Priority | None:
        if not self.findings:
            return None
        return min((f.priority for f in self.findings), key=lambda p: p.rank)
