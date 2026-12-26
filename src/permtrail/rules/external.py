"""Where a path begins and ends outside the cluster: CI on one side, AWS on the other.

RBAC explains the middle of an attack. This joins it to what surrounds it:

* an outsider takes over a CI job (from a Pipeward report);
* the job logs in to a cloud role, or to the cluster as a ServiceAccount;
* a role is accepted by the cluster (EKS access entry, or the aws-auth ConfigMap);
* a ServiceAccount becomes a role (IRSA or EKS Pod Identity), when the trust policy lets it;
* a role administers the AWS account.

Everything comes from files. A link that depends on something the files do not show is
MEDIUM or LOW, and its text says what is assumed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from permtrail.core.models import (
    ALL_SECRETS,
    Confidence,
    Edge,
    EdgeType,
    Evidence,
    NodeRef,
    Path,
    Severity,
)
from permtrail.parsers.cloud import (
    CloudConfig,
    CloudRole,
    ClusterAccess,
    Trust,
    mapped_roles,
    role_name,
    same_name,
)
from permtrail.parsers.loader import parse_yaml_text
from permtrail.parsers.pipeline import CIJob
from permtrail.parsers.rbac import MASTERS_GROUP, ServiceAccountDef
from permtrail.rules import catalog
from permtrail.rules.context import AnalysisContext

AWS_ROLE = "AWS IAM role"

#: EKS access policies that hand out the whole cluster.
_CLUSTER_ADMIN_POLICIES = frozenset({"AmazonEKSClusterAdminPolicy"})
#: EKS access policies that include reading Secrets.
_SECRET_POLICIES = frozenset(
    {
        "AmazonEKSClusterAdminPolicy",
        "AmazonEKSAdminPolicy",
        "AmazonEKSEditPolicy",
        "AmazonEKSAdminViewPolicy",
        "AmazonEKSSecretAdminPolicy",
    }
)


@dataclass
class ExternalInput:
    """What the scan was given besides manifests."""

    cloud: CloudConfig = field(default_factory=CloudConfig)
    jobs: list[CIJob] = field(default_factory=list)
    #: ``org/repo`` whose workflows the Pipeward report is about.
    repository: str = ""
    #: ``namespace/name`` of the accounts a pipeline deploys with.
    deploy_accounts: tuple[str, ...] = ()


@dataclass(frozen=True)
class CloudLink:
    """A ServiceAccount that becomes a cloud identity."""

    node: NodeRef
    justification: str
    confidence: Confidence
    evidence: Evidence
    role: CloudRole | None = None


class External:
    """Joins the outside input to one scan's graph."""

    def __init__(self, ctx: AnalysisContext, given: ExternalInput) -> None:
        self.ctx = ctx
        self.given = given
        self.cloud = given.cloud
        self.warnings: list[str] = []
        self.access = [*given.cloud.access, *_aws_auth(ctx)]
        #: Full ARNs seen anywhere, so that one role is one node.
        self.arns: dict[str, set[str]] = {}
        for account in ctx.rbac.service_accounts.values():
            for provider, identity in account.cloud_identities:
                if provider == AWS_ROLE:
                    self.arns.setdefault(role_name(identity), set()).add(identity)
        for job in given.jobs:
            for provider, identity in job.identities:
                if provider == AWS_ROLE:
                    self.arns.setdefault(role_name(identity), set()).add(identity)
        unresolved = given.cloud.unresolved
        if unresolved:
            self.warnings.append(
                f"{len(unresolved)} role(s) or access entries in the Terraform input depend on "
                "values that are not written there, so a path through them may be missing: "
                + ", ".join(unresolved[:5])
                + (", ..." if len(unresolved) > 5 else "")
                + ". A plan does not know what AWS will assign. The folder with the .tf files, or "
                "'terraform show -json' of the state, usually does."
            )
        self._links()

    # -- one node per role -------------------------------------------------

    def nodes(self, name: str) -> list[NodeRef]:
        """The graph nodes for a role's name: its ARNs when known, else the name."""
        found = self.arns.get(name)
        if not found:
            alike = {n for n in self.arns if same_name(n, name)}
            found = self.arns[alike.pop()] if len(alike) == 1 else {name}
        return [NodeRef.cloud_identity(AWS_ROLE, identity) for identity in sorted(found)]

    # -- ServiceAccount -> role --------------------------------------------

    def _links(self) -> None:
        """Fill ``ctx.cloud_links``, which the C1 rule and the fan-out cap also read."""
        links = self.ctx.cloud_links
        for key, account in sorted(self.ctx.rbac.service_accounts.items()):
            made: dict[str, CloudLink] = {}
            for provider, identity in account.cloud_identities:
                link = self._annotated(account, provider, identity)
                if link is not None:
                    made[link.node.id] = link
            for item in self.cloud.pod_identities:
                if (item.namespace, item.account) != key:
                    continue
                roles = self.cloud.find(item.role)
                for node in self.nodes(item.role):
                    made[node.id] = CloudLink(
                        node,
                        f"An EKS Pod Identity association gives pods that run as ServiceAccount "
                        f"{item.namespace}/{item.account} the AWS role {role_name(node.name)}. "
                        "No annotation shows this. It holds for the cluster that the "
                        "association names.",
                        Confidence.MEDIUM,
                        item.evidence,
                        roles[0] if roles else None,
                    )
            for role in self.cloud.roles:
                trust = next(
                    (t for t in role.ways_in("accounts") if t.accepts(f"{key[0]}:{key[1]}")), None
                )
                if trust is None:
                    continue
                for node in self.nodes(role.name):
                    if node.id not in made:
                        made[node.id] = CloudLink(
                            node,
                            f"The trust policy of the AWS role {role.name} accepts "
                            f"{_accounts(trust)}, so a pod that runs as {key[0]}/{key[1]} can "
                            "request a token for it. The ServiceAccount itself is not annotated. "
                            "This holds if the policy names this cluster's OIDC provider.",
                            Confidence.LOW if trust.limited else Confidence.MEDIUM,
                            role.evidence,
                            role,
                        )
            if made:
                links[key] = [made[k] for k in sorted(made)]

    def _annotated(
        self, account: ServiceAccountDef, provider: str, identity: str
    ) -> CloudLink | None:
        node = NodeRef.cloud_identity(provider, identity)
        name = f"{account.namespace}/{account.name}"
        roles = self.cloud.find(role_name(identity)) if provider == AWS_ROLE else []
        if roles:
            value = f"{account.namespace}:{account.name}"
            accepting = [
                (role, trust)
                for role in roles
                for trust in role.ways_in("accounts")
                if trust.accepts(value)
            ]
            if accepting:
                role, trust = min(accepting, key=lambda pair: pair[1].limited)
                return CloudLink(
                    node,
                    f"ServiceAccount {name} is annotated for the AWS role {role.name}, and that "
                    f"role's trust policy ({role.evidence.location()}) accepts {_accounts(trust)}. "
                    "Anything holding this account's token can become the role.",
                    Confidence.MEDIUM if trust.limited or "${" in role.name else Confidence.HIGH,
                    account.evidence,
                    role,
                )
            if all(r.trust_known for r in roles) and not any(r.ways_in("pods") for r in roles):
                self.warnings.append(
                    f"ServiceAccount {name} is annotated for the AWS role {role_name(identity)}, "
                    f"but the trust policy at {roles[0].evidence.location()} does not accept it. "
                    "No path is drawn there. If the policy is right, the annotation does nothing."
                )
                return None
        return CloudLink(
            node,
            f"ServiceAccount {name} is annotated for workload identity as {provider} {identity}. "
            "Anything holding this account's token can exchange it for that cloud identity's "
            "credentials, provided the cloud side trusts the account. "
            + (
                "Its trust policy could not be read in full."
                if roles
                else "What the identity may do is decided by cloud IAM, which Permtrail reads "
                "only when it is given with --terraform."
            ),
            Confidence.MEDIUM,
            account.evidence,
            roles[0] if roles else None,
        )

    # -- all edges ---------------------------------------------------------

    def derive(self) -> None:
        for key, links in sorted(self.ctx.cloud_links.items()):
            account = self.ctx.rbac.service_accounts[key]
            if not self.ctx.options.in_scope(account.namespace):
                continue
            for link in links:
                self._edge(
                    account.to_node(),
                    link.node,
                    EdgeType.ASSUMES_CLOUD_IDENTITY,
                    link.justification,
                    link.confidence,
                    link.evidence,
                    "C1",
                )
        for access in self.access:
            self._cluster_access(access)
        for role in self.cloud.roles:
            self._role(role)
        for job in self.given.jobs:
            self._job(job)
        for name in self.given.deploy_accounts:
            namespace, _, account_name = name.partition("/")
            if (namespace, account_name) not in self.ctx.rbac.service_accounts:
                self.warnings.append(
                    f"--deploy-account {name} is not in the manifests, so what the pipeline can "
                    "do with it is not known."
                )

    def _edge(
        self,
        source: NodeRef,
        target: NodeRef,
        edge_type: EdgeType,
        justification: str,
        confidence: Confidence,
        evidence: Evidence,
        rule_id: str,
    ) -> None:
        if source.id == target.id:
            return
        self.ctx.add_edge(
            Edge(source, target, edge_type, justification, confidence, evidence, rule_id)
        )

    def _cluster_access(self, access: ClusterAccess) -> None:
        """Role -> what the cluster takes it for."""
        role = f"AWS role {access.role}"
        assumed = "This holds if the manifests are for the same cluster."
        for source in self.nodes(access.role):
            for group in access.groups:
                admin = group == MASTERS_GROUP
                self._edge(
                    source,
                    NodeRef.cluster_admin() if admin else NodeRef.group(group),
                    EdgeType.ADMINISTERS if admin else EdgeType.AUTHENTICATES_AS,
                    f"The cluster places the {role} in the group {group}"
                    + (", whose members bypass RBAC. " if admin else ". ")
                    + assumed,
                    Confidence.MEDIUM,
                    access.evidence,
                    "",
                )
            if access.username and "{{" not in access.username:
                self._edge(
                    source,
                    NodeRef.user(access.username),
                    EdgeType.AUTHENTICATES_AS,
                    f"The cluster knows the {role} as the user {access.username}. {assumed}",
                    Confidence.MEDIUM,
                    access.evidence,
                    "",
                )
            for policy, namespaces in access.policies:
                if policy in _CLUSTER_ADMIN_POLICIES and not namespaces:
                    self._edge(
                        source,
                        NodeRef.cluster_admin(),
                        EdgeType.ADMINISTERS,
                        f"An EKS access entry gives the {role} the policy {policy} for the whole "
                        f"cluster, which is cluster-admin. {assumed}",
                        Confidence.MEDIUM,
                        access.evidence,
                        "",
                    )
                elif policy in _SECRET_POLICIES:
                    for namespace in namespaces or (None,):
                        where = f"namespace {namespace}" if namespace else "the whole cluster"
                        self._edge(
                            source,
                            NodeRef.secret(ALL_SECRETS, namespace),
                            EdgeType.CAN_READ_SECRET,
                            f"An EKS access entry gives the {role} the policy {policy} for "
                            f"{where}, which includes reading Secrets. {assumed}",
                            Confidence.MEDIUM,
                            access.evidence,
                            "",
                        )

    def _role(self, role: CloudRole) -> None:
        for node in self.nodes(role.name):
            if role.admin:
                self._edge(
                    node,
                    NodeRef.cloud_admin(),
                    EdgeType.ADMINISTERS,
                    f"The AWS role {role.name} administers its AWS account: {role.admin}. A "
                    "permissions boundary or an organization policy could still limit it.",
                    Confidence.HIGH,
                    role.evidence,
                    "",
                )
            for trust in role.ways_in("role"):
                for source in self.nodes(trust.subject):
                    self._edge(
                        source,
                        node,
                        EdgeType.ASSUMES_CLOUD_IDENTITY,
                        f"The trust policy of the AWS role {role.name} accepts the role "
                        f"{trust.subject}, so whoever is that role can become this one.",
                        Confidence.LOW if trust.limited else Confidence.MEDIUM,
                        role.evidence,
                        "",
                    )

    # -- outsider -> CI job -> role or account -----------------------------

    def _job(self, job: CIJob) -> None:
        node = NodeRef.ci_job(job.name, job.file)
        self._edge(
            NodeRef.outsider(),
            node,
            EdgeType.CAN_TRIGGER,
            f"{job.entry}. In job '{job.name}', {job.foothold}. (From the Pipeward report.)",
            job.confidence,
            job.evidence,
            "X2",
        )
        linked = False
        for provider, identity in job.identities:
            roles = self.cloud.find(role_name(identity)) if provider == AWS_ROLE else []
            verdict = self._accepts(roles, job)
            if verdict is None:
                self.warnings.append(
                    f"Job '{job.name}' in {job.file} logs in as {role_name(identity)}, but the "
                    f"trust policy at {roles[0].evidence.location()} does not accept what this "
                    "job presents. No path is drawn there."
                )
                continue
            linked = True
            text, confidence = verdict
            self._edge(
                node,
                NodeRef.cloud_identity(provider, identity),
                EdgeType.ASSUMES_CLOUD_IDENTITY,
                f"A login step of job '{job.name}' names the {provider} {identity}. {text}",
                confidence,
                job.evidence,
                "",
            )
        named = {role_name(identity) for _, identity in job.identities}
        for role in self.cloud.roles if job.oidc and self.given.repository else ():
            trust = self._github_trust(role, job)
            if trust is None or role.name in named:
                continue
            linked = True
            for target in self.nodes(role.name):
                self._edge(
                    node,
                    target,
                    EdgeType.ASSUMES_CLOUD_IDENTITY,
                    f"Job '{job.name}' can ask GitHub for an identity token, and the trust policy "
                    f"of the AWS role {role.name} accepts {trust.subject} from GitHub. The "
                    "workflow need not name the role: code in the job can request it.",
                    Confidence.LOW if trust.limited else Confidence.MEDIUM,
                    role.evidence,
                    "",
                )
        for name in self.given.deploy_accounts if job.credentials or job.oidc else ():
            namespace, _, account_name = name.partition("/")
            if (namespace, account_name) in self.ctx.rbac.service_accounts:
                linked = True
                self._edge(
                    node,
                    NodeRef.service_account(account_name, namespace),
                    EdgeType.AUTHENTICATES_AS,
                    f"You stated with --deploy-account that the pipeline deploys as {name}. Job "
                    f"'{job.name}' holds credentials, so they are assumed to include this one.",
                    Confidence.MEDIUM,
                    job.evidence,
                    "",
                )
        if not linked:
            self.warnings.append(
                f"An outsider can take over job '{job.name}' in {job.file}, but nothing given "
                "here shows where it leads. --terraform with --repository ORG/NAME connects the "
                "cloud roles it can request; --deploy-account NAMESPACE/NAME connects the "
                "account it deploys with."
            )

    def _accepts(self, roles: list[CloudRole], job: CIJob) -> tuple[str, Confidence] | None:
        """Why a named role accepts this job, or None when its trust policy does not."""
        if not roles:
            return "Its trust policy was not given, so it is assumed to accept this.", (
                Confidence.MEDIUM
            )
        trusts = [t for r in roles for t in r.ways_in("github")]
        fitting = [t for t in trusts if self._fits(t, job)]
        if fitting:
            best = min(fitting, key=lambda t: t.limited)
            confidence = Confidence.MEDIUM if best.limited or not job.oidc else Confidence.HIGH
            return f"The role's trust policy accepts {best.subject} from GitHub.", confidence
        if trusts and job.oidc and all(r.trust_known for r in roles):
            return None
        return (
            "Its trust policy names other principals or could not be read, so the job may use "
            "stored keys instead.",
            Confidence.LOW,
        )

    def _github_trust(self, role: CloudRole, job: CIJob) -> Trust | None:
        fitting = [t for t in role.ways_in("github") if self._fits(t, job)]
        return min(fitting, key=lambda t: t.limited) if fitting else None

    def _fits(self, trust: Trust, job: CIJob) -> bool:
        """Can GitHub issue a subject to this job that the trust accepts?

        The jobs in a Pipeward route run in the base repository. Their subject is the
        environment when the job has one, else a branch or ``pull_request``.
        """
        repository = self.given.repository or _repository_of(trust.subject)
        if repository is None:
            return True
        start = f"repo:{repository}:"
        if job.environment and "${{" not in job.environment:
            return trust.accepts(f"{start}environment:{job.environment}")
        branches = {"main", "master"}
        named = re.search(r":ref:refs/heads/([\w./-]+)$", trust.subject)
        if named:  # it may be the default branch, which is where these events run
            branches.add(named[1])
        claims = ["pull_request", *(f"ref:refs/heads/{b}" for b in sorted(branches))]
        return any(trust.accepts(start + claim) for claim in claims)


def _repository_of(subject: str) -> str | None:
    match = re.match(r"repo:([\w.-]+/[\w.-]+):", subject)
    return match[1] if match else None


def _accounts(trust: Trust) -> str:
    if trust.subject == "*":
        return "every ServiceAccount"
    return f"ServiceAccount {trust.subject.replace(':', '/', 1)}"


def _aws_auth(ctx: AnalysisContext) -> list[ClusterAccess]:
    """The aws-auth ConfigMap, when it is among the manifests."""
    found = []
    for doc in ctx.documents:
        if doc.kind != "ConfigMap" or doc.name != "aws-auth" or not isinstance(doc.body, dict):
            continue
        data = doc.body.get("data")
        text = data.get("mapRoles") if isinstance(data, dict) else None
        if isinstance(text, str):
            found.extend(mapped_roles(parse_yaml_text(text), doc.evidence))
    return found


# --------------------------------------------------------------------------
# C2 - trust that reaches further than one repository or one account
# --------------------------------------------------------------------------


def c2_broad_trust(ctx: AnalysisContext, external: External) -> None:
    for role in external.cloud.roles:
        worst: tuple[Severity, str, bool] | None = None
        for trust in role.trusts:
            verdict = _breadth(trust)
            if verdict is None:
                continue
            severity, what = verdict
            if worst is None or severity.rank < worst[0].rank:
                worst = (severity, what, trust.limited)
        if worst is None:
            continue
        severity, what, limited = worst
        ctx.add_finding(
            catalog.rule("C2").finding(
                resource_kind=AWS_ROLE,
                resource_name=role.name,
                resource_namespace=None,
                evidence=role.evidence,
                severity=severity,
                confidence=Confidence.LOW if limited else Confidence.HIGH,
                description=(
                    f"The trust policy of the AWS role {role.name} accepts {what}."
                    + (f" The role administers the account: {role.admin}." if role.admin else "")
                    + (" Another condition may limit it." if limited else "")
                ),
                node=external.nodes(role.name)[0],
                cluster_scoped=True,
                details=(f"Terraform address: {role.address}",),
            )
        )


def _breadth(trust: Trust) -> tuple[Severity, str] | None:
    if trust.kind == "anyone":
        return Severity.CRITICAL, "every AWS account in the world"
    if not trust.wildcards:
        return None
    if trust.kind == "github":
        owner = trust.subject.removeprefix("repo:").split("/")[0]
        if "*" in owner or "?" in owner or not trust.subject.startswith("repo:"):
            return Severity.CRITICAL, "workflows of any repository on GitHub"
        rest = trust.subject.removeprefix("repo:").partition("/")[2]
        if rest.split(":")[0] == "*":
            return Severity.MEDIUM, f"workflows of every repository of {owner}"
    if trust.kind == "accounts":
        namespace, _, name = trust.subject.partition(":")
        if "*" in namespace or "?" in namespace:
            return Severity.HIGH, "ServiceAccounts of any namespace in the cluster"
        if name == "*":
            return Severity.MEDIUM, (
                f"every ServiceAccount in the namespace {namespace}, so anyone who can create "
                "a pod there"
            )
    return None


# --------------------------------------------------------------------------
# X2 - an outsider starts at the pipeline
# --------------------------------------------------------------------------


def x2_pipeline_entry(
    ctx: AnalysisContext, external: External, paths: list[Path]
) -> None:
    """One finding for each job an outsider can take over that leads somewhere."""
    spec = catalog.rule("X2")
    outsider = NodeRef.outsider().id
    best: dict[str, Path] = {}
    for path in paths:  # shortest first
        if path.source.id == outsider:
            best.setdefault(path.edges[0].target.id, path)
    done = set()
    for job in external.given.jobs:
        node = NodeRef.ci_job(job.name, job.file)
        onward = ctx.graph.outgoing(node, traversable_only=True)
        if node.id in done or not onward:
            continue
        done.add(node.id)
        way = best.get(node.id)
        start = f"An outsider can take over job '{job.name}' in {job.file}"
        if way is not None:
            text = f"{start}, and the way continues: {way.narrative()}."
        else:
            text = (
                f"{start}, and from there become {', '.join(e.target.label() for e in onward[:5])}. "
                "Nothing given here shows that this leads to cluster-admin or to an administrator "
                "of the AWS account, but the identity itself is lost."
            )
        ctx.add_finding(
            spec.finding(
                resource_kind="CI job",
                resource_name=f"{job.file}/{job.name}",
                resource_namespace=None,
                evidence=job.evidence,
                severity=Severity.CRITICAL if way is not None else Severity.HIGH,
                confidence=way.confidence if way is not None else job.confidence,
                description=text,
                node=node,
                cluster_scoped=True,
                details=(f"Entry: {job.entry}", f"Foothold: {job.foothold}"),
            )
        )
