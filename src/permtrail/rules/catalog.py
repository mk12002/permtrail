"""The rule catalog: one source of truth for every rule's metadata.

``permtrail rules list`` prints this table, and every :class:`Finding` is built
from the same entries, so the documentation cannot drift from what actually
fires. Each entry carries an explicit **false-positive note**, because a
security tool that never tells you when it might be wrong trains you to ignore
it.
"""

from __future__ import annotations

from dataclasses import dataclass

from permtrail.core.models import Confidence, Evidence, Finding, NodeRef, Priority, Severity


@dataclass(frozen=True)
class RuleSpec:
    """Static metadata for one detection rule."""

    id: str
    family: str
    title: str
    description: str
    severity: Severity
    confidence: Confidence
    remediation: str
    false_positive_note: str

    def finding(
        self,
        *,
        resource_kind: str,
        resource_name: str,
        resource_namespace: str | None,
        evidence: Evidence,
        description: str | None = None,
        severity: Severity | None = None,
        confidence: Confidence | None = None,
        remediation: str | None = None,
        node: NodeRef | None = None,
        cluster_scoped: bool = False,
        base_priority: Priority | None = None,
        details: tuple[str, ...] = (),
    ) -> Finding:
        """Build a finding from this spec, overriding only what differs."""
        return Finding(
            rule_id=self.id,
            title=self.title,
            description=description or self.description,
            severity=severity or self.severity,
            confidence=confidence or self.confidence,
            resource_kind=resource_kind,
            resource_name=resource_name,
            resource_namespace=resource_namespace,
            evidence=evidence,
            remediation=remediation or self.remediation,
            node=node,
            cluster_scoped=cluster_scoped,
            base_priority=base_priority,
            details=details,
        )


def _spec(
    id: str,
    family: str,
    title: str,
    description: str,
    severity: Severity,
    confidence: Confidence,
    remediation: str,
    false_positive_note: str,
) -> RuleSpec:
    return RuleSpec(
        id, family, title, description, severity, confidence, remediation, false_positive_note
    )


ESCALATION_RULES: tuple[RuleSpec, ...] = (
    _spec(
        "E1",
        "escalation",
        "Pod creation permits ServiceAccount takeover",
        "A subject that can create pods (directly, or through a workload controller) in a "
        "namespace can specify any serviceAccountName in that namespace. The scheduled pod "
        "mounts that account's API token, so the permission is equivalent to 'become any "
        "ServiceAccount here'.",
        Severity.HIGH,
        Confidence.HIGH,
        "Scope pod-creation rights to a dedicated namespace containing only ServiceAccounts "
        "the subject is already allowed to be, or remove the grant and use a controller that "
        "creates workloads on the subject's behalf.",
        "Legitimate for CI systems and operators. The escalation path, not the permission "
        "itself, is the finding. A create rule narrowed by resourceNames is not reported on "
        "its own, because an ordinary create request carries no name to match.",
    ),
    _spec(
        "E2",
        "escalation",
        "Pod creation permits node breach",
        "With no admission policy restricting pod security, a subject that can create pods "
        "can create a privileged pod or one mounting a host path, and read the node "
        "filesystem - including the credentials of every pod on that node.",
        Severity.HIGH,
        Confidence.MEDIUM,
        "Enforce PodSecurity admission (pod-security.kubernetes.io/enforce: restricted) on "
        "the namespace, or an equivalent Kyverno/Gatekeeper policy, and confirm it is "
        "actually admitted in the cluster.",
        "Admission policy may exist in the cluster but be absent from the scanned manifests. "
        "Confidence is MEDIUM for exactly this reason, and the assumption is stated in the "
        "report.",
    ),
    _spec(
        "E3",
        "escalation",
        "Exec/attach into pods inherits their identity",
        "pods/exec and pods/attach give an interactive process inside a running pod. That "
        "process has the pod's mounted ServiceAccount token and every secret the pod mounts, "
        "so the permission transfers the pod's identity to the subject.",
        Severity.HIGH,
        Confidence.HIGH,
        "Restrict exec rights to namespaces whose workloads hold no more privilege than the "
        "subject already has, or drop the grant and use audited break-glass tooling.",
        "A common and often necessary debugging grant. It is still a real identity-transfer "
        "path, and it is reported as one.",
    ),
    _spec(
        "E4",
        "escalation",
        "Secret read permits credential and token takeover",
        "get/list/watch on secrets yields the contents of every matching Secret, including "
        "ServiceAccount tokens and any credential stored there.",
        Severity.HIGH,
        Confidence.HIGH,
        "Narrow the rule with resourceNames to the specific Secrets the workload needs, or "
        "move the credential to a projected token or an external secret store.",
        "resourceNames genuinely narrows the scope and Permtrail honours it; a cluster-wide "
        "list on secrets is never narrow. One nuance on the token-takeover angle: since "
        "Kubernetes 1.24 a ServiceAccount no longer gets an auto-generated long-lived token "
        "Secret, so reading Secrets does not by itself yield a usable SA token unless a legacy "
        "token Secret was created explicitly. The read still exposes every credential actually "
        "stored in a matched Secret, which is why the finding stands.",
    ),
    _spec(
        "E5",
        "escalation",
        "Impersonation permits direct identity assumption",
        "The impersonate verb lets a subject act as another user, group or ServiceAccount. "
        "Unrestricted, it includes impersonating a cluster administrator or the "
        "system:masters group.",
        Severity.CRITICAL,
        Confidence.HIGH,
        "Remove the impersonate grant, or narrow it with resourceNames to the specific "
        "identities the subject legitimately proxies for.",
        "Legitimate for authenticating proxies and a small number of audit tools; rarely "
        "legitimate anywhere else.",
    ),
    _spec(
        "E6",
        "escalation",
        "Binding creation permits self-granted privilege",
        "Creating or editing RoleBindings or ClusterRoleBindings, or holding the bind or "
        "escalate verbs, lets a subject attach an existing Role or ClusterRole to itself.",
        Severity.CRITICAL,
        Confidence.HIGH,
        "Remove binding-creation rights from workload identities. Where an operator must "
        "manage RBAC, scope it to a namespace and audit the roles it can reference.",
        "Operators that legitimately manage RBAC will trip this. Kubernetes' "
        "privilege-escalation prevention blocks granting permissions the subject does not "
        "already hold unless it also has the bind verb. Permtrail computes the part of that "
        "check it can decide soundly - whether the subject already holds cluster-admin-equivalent "
        "permissions in the scanned manifests, which is exactly what a binding to cluster-admin "
        "would grant - and states the outcome as a computed result, HIGH when prevention does not "
        "apply and MEDIUM when it would (absent permissions Permtrail cannot see). The general "
        "rule-by-rule delta against a non-admin target role is not yet computed.",
    ),
    _spec(
        "E7",
        "escalation",
        "Role modification permits self-granted privilege",
        "update or patch on roles/clusterroles lets a subject rewrite the permissions of a "
        "role it is already bound to, granting itself anything.",
        Severity.CRITICAL,
        Confidence.HIGH,
        "Remove write access to RBAC resources from workload identities; manage roles through "
        "a reviewed GitOps pipeline instead.",
        "Same operator caveat as E6, and the same privilege-escalation-prevention handling: "
        "without the escalate verb the API server refuses writes that grant permissions the "
        "subject lacks. As with E6, Permtrail computes whether the subject already holds "
        "cluster-admin-equivalent permissions and states the prevention outcome accordingly; the "
        "general non-admin-role delta is future work.",
    ),
    _spec(
        "E8",
        "escalation",
        "Workload controller write permits ServiceAccount takeover",
        "update or patch on a Deployment, StatefulSet, DaemonSet, Job or CronJob lets a "
        "subject alter that workload's podSpec - its image, its command and its node "
        "placement - and so run code as the workload's ServiceAccount.",
        Severity.HIGH,
        Confidence.HIGH,
        "Scope workload write access to namespaces whose ServiceAccounts hold no more "
        "privilege than the subject, or narrow the rule with resourceNames.",
        "Standard for deployment tooling. As with E1, the chain is the finding.",
    ),
    _spec(
        "E9",
        "escalation",
        "TokenRequest creation mints other identities' tokens",
        "create on serviceaccounts/token mints a valid API token for any ServiceAccount in "
        "scope, which is direct identity assumption.",
        Severity.HIGH,
        Confidence.HIGH,
        "Narrow the rule with resourceNames to the specific ServiceAccounts, or remove it.",
        "Legitimate for some authentication integrations and token-exchange controllers.",
    ),
    _spec(
        "E10",
        "escalation",
        "nodes/proxy reaches the kubelet API",
        "The nodes/proxy subresource forwards requests to the kubelet on that node. The "
        "kubelet API can list every pod on the node, read their logs, and run commands inside "
        "them. The get verb alone is enough: a WebSocket exec request starts as an HTTP GET, "
        "which upstream treats as working as intended. So this permission is equivalent to exec access on every workload scheduled "
        "there, and to their ServiceAccount tokens.",
        Severity.CRITICAL,
        Confidence.HIGH,
        "Remove the nodes/proxy grant. Metrics collectors should scrape the metrics endpoint "
        "directly or use the metrics API rather than proxying through the kubelet.",
        "Some older monitoring stacks request it for kubelet metrics. Modern equivalents use "
        "metrics.k8s.io, or the fine-grained nodes/metrics, nodes/stats and nodes/pods "
        "subresources (stable since Kubernetes 1.36), and do not need it.",
    ),
    _spec(
        "E11",
        "escalation",
        "CertificateSigningRequest approval mints arbitrary identities",
        "A subject that can create a CertificateSigningRequest and approve it can obtain a "
        "client certificate for almost any username and group. Kubernetes refuses the "
        "system:masters group for the standard client signer, but not other identities that "
        "are bound to cluster-admin.",
        Severity.CRITICAL,
        Confidence.HIGH,
        "Separate creation from approval, and restrict the approval grant to the specific "
        "signers a controller must handle using resourceNames on signers.",
        "Certificate controllers and node-bootstrap components legitimately hold parts of "
        "this. Confidence is lowered when only one half of the create/approve pair is present.",
    ),
    _spec(
        "E12",
        "escalation",
        "Admission control write intercepts every API request",
        "A MutatingWebhookConfiguration is consulted on every matching write to the API "
        "server, and may rewrite the object; a MutatingAdmissionPolicy does the same from "
        "inside the API server. A subject that can create or modify one can read "
        "every Secret as it is written and inject changes into any resource, including RBAC. "
        "A ValidatingWebhookConfiguration can only read and reject, so on its own it is HIGH "
        "and leads to the Secrets written from then on, not to cluster-admin.",
        Severity.CRITICAL,
        Confidence.HIGH,
        "Remove webhook-configuration write access from workload identities. Where a "
        "controller must manage its own webhook, narrow the rule with resourceNames to that "
        "one configuration.",
        "Cert-manager, service meshes and operator frameworks legitimately manage their own "
        "webhook configurations; a rule narrowed by resourceNames is much weaker evidence.",
    ),
    _spec(
        "E13",
        "escalation",
        "Provider identity-mapping ConfigMap is writable",
        "On managed clusters the cloud provider's authenticator maps external identities to "
        "Kubernetes users and groups through a ConfigMap in kube-system - the aws-auth "
        "ConfigMap on EKS is the widely-documented example. Write access to it maps an "
        "arbitrary cloud identity into any group, including system:masters.",
        Severity.CRITICAL,
        Confidence.MEDIUM,
        "Remove write access to kube-system ConfigMaps. Manage the identity mapping through "
        "the provider's own API (EKS access entries, or the equivalent) rather than by "
        "editing a ConfigMap.",
        "Only applies on providers that use a ConfigMap for identity mapping. Permtrail cannot "
        "tell which provider a manifest set targets, so confidence is MEDIUM and the "
        "justification states the precondition.",
    ),
    _spec(
        "E14",
        "escalation",
        "PersistentVolume creation can mount the node filesystem",
        "PersistentVolumes are cluster-scoped and may specify a hostPath backend. A subject "
        "that can create one, and can also cause a pod to bind it, reads and writes the node "
        "filesystem regardless of any pod-level hostPath restriction.",
        Severity.HIGH,
        Confidence.MEDIUM,
        "Remove PersistentVolume create rights and provision storage through a StorageClass "
        "and dynamic provisioning instead.",
        "Storage operators create PersistentVolumes as their normal function. The escalation "
        "also requires the ability to schedule a pod that binds the volume, which Permtrail "
        "checks for and states in the justification.",
    ),
    _spec(
        "E15",
        "escalation",
        "Namespace label write can switch off pod security",
        "Pod Security admission is configured by labels on the Namespace object. A subject that "
        "can update or patch a Namespace can remove its enforce label, after which nothing "
        "stops a privileged pod there.",
        Severity.MEDIUM,
        Confidence.HIGH,
        "Remove update and patch on namespaces from workload identities, or back the label with "
        "a cluster-wide Kyverno, Gatekeeper or ValidatingAdmissionPolicy rule that does not "
        "depend on it.",
        "Namespace provisioners and GitOps controllers hold this legitimately. Permtrail derives a "
        "path only when the same subject can also create pods in a namespace whose sole "
        "pod-security control is that label; otherwise this is a lower-priority finding.",
    ),
    _spec(
        "E16",
        "escalation",
        "Custom resource creation acts with a controller's permissions",
        "Some custom resources are executed by their controller. A Tekton TaskRun or an Argo "
        "Workflow becomes a pod running as a ServiceAccount the author names; an Argo CD "
        "Application or a Flux Kustomization is applied with the GitOps controller's own "
        "permissions, which are usually cluster-wide.",
        Severity.HIGH,
        Confidence.MEDIUM,
        "Limit who can create these resources as carefully as you limit pod creation. For "
        "GitOps, restrict the AppProject or set a tenant serviceAccountName rather than letting "
        "the controller's own account apply tenant manifests.",
        "Permtrail does not read Argo CD AppProject restrictions, Flux tenancy settings or an "
        "operator's own admission checks, any of which may already limit this. It fires only for "
        "apiGroups the rule names explicitly, never for a wildcard.",
    ),
)

PODSEC_RULES: tuple[RuleSpec, ...] = (
    _spec(
        "P1",
        "podsec",
        "Privileged container",
        "privileged: true disables essentially every container isolation boundary. A process "
        "in the container can access host devices and, in practice, the host itself.",
        Severity.CRITICAL,
        Confidence.HIGH,
        "Set securityContext.privileged: false and add only the specific capabilities the "
        "workload needs.",
        "A small number of workloads (CNI plugins, storage drivers, node agents) genuinely "
        "require it. Those should be identifiable by name and reviewed rather than ignored.",
    ),
    _spec(
        "P2",
        "podsec",
        "Host namespace sharing",
        "hostPID, hostIPC and hostNetwork place the pod in the host's process, IPC or network "
        "namespace, removing the isolation those namespaces provide. shareProcessNamespace "
        "does the same between the containers of one pod, exposing each container's "
        "process list, /proc and mounted secrets to its siblings.",
        Severity.HIGH,
        Confidence.HIGH,
        "Remove the host namespace flags. Where host networking is needed for a port, use a "
        "NodePort or hostPort for that port only.",
        "Node-level agents and some ingress controllers use hostNetwork legitimately.",
    ),
    _spec(
        "P3",
        "podsec",
        "hostPath volume mount",
        "A hostPath volume mounts part of the node filesystem into the pod. Mounting a "
        "sensitive path - the root, a container runtime socket, /proc, /var/log or the "
        "kubelet directory - makes the node reachable from inside the container. /var/log "
        "matters because the kubelet serves files from it and follows symlinks, so write "
        "access there yields arbitrary reads of the host filesystem.",
        Severity.HIGH,
        Confidence.HIGH,
        "Replace the hostPath with a PersistentVolumeClaim, a ConfigMap or an emptyDir. If a "
        "host path is genuinely required, mount the narrowest possible subdirectory read-only.",
        "Log shippers and monitoring agents commonly mount host paths. The path itself "
        "determines severity: /var/log is not /var/run/docker.sock.",
    ),
    _spec(
        "P4",
        "podsec",
        "Privilege escalation not prevented",
        "allowPrivilegeEscalation defaults to true, which permits setuid binaries to gain "
        "privileges beyond the parent process. Without runAsNonRoot the container also starts "
        "as UID 0 unless the image says otherwise.",
        Severity.MEDIUM,
        Confidence.HIGH,
        "Set allowPrivilegeEscalation: false and runAsNonRoot: true, with an explicit "
        "runAsUser.",
        "Images that legitimately need to drop from root at start-up will need runAsUser set "
        "rather than runAsNonRoot removed.",
    ),
    _spec(
        "P5",
        "podsec",
        "Dangerous or undropped capabilities",
        "Added Linux capabilities such as SYS_ADMIN, SYS_PTRACE or NET_ADMIN restore powers "
        "the container runtime removed on purpose. Not dropping ALL leaves the default set in "
        "place.",
        Severity.HIGH,
        Confidence.HIGH,
        "Drop ALL capabilities and add back only the specific ones required, e.g. "
        "NET_BIND_SERVICE.",
        "NET_RAW is on by default in many older manifests; SYS_PTRACE appears in legitimate "
        "debugging sidecars.",
    ),
    _spec(
        "P6",
        "podsec",
        "Writable root filesystem",
        "A writable root filesystem lets a process that gains execution persist tooling inside "
        "the container and modify application code in place.",
        Severity.LOW,
        Confidence.HIGH,
        "Set readOnlyRootFilesystem: true and mount an emptyDir for any path the process must "
        "write to.",
        "Many applications write to their own directories and need a targeted emptyDir before "
        "this can be enabled. Low severity on its own.",
    ),
    _spec(
        "P7",
        "podsec",
        "ServiceAccount token mounted unnecessarily",
        "automountServiceAccountToken defaults to true, so every pod carries a usable API "
        "credential whether or not it calls the API. That token is what an attacker inside "
        "the container picks up first.",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "Set automountServiceAccountToken: false on the pod spec (or the ServiceAccount) for "
        "workloads that do not call the Kubernetes API.",
        "Permtrail cannot tell from a manifest whether the workload calls the API. Confidence "
        "is MEDIUM and the rule is loudest when the mounted account also holds permissions.",
    ),
    _spec(
        "P8",
        "podsec",
        "Missing resource limits",
        "A container without CPU and memory limits can consume a node's capacity and evict "
        "its neighbours.",
        Severity.LOW,
        Confidence.HIGH,
        "Set resources.limits.cpu and resources.limits.memory, or apply a LimitRange to the "
        "namespace.",
        "Some clusters set defaults through a LimitRange that is not in the scanned manifests.",
    ),
)

ISOLATION_RULES: tuple[RuleSpec, ...] = (
    _spec(
        "N1",
        "isolation",
        "Namespace has workloads but no NetworkPolicy",
        "Kubernetes networking is default-allow. Until a NetworkPolicy selects a pod, every "
        "pod in the cluster can open a connection to it, so a foothold anywhere is a foothold "
        "everywhere.",
        Severity.MEDIUM,
        Confidence.HIGH,
        "Add a default-deny NetworkPolicy selecting all pods in the namespace, then allow the "
        "specific flows the applications need.",
        "Some clusters manage policy through a service mesh or a CNI-specific resource that "
        "is not a NetworkPolicy, or keep policies in a separate repository from workloads.",
    ),
    _spec(
        "N2",
        "isolation",
        "NetworkPolicy admits all traffic",
        "An ingress rule that names no source, or a source matching every namespace or every "
        "address, admits every pod in the cluster, which makes the policy's existence misleading rather than protective.",
        Severity.MEDIUM,
        Confidence.HIGH,
        "Replace the empty selector with the specific podSelector or namespaceSelector the "
        "workload needs to accept traffic from.",
        "A deliberate allow-all for a public-facing ingress controller is legitimate; the "
        "policy is then documentation rather than a control.",
    ),
    _spec(
        "N3",
        "isolation",
        "No egress restriction",
        "Without an egress policy a compromised pod can reach any internal service and any "
        "external host, which is the difference between an incident and an exfiltration.",
        Severity.LOW,
        Confidence.MEDIUM,
        "Add an egress policy allowing only DNS plus the specific destinations the workload "
        "needs.",
        "Egress policy is operationally demanding and many teams accept this risk knowingly. "
        "Low severity, MEDIUM confidence.",
    ),
)

HYGIENE_RULES: tuple[RuleSpec, ...] = (
    _spec(
        "H1",
        "hygiene",
        "Wildcard verbs or resources in a role",
        "A rule using * for verbs or resources grants everything in that dimension, including "
        "permissions that did not exist when the role was written.",
        Severity.HIGH,
        Confidence.HIGH,
        "Enumerate the verbs and resources the workload actually uses. Wildcards are how "
        "roles silently acquire new powers on cluster upgrade.",
        "Built-in system roles use wildcards by design and are excluded unless "
        "--ignore-system is disabled.",
    ),
    _spec(
        "H2",
        "hygiene",
        "cluster-admin bound to a non-system subject",
        "A cluster-wide binding to cluster-admin - or to any role granting * on * in all apiGroups - hands "
        "the subject the entire cluster with no escalation required.",
        Severity.CRITICAL,
        Confidence.HIGH,
        "Replace with a role granting only the permissions the subject needs. If a human "
        "genuinely needs cluster-admin, bind it to a named user rather than to a workload "
        "identity.",
        "Bootstrap and platform-team bindings will appear here and may be intentional. A "
        "RoleBinding to cluster-admin confines it to one namespace and is reported at lower "
        "priority. "
        "Intentional is not the same as safe.",
    ),
    _spec(
        "H3",
        "hygiene",
        "Workload runs as the default ServiceAccount",
        "The default ServiceAccount is shared by every workload in the namespace that does "
        "not name its own, so any permission granted to it is granted to all of them, and no "
        "audit log can tell them apart.",
        Severity.MEDIUM,
        Confidence.HIGH,
        "Create a dedicated ServiceAccount per workload and set serviceAccountName. If the "
        "workload needs no API access, also set automountServiceAccountToken: false.",
        "Harmless in a namespace where the default account holds no permissions - which is "
        "why this is MEDIUM and rises only when the account is on a path.",
    ),
    _spec(
        "H4",
        "hygiene",
        "Binding references a resource that does not exist",
        "A binding whose roleRef or subject is not present in the scanned manifests grants "
        "nothing, or grants something Permtrail cannot see. Either way it is drift.",
        Severity.LOW,
        Confidence.MEDIUM,
        "Delete the dead binding, or add the missing Role/ServiceAccount to the manifest set "
        "so the grant is reviewable.",
        "Very common when scanning a subdirectory: the referenced role often lives in another "
        "file that was not part of the scan path.",
    ),
    _spec(
        "H5",
        "hygiene",
        "Anonymous or unauthenticated subject granted permissions",
        "system:anonymous and system:unauthenticated cover every request that arrives without "
        "credentials. Any permission granted to them is granted to the entire network.",
        Severity.CRITICAL,
        Confidence.HIGH,
        "Remove the binding. If unauthenticated discovery is required, bind only "
        "system:public-info-viewer.",
        "Bindings to system:public-info-viewer and system:discovery are the intended "
        "configuration and are not reported.",
    ),
)

BOUNDARY_RULES: tuple[RuleSpec, ...] = (
    _spec(
        "X1",
        "boundary",
        "Internet-facing workload starts an escalation path",
        "A workload reachable from outside the cluster - through a LoadBalancer or NodePort "
        "Service, an Ingress or a Gateway route - is at the start of a path to cluster-admin, a "
        "node or every Secret. The attacker needs no Kubernetes credential to begin, only a bug "
        "in the application.",
        Severity.HIGH,
        Confidence.MEDIUM,
        "Give the workload a ServiceAccount with no permissions it does not need, and set "
        "automountServiceAccountToken: false if it does not call the Kubernetes API. Move "
        "privileged work to a component that is not exposed.",
        "Exposure is read from manifests. A LoadBalancer or NodePort may be private because of a "
        "firewall or cloud setting Permtrail cannot see. Load balancers annotated as internal are "
        "not counted.",
    ),
    _spec(
        "C1",
        "boundary",
        "Cloud identity reachable by another subject",
        "The ServiceAccount is bound to a cloud IAM identity through workload identity (EKS "
        "IRSA, GKE Workload Identity or Azure Workload Identity), and some other subject can "
        "become it. The escalation path therefore continues out of the cluster and into the "
        "cloud account.",
        Severity.HIGH,
        Confidence.MEDIUM,
        "Close the path to this ServiceAccount, or move the workload to a namespace where nobody "
        "else can create pods, exec, or mint tokens. Scope the cloud identity to the minimum it "
        "needs.",
        "Permtrail sees the annotation, not the cloud side: the trust policy may not accept this "
        "account, and the identity may hold very little. Give the Terraform files with "
        "--terraform to have both read, together with EKS Pod Identity associations, which "
        "manifests do not show.",
    ),
    _spec(
        "C2",
        "boundary",
        "Cloud role trusts more than one repository or account",
        "The trust policy of an AWS role accepts identities far beyond the one it is for: any "
        "GitHub repository, any ServiceAccount in the cluster, or any AWS account. Whoever holds "
        "one of those can become the role. Only checked when Terraform is given.",
        Severity.HIGH,
        Confidence.HIGH,
        "Name the exact subject in the trust policy: repo:ORG/REPO:environment:NAME for GitHub "
        "(with StringEquals), system:serviceaccount:NAMESPACE:NAME for a ServiceAccount, and the "
        "role ARN for another account.",
        "Another condition in the policy, a permissions boundary or an organization policy may "
        "limit who gets in. A trust with a condition that Permtrail does not evaluate is "
        "reported with LOW confidence.",
    ),
    _spec(
        "X2",
        "boundary",
        "Outsider reaches the cluster or the cloud through CI",
        "Somebody without any access to the project can take over a CI job, for example with a "
        "pull request, and that job can log in to a cloud role or to the cluster. Only checked "
        "when a Pipeward report is given.",
        Severity.HIGH,
        Confidence.MEDIUM,
        "Fix the workflow first, because that is what lets the outsider in. Then limit what the "
        "job can reach: a role for one environment with required reviewers, and an account that "
        "can change only what this pipeline deploys.",
        "The job comes from the Pipeward report and is as certain as that report. Which role or "
        "account the job uses is read from the workflow and the trust policy, or is what you "
        "stated with --deploy-account.",
    ),
)

LOADER_RULES: tuple[RuleSpec, ...] = (
    _spec(
        "L1",
        "loader",
        "Manifest could not be parsed",
        "A file in the scan path could not be parsed, so anything it declares is missing from "
        "the privilege graph. Unparsed files are blind spots.",
        Severity.LOW,
        Confidence.HIGH,
        "Fix the YAML/JSON syntax or exclude the file from the scan path.",
        "Files containing unrendered Helm templates are reported as L2 instead.",
    ),
    _spec(
        "L2",
        "loader",
        "Unrendered Helm template could not be analysed",
        "A document in the scan path is a chart template, not a manifest: its resource "
        "identity still contains Helm template expressions. Permtrail does not guess at "
        "template values, so anything it declares is absent from the privilege graph.",
        Severity.LOW,
        Confidence.HIGH,
        "Render the chart and scan the output: `helm template ./chart > rendered.yaml && "
        "permtrail scan rendered.yaml`.",
        "Detected from the resource's identity (kind, name, namespace), not from the presence "
        "of braces anywhere in the file. Correctly rendered charts routinely contain '{{ }}' "
        "inside Grafana dashboards and Prometheus alert annotations, and skipping those files "
        "would silently discard real RBAC.",
    ),
)

ALL_RULES: tuple[RuleSpec, ...] = (
    ESCALATION_RULES
    + BOUNDARY_RULES
    + PODSEC_RULES
    + ISOLATION_RULES
    + HYGIENE_RULES
    + LOADER_RULES
)

RULES_BY_ID: dict[str, RuleSpec] = {spec.id: spec for spec in ALL_RULES}

FAMILY_TITLES: dict[str, str] = {
    "escalation": "Escalation (E) - permission-derived privilege escalation",
    "boundary": "Boundary (X, C) - where a path enters and leaves the cluster",
    "custom": "Custom - rules from your own configuration",
    "podsec": "Pod security (P) - dangerous pod and container configuration",
    "isolation": "Isolation (N) - network reachability between workloads",
    "hygiene": "Hygiene (H) - over-permission, dead config, unsafe defaults",
    "loader": "Loader (L) - input Permtrail could not analyse",
}


def rule(rule_id: str) -> RuleSpec:
    """Look up a rule spec, failing loudly on a typo."""
    try:
        return RULES_BY_ID[rule_id]
    except KeyError:  # pragma: no cover - programming error
        raise KeyError(f"unknown rule id {rule_id!r}") from None


def rules_by_family() -> dict[str, list[RuleSpec]]:
    grouped: dict[str, list[RuleSpec]] = {}
    for spec in ALL_RULES:
        grouped.setdefault(spec.family, []).append(spec)
    return grouped
