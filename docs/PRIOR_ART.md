# Prior art and positioning

Permtrail is not the first tool to look at Kubernetes RBAC. This document says
plainly what already exists, what those tools do better, what Permtrail does
differently, and which of their ideas were adopted here. It is maintained
honestly: where a competitor is stronger, that is written down.

---

## The landscape

| Tool | Input | Model | Output | License |
|---|---|---|---|---|
| **[KubeHound](https://kubehound.io/)** (Datadog) | Live cluster (API server collector) | Attack graph, 26 edge types, JanusGraph | Gremlin queries, Jupyter notebooks | Apache-2.0 |
| **[rbac-police](https://github.com/PaloAltoNetworks/rbac-police)** (Palo Alto) | Live cluster or collected JSON | 22 Rego policies over effective permissions | JSON / table | Apache-2.0 |
| **[KubiScan](https://github.com/cyberark/KubiScan)** (CyberArk) | Live cluster | Risky-permission catalog | CLI tables | GPL-3.0 |
| **[rbac-tool](https://github.com/alcideio/rbac-tool)** (Alcide / Rapid7) | Live cluster | Permission visualization, policy generation | HTML graph, generated YAML | Apache-2.0 |
| **[Trivy](https://trivy.dev/) / [Checkov](https://www.checkov.io/) / [kube-score](https://kube-score.com/)** | Manifests | Per-resource rule checks | SARIF / JSON / text | Apache-2.0 |
| **[Kyverno](https://kyverno.io/) / [Gatekeeper](https://open-policy-agent.github.io/gatekeeper/)** | Live cluster (admission) | Policy enforcement | Admission decisions | Apache-2.0 |
| **[kubesplaining](https://github.com/0hardik1/kubesplaining)** | Live cluster, or a saved snapshot | Multi-hop paths, 112 rules, snapshot diff | HTML / JSON / CSV / SARIF | Apache-2.0 |
| **[kube-chainsaw](https://github.com/ugiordan/kube-chainsaw)** | Manifests or live cluster | Privilege chains, 31 rules, suppressions | SARIF / JSON / text | Apache-2.0 |
| **[IceKube](https://github.com/ReversecLabs/IceKube)** | Live cluster | Attack graph in Neo4j | Cypher queries | see repository |
| **Permtrail** | **Manifests and exports, offline** | Privilege graph, explainable paths, cross-linkage | JSON / self-contained HTML+SVG / SARIF | Apache-2.0 |

---

## Where Permtrail sits

An earlier version of this page said no other tool combines offline analysis,
explained paths and cross-linkage. That is no longer true, and
**kubesplaining** is the reason: it works from a saved snapshot, finds multi-hop
paths, and can diff two snapshots as a gate. It has more rules than Permtrail, reads
a live cluster directly, and understands EKS. If you audit running clusters,
evaluate it first. rbac-police is now archived.

What Permtrail does differently:

- **A measured fix plan.** `permtrail fix` re-runs the analysis without each candidate
  binding, so "closes 12 routes" is a result and not an estimate.
- **Built for the pull request.** It compares two plain manifest trees, matches
  findings by identity and not by line, and checks whether a "new" path was already
  possible before reporting it.
- **Byte-identical output** between runs, tested in CI.
- **A small, checkable core.** One runtime dependency, and tests that forbid network
  and process access in the package.

The three ideas it was built on:

1. **Offline and pre-merge.** KubeHound, rbac-police, KubiScan and rbac-tool all
   read a live cluster. That makes them audit tools: they tell you what is
   already deployed. Permtrail reads the manifests in the pull request, so it can
   answer *"does this change create a new route to cluster-admin?"* before the
   change exists anywhere.
2. **Explainable paths.** The per-resource linters (Trivy, Checkov, kube-score)
   are pre-merge and offline, but they check resources one at a time. None of
   them can say `ci-runner -> debugger -> controller -> controller-sa ->
   cluster-admin`, because none of them builds a graph.
3. **Cross-linkage.** A privileged pod is a finding in every tool listed. Only
   Permtrail raises its priority *because the ServiceAccount it runs as sits on a
   path to cluster-admin*, and lowers it when it does not.

Put the other way round: KubeHound is the right tool for *"what can an attacker
already do in my running cluster?"*. Permtrail is the right tool for *"should this
YAML be merged?"*. They are complementary and the README says so.

---

## Measured, on the same input

Permtrail was run head-to-head against **kube-score** and **checkov** on nine real
public Helm charts (full method and numbers in [`COMPARISON.md`](COMPARISON.md)):

- **kube-score** produced 408 findings across the corpus and **zero** about RBAC
  or escalation paths — it lints pods one at a time.
- **checkov** has genuine RBAC checks and reported 366 failed checks, about 58 of
  them RBAC-relevant. They are per-resource flags, not composed paths, and one fired
  a "reads all secrets" finding on a *namespaced* binding that cannot.
- **Permtrail** found 67 escalation paths across the same charts, resolving binding
  scope correctly and explaining every edge.

This is not "Permtrail wins" — the tools answer different questions. It is evidence
that the question Permtrail answers is one the others do not.

## Where the other tools are better, and we should say so

- **KubeHound sees runtime truth.** It knows which pods actually exist, which
  nodes they are on, and which volumes are actually mounted. Permtrail infers all
  of that from declarations and can be wrong about any of it. Its container-escape
  taxonomy (kernel-module load, `nsenter`, `core_pattern` usermode-helper,
  `/var/log` symlink traversal) is substantially deeper than Permtrail's, because
  those techniques depend on runtime facts Permtrail cannot observe.
- **kubesplaining covers more ground:** more rules, live collection, and EKS.
- **rbac-police's policies are full Rego.** Permtrail's
  [custom rules](CONFIGURATION.md) match permissions, scope and subjects. They
  cannot express arbitrary logic or add edges to the graph.
- **rbac-tool generates least-privilege Roles.** Permtrail tells you which rule to
  delete but does not yet synthesise the replacement.
- **Kyverno and Gatekeeper actually stop the deployment.** Permtrail is a report;
  admission control is a control. Permtrail's honest position is that it belongs
  *upstream* of them, not instead of them.
- **Trivy has enormous rule coverage** across images, IaC, licenses and SBOMs.
  Permtrail does one thing.

---

## Ideas adopted from prior art

The escalation primitives below were absent from Permtrail's first rule set and
were added after reviewing rbac-police's policy library and KubeHound's edge
taxonomy. Each is a documented Kubernetes permission semantic, verifiable
against the API reference — not borrowed detection logic.

| Permtrail rule | Prior art | What it captures |
|---|---|---|
| **E10** `nodes/proxy` | rbac-police `nodes_proxy` | The kubelet API reaches every pod on the node |
| **E11** CSR approval | rbac-police `approve_csrs` | Approving a CSR mints a client certificate for any identity |
| **E12** admission webhooks | rbac-police `control_webhooks` | A mutating webhook rewrites every object admitted |
| **E13** provider auth ConfigMap | rbac-police `eks_modify_aws_auth` | Cloud identity mapping lives in a writable ConfigMap |
| **E14** PersistentVolume create | KubeHound `VOLUME_ACCESS` family | A hostPath PV mounts the node filesystem |
| **P2** `shareProcessNamespace` | KubeHound `SHARE_PS_NAMESPACE` | Sharing a process namespace exposes sibling containers |
| **P3** `/var/log` | KubeHound `CE_VAR_LOG_SYMLINK` | The kubelet follows symlinks out of `/var/log` |

---

## Research context

- **KubeFence: Security Hardening of the Kubernetes Attack Surface**
  ([arXiv:2504.11126](https://arxiv.org/abs/2504.11126)) models over-privileged
  users and insider threat as a hardening problem over the API surface. Permtrail's
  posture score and path-based prioritization share its premise: the useful unit
  of analysis is *reachable capability*, not the count of misconfigurations.
- **Breaking the Bulkhead: Cross-Namespace Reference Vulnerabilities in
  Kubernetes Operators** ([arXiv:2507.03387](https://arxiv.org/abs/2507.03387))
  shows that operator RBAC routinely crosses namespace boundaries in ways
  reviewers do not anticipate. Permtrail's E1/E8 fan-out across namespaces is the
  static analogue, and its `--namespace` scoping exists so a reviewer can ask the
  tenancy question directly.
- **Scalable Privilege Analysis for Multi-Cloud Big Data Platforms: A Hypergraph
  Approach** ([arXiv:2511.15837](https://arxiv.org/abs/2511.15837)) argues for
  hypergraph representation where a single privilege depends on a *conjunction*
  of grants. Permtrail's graph is an ordinary digraph, which is a real modeling
  limitation: an edge requiring two permissions at once (E11's create + approve,
  E14's PV create + pod create) is currently collapsed into one edge with a
  justification that names both preconditions. That is honest but less precise
  than a hyperedge, and it is recorded as a known limitation rather than hidden.

Permtrail does not claim to be the only offline path analyzer. Its claim is
narrower: **a deterministic, manifest-only analyzer whose every edge is justified,
whose merge gate reports only what a change introduces, and whose suggested fixes
are verified by re-analysis.** Most ingredients exist elsewhere and are credited
above.
