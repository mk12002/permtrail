---
title: "Permtrail: Offline Attack-Path Analysis of Kubernetes RBAC and Pod Security"
author:
  - Mohit Kumar
date: 2026
keywords: [Kubernetes, RBAC, privilege escalation, static analysis, attack paths, cloud-native security]
abstract: |
  Kubernetes access control is routinely reviewed one object at a time, yet
  privilege escalation is compositional: individually defensible grants chain into
  routes from a low-privilege identity to cluster-admin, the node, or every secret
  in the cluster. Per-resource linters cannot see these chains because a chain is
  not a property of any single resource. We present Permtrail, an offline,
  deterministic static analyzer that models a Kubernetes manifest set as a directed
  property graph and reports privilege-escalation reachability as explained paths,
  each hop carrying a plain-language justification and file:line evidence. Permtrail
  runs entirely from files — no cluster, no API server, no network at scan time —
  which makes it safe to run in CI and deterministic enough to gate a merge on. We
  describe the graph model, fourteen escalation primitives, and the soundness
  measures that prevent invented paths (a single scope chokepoint, property-based
  testing, and admission-policy parsing by mode and target). On a corpus of nine
  widely-used public Helm charts (374 rendered manifests), Permtrail reports 49
  escalation paths where two established manifest scanners — kube-score and checkov
  — report none, while completing the slowest scan in under six seconds.
---

# 1. Introduction

Role-Based Access Control (RBAC) is the primary authorization mechanism in
Kubernetes. In practice it is reviewed with per-resource tools: a linter flags a
Role with wildcard verbs, or a pod that runs privileged. This resource-at-a-time
view misses the failure mode that matters most in real clusters — *composition*.

Consider a grant of `create pods` in a namespace. This is commonly read as "can
start a pod," but a pod specification names the ServiceAccount the pod runs as,
so the grant is effectively "can become any ServiceAccount in this namespace,"
and thereby inherit that account's API token. If some account in the namespace
can, in turn, read every Secret in the cluster, then a subject holding only
`create pods` has a two-hop route to all cluster secrets. Each grant is
defensible in isolation; together they are an escalation. No per-resource check
reports it, because the escalation is not a property of any single Role, binding,
or pod — it is a property of the *graph* they form.

This paper makes the following contributions:

1. A formulation of Kubernetes privilege escalation as **reachability in a
   directed property graph** built entirely from manifests, with fourteen
   escalation primitives (Section 6).
2. The **soundness measures** that make such an analyzer trustworthy rather than a
   generator of confident false paths: a single scope chokepoint, property-based
   testing of the matcher, and admission-policy parsing by mode and target
   (Sections 6–7).
3. An **offline, deterministic** implementation whose files-only and
   no-code-execution properties are enforced by tests, not convention (Section 7).
4. A **reproducible evaluation** on nine real public Helm charts, including a
   head-to-head against two established scanners (Sections 8–11).

# 2. Threat Model

Permtrail analyzes a set of Kubernetes manifests — a directory, `helm template`
output, or a `kubectl get -o yaml` export — and reports which *subjects*
(ServiceAccounts, users, groups) can reach one of three critical *terminals*:

- **cluster-admin**: full control of the cluster;
- **the node**: read/write of a node's filesystem (holding the kubelet
  credentials and every co-scheduled pod's projected token), via a privileged or
  host-mounting pod, or the kubelet API (`nodes/proxy`);
- **cluster secrets**: the ability to read every Secret in the cluster.

The adversary is assumed to control an initial low-privilege identity (for
instance, a compromised CI ServiceAccount) and to use only the permissions the
manifests grant. Permtrail reports the *possibility* of escalation implied by the
declared configuration; it never executes any step, contacts a cluster, or
attempts exploitation. Its output is *evidence for review*, not proof of
exploitability — a distinction it states in every report.

Out of scope: runtime behaviour, image supply-chain integrity, control-plane
component configuration, and any RBAC not present in the scanned files. These
correspond to OWASP Kubernetes Top Ten items K02, K05, K09, and K10, which
Permtrail does not address; it targets K01 (workload configuration), K03 (RBAC),
K06 (authentication mechanisms expressible in RBAC), K07 (network segmentation),
and K08 (who can read secrets).

# 3. Background: Kubernetes RBAC and Pod Security

**RBAC.** A `Role` (namespaced) or `ClusterRole` (cluster-wide) is a set of rules,
each granting *verbs* on *resources* in *apiGroups*, optionally narrowed by
*resourceNames*. A `RoleBinding` or `ClusterRoleBinding` grants a role to
*subjects*. Crucially, scope is a property of the *binding*, not the role: a
namespaced `RoleBinding` that references an all-powerful ClusterRole grants that
power only over *namespaced* resources in the binding's namespace. Cluster-scoped
resources (nodes, PersistentVolumes, ClusterRoleBindings, CertificateSigning
Requests, and others) remain out of reach. Subresources are distinct resources:
`pods` and `pods/exec` are matched separately.

**Privilege-escalation prevention.** The API server refuses to let a subject
create a binding or edit a role granting permissions the subject does not already
hold, unless the subject also holds the `escalate` (or `bind`) verb. This bounds
what a subject with RBAC-write can grant itself.

**Pod security.** A pod's `securityContext` and spec fields (`privileged`,
`hostPID`, host-path volumes, added Linux capabilities, and so on) determine
whether a container can escape to the node. Admission controllers — built-in Pod
Security Admission, or policy engines such as Kyverno and OPA/Gatekeeper — can
reject dangerous pods, but only if a relevant policy is present and in an
*enforcing* mode.

# 4. Limitations of Existing Manifest Scanners

Manifest linters (e.g., kube-score) evaluate one resource at a time and largely
target pod hygiene — resource limits, probes, image tags, run-as-non-root. They
have no notion of RBAC subjects or bindings, and so report nothing about
escalation.

Broader IaC scanners (e.g., checkov) *do* include RBAC checks — wildcard roles,
"can read all secrets," webhook and CSR permissions — and these fire on real
charts. But each is a per-resource assertion tied to a Role or binding object: it
reports that *an object* is dangerous, not that *an identity reaches a terminal
through a chain*. It also does not resolve binding scope, so it can over-state a
namespaced binding as cluster-wide (Section 10).

Live-cluster attack-path tools (KubeHound, rbac-police, KubiScan) apply graph
reasoning to a running cluster. They see runtime truth a static analyzer cannot,
but they require a cluster to exist and credentials to read it, and their output
is not a deterministic function of a pull request. Permtrail occupies the
complementary niche: the same graph reasoning, applied to files, at review time.

# 5. Permtrail Architecture

Permtrail is a pipeline of pure stages (Figure 1): a loader reads manifests
(preserving line numbers and refusing unrendered Helm templates); three parsers
produce clean model objects for RBAC, workloads, and network/admission policy;
rules derive graph edges and findings; a graph engine finds paths; a risk stage
assigns priorities and a posture score; and emitters render JSON, self-contained
HTML, and SARIF.

A strict dependency rule governs the code: the parsers, rules, and emitters
import from the correctness-critical `core` package, and `core` imports from none
of them. The center — the graph, the model vocabulary, the scoring — depends on
nothing and can be reasoned about in isolation.

```
files → loader → {rbac, workloads, network} parsers → rules
      → privilege graph → risk model → {json, html, sarif}
```
*Figure 1: the analysis pipeline. No stage contacts a cluster or the network.*

# 6. Detection Methodology

## 6.1 The graph

Nodes are subjects, roles, workloads, namespaces, secrets, the node, and a
synthetic cluster-admin terminal. Edges are capabilities, each derived by a rule
and each carrying an edge type, a plain-language justification, a confidence
level, and a file:line evidence reference. The model refuses to construct an edge
without a justification, which guarantees every reported path is explainable
hop-by-hop.

## 6.2 Escalation primitives

Fourteen rules (E1–E14) derive escalation edges. Representative primitives:

- **E1** pod creation → become a namespace ServiceAccount;
- **E2** pod creation → node breach (privileged/hostPath/hostPID), *unless*
  admission provably blocks it;
- **E3** exec/attach → inherit a pod's identity;
- **E4** secret read → credential/token takeover;
- **E5** impersonation; **E9** TokenRequest → mint another identity's token;
- **E6/E7** binding creation / role modification → self-granted privilege;
- **E10** `nodes/proxy` → the kubelet API;
- **E11** create-and-approve CSR; **E14** hostPath PersistentVolume + a binding
  pod → the node filesystem (both conjunctive);
- **E12** admission-webhook control; **E13** provider identity-mapping ConfigMap.

Pod-security (P1–P8), isolation (N1–N3), and hygiene (H1–H5) families contribute
`REACHES_NODE` edges and findings; a pod-security finding whose workload's
ServiceAccount lies on an escalation path is promoted one priority level
(cross-linkage), because the families are edges in one graph, not separate
checklists.

## 6.3 Soundness: the scope chokepoint

The most correctness-critical function is the RBAC matcher, because a bug
*invents* a path rather than merely missing one. All scope correctness is confined
to one method, `Grant.matches`, which returns false for any cluster-scoped
resource under a namespaced binding regardless of how permissive the referenced
ClusterRole is. Every rule queries grants through this method, so no rule can
forget the boundary. The matcher's invariants — the scope chokepoint, subresource
distinctness, `resourceNames` semantics, and monotonicity — are verified with
property-based testing across thousands of generated inputs, not only worked
examples.

## 6.4 Honest assumptions: admission parsing

Whether E2 fires depends on admission control, which may live outside the scanned
files. Permtrail parses each admission policy into three facts: whether it is in an
*enforcing* (blocking) mode, whether it *targets pod security*, and which
*namespaces* it covers. A Kyverno policy silences E2 only in `Enforce` mode with a
validate rule referencing pod security (honouring `match`/`exclude` namespaces); a
Gatekeeper Constraint only in `deny` mode; a namespace only with a restrictive
`pod-security.kubernetes.io/enforce` label. An audit-mode or unrelated policy —
present but non-blocking — does *not* silence E2. Where enforcement is not
provable, E2 fires at MEDIUM confidence and states the assumption. This
refinement is monotonic: it can only make E2 fire more, never less, which is the
false-negative-safe direction for a security tool.

## 6.5 Path search and scoring

Paths are found by best-first search over simple paths, guided by exact reverse distances (cycle-safe), sorted
before every expansion for determinism, and bounded by a maximum depth, a
per-terminal alternates cap, and a global expansion budget that degrades to a
truncated-but-labelled report. Priority (P0–P3) is a documented function of
terminal criticality, path length, the rule's base priority, and confidence; an
isolated misconfiguration ranks below the identical one provably on a chain.
Graph context can raise a priority and never lowers one. A saturating 0–100
posture score (`round(100 / (1 + penalty/100))`) summarises a scan without
clamping distinct clusters to a floor of zero.

# 7. Determinism and Safety Properties

Four properties are enforced by tests rather than asserted:

- **Files only.** No kubeconfig, no API-server call, no network at scan time,
  enforced by an abstract-syntax-tree check over the whole package that fails the
  build on any import of a networking or subprocess module, plus a continuous-
  integration job that runs a full scan with every socket operation blocked.
- **No code execution on input.** No `eval`, `exec`, `compile`, or `subprocess`,
  enforced by the same AST check — which is also why Permtrail does not shell out to
  `git` for its diff mode; the caller supplies two directories.
- **Secret values never read or emitted**, with output-side redaction as a second
  layer.
- **Determinism.** Byte-identical output across runs, path ordering included.

# 8. Evaluation: Corpus and Method

We rendered nine widely-used public Helm charts with `helm template` — argo-cd,
kube-prometheus-stack, kyverno, cert-manager, argo-workflows, ingress-nginx,
promtail, prometheus-node-exporter, and grafana — yielding 374 manifests. Charts
were chosen to vary in shape (applications, operators, a node agent, an ingress
controller); operators and node agents matter most, because they legitimately
hold the permissions Permtrail flags and are where false positives concentrate.

Permtrail scanned each rendered chart. For comparison we ran two established
manifest scanners over the identical files: kube-score (a pod-hygiene linter) and
checkov (a multi-framework IaC scanner with RBAC checks). All three tools were run
offline on the same input.

# 9. Results

Across the nine charts Permtrail reported **210 findings**, of which **57** were
priority P0, spanning **49 distinct escalation paths**. Posture scores ranged from
18 (argo-cd, an RBAC-heavy operator) to 93 (grafana, which holds little RBAC),
with a median of 35. The slowest scan — kyverno, roughly 88,000 lines of rendered
CRDs — completed in under six seconds; no scan exhausted the traversal budget.

Representative paths, each a real grant in the shipped chart verifiable at
file:line:

- `argo-cd/argocd-application-controller` → cluster-admin (a one-hop
  self-promotion: the controller holds create/bind/escalate on RBAC);
- `cert-manager/cert-manager-cainjector` → cluster-admin (admission-webhook write);
- `promtail/promtail` → the node (a `/var/log` hostPath plus `nodes/proxy`).

Most real-chart paths are short (one or two hops) and many are *inherent* — an
admission controller genuinely needs webhook permissions. Permtrail's contribution
is to name and explain the route with cited evidence; whether a given inherent
permission is acceptable is the operator's decision.

# 10. Comparison with Existing Tools

On the same nine charts:

| Tool | Total findings | About RBAC | Escalation paths |
|---|---|---|---|
| kube-score | 408 | 0 (no RBAC checks) | 0 |
| checkov | 366 failed checks (405 resources) | ~58 RBAC-relevant | 0 |
| Permtrail | 210 | (the whole tool) | 49 |

kube-score produced four hundred findings and none concerned RBAC or escalation,
because it lints pods one at a time. checkov *did* fire RBAC checks — wildcard
roles, "read all secrets," webhook and CSR permissions — confirming genuine
overlap on the escalation *primitives*. The difference is structural: checkov
reports that an *object* is dangerous; it emitted zero cross-resource escalation
paths, because it does not build the graph that would reveal one.

A concrete soundness contrast: checkov's "read all secrets" check fired on a
*namespaced* RoleBinding (`argo-cd-argocd-dex-server`). A namespaced RoleBinding
cannot grant cluster-wide secret read; Permtrail's E4 on the same subject reports it
as namespace-scoped (priority P1, not cluster-critical) and produces no path to
the cluster-secrets terminal. Getting binding scope right is the difference
between a real path and an inflated finding.

# 11. False-Positive Analysis

Because Permtrail's output is a set of paths rather than a count of lints, findings
divide into three classes for audit: *true positive, actionable* (a real
over-permission the maintainer could narrow); *true positive, inherent* (the
permission is genuinely required for the component's function); and *false
positive* (Permtrail is wrong about Kubernetes semantics, scope, or the resource).
Only the third is a defect. On the corpus, most P0s on the operator charts fall
into the second class — the category to watch, because it signals whether the
*priority model* is calibrated even when each individual finding is correct.

The calibration exercise surfaced and fixed three real defects: a silent false
negative in which files containing template braces inside *values* (rendered
dashboard JSON) were skipped wholesale; a linear posture score that clamped six of
nine charts to a useless zero; and a flood of redundant P0s on subjects already
bound to a `*`/`*`/`*` role (now demoted, leaving the binding finding itself at
P0). Each fix is regression-tested.

We do not publish a single false-positive *rate*: nine charts is enough to find
defects but not to characterise a rate credibly, and the honest classification
above requires a human who knows each component. Growing the corpus toward a
published rate is future work.

# 12. Limitations

Permtrail analyzes manifests, not a cluster: RBAC defined elsewhere is invisible,
and aggregated ClusterRoles are resolved only from the provided files. Admission
`namespaceSelector` (label-based) and CEL `ValidatingAdmissionPolicy` are not
evaluated — both in the false-negative-safe direction. Conjunctive escalations
(E11, E14) are modelled as single edges whose justification names both
preconditions rather than as hyperedges. The privilege-escalation-prevention
check is computed exactly only for the cluster-admin case (whether the subject
already holds `*`/`*`/`*`); the general rule-by-rule permission delta against an
arbitrary target role is deferred, because an incomplete delta could suppress a
real finding. All limitations are stated in the affected rule's report note.

# 13. Responsible Use

Permtrail reports escalation paths and never walks them; it contains no mode, flag,
or fixture that attempts exploitation, and its test fixtures are inert
(configuration only). Findings against a third party's shipped manifests should be
disclosed privately to those maintainers, not published as exploits.

# 14. Conclusion

Treating Kubernetes privilege escalation as reachability in a graph built from
manifests turns a problem that per-resource linters structurally cannot see into
one that can be reported — offline, deterministically, and with an explained,
evidence-cited path for every claim. The engineering that makes such an analyzer
trustworthy is not the graph search but the soundness discipline around it: one
scope chokepoint, property-based verification of the matcher, admission parsing by
mode rather than presence, and safety properties enforced by tests. On real public
software, this surfaces escalation paths that established scanners miss, at a cost
of a few seconds per chart.

# Availability

Permtrail is open source under Apache-2.0 at <https://github.com/mk12002/permtrail>.
Version 0.1.0 is archived at <https://doi.org/10.5281/zenodo.25443912> and published
on PyPI as `permtrail`.
The evaluation corpus is public Helm charts rendered with `helm template`; the
calibration harness and per-chart results are in the repository.

# References

1. Kubernetes Authors. *Using RBAC Authorization.* Kubernetes Documentation.
2. OWASP. *OWASP Kubernetes Top Ten.* OWASP Foundation.
3. KubeHound. *Kubernetes Attack Graph.* DataDog.
4. cyberark. *KubiScan: Kubernetes RBAC scanner.*
5. PaloAlto/others. *rbac-police.*
6. Zimmermann et al. *Static analysis for access-control policy reachability* (representative).
