# Permtrail

**A Kubernetes RBAC and pod-security attack-path analyzer. It reads your
manifests and tells you who can become cluster-admin, and how.**

[![PyPI](https://img.shields.io/pypi/v/permtrail)](https://pypi.org/project/permtrail/)
[![CI](https://github.com/mk12002/permtrail/actions/workflows/ci.yml/badge.svg)](https://github.com/mk12002/permtrail/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/mk12002/permtrail/badge)](https://scorecard.dev/viewer/?uri=github.com/mk12002/permtrail)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/downloads/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25443911.svg)](https://doi.org/10.5281/zenodo.25443911)

**[Documentation](https://mk12002.github.io/permtrail/)** ·
**[Evidence](docs/benchmarks/index.md)** ·
**[Try it in your browser](https://huggingface.co/spaces/mk12002/permtrail)** ·
[Use it in CI](#use-it-in-ci) ·
[Security](SECURITY.md)

The browser demo needs no install, and your manifests are never uploaded.

Permtrail's analysis is **offline**. It reads files — a manifest directory, `helm
template` output, or a `kubectl get -o yaml` export. It never uses a kubeconfig,
never calls an API server, and makes no network request while it analyzes. That
is both a safety property and the reason its output is deterministic enough to
gate a merge on.

> There is exactly one networked, opt-in command — [`permtrail explain`](docs/AI_ANALYSIS.md) —
> which can narrate a finished report through an AI provider *you* configure and
> approve. It is off unless you run it, it talks to that provider and never to
> your cluster, and it never changes a finding, the score or the exit code. The
> scan engine stays offline; a test proves `explain` is the only code that can
> open a socket.

<p align="center">
  <img src="docs/images/linter-vs-graph.svg" alt="Left: a per-resource linter reports seven disconnected warnings. Right: Permtrail reports one connected path from a CI ServiceAccount to cluster-admin, with every step labeled." width="100%">
</p>

<p align="center"><em>Same cluster. A linter sees seven disconnected warnings; Permtrail sees the one sentence that matters.</em></p>

<p align="center">
  <img src="docs/images/demo.svg" alt="Animated terminal: permtrail paths traces a ServiceAccount to cluster-admin in four steps, each with a plain-English reason and file:line evidence." width="100%">
</p>

## The problem, in three sentences

Kubernetes RBAC grants compose in ways nobody reviews for. `create pods` in a
namespace is not "can start a pod" — it is **"can become any ServiceAccount in
this namespace"**, because a pod specification names the account it runs as.
Escalation is therefore a *graph* problem, not a checklist problem, and a linter
that examines one Role at a time can never see it.

## What it produces

<img src="docs/images/path-chain.svg" alt="Four-step escalation path: ServiceAccount app/ci-runner creates a pod as app/debugger, which execs into Deployment core/controller, which runs as core/controller-sa, which can create ClusterRoleBindings and so reach cluster-admin" width="100%">

Every one of those four grants is individually defensible. The build pipeline
needs to run test pods. On-call needs to exec into pods. The platform controller
needs to provision RBAC for new tenants. **No per-resource linter flags any of
them, and together they are a route from a CI token to the whole cluster.**

Permtrail explains each hop, cites a file and a line, and tells you which rule to
delete.

## Install

```bash
pip install permtrail
```

From source:

```bash
git clone https://github.com/mk12002/permtrail
cd permtrail
pip install -e ".[dev]"
```

Runnable examples (a vulnerable manifest set, the Python API, the diff gate) are
in [`examples/`](examples/).

With Docker (offline, non-root; mount your manifests read-only):

```bash
docker run --rm --network none -v "$PWD/manifests:/work:ro" \
  ghcr.io/mk12002/permtrail:0.2.0 scan /work --format sarif --stdout
```

Requires Python 3.11+. One runtime dependency: `ruamel.yaml`, for line numbers.

## Quickstart

```bash
# Scan a manifest tree; writes a self-contained HTML report
permtrail scan ./manifests

# The same, with every step explained in the terminal
permtrail scan ./manifests --verbose

# Every format at once
permtrail scan ./manifests --format all --out ./permtrail-report

# The question people actually ask
permtrail paths ./manifests --from ci-runner --to cluster-admin

# Gate a merge
permtrail scan ./manifests --format sarif --fail-on P0

# Does this pull request create a NEW route to cluster-admin?
permtrail diff ./base-branch ./pull-request --fail-on-new-path
```

Helm charts must be rendered first — Permtrail refuses to guess at unresolved
templates:

```bash
helm template ./chart > /tmp/rendered.yaml && permtrail scan /tmp/rendered.yaml
```

To check a cluster you already run, export it and scan the file. Permtrail never
needs the credentials:

```bash
kubectl get clusterroles,clusterrolebindings,roles,rolebindings,serviceaccounts,\
pods,deployments,statefulsets,daemonsets,jobs,cronjobs,services,ingresses,\
networkpolicies,namespaces -A -o yaml > cluster.yaml
permtrail scan cluster.yaml
```

If your repository holds several environments, scan one at a time. When two files
define the same role differently, Permtrail assumes the rules of both and warns you.

## The worked example

The chain in the diagram above comes from
[`tests/fixtures/chain/`](tests/fixtures/chain/chain.yaml), a fixture you can
scan yourself. Here is the real output of `permtrail paths` against it:

<img src="docs/images/screenshot-paths.png" alt="Terminal screenshot of permtrail paths showing the four-step chain with a justification and file:line evidence for every edge" width="100%">

Read as prose:

1. **`app/ci-runner` can create pods in `app`.** A pod specification may name any
   ServiceAccount in its own namespace, so ci-runner can schedule a pod that
   runs as `app/debugger` and use that account's projected API token.
   *Evidence: `chain.yaml:57`, RoleBinding `ci-runner-pods`.*
2. **`app/debugger` can exec into pods, cluster-wide.** Executing a process
   inside `Deployment core/controller` gives that process the pod's mounted
   ServiceAccount token.
   *Evidence: `chain.yaml:84`, ClusterRoleBinding `debugger-can-exec`.*
3. **That Deployment runs as `core/controller-sa`,** and projects its token into
   every container.
   *Evidence: `chain.yaml:115`.*
4. **`core/controller-sa` can create ClusterRoleBindings.** A ClusterRoleBinding
   may reference any ClusterRole, including `cluster-admin`.
   *Evidence: `chain.yaml:144`, ClusterRoleBinding `controller-manages-rbac`.*

Note what step 4 also says: *"Permtrail computed that the subject does not already
hold cluster-admin-equivalent permissions and lacks the `bind` verb, so
Kubernetes' privilege-escalation prevention would refuse this binding - unless
permissions outside the scanned manifests grant them."* Permtrail marks that edge
MEDIUM confidence, and because a chain is only as strong as its weakest link, the
whole path is MEDIUM. It does not tell you it is certain when it is not — and it
now states the prevention outcome as a *computed* result, not a guess.

The full JSON, HTML and SARIF for this scan are committed under
[`docs/samples/`](docs/samples/) — open
[`chain-report.html`](docs/samples/chain-report.html) in a browser. Here is that
HTML report:

<p align="center">
  <img src="docs/images/report-html.png" alt="Permtrail's self-contained HTML report: posture score 59/100, the headline path, and each escalation path drawn as a node diagram with a per-edge justification and file:line evidence" width="100%">
</p>

## Proven against a live cluster

The claim at the heart of the tool — "this identity can really do this" — is
checked against Kubernetes' own authorizer, not asserted. The harness
[`tools/validate_against_cluster.sh`](tools/validate_against_cluster.sh) applies
the fixtures to a throwaway cluster and, for every edge Permtrail reports, asks
`kubectl auth can-i` whether it truly holds — and whether the safe neighbor is
truly denied. **25 checks, 0 failures:**

<p align="center">
  <img src="docs/images/live-validation.png" alt="Terminal output: 25 authorization checks pass against a live k3s cluster, covering the four-step chain, the conformance suite, the safe-neighbour denials, the namespace scope boundary, and the MEDIUM-confidence calibration" width="100%">
</p>

It even confirms the *calibration*: the final hop is marked MEDIUM because the
account lacks the `bind` verb, and a server-side dry-run (which creates nothing)
shows the API server really does block it with *"attempting to grant RBAC
permissions not currently held."* Reproduce it on kind, minikube or k3s in two
minutes — full method in [`docs/VALIDATION.md`](docs/VALIDATION.md).

## Scoring: paths change priority

<table>
<tr>
<td width="50%"><img src="docs/images/summary-chain.svg" alt="Summary card: posture score 59 of 100, with P0 and P1 findings and 3 critical paths" width="100%"></td>
<td width="50%"><img src="docs/images/summary-hardened.svg" alt="Summary card: posture score 100 of 100, no findings, no escalation paths" width="100%"></td>
</tr>
<tr><td align="center"><em>The chain fixture</em></td><td align="center"><em>The hardened fixture</em></td></tr>
</table>

The idea that makes the report readable at the top: **an isolated
misconfiguration ranks below an identical misconfiguration that is provably part
of a chain.**

Take a privileged DaemonSet — `securityContext.privileged: true`, the worst
pod-security finding there is. Permtrail has two fixtures containing a
**byte-identical** workload manifest:

| Fixture | Its ServiceAccount | Priority |
|---|---|---|
| `crosslink/off-path` | holds no permissions | **P2** |
| `crosslink/on-path` | can create pods cluster-wide | **P1** |

Same manifest, same severity, different priority — because in one of them the
account the pod runs as is two hops from every Secret in the cluster. That is the
difference between linting and graph reasoning, and
[`tests/test_podsec_crosslink.py`](tests/test_podsec_crosslink.py) asserts it.

The posture score is a documented, integer-only formula printed in every report:

```
score = round(100 / (1 + penalty / 100))
```

where the penalty sums 30 points for a 1–2 hop critical path, 18 at 3–4, 10 at
5+, scaled by confidence, plus 10/5/2/0.5 per P0/P1/P2/P3 finding. The curve
*saturates* rather than clamping — a comprehensively compromised cluster scores
in the low teens, not a flat zero — so the number stays useful for tracking
whether a fix actually helped. No weights are hidden. (An earlier linear version
clamped six of nine real charts to 0; see [`docs/CALIBRATION.md`](docs/CALIBRATION.md).)

## Where to start: the fix plan

Forty paths usually have a handful of causes. `permtrail fix` finds them:

```
$ permtrail fix tests/fixtures/chain

Where to start (3 distinct route(s) to a critical target)
  1. ClusterRoleBinding/controller-manages-rbac  chain.yaml:144
     gives ClusterRole/rbac-provisioner to ServiceAccount core/controller-sa
     without it: 3 route(s) closed, 0 left, posture 89/100
```

Each figure is **measured, not estimated**: Permtrail runs the whole analysis again
without that binding. Counting the paths that mention a binding would overstate
the result, because a route with a second way round is not closed by removing the
first. The top steps are also in every `permtrail scan` report.

## From a pull request to the cloud account

A cluster is rarely the first step or the last. Give Permtrail two more files and the path
starts where an attacker does and ends where the damage is:

<img src="docs/images/path-outsider.svg" alt="Six-step path from an outsider's pull request through the CI job deploy-preview, the AWS role shop-deploy, the group shop-deployers and the ServiceAccount platform/provisioner to the AWS role shop-provisioner, which administers the AWS account" width="100%">

```bash
permtrail scan ./manifests --terraform ./infra --pipeline pipeward-report/report.json --repository ORG/NAME
```

- `--terraform` reads AWS **trust policies**, EKS access entries, Pod Identity associations and
  administrator roles. An annotation that the trust policy refuses no longer draws a path.
- `--pipeline` reads a [Pipeward](https://github.com/mk12002/pipeward) report, which says which CI
  jobs somebody without any access can take over.

Both are optional, work alone, and need no network. The project in the picture is in
[`examples/pipeline-to-cloud/`](examples/pipeline-to-cloud/). Details and limits:
[`docs/CLOUD_AND_CI.md`](docs/CLOUD_AND_CI.md).

## Use it in CI

A live-cluster scanner tells you what is already deployed. By then the change has
shipped. Permtrail compares the base branch against the pull request:

<img src="docs/images/terminal-diff.svg" alt="Terminal output of permtrail diff showing three newly introduced escalation paths, a posture score drop from 89 to 59, and a failed gate" width="100%">

```yaml
on: pull_request
permissions:
  contents: read
  pull-requests: write          # only for `comment`
jobs:
  escalation-paths:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: mk12002/permtrail@v0.2.0   # or pin the commit SHA
        with:
          path: manifests
          base-ref: ${{ github.base_ref }}
          comment: "true"
```

The Action fetches the base branch, fails only on paths the change introduces,
and explains each one in the job summary and a pull-request comment. Without it:

```bash
git fetch origin "$GITHUB_BASE_REF"
git worktree add /tmp/base FETCH_HEAD
permtrail diff /tmp/base . --fail-on-new-path
```

The same command answers *"what does this chart upgrade do to my cluster?"* -
render the old and new versions and diff them.

The diff is identified by fingerprint, not by file and line, so reformatting a
file or adding a comment does not report phantom findings. That property is
tested — a diff that cries wolf is a diff the team switches off.

Or gate on absolute state:

```yaml
- run: permtrail scan ./manifests --format sarif --out ./out --fail-on P0
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: ./out/permtrail-report.sarif.json
```

More recipes — GitLab, Jenkins, pre-commit, Helm charts, PR comments, and notes
on tuning the gate so it does not get switched off:
[`docs/CI_RECIPES.md`](docs/CI_RECIPES.md).

### Accepted risks and your own rules

One YAML file, passed with `--config`, holds both:

```yaml
suppressions:
  - rule: E12
    resource: ServiceAccount/cert-manager/cert-manager-cainjector
    reason: cert-manager manages its own webhook. Reviewed by platform.
    expires: 2027-06-30
rules:
  - id: ORG-1
    title: Nothing outside platform may delete namespaces
    severity: HIGH
    match: {verbs: [delete], resources: [namespaces]}
    except: ["ServiceAccount/platform/*"]
```

A suppression needs a reason, can expire, stays visible in the report, and does
not raise the posture score. Permtrail never discovers the file by itself, because
a pull request could then silence the finding it introduces. Reference:
[`docs/CONFIGURATION.md`](docs/CONFIGURATION.md).

## Commands

```
permtrail scan <path>
    --format {json,html,sarif,markdown,all}   default: html
    --out DIR                        default: ./permtrail-report
    --fail-on {P0,P1,P2,P3}          exit 1 at or above this priority
    --baseline REPORT.json           count only findings new or worse since then
    --fix-plan N                     bindings to suggest, default 3, 0 to skip
    --max-depth N                    path search depth, default 6
    --namespace NS                   repeatable; restrict scope
    --ignore-system                  skip system: subjects (default on)
    --no-ignore-system               include them
    --verbose                        explain every step of each path
    --quiet / --stdout / --no-gitignore

permtrail paths <path> --from SUBJECT --to {cluster-admin,node,secrets,cloud,cloud-admin,any}
permtrail diff <baseline> <candidate> [--fail-on-new-path] [--fail-on-new P0..P3]
                                    [--json | --markdown] [--baseline-terraform PATH]
permtrail fix <path> [--steps N] [--json]
permtrail graph <path> --format {json,dot,bloodhound}
permtrail rules list [--json]
permtrail explain [REPORT.json] --provider {openai,anthropic,gemini,openrouter,azure}
                                    [--model M] [--base-url URL] [--question Q] [--yes]
permtrail version
```

`permtrail explain` is the optional, opt-in AI narration of a report — see
[AI analysis](docs/AI_ANALYSIS.md). It is the only command that uses the network,
it talks to a provider you configure (never to a cluster), and it never changes a
finding or an exit code.

`scan`, `diff` and `rules` take `--config FILE`. Every command that reads manifests
takes `--require-complete`, which finishes the report and then exits `1` when a file
could not be read in full or nothing was analyzed, so a wrong path cannot pass as a
clean result. `--strict` stops with `2` instead. Without either, such a result is
labelled as partial or not scored, and the exit code does not change.

The same commands take `--terraform PATH`, `--pipeline FILE`, `--repository ORG/NAME` and
`--deploy-account NAMESPACE/NAME`, described in
[`docs/CLOUD_AND_CI.md`](docs/CLOUD_AND_CI.md). `--from outsider` and `--from ROLE` then work too.

Exit codes: `0` clean, `1` gate tripped, `2` usage or configuration error.

`permtrail graph --format bloodhound` writes
[OpenGraph](https://bloodhound.specterops.io/opengraph/overview) JSON for
BloodHound CE.

`--from` accepts whichever spelling you have to hand: `ci-runner`,
`app/ci-runner`, or `system:serviceaccount:app:ci-runner`.

## The rule set

Run `permtrail rules list` for the full catalog, each entry with a **false-positive
note** — a tool that never tells you when it might be wrong trains you to ignore
it.

**Escalation (E) — permission-derived, the product**

| | Signal | |
|---|---|---|
| E1 | `create pods` (or a controller) → become any SA in the namespace | HIGH |
| E2 | `create pods` with no admission policy in the input → node breach | HIGH |
| E3 | `pods/exec`, `pods/attach`, ephemeral containers → inherit a pod's identity | HIGH |
| E4 | `get`/`list`/`watch secrets` → tokens and credentials | HIGH |
| E5 | `impersonate` users/groups/SAs → direct identity assumption | CRITICAL |
| E6 | Write bindings, or hold `bind`/`escalate` with the matching write → self-grant | CRITICAL |
| E7 | `update`/`patch` roles → rewrite your own permissions | CRITICAL |
| E8 | `update`/`patch` workload controllers → run as their SA | HIGH |
| E9 | `create serviceaccounts/token` → mint another identity's token | HIGH |
| E10 | `nodes/proxy`, even with only `get` → the kubelet API → every pod on the node | CRITICAL |
| E11 | Create + approve a CSR → a client cert for almost any user or group | CRITICAL |
| E12 | Write admission webhooks or a MutatingAdmissionPolicy → rewrite every object admitted (validating webhooks only: read the Secrets written from then on, HIGH) | CRITICAL |
| E13 | Write the provider's identity-mapping ConfigMap in `kube-system` | CRITICAL |
| E14 | `create persistentvolumes` → a hostPath PV → the node filesystem | HIGH |
| E15 | `update`/`patch namespaces` → remove the pod-security label | MEDIUM |
| E16 | Create a Tekton, Argo or Flux resource → act as its controller | HIGH |

Permtrail ships the rules of the **31 roles Kubernetes creates by itself**, so a
binding to `cluster-admin`, `admin` or `edit` is understood although no manifest
defines them. It also knows the **groups the API server assigns implicitly**: a
role granted to `system:serviceaccounts:app` reaches every account in `app`.

**Boundary (X1, X2, C1, C2)** an internet-facing workload (LoadBalancer, NodePort,
Ingress or Gateway route) or a CI job that an outsider can take over at the start of a path; a
cloud identity (EKS IRSA or Pod Identity, GKE or Azure workload identity) that another subject
can become; and an AWS trust policy that accepts any repository, account or ServiceAccount.
X2 and C2 need the [extra input](docs/CLOUD_AND_CI.md).

**Pod security (P1–P8)** privileged containers, host namespaces and
`shareProcessNamespace`, hostPath mounts, privilege escalation, capabilities,
writable root filesystems, token automount, missing limits. All of them rise in
priority when the workload's ServiceAccount is on a path.

**Isolation (N1–N3)** missing NetworkPolicy, allow-all selectors, unrestricted
egress. **Hygiene (H1–H5)** wildcards, cluster-admin bindings, default
ServiceAccount use, dangling bindings, anonymous grants.

## How it compares

| | Offline / pre-merge | Attack paths | Cross-linkage | Per-edge justification |
|---|---|---|---|---|
| **Permtrail** | yes | yes | yes | yes |
| kubesplaining | yes (cluster snapshot; live too) | yes | partial | yes |
| kube-chainsaw | yes (live too) | chains | partial | rule descriptions |
| KubeHound | no (live cluster) | yes, 26 edge types | partial | via Gremlin queries |
| rbac-police | partial (collected JSON) | no, per-identity | no | policy descriptions |
| KubiScan | no (live cluster) | no | no | no |
| rbac-tool | no (live cluster) | visualization only | no | no |
| Trivy / Checkov / kube-score | yes | no | no | n/a |

[kubesplaining](https://github.com/0hardik1/kubesplaining) is the closest
alternative: more rules, live collection and EKS support. Permtrail's differences
are the merge-time diff on plain manifests, the measured fix plan, and output
that is byte-identical between runs. KubeHound sees runtime truth Permtrail can only
infer, and its container-escape taxonomy is deeper. rbac-police's policies are
full Rego; Permtrail's custom rules only match permissions. rbac-tool generates least-privilege Roles; Permtrail only tells you
which rule to delete. Full honest write-up, including which of their ideas were
adopted here: [`docs/PRIOR_ART.md`](docs/PRIOR_ART.md).

**Measured head-to-head.** Run on nine real public Helm charts, kube-score
produced 408 findings and **zero** about RBAC or escalation paths — it lints pods
one at a time. Permtrail found 67 escalation paths on the same input, including
`argo-cd/argocd-application-controller → cluster-admin` and
`cert-manager/cert-manager-cainjector → cluster-admin`. Full method and numbers:
[`docs/COMPARISON.md`](docs/COMPARISON.md).

<p align="center">
  <img src="docs/images/three-facts.svg" alt="9 real Helm charts scanned. 0 RBAC findings from a popular linter. 67 escalation paths found by Permtrail." width="90%">
</p>

## How it works

```mermaid
flowchart LR
    subgraph parsers["parsers/"]
        L[loader<br/>line numbers] --> RB[rbac]
        L --> WL[workloads]
        L --> NW[network]
        L --> EX[exposure]
        TF[Terraform<br/>optional]
        PW[Pipeward report<br/>optional]
    end
    subgraph core["core/"]
        G[privilege graph<br/>deterministic search]
        RK[risk model<br/>path-aware scoring]
    end
    subgraph rules["rules/"]
        E[escalation E1–E16]
        X[boundary X1, X2, C1, C2]
        P[podsec P1–P8]
        N[isolation N1–N3]
        H[hygiene H1–H5]
    end
    subgraph emitters["emitters/"]
        J[JSON]
        HT[HTML + inline SVG]
        SA[SARIF 2.1.0]
        MD[Markdown]
    end
    RB --> G
    WL --> G
    NW --> G
    EX --> X
    TF --> G
    PW --> G
    G --> X --> RK
    G --> E --> G
    G --> P
    G --> RK
    E --> RK
    RK --> J
    RK --> HT
    RK --> SA
    RK --> MD
    style G fill:#eaf4ec,stroke:#3f8f57
    style RK fill:#e8effb,stroke:#2f5fbf
```

Parse → build the privilege graph → derive escalation edges → find shortest
paths to critical terminals → score with graph context → emit. Dependency
direction is one-way: `parsers`, `rules` and `emitters` all depend on `core`;
`core` depends on nothing internal.

Two design decisions worth knowing:

- **The graph is in-house, on the standard library.** No third-party graph
  library guarantees stable iteration order across versions, and unstable path
  ordering breaks CI diffs and erodes trust. Permtrail sorts nodes and edges by an
  explicit composite key *before every expansion*.
- **The shortest path is always found.** A backward pass labels every node with its
  exact distance to each target, and the forward search follows those labels. A
  budget limits only how many *alternate* routes are listed, so a large input can
  shorten the detail but never hide that a route exists. A synthetic tree of 1,000
  workloads scans in about 5 seconds on a laptop.

Determinism is tested across every format, including path ordering.

## Limitations

Read these before you rely on a clean scan. They are in the report too, and in
[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

1. **Manifests are not a cluster.** RBAC that exists in your cluster but not in
   the files you scanned is invisible to Permtrail. If you scan one directory of a
   repository, bindings defined elsewhere do not exist as far as it is concerned.
2. **Admission enforcement is assumed absent unless it is in the input.** Permtrail
   parses `pod-security.kubernetes.io/enforce` labels, Kyverno policies (mode and
   target) and Gatekeeper Constraints, and silences E2 only where they *provably*
   block both privileged pods and `hostPath` mounts. Audit mode, or blocking only
   one of the two, is not enough. It still cannot see a webhook deployed outside the
   scanned files, does not resolve label selectors in those policies, and does not
   evaluate CEL `ValidatingAdmissionPolicy`; those are the false-negative-safe
   direction (E2 keeps firing). Rule E2's MEDIUM confidence exists for exactly
   this reason, the assumption is printed in every report, and the scope limits
   are logged in [`docs/ROADMAP.md`](docs/ROADMAP.md).
3. **Built-in roles are the upstream defaults.** Permtrail uses the rules shipped
   with Kubernetes 1.36. If your manifests define a role with the same name, yours
   wins; if someone edited `edit` by hand in the cluster, only an export shows it.
   Aggregated ClusterRoles are resolved from the provided manifests.
4. **Paths are permission-derived possibility, not observed activity.** Permtrail
   reports the path. It never walks it, and it contains no code that could.
5. **Conjunctions are approximated.** Some escalations need two permissions at
   once (E11 needs create *and* approve; E14 needs a PV *and* a pod). Permtrail's
   graph is an ordinary digraph, so it collapses these into one edge whose
   justification names both preconditions and whose confidence reflects whether
   both were found. A hypergraph would model it exactly; this does not.
6. **A clean scan is evidence, not proof.** An empty folder or an unreadable file is not
   a clean scan: the result then says "not scored" or "Partial result".
7. **Real-chart paths are short and often inherent.** Calibrated against 9 real
   public Helm charts (374 manifests), most paths are 1–2 hops, and many are
   admission controllers that legitimately need the permission. Permtrail names and
   explains the route; whether to act is your call. See
   [`docs/CALIBRATION.md`](docs/CALIBRATION.md).

8. **Custom-resource and cloud paths stop at what the files say.** E16 does not
   read Argo CD project restrictions. What a cloud role may do is only known for AWS, only with
   `--terraform`, and only as far as "administers the account".

Permtrail belongs *upstream* of admission control, not instead of it. Kyverno and
Gatekeeper stop a deployment; Permtrail is a report that helps you review one.

## Security

Report a vulnerability in Permtrail privately through
[GitHub's private reporting](https://github.com/mk12002/permtrail/security/advisories/new), never in a public issue.
The policy is in [SECURITY.md](SECURITY.md).

Permtrail reads untrusted input, so its own hardening is part of the job. Each
guarantee below is enforced by a test in
[`tests/test_hardening.py`](tests/test_hardening.py), run in CI on every commit:

- **No code execution.** Safe YAML loader (no `!!python/object` RCE); an AST check
  bans `eval`/`exec`/`subprocess`; a payload test asserts nothing runs.
- **No network in the engine.** An AST check bans socket/HTTP/kubernetes imports
  across the whole analysis engine, and a CI job runs a full scan with sockets
  disabled. The one exception is the opt-in [`permtrail explain`](docs/AI_ANALYSIS.md)
  command: a separate test proves it is the *only* code that can open a socket,
  that it talks to an AI provider you configure and never to a cluster, and that a
  scan never even imports it.
- **Bounded resources.** 20 MB/file and 100k-file caps; a YAML alias bomb is
  verified bounded; deep nesting is caught as malformed, not a crash; regexes are
  proven non-backtracking.
- **No report injection.** Every user value is HTML-escaped in HTML/SVG; JSON and
  SARIF unicode-escape `< > &` so they are safe even embedded in a web UI; Markdown
  output neutralizes links, images, HTML and `@mentions`.
- **Secrets never leak.** Parsers never read Secret `data`/`stringData`; output is
  scrubbed of tokens and base64 blobs as a second layer.
- **No path escape.** Directory symlinks are not followed; non-regular files are
  skipped; writes go only to the chosen `--out` directory.

Full detail in [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

If you find an escalation path in a real project's shipped manifests, **disclose
it privately to those maintainers**. Do not publish an exploit and do not name a
project on an unverified finding. Permtrail reports escalation paths. It never walks them.

## Documentation

| | |
|---|---|
| [`docs/VISION.md`](docs/VISION.md) | What Permtrail is, who it is for, and explicitly what it is not |
| [`docs/PRIOR_ART.md`](docs/PRIOR_ART.md) | Honest comparison with existing tools, and which of their ideas were adopted |
| [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) | Permtrail's threat model for itself, and how each guarantee is enforced |
| [`SECURITY.md`](SECURITY.md) | Vulnerability reporting policy and the hardening guarantees |
| [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) | Suppressions, custom rules and baselines |
| [`docs/CLOUD_AND_CI.md`](docs/CLOUD_AND_CI.md) | Paths that begin in CI and end in the AWS account |
| [`docs/CI_RECIPES.md`](docs/CI_RECIPES.md) | Gate recipes for GitHub, GitLab, Jenkins, pre-commit |
| [`docs/CALIBRATION.md`](docs/CALIBRATION.md) | Results of calibrating against 9 real public Helm charts |
| [`docs/COMPARISON.md`](docs/COMPARISON.md) | Reproducible head-to-head vs kube-score and checkov |
| [`docs/ROADMAP.md`](docs/ROADMAP.md) | Honest ledger of remaining gaps, model approximations, and deliberate boundaries |
| [`CHANGELOG.md`](CHANGELOG.md) | Release history, including known gaps |
| [`docs/samples/`](docs/samples/) | Real JSON, HTML and SARIF output you can open |
| [`examples/`](examples/) | Copy-paste-runnable manifests, Python API, and CI snippets |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Adding a rule, adding a kind, the inert-fixture law |
| [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) | Contributor Covenant |

The same docs are easier to read at <https://mk12002.github.io/permtrail/>. Published versions and
their notes are on the [releases page](https://github.com/mk12002/permtrail/releases).

## Contributing

[`CONTRIBUTING.md`](CONTRIBUTING.md) covers adding an escalation rule, adding a
parser kind, and the **inert-fixture law** — fixtures are genuinely
misconfigured *declarative manifests*, never exploit tooling, enforced by
[`tests/test_inertness.py`](tests/test_inertness.py) on every commit.

```bash
pip install -e ".[dev]"
pytest
ruff check . && mypy src/permtrail
python tools/generate_docs_assets.py     # after changing report rendering
```

Good first issues: add an escalation rule, add a controller kind to
`POD_SPEC_PATHS`, or improve a false-positive note.

The [escalation conformance suite](tests/fixtures/conformance/README.md) pairs each
risk in the Kubernetes RBAC good-practices page with a safe neighbor that must
stay silent. It is tool-neutral: point any analyzer at it.

## Citation

If you use Permtrail in research or tooling, please cite it. GitHub's **Cite this repository** button
reads [CITATION.cff](CITATION.cff). This DOI always resolves to the latest version:

```bibtex
@software{kumar_permtrail,
  author    = {Kumar, Mohit},
  title     = {Permtrail: a {Kubernetes} {RBAC} and pod-security attack-path analyzer},
  year      = {2026},
  publisher = {Zenodo},
  doi       = {10.5281/zenodo.25443911},
  url       = {https://github.com/mk12002/permtrail}
}
```

<!-- toolbox:start -->
## More tools from the same author

Permtrail is one of five open-source security scanners by [Mohit Kumar](https://github.com/mk12002),
built on the same principles: static analysis, offline by default, SARIF output for code scanning,
a GitHub Action, and the Apache-2.0 license.

| Tool | The question it answers | Install |
|---|---|---|
| [Hornwork](https://github.com/mk12002/Hornwork) | Is this AI agent setup (MCP servers, models, skills, hooks, `CLAUDE.md`) safe to run? | `pip install hornwork` |
| [Stowscan](https://github.com/mk12002/stowscan) | Is this repository safe to open, install and build? | `pip install stowscan` |
| [Pipeward](https://github.com/mk12002/pipeward) | Can a pull request take over my CI/CD pipeline and its secrets? | `pip install pipeward` |
| [pqsift](https://github.com/mk12002/pqsift) | Which cryptography will quantum computers break, and what do I fix first? | `pip install pqsift` |
<!-- toolbox:end -->

## Author and license

Created and maintained by [Mohit Kumar](https://github.com/mk12002)
(ORCID [0009-0001-6632-4193](https://orcid.org/0009-0001-6632-4193)).

Licensed under [Apache-2.0](LICENSE). If you redistribute it, keep the [LICENSE](LICENSE) and
[NOTICE](NOTICE) files.
