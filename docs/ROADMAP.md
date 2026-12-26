# Roadmap and known limitations

This is the honest ledger. It records what Permtrail does *not* yet do, where its
model is an approximation, and what is a deliberate boundary rather than a
missing feature. A security tool that hides its blind spots is worse than one
that names them, because a reader who knows the edges can compensate; a reader
who trusts a silent gap cannot.

Entries are grouped: **deliberate boundaries** (will not change), **model
approximations** (correct-but-partial, documented in the affected rule's
false-positive note), and **planned work** (not built yet). The
[non-goals in VISION.md](VISION.md) bound the whole thing — Permtrail is a
review-time, files-only, explainable analyzer, and nothing here changes that.

---

## Recently closed

Kept short, so the ledger stays about what remains. See
[CHANGELOG.md](https://github.com/mk12002/permtrail/blob/main/CHANGELOG.md) for detail.

- **A result that analyzed nothing is "not scored"**, partial results name the unread
  files, and `--require-complete` fails on both. (`tests/test_coverage_status.py`.)
- **Report accessibility:** contrast, phone width, keyboard and print.
  (`tests/test_report_accessibility.py`.)
- **Built-in roles, implicit groups and undeclared accounts are resolved.** A binding
  to `cluster-admin` or `edit` used to lead nowhere unless a manifest defined the
  role. (`tests/test_conformance.py`.)
- **Custom rules, suppressions and baselines.** See [CONFIGURATION.md](CONFIGURATION.md).
- **The fix plan**, verified by re-analysis. (`tests/test_plan_and_outputs.py`.)
- **Boundary rules X1 and C1**, and escalation rules E15 and E16.
- **Path search keeps its guarantee at scale.** The shortest route is always found;
  a budget limits only alternates.
- **Admission detection now parses policy mode, target, and scope.** Rule E2 is
  silenced only by an admission policy Permtrail can *prove* blocks a privileged
  pod and a `hostPath` mount — Kyverno policies in `Enforce` mode, Gatekeeper
  Constraints in `deny` mode, or a `pod-security.kubernetes.io/enforce` label.
  Audit-mode and unrelated policies no longer create a false negative, and a
  Kyverno policy's `match`/`exclude` namespaces (and Gatekeeper
  `excludedNamespaces`) are honored. (`tests/test_admission.py`.)
- **Remediation synthesis.** Every escalation finding now carries a labeled
  least-privilege *suggestion* — a narrowed rule for a wildcard or an
  un-`resourceNames`'d read, a removal for an RBAC write — in
  `permtrail/rules/remediation.py`. (`tests/test_remediation.py`.)
- **E6/E7 privilege-escalation prevention is now a computed result, not a pure
  hedge**, for the case Permtrail can decide soundly: it computes whether the
  subject already holds cluster-admin-equivalent permissions and states the
  prevention outcome accordingly. (`tests/test_escalation.py`.)
- **Calibration re-run (2026-08) and the checkov head-to-head completed** on the
  nine-chart corpus, with real numbers in `CALIBRATION.md` and `COMPARISON.md`.
- **Property-based matcher tests.** The RBAC matcher's invariants — above all the
  cluster-scope chokepoint — are now checked across thousands of generated
  inputs. (`tests/test_rbac_matcher_properties.py`.)
- **Packaging.** On PyPI and GHCR (`permtrail`), a non-root `Dockerfile`, a reusable
  GitHub Action (`action.yml`), a `.pre-commit-config.yaml`, and a
  trusted-publishing release workflow.

---

## Deliberate boundaries (these will not change)

### No git-native diff (no subprocess)

`permtrail diff` compares two manifest *trees* you have already checked out; it
does not shell out to `git` to fetch a base revision itself. This is not an
oversight. Permtrail's headline safety property is *no code execution on input*,
enforced by an AST check (`tests/test_hardening.py`) that fails the build if the
package references `subprocess`, `os.system`, `eval`, `exec`, or `compile`.
Spawning `git` would breach exactly that guarantee. The supported pattern is to
let the CI system do the checkout (it already has the credentials and the
sandbox for it) and hand Permtrail two directories:

```bash
git fetch origin "$GITHUB_BASE_REF" && git worktree add /tmp/base FETCH_HEAD
permtrail diff /tmp/base . --fail-on-new-path
```

The recipes in [CI_RECIPES.md](CI_RECIPES.md) do exactly this for GitHub, GitLab
and Jenkins.

### No live-cluster mode, no remediation *application*

Permtrail reads files and writes reports. It never contacts a cluster and never
mutates one. Remediation *synthesis* (below) is on the roadmap; remediation
*application* is not, and belongs to a GitOps pipeline that a human reviews.

---

## Model approximations (correct, but partial)

Each of these is stated in the affected rule's false-positive note, printed by
`permtrail rules list` and embedded in every report — so a reader meets the caveat
at the finding, not only here.

### Admission-policy scope: one dimension remains unresolved

The admission parser decides *mode* (enforce vs audit), *target* (pod security
vs unrelated), and most of *scope* well. What remains:

- Kyverno `match`/`exclude` **namespace lists** are now parsed, and a namespaced
  `Policy` is scoped to its own namespace. What is *not* resolved is a
  match on labels, resource names or the requesting user (in Kyverno or
  Gatekeeper): that cannot be decided offline, so such a rule counts as covering
  nothing — E2 keeps firing where coverage is
  unproven (the false-negative-safe direction).
- A native `ValidatingAdmissionPolicy` (CEL) plus its `Deny` binding is **not**
  evaluated — the CEL expression is not interpreted — so a cluster relying
  solely on VAP for pod security will still see E2 fire. Again the safe
  direction (Permtrail reports the risk rather than hiding it).
- A `ValidatingWebhookConfiguration` points at an external service whose logic
  Permtrail cannot read, and a `PodSecurityPolicy`'s real effect depends on the
  admission plugin and RBAC. Both are recorded but treated as non-enforcing.

### Conjunctive escalations are single edges, not hyperedges

E11 (create *and* approve a CSR) and E14 (create a hostPath PersistentVolume
*and* cause a pod to bind it) are genuine *conjunctions*: two preconditions that
must both hold. The privilege graph is an ordinary directed graph, so each is
modeled as one edge whose justification names both preconditions, rather than
as a hyperedge with two tails. The finding is correct and the justification is
complete; what is approximated is the *graph shape*, which matters only if you
consume the raw edge list expecting hyperedge semantics. Confidence is lowered
when only one half of the pair is present in the input.

### Privilege-escalation prevention: computed for the cluster-admin case, partial for the rest

For E6 (binding creation) and E7 (role modification), the Kubernetes API server
refuses to grant permissions the subject does not already hold unless the
subject also has the `bind` verb (for bindings) or the `escalate` verb (for
roles). Permtrail tracks the two separately. Permtrail now **computes** the part it can
decide soundly: whether the subject already holds cluster-admin-equivalent
permissions (`*`/`*`/`*`) in the scanned manifests. For a binding that reaches
cluster-admin those *are* the permissions at stake, so the prevention outcome is
decided — the report states it as a computed result, not a hedge. What remains
partial is the **general rule-by-rule delta** against an arbitrary non-admin
target role (does the subject already hold each specific permission the role
grants?). That is deferred deliberately: an incomplete delta could *suppress* a
real finding, and a false negative is the worst outcome. Until it is exact,
Permtrail flags the risk at MEDIUM rather than deciding it wrongly.

### Secret-read token takeover is weaker on modern clusters

E4 treats `get/list/watch secrets` as a route to ServiceAccount tokens. Since
Kubernetes 1.24, a ServiceAccount no longer gets an auto-generated long-lived
token Secret; tokens are TokenRequest-projected and not stored in a readable
Secret. So on a modern cluster, reading Secrets does not by itself yield a usable
SA token unless a legacy token Secret was created explicitly. The read still
exposes every credential *actually stored* in a matched Secret, which is why the
finding stands — but the token-takeover angle specifically is weaker than it was
pre-1.24. Noted in E4's false-positive note.

---

## Planned work (not built yet)

### Remediation synthesis — first cut shipped; the complete-Role case remains

Every escalation finding now carries a labeled least-privilege *suggestion*
(`permtrail/rules/remediation.py`): a narrowed rule for a wildcard or an
un-`resourceNames`'d read, a removal for an RBAC write. What it does **not** yet
do is emit the *complete minimal Role* that keeps the workload working — that
needs the workload's real usage, which the manifests only partially reveal, so it
stays a suggestion clearly labeled "a starting point, not a drop-in," never an
auto-applied change. Closing the gap fully means modeling observed usage, which
is a live-data problem outside the offline boundary.

### Custom rules that add edges

[Custom rules](CONFIGURATION.md) match permissions and report findings. They cannot
add an edge to the graph, so an organization's own operator cannot yet be taught
to Permtrail the way E16 knows Tekton and Argo CD.

### Deeper cloud and GitOps context

For AWS, `--terraform` reads trust policies, EKS access and Pod Identity
([Cloud and CI paths](CLOUD_AND_CI.md)). Google and Azure identities still stop at the name, and
for AWS only "administers the account" is judged, not every permission. E16 does not read Argo CD AppProject
restrictions or Flux tenancy settings, which can make its finding less serious
than reported.

### A tree-wide formatter

The code is linted but not uniformly formatted, so CI does not check formatting.

### General permission-delta computation for E6/E7

The cluster-admin case is computed (see the approximation note above). The
remaining work is the general rule-by-rule delta: resolve the subject's current
effective permissions and diff them against an arbitrary target role, so Permtrail
can decide prevention for a binding to a *non-admin* role too. It must be exact
before it ships, because a wrong delta suppresses a real finding.

---

## Testing and calibration debt

- **The calibration corpus is nine charts.** Real-world false-positive rates are
  characterised on nine public Helm charts (see [CALIBRATION.md](CALIBRATION.md)),
  last run in December 2026. The findings were counted but not audited by hand. Nine charts is enough to
  have found three real bugs but not to publish a rate; the corpus should grow.
- **The checkov head-to-head is done** on the same corpus
  ([COMPARISON.md](COMPARISON.md)) — checkov scans 405 resources / 366 failed
  checks, ~58 RBAC-relevant, and zero escalation *paths*. What remains is
  breadth: kubesplaining and kube-chainsaw first, because they are the closest, then
  Trivy and Kubescape.
- **Re-running calibration needs `helm` and network**, which the offline scan
  environment deliberately lacks; it is a maintainer task run outside CI.

---

*If you find a gap not listed here, that is a documentation bug — please open an
issue. The value of this file is that it is complete.*
