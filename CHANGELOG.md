# Changelog

All notable changes to Permtrail are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] — 2026-12-26

Paths can now start at a pull request and end in the AWS account. Three rules follow
Kubernetes more closely, and results are shown more honestly and briefly.

### Added

- **Paths from a pull request to the cloud account.** Two optional inputs, on every command that
  reads manifests. `--terraform PATH` reads AWS trust policies, EKS access entries, Pod Identity
  associations and administrator roles from `.tf` files or `terraform show -json`. `--pipeline FILE`
  reads a Pipeward report and starts paths at the outsider. `--repository` and `--deploy-account`
  connect the two. Everything stays offline, and no dependency was added.
- **Rule X2**: an outsider reaches the cluster or a cloud role through CI. **Rule C2**: an AWS trust
  policy accepts any GitHub repository, any ServiceAccount or any AWS account. There are now 38 rules.
- `AWS account administrator` is a critical target, and `paths --to cloud-admin` asks for it.
- With Terraform given, **C1 follows the trust policy**: a ServiceAccount whose annotation the
  policy refuses draws no path, and one whose role administers the account is CRITICAL.
- The `aws-auth` ConfigMap is followed when it is among the manifests.
- `diff --baseline-terraform`, and the Action inputs `terraform`, `pipeline-report`, `repository`
  and `deploy-account`.
- `examples/pipeline-to-cloud/` and the page [Cloud and CI paths](docs/CLOUD_AND_CI.md).

### Changed

- **A result that analyzed nothing no longer scores 100/100.** An empty folder, a wrong path,
  or a file that could not be read is now shown as "not scored", with the reason. When only
  part of the input could be read, the result says "Partial result" and names the files. In the
  JSON report, `postureScore` is `null` in these cases, and `scan.coverage`, `scan.coverageNote`
  and `scan.unread` are new. Default exit codes do not change.
- **Shorter terminal output.** `scan` lists each escalation path on one line, grouped by the
  binding that completes it. `--verbose` explains every step, as before. `paths` and `diff`
  explain a step once instead of repeating it for every path that uses it.
- `paths`, `fix` and `graph` now print the warnings about unread input that `scan` prints.
- `--strict` also refuses files that were skipped because they are too large or unreadable.

### Fixed

- **False positive: `create` rules with `resourceNames`.** 0.1.0 treated them as unrestricted. The API server
  does the opposite: an ordinary create request carries no name, so no listed name matches and the request is
  denied. Such a rule now counts only when the subject can also `patch` one of those names, because
  server-side apply creates objects by name.
- **False positive: validating webhooks.** Write access to `validatingwebhookconfigurations` alone was reported
  as a CRITICAL path to cluster-admin. A validating webhook can read and reject objects, not change them, so it
  is now HIGH and P1, with MEDIUM confidence. Its path leads to `<secrets written from now on>`, because the
  webhook never sees a Secret that nobody writes again. It does not count as a critical path.
- The nine-chart results are measured again with this version: 224 findings, 61 P0 and 67 escalation paths
  (0.1.0: 65 and 72). Kyverno and ingress-nginx changed, because of the validating webhooks.
- **E11** no longer names `system:masters` as the example. Kubernetes refuses that group for the standard client
  signer. The risk stays, because other identities bound to cluster-admin are accepted.
  These three were checked against a real Kubernetes 1.38.0 API server; see [docs/VALIDATION.md](docs/VALIDATION.md).
- The validation page counted ten conformance primitives. There are nine.
- The HTML report has readable contrast in light and dark mode, fits a phone, works with
  a keyboard and a screen reader, and prints cleanly.
- The GitLab recipe used an image without Git and kept a report that it never wrote.
- The GitHub Action's description fits the Marketplace limit, so the Action can be listed there.

### Security

- **The Action could run Python files from the checkout**, because `python -m venv` and `python -m pip` look for modules in the
  current folder. It now runs isolated.
- **Names in a manifest could act on the reader**: terminal codes, text-direction characters and CI
  commands such as `::error::`. They are spelled out on the terminal, in Markdown and in HTML.
- **A report could overwrite another file** through a link that the project planted at its path, or as its folder. That is
  refused with exit code 2.
- The Action updates only a comment written by a bot. Before, anyone could write its marker in a comment and have the report put there.
- The optional AI command does not follow redirects, so your key stays with the provider you chose.
- The container base image is pinned by digest.
- The release workflow signs where and how the files were built, and attaches that to the GitHub release.

### Added

- **`--require-complete`** on every command that reads manifests, and as an input of the
  Action: finish the report, then exit `1` when something was not read or nothing was analyzed.
- A mistyped command suggests the nearest one.
- `examples/gitlab-ci.yml`.
- **A browser demo** (`space/`): paste manifests and read the real report without
  installing anything. The released package runs inside the page, and nothing is uploaded.

## [0.1.0] — 2026-12-20

First release. Everything below is new.

### Optional AI analysis (opt-in, provider-agnostic)

- **New command `permtrail explain`** narrates a finished JSON report in plain
  English — executive summary, the paths that matter, a prioritised fix list —
  using an AI provider you configure. Supports OpenAI/ChatGPT, Anthropic, Google
  Gemini, OpenRouter, Azure OpenAI, and any OpenAI-compatible endpoint (a local
  Ollama/LM Studio/vLLM via `--base-url`). No vendor is baked in; there is no
  default provider and no bundled key. See `docs/AI_ANALYSIS.md`.
- **The engine stays offline.** The AI layer lives in an isolated `permtrail/ai/`
  subpackage, the only code in Permtrail allowed to open a socket. It adds no
  dependency (HTTP via the standard library). Tests prove no engine module imports
  a network module and that a scan never imports the AI layer; `explain` is
  advisory only and cannot change a finding, the posture score or the exit code.
- **Safe by default.** `explain` is off unless you run it, it sends only a redacted
  digest of the report (no raw manifests), it never contacts a cluster, and it
  shows exactly what will be sent and asks before sending (`--yes` for CI). Keys
  are named by environment variable, never passed on the command line.

### Proven against a live Kubernetes authorizer

- **`tools/validate_against_cluster.sh`** cross-checks every edge Permtrail reports
  against `kubectl auth can-i` on a real cluster, and confirms each safe-neighbour
  fixture is denied. 25 checks pass on k3s v1.31, including the namespace scope
  boundary and the MEDIUM-confidence calibration (verified with a server-side
  dry-run that creates nothing). See `docs/VALIDATION.md`.
- Real screenshots of the HTML report, the `paths` output and the validation run
  are committed under `docs/images/`.

### Renamed to Permtrail

The project was called Bastion until December 2026. The package, command, import
name, report files, JSON schema ids, default output directory, container image and
repository are all `permtrail` now. Nothing had been released under the old name.

### Correctness: routes that were missed

Each of these produced a clean or nearly clean report on a tree with a real route
to cluster-admin. All are covered by `tests/test_conformance.py`.

- **Built-in roles are resolved.** A ClusterRoleBinding to the built-in
  `cluster-admin` scored 100/100. The upstream rules of 31 default roles now ship
  with the package (`src/permtrail/data/`).
- **Implicit groups.** Grants to `system:serviceaccounts[:ns]`,
  `system:authenticated` and `system:masters` reach their members.
- **Undeclared ServiceAccounts** that a binding or workload names are part of the
  graph.
- **The fan-out cap no longer hides targets.** With more than 25 ServiceAccounts in
  a namespace, the privileged one could be dropped. Only dead ends are now.
- **E6** covers `update` and `patch` on bindings. **E12** covers
  MutatingAdmissionPolicy. **E1** knows that a pod can mount any Secret in its
  namespace. **E3** covers `update` on ephemeral containers.
- **E13** reports a cluster-wide ConfigMap write at LOW confidence when nothing in
  the input is in `kube-system`.
- **One malformed document no longer discards its neighbours**, and typed lists whose
  items lack `kind` (raw API responses) are understood.
- NetworkPolicy `matchExpressions`, transitive role aggregation, and pod-template
  labels are handled.
- **A ServiceAccount bound by its username** (`User system:serviceaccount:ns:name`) is
  the account itself. Such a binding to cluster-admin drew no path.
- **Two definitions of one role are combined, with a warning.** The last file used to
  win, so a harmless overlay could hide a wide-open base.
- **UTF-16 files are read.** Windows PowerShell 5.1 writes them on
  `kubectl ... > cluster.yaml`, and the export came out as "no resources found".
- **`.gitignore` patterns match as git matches them.** `/charts` also skipped
  `apps/charts`, and `apps/*.yaml` also skipped files in deeper directories.
- **An admission policy silences E2 only if it blocks both privileged pods and
  `hostPath`.** A policy that checked only `runAsNonRoot`, or had the word
  "privileged" in its message, was enough before. Wildcards in namespace lists,
  per-namespace audit overrides, and matches on labels, names or users are taken into
  account.
- **Impersonation of `system:masters` by name** is found when the rule also lists
  `serviceaccounts`.
- N3 counts an allow-all egress policy even when another policy restricts egress,
  because policies add up.
- Reaching the limit of 100,000 files is reported.

### Correctness: findings that were overstated

- **`bind` and `escalate` are no longer interchangeable.** Holding either without the
  write it applies to derives no path.
- A RoleBinding to cluster-admin is P1 and described as confined to its namespace.
- Hardening findings on a path (missing limits, writable root filesystem) are raised
  by at most one level, never to P0.
- Impersonating one named user is no longer an automatic P0.
- A `hostPath` counts as access to the node only for paths that give it away. Every
  path did before, `/srv/data` included.
- N2 no longer flags `podSelector: {}` on its own, which admits only the policy's own
  namespace. A DNS-only egress rule counts as a restriction for N3.
- RUNS_AS respects `automountServiceAccountToken` on the ServiceAccount as well as
  the pod.

### Added

- **`permtrail fix`**, and a *Where to start* section in reports: the bindings that
  close the most routes, each measured by re-running the analysis.
- **Rules E15** (namespace labels), **E16** (custom resources that act through a
  controller), **X1** (internet-facing workload starts a path) and **C1** (cloud
  identity another subject can reach).
- **`--config`**: suppressions with a required reason and optional expiry, and custom
  rules. See `docs/CONFIGURATION.md`.
- **`--baseline`**, **`--strict`**, and `--to cloud`.
- **Markdown output** for `scan` and `diff`, escaped for use in pull-request comments.
- **`permtrail graph`**: BloodHound OpenGraph, Graphviz DOT and JSON.
- **Escalation conformance suite**: 22 tool-neutral cases with safe neighbours.
- `diff` reports findings that became more urgent, and `--fail-on-new` counts them.
- JSON report: `fixPlan`, `suppressed`, and a `fingerprint` on each finding. The
  schema stays `permtrail-report/1`; existing fields are unchanged.

### Changed

- **Path search is about 35 times faster on large inputs** (1,000 synthetic
  workloads: 3 minutes to 5 seconds) and always finds the shortest path. The budget
  now limits only alternates.
- **`diff` no longer calls an old path new.** A path already walkable in the baseline
  is not reported when it moves into view. Pass the graphs to `diff.compare` to get
  this from Python.
- **The GitHub Action** checks out the base branch itself (`base-ref`), writes a job
  summary, can comment and upload SARIF, installs the pinned ref by default, and no
  longer substitutes inputs into shell code.
- SARIF locations are relative to the working directory, so code scanning can open
  them, and the partial fingerprint no longer changes when lines move.
- Redirected output is always UTF-8, including on Windows.
- `diff` prints warnings about both sides and says which. An output directory that
  cannot be written is a usage error, not a traceback.
- Pods and Jobs with only a `generateName` are listed as `prefix-*`.
- Tests run the command as a separate process, and CI fails below 95% branch coverage.
- CI runs the tests on Windows and runs the Action itself. The release workflow also
  publishes a container image.

### Calibration

Re-ran the nine-chart corpus on the same chart versions: 224 findings, 65 P0 and 72
escalation paths, up from 210, 57 and 49. See `docs/CALIBRATION.md` for what caused
the change.

### Fixed in the documentation

- The CI recipes used `git worktree add /tmp/base "$GITHUB_BASE_REF"`, which fails on
  a fresh runner.
- The OWASP mapping follows the 2025 list, and `PRIOR_ART.md` no longer claims that
  no comparable tool exists.

### Packaged as a product (src/ layout, examples, docs site, community files)

- **src/ layout.** The package moved to `src/permtrail/` — the modern packaging
  default that prevents tests from importing the un-installed source tree. All
  590+ tests, the wheel build, mypy, and coverage verified under the new layout.
- **`examples/`** — a self-contained vulnerable manifest set and its hardened
  counterpart, plus runnable `python_api.py`, `find_paths.py`, and `diff_gate.py`,
  a CI snippet, and a README. Kept honest by `tests/test_examples.py`.
- **Documentation site.** `mkdocs.yml` (MkDocs Material) builds the curated docs
  into a site, published to GitHub Pages by a new `docs` workflow.
- **Community-health files** at the repository root: `CONTRIBUTING.md` and
  `CHANGELOG.md` moved up from `docs/`, a new `CODE_OF_CONDUCT.md` (Contributor
  Covenant 2.1), and `requirements.txt`.
- **GitHub polish.** Issue templates (bug/feature) with a security-report
  redirect, a pull-request checklist template, `dependabot.yml` (weekly pip +
  actions), and a `codeql.yml` static-analysis workflow.

### Remediation synthesis

Every escalation finding now carries a labelled least-privilege **suggestion**,
synthesised from the offending rule (`permtrail/rules/remediation.py`): a narrowed
rule (with a concrete YAML snippet) for a wildcard verb/resource or an
un-`resourceNames`'d Secret/ConfigMap read, and a removal recommendation for an
RBAC write. It is explicitly "a starting point, not a drop-in" — the complete
minimal Role needs the workload's real usage, which manifests don't fully reveal.
20 new assertions in `tests/test_remediation.py`.

### E6/E7 privilege-escalation prevention is now a computed result

The `escalate`-verb check is no longer a pure heuristic. Permtrail computes whether
the subject already holds cluster-admin-equivalent permissions (`*`/`*`/`*`) in
the scanned manifests and states the prevention outcome accordingly — decided for
the cluster-admin case, with an honest scoped assumption otherwise. The report
now says "Permtrail computed that…" instead of "confirm whether that check applies."
The general non-admin-role delta remains future work (see `docs/ROADMAP.md`).

### Admission scope: Kyverno match/exclude namespaces

Building on the mode/target parsing below, a Kyverno `ClusterPolicy`'s
`match`/`exclude` namespace lists (and Gatekeeper `excludedNamespaces`) are now
honoured, so a policy that only covers some namespaces no longer silences E2
cluster-wide. A label-based `namespaceSelector` is treated as an unresolved
restriction (never widened to cluster-wide) — the false-negative-safe direction.

### Calibration re-run and checkov head-to-head completed

Re-ran the nine-chart corpus (2026-08) on the mode-parsing engine: 374 manifests,
210 findings, 57 P0, 49 escalation paths — up from 208/55/47, confirming the
admission change is monotonic (`docs/CALIBRATION.md`). Completed the checkov
head-to-head on the same corpus (`docs/COMPARISON.md`): checkov scans the charts
fine (405 resources, 366 failed checks, ~58 RBAC-relevant) but emits zero
escalation *paths*; the earlier "0 resources" was a cross-drive tooling artefact,
now corrected. Includes a verified scope example — checkov flags a namespaced
RoleBinding as "read all secrets"; Permtrail's E4 correctly scopes it to one
namespace.

### Admission detection now parses policy rules, not just presence

The largest correctness fix before release. Rule E2 (pod creation → node breach)
used to be silenced by the mere *presence* of any Kyverno or Gatekeeper resource
— including one in audit mode, or one that constrained something unrelated like
required labels. That is a false negative: it hid a real node-breach path behind
a policy that would never stop it. Admission detection now parses each policy's
**mode** and **target**, so E2 is silenced only by a policy Permtrail can prove
blocks a privileged pod:

- a Kyverno `(Cluster)Policy` in `Enforce` mode (top-level or per-rule
  `failureAction`) with a validate rule that references pod security;
- a Gatekeeper Constraint (detected by the `constraints.gatekeeper.sh` API
  group) in `deny` mode whose kind or parameters target pod security;
- a `pod-security.kubernetes.io/enforce` namespace label at baseline/restricted.

Audit-mode policies, unrelated policies, external webhooks and deprecated PSPs
are recorded but no longer silence E2. The change is **monotonic** — E2 can only
fire *more*, never less. 20 new tests in `tests/test_admission.py`; scope and
VAP limitations are recorded in `docs/ROADMAP.md`.

### Property-based tests for the RBAC matcher

`tests/test_rbac_matcher_properties.py` checks the matcher's invariants across
thousands of generated inputs (Hypothesis), most importantly the cluster-scope
chokepoint: no namespaced binding, however permissive the ClusterRole it names,
ever grants a cluster-scoped resource. A matching bug does not miss a finding —
it invents an escalation path — so this is the function most worth fuzzing.

### Packaging and distribution

- Published as **`permtrail`** on PyPI; install name reconciled everywhere.
- **`Dockerfile`** — a minimal, non-root, offline scanner image.
- **`action.yml`** — a reusable GitHub Action wrapping the diff/scan gate.
- **`.pre-commit-config.yaml`** — local lint/type/gate hooks, including Permtrail
  gating its own escalation fixture.
- **`.github/workflows/release.yml`** — tag → build → offline-verify → publish
  via PyPI Trusted Publishing (no long-lived token).
- **`docs/ROADMAP.md`** — a complete, honest ledger of remaining gaps,
  approximations, and deliberate boundaries.
- Placeholder repository URLs corrected to `mk12002/permtrail`; the two README
  hero diagrams moved into `docs/images/` (one generator, one drift guard).

### Correctness notes made explicit

The false-positive notes for E4, E6 and E7 now state their approximations
outright: E4's token-takeover angle is weaker on clusters ≥1.24 (projected
tokens are not stored in a readable Secret); E6/E7 use the `escalate` verb as a
*heuristic*, not the computed permission delta the API server evaluates.

### Calibrated against real charts

Ran Permtrail over 9 real public Helm charts (368 rendered manifests:
argo-cd, kube-prometheus-stack, kyverno, cert-manager, ingress-nginx, and
others). Full results in `docs/CALIBRATION.md`; head-to-head vs kube-score and
checkov in `docs/COMPARISON.md`. The exercise found and fixed three real bugs:

### Fixed

- **Silent false negative on rendered charts.** Files containing `{{ }}` inside
  *values* (Grafana dashboard JSON, Prometheus alert annotations) were skipped
  wholesale, discarding 122 real documents on kube-prometheus-stack and reporting
  a perfect score. Template detection now inspects only the resource *identity*,
  so a rendered manifest with braces in its values is analysed normally. New rule
  `L2` distinguishes an unrendered template from an unparseable file.
- **Posture score saturation.** The linear score clamped six of nine real charts
  to a flat, useless 0. Replaced with a hyperbolic curve that saturates,
  preserving ordering across the whole range (real charts now score 18–93).
- **Redundant escalation findings on already-admin subjects.** A subject bound to
  a `*`/`*`/`*` ClusterRole tripped all fourteen escalation rules (29 P0s on
  argo-cd), burying the binding itself. Such findings are now demoted to P3 with
  an explanation; the `H2` binding finding stays at P0.

### Added

- 21 SVG-geometry guard tests: every generated diagram is checked for
  overlapping text and text past the viewBox edge, with width estimates unified
  across the generator, the emitter, and the validator.

### Hardened

A dedicated security pass on the untrusted-input surface, with 26 new tests in
`tests/test_hardening.py` and a `SECURITY.md` policy:

- **Input bounds made real.** A 100,000-file discovery cap and a regular-file
  check (a FIFO/device with a manifest suffix is skipped, not read) join the
  existing 20 MB per-file cap. Directory symlinks are explicitly not followed.
  A YAML alias bomb is verified bounded; a pathologically nested document is
  caught as a malformed file instead of crashing; the misleading "alias bomb"
  comment that claimed a non-existent protection was replaced with the real one.
- **JSON and SARIF are now HTML-embedding-safe.** `<`, `>` and `&` are
  unicode-escaped, so a resource name like `</script><svg onload=…>` cannot break
  out of a `<script>` block in a web UI. Output stays valid JSON.
- **Redaction gap closed.** A value written `key=<base64>` was not redacted
  because the boundary check excluded `=`; it now is. Redaction is also
  depth-bounded so it can never overflow the stack on hostile nesting.
- **Non-finite JSON constants** (`NaN`, `Infinity`) are rejected on the
  strict-JSON path.

### The engine

- **Privilege graph** built in-house on the standard library. Nodes for
  subjects, roles, workloads, namespaces, secrets, nodes and a synthetic
  `CLUSTER_ADMIN` terminal; eleven edge types, each carrying a plain-language
  justification, a confidence level, and a file/line evidence reference.
- **Deterministic, cycle-safe path finding.** Breadth-first over simple paths,
  sorted before every expansion, bounded by `--max-depth`, a per-terminal
  alternates cap, and a global expansion budget that degrades to a
  truncated-but-labelled report rather than hanging.
- **Path-aware risk model.** Priority P0–P3 is a documented function of terminal
  criticality, path length, the rule's base priority, and confidence. An
  isolated misconfiguration ranks below the identical one that is provably part
  of a chain; graph context can raise a priority and never lowers one.
- **Posture score 0–100** from a published integer-only formula, printed in
  every report.

### Rules

- **Escalation E1–E14.** Pod creation, node breach, exec/attach, secret read,
  impersonation, binding creation, role modification, workload controller write,
  TokenRequest, `nodes/proxy`, CSR approval, admission-webhook control, provider
  identity-mapping ConfigMap, PersistentVolume creation.
- **Pod security P1–P8,** including `shareProcessNamespace` and `/var/log`
  hostPath detection, with `REACHES_NODE` edges that make a privileged pod part
  of a path rather than an isolated lint.
- **Isolation N1–N3** and **hygiene H1–H5.**
- **Cross-linkage:** a pod-security finding on a workload whose ServiceAccount
  lies on an escalation path is promoted one priority level.
- Every rule carries a **false-positive note**, printed by `permtrail rules list`
  and embedded in every report.
- Every escalation finding names **the exact rule and binding to delete.**

### Correctness

- A namespaced RoleBinding never grants access to a cluster-scoped resource,
  however permissive the ClusterRole it names — enforced centrally in
  `Grant.matches` so no rule can forget it.
- `resourceNames` narrowing is honoured, except where Kubernetes itself ignores
  it (on `create`), which the report states.
- Kubernetes' privilege-escalation prevention lowers E6/E7 confidence and is
  named in the justification when the `escalate` verb is absent.
- Subresources are distinct resources: `pods` does not match `pods/exec`.
- Aggregated ClusterRoles are resolved from the provided manifests, and the
  limitation is stated in every report.

### Interfaces

- `permtrail scan` with JSON, self-contained HTML (inline SVG path diagrams, no
  JavaScript, no external requests) and SARIF 2.1.0 output.
- `permtrail paths --from <subject> --to <terminal>` — the focused query.
- `permtrail diff <baseline> <candidate>` — newly introduced escalation paths
  between two manifest trees, with `--fail-on-new-path` and `--fail-on-new`.
  Identity is by fingerprint, so line shifts and file renames do not manufacture
  findings.
- `permtrail rules list` — the full catalog with false-positive notes.
- `--fail-on P0..P3` merge gate; exit codes 0/1/2.

### Guarantees

- **Files only.** No kubeconfig, no API-server call, no network at scan time —
  enforced by an AST check over the whole package, plus a CI job that runs a
  full scan with every socket operation blocked.
- **Never executes input.** No `eval`, `exec`, `compile`, `subprocess`.
- **Secret values never read and never emitted,** with output-side redaction as
  a second layer.
- **Deterministic:** byte-identical output across runs in all three formats,
  path ordering included.
- **Inert fixtures,** enforced on every commit.

### Documentation

- README with a worked four-hop example and generated diagrams.
- `docs/VISION.md`, `docs/PRIOR_ART.md` (honest comparison with KubeHound,
  rbac-police, KubiScan, rbac-tool and the manifest linters),
  `docs/THREAT_MODEL.md`, `docs/CI_RECIPES.md`, `docs/CALIBRATION.md`.
- `docs/images/` and `docs/samples/` generated from real fixtures through the
  real emitters by `tools/generate_docs_assets.py`; CI fails if they drift.

### Known gaps

- Conjunctive escalations (E11, E14) are collapsed into a single edge whose
  justification names both preconditions, rather than modelled as hyperedges.

[Unreleased]: https://github.com/mk12002/permtrail/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/mk12002/permtrail/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/mk12002/permtrail/releases/tag/v0.1.0
