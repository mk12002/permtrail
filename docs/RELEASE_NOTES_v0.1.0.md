# Permtrail v0.1.0

The first public release of Permtrail — an **offline, deterministic** Kubernetes
RBAC and pod-security attack-path analyzer. It reads manifests and tells you
which identities can reach cluster-admin, the node, or cluster secrets, and
through what chain — with a plain-language justification and file:line evidence
for every step.

## Highlights

- **Privilege graph, in-house on the standard library.** Subjects, roles,
  workloads, namespaces, secrets, nodes, and a synthetic `CLUSTER_ADMIN`
  terminal. The shortest route from every subject to every target is always
  found; a budget limits only how many alternates are listed.
- **36 rules across six families** — escalation (E1–E16), boundary (X1, C1), pod
  security (P1–P8), isolation (N1–N3), hygiene (H1–H5), loader (L1–L2) — each carrying a
  false-positive note and the exact rule/binding to delete.
- **Knows what manifests leave out.** The rules of 31 built-in roles
  (`cluster-admin`, `admin`, `edit` and the rest) and the groups the API server
  assigns implicitly.
- **A measured fix plan.** `permtrail fix` ranks the bindings that close the most
  routes, each verified by re-running the analysis without it.
- **Paths that cross the boundary.** They can start at an internet-facing workload
  and end at a cloud identity.
- **Suppressions with reasons and expiry, custom rules in YAML, and baselines.**
- **Admission-aware.** E2 (pod-creation → node breach) is silenced only by an
  admission policy Permtrail can *prove* blocks privileged pods and `hostPath` mounts —
  Kyverno policies in `Enforce` mode (honouring `match`/`exclude` namespaces),
  Gatekeeper Constraints in `deny` mode, or a
  `pod-security.kubernetes.io/enforce` label.
- **Path-aware scoring** and a saturating posture score (0–100) from a published,
  integer-only formula, printed in every report.
- **Remediation synthesis.** Every escalation finding carries a labelled
  least-privilege suggestion — a narrowed rule for a wildcard or an
  un-`resourceNames`'d read, a removal for an RBAC write.
- **Outputs:** canonical JSON, self-contained HTML (inline SVG, no JavaScript, no
  external requests), SARIF 2.1.0, Markdown for pull-request comments, and a graph
  export for BloodHound and Graphviz.
- **Optional, opt-in AI narration.** `permtrail explain` turns a finished report
  into a plain-English briefing using an AI provider *you* configure — OpenAI,
  Anthropic, Gemini, OpenRouter, Azure, or any OpenAI-compatible endpoint
  (including a local model). No vendor is baked in, no key ships, no dependency is
  added. It is advisory only: it never changes a finding, the score, or the exit
  code, and it is the only command that uses the network.
- **Seven commands:** `scan`, `paths`, `diff`, `fix`, `graph`, `rules`, `explain`.
  `--fail-on P0..P3` and `diff --fail-on-new-path` are the merge gates.

## Guarantees, enforced by tests

- **The engine runs offline** — no kubeconfig, no API-server call, no network while
  it analyses, enforced by an AST check over every engine module plus a CI job that
  scans with every socket blocked. The one networked feature, the opt-in `explain`
  command, is isolated in its own subpackage; a test proves it is the only code that
  can open a socket, that it talks to an AI provider and never to a cluster, and
  that a scan never even imports it.
- **Never executes input** — no `eval`, `exec`, `compile`, `subprocess`.
- **Secret values never read or emitted**, with output-side redaction as a second
  layer.
- **Deterministic** — byte-identical output across runs, path ordering included.

## Evidence

**Proven against a live Kubernetes authorizer.** Every edge Permtrail reports is
cross-checked against `kubectl auth can-i` on a real cluster, and each safe-neighbour
fixture is confirmed denied — **25 checks, all passing**, including the namespace
scope boundary and the MEDIUM-confidence calibration (verified with a server-side
dry-run that creates nothing). The check is scripted and runs in CI on every change.
See [`docs/VALIDATION.md`](https://github.com/mk12002/permtrail/blob/v0.1.0/docs/VALIDATION.md).

A 22-case conformance suite covers the risks in the Kubernetes RBAC good-practices
page, each with a safe neighbour that must stay silent.

Calibrated against **nine real public Helm charts** (374 rendered manifests): 224
findings, 65 P0, 72 escalation paths, posture range 13–93. Head-to-head against
kube-score (0 RBAC findings) and checkov (RBAC lints, but 0 escalation *paths*).
See [`docs/CALIBRATION.md`](https://github.com/mk12002/permtrail/blob/v0.1.0/docs/CALIBRATION.md) and [`docs/COMPARISON.md`](https://github.com/mk12002/permtrail/blob/v0.1.0/docs/COMPARISON.md).

## Install

```bash
pip install permtrail
```

Or with Docker:

```bash
docker pull ghcr.io/mk12002/permtrail:0.1.0
```

Requires Python 3.11+. One runtime dependency: `ruamel.yaml`.

## Quickstart

```bash
# The question people actually ask:
permtrail paths ./manifests --from ci-runner --to cluster-admin

# Gate a merge: exit 1 if anything P2-or-worse exists
permtrail scan ./manifests --fail-on P2

# Reviewer's question: does this PR open a NEW route to cluster-admin?
permtrail diff ./base ./pr --fail-on-new-path
```

## Known limitations

Stated honestly in [`docs/ROADMAP.md`](https://github.com/mk12002/permtrail/blob/v0.1.0/docs/ROADMAP.md): admission `namespaceSelector`
and CEL `ValidatingAdmissionPolicy` are not evaluated; conjunctive escalations
(E11/E14) are modelled as single edges; the E6/E7 permission delta is computed
for the cluster-admin case only.

**Links:** [PyPI](https://pypi.org/project/permtrail/) · [Docker image](https://github.com/mk12002/permtrail/pkgs/container/permtrail) · [Docs](https://mk12002.github.io/permtrail/) ·
[DOI for this version](https://doi.org/10.5281/zenodo.25443912)

**Full changelog:** [`CHANGELOG.md`](https://github.com/mk12002/permtrail/blob/v0.1.0/CHANGELOG.md).
