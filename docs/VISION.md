# Vision

## What Permtrail is

**A tool that answers one question well: who can become cluster-admin from here,
and how?**

It answers it from files, before anything is deployed, with an explanation a
human can follow and check.

## Who it is for

- **Platform engineers reviewing a pull request** that changes RBAC, who need to
  know whether it opens a route that did not exist before.
- **Security engineers hardening a multi-tenant cluster**, who need to see how
  grants compose across namespaces rather than one Role at a time.
- **Auditors**, who need evidence with a file, a line, and a stated assumption —
  not a score with hidden weights.
- **Teams gating manifest changes in CI**, who need a deterministic exit code.

## What it is not

Saying this precisely matters more than the feature list, because a tool that
overclaims gets trusted in situations it cannot cover.

- **Not a live-cluster CSPM.** It never contacts a cluster. Use KubeHound,
  kubesplaining or KubiScan for what is deployed right now.
- **Not an admission controller.** It cannot stop anything. Kyverno and
  Gatekeeper enforce; Permtrail belongs upstream of them, at review time.
- **Not a runtime-security agent.** It sees declarations, never behavior.
- **Not a general YAML or Kubernetes linter.** It will not tell you your labels
  are inconsistent or your image tag is `latest`. Trivy, Checkov and kube-score
  do that well already.
- **Not an exploitation tool.** It reports the path and never walks it. There is
  no mode, flag, or fixture that changes this.

## The design commitments

Six properties, each expensive to add later and cheap to hold from the start.

**1. Explainability is the product.** An escalation path a reader cannot follow
step by step is a defect, not a finding. Every edge carries a plain-language
justification that appears verbatim in the report; the model refuses to
construct an edge without one.

**2. Files only, forever.** No kubeconfig, no API server, no network. This is a
safety property *and* what makes the output deterministic enough to gate a merge
on, and it is enforced by a test that walks the syntax tree rather than by
convention.

**3. Determinism.** Same input, byte-identical output, path ordering included.
Unstable ordering makes CI diffs meaningless and quietly destroys trust in the
tool, so traversal sorts before every expansion.

**4. Calibration over volume.** Kubernetes configuration generates enormous
finding counts if you lint everything. Path-based prioritization — an isolated
misconfiguration ranks below the identical one that is provably part of a chain —
is what keeps the top of the report worth reading.

**5. Honest assumptions.** Static analysis cannot see admission controllers,
in-cluster RBAC absent from the input, or runtime state. Every such assumption
appears in the output, not silently baked into a confident number.

**6. The inert-fixture law.** Fixtures are genuinely misconfigured *declarative
manifests*, never exploit code. Absolute, and enforced on every commit.

## Where it is going

Demand-driven, each item its own cycle against the existing spine. The full,
current ledger — including model approximations and deliberate boundaries — is
[`ROADMAP.md`](ROADMAP.md).

- **Deeper admission-policy awareness.** *Done for the common case:* Permtrail now
  parses Kyverno policy mode and target and Gatekeeper Constraint enforcement,
  and silences E2 only when enforcement is *provably* present. Remaining depth —
  Kyverno namespace selectors and CEL `ValidatingAdmissionPolicy` evaluation — is
  tracked in the roadmap.
- **User-extensible rules.** *Done for permission matching:* see
  [`CONFIGURATION.md`](CONFIGURATION.md). Rules that add edges to the graph are still
  Python.
- **Least-privilege synthesis.** *First cut shipped:* every escalation finding
  now carries a labeled narrowing suggestion (a narrowed rule for a wildcard or
  an un-scoped read, a removal for an RBAC write). Emitting the *complete* minimal
  Role that preserves the workload's stated needs — as `rbac-tool gen` does —
  needs observed usage and remains the next step (see [`ROADMAP.md`](ROADMAP.md)).
- **Hypergraph edges.** Some escalations require a conjunction of permissions.
  Today those collapse into one edge with both preconditions named in the
  justification; modeling them exactly would be more precise.
- **Tenancy analysis.** Cross-namespace boundary violations in multi-tenant
  clusters, which is where the composition problem bites hardest.

## The measure of success

Not the number of findings. Two things:

1. **A platform engineer reads a path diagram and immediately understands an
   escalation they had not seen** — and can check it against their manifests
   without taking Permtrail's word for it.
2. **A team leaves `--fail-on-new-path` switched on** after three months,
   because it has never cried wolf.
