# Research note: privilege escalation in Kubernetes RBAC is a reachability problem

*A short technical note on the idea behind Permtrail. A fuller treatment is in the
draft manuscript under [`paper/`](https://github.com/mk12002/permtrail/tree/main/paper).*

## The problem

Kubernetes access control is usually reviewed one object at a time: a linter asks
"is this Role too broad?", "is this pod privileged?". But the grants **compose**.
`create pods` in a namespace is not "can start a pod" — because a pod
specification names the ServiceAccount it runs as, it is effectively "can become
any ServiceAccount in this namespace." Chain a few such individually-defensible
grants and a low-privilege CI token reaches cluster-admin. No per-resource check
sees the chain, because the chain is not a property of any single resource.

## The reframing

Model the cluster as a directed graph:

- **nodes** = subjects, roles, workloads, namespaces, secrets, the node, and a
  synthetic cluster-admin terminal;
- **edges** = capabilities derived from RBAC and pod-security facts (`can create
  pod as X`, `can exec into pod`, `runs as SA`, `can bind cluster-admin`, `can
  read all secrets`, `reaches node`).

Then "who can become cluster-admin?" is exactly **reachability** to the
cluster-admin terminal, and "how?" is a **path**. Escalation is a graph problem,
not a checklist problem. This is the same lens KubeHound and rbac-police apply to
a *live cluster*; Permtrail applies it to *manifests*, before deployment, offline
and deterministically.

## Why the details are the hard part

Reachability is easy; making it *sound* is not. Three things dominate:

1. **Scope correctness.** A namespaced binding to a `*`/`*`/`*` ClusterRole does
   not grant cluster-scoped resources. Get this wrong and the graph sprouts edges
   that reality rejects — confident false paths, the worst failure mode. Permtrail
   confines this to one method (`Grant.matches`) and fuzzes it with property-based
   tests.
2. **Honest assumptions.** Whether `create pods` reaches the node depends on
   admission control, which may live outside the scanned files. Permtrail parses
   admission policies by *mode* and *target* — an audit-mode policy blocks
   nothing — and where it cannot prove enforcement, it fires at MEDIUM confidence
   and states the assumption rather than guessing silently.
3. **Determinism.** A tool that gates merges must produce byte-identical output;
   every tie in the search is broken by an explicit key.

## Why it is measurable

Because the output is a set of *paths*, not a count of lints, the tool can be
evaluated against other tools on the same input: on nine real charts, kube-score
and checkov produced zero escalation paths; Permtrail produced 72, each an
identity → terminal chain with cited evidence. That comparison is reproducible
(see [benchmarks](../benchmarks/index.md)) and is the seed of a shared benchmark
for RBAC-escalation detection.

## Open directions

- A **general permission-delta** for the escalation-prevention check (currently
  computed only for the cluster-admin case).
- **Hyperedge** modeling for conjunctive escalations (E11/E14), presently
  collapsed to single edges with both preconditions named.
- Growing the calibration corpus toward a **published false-positive rate**.
