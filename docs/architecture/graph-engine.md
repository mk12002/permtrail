# The graph engine

Escalation is a reachability question — *can this identity reach cluster-admin?*
— so Permtrail models the cluster as a directed property graph and answers it with
a path search. This page covers the graph, the terminals, and why the search is
deterministic.

## Nodes and edges

Nodes are the actors and assets: **subjects** (ServiceAccounts, users, groups),
**roles**, **workloads**, **namespaces**, **secrets**, **nodes**, and a synthetic
`CLUSTER_ADMIN` terminal. Edges are *capabilities*, each derived by a rule and
each carrying:

- an **edge type** (`CAN_CREATE`, `CAN_EXEC`, `RUNS_AS`, `CAN_BIND`,
  `CAN_READ_SECRET`, `REACHES_NODE`, …),
- a **plain-language justification** — the model refuses to construct an edge
  without one, so every hop in a reported path can be read as prose,
- a **confidence** level, and
- a **file:line evidence** reference.

## Terminals

Three destinations are "critical," because reaching any of them is game over:

- **`CLUSTER_ADMIN`** — full control of the cluster.
- **the node** — a privileged/hostPath pod, or `nodes/proxy`, reaches the kubelet
  and the node filesystem, which holds every pod's projected token.
- **cluster secrets** — the `<all secrets>` terminal, reachable by a cluster-wide
  secret read.

- **the AWS account** — a role that administers it, when
  [Terraform is given](../CLOUD_AND_CI.md).

A path is *critical* when it ends at one of these.

One more destination is reported but is not critical: `<secrets written from now on>`. A
validating webhook is sent each Secret as somebody writes it, and never sees the others.

Other cloud identities are also terminals you can ask about (`--to cloud`), but do not
count as critical, because nothing shows what the identity may do.

## Starting points

Paths start at every subject in scope, and at every workload reachable from
outside the cluster. The second group is what rule X1 reports.
With a Pipeward report there is one more: the outsider, whose paths may be two steps longer than
`--max-depth`, because the first two are outside the cluster. Rule X2 reports them.

## Deterministic, cycle-safe pathfinding

The search has two steps. A backward pass from each terminal labels every node
with its exact distance to it. A forward best-first search then follows those
labels over **simple** paths (no repeated node, so cycles terminate), so nodes
that cannot reach the terminal are never visited.

Determinism is a hard requirement, because unstable ordering makes CI diffs
meaningless. Every tie is broken by an explicit key (total length, then
confidence, then the edges' own order), and identical input yields byte-identical
output.

Three bounds keep it fast:

- **`--max-depth`** (default 6) caps path length.
- a **per-terminal alternates cap** limits how many distinct routes to the same
  terminal are reported.
- an **expansion budget** limits how hard the search works on alternates. It can
  never cost you the shortest path, and the report says when it was reached.

## Comparing two graphs

`permtrail diff` reports a path as new only if it could not be walked before. A
report lists a few alternates per route, so closing one can bring another into
view; the baseline's graph shows that it was there all along.

## Why in-house, on the standard library

The graph and search are built on the standard library — no external graph
engine. This keeps the offline guarantee trivially true (nothing to phone home),
keeps the dependency surface at one runtime package (`ruamel.yaml`, for line
numbers), and keeps the traversal simple enough to prove deterministic. The graph
is small — thousands of nodes, not millions — so a hand-written bounded search is
both sufficient and auditable.
