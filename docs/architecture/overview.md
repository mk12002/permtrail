# Architecture overview

Permtrail is a pipeline of pure stages: files in, a report out, nothing in between
that touches a cluster or the network. This page is the map; each stage links to
the code that implements it.

```mermaid
flowchart TD
    A[Manifest files<br/>dir / helm template / kubectl -o yaml] --> B[loader.py<br/>multi-doc YAML+JSON, line numbers,<br/>Helm-template detection]
    B --> C1[parsers/rbac.py<br/>Roles+Bindings → flat Grants<br/>the scope chokepoint]
    B --> C2[parsers/workloads.py<br/>controllers → podSpec]
    B --> C4[parsers/exposure.py<br/>Services, Ingresses, routes]
    B --> C3[parsers/network.py<br/>NetworkPolicy coverage +<br/>admission mode/target/scope]
    C1 --> D[rules/*<br/>E1–E16, X1, X2, C1, C2, P1–P8, N1–N3, H1–H5<br/>+ your own rules]
    C2 --> D
    C3 --> D
    C4 --> D
    T[parsers/hcl.py, tfeval.py, cloud.py<br/>Terraform, optional] --> D
    W[parsers/pipeline.py<br/>Pipeward report, optional] --> D
    D --> E[core/graph.py<br/>PrivilegeGraph + deterministic search]
    E --> F[core/risk.py<br/>path-aware priority +<br/>saturating posture score]
    F --> G[emitters/*<br/>JSON · HTML · SARIF · Markdown · graph]
```

## The stages

**Loading** — [`parsers/loader.py`](https://github.com/mk12002/permtrail/blob/main/src/permtrail/parsers/loader.py)
reads every manifest with a safe round-trip YAML parser, preserving line numbers
for evidence. It refuses unrendered Helm templates by inspecting whether a
resource's *identity* (kind/name/namespace) parsed as a scalar — a rendered
manifest with `{{ }}` only in its *values* is analyzed normally.

**Parsing** — four parsers turn documents into clean model objects:

- **RBAC** ([`parsers/rbac.py`](https://github.com/mk12002/permtrail/blob/main/src/permtrail/parsers/rbac.py))
  flattens Roles/ClusterRoles and their bindings into `Grant` records. All scope
  correctness lives in one method, `Grant.matches` — so **no rule can forget**
  that a namespaced binding never grants a cluster-scoped resource, however
  permissive the ClusterRole it names. See [RBAC scope](rbac-scope.md).
- **Workloads** ([`parsers/workloads.py`](https://github.com/mk12002/permtrail/blob/main/src/permtrail/parsers/workloads.py))
  extracts the podSpec from every controller kind.
- **Network** ([`parsers/network.py`](https://github.com/mk12002/permtrail/blob/main/src/permtrail/parsers/network.py))
  computes NetworkPolicy coverage and parses admission policies by *mode*,
  *target*, and *scope*.
- **Exposure** ([`parsers/exposure.py`](https://github.com/mk12002/permtrail/blob/main/src/permtrail/parsers/exposure.py))
  works out which workloads are reachable from outside the cluster.

Two more read [optional input](../CLOUD_AND_CI.md). `parsers/hcl.py` reads Terraform's language,
`parsers/tfeval.py` works out values without running Terraform, and `parsers/cloud.py` turns them
into roles, trusts and cluster access. `parsers/pipeline.py` reads a Pipeward report.
`rules/external.py` joins both to the graph.

The RBAC parser also fills in what manifests leave out: the rules of the roles
Kubernetes creates itself (`data/builtin_cluster_roles.json`, generated from
upstream by `tools/generate_builtin_roles.py`), and ServiceAccounts that are
referenced but not declared.

**Rules** derive edges and findings from the parsed model. Each rule is a short
function over an `AnalysisContext`; each carries a false-positive note and names
the exact rule/binding to delete. See [the rule families](rules.md).

**Graph & pathfinding** — [`core/graph.py`](https://github.com/mk12002/permtrail/blob/main/src/permtrail/core/graph.py)
holds the directed property graph and finds simple paths from subjects to the
critical terminals (cluster-admin, node, secrets) with a **deterministic,
cycle-safe** best-first search guided by exact distances. The shortest path is
always found; a budget limits only alternates. See
[the graph engine](graph-engine.md).

**Risk** — [`core/risk.py`](https://github.com/mk12002/permtrail/blob/main/src/permtrail/core/risk.py)
assigns priority P0–P3 as a documented function of terminal criticality, path
length, the rule's base priority, and confidence — an isolated misconfiguration
ranks below the identical one provably on a chain — and computes the saturating
0–100 posture score. The report shows no score when nothing was analyzed, and names the
files it could not read (`coverage` and `unread` in the JSON).

**Fix plan** — [`core/plan.py`](https://github.com/mk12002/permtrail/blob/main/src/permtrail/core/plan.py)
picks the bindings that close the most routes, by running the analysis again
without each candidate.

**Configuration** — [`core/config.py`](https://github.com/mk12002/permtrail/blob/main/src/permtrail/core/config.py)
validates and applies [suppressions and custom rules](../CONFIGURATION.md).

**Emitters** render the same report to canonical JSON, self-contained HTML
(inline SVG diagrams, no JavaScript, no external requests), SARIF 2.1.0 and
Markdown. A separate emitter exports the graph for BloodHound and Graphviz.

## The one dependency rule

`parsers`, `rules`, and `emitters` import from `core`. The correctness-critical
center (`models`, `graph`, `risk`, `diff`, `redaction`) **imports from none of
them**, so it can be tested in isolation. Three modules in `core` are the
exception because wiring the stages together is their job: `engine`, `plan` and
`config`.

## Design commitments

Files-only forever · determinism (byte-identical output) · explainability (no
edge without a plain-language justification) · honest assumptions (state what you
cannot see, and lower confidence). These are enforced by tests, not convention —
see the [threat model](../THREAT_MODEL.md).
