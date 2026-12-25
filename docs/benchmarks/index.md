# Benchmarks

The claim "Permtrail finds escalation paths a linter can't" is only worth anything
with evidence. This is the evidence — reproducible, on real public software, with
the method written down so anyone can re-run it.

## Proven against a live authorizer

Before any benchmark, the first question is whether Permtrail's model of "who can
do what" is *correct*. It is checked against Kubernetes' own authorizer:
[`tools/validate_against_cluster.sh`](https://github.com/mk12002/permtrail/blob/main/tools/validate_against_cluster.sh)
applies the fixtures to a throwaway cluster and asks `kubectl auth can-i` about
every edge Permtrail reports — **25 checks, 0 failures**, including the namespace
scope boundary and the MEDIUM-confidence calibration (confirmed with a
server-side dry-run that creates nothing). Full method and screenshot:
**[VALIDATION.md](../VALIDATION.md)**.

## Conformance: every documented RBAC risk

The [escalation conformance suite](https://github.com/mk12002/permtrail/tree/main/tests/fixtures/conformance)
holds small manifests for 21 ways to escalate through RBAC, taken from the
Kubernetes
[RBAC good practices](https://kubernetes.io/docs/concepts/security/rbac-good-practices/)
and later additions, plus a trap that only looks like one. Each has a safe
neighbor that must stay silent. Permtrail's CI checks all of them in both
directions on every commit, and the manifests work with any analyzer.

## Speed

A synthetic tree with one ServiceAccount, role, binding and Deployment per
workload, scanned on a laptop (Windows, Python 3.11) to JSON:

| Workloads | Time |
|---|---|
| 100 | 0.7 s |
| 300 | 1.6 s |
| 1,000 | 5.1 s |

These are with `--fix-plan 0`. The default three-step plan re-runs the analysis up
to nine times and took 17 seconds in total at 1,000 workloads.

## Calibration: nine real Helm charts

Permtrail was run over **374 rendered manifests** from nine widely-used public Helm
charts (argo-cd, kube-prometheus-stack, kyverno, cert-manager, argo-workflows,
ingress-nginx, promtail, prometheus-node-exporter, grafana), re-run in December 2026 on
the current engine.

| Metric | Value |
|---|---|
| Manifests scanned | 374 |
| Total findings | 224 |
| P0 findings | 65 |
| Escalation paths | 72 |
| Posture range | 13–93 (median 31) |
| Slowest scan | about 6 s (kyverno, ~88k lines) |

Real escalation paths in shipped software — each verifiable at file:line:

- `argo-cd/argocd-application-controller` → cluster-admin (1 hop)
- `cert-manager/cert-manager-cainjector` → cluster-admin (admission-webhook write)
- `promtail/promtail` → the node (hostPath onto `/var/log` + `nodes/proxy`)

Full per-chart table, chart versions, and honest reading:
**[CALIBRATION.md](../CALIBRATION.md)**.

## Head-to-head: vs kube-score and checkov

Same corpus, three tools:

| Tool | Total findings | About RBAC | Escalation **paths** |
|---|---|---|---|
| kube-score | 408 | 0 (no RBAC checks) | **0** |
| checkov | 366 failed checks (405 resources) | ~58 RBAC-relevant | **0** (per-resource lints) |
| **Permtrail** | 224 | the whole tool | **72 paths** (86 escalation findings) |

The distinction is the last column: kube-score has no RBAC checks; checkov *does*
and they fire — but neither resolves a **subject → cluster-admin chain**. A
verified scope example: checkov flags a *namespaced* RoleBinding as "read all
secrets"; Permtrail's E4 correctly scopes it to one namespace and produces no path
to the cluster-secrets terminal.

Full method and numbers: **[COMPARISON.md](../COMPARISON.md)**.

## Reproduce it yourself

```bash
# 1. Render a corpus (helm required; Permtrail refuses unrendered templates)
mkdir -p corpus
for chart in argo/argo-cd prometheus-community/kube-prometheus-stack \
             jetstack/cert-manager kyverno/kyverno grafana/grafana; do
  helm template "$(basename "$chart")" "$chart" > "corpus/$(basename "$chart").yaml"
done

# 2. Run the calibration harness
python tools/calibrate.py corpus/ --out results/
```

The harness reports what it finds; it does **not** decide what is a false
positive — that judgement needs a human who knows the component, and the method
for making it is written up in CALIBRATION.md.
