# Permtrail

**A Kubernetes RBAC and pod-security attack-path analyzer. It reads your
manifests and tells you who can become cluster-admin, and how.**

Permtrail's analysis is **offline**. It reads files — a manifest directory, `helm
template` output, or a `kubectl get -o yaml` export. It never uses a kubeconfig,
never calls an API server, and makes no network request while it analyzes. That
is both a safety property and the reason its output is deterministic enough to
gate a merge on.

There is exactly one networked, opt-in command — [`permtrail explain`](AI_ANALYSIS.md) —
which narrates a finished report through an AI provider you configure and approve.
It is off unless you run it, it talks to that provider and never to your cluster,
and it never changes a finding, the score or the exit code.

<p align="center">
  <img src="images/linter-vs-graph.svg" alt="A per-resource linter reports disconnected warnings; Permtrail reports one connected path to cluster-admin." width="100%">
</p>

## The problem, in three sentences

Kubernetes RBAC grants compose in ways nobody reviews for. `create pods` in a
namespace is not "can start a pod" — it is **"can become any ServiceAccount in
this namespace"**, because a pod specification names the account it runs as.
Escalation is therefore a *graph* problem, not a checklist problem, and a linter
that examines one Role at a time can never see it.

## Install

```bash
pip install permtrail
```

Or with Docker:

```bash
docker pull ghcr.io/mk12002/permtrail:0.2.0
```

Requires Python 3.11+. One runtime dependency: `ruamel.yaml`, for line numbers.

## Quickstart

```bash
# Scan a manifest tree; writes a self-contained HTML report
permtrail scan ./manifests

# The same, with every step explained in the terminal
permtrail scan ./manifests --verbose

# The question people actually ask
permtrail paths ./manifests --from ci-runner --to cluster-admin

# From an outsider's pull request to the AWS account (optional input)
permtrail scan ./manifests --terraform ./infra --pipeline pipeward-report/report.json --repository ORG/NAME

# Gate a merge
permtrail scan ./manifests --format sarif --fail-on P0

# Which binding should I fix first?
permtrail fix ./manifests

# Does this pull request create a NEW route to cluster-admin?
permtrail diff ./base-branch ./pull-request --fail-on-new-path
```

Helm charts must be rendered first — Permtrail refuses to guess at unresolved
templates:

```bash
helm template ./chart > /tmp/rendered.yaml && permtrail scan /tmp/rendered.yaml
```

## Where to next

- **[Vision & non-goals](VISION.md)** — what Permtrail is, and explicitly what it is not.
- **[Prior art](PRIOR_ART.md)** — an honest comparison with kubesplaining, KubeHound, and the linters.
- **[Threat model](THREAT_MODEL.md)** — Permtrail's own security, and how each guarantee is enforced.
- **[Configuration](CONFIGURATION.md)** — suppressions, your own rules, and baselines.
- **[CI recipes](CI_RECIPES.md)** — gate recipes for GitHub, GitLab, Jenkins, and pre-commit.
- **[Calibration](CALIBRATION.md)** — results against nine real public Helm charts.
- **[Comparison](COMPARISON.md)** — the measured head-to-head vs kube-score and checkov.
- **[Roadmap](ROADMAP.md)** — an honest ledger of gaps, approximations, and deliberate boundaries.

Runnable examples live in the [`examples/`](https://github.com/mk12002/permtrail/tree/main/examples)
directory of the repository.

## Get it and cite it

| | |
|---|---|
| Package | [permtrail on PyPI](https://pypi.org/project/permtrail/) |
| Docker image | [ghcr.io/mk12002/permtrail](https://github.com/mk12002/permtrail/pkgs/container/permtrail) |
| Source and releases | [GitHub](https://github.com/mk12002/permtrail) · [v0.2.0](https://github.com/mk12002/permtrail/releases/tag/v0.2.0) |
| DOI, all versions | [10.5281/zenodo.25443911](https://doi.org/10.5281/zenodo.25443911) |
| DOI, 0.1.0 only | [10.5281/zenodo.25443912](https://doi.org/10.5281/zenodo.25443912) |

## The project ecosystem

Permtrail is one focused tool, and the repository is its technical source of truth.
Everything else — the evidence, the paper, the write-ups — hangs off it.

```mermaid
flowchart TD
    T["Permtrail<br/>CLI · Python API · SARIF"] --> R["GitHub repository<br/>the source of truth"]
    R --> D["Docs site<br/>architecture · threat model · OWASP"]
    R --> B["Benchmarks<br/>conformance · 9-chart calibration · head-to-head"]
    R --> Q["Tests<br/>conformance suite · property-based"]
    R --> REL["Releases"]
    REL --> PY["PyPI<br/>permtrail"]
    REL --> Z["Zenodo<br/>DOI per release"]
    R --> P["Research paper<br/>paper/"] --> AX["arXiv<br/>cs.CR / cs.SE"]
    R --> C["Write-ups"] --> BL["Hashnode · Dev.to · Medium InfoSec"]
    BL --> SOC["LinkedIn · X · Reddit · HN"]
```

Created and maintained by [Mohit Kumar](https://github.com/mk12002) (ORCID [0009-0001-6632-4193](https://orcid.org/0009-0001-6632-4193)).
