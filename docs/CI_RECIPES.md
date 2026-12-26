# Permtrail as a CI gate

Copy-paste recipes. All of them are offline: no cluster credentials are needed
in the job, which is the point.

---

## Choosing a gate

There are two useful gates and they answer different questions.

| Gate | Question | Use when |
|---|---|---|
| `permtrail diff --fail-on-new-path` | *Does this change create a route that did not exist?* | Always. This is the one teams keep switched on. |
| `permtrail scan --fail-on P0` | *Is the absolute state acceptable?* | Once you have driven existing findings down, or on a new repository. |

Start with the diff gate. Turning on an absolute gate against an existing
codebase produces a wall of findings on day one and gets disabled by Friday.

---

## GitHub Actions

### The diff gate (recommended)

```yaml
name: rbac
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

The Action fetches the base branch itself, writes the result to the job summary,
and keeps one pull-request comment up to date. On a pull request from a fork,
GitHub gives the job a read-only token, so the comment is skipped; the gate and
the job summary still work.

| Input | Default | |
|---|---|---|
| `path` | `.` | Manifest directory, relative to the repository root |
| `base-ref` | | Branch to compare with. Empty means a full scan |
| `base` | | A baseline directory you prepared yourself, instead of `base-ref` |
| `fail-on-new-path` | `true` | The diff gate |
| `fail-on` | `P0` | The gate for a full scan |
| `config` | | [Suppressions and custom rules](CONFIGURATION.md). With `base-ref`, read from the base branch |
| `require-complete` | `false` | Also fail when a manifest could not be read in full, or nothing was analyzed |
| `sarif` | `false` | Upload to code scanning. Needs `security-events: write` |
| `comment` | `false` | Comment on the pull request. Needs `pull-requests: write` |
| `version` | | Install this PyPI version instead of the Action's own code |

### The same gate without the Action

```yaml
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install permtrail
      - name: No new routes to cluster-admin
        run: |
          git fetch --depth=1 origin "$GITHUB_BASE_REF"
          git worktree add /tmp/base FETCH_HEAD
          permtrail diff /tmp/base . --fail-on-new-path --markdown >> "$GITHUB_STEP_SUMMARY"
```

### Code scanning (SARIF)

Findings appear inline on the pull request diff, with the escalation chain in
the alert message.

```yaml
permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - run: pip install permtrail

      # Run from the repository root, so locations match your files.
      - run: permtrail scan ./manifests --format sarif --out ./out

      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ./out/permtrail-report.sarif.json
          category: permtrail
```

### With a Helm chart

Permtrail refuses to guess at unrendered templates, so render first.

```yaml
      - uses: azure/setup-helm@v4
      - run: |
          mkdir -p /tmp/rendered
          for chart in charts/*/; do
            helm template "$chart" > "/tmp/rendered/$(basename "$chart").yaml"
          done
          permtrail scan /tmp/rendered --format all --out ./report --fail-on P0
```

---

## Reviewing a chart or operator upgrade

A minor version bump can quietly add a ClusterRole. Render both versions and ask
what changed:

```bash
helm template app repo/chart --version 1.4.0 > old.yaml
helm template app repo/chart --version 1.5.0 > new.yaml
permtrail diff old.yaml new.yaml --fail-on-new-path
```

Use the same values file for both. Add `--include-crds` if the chart ships
custom resources you care about. With Kustomize, use `kustomize build`.

## Auditing a running cluster

Permtrail never connects to one. Export what it needs and scan the file:

```bash
kubectl get clusterroles,clusterrolebindings,roles,rolebindings,serviceaccounts,\
pods,deployments,statefulsets,daemonsets,jobs,cronjobs,services,ingresses,\
networkpolicies,namespaces -A -o yaml > cluster.yaml
permtrail scan cluster.yaml
permtrail fix cluster.yaml
```

The export does not include Secrets and does not need to. Treat it, and the
report, as sensitive. Add your Kyverno or Gatekeeper policy kinds to the list so
Permtrail can see what admission control already blocks.

---

## GitLab CI

Also in the repository as [`examples/gitlab-ci.yml`](https://github.com/mk12002/permtrail/blob/main/examples/gitlab-ci.yml).

```yaml
permtrail:
  image: python:3.12 # not -slim, which has no git
  variables:
    MANIFESTS: manifests
  before_script:
    - pip install --quiet permtrail==0.2.0
  script:
    # The report to read. It does not fail the job; the second scan is the gate.
    - permtrail scan "$MANIFESTS" --quiet
    - git fetch --depth=1 origin "$CI_MERGE_REQUEST_TARGET_BRANCH_NAME"
    - git worktree add --detach /tmp/base FETCH_HEAD
    # A directory that this change adds does not exist on the target branch.
    - mkdir -p "/tmp/base/$MANIFESTS"
    - permtrail diff "/tmp/base/$MANIFESTS" "$MANIFESTS" --fail-on-new-path --require-complete
  artifacts:
    when: always
    paths: [permtrail-report/]
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
```

---

## pre-commit

The repository ships a ready-to-use [`.pre-commit-config.yaml`](https://github.com/mk12002/permtrail/blob/main/.pre-commit-config.yaml)
that runs ruff, mypy, and a Permtrail gate on its own escalation fixture. For your
own repository, the minimal hook is:

```yaml
# .pre-commit-config.yaml
repos:
  - repo: local
    hooks:
      - id: permtrail
        name: permtrail (no P0 escalation paths)
        entry: permtrail scan --quiet --fail-on P0 --format json --out /tmp/permtrail
        language: system
        pass_filenames: false
        files: '\.(ya?ml)$'
```

Install it with `pip install pre-commit && pre-commit install`.

---

## Jenkins

```groovy
stage('RBAC escalation paths') {
  steps {
    sh '''
      pip install --quiet permtrail
      permtrail scan ./manifests --format all --out ./permtrail-report --fail-on P0
    '''
  }
  post {
    always {
      publishHTML(target: [
        reportDir: 'permtrail-report',
        reportFiles: 'permtrail-report.html',
        reportName: 'Permtrail escalation paths',
        keepAll: true
      ])
    }
  }
}
```

The HTML report is a single self-contained file with no JavaScript, so it
survives Jenkins' Content-Security-Policy without the usual `System.setProperty`
workaround.

---

## Tuning the gate

**Too noisy on first run.** Start with `--fail-on P0` and only the diff gate.
Move to `P1` once the P0s are closed.

**A legitimate operator keeps tripping it.** Check the false-positive note first
(`permtrail rules list`). If the grant really is required, the right fix is usually
to narrow it: `resourceNames`, or a RoleBinding instead of a ClusterRoleBinding. If
you cannot, record the decision in a [suppression](CONFIGURATION.md) with a reason
and an expiry date.

**An existing codebase with many findings.** Use the diff gate, or a
[baseline](CONFIGURATION.md#baselines).

**A typo in the path passes.** The result says that nothing was analyzed, but the job
stays green. Add `--require-complete` (in the Action: `require-complete: "true"`). It
finishes the report, then exits `1` when nothing was analyzed or a file could not be
read in full. `--strict` stops with `2` instead.

**A large monorepo is slow.** Scan the directory that changed:

```bash
permtrail scan "$(git diff --name-only origin/main | xargs -n1 dirname | sort -u | head -1)"
```

Or lower `--max-depth`. Note the trade-off: a lower depth finds fewer paths, and
the ones it misses are the long ones — which are also the least urgent.

**Terraform in the same repository.** Give the Action `terraform: infra` and it also fails when an
IAM change opens a new path. With a Pipeward report from an earlier step (`pipeline-report:`), paths
start at an outsider's pull request. See [Cloud and CI paths](CLOUD_AND_CI.md).

**Restrict to one tenant:**

```bash
permtrail scan ./manifests --namespace team-a --namespace team-a-staging
```

---

## What the exit codes mean

| Code | Meaning |
|---|---|
| `0` | Clean, or below the gate threshold |
| `1` | The gate tripped, or `--require-complete` found input that was not fully read |
| `2` | Usage or configuration error, or input that `--strict` refuses |
| `130` | Interrupted |

Without `--require-complete` or `--strict`, a malformed manifest never fails a scan. It produces a warning plus a LOW
finding (rule `L1`) and the scan continues, because a blind spot you are told
about is better than a red build with no report.
