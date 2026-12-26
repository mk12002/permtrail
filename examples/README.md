# Permtrail examples

Copy-paste-runnable examples. Install Permtrail first (`pip install permtrail`,
or `pip install -e ".[dev]"` from a checkout), then run any of these from the
repository root.

## The sample manifests

| File | What it is |
|---|---|
| [`manifests/vulnerable.yaml`](manifests/vulnerable.yaml) | A two-hop escalation: `ci-runner` can create pods in `build`, so it can run a pod as `deployer`, who can read **every Secret in the cluster**. Every grant is individually defensible; together they are a route. |
| [`manifests/hardened.yaml`](manifests/hardened.yaml) | The same two accounts with the escalation removed — `ci-runner` can only *view* pods, and `deployer` reads one named Secret. Permtrail reports no path. |

Both are **inert**: they declare RBAC, they run nothing.

## From a pull request to the cloud account

[`pipeline-to-cloud/`](pipeline-to-cloud/) is a small project with a workflow, Terraform and
manifests. Each file has one ordinary mistake; together an outsider's pull request reaches the
administrator of the AWS account. `pipeward-report.json` is the real output of
[Pipeward](https://github.com/mk12002/pipeward) 0.3.0 for that workflow. Do not deploy any of it.

```bash
cd examples/pipeline-to-cloud
permtrail scan k8s --terraform infra --pipeline pipeward-report.json
permtrail paths k8s --terraform infra --pipeline pipeward-report.json --from outsider --to cloud-admin
```

## Command line

```bash
# Scan and write a self-contained HTML report
permtrail scan examples/manifests/vulnerable.yaml

# The question people actually ask
permtrail paths examples/manifests/vulnerable.yaml --from ci-runner --to secrets

# Gate on absolute state (exit 1 if any P0 finding)
permtrail scan examples/manifests/vulnerable.yaml --format sarif --fail-on P0

# Does the change introduce a NEW route? (hardened -> vulnerable does)
permtrail diff examples/manifests/hardened.yaml examples/manifests/vulnerable.yaml --fail-on-new-path

# Which binding should I fix first?
permtrail fix examples/manifests/vulnerable.yaml
```

## Python API

| Script | Shows |
|---|---|
| [`python_api.py`](python_api.py) | The one-call `engine.scan(...)`, then reading findings, paths, and the posture score programmatically. |
| [`find_paths.py`](find_paths.py) | Filtering escalation paths to a chosen terminal — the API form of `permtrail paths`. |
| [`diff_gate.py`](diff_gate.py) | The CI gate in Python: fail only on *newly introduced* critical paths. Exits 1 on the vulnerable manifest. |

```bash
python examples/python_api.py
python examples/find_paths.py
python examples/diff_gate.py ; echo "exit code: $?"
```

## CI

[`github-actions-gate.yml`](github-actions-gate.yml) is a ready-to-use workflow
that blocks a pull request introducing a new escalation path, and
[`gitlab-ci.yml`](gitlab-ci.yml) does the same on GitLab. More recipes, for
Jenkins and pre-commit, are in [`docs/CI_RECIPES.md`](../docs/CI_RECIPES.md).
