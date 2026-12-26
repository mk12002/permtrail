# From a pull request to the cloud account

RBAC explains the middle of an attack. Two optional inputs add what comes before it and
after it:

| Input | Option | Adds |
|---|---|---|
| Terraform | `--terraform PATH` | Who may become which AWS role, which roles the cluster accepts, and which roles administer the account |
| A [Pipeward](https://github.com/mk12002/pipeward) report | `--pipeline FILE` | CI jobs that somebody without any access to the project can take over |

Together they give one path, with a file and a line for every step:

![Six-step path: an outsider takes over the CI job deploy-preview, which becomes the AWS role shop-deploy, which the cluster takes for the group shop-deployers, which can create a pod as the ServiceAccount platform/provisioner, which becomes the AWS role shop-provisioner, which administers the AWS account](images/path-outsider.svg)

Each input also works alone. Permtrail does not need Pipeward and does not run it; it reads
the JSON file. Nothing is asked of AWS or GitHub: the analysis stays offline.

## Try it

The project in the picture is in
[`examples/pipeline-to-cloud/`](https://github.com/mk12002/permtrail/tree/main/examples/pipeline-to-cloud).
It is deliberately vulnerable, and only a declaration: nothing in it runs.

```bash
cd examples/pipeline-to-cloud

# The cluster alone: one group is too powerful
permtrail scan k8s

# With Terraform and the Pipeward report that is in the folder
permtrail paths k8s --terraform infra --pipeline pipeward-report.json \
  --from outsider --to cloud-admin
```

On your own repository, make the report first:

```bash
pip install pipeward
pipeward scan . --format json --out pipeward-report
permtrail scan ./manifests --terraform ./infra \
  --pipeline pipeward-report/report.json --repository ORG/NAME
```

## What is read from Terraform

`--terraform` takes a folder with `.tf` files, or the output of `terraform show -json` for a
state or a plan. It can be repeated.

| Terraform | Used for |
|---|---|
| `aws_iam_role` with its trust policy | who may become the role |
| Policy attachments, inline and managed policies | whether the role administers the account: `AdministratorAccess`, `IAMFullAccess`, or `*` / `iam:*` on `*` |
| `aws_eks_access_entry`, `aws_eks_access_policy_association`, the `aws-auth` ConfigMap | what the cluster takes the role for |
| `aws_eks_pod_identity_association` | ServiceAccounts with a role that no annotation shows |
| The public modules `terraform-aws-modules/iam`, `/eks` and `/eks-pod-identity` | the same, from their arguments |

Variables with a default or a `.tfvars` value, locals, loops, conditions, local modules and
the common functions are worked out. An `aws-auth` ConfigMap among your manifests is read
without any option.

**A folder or a plan?** The folder shows how things refer to each other. A state shows the
final values. A plan for new resources is the weakest input, because it does not know what AWS
will assign, and that often includes the trust policy. Permtrail names what it could not work out.

## How a trust policy changes a finding

An annotation on a ServiceAccount is only a claim. The trust policy decides:

| Trust policy | Result |
|---|---|
| Names this ServiceAccount | The step is HIGH confidence |
| Names another one | No path is drawn, and a warning says that the annotation does nothing |
| Could not be read, or was not given | The step stays, with MEDIUM confidence |

`StringEquals` with a `*` is read the way AWS reads it: as a plain character that matches nobody.

## Which role can a CI job become?

1. **A role that the workflow names** in `aws-actions/configure-aws-credentials` (also Google and
   Azure login steps). If its trust policy is in the Terraform input and refuses this repository,
   no path is drawn.
2. **Any role whose trust policy accepts the repository**, when the job can request an identity
   token (`id-token: write`). The workflow does not need to name it, because an attacker inside
   the job can ask for it. This needs `--repository ORG/NAME`.
3. **The account you name** with `--deploy-account NAMESPACE/NAME`, for pipelines that hold a
   kubeconfig. Permtrail cannot see inside a secret, so it has to be told.

If a job can be taken over and nothing shows where it leads, the scan says so.

## The two rules

- **X2** reports a CI job that an outsider can take over and that leads to a cloud role or into
  the cluster. If the way continues to cluster-admin, a node, every Secret or an AWS
  administrator, it is CRITICAL and P0.
- **C2** reports a trust policy that accepts far more than one repository or account: any
  repository on GitHub, any ServiceAccount in the cluster, or any AWS account.

`AWS account administrator` is a critical target like cluster-admin. Rule C1 becomes CRITICAL
when the role behind the ServiceAccount is one.

## In a pull request

Give `diff` the Terraform of both sides, and a change in IAM counts like a change in RBAC:

```bash
permtrail diff base/manifests manifests --fail-on-new-path \
  --baseline-terraform base/infra --terraform infra
```

The GitHub Action does this by itself:

```yaml
- uses: mk12002/permtrail@v0.2.0
  with:
    path: manifests
    terraform: infra
    base-ref: ${{ github.base_ref }}
```

## Limits

- **AWS only.** Google and Azure identities appear by name, and what they may do is not read.
- **Permissions are not analyzed beyond "administers the account".** A role that can read one
  important bucket is shown as a cloud identity, without a judgment.
- **Nothing is known about organization policies, permissions boundaries, or session policies**,
  which can all make a role weaker than it looks.
- **One cluster at a time.** Permtrail cannot tell from the files that an access entry or an
  OIDC provider belongs to the cluster whose manifests you scan. Those steps are MEDIUM and say so.
- GitHub decides what a job may ask for: a job with an `environment:` is matched by that
  environment, others by `pull_request` or a branch.

## Checked against

- **OpenTofu 1.13 and the AWS provider**: the example and two public modules were applied to a
  local AWS simulator (moto). The roles, trusts and administrator flags read from the `.tf` files
  were the same as those read from the state that OpenTofu wrote.
- **16,124 `.tf` files of 18 public repositories**, among them the infrastructure of the Kubernetes
  project, GOV.UK and the AWS EKS Blueprints. All parse, except 30 that are symbolic links stored
  as text.
- In the Kubernetes project's repository, Permtrail follows Prow's ServiceAccounts through a trust policy
  to a role that an EKS access entry makes administrator of the build cluster. That is how the project
  means it to work, and it takes three files in two folders to see it.
