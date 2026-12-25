# Validated against a live Kubernetes authorizer

A static analyzer is only worth trusting if its model of "who can do what" matches
what the real API server would actually allow. Permtrail's does. This page is the
proof, and it is reproducible on any throwaway cluster in a couple of minutes.

The harness is [`tools/validate_against_cluster.sh`](https://github.com/mk12002/permtrail/blob/main/tools/validate_against_cluster.sh).
It applies Permtrail's own fixtures to a cluster and then, for every edge Permtrail
reports, asks Kubernetes' own authorizer — `kubectl auth can-i` — whether the
action is really permitted, and whether the deliberately *safe* neighbor is
really denied. Ground truth comes from the cluster, not from Permtrail.

## The result

Run against k3s (Kubernetes v1.31), **25 checks, 0 failures:**

![Live validation: 25 checks pass against the Kubernetes authorizer](images/live-validation.png)

Every row is the real API server agreeing with Permtrail:

- **The four-step chain** from the README — each hop confirmed, including the one
  that matters most for correctness: `ci-runner` can create pods **in its own
  namespace but not another**. A tool that ignored the namespace boundary would
  wave through a path that cannot exist.
- **The confidence calibration is correct.** Permtrail marks the final hop
  (`controller-sa` → cluster-admin) **MEDIUM**, not HIGH, because that account can
  write ClusterRoleBindings but lacks the `bind` verb. The harness confirms this
  with a **server-side dry-run** (which runs admission and escalation prevention
  but creates nothing): the API server refuses it with *"attempting to grant RBAC
  permissions not currently held."* Permtrail's hedge is exactly right — the
  primitive exists, but Kubernetes' built-in escalation prevention blocks it
  unless the subject already holds those rights.
- **The conformance suite** — nine documented escalation primitives (create pods,
  read secrets, impersonate, bind, patch bindings, approve CSRs, patch workloads,
  mint tokens, exec into pods) — each **allowed for the vulnerable subject and
  denied for its safe neighbor.** That second half is the false-positive guard:
  it shows Permtrail fires on the real risk and stays silent on the lookalike.
- **The trap case.** A RoleBinding cannot grant a cluster-scoped resource, however
  permissive the role it names. The authorizer denies it, and Permtrail reports no
  path — the single most common way RBAC tools overstate risk, avoided.

## Why `auth can-i`, and why dry-run

`kubectl auth can-i` is the API server's authorization endpoint. It answers the
exact question Permtrail computes offline, so it is the right oracle. It is also
read-only: it decides, it does not act.

The one escalation the harness probes — self-binding cluster-admin — is run with
`--dry-run=server`. That path runs through authentication, admission and RBAC
escalation prevention on the real server and then **discards the object**. Nothing
is created, nothing is escalated. Permtrail never walks a path; neither does its
test harness.

## Three corrections checked for 0.2.0

These were checked on 25 December 2026 against `kube-apiserver` 1.38.0 with RBAC
turned on (the official envtest binaries). The harness below does not cover them.

| Question | What the API server did |
|---|---|
| Does `create` on Pods, limited to `resourceNames: [x]`, create Pod `x`? | No. Both an ordinary create and server-side apply were forbidden. |
| Does it with `patch` on the same name? | Only through server-side apply, and only for `x`. An ordinary create stayed forbidden. |
| Can a certificate request for the standard client signer ask for the `system:masters` group? | No, it was refused. A request for another group was accepted. |
| What can a validating webhook do with a Secret? | It received the value. When it answered with a patch, the server rejected the answer and stored the Secret unchanged. A mutating webhook's patch was applied. |

## Reproduce it

Any throwaway cluster works — kind, minikube or k3s. Never run it against
production (it creates fixture RBAC in `app`/`core`/`ops` namespaces and cleans up
after itself, but a test cluster is the right place for test RBAC).

```bash
# e.g. a local kind cluster
kind create cluster

# point kubectl at it, then:
tools/validate_against_cluster.sh
```

It exits non-zero if any check disagrees, so it can run in CI against an ephemeral
cluster too.

## What this does and does not prove

It proves Permtrail's **RBAC reasoning matches the Kubernetes authorizer**: the
grant resolution, the namespace/cluster scope boundary, the built-in roles, the
implicit groups, and the confidence it assigns to an escalation-prevented edge.

It does not turn a static analyzer into a live scanner. Permtrail still reasons
about the manifests you give it; see the honest
[limitations](https://github.com/mk12002/permtrail/blob/main/README.md#limitations) and [threat model](THREAT_MODEL.md). What
this validation removes is the doubt that the *model itself* is right.
