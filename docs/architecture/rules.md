# The rule families

Permtrail's rules turn parsed facts into graph edges and findings. There are six
families, plus [your own rules](../CONFIGURATION.md); the full catalog (with false-positive notes) is one source of truth in
[`rules/catalog.py`](https://github.com/mk12002/permtrail/blob/main/src/permtrail/rules/catalog.py)
and is printed by `permtrail rules list`.

## Escalation — E1–E16 (the graph edges)

Each E-rule encodes a way one identity becomes another, or reaches a terminal:

| | Primitive |
|---|---|
| E1 | Pod creation → ServiceAccount takeover (a pod spec names the account it runs as) |
| E2 | Pod creation → node breach (privileged/hostPath/hostPID), unless admission provably blocks it |
| E3 | Exec/attach into pods → inherit the pod's identity |
| E4 | Secret read → credential/token takeover |
| E5 | Impersonation → direct identity assumption |
| E6 | Binding write, or `bind` / `escalate` with the matching write → self-granted privilege |
| E7 | Role modification → self-granted privilege |
| E8 | Workload-controller write → ServiceAccount takeover |
| E9 | TokenRequest (`serviceaccounts/token`) → mint another identity's token |
| E10 | `nodes/proxy`, even with only `get` → the kubelet API |
| E11 | CSR create **and** approve → mint an arbitrary identity |
| E12 | Admission webhook or MutatingAdmissionPolicy write → intercept every API request. A validating webhook alone cannot change objects, so it leads to the Secrets written from then on (HIGH, P1), not to cluster-admin |
| E13 | Provider identity-mapping ConfigMap write → map an identity into any group |
| E14 | hostPath PersistentVolume creation **and** a pod to bind it → the node filesystem |
| E15 | Namespace label write → switch off Pod Security admission |
| E16 | Creating a Tekton, Argo or Flux resource → act with its controller's permissions |

Every escalation finding also carries a **remediation suggestion** synthesised
from the offending rule (a narrowed rule for a wildcard/read, a removal for an
RBAC write).

## Boundary — X1, X2, C1 and C2

X1 reports a workload that is reachable from outside the cluster and starts a path
to a critical target. C1 reports a ServiceAccount with a cloud identity that some
*other* subject can become; using your own workload identity is not a finding.

X2 and C2 need [extra input](../CLOUD_AND_CI.md). X2 reports a CI job that an outsider can take
over and that leads into the cluster or to a cloud role. C2 reports an AWS trust policy that
accepts any repository on GitHub, any ServiceAccount in the cluster, or any AWS account.

## Pod security — P1–P8

Privileged containers, host namespaces (`hostPID`/`hostIPC`/`hostNetwork`),
host-path mounts, added capabilities, run-as-root, writable root filesystem,
`shareProcessNamespace`, and `/var/log` hostPath. A dangerous pod draws a
`REACHES_NODE` edge, so it participates in a path rather than sitting as an
isolated lint.

## Isolation — N1–N3

NetworkPolicy coverage: a namespace with workloads but no policy (default-allow),
an allow-all policy, and missing egress restriction. Policies add up, so one that
allows everything undoes the rest. `podSelector: {}` on its own means the policy's
own namespace, not the cluster.

## Hygiene — H1–H5

Wildcard verbs/resources, cluster-admin bound to a non-system subject, default
ServiceAccount use, dangling bindings, anonymous grants.

## Loader — L1–L2

L1 distinguishes an unparseable file from L2, an *unrendered* Helm template — so
a silent skip can never masquerade as a clean scan.

## Cross-linkage: the families are one graph

A pod-security finding (P-family) whose workload's ServiceAccount lies on an
escalation path (E-family) is **promoted one priority level**. Hardening findings
such as missing limits are never promoted to P0. The families are
not separate checklists — they are edges in the same graph, which is what lets
Permtrail rank a misconfiguration that is provably part of a chain above the
identical one that is not.

See the [OWASP Kubernetes Top Ten mapping](../OWASP_KUBERNETES_MAPPING.md) for how
these families line up with the industry catalog.
