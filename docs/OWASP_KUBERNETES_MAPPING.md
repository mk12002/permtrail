# Permtrail and the OWASP Kubernetes Top Ten

This page maps Permtrail's rules to the 2025 edition of the
[OWASP Kubernetes Top Ten](https://kubernetes-top10.owasp.org/), and says which
items Permtrail does **not** cover, so it is clear where you still need other tools.

## Coverage

| OWASP 2025 | Permtrail rules | Coverage |
|---|---|---|
| **K01 Insecure Workload Configurations** | P1–P8 | **Strong.** A dangerous pod also becomes an edge in the graph, so it is ranked by what it leads to. |
| **K02 Overly Permissive Authorization Configurations** | E1–E16, H1, H2, H4 | **Core strength.** Permtrail resolves which identity reaches what, and in how many steps. |
| **K03 Secrets Management Failures** | E4, E1 (a pod can mount any Secret in its namespace) | **Partial.** Who can read Secrets and how. Not storage, encryption or rotation. |
| **K04 Lack Of Cluster Level Policy Enforcement** | E2, E15, plus admission-policy parsing | **Diagnostic.** Reports where no enforcing pod-security policy is visible, and who could switch one off. Permtrail does not enforce. |
| **K05 Missing Network Segmentation Controls** | N1–N3 | **Covered** for NetworkPolicy declarations. |
| **K06 Overly Exposed Kubernetes Components** | X1 | **Partial.** Finds exposed *workloads* that start a path. Does not check API server, kubelet or dashboard exposure. |
| **K07 Misconfigured And Vulnerable Cluster Components** | E12 | **Mostly not covered.** Use kube-bench for component flags and Trivy for versions. |
| **K08 Cluster To Cloud Lateral Movement** | C1, C2, X2, E13 | **Good for AWS, partial for others.** Finds who can reach a cloud identity (IRSA, GKE, Azure). With [`--terraform`](CLOUD_AND_CI.md) it also reads AWS trust policies, EKS Pod Identity and access entries, and administrator roles. Does not read instance metadata access, or cloud IAM beyond that. |
| **K09 Broken Authentication Mechanisms** | E5, E9, E11, E13, H5 | **Strong** for what RBAC expresses: impersonation, token minting, certificate approval, anonymous grants. |
| **K10 Inadequate Logging And Monitoring** | none | **Not covered.** A runtime concern. |

The 2022 edition numbered these differently. RBAC was K03 there and is K02 now,
and supply-chain vulnerabilities were a separate item that Permtrail does not cover.

## How this differs from a checklist

For K01 and K02, most tools report one resource at a time: this ClusterRole has a
wildcard, this pod is privileged. Permtrail also answers the question those findings
add up to:

- **K02:** which ServiceAccount, through which binding, reaches cluster-admin, and
  in how many steps.
- **K01 with K02:** a privileged pod whose ServiceAccount is on an escalation path
  ranks above an identical pod whose account holds nothing.
- **K06 to K08:** a path can start at an internet-facing workload and end at a
  cloud identity.

## Contributing this upstream

The [escalation conformance suite](https://github.com/mk12002/permtrail/tree/main/tests/fixtures/conformance)
is a set of small, tool-neutral manifests covering each documented RBAC risk, with
a safe neighbor for each. It is meant to be usable by any analyzer, and is the
most useful starting point for a shared benchmark.
