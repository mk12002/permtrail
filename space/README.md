---
title: Permtrail - Kubernetes RBAC attack paths
emoji: 🧭
colorFrom: blue
colorTo: gray
sdk: static
app_file: index.html
pinned: false
license: apache-2.0
short_description: Find who can become cluster-admin, in your browser.
tags:
  - security
  - kubernetes
  - rbac
  - static-analysis
---

# Permtrail

Paste Kubernetes manifests and see who can reach cluster-admin, a node or the cluster's secrets, through
which steps, and which binding to remove first.

This Space runs the released [`permtrail`](https://pypi.org/project/permtrail/) package inside your browser.
The page downloads Python and the package, but **your manifests are never uploaded**.

The *Four steps to cluster-admin* example contains grants that each look reasonable and together lead from a
CI account to the whole cluster. *Hardened setup* shows a least-privilege version of a similar deployment.

For directories, Helm output, pull-request checks and SARIF, use the full tool:

```bash
pip install permtrail
permtrail scan ./manifests
```

[Source](https://github.com/mk12002/permtrail) · [Docs](https://mk12002.github.io/permtrail/) · Apache-2.0
