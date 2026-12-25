"""Permtrail - Kubernetes RBAC and pod-security attack-path analyzer.

Permtrail statically analyses Kubernetes manifests and cluster resource exports,
builds a *privilege graph* of subjects, permissions and workloads, and computes
**escalation paths**: concrete, explainable chains by which a low-privilege
identity can reach cluster-admin, cluster secrets, or the node.

Permtrail's analysis reads files only. It never contacts a cluster, never uses a
kubeconfig, and never makes a network call while it analyses. The sole networked
feature is the opt-in ``permtrail explain`` command (:mod:`permtrail.ai`), which
narrates a finished report through an AI provider the user configures; it talks
to that provider, never to a cluster, and never changes a finding or an exit code.
"""

__all__ = ["__version__"]

__version__ = "0.2.0"
