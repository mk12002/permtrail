# RBAC scope: the chokepoint that prevents invented paths

The single most correctness-critical function in Permtrail is the RBAC matcher. A
bug here does not merely miss a finding — it **invents an escalation path that
cannot happen**, and a confident false path is worse than silence.

## The rule: a namespaced binding cannot grant a cluster-scoped resource

A `RoleBinding` is namespaced. It can *name* a ClusterRole — even a `*`/`*`/`*`
one — but the API server only applies that grant to **namespaced** resources in
the binding's namespace. So a RoleBinding to an all-powerful ClusterRole does
**not** let the subject read cluster-scoped objects (nodes, PersistentVolumes,
ClusterRoleBindings, CSRs, …). Treating it as if it did is exactly how a static
analyzer manufactures escalation paths that reality would reject.

## Enforced in one place

Permtrail resolves every binding into flat `Grant` records, and all scope
correctness lives in `Grant.matches`:

```python
def matches(self, verb, resource, api_group=CORE_GROUP) -> bool:
    # A namespaced binding never grants a cluster-scoped resource,
    # however permissive the ClusterRole it references.
    if self.namespace is not None and resource in CLUSTER_SCOPED_RESOURCES:
        return False
    return self.rule.matches(verb, resource, api_group)
```

Because every rule queries grants through this one method, **no rule can forget**
the scope boundary. The alternative — re-deriving scope in each escalation
rule — invites exactly the inconsistency that produces phantom paths.

There is one exception, and it is in Kubernetes rather than in Permtrail. The API
server authorizes a request for the Namespace object `foo` *in* namespace `foo`,
so a RoleBinding there can let a subject edit its own Namespace. Rule E15, which is
about namespace labels, checks the rule directly for that reason.

## Other semantics the matcher gets right

- **Subresources are distinct resources.** `pods` does not match `pods/exec`; a
  bare-`pods` grant does not silently confer exec.
- **`resourceNames` narrows** where Kubernetes honors it (get/list/watch/
  update/patch/delete, and subresources such as `pods/exec`). A named `create`
  rule on a top-level resource permits nothing by itself: an ordinary create
  request carries no name when it is authorised, so no listed name matches.
  Permtrail reports such a rule only when the subject can also `patch` one of
  those names, because server-side apply then creates the object by name.
- **`bind` and `escalate` are different.** `bind` lifts the API server's
  privilege-escalation check for bindings, `escalate` for roles.
- **Implicit groups.** Every ServiceAccount is in `system:serviceaccounts`,
  `system:serviceaccounts:<namespace>` and `system:authenticated`, so grants to
  those groups reach it.
- **Built-in roles** carry their upstream rules unless the manifests define a role
  with the same name.
- **Aggregated ClusterRoles** are resolved from the provided manifests, and the
  limitation (the aggregation controller sees roles Permtrail cannot) is stated in
  every report.

## Verified across thousands of generated inputs

These invariants are pinned by **property-based tests** (Hypothesis), not just
examples — above all the cluster-scope chokepoint: for *any* generated rule,
however permissive, a namespaced grant never matches a cluster-scoped resource.
When a function's bugs *fabricate* results rather than merely miss them, example
tests are not enough.
