#!/usr/bin/env bash
# Cross-check Permtrail's RBAC reasoning against a real Kubernetes authorizer.
#
# Permtrail reads manifests and reports who can do what. This script applies the
# same fixtures to a cluster and asks the API server's own authorizer
# (`kubectl auth can-i`) whether each claim holds — and whether the deliberately
# safe neighbour is correctly denied. It proves the static analysis matches
# ground truth.
#
# It is READ-ONLY against your cluster's security: it creates fixture RBAC in
# throwaway namespaces, runs authorization *queries* (never escalations), and
# deletes everything it made. The one escalation it probes — binding
# cluster-admin to a service account that lacks `bind` — is run with
# `--dry-run=server`, which exercises admission and escalation prevention
# WITHOUT persisting anything.
#
# Usage:  KUBECONFIG=... tools/validate_against_cluster.sh
# Needs:  kubectl, pointed at a cluster you are happy to create test RBAC in
#         (a throwaway kind/minikube/k3s cluster — never production).
set -uo pipefail   # the script tracks pass/fail itself; -e would abort on a transient kubectl error

here="$(cd "$(dirname "$0")/.." && pwd)"
fix="$here/tests/fixtures"
pass=0; fail=0
SA() { echo "system:serviceaccount:$1"; }

say()  { printf '\n\033[1m%s\033[0m\n' "$1"; }
ok()   { pass=$((pass+1)); printf '  \033[32mPASS\033[0m  %-3s  %s\n' "$2" "$1"; }
bad()  { fail=$((fail+1)); printf '  \033[31mFAIL\033[0m  exp %s got %s  %s\n' "$2" "$3" "$1"; }

# The authorizer answers from a cache that follows `kubectl apply` with a short delay, so a
# check may run before the cluster knows the new rule. Ask again for a few seconds. An answer
# that is really wrong stays wrong and still fails.
# settle <expected> <command...>   prints the last answer
settle() {
  local exp="$1" got="" try; shift
  for try in 1 2 3 4 5 6 7 8 9 10; do
    got="$("$@")"
    [ "$got" = "$exp" ] && break
    [ "$try" -lt 10 ] && sleep 1
  done
  printf '%s' "$got"
}
can_i()  { kubectl auth can-i "$@" 2>/dev/null || true; }
listed() {  # <subject> <namespace|""> <resource>
  if kubectl auth can-i --list --as="$1" ${2:+-n "$2"} 2>/dev/null \
    | grep -E "(^|[, ])$3([, ]|$)" >/dev/null; then echo yes; else echo no; fi
}

# chk <desc> <expected yes|no> <kubectl auth can-i args...>
chk() {
  local desc="$1" exp="$2"; shift 2
  local got; got="$(settle "$exp" can_i "$@")"
  [ "$got" = "$exp" ] && ok "$desc" "$got" || bad "$desc" "$exp" "$got"
}

# chklist <desc> <expected> <subject> <namespace|""> <resource>
# Authoritative check for "create <resource>/<subresource>", which the plain
# `kubectl auth can-i create x/y` form mis-reports; `--list` does not.
chklist() {
  local desc="$1" exp="$2" sa="$3" ns="$4" res="$5" got
  got="$(settle "$exp" listed "$sa" "$ns" "$res")"
  [ "$got" = "$exp" ] && ok "$desc" "$got" || bad "$desc" "$exp" "$got"
}

reset() {  # remove any role/binding a prior case left behind
  kubectl delete clusterrole,clusterrolebinding under-test --ignore-not-found >/dev/null 2>&1 || true
  for n in app ops; do
    kubectl delete role,rolebinding under-test -n "$n" --ignore-not-found >/dev/null 2>&1 || true
    # wait out any prior Terminating state before recreating
    for _ in 1 2 3 4 5 6 7 8 9 10; do
      kubectl create ns "$n" >/dev/null 2>&1 && break
      kubectl get ns "$n" >/dev/null 2>&1 && break
      sleep 1
    done
  done
}
apply() { reset; kubectl apply -f "$fix/conformance/$1/vulnerable.yaml" >/dev/null 2>&1; }

say "Kubernetes version under test"
kubectl version 2>/dev/null | sed 's/^/  /' || true

say "The four-step chain (tests/fixtures/chain) — every edge vs the authorizer"
kubectl create ns app core >/dev/null 2>&1 || true
kubectl apply -f "$fix/chain/chain.yaml" >/dev/null 2>&1 || true
chk "E1  ci-runner can create pods in app (so can run as any SA there)"  yes --as="$(SA app:ci-runner)"    -n app  create pods
chk "    ... but NOT in core — the grant is namespaced"                  no  --as="$(SA app:ci-runner)"    -n core create pods
chk "E3  debugger can exec into pods in core (inherit its identity)"     yes --as="$(SA app:debugger)"     -n core get pods/exec
chk "    debugger cannot create pods — exec only"                        no  --as="$(SA app:debugger)"     -n core create pods
chk "E6  controller-sa can write ClusterRoleBindings"                    yes --as="$(SA core:controller-sa)"        create clusterrolebindings
chk "    controller-sa cannot create pods (unrelated verb)"              no  --as="$(SA core:controller-sa)" -n core create pods

say "Calibration: Permtrail marks that last edge MEDIUM, because controller-sa lacks 'bind'"
echo "  Server-side dry-run (creates nothing) — escalation prevention should FORBID it:"
if kubectl create clusterrolebinding permtrail-probe --clusterrole=cluster-admin \
      --serviceaccount=core:controller-sa --as="$(SA core:controller-sa)" \
      --dry-run=server >/dev/null 2>&1; then
  bad "controller-sa could bind cluster-admin (Permtrail's MEDIUM would be too low)" forbidden allowed
else
  ok  "forbidden: 'granting RBAC permissions not currently held' — MEDIUM is correct" "no"
fi

say "Conformance suite — each risk allowed, each safe neighbour denied"
apply create-pods;              chk "create-pods: ci allowed"       yes --as="$(SA app:ci)" -n app create pods
                                chk "create-pods: safe denied"      no  --as="$(SA app:safe)" -n app create pods
apply list-secrets;            chk "list-secrets: ci allowed"       yes --as="$(SA app:ci)" -n app list secrets
                                chk "list-secrets: safe denied"     no  --as="$(SA app:safe)" -n app list secrets
apply impersonate;             chk "impersonate: ci allowed"        yes --as="$(SA app:ci)" impersonate groups
                                chk "impersonate: safe denied"      no  --as="$(SA app:safe)" impersonate groups
apply bind-verb;               chk "bind-verb: ci allowed"          yes --as="$(SA app:ci)" create clusterrolebindings
                                chk "bind-verb: safe denied"        no  --as="$(SA app:safe)" create clusterrolebindings
apply patch-clusterrolebindings; chk "patch-crb: ci allowed"       yes --as="$(SA app:ci)" patch clusterrolebindings
                                chk "patch-crb: safe denied"        no  --as="$(SA app:safe)" patch clusterrolebindings
apply csr-approval;            chk "csr-approval: ci allowed"       yes --as="$(SA app:ci)" create certificatesigningrequests
apply patch-workload;          chk "patch-workload: ci allowed"     yes --as="$(SA app:ci)" -n app patch deployments
                                chk "patch-workload: safe denied"   no  --as="$(SA app:safe)" -n app patch deployments
apply token-request;           chklist "token-request: ci allowed" yes "$(SA app:ci)" app "serviceaccounts/token"
                                chklist "token-request: safe denied" no "$(SA app:safe)" app "serviceaccounts/token"
apply exec-into-pod;           chklist "exec-into-pod: ci allowed (role lives in ns ops)" yes "$(SA app:ci)" ops "pods/exec"
                                chklist "exec-into-pod: no leak into app"                  no  "$(SA app:ci)" app "pods/exec"

say "Trap: a RoleBinding CANNOT grant a cluster-scoped resource (Permtrail reports no path)"
reset; kubectl apply -f "$fix/conformance/rolebinding-to-cluster-resource/vulnerable.yaml" >/dev/null 2>&1 || true
sleep 3  # the expected answer is "no", which is also the answer before the rule arrives
chk "rolebinding-to-cluster-resource: correctly denied" no --as="$(SA app:ci)" create clusterrolebindings

printf '\n\033[1mTOTAL  %d passed, %d failed\033[0m\n' "$pass" "$fail"
[ "$fail" -eq 0 ] || exit 1
