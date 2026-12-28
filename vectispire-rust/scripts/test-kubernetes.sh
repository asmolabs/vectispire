#!/bin/sh
# Runs the Kubernetes executor's suite (crates/vectispire-scanning/tests/kubernetes.rs, the `k8s-tests` feature)
# against a real cluster: k3s in a privileged container, started here or reused from the last run.
#
#   scripts/test-kubernetes.sh [extra cargo test arguments]
#   KEEP=0 scripts/test-kubernetes.sh     # remove the cluster afterwards (CI's runner is discarded anyway)
#
# The cluster is set up as decision 0045 requires and as the chart renders it: the scans' namespace under Pod
# Security `restricted`, a service account holding **exactly the chart's Role** — its rules read from
# deploy/helm/vectispire/templates/agents/scans-role.yaml, so a verb the chart drops fails here first — and the
# suite calls the API as that account, never as the administrator. What the test arranges and the agent may not
# do (labels, policies, a lister pod) goes through `kubectl` inside the container.
#
# Written out for the suite, in target/k3s/: `ca.crt` (the API server's authority), `token` (the agent's,
# two hours), `kubeconfig` (the administrator's, pointing at the published port, for a person poking at it).
#
# The container is this script's own (`vectispire-rust-agent-test-k3s`): it never touches another. Without
# Docker, or with a cluster that never comes up, the run fails — the suite has no skip.
set -eu
here="$(cd "$(dirname "$0")/.." && pwd)"
repository="$(cd "$here/.." && pwd)"

name=vectispire-rust-agent-test-k3s
port="${K3S_PORT:-6447}"
# The image Java's `kubernetes` job ran (K3sCluster.java, scripts/kubernetes-scan-check.sh): a Kubernetes its
# upstream still supports, as 0045 requires of a target.
image="rancher/k3s:v1.34.12-k3s1@sha256:4ea0adb6b0ffedab0c58ffe5c99a49f2f7be871f38636c8baa2692899648d8c5"
namespace=vectispire-scans
account=vectispire-agent
role_template="$repository/deploy/helm/vectispire/templates/agents/scans-role.yaml"
out="$here/target/k3s"

k() { docker exec -i "$name" kubectl "$@"; }

# Waits for `$2…` to succeed inside the container, three minutes at most, naming `$1` when it never does.
await() {
  what="$1"; shift
  tries=0
  until docker exec "$name" "$@" >/dev/null 2>&1; do
    tries=$((tries + 1))
    if [ "$tries" -ge 180 ]; then
      echo "k3s never had $what." >&2
      docker logs --tail 40 "$name" >&2 || true
      exit 1
    fi
    sleep 1
  done
}

# ── The chart's Role, its rules block as the template renders it: static, or this suite would test a guess.
rules="$(sed -n '/^kind: Role$/,/^---$/p' "$role_template" | sed -n '/^rules:$/,/^---$/p' | sed '$d')"
case "$rules" in
  *'{{'*) echo "the chart's Role rules are not the static block expected:" >&2; echo "$rules" >&2; exit 1 ;;
  *pods/exec*) ;;
  *) echo "no Role rules with pods/exec read from $role_template" >&2; exit 1 ;;
esac

# ── The cluster: reused when this script's container is running, started otherwise.
if ! docker ps --format '{{.Names}}' | grep -qx "$name"; then
  docker rm -f "$name" >/dev/null 2>&1 || true
  echo "── starting k3s ($name, API on 127.0.0.1:$port)"
  # Privileged, as k3s needs; the API server's certificate names the loopback the suite reaches it at.
  docker run -d --name "$name" --privileged -p "127.0.0.1:$port:6443" "$image" \
    server --disable=traefik,metrics-server,servicelb --tls-san=127.0.0.1 --tls-san=localhost >/dev/null
fi
await "an API server" kubectl get --raw /readyz
await "a ready node" kubectl wait --for=condition=Ready node --all --timeout=5s
await "the default service account" kubectl get serviceaccount default -n default

# ── The scans' namespace, and what a previous run may have left in it: the suite starts from the chart's state.
k get namespace "$namespace" >/dev/null 2>&1 || k create namespace "$namespace" >/dev/null
k label namespace "$namespace" --overwrite pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/enforce-version=latest >/dev/null
k delete pods --all -n "$namespace" --grace-period=0 --force --wait=false >/dev/null 2>&1 || true
k delete networkpolicy --all -n "$namespace" >/dev/null 2>&1 || true
k delete validatingadmissionpolicybinding,validatingadmissionpolicy -l vectispire.dev/test=k8s --ignore-not-found >/dev/null
k label nodes --all vectispire.dev/agents- >/dev/null 2>&1 || true
k get serviceaccount "$account" -n "$namespace" >/dev/null 2>&1 || k create serviceaccount "$account" -n "$namespace" >/dev/null
k apply -f - >/dev/null <<EOF
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: $account, namespace: $namespace}
$rules
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: $account, namespace: $namespace}
subjects: [{kind: ServiceAccount, name: $account, namespace: $namespace}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: $account}
EOF

# ── What the suite reads: the authority, the agent's token, and the administrator's kubeconfig for a person.
mkdir -p "$out"
chmod 700 "$out"
docker exec "$name" cat /var/lib/rancher/k3s/server/tls/server-ca.crt > "$out/ca.crt"
(umask 077 && k create token "$account" -n "$namespace" --duration=2h > "$out/token")
(umask 077 && docker exec "$name" cat /etc/rancher/k3s/k3s.yaml \
  | sed "s#https://127.0.0.1:6443#https://127.0.0.1:$port#" > "$out/kubeconfig")

status=0
cd "$here"
CARGO_INCREMENTAL=0 \
VECTISPIRE_TEST_K8S_API="127.0.0.1:$port" \
VECTISPIRE_TEST_K8S_DIR="$out" \
VECTISPIRE_TEST_K8S_CONTAINER="$name" \
VECTISPIRE_TEST_K8S_NAMESPACE="$namespace" \
  cargo test --locked -p vectispire-scanning --features k8s-tests --test kubernetes "$@" || status=$?

if [ "$status" -ne 0 ]; then
  echo "── what the cluster had to say" >&2
  k get pods -A -o wide >&2 2>/dev/null || true
  k get events -n "$namespace" --sort-by=.lastTimestamp 2>/dev/null | tail -30 >&2 || true
fi
if [ "${KEEP:-1}" = 0 ]; then
  docker rm -f "$name" >/dev/null 2>&1 || true
  rm -rf "$out"
fi
exit "$status"
