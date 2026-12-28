#!/usr/bin/env bash
#
# **The Helm chart, rendered and refused** — what `rust.yml`'s `chart` job runs, and what a developer runs before
# touching deploy/helm/vectispire. Nothing is installed: `helm lint` and `helm template`, offline.
#
# - every value set under ci/ lints `--strict` and renders;
# - every file under ci/refused/ is refused — by the schema or by a template's guard — and a refusal that the
#   placeholder digests alone would explain proves nothing, so they are given to the refused sets too;
# - the control plane alone, and the agents kept in the release's namespace, render nothing elsewhere;
# - two accounts by default: the schema's upgrade runs in an init container under the owner, whose password is
#   mounted there alone; with `database.acknowledgeSingleAccount` there is no init container;
# - the images' tags are the chart's `appVersion` — the digests move at the release, after its images exist.
#
# Why it exists: the chart's own README said "CI renders the five value sets under ci/" long after the pipeline that
# did was archived with the Java line; the chart went from 1.0 to 2.0 with nothing rendering it.
#
# Usage (from the repository root): scripts/check-chart.sh   — needs `helm` (4.x) and python3 on the PATH.
set -euo pipefail
cd "$(dirname "$0")/.."

chart=deploy/helm/vectispire
digests="$chart/ci/release-digests.yaml"
# The admission policy needs 1.30; a version its upstream still supports, as decision 0045 asks of a target.
kube=1.34.0
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
fail() { echo "✗ $*" >&2; exit 1; }

render() { # value file, output
  helm template vs "$chart" --namespace vectispire --kube-version "$kube" -f "$digests" -f "$1" > "$2" 2> "$work/err" \
    || { cat "$work/err" >&2; fail "$1 does not render"; }
}

app_version="$(sed -n 's/^appVersion: *"\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' "$chart/Chart.yaml")"
[ -n "$app_version" ] || fail "Chart.yaml names no appVersion"
python3 - "$chart/values.yaml" "$app_version" <<'PY' || fail "an image's tag is not the chart's appVersion"
import re, sys
text, version = open(sys.argv[1]).read(), sys.argv[2]
tags = re.findall(r'repository: ghcr\.io/asmolabs/vectispire(?:-agent)?\n\s+tag: "([^"]+)"', text)
if len(tags) != 2 or any(t != version for t in tags):
    sys.exit(f"tags {tags}, appVersion {version}")
PY
echo "✓ both images at appVersion $app_version"

for values in "$chart"/ci/*-values.yaml; do
  helm lint "$chart" --strict --kube-version "$kube" -f "$digests" -f "$values" > "$work/lint" 2>&1 \
    || { cat "$work/lint" >&2; fail "$values does not lint"; }
  render "$values" "$work/out.yaml"
  echo "✓ $values: $(grep -c '^kind:' "$work/out.yaml") objects"
done

# Each refused set, with the words its refusal must carry: refused for another reason, it proves nothing.
reason() {
  case "$(basename "$1")" in
    antivirus-missing.yaml)        echo "clamav.address is required" ;;
    dind-without-digest.yaml)      echo "/agents/dind/privileged/image" ;;
    missing-required.yaml)         echo "/database/url" ;;
    pool-size-zero.yaml)           echo "/database/poolSize" ;;
    schema-owner-missing.yaml)     echo "database.owner.password.secretName is required" ;;
    tag-without-digest.yaml)       echo "/image/digest" ;;
    typoed-key.yaml)               echo "'storageClass' not allowed" ;;
    url-carrying-credentials.yaml) echo "'mysql://db.example.org:3306/vectispire' does not match" ;;
    wrong-type.yaml)               echo "/auditMirror/enabled" ;;
    *) fail "$1 has no expected reason in scripts/check-chart.sh" ;;
  esac
}
for refused in "$chart"/ci/refused/*.yaml; do
  expected="$(reason "$refused")"
  if helm template vs "$chart" --namespace vectispire --kube-version "$kube" -f "$digests" -f "$refused" > /dev/null 2> "$work/err"; then
    fail "$refused rendered: it should be refused"
  fi
  grep -qF -- "$expected" "$work/err" || { cat "$work/err" >&2; fail "$refused was refused, but not for \"$expected\""; }
  echo "✓ $refused refused: $expected"
done

# What lands outside the release's namespace, from the rendered objects: their namespace, or their kind when it
# is cluster-scoped.
outside() {
  python3 - "$1" <<'PY'
import sys
docs = open(sys.argv[1]).read().split('\n---')
cluster = {'Namespace', 'ValidatingAdmissionPolicy', 'ValidatingAdmissionPolicyBinding', 'ClusterRole', 'ClusterRoleBinding'}
for doc in docs:
    kind = next((l.split(':', 1)[1].strip() for l in doc.splitlines() if l.startswith('kind:')), None)
    if not kind:
        continue
    namespace = next((l.split(':', 1)[1].strip() for l in doc.splitlines() if l.startswith('  namespace:')), None)
    if kind in cluster or (namespace and namespace.strip('"') != 'vectispire'):
        print(f"{kind} {namespace or '(cluster)'}")
PY
}
for values in no-agents-values.yaml single-namespace-values.yaml; do
  render "$chart/ci/$values" "$work/out.yaml"
  elsewhere="$(outside "$work/out.yaml")"
  [ -z "$elsewhere" ] || fail "$values renders outside the release's namespace: $elsewhere"
  echo "✓ $values: everything in the release's namespace"
done

# The two accounts, as rendered.
render "$chart/ci/no-agents-values.yaml" "$work/out.yaml"
python3 - "$work/out.yaml" <<'PY' || fail "the schema's owner is not kept to the init container"
import sys
text = open(sys.argv[1]).read()
deployment = next(d for d in text.split('\n---') if 'kind: Deployment' in d and 'component: control-plane' in d)
init, _, main = deployment.partition('      containers:')
assert 'name: upgrade-schema' in init and 'args: ["upgrade-schema"]' in init, 'no upgrade-schema init container'
assert 'value: "vectispire_owner"' in init, 'the init container is not under the owner'
assert 'mountPath: /run/secrets/owner' in init, "the owner's password is not mounted in the init container"
assert '/run/secrets/owner' not in main, "the owner's password reaches the control plane"
assert 'value: "vectispire_app"' in main, "the control plane is not under the application's account"
PY
echo "✓ the schema's owner in the init container alone, the application's account serving"
render "$chart/ci/single-namespace-values.yaml" "$work/out.yaml"
! grep -q 'name: upgrade-schema' "$work/out.yaml" || fail "acknowledgeSingleAccount still renders the init container"
echo "✓ one account acknowledged: no init container"
