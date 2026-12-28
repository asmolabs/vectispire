#!/bin/sh
# The agent of the previous Vectispire 2 release, against the control plane built at this commit — the promise of
# `vectispire_domain::agent::OLDEST_SERVED` (ARCHITECTURE.md, "The agent's contract is a range"), executed rather
# than asserted:
#
#   scripts/previous-agent.sh <control plane image>
#
# 1. **The release** is the newest `v2.*` tag this commit descends from, release candidates included (`v2.1.0`
#    after `v2.1.0-rc.2`): the newest agent an installation can be running when it upgrades to this commit.
#    **No such tag is said, not skipped**: the run prints why there is nothing to check, writes it to the job's
#    summary, and passes — until 2.0.0 is published there is no previous agent, and that is a fact to show, not a
#    green that looks like a check. A tag whose image cannot be resolved or verified fails.
# 2. **Its agent image, by digest, verified before it is pulled** — `scripts/release-image.sh`, the one copy the
#    Java checks use, with `RELEASE_WORKFLOW=release-rust.yml`: the signature must be `release-rust.yml`'s at that
#    tag, GitHub's OIDC the issuer. An image this repository's release did not sign is not the previous agent.
# 3. **This commit's control plane** on MySQL 9.4 (the pin test-image.sh and test-databases.sh use), its built-in
#    worker off: a completed scan can only be the agent's.
# 4. An agent declared through the API as an administrator does it, an image registered, a scan queued.
# 5. The previous agent started with that key and the runner's Docker daemon, and the check fails unless
#    - its row says the release's version (an agent of this commit standing in for it would pass every other step
#      and prove nothing), and a contract this control plane serves;
#    - its own log names the scan claimed and its result submitted;
#    - the scan is `completed`, the agent's attempt.
#
# The Docker executor binds each scan's directory into the scanners' containers, and the daemon resolves a bind's
# source on its host: the agent's temporary directory and the matcher's database are bound at the same path inside
# the agent's container as on the host, and the agent runs as the runner's user with the socket's group. Its network
# is the host's, so the control plane's published port is loopback — the only place the agent accepts `http://`.
#
# The containers and the network are this script's (`vectispire-rust-previous-agent-*`), removed at the end whatever
# the outcome; it never touches another container. The same in CI (.github/workflows/rust.yml, `previous-agent`).
set -eu
image="${1:?usage: previous-agent.sh <control plane image>}"
here="$(cd "$(dirname "$0")/.." && pwd)"
root="$(cd "$here/.." && pwd)"
mysql="mysql:9.4.0@sha256:135bc87cce147c3d28cecb9ad270b814cb52805af7ddeea83bfcaf157d05a6b2"
# The scanned image: small, public, by digest — what is checked is that the agent runs a scan, not what it finds.
target_image="library/alpine"
target_tag="3.22"
prefix=vectispire-rust-previous-agent
network="$prefix-net"
db="$prefix-mysql"
plane="$prefix-plane"
agent="$prefix-agent"
summary="${GITHUB_STEP_SUMMARY:-/dev/null}"

fail() {
  echo "previous-agent.sh: $*" >&2
  exit 1
}

cd "$root"
[ "$(git rev-parse --is-shallow-repository)" = false ] \
  || fail "the checkout is shallow: without its tags no release can be found, and none found is not the same as none published (fetch-depth: 0)"
tag="$(git -c versionsort.suffix=- tag -l 'v2.*' --merged HEAD --sort=-v:refname | head -n 1)"
if [ -z "$tag" ]; then
  said="No v2.* release is reachable from this commit: there is no previous Vectispire 2 agent to run yet, so nothing is checked. The job passes explicitly; it runs for real from the first v2 release on."
  echo "::notice title=previous-agent::$said"
  printf '### previous-agent\n\n%s\n' "$said" >> "$summary"
  echo "previous-agent.sh: $said"
  exit 0
fi
version="${tag#v}"
released="$(TAG="$tag" RELEASE_WORKFLOW=release-rust.yml scripts/release-image.sh vectispire-agent)" \
  || fail "the agent of $tag could not be resolved, verified and pulled"
agent_image="${released#* }"
echo "previous-agent.sh: the agent of $tag is $agent_image"

work="$(mktemp -d)"
scans="$work/tmp"
mkdir -p "$scans"
matcher="${VECTISPIRE_VULNERABILITY_DB_DIR:-/tmp/vectispire-vulnerability-db}"
mkdir -p "$matcher"

cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then
    echo "--- control plane log" >&2
    docker logs "$plane" 2>&1 | tail -60 >&2 || true
    echo "--- agent log" >&2
    docker logs "$agent" 2>&1 | tail -40 >&2 || true
  fi
  docker rm -f "$agent" "$plane" "$db" > /dev/null 2>&1 || true
  docker network rm "$network" > /dev/null 2>&1 || true
  rm -rf "$work"
  exit "$status"
}
trap cleanup EXIT INT TERM

docker rm -f "$agent" "$plane" "$db" > /dev/null 2>&1 || true
docker network rm "$network" > /dev/null 2>&1 || true
docker network create "$network" > /dev/null

docker run -d --name "$db" --network "$network" \
  -e MYSQL_ROOT_PASSWORD=previous-agent -e MYSQL_DATABASE=vectispire \
  -e MYSQL_USER=vectispire -e MYSQL_PASSWORD=previous-agent-test \
  "$mysql" > /dev/null
echo "previous-agent.sh: waiting for MySQL"
i=0
until docker exec -e MYSQL_PWD=previous-agent-test "$db" mysql -uvectispire -h127.0.0.1 -e 'select 1' vectispire > /dev/null 2>&1; do
  i=$((i + 1))
  [ "$i" -le 90 ] || fail "MySQL did not answer in 3 minutes"
  sleep 2
done

key="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
docker run -d --name "$plane" --network "$network" -p 127.0.0.1::3180 \
  -e VECTISPIRE_DB_URL="jdbc:mysql://$db:3306/vectispire" \
  -e VECTISPIRE_DB_USER=vectispire -e VECTISPIRE_DB_PASSWORD=previous-agent-test \
  -e ENCRYPTION_KEY="$key" \
  -e VECTISPIRE_EMBEDDED_WORKER=false \
  -e VECTISPIRE_BOOTSTRAP_USERNAME=admin -e VECTISPIRE_BOOTSTRAP_PASSWORD=Previous-agent-only-1 \
  --health-interval 2s \
  "$image" > /dev/null
echo "previous-agent.sh: waiting for the control plane's health check"
i=0
while :; do
  health="$(docker inspect -f '{{.State.Health.Status}}' "$plane" 2>/dev/null || echo gone)"
  [ "$health" = healthy ] && break
  [ "$(docker inspect -f '{{.State.Running}}' "$plane")" = true ] || fail "the control plane stopped"
  i=$((i + 1))
  [ "$i" -le 90 ] || fail "the control plane was not healthy in 3 minutes ($health)"
  sleep 2
done
port="$(docker port "$plane" 3180/tcp | head -1 | sed 's/.*://')"
base="http://127.0.0.1:$port"

# Every value read from an answer goes through one parser: `json <python expression over d>`.
json() { python3 -c "import json, sys; d = json.load(sys.stdin); print($1)"; }
# The session's token is handed to curl on its standard input, never on its command line.
call() {
  method="$1" path="$2"
  shift 2
  printf 'header = "Authorization: Bearer %s"\n' "$session" \
    | curl -sS -f -K - -X "$method" -H 'Content-Type: application/json' "$@" "$base$path"
}

# The bootstrap SUPERUSER owes a password change and a second factor (ASVS V6.3.3) before any admin route
# answers: reuse zap/provision.py's first_sign_in instead of duplicating its TOTP flow.
session="$(BASE="$base" PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$here/zap" python3 -c '
import os
from provision import Api, first_sign_in
token, _, _ = first_sign_in(
    Api(os.environ["BASE"]),
    "admin",
    "Previous-agent-only-1",
    "Previous-agent-chosen-1",
)
print(token)
' 2>&1)" \
  || fail "the bootstrap account did not complete sign-in: $session"

declared="$(call POST /api/v1/admin/agents -d '{"name":"previous-agent","credentialsMode":"local","maxConcurrent":1}')" \
  || fail "the agent could not be declared"
agent_id="$(printf '%s' "$declared" | json 'd["id"]')"
printf '%s' "$declared" | json 'd["secret"]' > "$work/agent-token"
chmod 0600 "$work/agent-token"

container="$(call POST /api/v1/containers \
  -d "{\"imageName\":\"$target_image\",\"tag\":\"$target_tag\",\"scanManualOnly\":true}" | json 'd["id"]')" \
  || fail "the image could not be registered"
scan="$(call POST "/api/v1/containers/$container/scan" | json 'd["id"]')" \
  || fail "no scan could be queued"
echo "previous-agent.sh: scan $scan queued for $target_image:$target_tag"

socket_group="$(stat -c %g /var/run/docker.sock 2>/dev/null || stat -f %g /var/run/docker.sock)"
docker run -d --name "$agent" --network host \
  --user "$(id -u):$(id -g)" --group-add "$socket_group" \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$scans:$scans" -e TMPDIR="$scans" \
  -v "$matcher:$matcher" -e VECTISPIRE_VULNERABILITY_DB_DIR="$matcher" \
  -v "$work/agent-token:/run/vectispire-agent-token:ro" -e VECTISPIRE_AGENT_TOKEN_FILE=/run/vectispire-agent-token \
  -e VECTISPIRE_URL="$base" \
  "$agent_image" > /dev/null

# Thirty minutes: a cache miss downloads the matcher's database, some 3 GB, before the first match.
echo "previous-agent.sh: waiting for the agent of $tag to finish scan $scan"
i=0
while :; do
  status="$(call GET "/api/v1/scans/$scan" | json 'd["scan"]["status"]')" || status=unreadable
  case "$status" in
    completed) break ;;
    failed | cancelled) fail "scan $scan ended $status: $(call GET "/api/v1/scans/$scan" | json 'd["scan"].get("error")')" ;;
  esac
  [ "$(docker inspect -f '{{.State.Running}}' "$agent")" = true ] || fail "the agent of $tag stopped (scan $scan: $status)"
  i=$((i + 1))
  [ "$i" -le 360 ] || fail "scan $scan is still $status after 30 minutes"
  sleep 5
done

# The agent's own word, in its JSON log: the scan claimed, its result handed back.
docker logs "$agent" 2>&1 | SCAN="$scan" python3 -c '
import json, os, sys
scan = int(os.environ["SCAN"])
said = set()
for line in sys.stdin:
    try:
        fields = json.loads(line).get("fields", {})
    except ValueError:
        continue
    if fields.get("scan") == scan:
        said.add(fields.get("message"))
missing = {"scan claimed", "result submitted"} - said
if missing:
    sys.exit("the agent never logged " + ", ".join(sorted(missing)) + " for scan %d" % scan)
' || fail "the agent's log does not show it ran scan $scan"

row="$(call GET /api/v1/admin/agents | AGENT_ID="$agent_id" json '" ".join(str(a.get(k)) for a in d if a["id"] == __import__("os").environ["AGENT_ID"] for k in ("version", "contractVersion"))')"
[ -n "$row" ] || fail "agent $agent_id is not in the agents' list"
[ "${row%% *}" = "$version" ] || fail "the agent that ran scan $scan reports version ${row%% *}, not $version: not $tag's agent"

said="The agent of $tag (${agent_image#*@}, signed by release-rust.yml), announcing contract ${row#* }, claimed and completed scan $scan against this commit's control plane."
printf '### previous-agent\n\n%s\n' "$said" >> "$summary"
echo "previous-agent.sh: $said"
