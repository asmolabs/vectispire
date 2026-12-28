#!/usr/bin/env bash
#
# The Rust upgrade drill: the previous Vectispire 2 control plane writes real data through its API, the image built
# from this commit starts on the same database, migrates it, becomes healthy, and reads every field back unchanged —
# the Rust side of `scripts/upgrade-drill.sh` (Java's), with the same rules.
#
#   vectispire-rust/scripts/upgrade-drill.sh <this commit's control plane image>
#
# **Why a drill and not a migration test.** `test-databases.sh` applies every migration to an empty schema and the
# schema-parity tests compare the result with the code. Neither does what an operator does: start the new image on a
# database the previous one has been living in. A migration adding a NOT NULL column without a default passes on an
# empty table and refuses to start on the first installation with a row in it; a backfill that is wrong is invisible
# on zero rows; a reader that no longer understands a value an older writer stored (an enum renamed, a JSON column's
# shape changed) is invisible to both. This is the check that the way forward exists, for the step every
# installation takes next.
#
# **Where it starts from.**
#   - The newest `v2.*` tag this commit descends from, release candidates included — the newest thing an
#     installation can be running — its control plane image by the digest the registry serves, verified with cosign
#     against `release-rust.yml`'s identity at that tag before it is pulled (`scripts/release-image.sh`, the copy the
#     Java drill and `previous-agent.sh` use). An image this repository's release did not sign is not the previous
#     release, and a tag whose image cannot be resolved or verified fails the run.
#   - **Before the first `v2.*` release there is none**, and the drill says so — on its output, as a workflow
#     warning and in the job's summary — then starts from an **explicit fallback**: the image built at
#     `FROM_COMMIT`, by default the parent of the newest commit that changed the schema
#     (`crates/vectispire-storage/schema/`), so that the newest migration is the one exercised on rows. `FROM_IMAGE`
#     may name an image already built from that commit; it must then carry the label `vectispire.commit=<sha>` the
#     drill's own build sets, or it is refused — an image of another commit would drill a path nobody takes. Never
#     a silent skip: a drill that ran nothing and passed would be green over the one thing it never looked at.
#   `FROM_TAG` names a release explicitly; `FROM_COMMIT` forces the fallback even when a release exists.
#
# **What it establishes**, on one engine per run (ENGINE=mysql, the default, or ENGINE=postgresql):
#   1. The previous control plane migrates an empty schema and serves.
#   2. Through its API: the bootstrap password changed and its second factor (TOTP) enrolled, a second account, a
#      solution and a project, a repository and an image attached to it, two settings, the webhook signing secret, a
#      sealed HTTPS token and a sealed SSH key, a read key, an operator (ADMIN: the superuser causes no effect) and its
#      integration key, a SARIF source declared for that key, a SARIF report imported with it (its issues, in the
#      repository's backlog), a scan queued, two triage decisions (one with a review delay), a control declared in the
#      statement of applicability, and the audit trail all of that wrote.
#   3. It is stopped as an operator stops it, and this commit's image starts on the same database: the migrations
#      run, then health answers. Every migration recorded succeeded, the schema version did not go backwards, and
#      the run prints which migrations were new — none new means the drill proved the path and the data, not a
#      migration, and it says so.
#   4. Every field every list and detail returned before reads back with the same value after, read first with the
#      session the previous release issued (a sign-in moves `lastLoginAt`, a key's use its `lastUsedAt`); a field
#      the new release adds is not a difference (the API is additive). The sealed values still open under the same
#      key (`encryptionState` stays `current`), both passwords sign in, both keys authenticate, the audit chain
#      verifies across the upgrade with no entry lost. A difference a migration makes on purpose is declared in
#      `upgrade/accepted-rewrites.txt` with the migration and its reason — a list that is empty at every release.
#   5. This commit writes on the upgraded schema: a second repository, whose id follows the first — an id sequence
#      left behind fails here, not at a customer's first click.
#
# **What it does not establish.** That a scan survives the upgrade mid-flight (no worker and no agent run here), nor
# the previous agent against this control plane — `previous-agent.sh`'s check.
#
# **It never touches anything else.** Every container and network carries the `vectispire-rust-test-montee-` prefix
# (`PREFIX` to change it, never to empty), removed at the end whatever the outcome (KEEP=1 keeps them on failure); it
# mounts no volume and publishes no port. The fallback's image, when the drill builds it, is removed too.
#
# Usage:
#   vectispire-rust/scripts/upgrade-drill.sh vectispire-rust:ci
#   ENGINE=postgresql vectispire-rust/scripts/upgrade-drill.sh vectispire-rust:ci
#   FROM_TAG=v2.0.0 vectispire-rust/scripts/upgrade-drill.sh vectispire-rust:ci
#   FROM_COMMIT=4c192d585 vectispire-rust/scripts/upgrade-drill.sh vectispire-rust:ci
#   FROM_COMMIT=4c192d585 FROM_IMAGE=vectispire-rust:4c192d585 vectispire-rust/scripts/upgrade-drill.sh vectispire-rust:ci
set -euo pipefail

TO_IMAGE="${1:?usage: upgrade-drill.sh <the control plane image built from this commit>}"
here="$(cd "$(dirname "$0")/.." && pwd)"
root="$(cd "$here/.." && pwd)"
cd "$root"

PREFIX="${PREFIX:-vectispire-rust-test-montee}"
[ -n "$PREFIX" ] || { echo "refusing to run without a name prefix: it is what keeps this off every other container" >&2; exit 1; }
ENGINE="${ENGINE:-mysql}"
SCHEMA_DIR="vectispire-rust/crates/vectispire-storage/schema"
REWRITES="vectispire-rust/upgrade/accepted-rewrites.txt"
COMPARE="vectispire-rust/scripts/upgrade_drill_compare.py"
SUMMARY="${GITHUB_STEP_SUMMARY:-/dev/null}"
HEALTH_TIMEOUT="${HEALTH_TIMEOUT:-300}"
# By the digest of its multi-architecture index, the pin Java's drill uses.
CURL_IMAGE="curlimages/curl:8.23.0@sha256:3fb7e13e5d179a845c97d78204f3f1064d1907037f26a3ebf91710571151fd93"

# The engines test-databases.sh pins, by the same digests: a drill on a server nothing else checks would report the
# server, not the release.
case "$ENGINE" in
  mysql)
    DB_IMAGE="mysql:9.4.0@sha256:135bc87cce147c3d28cecb9ad270b814cb52805af7ddeea83bfcaf157d05a6b2"
    DB_URL="jdbc:mysql://$PREFIX-$ENGINE-db:3306/vectispire" ;;
  postgresql)
    DB_IMAGE="postgres:17.6-alpine@sha256:ef257d85f76e48da1c64832459b59fcaba1a4dac97bf5d7450c77753542eee94"
    DB_URL="jdbc:postgresql://$PREFIX-$ENGINE-db:5432/vectispire" ;;
  *) echo "ENGINE must be mysql or postgresql, not [$ENGINE]" >&2; exit 1 ;;
esac

NET="$PREFIX-$ENGINE-net"
DB="$PREFIX-$ENGINE-db"
APP_FROM="$PREFIX-$ENGINE-from"
APP_TO="$PREFIX-$ENGINE-to"
CURL="$PREFIX-$ENGINE-curl"
BUILT_IMAGE=""
# Not secrets, and they must not look like any: the database lives and dies inside this run. The key is the
# product's shape (64 hex digits) and the same for both images — a sealed value must open under the key it was
# sealed with, which is what an upgrade keeps.
DRILL_KEY="$(printf 'rust-upgrade-drill-key-not-secret' | od -An -tx1 | tr -d ' \n' | cut -c1-64)"
DB_PASSWORD="vectispire-rust-upgrade-drill"
BOOTSTRAP_PASSWORD="Bootstrap-drill-only-1"
ROTATED_PASSWORD="Rotated-drill-only-2"
ANALYST_PASSWORD="Analyst-drill-only-3"
OPERATOR_FIRST="Operator-drill-only-4"
OPERATOR_PASSWORD="Operator-drill-only-5"
WORK="$(mktemp -d)"
STARTED=$(date +%s)

log()  { printf '\n\033[1m── %s\033[0m  (%ss)\n' "$*" "$(( $(date +%s) - STARTED ))"; }
fail() { printf '\n\033[31mupgrade-drill: FAILED: %s\033[0m\n' "$*" >&2; exit 1; }

cleanup() {
  local code=$?
  if [ "$code" != 0 ]; then
    for c in "$APP_TO" "$APP_FROM"; do
      if docker inspect "$c" > /dev/null 2>&1; then
        echo "═══ $c, last 60 lines" >&2; docker logs --tail 60 "$c" 2>&1 >&2 || true
      fi
    done
  fi
  if [ "${KEEP:-}" = 1 ] && [ "$code" != 0 ]; then
    echo "KEEP=1 — leaving $APP_FROM $APP_TO $DB $CURL and $WORK" >&2
    exit "$code"
  fi
  docker rm -f "$CURL" "$APP_TO" "$APP_FROM" "$DB" > /dev/null 2>&1 || true
  docker network rm "$NET" > /dev/null 2>&1 || true
  [ -z "$BUILT_IMAGE" ] || docker image rm "$BUILT_IMAGE" > /dev/null 2>&1 || true
  rm -rf "$WORK"
  exit "$code"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# One curl container on the drill's network for every call: the control plane is addressed by the alias both images
# carry in turn. `-w` appends the status on its own line so a refusal cannot pass for a body. **Sessions, keys and
# passwords travel on curl's stdin** (`-K -`), never as arguments of `docker exec` that `ps` shows to every user of
# the host; what stays on the command line is the method, the content type and the URL.
api() {
  local out status
  out=$(docker exec -i "$CURL" curl -s -K - -w '\n%{http_code}' "$@") || fail "curl could not reach ${!#}"
  status="${out##*$'\n'}"
  printf '%s' "${out%$'\n'*}"
  case "$status" in
    2??) ;;
    *) printf '\n' >&2; fail "HTTP $status on ${!#} — ${out%$'\n'*}" ;;
  esac
}
cfg_quote() { local s="${1//\\/\\\\}"; s="${s//$'\n'/\\n}"; printf '"%s"' "${s//\"/\\\"}"; }
bearer() { printf 'header = %s\n' "$(cfg_quote "Authorization: Bearer $1")"; }
# `data-raw`, not `data`: a body starting with `@` must never be read as a file name.
body()   { printf 'data-raw = %s\n' "$(cfg_quote "$1")"; }
get()    { bearer "$1" | api "http://app:3180$2"; }
send()   { { bearer "$2"; body "${4:-}"; } | api -X "$1" -H 'Content-Type: application/json' "http://app:3180$3"; }
upload() { { bearer "$1"; body "$4"; } | api -X POST -H "Content-Type: $3" "http://app:3180$2"; }
# A sign-in. An account with a second factor answers `mfa_required` and a challenge, which the factor's current code
# answers (the secret `enrol` kept for that account — an administrator does nothing else without one, ASVS V6.3.3).
login() {
  local answer challenge
  answer=$(body "{\"username\":\"$1\",\"password\":\"$2\"}" \
    | api -X POST -H 'Content-Type: application/json' http://app:3180/api/v1/auth/login)
  if [ "$(printf '%s' "$answer" | json mfa_required)" = True ]; then
    challenge=$(printf '%s' "$answer" | json mfa_token)
    answer=$(body "{\"mfa_token\":\"$challenge\",\"code\":\"$(totp "$1")\"}" \
      | api -X POST -H 'Content-Type: application/json' http://app:3180/api/v1/auth/mfa/verify)
  fi
  printf '%s' "$answer" | json token
}
# RFC 6238 from the standard library, with the parameters the enrolment's URI names. **A code is never presented
# twice**: the server refuses a replayed one, so a second sign-in in the same 30-second step waits for the next.
totp() {
  python3 - "$WORK/mfa-$1" "$WORK/totp-step-$1" <<'PY'
import base64, hashlib, hmac, os, struct, sys, time, urllib.parse
secret, uri = open(sys.argv[1]).read().split("\n")[:2]
last_file = sys.argv[2]
q = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(uri).query))
period, digits = int(q.get("period", 30)), int(q.get("digits", 6))
algorithm = {"SHA1": hashlib.sha1, "SHA256": hashlib.sha256, "SHA512": hashlib.sha512}[q.get("algorithm", "SHA1").upper()]
last = int(open(last_file).read()) if os.path.exists(last_file) else -1
step = int(time.time()) // period
while step <= last:
    time.sleep(1)
    step = int(time.time()) // period
key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
mac = hmac.new(key, struct.pack(">Q", step), algorithm).digest()
offset = mac[-1] & 0x0F
code = (struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF) % 10 ** digits
open(last_file, "w").write(str(step))
print(str(code).zfill(digits))
PY
}
# An administrator's first sign-in, as a person makes it: the password it was given changed, a second factor
# enrolled (its secret kept in the run's directory, never an argument), then signed in again with it. Prints the
# session.
enrol() {
  local user="$1" given="$2" chosen="$3" token setup
  token=$(login "$user" "$given")
  [ -n "$token" ] || fail "$user's first password was refused"
  send POST "$token" /api/v1/auth/change-password \
    "{\"currentPassword\":\"$given\",\"newPassword\":\"$chosen\"}" > /dev/null
  # A change of password revokes the account's sessions; signing in again is what the person does.
  token=$(login "$user" "$chosen")
  [ -n "$token" ] || fail "$user's new password was refused right after being set"
  setup=$(send POST "$token" /api/v1/auth/mfa/setup '{}')
  ( umask 077; printf '%s\n%s\n' "$(printf '%s' "$setup" | json secret)" "$(printf '%s' "$setup" | json qrCodeUri)" > "$WORK/mfa-$user" )
  [ -n "$(head -1 "$WORK/mfa-$user")" ] || fail "$user's enrolment handed out no secret"
  send POST "$token" /api/v1/auth/mfa/enable \
    "{\"password\":\"$chosen\",\"secret\":\"$(head -1 "$WORK/mfa-$user")\",\"code\":\"$(totp "$user")\"}" > /dev/null
  token=$(login "$user" "$chosen")
  [ -n "$token" ] || fail "$user could not sign in with the second factor just enrolled"
  printf '%s' "$token"
}
json() { python3 -c 'import json,sys; v=json.load(sys.stdin)
for k in sys.argv[1].split("."):
    v = v[int(k)] if isinstance(v, list) else (v.get(k) if isinstance(v, dict) else None)
print("" if v is None else v)' "$1"; }

# The database's own client inside its container, the password read there from the variable the server was created
# with — never an argument on the host.
sql() {
  case "$ENGINE" in
    mysql) docker exec "$DB" sh -c 'MYSQL_PWD="$MYSQL_PASSWORD" exec mysql -uvectispire -h127.0.0.1 -N -B vectispire -e "$1"' sh "$1" ;;
    postgresql) docker exec "$DB" sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" exec psql -h 127.0.0.1 -U vectispire -d vectispire -At -F "$(printf "\t")" -c "$1"' sh "$1" ;;
  esac
}
# Rust's own history table (`vectispire_storage::migrate::HISTORY`); `success` compared as text, which both engines
# print differently (`1`/`t`).
schema_version() { sql 'select max(version) from vectispire_schema_history where version is not null'; }
applied_count()  { sql 'select count(*) from vectispire_schema_history'; }
failed_count() {
  case "$ENGINE" in
    mysql) sql 'select count(*) from vectispire_schema_history where success = 0' ;;
    postgresql) sql 'select count(*) from vectispire_schema_history where not success' ;;
  esac
}

wait_for_db() {
  local deadline=$(( $(date +%s) + 180 ))
  until sql 'select 1' > /dev/null 2>&1; do
    [ "$(date +%s)" -lt "$deadline" ] || { docker logs --tail 40 "$DB" >&2 || true; fail "$DB never accepted a connection"; }
    sleep 2
  done
  echo "  $DB_IMAGE accepts connections"
}

# Health, not the port: the migrations run before the server answers it. The container exiting is a verdict too,
# and an earlier one.
wait_for_app() {
  local name="$1" deadline=$(( $(date +%s) + HEALTH_TIMEOUT )) began
  began=$(date +%s)
  until docker exec "$CURL" curl -sf -o /dev/null http://app:3180/actuator/health 2> /dev/null; do
    [ "$(docker inspect -f '{{.State.Running}}' "$name" 2> /dev/null)" = true ] \
      || fail "$name exited before becoming healthy — a migration or the start refused"
    [ "$(date +%s)" -lt "$deadline" ] || fail "$name was not healthy after ${HEALTH_TIMEOUT}s"
    sleep 2
  done
  echo "  $name healthy after $(( $(date +%s) - began ))s"
}

# A credential reaches the container as `-e NAME`, its value in the docker client's environment for that one
# command, never as an argument.
start_app() {
  local name="$1" image="$2"
  VECTISPIRE_DB_PASSWORD="$DB_PASSWORD" ENCRYPTION_KEY="$DRILL_KEY" VECTISPIRE_BOOTSTRAP_PASSWORD="$BOOTSTRAP_PASSWORD" \
  docker run -d --name "$name" --network "$NET" --network-alias app \
    -e VECTISPIRE_DB_URL="$DB_URL" -e VECTISPIRE_DB_USER=vectispire -e VECTISPIRE_DB_PASSWORD \
    -e ENCRYPTION_KEY \
    -e VECTISPIRE_BOOTSTRAP_USERNAME=admin -e VECTISPIRE_BOOTSTRAP_PASSWORD \
    -e VECTISPIRE_EMBEDDED_WORKER=false \
    "$image" > /dev/null
  wait_for_app "$name"
}

# Everything the drill wrote, as the API returns it — the lists whole, seeded rows included, compared by id: what
# the previous release returned must come back, what the new one adds is allowed.
snapshot() {
  local token="$1" out="$2" issue
  {
    printf '{"me":'; get "$token" /api/v1/auth/me
    printf ',"users":'; get "$token" '/api/v1/users?limit=500'
    printf ',"solutions":'; get "$token" /api/v1/solutions
    printf ',"projects":'; get "$token" /api/v1/projects
    printf ',"project":'; get "$token" "/api/v1/projects/$PROJECT_ID"
    printf ',"repositories":'; get "$token" '/api/v1/repositories?limit=500'
    printf ',"containers":'; get "$token" /api/v1/containers
    printf ',"settings":'; get "$token" /api/v1/settings
    printf ',"webhook_secret":'; get "$token" /api/v1/settings/webhook-secret
    printf ',"git_tokens":'; get "$token" /api/v1/git-tokens
    printf ',"ssh_keys":'; get "$token" /api/v1/ssh-keys
    printf ',"api_keys":'; get "$token" /api/v1/api-keys
    printf ',"sarif_sources":'; get "$token" /api/v1/sarif-sources
    printf ',"sarif_imports":'; get "$token" "/api/v1/repositories/$REPO_ID/sarif-imports"
    printf ',"issues":'; get "$token" "/api/v1/issues?repository_id=$REPO_ID&limit=500"
    printf ',"issue":{'
    local first=1
    for issue in $ISSUE_IDS; do
      [ "$first" = 1 ] || printf ','
      first=0
      printf '"%s":' "$issue"; get "$token" "/api/v1/issues/$issue"
    done
    printf '}'
    printf ',"scans":'; get "$token" "/api/v1/scans?repo_id=$REPO_ID&limit=500"
    printf ',"exceptions":'; get "$token" '/api/v1/exceptions?limit=500'
    printf ',"soa_eu_cra":'; get "$token" /api/v1/compliance/soa/EU_CRA
    printf ',"audit_log":'; get "$token" '/api/v1/audit-log?limit=500'
    printf '}'
  } > "$out"
}

# ─────────────────────────────────────────────────────────────────────────────

log "0. where the drill starts from, and where it goes"
[ -f "$REWRITES" ] || fail "$REWRITES is missing — an empty one accepts no rewrite, a missing one is a broken checkout"
docker image inspect "$TO_IMAGE" > /dev/null 2>&1 \
  || fail "$TO_IMAGE not present — build it from this commit (docker build -f vectispire-rust/Dockerfile -t $TO_IMAGE .)"
[ "$(git rev-parse --is-shallow-repository)" = false ] \
  || fail "the checkout is shallow: without its history and tags neither the release nor the fallback can be found (fetch-depth: 0)"

FROM_COMMIT="${FROM_COMMIT:-}"
FROM_TAG="${FROM_TAG:-}"
if [ -z "$FROM_COMMIT" ] && [ -z "$FROM_TAG" ]; then
  FROM_TAG="$(git -c versionsort.suffix=- tag -l 'v2.*' --merged HEAD --sort=-v:refname | head -n 1)"
fi
if [ -n "$FROM_TAG" ] && [ -z "$FROM_COMMIT" ]; then
  # The release: by digest, verified before it is pulled, refused otherwise — `scripts/release-image.sh`.
  released="$(TAG="$FROM_TAG" IMAGE="${FROM_IMAGE:-}" RELEASE_WORKFLOW=release-rust.yml scripts/release-image.sh vectispire)" \
    || fail "the control plane of $FROM_TAG could not be resolved, verified and pulled — not run"
  FROM_IMAGE="${released#* }"
  FROM_NAME="$FROM_TAG"
else
  if [ -z "$FROM_COMMIT" ]; then
    # First parent only: through a merge, the newest commit to touch the schema may be on the merged branch, whose
    # parent is a state of that branch no installation ever ran (a migration numbered before it was renumbered on
    # merge — 03e7e8fc1, 14/12/2026). On the line this commit descends from, the merge itself is the change.
    newest="$(git log -1 --first-parent --format=%H HEAD -- "$SCHEMA_DIR")"
    [ -n "$newest" ] || fail "no commit changed $SCHEMA_DIR — the fallback has nothing to start from"
    FROM_COMMIT="$newest^1"
    why="the parent of $(git log -1 --format='%h (%s)' "$newest"), the newest commit that changed the schema"
  else
    why="named by FROM_COMMIT"
  fi
  FROM_COMMIT="$(git rev-parse --verify "$FROM_COMMIT^{commit}")" || fail "FROM_COMMIT is not a commit"
  git merge-base --is-ancestor "$FROM_COMMIT" HEAD || fail "$FROM_COMMIT is not an ancestor of this commit — no installation upgrades from it to here"
  said="No v2.* release is reachable from this commit: the drill starts from an explicit fallback, the control plane built at ${FROM_COMMIT:0:12} — $why. It drills the upgrade from that commit's schema, not from a published release."
  [ -z "${FROM_TAG:-}" ] || said="FROM_COMMIT forces the fallback over $FROM_TAG: the control plane built at ${FROM_COMMIT:0:12} — $why."
  echo "  $said"
  [ -z "${GITHUB_ACTIONS:-}" ] || echo "::warning title=upgrade-drill::$said"
  printf '### upgrade-drill (%s)\n\n%s\n' "$ENGINE" "$said" >> "$SUMMARY"
  if [ -n "${FROM_IMAGE:-}" ]; then
    label="$(docker image inspect -f '{{index .Config.Labels "vectispire.commit"}}' "$FROM_IMAGE" 2> /dev/null)" \
      || fail "$FROM_IMAGE is not present"
    [ "$label" = "$FROM_COMMIT" ] \
      || fail "$FROM_IMAGE carries vectispire.commit=[$label], not $FROM_COMMIT — an image of another commit drills a path nobody takes"
  else
    FROM_IMAGE="$PREFIX-from:${FROM_COMMIT:0:12}"
    log "   building the fallback's image from ${FROM_COMMIT:0:12}"
    context="$WORK/context"
    mkdir -p "$context"
    # `-m`: extracted files dated now, not at the commit — a cargo cache holding a newer build would otherwise find
    # its outputs fresher than these sources and reuse them. **On a machine where other builds share the Dockerfile's
    # cache mounts that is not enough**: a build waiting on the cache's lock while another runs finds outputs written
    # after this extraction (on 12/12/2026, a migration list naming a V6 this commit does not have). There, build the
    # fallback with cache ids of its own and pass it as FROM_IMAGE; on a runner the cache is the job's alone.
    git archive "$FROM_COMMIT" | tar -x -m -C "$context"
    BUILT_IMAGE="$FROM_IMAGE"
    docker build -q -f "$context/vectispire-rust/Dockerfile" --label "vectispire.commit=$FROM_COMMIT" \
      -t "$FROM_IMAGE" "$context" > /dev/null || fail "the image of ${FROM_COMMIT:0:12} does not build"
    rm -rf "$context"
  fi
  FROM_NAME="${FROM_COMMIT:0:12}"
fi
echo "  from  $FROM_NAME  $FROM_IMAGE"
echo "  to    $TO_IMAGE ($(docker image inspect -f '{{.Id}}' "$TO_IMAGE" | cut -c1-19))"
echo "  on    $ENGINE ($DB_IMAGE)"
docker pull -q "$CURL_IMAGE" > /dev/null 2>&1 || docker image inspect "$CURL_IMAGE" > /dev/null 2>&1 \
  || fail "$CURL_IMAGE cannot be pulled"

docker rm -f "$CURL" "$APP_TO" "$APP_FROM" "$DB" > /dev/null 2>&1 || true
docker network rm "$NET" > /dev/null 2>&1 || true
docker network create "$NET" > /dev/null
docker run -d --name "$CURL" --network "$NET" --entrypoint sleep "$CURL_IMAGE" 7200 > /dev/null

log "1. an empty $ENGINE, migrated by $FROM_NAME"
case "$ENGINE" in
  mysql)
    MYSQL_ROOT_PASSWORD="$DB_PASSWORD" MYSQL_PASSWORD="$DB_PASSWORD" \
    docker run -d --name "$DB" --network "$NET" \
      -e MYSQL_ROOT_PASSWORD -e MYSQL_DATABASE=vectispire -e MYSQL_USER=vectispire -e MYSQL_PASSWORD \
      "$DB_IMAGE" > /dev/null ;;
  postgresql)
    POSTGRES_PASSWORD="$DB_PASSWORD" \
    docker run -d --name "$DB" --network "$NET" \
      -e POSTGRES_DB=vectispire -e POSTGRES_USER=vectispire -e POSTGRES_PASSWORD \
      "$DB_IMAGE" > /dev/null ;;
esac
wait_for_db
start_app "$APP_FROM" "$FROM_IMAGE"
FROM_VERSION=$(schema_version)
FROM_APPLIED=$(applied_count)
[ -n "$FROM_VERSION" ] && [ "$FROM_VERSION" != NULL ] \
  || fail "$FROM_NAME is healthy and recorded no schema version — the drill is not looking at its database"
echo "  schema at V$FROM_VERSION, $FROM_APPLIED migration(s) recorded"

log "2. real data, written through $FROM_NAME's API"
TOKEN=$(enrol admin "$BOOTSTRAP_PASSWORD" "$ROTATED_PASSWORD")
echo "  the bootstrap account: its password rotated, a second factor enrolled, signed in with it"

send POST "$TOKEN" /api/v1/users \
  "{\"username\":\"analyst\",\"displayName\":\"Upgrade Analyst\",\"email\":\"analyst@example.org\",\"password\":\"$ANALYST_PASSWORD\",\"role\":\"SECURITY_CHAMPION\"}" > /dev/null
# The superuser administers and causes no effect — no import, no triage (`Role::can_cause_effects`): an operator
# (ADMIN) issues the integration key, imports with it and triages, as an installation's administrator does.
send POST "$TOKEN" /api/v1/users \
  "{\"username\":\"operator\",\"displayName\":\"Upgrade Operator\",\"email\":\"operator@example.org\",\"password\":\"$OPERATOR_FIRST\",\"role\":\"ADMIN\"}" > /dev/null
OPERATOR=$(enrol operator "$OPERATOR_FIRST" "$OPERATOR_PASSWORD")
echo "  an analyst account, and an operator (ADMIN) with its own second factor"

SOLUTION_ID=$(send POST "$TOKEN" /api/v1/solutions '{"name":"Upgrade drill","description":"Written by the previous release"}' | json id)
[ -n "$SOLUTION_ID" ] || fail "the solution has no id"
PROJECT_ID=$(send POST "$TOKEN" "/api/v1/solutions/$SOLUTION_ID/projects" '{"name":"Payments","description":"A project inside it"}' | json id)
[ -n "$PROJECT_ID" ] || fail "the project has no id"
echo "  solution #$SOLUTION_ID and project #$PROJECT_ID"

TOKEN_ID=$(send POST "$TOKEN" /api/v1/git-tokens \
  '{"name":"upgrade-drill","host":"example.org","username":"drill","token":"glpat-upgrade-drill-not-a-token"}' | json id)
[ -n "$TOKEN_ID" ] || fail "the HTTPS token has no id"
ssh-keygen -q -t ed25519 -N '' -C upgrade-drill -f "$WORK/drill_key" < /dev/null
SSH_BODY=$(python3 -c 'import json,sys; print(json.dumps({"name":"upgrade-drill","privateKey":open(sys.argv[1]).read(),"publicKey":open(sys.argv[1]+".pub").read().strip()}))' "$WORK/drill_key")
SSH_ID=$(send POST "$TOKEN" /api/v1/ssh-keys "$SSH_BODY" | json id)
[ -n "$SSH_ID" ] || fail "the SSH key has no id"
send PUT "$TOKEN" /api/v1/settings/webhook-secret '{"secret":"upgrade-drill-signing-secret"}' > /dev/null
echo "  sealed: an HTTPS token, an SSH key, the webhook signing secret"

REPO_ID=$(send POST "$TOKEN" /api/v1/repositories \
  "{\"name\":\"upgrade-drill\",\"url\":\"https://example.org/acme/upgrade-drill.git\",\"branch\":\"main\",\"scanManualOnly\":true,\"httpsTokenId\":\"$TOKEN_ID\",\"tier\":\"TIER_1_MISSION_CRITICAL\"}" | json id)
[ -n "$REPO_ID" ] || fail "the repository has no id"
CONTAINER_ID=$(send POST "$TOKEN" /api/v1/containers '{"imageName":"library/alpine","tag":"3.22","scanManualOnly":true}' | json id)
[ -n "$CONTAINER_ID" ] || fail "the image has no id"
send PUT "$TOKEN" "/api/v1/projects/$PROJECT_ID/repositories/$REPO_ID" > /dev/null
send PUT "$TOKEN" "/api/v1/projects/$PROJECT_ID/containers/$CONTAINER_ID" > /dev/null
echo "  repository #$REPO_ID (with the token) and image #$CONTAINER_ID, in the project"

send PUT "$TOKEN" /api/v1/settings '{"retention_keep_per_target":"7","eol_warn_days":"45"}' > /dev/null
echo "  two settings"

READ_KEY=$(send POST "$TOKEN" /api/v1/api-keys '{"name":"upgrade-drill-read","scopes":["read"],"expiresInDays":30}' | json secret)
[ -n "$READ_KEY" ] || fail "the read key was issued without its secret"
get "$READ_KEY" /api/v1/repositories > /dev/null
IMPORT=$(send POST "$OPERATOR" /api/v1/api-keys '{"name":"upgrade-drill-sarif","scopes":["sarif_import"],"expiresInDays":30}')
IMPORT_KEY=$(printf '%s' "$IMPORT" | json secret)
IMPORT_KEY_ID=$(printf '%s' "$IMPORT" | json key.id)
[ -n "$IMPORT_KEY" ] && [ -n "$IMPORT_KEY_ID" ] || fail "the integration key was issued without its secret or id"
send POST "$TOKEN" /api/v1/sarif-sources \
  "{\"slug\":\"upgrade-drill\",\"name\":\"Upgrade drill\",\"apiKeyId\":\"$IMPORT_KEY_ID\",\"projectId\":$PROJECT_ID,\"tools\":[\"semgrep oss\"],\"kinds\":[\"sarif\"]}" > /dev/null
echo "  a read key, which authenticates, and an integration key with its SARIF source"

result() { printf '{"ruleId":"%s","level":"%s","message":{"text":"%s"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"%s","uriBaseId":"%%SRCROOT%%"},"region":{"startLine":%s}}}]}' "$@"; }
SARIF="{\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"Semgrep OSS\",\"semanticVersion\":\"1.89.0\"}},\"results\":[$(result python.lang.security.audit.eval-detected error 'eval of a request parameter' src/app/views.py 42),$(result python.lang.security.audit.weak-hash warning 'MD5 used for a token' src/app/tokens.py 7),$(result generic.secrets.gitleaks.generic-api-key note 'a key in a test fixture' tests/fixtures/settings.py 3)]}]}"
IMPORTED=$(upload "$IMPORT_KEY" "/api/v1/repositories/$REPO_ID/sarif-imports" application/sarif+json "$SARIF")
CREATED=$(printf '%s' "$IMPORTED" | json createdCount)
[ "$CREATED" = 3 ] || fail "the SARIF import created [$CREATED] issues, not 3: $IMPORTED"
ISSUE_IDS=$(get "$TOKEN" "/api/v1/issues?repository_id=$REPO_ID&limit=500" | python3 -c 'import json,sys; print(" ".join(str(i["id"]) for i in json.load(sys.stdin)["items"]))')
read -r -a ISSUES <<< "$ISSUE_IDS"
[ "${#ISSUES[@]}" = 3 ] || fail "the repository's backlog holds [$ISSUE_IDS], not the 3 issues imported"
echo "  a SARIF report imported with that key: issues $ISSUE_IDS"

send POST "$TOKEN" "/api/v1/repositories/$REPO_ID/scan" > /dev/null
echo "  a scan queued (no worker runs: it stays queued, as written)"

send POST "$OPERATOR" "/api/v1/issues/${ISSUES[0]}/triage" \
  '{"status":"affected","comment":"Confirmed by the upgrade drill","expiresInDays":30}' > /dev/null
send POST "$OPERATOR" "/api/v1/issues/${ISSUES[2]}/triage" \
  '{"status":"not_affected","justification":"vulnerable_code_not_in_execute_path","comment":"A test fixture, never deployed"}' > /dev/null
echo "  two triage decisions, one with a review delay"

SBOM_CONTROL=$(get "$TOKEN" /api/v1/compliance/soa/EU_CRA | python3 -c 'import json,sys
print(next((l["control"]["id"] for l in json.load(sys.stdin)["lines"] if "SBOM" in l["control"]["name"]), ""))')
[ -n "$SBOM_CONTROL" ] || fail "the CRA has no SBOM control to declare"
send PUT "$TOKEN" "/api/v1/compliance/soa/EU_CRA/$SBOM_CONTROL" \
  '{"applicability":"APPLICABLE","implementation":"IMPLEMENTED","evidenceSource":"VECTISPIRE","owner":"upgrade-drill","justification":"Declared by the previous release"}' > /dev/null
echo "  a declaration of the CRA's $SBOM_CONTROL"

AUDIT_BEFORE=$(get "$TOKEN" /api/v1/audit-log/verify)
echo "  audit chain before: $AUDIT_BEFORE"
printf '%s' "$AUDIT_BEFORE" > "$WORK/audit-before.json"

snapshot "$TOKEN" "$WORK/before.json"
sealed_current() {
  python3 - "$1" <<'PY' || fail "a sealed value does not open under the drill's key: $2"
import json, sys
d = json.load(open(sys.argv[1]))
states = [x.get("encryptionState") for x in d["git_tokens"] + d["ssh_keys"]]
if len(states) != 2 or any(s != "current" for s in states) or d["webhook_secret"].get("configured") is not True:
    sys.exit(f"tokens and keys {states}, webhook secret {d['webhook_secret']}")
PY
}
sealed_current "$WORK/before.json" "before the upgrade"

log "3. $FROM_NAME stopped, as an operator stops it"
docker stop -t 30 "$APP_FROM" > /dev/null
docker rm "$APP_FROM" > /dev/null

log "4. this commit's control plane, on the same database"
start_app "$APP_TO" "$TO_IMAGE"
TO_VERSION=$(schema_version)
TO_APPLIED=$(applied_count)
FAILED=$(failed_count)
[ "$FAILED" = 0 ] || fail "$FAILED migration(s) recorded as failed in vectispire_schema_history"
[ "$TO_APPLIED" -ge "$FROM_APPLIED" ] || fail "vectispire_schema_history shrank from $FROM_APPLIED to $TO_APPLIED rows"
[ "$TO_VERSION" -ge "$FROM_VERSION" ] || fail "the schema went backwards, V$FROM_VERSION to V$TO_VERSION"
NEW=$(( TO_APPLIED - FROM_APPLIED ))
if [ "$NEW" -eq 0 ]; then
  echo "  schema still at V$TO_VERSION: no migration since $FROM_NAME — the drill proves the path and the data, not a migration"
else
  echo "  schema V$FROM_VERSION → V$TO_VERSION, $NEW migration(s) applied on rows:"
  sql "select version, description from vectispire_schema_history order by installed_rank desc limit $NEW" | sed 's/^/    V/'
fi

# An HTTPS token is sealed for its row and its host (decision 0022, amended): one written by a release that sealed it
# for its row alone is left unused until the operator binds it — the one step of this upgrade that is not the start
# itself. A no-op once the previous release seals tokens that way too.
docker exec "$APP_TO" vectispire reseal-secrets --bind-git-token-hosts > "$WORK/bind.log" 2>&1 \
  || fail "reseal-secrets --bind-git-token-hosts failed: $(cat "$WORK/bind.log")"
echo "  the HTTPS tokens bound to their host: $(grep -c 're-sealed' "$WORK/bind.log" || true) store line(s) written"

log "5. what $FROM_NAME wrote, read back by this commit"
# With the session the previous release issued, before anything signs in or uses a key.
get "$TOKEN" /api/v1/auth/me > /dev/null
echo "  the session $FROM_NAME issued is still valid"
snapshot "$TOKEN" "$WORK/after.json"
python3 "$COMPARE" "$WORK/before.json" "$WORK/after.json" "$REWRITES" "$FROM_NAME"
sealed_current "$WORK/after.json" "after the upgrade"
echo "  the HTTPS token and the SSH key read current, the webhook secret configured: the sealed values open"

TOKEN=$(login admin "$ROTATED_PASSWORD")
[ -n "$TOKEN" ] || fail "the password rotated and the second factor enrolled under $FROM_NAME are refused after the upgrade"
[ -n "$(login analyst "$ANALYST_PASSWORD")" ] || fail "the analyst's password is refused after the upgrade"
[ -n "$(login operator "$OPERATOR_PASSWORD")" ] || fail "the operator's password and second factor are refused after the upgrade"
echo "  the three accounts sign in, the two administrators with the second factors enrolled before the upgrade"
get "$READ_KEY" /api/v1/repositories > /dev/null
echo "  the read key issued by $FROM_NAME authenticates"
REIMPORTED=$(upload "$IMPORT_KEY" "/api/v1/repositories/$REPO_ID/sarif-imports" application/sarif+json "$SARIF")
[ "$(printf '%s' "$REIMPORTED" | json createdCount)" = 0 ] \
  || fail "the same report, imported again after the upgrade, created issues — the fingerprints moved: $REIMPORTED"
echo "  the integration key imports again, and the same report creates no issue: the fingerprints held"

AUDIT_AFTER=$(get "$TOKEN" /api/v1/audit-log/verify)
printf '%s' "$AUDIT_AFTER" > "$WORK/audit-after.json"
python3 - "$WORK/audit-before.json" "$WORK/audit-after.json" <<'PY'
import json, sys
before, after = (json.load(open(p)) for p in sys.argv[1:3])
def broken(v):
    if v.get("valid") is False or v.get("intact") is False:
        return True
    return bool(v.get("broken") or v.get("brokenAt") or v.get("firstBrokenId"))
if broken(before):
    sys.exit(f"upgrade-drill: FAILED: the audit chain is broken before the upgrade: {before}")
if broken(after):
    sys.exit(f"upgrade-drill: FAILED: the audit chain reports a break after the upgrade: {after}")
total = lambda v: v.get("total", v.get("checked", v.get("entries")))
if total(before) is None or total(after) is None:
    sys.exit(f"upgrade-drill: FAILED: the verification names no count: {before} / {after}")
if total(after) < total(before):
    sys.exit(f"upgrade-drill: FAILED: the audit trail lost entries across the upgrade: {total(before)} before, {total(after)} after")
print(f"  audit chain: {total(after)} entries, verified across the upgrade ({total(before)} before)")
PY

log "6. and this commit writes on the upgraded schema"
REPO2_ID=$(send POST "$TOKEN" /api/v1/repositories \
  '{"name":"upgrade-drill-after","url":"https://example.org/acme/upgrade-drill-after.git","branch":"main","scanManualOnly":true}' | json id)
[ -n "$REPO2_ID" ] || fail "the repository created after the upgrade has no id"
[ "$REPO2_ID" -gt "$REPO_ID" ] || fail "the repository created after the upgrade got id $REPO2_ID, not after $REPO_ID — an id sequence went backwards"
echo "  repository #$REPO2_ID created after #$REPO_ID"

log "the upgrade drill passed on $ENGINE"
echo "  $FROM_NAME → this commit: V$FROM_VERSION → V$TO_VERSION, $NEW new migration(s), data read back as written"
printf '\n%s → this commit on %s: V%s → V%s, %s new migration(s), every field read back as written.\n' \
  "$FROM_NAME" "$ENGINE" "$FROM_VERSION" "$TO_VERSION" "$NEW" >> "$SUMMARY"
