#!/usr/bin/env bash
# The restore drill of Vectispire 2: a backup taken from a live control plane is restored into an empty database,
# the image started on it, and everything read back — then the same restore without the right keys, which must fail
# the way docs/en/BACKUP_AND_RESTORE_RUST.md says it does.
#
#   scripts/restore-drill.sh <control plane image> [mysql|postgres]      # mysql by default
#
# **Why a drill and not a document.** A backup nobody has restored is a belief, and the part most likely to be
# missing on the day is not in the dump at all: `ENCRYPTION_KEY`, and the previous keys a rotation left values under.
# The procedure says what to keep and where; this runs it, on the engine an installation runs, with the image that
# ships.
#
# What a green run establishes, each a separate way a restore goes wrong:
#
#  1. **The dump is the database.** Two administrators (every administrative account must enrol a TOTP second factor,
#     so each holds a sealed secret), an SSH deploy key sealed under a key since rotated, an HTTPS clone token sealed
#     under the current one, a repository using the key, an image — written through the API; the dump taken from the
#     running server and loaded into an empty one holds every sealed column byte for byte.
#  2. **With the wrong key** (the current one lost) the control plane starts and serves — which is what makes it
#     dangerous — names every unreadable store in its log, `vectispire reseal-secrets --check` exits 3, and **no
#     administrator can sign in**: the code cannot be checked. **Nothing is erased**: the sealed columns are still the
#     backup's bytes. This runs before any sign-in succeeds, since a second factor checked under a previous key is
#     re-sealed under the current one.
#  3. **Without the previous key**, what is still under it — the SSH key, the second factor of the administrator not
#     signed in since the rotation — is unreadable: said at start, counted by the census, shown on its row; the rest
#     opens and reads back field by field.
#  4. **With both keys**: every field read back equal through the API (keys, tokens, repositories, images, accounts,
#     the audit entries of before the dump), both administrators signed in with their TOTP codes — a secret under each
#     key opened and compared, not merely counted —, nothing unreadable; the chain verified (`broken: null`) and the
#     live mirror counting exactly the audited actions made after the dump (`intact: false`, correctly). The mirror is
#     the one copy a restore must *not* bring back with the database.
#  5. **Without any key**, the start is refused and the reason names `ENCRYPTION_KEY`.
#
# The containers, the network and the volume are this script's own — `$DRILL_PREFIX-*`, `vectispire-rust-restore-drill`
# by default — removed at the end whatever the outcome (`KEEP=1` leaves them on a failure); it never touches another
# container. The same in CI (.github/workflows/rust.yml, `restore`).
# The MySQL client's commands are single-quoted on purpose: `$cnf` and `$MYSQL_PASSWORD` are the container's.
# shellcheck disable=SC2016
set -euo pipefail

image="${1:?usage: restore-drill.sh <control plane image> [mysql|postgres]}"
engine="${2:-mysql}"
prefix="${DRILL_PREFIX-vectispire-rust-restore-drill}"
[ -n "$prefix" ] || { echo "restore-drill.sh: refusing an empty name prefix: it is what keeps the drill off anything else" >&2; exit 2; }
# The engines' pins test-image.sh and test-databases.sh use, by digest.
case "$engine" in
  mysql) db_image="mysql:9.4.0@sha256:135bc87cce147c3d28cecb9ad270b814cb52805af7ddeea83bfcaf157d05a6b2" ;;
  postgres) db_image="postgres:17.6-alpine@sha256:ef257d85f76e48da1c64832459b59fcaba1a4dac97bf5d7450c77753542eee94" ;;
  *) echo "restore-drill.sh: unknown engine '$engine' (mysql or postgres)" >&2; exit 2 ;;
esac

network="$prefix-net"
db_origin="$prefix-db-origin"
db_restored="$prefix-db-restored"
plane="$prefix-plane"
mirror="$prefix-audit"
work="$(mktemp -d)"
chmod 700 "$work"

# Throwaway values, made here: the drill's databases are created and destroyed inside this script. The keys are made
# as the procedure makes them.
export MYSQL_ROOT_PASSWORD=drill-root MYSQL_PASSWORD=drill-db POSTGRES_PASSWORD=drill-db
export VECTISPIRE_DB_PASSWORD=drill-db VECTISPIRE_BOOTSTRAP_PASSWORD=Restore-drill-only-1
key_before_rotation="$(openssl rand -base64 32)"
key="$(openssl rand -base64 32)"
key_wrong="$(openssl rand -base64 32)"
mirror_path=/var/lib/vectispire/audit/audit-mirror.ndjson

log() { printf '\n── %s\n' "$*"; }
fail() { printf '\nrestore-drill.sh FAILED: %s\n' "$*" >&2; exit 1; }

cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then
    echo "--- control plane log" >&2
    docker logs "$plane" 2>&1 | tail -60 >&2 || true
    if [ "${KEEP:-}" = 1 ]; then
      echo "KEEP=1: $plane, $db_origin, $db_restored, $mirror and $network left; the work directory is $work" >&2
      exit "$status"
    fi
  fi
  docker rm -f "$plane" "$db_origin" "$db_restored" > /dev/null 2>&1 || true
  docker volume rm "$mirror" > /dev/null 2>&1 || true
  docker network rm "$network" > /dev/null 2>&1 || true
  rm -rf "$work"
  exit "$status"
}
trap cleanup EXIT INT TERM

# ---- the database ------------------------------------------------------------------------------------------------

# A credential reaches a container as `-e NAME`, its value in this shell's environment: `-e NAME=value` would be an
# argument, which `ps` shows to every user of the host.
start_db() {
  local name="$1"
  case "$engine" in
    mysql)
      docker run -d --name "$name" --network "$network" -e MYSQL_ROOT_PASSWORD -e MYSQL_DATABASE=vectispire \
        -e MYSQL_USER=vectispire -e MYSQL_PASSWORD "$db_image" > /dev/null ;;
    postgres)
      docker run -d --name "$name" --network "$network" -e POSTGRES_USER=vectispire -e POSTGRES_PASSWORD \
        -e POSTGRES_DB=vectispire "$db_image" > /dev/null ;;
  esac
  # Over TCP: the images' first-start servers listen on their socket only, and are stopped once initialised.
  local i=0
  until db_ready "$name"; do
    i=$((i + 1))
    [ "$i" -le 90 ] || fail "$name did not answer in 3 minutes"
    sleep 2
  done
}
db_ready() {
  case "$engine" in
    mysql) docker exec "$1" sh -c "$mysql_client"'mysql --defaults-extra-file="$cnf" -h127.0.0.1 -e "select 1" vectispire' > /dev/null 2>&1 ;;
    postgres) docker exec "$1" pg_isready -q -h 127.0.0.1 -U vectispire -d vectispire ;;
  esac
}

# The password read inside the container and handed to the client in an option file only its owner reads, as the
# procedure does it: `-p<password>` is in the process list. Single-quoted: `$MYSQL_PASSWORD` is the container's.
mysql_client='umask 077; cnf=$(mktemp); trap "rm -f $cnf" EXIT
printf "[client]\nuser=vectispire\npassword=\"%s\"\n" "$MYSQL_PASSWORD" > "$cnf"
'

# The consistent dump of each engine, to standard output: one transaction's snapshot, taken while the control plane
# writes. The procedure's commands.
dump() {
  case "$engine" in
    mysql) docker exec "$1" sh -c "$mysql_client"'mysqldump --defaults-extra-file="$cnf" --single-transaction --no-tablespaces --routines --triggers --hex-blob vectispire' ;;
    postgres) docker exec "$1" pg_dump -U vectispire -d vectispire --format=custom ;;
  esac
}
# Into the empty database the image created; one transaction, the first error stops it.
load() {
  case "$engine" in
    mysql) docker exec -i "$1" sh -c "$mysql_client"'mysql --defaults-extra-file="$cnf" vectispire' ;;
    postgres) docker exec -i "$1" pg_restore -U vectispire -d vectispire --no-owner --exit-on-error --single-transaction ;;
  esac
}
query() {
  case "$engine" in
    mysql) docker exec -e QUERY="$2" "$1" sh -c "$mysql_client"'mysql --defaults-extra-file="$cnf" -N -B -e "$QUERY" vectispire' ;;
    postgres) docker exec "$1" psql -U vectispire -d vectispire -At -v ON_ERROR_STOP=1 -c "$2" ;;
  esac
}
# **Every sealed column the drill wrote, as stored** — what "nothing is erased" is checked against.
sealed_columns() {
  local setting_key='`key`'
  [ "$engine" = postgres ] && setting_key='"key"'
  query "$1" "select concat('ssh ', id, ' ', coalesce(private_key, '')) from t_ssh_key
    union all select concat('git ', id, ' ', coalesce(token, '')) from t_git_token
    union all select concat('user ', id, ' ', coalesce(totp_secret, ''), ' ', coalesce(mfa_backup_codes, '')) from t_user
    union all select concat('setting ', $setting_key, ' ', coalesce(value, '')) from t_setting where $setting_key like 'internal.document_signing%'
    order by 1"
}

# ---- the control plane -------------------------------------------------------------------------------------------

# start_plane <database> <ENCRYPTION_KEY> <VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS>: the mirror is always the live one.
start_plane() {
  local db="$1" url
  case "$engine" in
    mysql) url="jdbc:mysql://$db:3306/vectispire" ;;
    postgres) url="jdbc:postgresql://$db:5432/vectispire" ;;
  esac
  docker rm -f "$plane" > /dev/null 2>&1 || true
  ENCRYPTION_KEY="$2" VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS="$3" \
    docker run -d --name "$plane" --network "$network" -p 127.0.0.1::3180 \
    -e VECTISPIRE_DB_URL="$url" -e VECTISPIRE_DB_USER=vectispire -e VECTISPIRE_DB_PASSWORD \
    -e ENCRYPTION_KEY -e VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS \
    -e VECTISPIRE_EMBEDDED_WORKER=false \
    -e VECTISPIRE_SECURITY_LOGIN_ATTEMPTS_PER_WINDOW=500 \
    -e VECTISPIRE_AUDIT_MIRROR="$mirror_path" -v "$mirror:/var/lib/vectispire/audit" \
    -e VECTISPIRE_BOOTSTRAP_USERNAME=admin -e VECTISPIRE_BOOTSTRAP_PASSWORD \
    --health-interval 2s "$image" > /dev/null
  local i=0 health
  while :; do
    health="$(docker inspect -f '{{.State.Health.Status}}' "$plane" 2>/dev/null || echo gone)"
    [ "$health" = healthy ] && break
    [ "$(docker inspect -f '{{.State.Running}}' "$plane")" = true ] || fail "the control plane stopped"
    i=$((i + 1))
    [ "$i" -le 90 ] || fail "the control plane was not healthy in 3 minutes ($health)"
    sleep 2
  done
  base="http://127.0.0.1:$(docker port "$plane" 3180/tcp | head -1 | sed 's/.*://')"
}

# Every value read from an answer goes through one parser: `json <python expression over d>`.
json() { python3 -c "import json, sys; d = json.load(sys.stdin); print($1)"; }
# A curl config value is double-quoted with backslash escapes; JSON bodies carry both.
cfg_quote() { local s="${1//\\/\\\\}"; printf '"%s"' "${s//\"/\\\"}"; }
# api <method> <path> [token] [body]: the answer on standard output, its status in $work/status. **Tokens, passwords
# and codes travel on curl's standard input**, never on a command line.
api() {
  local method="$1" path="$2" token="${3:-}" data="${4:-}"
  {
    if [ -n "$token" ]; then printf 'header = %s\n' "$(cfg_quote "Authorization: Bearer $token")"; fi
    if [ -n "$data" ]; then printf 'data-raw = %s\n' "$(cfg_quote "$data")"; fi
    printf 'url = %s\n' "$(cfg_quote "$base$path")"
  } | curl -sS -K - -X "$method" -H 'Content-Type: application/json' -o "$work/body" -w '%{http_code}' > "$work/status"
  cat "$work/body"
}
status() { cat "$work/status"; }
expect() {
  local want="$1"; shift
  [ "$(status)" = "$want" ] || fail "$* answered $(status), not $want: $(cat "$work/body")"
}

# The TOTP code of an account for a time step (RFC 6238: SHA-1, six digits, thirty seconds) — the secret read from the
# account's file on standard input, never an argument.
totp() {
  python3 -c '
import base64, hashlib, hmac, struct, sys
secret = sys.stdin.read().strip().upper()
key = base64.b32decode(secret + "=" * (-len(secret) % 8))
mac = hmac.new(key, struct.pack(">Q", int(sys.argv[1])), hashlib.sha1).digest()
offset = mac[-1] & 15
print("%06d" % ((struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF) % 1000000))
' "$2" < "$work/totp-$1"
}
# A code is accepted once per account (`totp_last_step`): the step after the last one used, waited for when needed.
next_step() {
  local file="$work/step-$1" last=0 step
  [ -f "$file" ] && last="$(cat "$file")"
  step=$(( $(date +%s) / 30 ))
  while [ "$step" -le "$last" ]; do sleep 2; step=$(( $(date +%s) / 30 )); done
  echo "$step" > "$file"
  printf '%s' "$step"
}

# sign_in_with_code <account> <password>: the password, then the challenge answered with the account's TOTP code —
# **the second factor's secret opened and compared**. Sets $token; returns 1 when no session came back, the answer
# kept in $work/second-factor.json.
sign_in_with_code() {
  local challenge code
  token=
  challenge="$(api POST /api/v1/auth/login "" "{\"username\":\"$1\",\"password\":\"$2\"}" | json 'd.get("mfa_token") or ""')"
  if [ "$(status)" != 200 ] || [ -z "$challenge" ]; then
    fail "$1 was not asked for its code: $(status) $(cat "$work/body")"
  fi
  code="$(totp "$1" "$(next_step "$1")")"
  api POST /api/v1/auth/mfa/verify "" "{\"mfa_token\":\"$challenge\",\"code\":\"$code\"}" > "$work/second-factor.json"
  [ "$(status)" = 200 ] || return 1
  token="$(json 'd.get("token") or ""' < "$work/second-factor.json")"
  [ -n "$token" ]
}

# enrol <account> <password> <new password>: an administrative account's first sign-in, as Vectispire 2 asks it — the
# password changed when the account must change it, a second factor enrolled, then signed in with it. Sets $token,
# and $password to the one in force.
enrol() {
  local first must
  password="$2"
  first="$(api POST /api/v1/auth/login "" "{\"username\":\"$1\",\"password\":\"$password\"}" | json 'd.get("token") or ""')"
  expect 200 "the first sign-in of $1"
  must="$(json 'd.get("user", {}).get("mustChangePassword", False)' < "$work/body")"
  if [ "$must" = True ]; then
    api POST /api/v1/auth/change-password "$first" "{\"currentPassword\":\"$password\",\"newPassword\":\"$3\"}" > /dev/null
    case "$(status)" in 200 | 204) ;; *) fail "the password change of $1 answered $(status): $(cat "$work/body")" ;; esac
    password="$3"
    first="$(api POST /api/v1/auth/login "" "{\"username\":\"$1\",\"password\":\"$password\"}" | json 'd.get("token") or ""')"
    expect 200 "the sign-in of $1 with its new password"
  fi
  api POST /api/v1/auth/mfa/setup "$first" | json 'd["secret"]' > "$work/totp-$1"
  expect 200 "the second factor's setup for $1"
  api POST /api/v1/auth/mfa/enable "$first" \
    "{\"password\":\"$password\",\"secret\":\"$(cat "$work/totp-$1")\",\"code\":\"$(totp "$1" "$(next_step "$1")")\"}" > /dev/null
  expect 200 "the second factor's enrolment for $1"
  sign_in_with_code "$1" "$password" || fail "$1 did not sign in with its code: $(cat "$work/second-factor.json")"
}

# `vectispire reseal-secrets --check` in the running container, with its own settings: the census without a session —
# the one an operator has when no administrator can sign in. Writes nothing. Its lines in $work/check, its exit echoed.
check() {
  local code=0
  docker exec "$plane" vectispire reseal-secrets --check > "$work/check" 2>&1 || code=$?
  printf '%s' "$code"
}

# What the API says of the data the drill wrote — the same reads before the dump and after each restore.
snapshot() {
  local token="$1" out="$2"
  {
    printf '{"sshKeys":'; api GET /api/v1/ssh-keys "$token"; expect 200 "the SSH keys"
    printf ',"gitTokens":'; api GET /api/v1/git-tokens "$token"; expect 200 "the HTTPS tokens"
    printf ',"repositories":'; api GET /api/v1/repositories "$token"; expect 200 "the repositories"
    printf ',"credentials":'; api GET /api/v1/repositories/credentials "$token"; expect 200 "the repositories' credentials"
    printf ',"containers":'; api GET /api/v1/containers "$token"; expect 200 "the images"
    printf ',"users":'; api GET /api/v1/users "$token"; expect 200 "the accounts"
    printf ',"audit":'; api GET '/api/v1/audit-log?limit=500' "$token"; expect 200 "the audit log"
    printf '}'
  } > "$out"
}
# compare <before> <after> [ssh state expected after]: every field equal, but for what moves on its own — a sign-in's
# time — and the audit log, whose entries of before the dump must all be there unchanged (it has the drill's since).
compare() {
  python3 - "$1" "$2" "${3:-}" <<'EOF'
import json, sys
before, after = (json.load(open(p)) for p in sys.argv[1:3])
ssh_after = sys.argv[3]
# Moved by the drill's own sign-ins, not by the restore: the sessions it opened since.
MOVING = {"activeSessions", "lastLoginAt", "lastLogin", "lastSeenAt", "lastActivityAt"}
def rows(value):
    # A page (`items`, or `content`) or a plain list.
    if isinstance(value, dict):
        for key in ("items", "content"):
            if key in value:
                return value[key]
    return value
def strip(value):
    if isinstance(value, dict):
        return {k: strip(v) for k, v in value.items() if k not in MOVING}
    if isinstance(value, list):
        return [strip(v) for v in value]
    return value
problems = []
for part in ("sshKeys", "gitTokens", "repositories", "credentials", "containers", "users"):
    was, now = strip(rows(before[part])), strip(rows(after[part]))
    if part == "sshKeys" and ssh_after:
        for row in now:
            if row.get("encryptionState") != ssh_after:
                problems.append(f"sshKeys: {row.get('name')} is {row.get('encryptionState')}, not {ssh_after}")
            row["encryptionState"] = None
        for row in was:
            row["encryptionState"] = None
    if was != now:
        problems.append(f"{part}: before {json.dumps(was, sort_keys=True)}\n          after  {json.dumps(now, sort_keys=True)}")
restored = {entry["id"]: entry for entry in rows(after["audit"])}
for entry in rows(before["audit"]):
    if restored.get(entry["id"]) != entry:
        problems.append(f"audit entry {entry['id']} ({entry.get('operationType', entry.get('operation_type'))}): {json.dumps(restored.get(entry['id']))}")
counted = sum(len(rows(before[p])) if isinstance(rows(before[p]), list) else 1 for p in ("sshKeys", "gitTokens", "repositories", "credentials", "containers", "users", "audit"))
if problems:
    sys.exit("\n".join(problems))
print(f"  {counted} rows read back, every field equal ({len(rows(before['audit']))} audit entries among them)")
EOF
}

# The messages of the control plane's JSON log that contain a text, one per line.
said() {
  docker logs "$plane" 2>&1 | TEXT="$1" python3 -c '
import json, os, sys
for line in sys.stdin:
    try:
        message = json.loads(line).get("fields", {}).get("message", "")
    except ValueError:
        continue
    if os.environ["TEXT"] in message:
        print(message)
'
}

census() { api GET /actuator/encryption "$1"; expect 200 "/actuator/encryption"; }
# census_of <census json> <store> <field>
census_of() { printf '%s' "$1" | STORE="$2" FIELD="$3" json 'next(s[__import__("os").environ["FIELD"]] for s in d["stores"] if s["store"] == __import__("os").environ["STORE"])'; }
unreadable_total() { printf '%s' "$1" | json 'sum(s["unreadable"] for s in d["stores"])'; }

# ---- the drill ---------------------------------------------------------------------------------------------------

docker image inspect "$image" > /dev/null 2>&1 || fail "$image is not present: build it (docker build -f vectispire-rust/Dockerfile …)"
docker rm -f "$plane" "$db_origin" "$db_restored" > /dev/null 2>&1 || true
docker volume rm "$mirror" > /dev/null 2>&1 || true
docker network rm "$network" > /dev/null 2>&1 || true
docker network create "$network" > /dev/null
docker volume create "$mirror" > /dev/null
echo "restore-drill.sh: $image on $db_image, as $prefix-*"

log "1. an installation, its data written through the API, under two keys"
start_db "$db_origin"
start_plane "$db_origin" "$key_before_rotation" ""
# The bootstrap account is a superuser, made to change its password and enrol a second factor; it creates the
# administrator the drill works as, which must do the same. **Every administrative account holds a TOTP secret, sealed.**
enrol admin "$VECTISPIRE_BOOTSTRAP_PASSWORD" Restore-drill-super-2
api POST /api/v1/users "$token" '{"username":"drill-admin","password":"Restore-drill-admin-1","role":"ADMIN"}' > /dev/null
expect 201 "the administrator's creation"
enrol drill-admin Restore-drill-admin-1 Restore-drill-admin-2
admin_password="$password"
admin="$token"
ssh_key="$(api POST /api/v1/ssh-keys "$admin" '{"name":"drill deploy key","privateKey":"-----BEGIN OPENSSH PRIVATE KEY-----\nZHJpbGwtb25seS1ub3QtYS1rZXk=\n-----END OPENSSH PRIVATE KEY-----","publicKey":"ssh-ed25519 AAAA drill"}' | json 'd["id"]')"
expect 201 "the SSH key's creation"
# The rotation an installation goes through: the new key current, the old one beside it — the SSH key and the TOTP
# secrets stay sealed under the old one, and a backup of today needs both.
start_plane "$db_origin" "$key" "$key_before_rotation"
sign_in_with_code drill-admin "$admin_password" || fail "no sign-in after the rotation: $(cat "$work/second-factor.json")"
admin="$token"
api POST /api/v1/git-tokens "$admin" '{"name":"drill forge","host":"github.com","username":"drill","token":"drill-token-not-a-secret"}' > /dev/null
expect 201 "the HTTPS token's creation"
api POST /api/v1/repositories "$admin" "{\"url\":\"git@github.com:drill/app.git\",\"sshKeyId\":\"$ssh_key\"}" > /dev/null
expect 201 "the repository's creation"
api POST /api/v1/containers "$admin" '{"imageName":"library/alpine","tag":"3.22","scanManualOnly":true}' > /dev/null
expect 201 "the image's registration"
encryption="$(census "$admin")"
[ "$(census_of "$encryption" "SSH deploy keys" previousKey)" = 1 ] || fail "the SSH key is not under the previous key: $encryption"
[ "$(census_of "$encryption" "HTTPS clone tokens" current)" = 1 ] || fail "the HTTPS token is not under the current key: $encryption"
[ "$(unreadable_total "$encryption")" = 0 ] || fail "a value is unreadable before any backup: $encryption"
verified="$(api GET /api/v1/audit-log/verify "$admin")"
expect 200 "the audit verification"
printf '%s' "$verified" | json 'd["intact"] and d["mirrored"]' | grep -qx True || fail "the chain is not intact and mirrored before the backup: $verified"
snapshot "$admin" "$work/before.json"
sealed_columns "$db_origin" > "$work/sealed-before.txt"
for sealed in ssh git user; do
  grep -q "^$sealed .*v2:" "$work/sealed-before.txt" || fail "no sealed $sealed value was written: the drill would check nothing"
done
echo "  two administrators with a second factor, an SSH key (previous key), an HTTPS token (current key), a repository, an image"
echo "  audit: $verified"

log "2. the backup: the dump of the running database; the keys kept apart"
dump "$db_origin" > "$work/vectispire.dump"
[ -s "$work/vectispire.dump" ] || fail "the dump is empty"
echo "  $(wc -c < "$work/vectispire.dump" | tr -d ' ') bytes"

log "3. audited actions after the dump — what the restore will lose"
lost=3
for _ in $(seq "$lost"); do
  api POST /api/v1/auth/login "" '{"username":"drill-admin","password":"deliberately-wrong-for-the-drill"}' > /dev/null
  expect 401 "a wrong password"
done
echo "  $lost failed sign-ins, in the table and the mirror"

log "4. restored into an empty database; started first with the wrong key: said, nothing opens, nothing erased"
# Before any sign-in that succeeds: a second factor checked under a previous key is re-sealed under the current one,
# so the columns are compared with the backup's while nothing has been able to touch them.
docker rm -f "$plane" > /dev/null
start_db "$db_restored"
load "$db_restored" < "$work/vectispire.dump" || fail "the dump did not load"
sealed_columns "$db_restored" > "$work/sealed-restored.txt"
cmp -s "$work/sealed-before.txt" "$work/sealed-restored.txt" || fail "the restored sealed columns differ from the backup's"
start_plane "$db_restored" "$key_wrong" ""
said 'cannot be decrypted by any configured key' > "$work/said"
sed 's/^/  log: /' "$work/said" | cut -c1-120
for store in 'SSH deploy keys' 'HTTPS clone tokens' 'TOTP secrets' 'TOTP backup codes'; do
  grep -q "^$store: " "$work/said" || fail "the start did not say $store are unreadable"
done
code="$(check)"
[ "$code" = 3 ] || fail "reseal-secrets --check exited $code, not 3: $(cat "$work/check")"
for account in drill-admin admin; do
  password_of="$admin_password"; [ "$account" = admin ] && password_of=Restore-drill-super-2
  if sign_in_with_code "$account" "$password_of"; then fail "$account signed in with its code under the wrong key"; fi
done
echo "  reseal-secrets --check exits 3; no administrator can sign in, the code is refused: $(status) $(cut -c1-140 < "$work/second-factor.json")"
sealed_columns "$db_restored" > "$work/sealed-wrong.txt"
cmp -s "$work/sealed-before.txt" "$work/sealed-wrong.txt" \
  || fail "a sealed column changed under the wrong key: $(diff "$work/sealed-before.txt" "$work/sealed-wrong.txt" | cut -c1-200)"
echo "  every sealed column byte for byte what the backup held"

log "5. without the previous key: what is still under it is unreadable, and said; the rest opens"
start_plane "$db_restored" "$key" ""
said 'cannot be decrypted by any configured key' > "$work/said"
sed 's/^/  log: /' "$work/said" | cut -c1-120
grep -q '^SSH deploy keys: 1 value(s) cannot be decrypted' "$work/said" || fail "the start did not say the SSH key is unreadable"
grep -q '^HTTPS clone tokens: ' "$work/said" && fail "the HTTPS token, under the current key, is said unreadable"
code="$(check)"
[ "$code" = 3 ] || fail "reseal-secrets --check exited $code, not 3 (values no key opens): $(cat "$work/check")"
sign_in_with_code drill-admin "$admin_password" \
  || fail "the administrator, whose second factor is under the current key, did not sign in: $(cat "$work/second-factor.json")"
admin="$token"
encryption="$(census "$admin")"
[ "$(census_of "$encryption" "SSH deploy keys" unreadable)/$(census_of "$encryption" "HTTPS clone tokens" current)" = 1/1 ] \
  || fail "the census does not count the SSH key unreadable and the token current: $encryption"
snapshot "$admin" "$work/no-previous.json"
compare "$work/before.json" "$work/no-previous.json" unreadable
sealed_columns "$db_restored" > "$work/sealed-no-previous.txt"
cmp -s "$work/sealed-before.txt" "$work/sealed-no-previous.txt" \
  || fail "a sealed column changed without the previous key: $(diff "$work/sealed-before.txt" "$work/sealed-no-previous.txt" | cut -c1-200)"
echo "  the SSH key unreadable — in the log, reseal-secrets --check (exit 3), the census and its row; the token and the administrator's second factor open; nothing rewritten"

log "6. with both keys, the live mirror kept: everything read back, the chain verified, what the restore lost counted"
start_plane "$db_restored" "$key" "$key_before_rotation"
said 'cannot be decrypted by any configured key' > "$work/said"
[ ! -s "$work/said" ] || fail "the start still names unreadable values: $(cat "$work/said")"
sign_in_with_code drill-admin "$admin_password" || fail "the second factor did not open with the right keys: $(cat "$work/second-factor.json")"
admin="$token"
sign_in_with_code admin Restore-drill-super-2 || fail "the superuser's second factor, under the previous key, did not open: $(cat "$work/second-factor.json")"
echo "  both administrators signed in with their TOTP codes: their sealed secrets opened, one under each key"
snapshot "$admin" "$work/restored.json"
compare "$work/before.json" "$work/restored.json"
encryption="$(census "$admin")"
[ "$(unreadable_total "$encryption")" = 0 ] || fail "a value is unreadable with the right keys: $encryption"
code="$(check)"
[ "$code" = 1 ] || fail "reseal-secrets --check exited $code, not 1 (values under the previous key): $(cat "$work/check")"
echo "  nothing unreadable; reseal-secrets --check exits 1: values still under the previous key, which the restore needed"
verified="$(api GET /api/v1/audit-log/verify "$admin")"
expect 200 "the audit verification"
echo "  $verified"
[ -z "$(printf '%s' "$verified" | json 'd["broken"] or ""')" ] || fail "the chain is broken after the restore"
missing="$(printf '%s' "$verified" | json 'd["missingFromTable"]')"
# Exactly those: the restored instance writes its own entries to both.
[ "$missing" = "$lost" ] || fail "the mirror counts $missing entries missing from the table; $lost were written after the dump"
[ "$(printf '%s' "$verified" | json 'd["intact"]')" = False ] || fail "intact:true over entries the restore lost"
echo "  the chain holds; the live mirror counts $missing entries the restored table lacks — the $lost written after the dump: intact:false, correctly"

log "7. without any key: the start is refused, naming ENCRYPTION_KEY"
docker rm -f "$plane" > /dev/null
refused=0
docker run --name "$plane" --network "$network" \
  -e VECTISPIRE_DB_URL="jdbc:$([ "$engine" = mysql ] && echo "mysql://$db_restored:3306" || echo "postgresql://$db_restored:5432")/vectispire" \
  -e VECTISPIRE_DB_USER=vectispire -e VECTISPIRE_DB_PASSWORD "$image" > "$work/keyless.log" 2>&1 || refused=$?
[ "$refused" -ne 0 ] || fail "the control plane started without ENCRYPTION_KEY"
grep -q ENCRYPTION_KEY "$work/keyless.log" || fail "the refusal does not name ENCRYPTION_KEY: $(tail -3 "$work/keyless.log")"
echo "  exit $refused: $(grep -m1 ENCRYPTION_KEY "$work/keyless.log" | cut -c1-200)"

log "the drill passed on $engine"
