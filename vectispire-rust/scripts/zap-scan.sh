#!/usr/bin/env bash
#
# OWASP ZAP against a running Vectispire 2: passive over the interface and every operation of the contract, active
# over the API, signed in — and one account's session against another's targets.
#
#   vectispire-rust/scripts/zap-scan.sh <control plane image>
#   REPORT_DIR=./zap-report vectispire-rust/scripts/zap-scan.sh vectispire-rust:zap   # keep the reports
#   KEEP=1 vectispire-rust/scripts/zap-scan.sh vectispire-rust:zap                     # leave it up after a failure
#
# **What it is, and what it is not.** An automated dynamic scan, the Java nightly's `zap` (scripts/zap-baseline.sh)
# carried and extended with the active half Java leaves out: injection, cross-site scripting, path traversal, file
# inclusion, template and command injection, XXE, 403 bypass, sent at every operation of the API with a valid
# session. It is **not a penetration test**: it knows nothing of Vectispire's business rules, chains nothing, and
# finds what its rules look for. The independent test by people stays an open item (docs/en/CI_RUST.md, "DAST").
#
# **Where it runs.** On a network of its own made `--internal`: the control plane, a fresh MySQL and ZAP, with no
# way out. An injected URL that the server would fetch goes nowhere, and nothing the scan writes reaches anyone.
# Every container and the network carry the `vectispire-rust-zap-` prefix and are removed at the end; the database
# is destroyed with its container.
#
# **The order.** 1. the control plane on MySQL 9.4, the pin test-databases.sh and test-image.sh use; 2. accounts of
# seven roles signed in as people do (password changed, second factor where the role needs one), two estates each
# granted to one account, issues imported on both (vectispire-rust/zap/provision.py); 3. the cross-account check —
# before the active scan, which rewrites the data it depends on; 4. ZAP (vectispire-rust/zap/scan.py); 5. the
# scanning session asked whether it survived; 6. the verdict (vectispire-rust/zap/gate.py).
#
# **What fails it**: a medium or high alert vectispire-rust/zap/accepted-alerts.txt does not list for that path
# with its reason, a run that saw too little (the gate's floors), an active scan that ran out of budget, a session
# that died during the scan, one account reading — or telling apart from an absent one — another's target.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${1:?usage: zap-scan.sh <control plane image>}"
PREFIX=vectispire-rust-zap

# **By the digest of its multi-architecture index**, as Java's: `stable` is whatever ZAP released last, and a rule
# added overnight would turn the run red with nothing here having changed. Moved by hand, with a run of this script.
ZAP_IMAGE="${ZAP_IMAGE:-ghcr.io/zaproxy/zaproxy:2.17.0@sha256:030d3df57735dacbb83464854758e674dd9ad01d79d12a129a8e58b1fd384238}"
MYSQL_IMAGE="mysql:9.4.0@sha256:135bc87cce147c3d28cecb9ad270b814cb52805af7ddeea83bfcaf157d05a6b2"

NET="$PREFIX-net"
DB="$PREFIX-mysql"
APP="$PREFIX-plane"
RUN="$PREFIX-run"
TARGET="http://$APP:3180"
# Not a secret, and must not look like one: provision.py holds the same, the database is destroyed at the end.
BOOTSTRAP_PASSWORD="Zap-bootstrap-not-a-secret-1"

WORK="$(mktemp -d)"
REPORT_DIR="${REPORT_DIR:-$WORK/report}"
mkdir -p "$REPORT_DIR"
started=$(date +%s)

log()  { printf '\n\033[1m── %s\033[0m\n' "$*"; }
fail() { printf '\n\033[31mzap-scan.sh: %s\033[0m\n' "$*" >&2; exit 1; }

cleanup() {
  local code=$?
  if [ "${KEEP:-}" = 1 ] && [ "$code" != 0 ]; then
    echo "KEEP=1 — leaving $APP and $DB up on $NET"
    return
  fi
  if [ "$code" != 0 ]; then
    echo "═══ $APP, last 60 lines"; docker logs --tail 60 "$APP" 2>&1 || true
  fi
  docker rm -f -v "$RUN" "$APP" "$DB" > /dev/null 2>&1 || true
  docker network rm "$NET" > /dev/null 2>&1 || true
  # ZAP's user owns what it wrote here; a leftover temporary directory is not a verdict (Java's first GitHub run).
  rm -rf "$WORK" 2> /dev/null || true
}
trap cleanup EXIT

# A step inside the ZAP image, on the scan's network, the work directory mounted: provision.py and scan.py need
# nothing else, and the sessions never leave the directory or reach an argument.
in_zap() {
  docker run --rm --name "$RUN" --network "$NET" -v "$WORK:/zap/wrk:rw" -e PYTHONDONTWRITEBYTECODE=1 "$@"
}

log "0. hygiene"
docker image inspect "$IMAGE" > /dev/null 2>&1 || fail "$IMAGE is not present: docker build -f vectispire-rust/Dockerfile -t $IMAGE ."
docker image inspect "$ZAP_IMAGE" > /dev/null 2>&1 || docker pull -q "$ZAP_IMAGE" > /dev/null
docker image inspect "$MYSQL_IMAGE" > /dev/null 2>&1 || docker pull -q "$MYSQL_IMAGE" > /dev/null
docker rm -f -v "$RUN" "$APP" "$DB" > /dev/null 2>&1 || true
docker network rm "$NET" > /dev/null 2>&1 || true
echo "  scanning $IMAGE on $MYSQL_IMAGE with $ZAP_IMAGE"
cp "$ROOT/zap/provision.py" "$ROOT/zap/scan.py" "$WORK/"
cp "$ROOT/contracts/openapi.json" "$WORK/openapi.json"
# ZAP runs as uid 1000 and writes its reports here; the runner's user is another.
chmod 0777 "$WORK"

log "1. the control plane on a fresh MySQL, on a network with no way out"
docker network create --internal "$NET" > /dev/null
docker run -d --name "$DB" --network "$NET" \
  -e MYSQL_ROOT_PASSWORD=zap-scan -e MYSQL_DATABASE=vectispire \
  -e MYSQL_USER=vectispire -e MYSQL_PASSWORD=zap-scan-db \
  "$MYSQL_IMAGE" > /dev/null
i=0
until docker exec -e MYSQL_PWD=zap-scan-db "$DB" mysql -uvectispire -h127.0.0.1 -e 'select 1' vectispire > /dev/null 2>&1; do
  i=$((i + 1)); [ "$i" -le 90 ] || fail "MySQL did not answer in 3 minutes"; sleep 2
done
key="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
# **One setting differs from an installation's defaults**: the sign-in throttle's ceiling. At ten attempts a minute
# the active scan's injections into `/auth/login` are answered 429 after the tenth, and the sign-in — the route a
# stranger attacks first — would be the one ZAP never reached. The throttle itself is held by the Rust suite
# (tests/sessions.rs). The provisioning needs it too: eight accounts signing in two or three times each pass ten
# attempts a minute from one address. The bearer ceiling stays as shipped: the scan never sends a refused session.
docker run -d --name "$APP" --network "$NET" \
  -e VECTISPIRE_DB_URL="jdbc:mysql://$DB:3306/vectispire" \
  -e VECTISPIRE_DB_USER=vectispire -e VECTISPIRE_DB_PASSWORD=zap-scan-db \
  -e ENCRYPTION_KEY="$key" -e VECTISPIRE_EMBEDDED_WORKER=false \
  -e VECTISPIRE_BOOTSTRAP_USERNAME=admin -e VECTISPIRE_BOOTSTRAP_PASSWORD="$BOOTSTRAP_PASSWORD" \
  -e VECTISPIRE_SECURITY_LOGIN_ATTEMPTS_PER_WINDOW=100000 \
  --health-interval 2s \
  "$IMAGE" > /dev/null
i=0
while :; do
  health="$(docker inspect -f '{{.State.Health.Status}}' "$APP" 2> /dev/null || echo gone)"
  [ "$health" = healthy ] && break
  [ "$(docker inspect -f '{{.State.Running}}' "$APP")" = true ] || fail "the control plane stopped"
  i=$((i + 1)); [ "$i" -le 90 ] || fail "the control plane was not healthy in 3 minutes ($health)"
  sleep 2
done
echo "  healthy"

log "2. accounts of seven roles, two estates, signed in"
in_zap "$ZAP_IMAGE" python3 /zap/wrk/provision.py provision "$TARGET" /zap/wrk || fail "provisioning failed"

log "3. one account's session against another's targets"
cross=0
in_zap "$ZAP_IMAGE" python3 /zap/wrk/provision.py cross-account "$TARGET" /zap/wrk || cross=1
cp "$WORK/cross-account.txt" "$REPORT_DIR/" 2> /dev/null || true

log "4. ZAP: passive, then active, as the operator (ADMIN, second factor)"
# The session reaches the container by name from this environment, as Java's does — never on the command line.
ZAP_SESSION="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["sessions"]["operator"])' "$WORK/sessions.json")" \
  in_zap -e ZAP_SESSION -e ZAP_ACTIVE_MINUTES -e ZAP_RULE_MINUTES "$ZAP_IMAGE" python3 /zap/wrk/scan.py "$TARGET" /zap/wrk \
  || echo "::warning::scan.py exited non-zero: the gate decides on what it left"
for f in report.html report.json alerts.json seen.json; do cp "$WORK/$f" "$REPORT_DIR/" 2> /dev/null || true; done

log "5. did the session survive the scan"
alive=0
in_zap "$ZAP_IMAGE" python3 /zap/wrk/provision.py alive "$TARGET" /zap/wrk operator || alive=1

log "6. the verdict"
[ -s "$WORK/alerts.json" ] || fail "ZAP wrote no alerts file: the scan did not complete"
verdict=0
python3 "$ROOT/zap/gate.py" "$WORK/alerts.json" "$WORK/seen.json" "$ROOT/zap/accepted-alerts.txt" || verdict=1
echo "zap-scan.sh: $(( ($(date +%s) - started) / 60 )) min in all"
[ "$cross" = 0 ] || fail "the cross-account check failed (above)"
[ "$alive" = 0 ] || fail "the scanning session did not survive the scan"
[ "$verdict" = 0 ] || fail "the gate refused the run (above)"
echo "zap-scan.sh: no new medium or high alert; no account read another's target"
