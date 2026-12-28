#!/usr/bin/env bash
# The load test's environment: its own MySQL in a container, the release server on the host.
#
#   vectispire-rust/load/env.sh up       # MySQL 9.4 (or LOAD_ENGINE=mysql84), empty
#   vectispire-rust/load/env.sh app      # the server from target/release, migrated, the bootstrap account
#   vectispire-rust/load/env.sh seed     # 100,000 issues by SQL (seed.py), then 50 agents through the API
#   vectispire-rust/load/env.sh stop     # the server only
#   vectispire-rust/load/env.sh down     # server, container and state removed
#
# **Nothing here touches what is not the harness's.** The container is `vectispire-rust-test-charge-<engine>`,
# labelled `com.asmolabs.vectispire.rust-load`; `up` refuses a container of that name it did not label, and
# `stop` and `down` stop the PID `app` recorded — never a process found by its name. The suites' shared
# servers (`vectispire-rust-test-mysql`, …) are never used: a seeded backlog of 100,000 rows in them would
# change what every other run measures.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
RUST="$(cd "$HERE/.." && pwd)"
STATE="${LOAD_STATE_DIR:-$HERE/.state}"
ENGINE="${LOAD_ENGINE:-mysql94}"
NAME="vectispire-rust-test-charge-$ENGINE"
LABEL="com.asmolabs.vectispire.rust-load=$ENGINE"
DB_PORT="${LOAD_DB_PORT:-3391}"
APP_PORT="${LOAD_APP_PORT:-3291}"
POOL="${LOAD_POOL_SIZE:-}"
MAX_IN_FLIGHT="${LOAD_MAX_IN_FLIGHT:-}"
# The images the suites pin (scripts/test-databases.sh): the numbers are only comparable on the same server.
case "$ENGINE" in
  mysql94) IMAGE="mysql:9.4.0@sha256:135bc87cce147c3d28cecb9ad270b814cb52805af7ddeea83bfcaf157d05a6b2" ;;
  mysql84) IMAGE="mysql:8.4.13@sha256:a0225d1ea6631c8bc2385dc4c2faba17bbf1834ecf369e1659a9a382bd8d5dd7" ;;
  *) echo "LOAD_ENGINE: mysql94 or mysql84" >&2; exit 2 ;;
esac
mkdir -p "$STATE"

secret() { [ -f "$STATE/$1" ] || openssl rand -hex 16 > "$STATE/$1"; cat "$STATE/$1"; }
ours() { [ "$(docker inspect -f '{{index .Config.Labels "com.asmolabs.vectispire.rust-load"}}' "$NAME" 2>/dev/null)" = "$ENGINE" ]; }
sql() { docker exec -i "$NAME" mysql -uroot -p"$(cat "$STATE/db_root_password")" "$@" 2>/dev/null; }

up() {
  if docker inspect "$NAME" >/dev/null 2>&1; then
    ours || { echo "$NAME exists and is not the harness's: refusing to touch it" >&2; exit 1; }
    docker start "$NAME" >/dev/null
  else
    # The slow log at 200 ms and performance_schema's digests are what the report is drawn from; the buffer
    # pool holds the whole dataset (≈ 400 MB), as a production server sized for it would.
    docker run -d --name "$NAME" --label "$LABEL" -p "127.0.0.1:$DB_PORT:3306" \
      -e MYSQL_ROOT_PASSWORD="$(secret db_root_password)" -e MYSQL_DATABASE=vectispire \
      "$IMAGE" --innodb-buffer-pool-size=1G --max-connections=300 \
      --slow-query-log=1 --slow-query-log-file=/var/lib/mysql/slow.log --long-query-time=0.2 >/dev/null
  fi
  for _ in $(seq 1 90); do
    sql -e 'select 1' vectispire >/dev/null && { echo "$NAME ready on 127.0.0.1:$DB_PORT"; return; }
    sleep 2
  done
  echo "$NAME did not come up" >&2; exit 1
}

app() {
  [ -x "$RUST/target/release/vectispire" ] || { echo "build first: cargo build --release -p vectispire-server" >&2; exit 1; }
  if [ -f "$STATE/app.pid" ] && kill -0 "$(cat "$STATE/app.pid")" 2>/dev/null; then echo "already running"; return; fi
  [ -f "$STATE/encryption_key" ] || openssl rand -base64 32 > "$STATE/encryption_key"
  # The bootstrap password must pass the password policy; the scrape token reads the pool from /actuator/prometheus.
  [ -f "$STATE/bootstrap_password" ] || echo "Load-$(openssl rand -hex 12)-Aa1!" > "$STATE/bootstrap_password"
  secret scrape_token >/dev/null
  env VECTISPIRE_PORT="$APP_PORT" \
  VECTISPIRE_DB_URL="jdbc:mysql://127.0.0.1:$DB_PORT/vectispire" VECTISPIRE_DB_USER=root \
  VECTISPIRE_DB_PASSWORD="$(cat "$STATE/db_root_password")" \
  ENCRYPTION_KEY="$(cat "$STATE/encryption_key")" \
  VECTISPIRE_PUBLIC_URL="http://127.0.0.1:$APP_PORT" \
  VECTISPIRE_BOOTSTRAP_USERNAME=admin VECTISPIRE_BOOTSTRAP_PASSWORD="$(cat "$STATE/bootstrap_password")" \
  VECTISPIRE_METRICS_SCRAPE_TOKEN="$(cat "$STATE/scrape_token")" \
  VECTISPIRE_EMBEDDED_WORKER=false \
  ${POOL:+VECTISPIRE_DB_POOL_SIZE="$POOL"} ${MAX_IN_FLIGHT:+VECTISPIRE_MAX_CONCURRENT_REQUESTS="$MAX_IN_FLIGHT"} \
  RUST_LOG="${RUST_LOG:-warn}" \
    nohup "$RUST/target/release/vectispire" >> "$STATE/app.log" 2>&1 &
  echo $! > "$STATE/app.pid"
  for _ in $(seq 1 120); do
    curl -sf "http://127.0.0.1:$APP_PORT/actuator/health" >/dev/null && { echo "server up on :$APP_PORT (pid $(cat "$STATE/app.pid"))"; return; }
    kill -0 "$(cat "$STATE/app.pid")" 2>/dev/null || { tail -30 "$STATE/app.log" >&2; exit 1; }
    sleep 1
  done
  echo "the server did not answer its health probe" >&2; tail -30 "$STATE/app.log" >&2; exit 1
}

stop() {
  if [ -f "$STATE/app.pid" ]; then
    kill "$(cat "$STATE/app.pid")" 2>/dev/null || true
    rm -f "$STATE/app.pid"
  fi
}

seed() {
  # The rows by SQL — minutes through the API become seconds — then what only the API can make: the
  # agents' keys are Argon2 hashes the server derives, so they are declared through it.
  # shellcheck disable=SC2086 # SEED_ARGS is a list of flags
  python3 "$HERE/seed.py" ${SEED_ARGS:-} | sql vectispire
  sql vectispire -e "analyze table t_issue, t_finding, t_scan, t_issue_triage_event, t_repository, t_container" >/dev/null
  python3 "$HERE/prepare.py" --base "http://127.0.0.1:$APP_PORT" --state "$STATE" --agents "${AGENTS:-50}"
}

down() {
  stop
  if docker inspect "$NAME" >/dev/null 2>&1; then
    ours || { echo "$NAME is not the harness's: left alone" >&2; exit 1; }
    docker rm -f -v "$NAME" >/dev/null
  fi
  rm -rf "$STATE"
  echo "removed"
}

case "${1:-}" in
  up|app|stop|seed|down) "$1" ;;
  sql) shift; sql vectispire "$@" ;;
  *) echo "usage: $0 up|app|seed|stop|down|sql" >&2; exit 2 ;;
esac
