#!/usr/bin/env bash
# Runs the scenario once and keeps what the server and the database did under it.
#
#   DURATION=3m vectispire-rust/load/run.sh [label]
#
# Under load/results/<date>-<label>/: k6's per-route table (summary.txt) and its full summary (summary.json),
# the statements MySQL spent its time on (digests.txt, performance_schema, reset before the run), the pool
# and in-flight figures the server exposed before and after (metrics-*.txt, `/actuator/prometheus`), and the
# slow log (>200 ms). Knobs: VUS, READERS, EXPORT_VUS, AGENTS, THINK — see scenario.js.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
STATE="${LOAD_STATE_DIR:-$HERE/.state}"
ENGINE="${LOAD_ENGINE:-mysql94}"
DB="vectispire-rust-test-charge-$ENGINE"
APP_PORT="${LOAD_APP_PORT:-3291}"
LABEL="${1:-run}"
OUT="$HERE/results/$(date +%Y-%m-%d-%H%M)-$LABEL"
# k6 1.3.0 by its index digest — the one load/run.sh (the Java harness) pins: one load generator for both.
K6_IMAGE="grafana/k6:1.3.0@sha256:3ddc8b1a33a2c3d8edc6e99b6a762ae36cba08788463458f5e6a7703e14eb77d"
K6_NAME="vectispire-rust-test-charge-k6"
mkdir -p "$OUT"
[ -f "$STATE/prepared.json" ] || { echo "no $STATE/prepared.json: run env.sh seed first" >&2; exit 1; }

python3 "$HERE/prepare.py" --base "http://127.0.0.1:$APP_PORT" --state "$STATE" --refresh

sql() { docker exec -i "$DB" mysql -uroot -p"$(cat "$STATE/db_root_password")" vectispire -e "$1" 2>/dev/null; }
metrics() {
  curl -sf -H "Authorization: Bearer $(cat "$STATE/scrape_token")" "http://127.0.0.1:$APP_PORT/actuator/prometheus" \
    | grep -E '^(vectispire_db_pool|vectispire_http_max_in_flight|vectispire_http_requests_in_flight|vectispire_http_requests_shed_total|vectispire_http_(max_)?sign_ins_in_flight|vectispire_agent_poll|vectispire_http_requests_total.*status="503")' || true
}

{
  echo "date: $(date -u +%FT%TZ)"
  echo "commit: $(git -C "$HERE" rev-parse --short HEAD)"
  echo "host: $(uname -sm), $(sysctl -n machdep.cpu.brand_string 2>/dev/null || grep -m1 'model name' /proc/cpuinfo), $(sysctl -n hw.ncpu 2>/dev/null || nproc) cpus — a shared machine: other sessions' containers ran beside this one"
  echo "docker: $(docker info --format '{{.NCPU}} cpus, {{.MemTotal}} bytes, {{.OperatingSystem}}')"
  echo "mysql: $(sql 'select version()' | tail -1); buffer pool $(sql 'select @@innodb_buffer_pool_size' | tail -1) bytes"
  echo "data: $(sql "select round(sum(data_length+index_length)/1048576) from information_schema.tables where table_schema='vectispire'" | tail -1) MB"
  sql "select 'issues', count(*) from t_issue union all select 'open issues', count(*) from t_issue where state='open'
       union all select 'monorepo issues', count(*) from t_issue where repo_id = 1
       union all select 'findings', count(*) from t_finding union all select 'scans', count(*) from t_scan
       union all select 'triage events', count(*) from t_issue_triage_event
       union all select 'repositories', count(*) from t_repository union all select 'containers', count(*) from t_container
       union all select 'agents', count(*) from t_agent" | tail -n +2
  echo "knobs: VUS=${VUS:-8} READERS=${READERS:-4} EXPORT_VUS=${EXPORT_VUS:-2} AGENTS=${AGENTS:-50} THINK=${THINK:-1} DURATION=${DURATION:-3m}"
} > "$OUT/environment.txt"
cat "$OUT/environment.txt"

metrics > "$OUT/metrics-before.txt"
sql "truncate table performance_schema.events_statements_summary_by_digest"
( while true; do
    docker stats --no-stream --format '{{.Name}} {{.CPUPerc}} {{.MemUsage}}' "$DB" "$K6_NAME" 2>/dev/null | sed "s/^/$(date +%H:%M:%S) /"
    ps -o %cpu=,rss= -p "$(cat "$STATE/app.pid")" 2>/dev/null | sed "s/^/$(date +%H:%M:%S) server cpu%,rss_kb /"
    sleep 3
  done ) > "$OUT/cpu.txt" &
sampler=$!
trap 'kill "$sampler" 2>/dev/null || true; docker rm -f "$K6_NAME" >/dev/null 2>&1 || true' EXIT

docker run --rm --name "$K6_NAME" --label com.asmolabs.vectispire.rust-load=k6 -v "$HERE:/load" \
  -e BASE="http://host.docker.internal:$APP_PORT" -e PREPARED=/load/.state/prepared.json \
  -e SUMMARY_FILE="/load/results/$(basename "$OUT")/summary.json" \
  ${DURATION:+-e DURATION="$DURATION"} ${VUS:+-e VUS="$VUS"} ${READERS:+-e READERS="$READERS"} \
  ${EXPORT_VUS:+-e EXPORT_VUS="$EXPORT_VUS"} ${AGENTS:+-e AGENTS="$AGENTS"} ${THINK:+-e THINK="$THINK"} \
  "$K6_IMAGE" run --quiet /load/scenario.js | tee "$OUT/summary.txt"

metrics > "$OUT/metrics-after.txt"
sql "select round(sum_timer_wait/1e12,2) as total_s, count_star as calls, round(avg_timer_wait/1e9,1) as avg_ms,
            round(max_timer_wait/1e9,1) as max_ms, round(sum_rows_examined/greatest(count_star,1)) as rows_exam_per_call,
            sum_sort_rows, left(regexp_replace(digest_text, '[[:space:]]+', ' '), 300) as statement
     from performance_schema.events_statements_summary_by_digest
     where schema_name='vectispire' order by sum_timer_wait desc limit 30" > "$OUT/digests.txt"
docker exec "$DB" cat /var/lib/mysql/slow.log > "$OUT/slow.log" 2>/dev/null || true
echo "results in $OUT"
