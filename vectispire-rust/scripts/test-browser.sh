#!/bin/sh
# The interface in a real browser: axe-core on the main screens and the keyboard's paths (e2e/), against the
# browser build served by the control plane on MySQL 9.4 — the page an installation serves, not a development
# server.
#
#   scripts/test-browser.sh <browser build directory> <control plane binary>
#   (rust.yml's `browser` job: target/dx/vectispire-ui/release/web/public and target/debug/vectispire)
#
# What it does, in order:
# - starts MySQL 9.4 (the pin test-databases.sh and test-image.sh use) in a container of its own;
# - starts the control plane on this machine with VECTISPIRE_UI_DIR, and waits for `/actuator/health`;
# - names the installation `CloudSecElection`, a name whose case the header must keep;
# - seeds what the screens need to show more than an empty state — a repository and two open issues, two projects
#   and an account to grant them to, a completed scan and two verdicts of the gate, and a report plugin approved
#   and switched on for one project — straight into the database: an issue only exists after a scan or an import,
#   and both need scanners or an antivirus that have nothing to do with what is examined here, and a plugin's
#   approval needs two governors;
# - runs the Playwright suite in Playwright's own image, by digest (the browsers inside it are the ones its
#   version was built for), on the host's network so that `localhost` is the control plane.
#
# The containers are this script's own, `$VECTISPIRE_BROWSER_TEST_PREFIX-*` (`vectispire-rust-test-browser` by
# default), removed at the end whatever the outcome; it never touches another. The control plane is stopped by its
# process id. It fails without Docker; it never skips.
set -eu
ui="${1:?usage: test-browser.sh <browser build directory> <control plane binary>}"
server="${2:?usage: test-browser.sh <browser build directory> <control plane binary>}"
here="$(cd "$(dirname "$0")/.." && pwd)"
ui="$(cd "$ui" && pwd)"
case "$server" in /*) ;; *) server="$PWD/$server" ;; esac
[ -f "$ui/index.html" ] || { echo "test-browser.sh: $ui has no index.html" >&2; exit 2; }
[ -x "$server" ] || { echo "test-browser.sh: $server is not an executable" >&2; exit 2; }

mysql="mysql:9.4.0@sha256:135bc87cce147c3d28cecb9ad270b814cb52805af7ddeea83bfcaf157d05a6b2"
# **Must match `@playwright/test` in e2e/package-lock.json** (checked below): Playwright refuses a browser it did
# not build. The same image and digest as ci.yml's `e2e` job.
playwright="mcr.microsoft.com/playwright:v1.64.1-noble@sha256:47b510dd9230bf0b9bfc9b20102241e577ea7a99334ab4c3ca19f19770e9b8ea"
prefix="${VECTISPIRE_BROWSER_TEST_PREFIX:-vectispire-rust-test-browser}"
db="$prefix-mysql"
suite="$prefix-playwright"
port="${VECTISPIRE_BROWSER_TEST_PORT:-3197}"
work="$(mktemp -d)"
pid=

cleanup() {
  status=$?
  if [ -n "$pid" ]; then
    kill "$pid" 2> /dev/null || true
    wait "$pid" 2> /dev/null || true
  fi
  if [ "$status" -ne 0 ] && [ -f "$work/server.log" ]; then
    # Its warnings and errors: one INFO line per request answered would bury them.
    echo "--- control plane log (warnings and errors, last 40)" >&2
    grep -v '"level":"INFO"' "$work/server.log" | tail -40 >&2
  fi
  [ -f "$work/server.log" ] && cp "$work/server.log" "$here/e2e/test-results/control-plane.log" 2> /dev/null || true
  docker rm -f "$suite" "$db" > /dev/null 2>&1 || true
  rm -rf "$work"
  exit "$status"
}
trap cleanup EXIT INT TERM

fail() {
  echo "test-browser.sh: $*" >&2
  exit 1
}

want="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["packages"]["node_modules/@playwright/test"]["version"])' \
  "$here/e2e/package-lock.json")"
case "$playwright" in
  *":v$want-noble@"*) ;;
  *) fail "the Playwright image ($playwright) does not match @playwright/test $want in e2e/package-lock.json" ;;
esac

docker rm -f "$suite" "$db" > /dev/null 2>&1 || true
docker run -d --name "$db" -p 127.0.0.1::3306 \
  -e MYSQL_ROOT_PASSWORD=rust-browser-test -e MYSQL_DATABASE=vectispire \
  -e MYSQL_USER=vectispire -e MYSQL_PASSWORD=rust-browser-test \
  "$mysql" > /dev/null
echo "test-browser.sh: waiting for MySQL"
i=0
until docker exec -e MYSQL_PWD=rust-browser-test "$db" mysql -uvectispire -h127.0.0.1 -e 'select 1' vectispire > /dev/null 2>&1; do
  i=$((i + 1))
  [ "$i" -le 90 ] || fail "MySQL did not answer in 3 minutes"
  sleep 2
done
db_port="$(docker port "$db" 3306/tcp | head -1 | sed 's/.*://')"

password="Browser-test-only-$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
VECTISPIRE_PORT="$port" \
VECTISPIRE_DB_URL="jdbc:mysql://127.0.0.1:$db_port/vectispire" \
VECTISPIRE_DB_USER=vectispire VECTISPIRE_DB_PASSWORD=rust-browser-test \
ENCRYPTION_KEY="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')" \
VECTISPIRE_UI_DIR="$ui" \
VECTISPIRE_BRAND_NAME=CloudSecElection \
VECTISPIRE_EMBEDDED_WORKER=true \
VECTISPIRE_BOOTSTRAP_USERNAME=admin VECTISPIRE_BOOTSTRAP_PASSWORD="$password" \
VECTISPIRE_SECURITY_LOGIN_ATTEMPTS_PER_WINDOW=200 \
  "$server" > "$work/server.log" 2>&1 &
pid=$!
echo "test-browser.sh: waiting for the control plane on :$port"
i=0
until curl -sf "http://127.0.0.1:$port/actuator/health" 2> /dev/null | grep -q '"UP"'; do
  kill -0 "$pid" 2> /dev/null || fail "the control plane stopped"
  i=$((i + 1))
  [ "$i" -le 90 ] || fail "the control plane was not healthy in 3 minutes"
  sleep 2
done

# One repository and two open issues on it, one critical and on the KEV list, one high: the backlog, the dashboard's counts and
# the issue's screen then draw their tables, badges and facts rather than their empty states.
raw_payload='{"matches":[{"vulnerability":{"id":"CVE-2026-0001","severity":"Critical","fix":{"versions":["1.0.1"],"state":"fixed"}},"artifact":{"name":"left-pad","version":"1.0.0","purl":"pkg:npm/left-pad@1.0.0"}}],"descriptor":{"name":"grype","version":"0.87.0"}}'
read -r raw_hex raw_sha raw_bytes <<EOF
$(python3 -c 'import gzip, hashlib, sys; b = sys.argv[1].encode(); print(gzip.compress(b).hex(), hashlib.sha256(b).hexdigest(), len(b))' "$raw_payload")
EOF
docker exec -i -e MYSQL_PWD=rust-browser-test "$db" mysql -uvectispire -h127.0.0.1 vectispire <<SQL
INSERT INTO t_repository (url, branch, name) VALUES ('https://git.example.test/shop/checkout.git', 'main', 'checkout');
INSERT INTO t_issue (repo_id, fingerprint, type, identifier, package_name, package_version, purl, source, severity,
                     is_kev, cvss_score, fix_state, fix_versions, description, first_seen_at, last_seen_at)
VALUES (LAST_INSERT_ID(), SHA2('wcag-seed-1', 256), 'vulnerability', 'CVE-2026-0001', 'left-pad', '1.0.0',
        'pkg:npm/left-pad@1.0.0', 'grype', 'Critical', b'1', 9.8, 'fixed', '1.0.1',
        'A seeded issue for the accessibility suite.', NOW(6), NOW(6));
-- A second, high and not exploited: the dashboard's "high" figure opens the list of it alone (backlog-links.spec.ts).
-- Its severity spelt as the backlog writes it, in lower case: the one spelling every write and schema V9 keep, on
-- which the list's filters and the backlog's order (\`severity_rank\`) rely.
INSERT INTO t_issue (repo_id, fingerprint, type, identifier, package_name, package_version, purl, source, severity,
                     is_kev, cvss_score, fix_state, fix_versions, description, first_seen_at, last_seen_at)
SELECT repo_id, SHA2('wcag-seed-2', 256), 'vulnerability', 'CVE-2026-0002', 'right-pad', '2.0.0',
       'pkg:npm/right-pad@2.0.0', 'grype', 'high', b'0', 7.5, 'fixed', '2.0.1',
       'A second seeded issue, of another severity.', NOW(6), NOW(6)
FROM t_issue WHERE identifier = 'CVE-2026-0001';
-- Two projects to grant and an account to grant them to: the users screen's visibility panel offers every
-- project by name, and a case ticks one and saves it (Java 5b085ff99: none could be ticked there).
INSERT INTO t_solution (name, created_at) VALUES ('Payments', NOW(6));
INSERT INTO t_project (solution_id, name, created_at) VALUES (LAST_INSERT_ID(), 'Checkout', NOW(6));
INSERT INTO t_project (solution_id, name, created_at) SELECT solution_id, 'Ledger', NOW(6) FROM t_project WHERE name = 'Checkout';
INSERT INTO t_user (username, role, is_active, created_at, updated_at, must_change_password)
VALUES ('grantee', 'USER', b'1', NOW(6), NOW(6), b'0');
-- A completed scan of the repository with no SBOM, grype raw evidence attached to CVE-2026-0001, and two
-- verdicts of the gate on it: the scan's documents (four, the SBOM said absent, the attestation refused with
-- the server's reason), the issue's raw scanner output card, and the verdict register draw their rows rather
-- than their empty states.
INSERT INTO t_scan (repo_id, branch, status, created_at, attempts, evidence_reported, scanned_commit)
SELECT id, 'main', 'completed', NOW(6), 1, b'1', '0123456789abcdef0123456789abcdef01234567'
FROM t_repository WHERE name = 'checkout';
SET @seeded_scan = LAST_INSERT_ID();
UPDATE t_issue SET first_seen_scan_id = @seeded_scan, last_seen_scan_id = @seeded_scan
WHERE identifier = 'CVE-2026-0001';
INSERT INTO t_finding (scan_id, issue_id, type, severity, identifier, package_name, package_version, purl, source, is_kev, created_at)
SELECT @seeded_scan, id, 'vulnerability', 'critical', identifier, package_name, package_version, purl, source, is_kev, NOW(6)
FROM t_issue WHERE identifier = 'CVE-2026-0001';
INSERT INTO t_scan_evidence (scan_id, tool, image_ref, image_digest, tool_version, started_at, ended_at,
                             exit_code, details, raw, raw_sha256, raw_bytes, raw_absent_reason)
VALUES (@seeded_scan, 'grype', 'anchore/grype:v0.87.0',
        'sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', '0.87.0',
        NOW(6) - INTERVAL 1 MINUTE, NOW(6), 0, '{"databaseGeneration":"v6"}',
        UNHEX('$raw_hex'), '$raw_sha', $raw_bytes, NULL);
INSERT INTO t_gate_verdict (id, repo_id, passed, evaluated, violations, high_count, fail_on_severity,
                            policy_source, policy_version, relaxations_ignored, decided_at, decided_by)
SELECT '6f1c1d6e-0000-4000-8000-000000000001', id, false, 12, 2, 2, 'HIGH', 'global', 4, true,
       NOW(6) - INTERVAL 1 HOUR, 'ci-pipeline' FROM t_repository WHERE name = 'checkout';
INSERT INTO t_gate_verdict (id, repo_id, passed, evaluated, violations, policy_source, decided_at, decided_by)
SELECT '6f1c1d6e-0000-4000-8000-000000000002', id, true, 0, 0, 'built_in', NOW(6), 'ci-pipeline'
FROM t_repository WHERE name = 'checkout';
SQL
issue="$(docker exec -e MYSQL_PWD=rust-browser-test "$db" mysql -uvectispire -h127.0.0.1 -N -e \
  "SELECT id FROM t_issue WHERE identifier = 'CVE-2026-0001'" vectispire)"
[ -n "$issue" ] || fail "the seeded issue is not in the database"
scan="$(docker exec -e MYSQL_PWD=rust-browser-test "$db" mysql -uvectispire -h127.0.0.1 -N -e \
  "SELECT max(id) FROM t_scan" vectispire)"
[ -n "$scan" ] || fail "the seeded scan is not in the database"

# A report plugin approved and switched on for `Checkout`, for the case that requests a report and finds its run
# listed. The executor is the built-in worker's switch, on above: off, a request is refused before any run exists.
# The image is on `.invalid`, a name that never resolves, and the manifest names no signer: whatever the executor
# makes of the run — refused unsigned, or failed at the pull — it never fetches anything. Nothing queues a scan, so
# the worker that comes with the switch has nothing to claim.
docker exec -i -e MYSQL_PWD=rust-browser-test "$db" mysql -uvectispire -h127.0.0.1 vectispire <<'SQL'
INSERT INTO t_report_plugin (id, name, approved_digest, pending_digest, enabled, revision, created_at, created_by,
                             updated_at, updated_by)
VALUES ('acme-report', 'Acme report', '5e1d000000000000000000000000000000000000000000000000000000000001',
        NULL, true, 0, NOW(6), 'governor', NOW(6), 'governor');
INSERT INTO t_report_plugin_manifest (digest, plugin_id, manifest, status, registered_at, registered_by,
                                      registered_by_id, approved_at, approved_by, approved_by_id, approval_four_eyes)
VALUES ('5e1d000000000000000000000000000000000000000000000000000000000001', 'acme-report',
        '{"id":"acme-report","name":"Acme report","image":"registry.invalid/acme/report@sha256:0000000000000000000000000000000000000000000000000000000000000000","export_schema":1,"arguments":["{input}","{output}"],"output":"report.pdf","media_type":"application/pdf","max_output_bytes":1048576,"timeout_seconds":60}',
        'approved', NOW(6), 'governor', 1, NOW(6), 'ciso', 1, true);
INSERT INTO t_report_plugin_activation (plugin_id, project_id, activated_at, activated_by)
SELECT 'acme-report', id, NOW(6), 'ciso' FROM t_project WHERE name = 'Checkout';
SQL
project="$(docker exec -e MYSQL_PWD=rust-browser-test "$db" mysql -uvectispire -h127.0.0.1 -N -e \
  "SELECT id FROM t_project WHERE name = 'Checkout'" vectispire)"
[ -n "$project" ] || fail "the seeded project is not in the database"

mkdir -p "$here/e2e/test-results"
# As the invoking user, so that what the suite writes into e2e/ (node_modules, its reports) is not root's; HOME in
# the container's /tmp for npm's cache. The browsers under /ms-playwright are readable by anyone.
docker run --rm --name "$suite" --network host --ipc host \
  --user "$(id -u):$(id -g)" -e HOME=/tmp -e CI="${CI:-}" \
  -e VECTISPIRE_BASE_URL="http://localhost:$port" \
  -e VECTISPIRE_E2E_USERNAME=admin -e VECTISPIRE_E2E_PASSWORD="$password" \
  -e VECTISPIRE_E2E_ISSUE="$issue" -e VECTISPIRE_E2E_SCAN="$scan" -e VECTISPIRE_E2E_PROJECT="$project" \
  -v "$here/e2e:/work" -w /work \
  "$playwright" sh -c 'npm ci --no-audit --no-fund --ignore-scripts && npx playwright test'
echo "test-browser.sh: axe-core and the keyboard's paths passed on the browser build"
