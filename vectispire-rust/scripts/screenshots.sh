#!/bin/sh
# Regenerates all documentation screenshots (English, French, and dark theme variants for the main screens)
# against the Dioxus 0.7 browser build served by the Rust control plane on MySQL 9.4.
#
#   scripts/screenshots.sh [<browser build directory> <control plane binary>]
#
# Defaults to:
#   target/dx/vectispire-ui/release/web/public
#   target/debug/vectispire
#
# Uses its own Docker container prefix (`vectispire-rust-test-screenshots-*` by default) and port (`3198`
# by default) so it never collides with `scripts/test-browser.sh` (`3197`) or any other test container.
set -eu

here="$(cd "$(dirname "$0")/.." && pwd)"
repo_root="$(cd "$here/.." && pwd)"
ui="${1:-$here/target/dx/vectispire-ui/release/web/public}"
server="${2:-$here/target/debug/vectispire}"
ui="$(cd "$ui" && pwd)"
case "$server" in /*) ;; *) server="$PWD/$server" ;; esac
[ -f "$ui/index.html" ] || { echo "screenshots.sh: $ui has no index.html" >&2; exit 2; }
[ -x "$server" ] || { echo "screenshots.sh: $server is not an executable" >&2; exit 2; }

mysql="mysql:9.4.0@sha256:135bc87cce147c3d28cecb9ad270b814cb52805af7ddeea83bfcaf157d05a6b2"
playwright="mcr.microsoft.com/playwright:v1.64.1-noble@sha256:47b510dd9230bf0b9bfc9b20102241e577ea7a99334ab4c3ca19f19770e9b8ea"
prefix="${VECTISPIRE_SCREENSHOTS_PREFIX:-vectispire-rust-test-screenshots}"
db="$prefix-mysql"
suite="$prefix-playwright"
port="${VECTISPIRE_SCREENSHOTS_PORT:-3198}"
work="$(mktemp -d)"
pid=

cleanup() {
  status=$?
  if [ -n "$pid" ]; then
    kill "$pid" 2> /dev/null || true
    wait "$pid" 2> /dev/null || true
  fi
  if [ "$status" -ne 0 ] && [ -f "$work/server.log" ]; then
    echo "--- control plane log (warnings and errors, last 40)" >&2
    grep -v '"level":"INFO"' "$work/server.log" | tail -40 >&2 || true
  fi
  docker rm -f "$suite" "$db" > /dev/null 2>&1 || true
  rm -rf "$work"
  exit "$status"
}
trap cleanup EXIT INT TERM

# The suite's containers reach the control plane on this machine's loopback. On Linux they share its network. On a
# Mac `--network host` is the network of Docker's virtual machine, where nothing listens on the port (ECONNREFUSED):
# a relay in the container answers on its own loopback instead. The address stays `localhost`, which a browser treats
# as a secure context; `host.docker.internal` in its place would not be one.
if [ "$(uname -s)" = Darwin ]; then
  network="-e RELAY_PORT=$port"
  relay='node -e "
    const net = require(\"net\"), port = process.env.RELAY_PORT;
    net.createServer((near) => {
      const far = net.connect(port, \"host.docker.internal\");
      near.pipe(far).pipe(near);
      near.on(\"error\", () => far.destroy());
      far.on(\"error\", () => near.destroy());
    }).listen(port);
  " & sleep 1; '
else
  network="--network host"
  relay=
fi

fail() {
  echo "screenshots.sh: $*" >&2
  exit 1
}

want="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["packages"]["node_modules/@playwright/test"]["version"])' \
  "$here/e2e/package-lock.json")"
case "$playwright" in
  *":v$want-noble@"*) ;;
  *) fail "the Playwright image ($playwright) does not match @playwright/test $want in e2e/package-lock.json" ;;
esac

start_server() {
  enc_key="$1"
  prev_keys="${2:-}"
  if [ -n "$prev_keys" ]; then
    VECTISPIRE_PORT="$port" \
    VECTISPIRE_DB_URL="jdbc:mysql://127.0.0.1:$db_port/vectispire" \
    VECTISPIRE_DB_USER=vectispire VECTISPIRE_DB_PASSWORD=rust-screenshots-test \
    ENCRYPTION_KEY="$enc_key" \
    VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS="$prev_keys" \
    VECTISPIRE_UI_DIR="$ui" \
    VECTISPIRE_BRAND_NAME=Demo \
    VECTISPIRE_EMBEDDED_WORKER=false \
    VECTISPIRE_BOOTSTRAP_USERNAME=admin VECTISPIRE_BOOTSTRAP_PASSWORD="$password" \
    VECTISPIRE_SECURITY_LOGIN_ATTEMPTS_PER_WINDOW=500 \
      "$server" > "$work/server.log" 2>&1 &
  else
    VECTISPIRE_PORT="$port" \
    VECTISPIRE_DB_URL="jdbc:mysql://127.0.0.1:$db_port/vectispire" \
    VECTISPIRE_DB_USER=vectispire VECTISPIRE_DB_PASSWORD=rust-screenshots-test \
    ENCRYPTION_KEY="$enc_key" \
    VECTISPIRE_UI_DIR="$ui" \
    VECTISPIRE_BRAND_NAME=Demo \
    VECTISPIRE_EMBEDDED_WORKER=false \
    VECTISPIRE_BOOTSTRAP_USERNAME=admin VECTISPIRE_BOOTSTRAP_PASSWORD="$password" \
    VECTISPIRE_SECURITY_LOGIN_ATTEMPTS_PER_WINDOW=500 \
      "$server" > "$work/server.log" 2>&1 &
  fi
  pid=$!
  echo "screenshots.sh: waiting for the control plane on :$port"
  i=0
  until curl -sf "http://127.0.0.1:$port/actuator/health" 2> /dev/null | grep -q '"UP"'; do
    kill -0 "$pid" 2> /dev/null || fail "the control plane stopped"
    i=$((i + 1))
    [ "$i" -le 90 ] || fail "the control plane was not healthy in 3 minutes"
    sleep 2
  done
}

stop_server() {
  if [ -n "$pid" ]; then
    kill "$pid" 2> /dev/null || true
    wait "$pid" 2> /dev/null || true
    pid=
  fi
}

docker rm -f "$suite" "$db" > /dev/null 2>&1 || true
docker run -d --name "$db" -p 127.0.0.1::3306 \
  -e MYSQL_ROOT_PASSWORD=rust-screenshots-test -e MYSQL_DATABASE=vectispire \
  -e MYSQL_USER=vectispire -e MYSQL_PASSWORD=rust-screenshots-test \
  "$mysql" > /dev/null

echo "screenshots.sh: waiting for MySQL"
i=0
until docker exec -e MYSQL_PWD=rust-screenshots-test "$db" mysql -uvectispire -h127.0.0.1 -e 'select 1' vectispire > /dev/null 2>&1; do
  i=$((i + 1))
  [ "$i" -le 90 ] || fail "MySQL did not answer in 3 minutes"
  sleep 2
done
db_port="$(docker port "$db" 3306/tcp | head -1 | sed 's/.*://')"

password="Screenshots-Demo-$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
old_key="$(python3 -c 'import base64, os; print(base64.b64encode(os.urandom(32)).decode())')"
new_key="$(python3 -c 'import base64, os; print(base64.b64encode(os.urandom(32)).decode())')"

mkdir -p "$repo_root/docs-site/assets/screens/en" "$repo_root/docs-site/assets/screens/fr"

# Generate a self-signed internal Root CA PEM in the pinned Playwright container (OpenSSL 3).
docker run --rm --user "$(id -u):$(id -g)" -v "$work:/seed-state" "$playwright" \
  openssl req -x509 -newkey rsa:2048 -nodes -keyout /dev/null -out /seed-state/demo-ca.pem -days 3650 \
  -subj "/CN=Demo Internal Root CA/O=Demo" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" > /dev/null 2>&1

# Phase 1: start under old_key to create a previous-key SSH deploy key, then rotate to new_key.
start_server "$old_key"
docker run --rm --name "$suite" $network \
  --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -e VECTISPIRE_BASE_URL="http://127.0.0.1:$port" \
  -e VECTISPIRE_E2E_USERNAME=admin -e VECTISPIRE_E2E_PASSWORD="$password" \
  -v "$here/e2e:/work" -v "$work:/seed-state" -w /work \
  "$playwright" sh -c "${relay}node screenshots/seed.mjs --phase=pre"
stop_server

# Phase 2: start under new_key + VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS=old_key and seed via API.
start_server "$new_key" "$old_key"
docker run --rm --name "$suite" $network \
  --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -e VECTISPIRE_BASE_URL="http://127.0.0.1:$port" \
  -e VECTISPIRE_DEMO_CA_FILE="/seed-state/demo-ca.pem" \
  -v "$here/e2e:/work" -v "$work:/seed-state" -v "$repo_root/docs-site/assets/asvs:/asvs:ro" -w /work \
  "$playwright" sh -c "${relay}node screenshots/seed.mjs --phase=api"

# Phase 3: generate and execute SQL fixtures for scans, findings, issues, threat intel, forges, plugins, snapshots.
docker run --rm --name "$suite" \
  --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -e VECTISPIRE_BASE_URL="http://127.0.0.1:$port" \
  -e ENCRYPTION_KEY="$new_key" \
  -v "$here/e2e:/work" -v "$work:/seed-state" -v "$here/test-fixtures:/fixtures:ro" -w /work \
  "$playwright" node screenshots/seed.mjs --phase=sql > "$work/seed.sql"

docker exec -i -e MYSQL_PWD=rust-screenshots-test "$db" mysql -uvectispire -h127.0.0.1 vectispire < "$work/seed.sql"
echo "screenshots.sh: demo database seeded"

# Phase 4: run Playwright screenshot capture inside the pinned image.
docker run --rm --name "$suite" $network --ipc host \
  --user "$(id -u):$(id -g)" -e HOME=/tmp -e CI="${CI:-}" \
  -e VECTISPIRE_BASE_URL="http://localhost:$port" \
  -v "$here/e2e:/work" -v "$work:/seed-state" -v "$repo_root/docs-site:/docs-site" -w /work \
  "$playwright" sh -c "${relay}npm ci --no-audit --no-fund --ignore-scripts && npx playwright test --config=screenshots/playwright.config.ts"

# Phase 5: optimize PNGs losslessly (drop unused alpha channel, max zlib compression).
if command -v oxipng >/dev/null 2>&1; then
  echo "screenshots.sh: optimizing PNGs with oxipng"
  oxipng -o 3 -q "$repo_root"/docs-site/assets/screens/en/*.png "$repo_root"/docs-site/assets/screens/fr/*.png
elif command -v ffmpeg >/dev/null 2>&1; then
  echo "screenshots.sh: optimizing PNGs with ffmpeg (rgb24, max compression)"
  for png in "$repo_root"/docs-site/assets/screens/en/*.png "$repo_root"/docs-site/assets/screens/fr/*.png; do
    tmp="${png%.png}.opt.png"
    if ffmpeg -y -loglevel error -i "$png" -pix_fmt rgb24 -compression_level 100 -pred mixed "$tmp"; then
      if [ "$(wc -c < "$tmp")" -lt "$(wc -c < "$png")" ]; then
        mv "$tmp" "$png"
      else
        rm -f "$tmp"
      fi
    else
      rm -f "$tmp"
    fi
  done
fi

en_count="$(find "$repo_root/docs-site/assets/screens/en" -maxdepth 1 -name '*.png' | wc -l | tr -d ' ')"
fr_count="$(find "$repo_root/docs-site/assets/screens/fr" -maxdepth 1 -name '*.png' | wc -l | tr -d ' ')"
echo "screenshots.sh: generated $en_count EN screenshots and $fr_count FR screenshots"
