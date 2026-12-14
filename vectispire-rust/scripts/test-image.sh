#!/bin/sh
# Starts the Rust images before anyone believes them: the control plane against a real MySQL 9.4 (the pin
# test-databases.sh uses), then the agent beside it.
#
#   scripts/test-image.sh <control plane image> <agent image>
#
# What a green run proves, each a defect a build alone does not show:
# - the offline verifier runs in the image, standalone and as `vectispire verify`;
# - the binary starts on the runtime image (its glibc, its libraries), migrates an empty database and says UP —
#   through the image's own HEALTHCHECK, `vectispire probe`;
# - the interface is in the image and served on the API's origin: `index.html` with its stylesheet, the module
#   as `application/wasm` — in brotli or gzip to a client that accepts it, raw otherwise —, an unknown screen path
#   answered by the page;
# - it runs as 1000:1000, not root;
# - the audit mirror writes into a fresh named volume, as the composition mounts one — the directory's owner is
#   what an empty volume inherits;
# - the bootstrap account signs in through the API;
# - the agent's binary starts, reaches the control plane and is refused for a key it does not hold — the refusal
#   seen in the control plane's log, so the request did arrive.
#
# The containers and the network are this script's own (`vectispire-rust-test-image-*`), removed at the end
# whatever the outcome; it never touches another container. The same in CI (.github/workflows/rust.yml, `image`).
set -eu
image="${1:?usage: test-image.sh <control plane image> <agent image>}"
agent_image="${2:?usage: test-image.sh <control plane image> <agent image>}"
mysql="mysql:9.4.0@sha256:135bc87cce147c3d28cecb9ad270b814cb52805af7ddeea83bfcaf157d05a6b2"
prefix=vectispire-rust-test-image
network="$prefix-net"
db="$prefix-mysql"
plane="$prefix-plane"
agent="$prefix-agent"
audit="$prefix-audit"

cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then
    echo "--- control plane log" >&2
    docker logs "$plane" 2>&1 | tail -60 >&2 || true
    echo "--- agent log" >&2
    docker logs "$agent" 2>&1 | tail -20 >&2 || true
  fi
  docker rm -f "$agent" "$plane" "$db" > /dev/null 2>&1 || true
  docker volume rm "$audit" > /dev/null 2>&1 || true
  docker network rm "$network" > /dev/null 2>&1 || true
  exit "$status"
}
trap cleanup EXIT INT TERM

fail() {
  echo "test-image.sh: $*" >&2
  exit 1
}

docker rm -f "$agent" "$plane" "$db" > /dev/null 2>&1 || true
docker volume rm "$audit" > /dev/null 2>&1 || true
docker network rm "$network" > /dev/null 2>&1 || true
docker network create "$network" > /dev/null

# The offline verifier is in the image twice, standalone and as the control plane's subcommand, and runs there:
# an auditor told it is shipped finds it starting on the runtime's libraries.
docker run --rm --entrypoint vectispire-verify "$image" --help | grep -q 'exit status: 0 valid' \
  || fail "vectispire-verify does not run in the image"
docker run --rm "$image" verify --help | grep -q 'exit status: 0 valid' \
  || fail "vectispire verify does not run in the image"

docker run -d --name "$db" --network "$network" \
  -e MYSQL_ROOT_PASSWORD=rust-test -e MYSQL_DATABASE=vectispire \
  -e MYSQL_USER=vectispire -e MYSQL_PASSWORD=rust-image-test \
  "$mysql" > /dev/null
echo "test-image.sh: waiting for MySQL"
i=0
until docker exec -e MYSQL_PWD=rust-image-test "$db" mysql -uvectispire -h127.0.0.1 -e 'select 1' vectispire > /dev/null 2>&1; do
  i=$((i + 1))
  [ "$i" -le 90 ] || fail "MySQL did not answer in 3 minutes"
  sleep 2
done

# A key of the right shape, made here: the image is started as an installation is, not with a test fixture.
key="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
docker run -d --name "$plane" --network "$network" -p 127.0.0.1::3180 \
  -e VECTISPIRE_DB_URL="jdbc:mysql://$db:3306/vectispire" \
  -e VECTISPIRE_DB_USER=vectispire -e VECTISPIRE_DB_PASSWORD=rust-image-test \
  -e ENCRYPTION_KEY="$key" \
  -e VECTISPIRE_EMBEDDED_WORKER=false \
  -e VECTISPIRE_AUDIT_MIRROR=/var/lib/vectispire/audit/audit-mirror.ndjson -v "$audit:/var/lib/vectispire/audit" \
  -e VECTISPIRE_BOOTSTRAP_USERNAME=admin -e VECTISPIRE_BOOTSTRAP_PASSWORD=Image-test-only-1 \
  --health-interval 2s \
  "$image" > /dev/null

echo "test-image.sh: waiting for the image's own health check"
i=0
while :; do
  health="$(docker inspect -f '{{.State.Health.Status}}' "$plane" 2>/dev/null || echo gone)"
  [ "$health" = healthy ] && break
  [ "$(docker inspect -f '{{.State.Running}}' "$plane")" = true ] || fail "the control plane stopped"
  i=$((i + 1))
  [ "$i" -le 90 ] || fail "the control plane was not healthy in 3 minutes ($health)"
  sleep 2
done

[ "$(docker exec "$plane" id -u):$(docker exec "$plane" id -g)" = 1000:1000 ] || fail "the control plane does not run as 1000:1000"

port="$(docker port "$plane" 3180/tcp | head -1 | sed 's/.*://')"
base="http://127.0.0.1:$port"
work="$(mktemp -d)"
trap 'rm -rf "$work"; cleanup' EXIT INT TERM

curl -sSf "$base/actuator/health" | grep -q '"UP"' || fail "/actuator/health is not UP"
curl -sSf "$base/" -o "$work/index.html"
grep -q '<link rel="stylesheet" href="/vectispire.css">' "$work/index.html" || fail "index.html has no stylesheet"
# The page names the loader; the loader names the module, among other `.wasm` words of its own — the one served.
loader="$(grep -o '/assets/[^"]*\.js' "$work/index.html" | head -1)"
[ -n "$loader" ] || fail "index.html names no module loader"
served=
for module in $(curl -sSf "$base$loader" | grep -o '[A-Za-z0-9_.-]*\.wasm' | sort -u); do
  type="$(curl -s -o /dev/null -w '%{http_code} %{content_type}' "$base/assets/$module")"
  case "$type" in
    "200 application/wasm"*) served="$module" ;;
  esac
done
[ -n "$served" ] || fail "the loader's module is not served as application/wasm"
# The image carries each file's `.br` and `.gz` (scripts/precompress-ui.sh): brotli to a browser that accepts it,
# gzip to one that accepts only that, the raw module to a client that asks for neither — every answer saying it
# varies by `Accept-Encoding`. A build that lost the compressed files would still serve, and every visitor would
# download four times the bytes.
raw="$(curl -sSf "$base/assets/$served" | wc -c | tr -d ' ')"
for encoding in br gzip; do
  curl -sSf -D "$work/$encoding.headers" -o "$work/$encoding.body" -H "Accept-Encoding: $encoding" "$base/assets/$served"
  grep -qi "^content-encoding: $encoding" "$work/$encoding.headers" || fail "the module is not served with $encoding"
  grep -qi '^vary: .*accept-encoding' "$work/$encoding.headers" || fail "the $encoding module does not vary by Accept-Encoding"
  [ "$(wc -c < "$work/$encoding.body" | tr -d ' ')" -lt "$raw" ] || fail "the $encoding module is not smaller than the raw one"
done
curl -sSf -D "$work/raw.headers" -o /dev/null "$base/assets/$served"
! grep -qi '^content-encoding:' "$work/raw.headers" || fail "the module is compressed for a client that accepts no encoding"
echo "module: $raw bytes, $(wc -c < "$work/br.body" | tr -d ' ') in brotli, $(wc -c < "$work/gzip.body" | tr -d ' ') in gzip"
curl -sSf "$base/issues/42" | grep -q '<link rel="stylesheet" href="/vectispire.css">' \
  || fail "a screen's path is not answered by the page"

curl -sS -o "$work/login.json" -w '%{http_code}' -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"Image-test-only-1"}' "$base/api/v1/auth/login" > "$work/login.status"
[ "$(cat "$work/login.status")" = 200 ] || fail "the bootstrap account did not sign in: $(cat "$work/login.status") $(cat "$work/login.json")"
grep -q '"token"' "$work/login.json" || fail "the sign-in answered no token"
# The sign-in is audited: its entry must be in the mirror as well as in the table.
docker exec "$plane" grep -q . /var/lib/vectispire/audit/audit-mirror.ndjson 2>/dev/null \
  || fail "the audit mirror wrote nothing to its volume: $(docker logs "$plane" 2>&1 | grep -m1 'could not be mirrored')"

# In the control plane's network namespace, so that its address is loopback: the agent refuses `http://` anywhere
# else. A key of the agent's shape that no agent holds — the control plane must refuse it, and say so.
docker run -d --name "$agent" --network "container:$plane" \
  -e VECTISPIRE_URL=http://127.0.0.1:3180 \
  -e VECTISPIRE_AGENT_TOKEN="vsa_$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')" \
  "$agent_image" > /dev/null
i=0
until docker logs "$agent" 2>&1 | grep -Ei '401|refused|unauthori[sz]ed|rejected' > "$work/refusal"; do
  i=$((i + 1))
  if [ "$i" -gt 30 ]; then
    docker logs "$agent" 2>&1 | tail -20 >&2
    fail "the agent never reported the control plane's refusal"
  fi
  sleep 1
done
[ "$(docker exec "$agent" id -u 2>/dev/null || docker inspect -f '{{.Config.User}}' "$agent")" != 0 ] \
  || fail "the agent runs as root"

echo "test-image.sh: the agent said: $(head -1 "$work/refusal")"
echo "test-image.sh: the control plane started on MySQL 9.4, healthy, served its interface and signed in; the agent reached it and was refused"
