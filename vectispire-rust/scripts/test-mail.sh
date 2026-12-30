#!/bin/sh
# Runs the live SMTP suite (crates/vectispire-server/tests/mail_live.rs) against a real Mailpit: generates a
# throwaway CA and server certificate (SAN localhost / 127.0.0.1), starts Mailpit from the pinned image with
# STARTTLS required and SMTP auth enabled, waits for its REST API, then runs the suite.
#
#   scripts/test-mail.sh [extra cargo test arguments]
#
# The container is this script's own (`vectispire-rust-test-mailpit`) and is removed cleanly on exit along with
# the temporary certificate directory.
set -eu
here="$(cd "$(dirname "$0")/.." && pwd)"

# Pinned by digest, multi-arch (linux/amd64 and linux/arm64), as every image the pipelines run.
image="axllent/mailpit:v1.35.1@sha256:1f1a10999bb1ff72519f4d2693b1e08d878dd90f3beeb6abb5ecf1889f960721"
name=vectispire-rust-test-mailpit
smtp_port="${VECTISPIRE_TEST_MAIL_SMTP_PORT:-10257}"
api_port="${VECTISPIRE_TEST_MAIL_API_PORT:-8025}"
user="vectispire"
password="mailpit-test-secret"

tmpdir="$(mktemp -d)"
cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  rm -rf "$tmpdir"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Generate a throwaway CA + leaf certificate for 127.0.0.1 / localhost (valid 2 days).
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$tmpdir/ca.key" -out "$tmpdir/ca.pem" \
  -days 2 -subj "/CN=Vectispire Test Mail CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1
cat > "$tmpdir/leaf.ext" <<'EOF'
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
EOF
openssl req -newkey rsa:2048 -nodes \
  -keyout "$tmpdir/server.key" -out "$tmpdir/server.csr" \
  -subj "/CN=127.0.0.1" >/dev/null 2>&1
openssl x509 -req -in "$tmpdir/server.csr" \
  -CA "$tmpdir/ca.pem" -CAkey "$tmpdir/ca.key" -CAcreateserial \
  -out "$tmpdir/server.crt" -days 2 -extfile "$tmpdir/leaf.ext" >/dev/null 2>&1
chmod 644 "$tmpdir/ca.pem" "$tmpdir/server.crt"
chmod 600 "$tmpdir/server.key"

docker rm -f "$name" >/dev/null 2>&1 || true
docker run -d --name "$name" \
  -p "127.0.0.1:$smtp_port:1025" \
  -p "127.0.0.1:$api_port:8025" \
  -v "$tmpdir/server.crt:/tls/server.crt:ro" \
  -v "$tmpdir/server.key:/tls/server.key:ro" \
  -e MP_SMTP_TLS_CERT=/tls/server.crt \
  -e MP_SMTP_TLS_KEY=/tls/server.key \
  -e MP_SMTP_REQUIRE_STARTTLS=true \
  -e "MP_SMTP_AUTH=${user}:${password}" \
  -e MP_SMTP_AUTH_ALLOW_INSECURE=false \
  "$image" >/dev/null

tries=0
until curl -fsS "http://127.0.0.1:$api_port/api/v1/messages" >/dev/null 2>&1; do
  tries=$((tries + 1))
  if [ "$tries" -gt 60 ]; then
    echo "test-mail.sh: Mailpit API at http://127.0.0.1:$api_port did not become ready" >&2
    docker logs --tail 30 "$name" >&2 || true
    exit 1
  fi
  sleep 1
done

export VECTISPIRE_TEST_MAIL_HOST="127.0.0.1"
export VECTISPIRE_TEST_MAIL_PORT="$smtp_port"
export VECTISPIRE_TEST_MAIL_API="http://127.0.0.1:$api_port"
export VECTISPIRE_TEST_MAIL_CA_FILE="$tmpdir/ca.pem"
export VECTISPIRE_TEST_MAIL_USER="$user"
export VECTISPIRE_TEST_MAIL_PASSWORD="$password"

cd "$here"
cargo test --locked -p vectispire-server --features mail-live-tests --test mail_live "$@"
