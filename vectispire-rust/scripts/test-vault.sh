#!/bin/sh
# Runs the Vault Transit suite (crates/vectispire-server/tests/vault.rs) against a real Vault: starts one in
# dev mode (or reuses the one this script started before), enables Transit, then runs the tests.
#
#   scripts/test-vault.sh [extra cargo test arguments]
#
# The same in CI (.github/workflows/rust.yml) and on a machine. The container is this script's own
# (`vectispire-rust-test-vault`): it never touches another Vault. Dev mode keeps everything in memory and
# unseals itself; its root token is this script's, so nothing it holds is anybody's secret.
set -eu
here="$(cd "$(dirname "$0")/.." && pwd)"

# Pinned by digest, as every image the pipelines run.
image="hashicorp/vault:2.2.2@sha256:dfa48c2fa2b0099ccb47681ec5c4804bf5aec9d6879ecfee07ad4b92a5427ad6"
name=vectispire-rust-test-vault
port="${VECTISPIRE_TEST_VAULT_PORT:-8217}"
token=vectispire-rust-test-root
address="http://127.0.0.1:$port"

if [ -z "${VECTISPIRE_TEST_VAULT_ADDR:-}" ]; then
  if ! docker ps --format '{{.Names}}' | grep -qx "$name"; then
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker run -d --name "$name" --cap-add=IPC_LOCK -p "127.0.0.1:$port:8200" \
      -e "VAULT_DEV_ROOT_TOKEN_ID=$token" -e "VAULT_DEV_LISTEN_ADDRESS=0.0.0.0:8200" \
      "$image" >/dev/null
  fi
  VECTISPIRE_TEST_VAULT_ADDR="$address"
  VECTISPIRE_TEST_VAULT_TOKEN="$token"
fi
export VECTISPIRE_TEST_VAULT_ADDR VECTISPIRE_TEST_VAULT_TOKEN

tries=0
until curl -fsS "$VECTISPIRE_TEST_VAULT_ADDR/v1/sys/health" >/dev/null 2>&1; do
  tries=$((tries + 1))
  if [ "$tries" -gt 60 ]; then
    echo "test-vault.sh: Vault at $VECTISPIRE_TEST_VAULT_ADDR did not become ready" >&2
    exit 1
  fi
  sleep 1
done

# Transit, once: a second enable answers 400 "path is already in use", which is the state wanted.
mounts="$(curl -fsS -H "X-Vault-Token: $VECTISPIRE_TEST_VAULT_TOKEN" "$VECTISPIRE_TEST_VAULT_ADDR/v1/sys/mounts")"
case "$mounts" in
  *'"transit/"'*) ;;
  *) curl -fsS -X POST -H "X-Vault-Token: $VECTISPIRE_TEST_VAULT_TOKEN" \
       -d '{"type":"transit"}' "$VECTISPIRE_TEST_VAULT_ADDR/v1/sys/mounts/transit" >/dev/null ;;
esac

cd "$here"
cargo test -p vectispire-server --features vault-tests --test vault "$@"
