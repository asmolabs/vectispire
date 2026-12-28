#!/bin/sh
# Runs the antivirus suite (crates/vectispire-server/tests/clamav.rs) against a real clamd and a real database: starts
# clamd from the pinned image (or reuses the one this script started before), waits for its PONG, then runs the suite
# on MySQL 9.4 through scripts/test-databases.sh.
#
#   scripts/test-clamav.sh [extra cargo test arguments]
#
# The same in CI (.github/workflows/rust.yml, job `clamav`) and on a machine. The container is this script's own
# (`vectispire-rust-test-clamav`): it never touches another clamd. The image ships its signature databases, so the
# first start loads them (some seconds) and downloads nothing: freshclam is switched off, which keeps the suite
# independent of the signature mirrors. `StreamMaxLength 40M` sits between the largest upload Vectispire scans
# (32 MiB and a little) and the stream the suite sends past it; `AlertExceedsMax yes` makes a file clamd would not
# scan whole a detection rather than a silent `OK` — the setting the shipped compose file uses too.
#
# Without clamd or the database the suite fails: it never skips.
set -eu
here="$(cd "$(dirname "$0")/.." && pwd)"

# Pinned by digest, as every image the pipelines run: the same one docker-compose.yml ships.
image="clamav/clamav:1.5.5-debian@sha256:486d0e5f2f54efe773304043ea26b74b1e4d64d7d22c54b32e596ad3634c58fd"
name=vectispire-rust-test-clamav
port="${VECTISPIRE_TEST_CLAMAV_PORT:-3319}"

if [ -z "${VECTISPIRE_TEST_CLAMAV_ADDRESS:-}" ]; then
  if ! docker ps --format '{{.Names}}' | grep -qx "$name"; then
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker run -d --name "$name" -p "127.0.0.1:$port:3310" \
      -e CLAMAV_NO_FRESHCLAMD=true \
      -e CLAMD_CONF_StreamMaxLength=40M \
      -e CLAMD_CONF_AlertExceedsMax=yes \
      "$image" >/dev/null
  fi
  VECTISPIRE_TEST_CLAMAV_ADDRESS="127.0.0.1:$port"
fi
export VECTISPIRE_TEST_CLAMAV_ADDRESS

# clamd answers PONG once its signatures are loaded.
host="${VECTISPIRE_TEST_CLAMAV_ADDRESS%:*}"
clamd_port="${VECTISPIRE_TEST_CLAMAV_ADDRESS##*:}"
tries=0
until [ "$(printf 'zPING\0' | nc -w 3 "$host" "$clamd_port" 2>/dev/null | tr -d '\0')" = PONG ]; do
  tries=$((tries + 1))
  if [ "$tries" -gt 180 ]; then
    echo "test-clamav.sh: clamd at $VECTISPIRE_TEST_CLAMAV_ADDRESS did not answer PONG" >&2
    exit 1
  fi
  sleep 1
done

"$here/scripts/test-databases.sh" mysql --features vectispire-server/clamav-tests --test clamav "$@"
