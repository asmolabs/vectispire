#!/bin/sh
# Runs the Docker executor against the Docker daemon this machine reaches, with the pinned scanner images
# (crates/vectispire-scanning/tests/docker.rs, the `docker-tests` feature), then the control plane's suites that run
# real containers (the `agent-docker-tests` feature) on MySQL 9.4, through scripts/test-databases.sh:
#
#   agent_docker_e2e        the agent, composed as the binary composes it, scans a repository end to end
#   built_in_worker_docker  the control plane's own worker does the same
#   report_docker_e2e       a report plugin verified by cosign, run closed, its package signed
#
#   scripts/test-docker.sh             # both
#   scripts/test-docker.sh scanning    # the executor's suite only (no database); `agent`, its former name, too
#   scripts/test-docker.sh server      # the control plane's only
#
# The same in CI (.github/workflows/rust.yml, job `docker`) and on a machine. Without a daemon, or without the
# database, the suites fail — they never skip. The first run downloads the matcher's database, some 3 GB, into
# the host's temporary directory (`vectispire-vulnerability-db`), which later runs reuse.
#
# What the suites start is theirs alone: containers carry `dev.vectispire.scanner=vectispire-rust-agent-test-…`
# labels or `vectispire-rust-agent-test-…` names, the database is test-databases.sh's `vectispire-rust-test-mysql`,
# and the sweep test removes only what it created under its own label.
set -eu
here="$(cd "$(dirname "$0")/.." && pwd)"
which="${1:-all}"

case "$which" in
  all|scanning|server) ;;
  agent) which=scanning ;;
  *) echo "usage: test-docker.sh [all|scanning|server]" >&2; exit 2 ;;
esac

docker version --format '{{.Server.Version}}' >/dev/null || {
  echo "test-docker.sh: no Docker daemon answers; the suites need one" >&2
  exit 1
}

cd "$here"
if [ "$which" != server ]; then
  CARGO_INCREMENTAL=0 cargo test --locked -p vectispire-scanning --features docker-tests --test docker
fi
if [ "$which" != scanning ]; then
  "$here/scripts/test-databases.sh" mysql --features vectispire-server/agent-docker-tests \
    --test agent_docker_e2e --test built_in_worker_docker --test report_docker_e2e
fi
