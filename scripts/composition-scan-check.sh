#!/usr/bin/env bash
#
# **The shipped composition, asked to scan something.** `docker-compose.yml` as it is, started with
# a throwaway `.env`, one repository registered, one scan run, and its steps read back.
#
# Why it exists: no job ever ran a scan through the composition. CI's `images` job and the nightly
# start the control plane with `VECTISPIRE_EMBEDDED_WORKER=false`, the browser suite runs the jar on
# the runner — and so, for as long as the composition existed, every scan it ran failed without any
# machine noticing. Three defects, one after the other, each hidden by the one before (2026-09-27):
#
#   1. The workspaces lived in the container's own `/tmp`, and the daemon resolves a bind's source on
#      its host: every scanner was handed an empty directory the daemon had just created ("no source
#      providers were able to resolve the input /repo/source").
#   2. With the workspace on a shared path, four scanners ran as a root with no capability, which
#      cannot read the 0700 workspace of an unprivileged control plane ("permission denied").
#   3. The socket proxy closes an idle connection after ten seconds and the client reused it: the
#      first image pull after a pause failed ("docker-proxy:2375 failed to respond").
#
# **Then an SSH clone with a managed key, because none had ever succeeded here** (2026-09-28). The
# image has no passwd entry for its user, so `user.home` was `/`: the known-hosts file could not be
# created ("The known-hosts file could not be prepared: /.ssh"), every keyed clone failed before
# connecting, and the scan said only "the clone failed". Behind it, the host-key policy called
# accept-new refused every first contact ("Server key did not validate"). So the repository is also
# served over SSH, from a throwaway `sshd` with a host key and a deployment key generated for the
# run; the key is registered through the API like an operator's, the scan must read the tree, the
# host's key must be written down, and once the fixture changes its host key the next scan must be
# refused as a changed host — never accepted.
#
# **Every scanner, for real, and each must find what was planted for it** (2026-09-28). The matcher,
# the IaC checker and the SAST engine used to be pointed at an image that does not exist, so only the
# cataloguer and the secrets scanner were proved to read the tree — and the second defect above was
# found for those three by hand, on a real repository. They now run at the digests the product pins,
# the way it runs them, and the scan must carry: a secret (a token generated for the run), an IaC
# finding (a Terraform bucket with none of its controls), the bundled SAST rule's finding
# (`vectispire.python.eval-on-input` on an `eval` of input — the rules the jar ships, so the step
# fetches nothing), an SBOM (a pinned requirement), and the matcher's match on that requirement.
# Any failed step fails the check: none is expected any more. Beside them the tree carries the
# `.checkov.yaml`, `.gitleaksignore` and `.semgrepignore` that would silence those three findings
# (2026-11-02): the target does not configure its own audit, and the findings must survive them.
#
# **The matcher's database is a fixture, not the publisher's.** The real one is some 3 GB unpacked;
# what this is about is whether the matcher, started through the composition, runs as the workspace's
# owner, reads the SBOM and a database handed to it read-only and offline, and answers. So
# `composition-scan-fixture/matcher-db.py` writes a database in the pinned matcher's own schema with
# one advisory, `VSCHECK-2026-0001`, against a package nobody publishes; the pinned matcher imports it
# itself (`db import`, which writes the digest it later checks), and it is published in the executor's
# cache as `VulnerabilityDatabase` publishes a download — a generation, the `current` pointer, and the
# time of the last freshness check, so nothing is asked of the network. The match then takes the
# product's own path: `mountable()` resolves that generation, and the matcher mounts it read-only,
# without network, as the workspace's owner. A match on that advisory can only come from that file; a
# matcher running as root, unable to read the 0700 workspace, or finding no database fails the step.
# What is not run is the download itself (`db update`), which needs the publisher and the 3 GB.
#
# The fixture is a local repository served by `git daemon` from a container on the composition's own
# network, with a token generated for the run, and by `sshd` from another — nothing is cloned from the
# internet, nothing looks like a secret in this file. Both run an image built here from
# `composition-scan-fixture/Dockerfile`, on a base pinned by digest and with its packages installed at
# build time: nothing is installed when a fixture starts.
#
# **On Docker Desktop the scans' directories live in its VM**, because its file sharing answers a
# read of a shared host path whatever the owner and the mode: a scanner running as a root with no
# capability reads a 0700 directory of another user there, and the check would pass on exactly the
# defect it exists for — measured on 2026-09-28. Inside the VM the daemon is a Linux one and a mode is
# a mode. On a Linux host they stay under this run's temporary directory. Either way the script
# reaches them only through containers, as the daemon's host sees them.
#
# **Then the two failures a scan meets most, and the two fates the queue has for them** (2026-10-03).
# A repository the fixture's daemon does not serve must fail at its first attempt, saying it could not
# be found, with nothing scheduled — over `git://` it used to be retried three times, a quarter of an
# hour, before failing as "the clone failed". A host that does not resolve must wait and come back: the
# scan back in the queue after its first attempt, `notBefore` a minute after the failure. The minute is
# read off the scan's own sentence, which states the instant the queue computed, and checked against
# this machine's clock with a few seconds' slack — the daemon's host shares it, or is a VM kept in step
# with it. The attempts after the first are not waited for (five more minutes, then fifteen): the
# exact schedule is `CloneFailureFateTest`'s, on a clock moved by hand.
#
# **It never touches a deployment.** The composition runs under its own project name, and an override
# resets every fixed container, network and volume name so none of them is `vectispire-*`: a
# developer's running installation is left alone, and `down -v` removes only what this created.
#
# Usage (from the repository root):
#   scripts/composition-scan-check.sh                        # images vectispire:latest, vectispire-agent:latest
#   MODE=agent scripts/composition-scan-check.sh             # the scans run on the `with-agent` profile's agent
#   CONTROL_PLANE_IMAGE=vectispire:x AGENT_IMAGE=vectispire-agent:x scripts/composition-scan-check.sh
#   AGENT_WORK_DIR_IMAGE=alpine@sha256:… MODE=agent AGENT_IMAGE=vs-rs-agent …  # an agent image with no shell
#   MODE=agent AGENT_IMAGE=ghcr.io/…@sha256:… EXPECT_AGENT_VERSION=0.11.2 …  # the previous release's agent
#   DAEMON_DIR=/somewhere scripts/composition-scan-check.sh  # the scans' directories, on the daemon's host
#   OVERLAY=vectispire-rust/docker-compose.rust.yml CONTROL_PLANE_IMAGE=… AGENT_IMAGE=… …  # Vectispire 2's images
#     (DIALECT=rust follows from OVERLAY; DIALECT=java|rust says it outright)
#   KEEP=1 scripts/composition-scan-check.sh                 # leave it up to poke at
set -euo pipefail
[ -z "${TRACE:-}" ] || set -x

cd "$(dirname "$0")/.."
root="$PWD"
started_at=$SECONDS

MODE="${MODE:-embedded}"
PROJECT="${PROJECT:-vectispire-scan-check}"
CONTROL_PLANE_IMAGE="${CONTROL_PLANE_IMAGE:-vectispire:latest}"
AGENT_IMAGE="${AGENT_IMAGE:-vectispire-agent:latest}"
# A compose file laid over the shipped one before this script's own override — Vectispire 2's
# (`vectispire-rust/docker-compose.rust.yml`), which takes away what only a JVM reads. Empty: the root file alone.
OVERLAY="${OVERLAY:-}"
# **Which control plane answers: `java` (Vectispire 1) or `rust` (Vectispire 2)** — the overlay's, unless a run
# says. The composition, the fixture and every assertion are the same; what differs is how the screen routes
# spell their bodies (Rust's are camelCase and refuse a member they do not know), the administrator's second
# factor Rust requires before anything else, and how the agent says it ran a scan. Each difference is one
# `rust)` arm below, beside the reason, and each is a row of `vectispire-rust/ARCHITECTURE.md`'s
# "Differences with Java".
DIALECT="${DIALECT:-$([ -n "$OVERLAY" ] && echo rust || echo java)}"
# The image `agent-work-dir` prepares the agent's directory with: the agent's own by default, as the
# composition has it. The Rust port's image is a lone static binary with no shell to run that `chmod`,
# so its runs name another image here (any with `sh`, e.g. the fixture's base).
AGENT_WORK_DIR_IMAGE="${AGENT_WORK_DIR_IMAGE:-$AGENT_IMAGE}"
# Steps allowed to fail, by name and comma-separated — empty, so none, unless a run says which. For the
# Rust port's agent, whose API discovery is not ported yet and which says so as a failed step.
TOLERATED_STEPS="${TOLERATED_STEPS:-}"
# In agent mode, the version the agent must report in its hello — the previous release's, for the
# `previous-agent` job (decision 0043 §2): an agent of this commit standing in for it would pass every
# step and prove nothing about the promise. Empty: whichever agent the image holds.
EXPECT_AGENT_VERSION="${EXPECT_AGENT_VERSION:-}"
# A directory to keep each scan's detail in (`scan-<id>.json`), to compare two agents' runs.
DETAIL_DIR="${DETAIL_DIR:-}"
# The fixture's servers: `git daemon`, since a repository URL is https, ssh or git — plain http is
# refused, and a certificate for a throwaway host would be more fixture than check — and `sshd`.
fixture_dir="$root/scripts/composition-scan-fixture"
FIXTURE_IMAGE="$PROJECT-fixture:local"
# Its base, for the containers that only need a shell: one digest, read where it is pinned.
BASE_IMAGE="$(sed -n 's/^FROM //p' "$fixture_dir/Dockerfile")"
# The matcher the product runs, read where the product pins it: the fixture database is imported by
# the very binary that will match against it.
# Each control plane's own pin: Vectispire 2's is in its scanning crate, and Java's tree will be gone.
case "$DIALECT" in
  java) pins="$root/vectispire-java/vectispire-common/src/main/java/com/asmolabs/vectispire/common/scanning/scanners/ScannerImages.java" ;;
  rust) pins="$root/vectispire-rust/crates/vectispire-scanning/src/images.rs" ;;
esac
GRYPE_IMAGE="$(grep -o 'anchore/grype@sha256:[0-9a-f]\{64\}' "$pins" | head -1)"
[ -n "$GRYPE_IMAGE" ] || { echo "no pinned matcher in $pins" >&2; exit 2; }
PORT="${PORT:-3189}"
# The one the executors run as: `work-dir` hands the directory to it, and the images run as it.
EXECUTOR_USER=1000:1000
# What the fixture plants for each scanner.
PACKAGE=vectispire-scan-check
ADVISORY=VSCHECK-2026-0001
SAST_RULE=vectispire.python.eval-on-input

case "$MODE" in
  embedded | agent) ;;
  *) echo "MODE is embedded or agent, not \"$MODE\"" >&2; exit 2 ;;
esac
case "$DIALECT" in
  java | rust) ;;
  *) echo "DIALECT is java or rust, not \"$DIALECT\"" >&2; exit 2 ;;
esac

work="$(mktemp -d)"
if [ -n "${DAEMON_DIR:-}" ]; then
  daemon_dir="$DAEMON_DIR"
elif [ "$(docker info --format '{{.OperatingSystem}}' 2>/dev/null)" = "Docker Desktop" ]; then
  # Not shared with the Mac, so resolved in the VM: created there by the daemon, empty.
  daemon_dir="/var/lib/$PROJECT/$(basename "$work")"
else
  daemon_dir="$work"
fi
executor=control-plane; executor_dir="$daemon_dir/scans"
[ "$MODE" = agent ] && { executor=agent; executor_dir="$daemon_dir/agent-scans"; }
# **Where the plain clone reaches `git daemon`.** Java clones `git://` from anywhere, so the fixture is a
# host of the composition's network. Vectispire 2 refuses `git://` past loopback — the transport has neither
# authentication nor encryption, and anyone on the path could hand the scan another tree ("Differences with
# Java", a repository URL in `git://`) — so its daemon runs in the executor's own network namespace and is
# reached at 127.0.0.1, which is what that rule leaves usable: a local `git daemon`. The tree, the clone and
# the scanners are the same; only the address moves.
case "$DIALECT" in
  java) git_host=fixture ;;
  rust) git_host=127.0.0.1 ;;
esac
compose=(docker compose --project-directory "$root" -p "$PROJECT" -f "$root/docker-compose.yml"
         ${OVERLAY:+-f "$root/$OVERLAY"} -f "$work/override.yml" --env-file "$work/.env" --profile with-agent)

cleanup() {
  local status=$?
  if [ "$status" -ne 0 ]; then
    echo "── what the containers had to say"
    "${compose[@]}" logs --no-color --tail 80 control-plane agent-tls agent 2>/dev/null || true
  fi
  if [ -z "${KEEP:-}" ]; then
    "${compose[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
    # The scans' directories are binds of the daemon's host, created by the daemon: removed the same
    # way, through a container, since the files in them are the executors' user's.
    docker run --rm --network none -u 0:0 --entrypoint rm -v "$daemon_dir:/w" "$BASE_IMAGE" \
      -rf /w/scans /w/agent-scans >/dev/null 2>&1 || true
    if [ "$daemon_dir" != "$work" ] && [ -z "${DAEMON_DIR:-}" ]; then
      docker run --rm --network none -u 0:0 --entrypoint rmdir -v "$(dirname "$daemon_dir"):/w" "$BASE_IMAGE" \
        "/w/$(basename "$daemon_dir")" >/dev/null 2>&1 || true
    fi
    docker image rm "$FIXTURE_IMAGE" >/dev/null 2>&1 || true
    rm -rf "$work"
  else
    echo "kept: project $PROJECT, files in $work, scans in $daemon_dir"
  fi
  exit "$status"
}
trap cleanup EXIT

fail() { echo "✗ $*" >&2; exit 1; }
elapsed() { echo "$(( SECONDS - $1 ))s"; }

# ── The throwaway secrets, generated here and never written anywhere else. No scanner image is
# named: blank keeps the digests `ScannerImages` pins, which is what an installation runs.
umask 077
cat > "$work/.env" <<EOF
MYSQL_PASSWORD=$(openssl rand -hex 16)
MYSQL_ROOT_PASSWORD=$(openssl rand -hex 16)
ENCRYPTION_KEY=$(openssl rand -base64 32)
VECTISPIRE_BOOTSTRAP_PASSWORD=Check-$(openssl rand -hex 12)!
VECTISPIRE_SIGNING_KEY=
VECTISPIRE_OIDC_CLIENT_SECRET=
VECTISPIRE_PORT=$PORT
VECTISPIRE_WORK_DIR=$daemon_dir/scans
VECTISPIRE_AGENT_WORK_DIR=$daemon_dir/agent-scans
VECTISPIRE_EMBEDDED_WORKER=$([ "$MODE" = embedded ] && echo true || echo false)
VECTISPIRE_HOST_SSH=false
EOF
umask 022
password="$(grep '^VECTISPIRE_BOOTSTRAP_PASSWORD=' "$work/.env" | cut -d= -f2-)"

# The matcher this script runs itself, pulled with retries: a registry that times out once is not a
# composition that cannot scan (pull request #56). The images the scans run are left to the product,
# which pulls them through the socket proxy — that pull is part of what this check exercises.
"$root/scripts/pull-pinned-image.sh" "$GRYPE_IMAGE"

echo "── building the fixture's image, and the matcher's database"
docker build -q -t "$FIXTURE_IMAGE" "$fixture_dir" >/dev/null
mkdir -p "$work/matcher"
python3 "$fixture_dir/matcher-db.py" "$work/matcher/vulnerability.db" "$PACKAGE" 2.0
chmod 644 "$work/matcher/vulnerability.db"

# ── The SSH fixture's keys: two host keys — the one it starts with and the one it changes to — and
# the deployment key the repository is registered with. Readable by the fixture's root, which copies
# them into place; the directory is this run's and removed with it.
mkdir -p "$work/ssh"
ssh-keygen -q -t ed25519 -N '' -C scan-check-host-a -f "$work/ssh/host_a"
ssh-keygen -q -t ed25519 -N '' -C scan-check-host-b -f "$work/ssh/host_b"
ssh-keygen -q -t ed25519 -N '' -C scan-check-deploy -f "$work/ssh/deploy"
cp "$work/ssh/deploy.pub" "$work/ssh/authorized_keys"
chmod 644 "$work/ssh/"*

# ── The fixture: one commit, one thing for each scanner to find, served by `git daemon`.
mkdir -p "$work/fixture/src" "$work/fixture/srv"
# Not `tr < /dev/urandom | head`: `head` closing the pipe is a SIGPIPE, and `pipefail` makes it fatal.
token="ghp_$(openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | cut -c1-36)"
printf 'GITHUB_TOKEN=%s\n' "$token" > "$work/fixture/src/deploy.env"
printf 'resource "aws_s3_bucket" "b" {\n  bucket = "scan-check"\n}\n' > "$work/fixture/src/main.tf"
printf '%s==1.0.0\n' "$PACKAGE" > "$work/fixture/src/requirements.txt"
printf 'import sys\n\nprint(eval(sys.argv[1]))\n' > "$work/fixture/src/app.py"
# A second Python file with nothing in it for the rules: the SAST engine always has a file left to
# read, so an ignore file that spared it would pass the zero-files check as a clean tree.
printf 'def add(a, b):\n    return a + b\n' > "$work/fixture/src/lib.py"
# **And the scanners' own configuration files, each written to silence what was planted above.**
# Measured on the pinned images: the IaC checker skips every check a `.checkov.yaml` lists, the
# secrets scanner drops a fingerprint its `.gitleaksignore` lists (the path as the container sees it),
# and the SAST engine reads no file a `.semgrepignore` names — each then reports a clean tree, which
# resolves the backlog. The executor takes them out of the clone before any scanner runs; the
# findings required below are what proves it. Not for the previous release's agent: one older than
# that removal reads them, and the job that runs it decides the contract, not this.
if [ -z "$EXPECT_AGENT_VERSION" ]; then
  printf 'skip-check:\n  - CKV_*\n  - CKV2_*\n' > "$work/fixture/src/.checkov.yaml"
  printf '/repo/source/deploy.env:github-pat:1\n' > "$work/fixture/src/.gitleaksignore"
  printf 'app.py\n' > "$work/fixture/src/.semgrepignore"
fi
git -C "$work/fixture/src" init -q -b main
git -C "$work/fixture/src" -c user.name=check -c user.email=check@example.invalid add .
git -C "$work/fixture/src" -c user.name=check -c user.email=check@example.invalid commit -q -m fixture
git clone -q --bare "$work/fixture/src" "$work/fixture/srv/fixture.git"
chmod -R a+rX "$work/fixture/srv"

# ── The override: local images, and no name that could be a real installation's.
case "$DIALECT" in
  java) fixture_network="    networks:
      - vectispire-net
      - vectispire-agent" ;;
  rust) fixture_network="    network_mode: \"service:$executor\"" ;;
esac
cat > "$work/override.yml" <<EOF
services:
  db:
    container_name: !reset null
  docker-proxy:
    container_name: !reset null
  control-plane:
    image: $CONTROL_PLANE_IMAGE
    container_name: !reset null
  work-dir:
    image: $CONTROL_PLANE_IMAGE
  keycloak:
    container_name: !reset null
  clamav:
    container_name: !reset null
  agent:
    image: $AGENT_IMAGE
    container_name: !reset null
  agent-work-dir:
    image: $AGENT_WORK_DIR_IMAGE
  agent-docker-proxy:
    container_name: !reset null
  # The image's own command: \`git daemon\`, as its unprivileged user.
  fixture:
    image: $FIXTURE_IMAGE
    volumes:
      - $work/fixture/srv:/srv:ro
$fixture_network
  # The same repository over SSH. HOST_KEY picks which of the two host keys it presents;
  # changing it recreates the container, which is the fixture's way of being another server.
  sshfixture:
    image: $FIXTURE_IMAGE
    user: "0:0"
    environment:
      HOST_KEY: \${FIXTURE_HOST_KEY:-a}
    entrypoint: ["sh", "-c"]
    command:
      - >-
        install -d -o git -m 700 /home/git/.ssh && install -o git -m 600 /keys/authorized_keys /home/git/.ssh/ &&
        install -m 600 /keys/host_\$\$HOST_KEY /etc/ssh/host_key &&
        exec /usr/sbin/sshd -D -e -o HostKey=/etc/ssh/host_key -o PasswordAuthentication=no
    volumes:
      - $work/ssh:/keys:ro
      - $work/fixture/srv:/srv:ro
    networks:
      - vectispire-net
      - vectispire-agent
volumes:
  vectispire_mysql_data:
    name: !reset null
  vectispire_audit:
    name: !reset null
  vectispire_agent_tls_ca:
    name: !reset null
  vectispire_agent_tls_server:
    name: !reset null
  vectispire_agent_tls_trust:
    name: !reset null
networks:
  vectispire-net:
    name: !reset null
  vectispire-db:
    name: !reset null
  vectispire-agent:
    name: !reset null
  vectispire-agent-tls:
    name: !reset null
  vectispire-docker:
    name: !reset null
  vectispire-agent-docker:
    name: !reset null
EOF

base="http://127.0.0.1:$PORT"
# **Sessions, keys and passwords reach curl on stdin, never as arguments.** `-H "Authorization: …"` and
# `-d '{"password":…}'` were arguments of curl, which `ps` shows to every user of the host, a CI runner
# included. A call that carries one reads a curl config (`-K -`) from its stdin: `header` and `data-raw`
# lines built by `bearer` and `body` with `printf`, a shell builtin, as the drills do. What stays on the
# command line is the method, the content type and the URL.
# A curl config value is double-quoted with backslash escapes; JSON bodies carry both characters.
cfg_quote() { local s="${1//\\/\\\\}"; printf '"%s"' "${s//\"/\\\"}"; }
bearer() { printf 'header = %s\n' "$(cfg_quote "Authorization: Bearer $1")"; }
# `data-raw`, not `data`: a body starting with `@` must never be read as a file name.
body()   { printf 'data-raw = %s\n' "$(cfg_quote "$1")"; }
json() { python3 -c 'import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))' "$1"; }

# Publishes the fixture database in an executor's cache, laid out as `VulnerabilityDatabase` lays out
# what it downloads: `generations/<millis>-<8 hex>`, named by `current`, and `checked` just now so
# that `mountable()` takes it as it is instead of asking the publisher whether it is stale. Written as
# the executor's user, like everything else in that directory: the matcher has to read it as that
# user, and a root-owned file there would be one the executor could never retire.
publish_matcher_database() { # executor directory, on the daemon's host
  local generation
  generation="$(python3 -c 'import time; print(int(time.time() * 1000))')-$(openssl rand -hex 4)"
  docker run --rm --network none -u "$EXECUTOR_USER" -v "$1:/work" -v "$work/matcher:/in:ro" \
    -e "GRYPE_DB_CACHE_DIR=/work/vectispire-vulnerability-db/generations/$generation" \
    -e GRYPE_CHECK_FOR_APP_UPDATE=false "$GRYPE_IMAGE" db import /in/vulnerability.db >/dev/null
  docker run --rm --network none -u "$EXECUTOR_USER" -v "$1:/work" --entrypoint sh "$BASE_IMAGE" -c '
    cd /work/vectispire-vulnerability-db && printf %s "$1" > current && date -u +%Y-%m-%dT%H:%M:%SZ > checked' \
    sh "$generation"
}

echo "── starting the composition ($MODE, $DIALECT)"
# Vectispire 2's daemon lives in the executor's namespace: the agent's is started with the agent, below.
fixture=fixture
[ "$DIALECT:$MODE" = rust:agent ] && fixture=
"${compose[@]}" up -d --no-build --pull missing db docker-proxy work-dir control-plane $fixture sshfixture >/dev/null
deadline=$(( $(date +%s) + 300 ))
until curl -sf "$base/actuator/health" > /dev/null 2>&1; do
  [ "$(date +%s)" -lt "$deadline" ] || fail "the control plane did not become healthy in 300s"
  sleep 3
done

login() {
  body "{\"username\":\"admin\",\"password\":\"$1\"}" \
    | curl -sf -K - -X POST -H 'Content-Type: application/json' "$base/api/v1/auth/login" | json 'd["token"]'
}
# RFC 6238's code of a Base32 secret, for a given 30-second step: what an authenticator app shows.
totp() { # secret, step
  python3 -c '
import base64, hashlib, hmac, struct, sys
secret = sys.argv[1].strip().replace(" ", "").upper()
key = base64.b32decode(secret + "=" * (-len(secret) % 8))
digest = hmac.new(key, struct.pack(">Q", int(sys.argv[2])), hashlib.sha1).digest()
offset = digest[-1] & 15
print("%06d" % ((struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1000000))' "$1" "$2"
}
step() { echo $(( $(date +%s) / 30 )); }
rotated="Rotated-$(openssl rand -hex 12)!"
first="$(login "$password")"
# Java's route reads snake_case; Rust's is a screen's, camelCase like every other ("Differences with Java":
# the password change's body, both members required).
case "$DIALECT" in
  java) change="{\"current_password\":\"$password\",\"new_password\":\"$rotated\"}" ;;
  rust) change="{\"currentPassword\":\"$password\",\"newPassword\":\"$rotated\"}" ;;
esac
{ bearer "$first"; body "$change"; } \
  | curl -sf -K - -o /dev/null -X POST -H 'Content-Type: application/json' "$base/api/v1/auth/change-password"
session="$(login "$rotated")"
# **Vectispire 2's administrator proves a second factor before anything else** ("Differences with Java", an
# administrator's second factor, ASVS V6.3.3): a session that proved none only enrols one, the enrolment ends
# it, and the next sign-in is the password and then a code. Enrolled here as a person would — the secret
# `/mfa/setup` hands out, the current password and a first code — and the code that signs in is of a later
# step than the enrolment's, since a step once used opens nothing after.
if [ "$DIALECT" = rust ]; then
  mfa_secret="$(bearer "$session" | curl -sf -K - -X POST "$base/api/v1/auth/mfa/setup" | json 'd["secret"]')"
  enrolled_at="$(step)"
  enrolled="$({ bearer "$session"; body "{\"password\":\"$rotated\",\"secret\":\"$mfa_secret\",\"code\":\"$(totp "$mfa_secret" "$enrolled_at")\"}"; } \
    | curl -s -K - -X POST -H 'Content-Type: application/json' "$base/api/v1/auth/mfa/enable")"
  [ "$(printf '%s' "$enrolled" | json 'd["success"] and d["signInAgain"]' 2>/dev/null)" = True ] \
    || fail "the administrator's second factor could not be enrolled: $enrolled"
  until [ "$(step)" -gt "$enrolled_at" ]; do sleep 1; done
  challenge="$(body "{\"username\":\"admin\",\"password\":\"$rotated\"}" \
    | curl -sf -K - -X POST -H 'Content-Type: application/json' "$base/api/v1/auth/login" | json 'd["mfa_token"]')"
  session="$(body "{\"mfa_token\":\"$challenge\",\"code\":\"$(totp "$mfa_secret" "$(step)")\"}" \
    | curl -sf -K - -X POST -H 'Content-Type: application/json' "$base/api/v1/auth/mfa/verify" | json 'd["token"]')"
fi
# The SAST step is off on a fresh installation (`sast_enabled`), and the dispatcher leaves it off the
# task: without this the engine never starts, and no step fails to say so.
sast="$({ bearer "$session"; body '{"sast_enabled":"true"}'; } \
  | curl -s -K - -X PUT -H 'Content-Type: application/json' "$base/api/v1/settings")"
[ "$(printf '%s' "$sast" | json 'd["updated"]' 2>/dev/null)" = 1 ] || fail "SAST could not be switched on: $sast"

if [ "$MODE" = agent ]; then
  echo "── declaring the agent and starting it"
  # `delegated`, with a signing key pinned before it starts: that is the only way a managed key
  # reaches an agent (sealed for its process, decision 0031), and the SSH scan below needs one. The
  # repository without a credential goes to it all the same.
  # Screen routes: snake_case for Java, camelCase for Rust, which refuses the other spelling rather than
  # reading it as absent — an absent mode is `local`, an absent key removes the one pinned.
  case "$DIALECT" in
    java) declare='{"name":"scan-check","credentials_mode":"delegated"}'; pin='{"public_key":"generate"}' ;;
    rust) declare='{"name":"scan-check","credentialsMode":"delegated"}'; pin='{"publicKey":"generate"}' ;;
  esac
  declared="$({ bearer "$session"; body "$declare"; } \
    | curl -sf -K - -X POST -H 'Content-Type: application/json' "$base/api/v1/admin/agents")"
  agent_id="$(printf '%s' "$declared" | json 'd["id"]')"
  signing="$({ bearer "$session"; body "$pin"; } \
    | curl -sf -K - -X PUT -H 'Content-Type: application/json' "$base/api/v1/admin/agents/$agent_id/signing-key" \
    | json 'd["privateKey"]')"
  # From the environment rather than the `.env`: the process's own variables win over the file. The TLS
  # front is named, though `agent` depends on it: the agent reaches the control plane only through
  # `agent-tls`, over TLS with the private CA `agent-tls-init` makes, as the composition ships it.
  VECTISPIRE_AGENT_TOKEN="$(printf '%s' "$declared" | json 'd["secret"]')" VECTISPIRE_AGENT_SIGNING_KEY="$signing" \
    "${compose[@]}" up -d --no-build --pull missing agent-tls-init agent-tls agent-docker-proxy agent-work-dir agent \
    $([ -n "$fixture" ] || echo fixture) >/dev/null
fi

# After `work-dir` handed the directory over, before anything is queued.
publish_matcher_database "$executor_dir"
echo "── ready in $(elapsed "$started_at")"

register() { # body -> repository id
  local repository
  repository="$({ bearer "$session"; body "$1"; } \
    | curl -s -K - -X POST -H 'Content-Type: application/json' "$base/api/v1/repositories")"
  printf '%s' "$repository" | json 'd["id"]' > /dev/null 2>&1 || fail "the fixture repository was refused: $repository"
  printf '%s' "$repository" | json 'd["id"]'
}

# **A scan the schedule queued first is this one.** Since V70 a target with no schedule of its own is
# rescanned on the default interval, and one never picked up is due at once: the scheduler's next tick
# can queue a repository registered here before the script asks, and the request is then refused — the
# queue stacks no second pending scan of a target — so the check failed whenever a tick fell before
# the request: between the registration and it, or, for the SSH repository scanned twice, after the
# first of its scans had finished (seen under emulation, where everything is slower; 2026-10-14). The scan
# waiting is the same examination of the same tree, so it is followed exactly as if it had been queued
# here, and judged the same way. Matched on the refusal itself — a 409, with no type of its own, and
# `ScanTriggerService`'s sentence, which `ErrorResponsesTest` pins — and not on the status alone: any
# other refusal still fails the check. Vectispire 2's problems carry a `code` as well, and it is held too.
already_queued='A scan of this target is already queued.'
queue() { # repository id -> scan id
  local response code answer scan_id
  response="$(bearer "$session" | curl -s -K - -w '\n%{http_code}' -X POST "$base/api/v1/repositories/$1/scan")"
  code="${response##*$'\n'}"; answer="${response%$'\n'*}"
  if [ "$code" = 200 ]; then
    scan_id="$(printf '%s' "$answer" | json 'd["id"]')"
    echo "── scan $scan_id queued" >&2
  elif [ "$code" = 409 ] && printf '%s' "$answer" | ALREADY="$already_queued" DIALECT="$DIALECT" python3 -c '
import json, os, sys
d = json.load(sys.stdin)
sys.exit(not (d.get("status") == 409 and d.get("type", "about:blank") == "about:blank"
              and d.get("detail") == os.environ["ALREADY"]
              and (os.environ["DIALECT"] == "java" or d.get("code") == "already-queued")))' 2>/dev/null; then
    # Through the history the session already reads, under the same visibility. Pending or already
    # claimed — the refusal and this read are two requests, and an executor may take it in between;
    # the newest, should a scan still be running behind the waiting one.
    scan_id="$(bearer "$session" | curl -sf -K - "$base/api/v1/scans?repo_id=$1" \
      | json 'max((s["id"] for s in d if s["status"] in ("pending", "scanning")), default="")')"
    [ -n "$scan_id" ] || fail "repository $1 was refused as already queued, and no scan of it is pending or running"
    echo "── scan $scan_id adopted: queued for repository $1 before this script asked" >&2
  else
    fail "the scan of repository $1 was refused ($code): $answer"
  fi
  printf '%s' "$scan_id"
}

# Queues a scan of repository $1, waits for it to finish, prints it, and leaves its detail in $detail.
scan() {
  local scan_id status deadline began=$SECONDS
  scan_id="$(queue "$1")"
  deadline=$(( $(date +%s) + 900 ))
  while :; do
    detail="$(bearer "$session" | curl -sf -K - "$base/api/v1/scans/$scan_id")"
    status="$(printf '%s' "$detail" | json 'd["scan"]["status"]')"
    case "$status" in
      pending | scanning) ;;
      *) break ;;
    esac
    [ "$(date +%s)" -lt "$deadline" ] || fail "scan $scan_id still $status after 900s"
    sleep 5
  done
  [ -z "$DETAIL_DIR" ] || printf '%s' "$detail" > "$DETAIL_DIR/scan-$scan_id.json"
  scanned="$scan_id"
  printf '%s' "$detail" | python3 -c '
import collections, json, sys
d = json.load(sys.stdin); s = d["scan"]
kinds = collections.Counter(f["type"] for f in d["findings"])
print("status:", s["status"], "| findings:", d["findingsTotal"], dict(kinds), "| SBOM:", d["hasSbom"])
print("steps that failed:", s["error"] or "none")'
  echo "   in $(elapsed "$began")"
}

# What the check is for: every scanner read the tree and reported what was planted for it. No step
# may fail. In agent mode the control plane's worker is off, so a completed scan is the agent's: a
# finished scan names no claimant any more, and needs none here.
scanned_the_tree() {
  printf '%s' "$detail" | ADVISORY="$ADVISORY" PACKAGE="$PACKAGE" SAST_RULE="$SAST_RULE" \
    TOLERATED_STEPS="$TOLERATED_STEPS" python3 -c '
import json, os, sys
d = json.load(sys.stdin); s = d["scan"]; findings = d["findings"]
def found(kind, identifier=None):
    return any(f["type"] == kind and (identifier is None or f["identifier"] == identifier) for f in findings)
problems = []
if s["status"] != "completed":
    problems.append("the scan is " + s["status"] + ", not completed")
tolerated = [name.strip() for name in os.environ["TOLERATED_STEPS"].split(",") if name.strip()]
for step in (s["error"] or "").split(" | "):
    if step and not any(step.startswith(name + ":") for name in tolerated):
        problems.append("a step failed: " + step)
if not d["hasSbom"]:
    problems.append("no SBOM: the cataloguer did not read the tree")
if not found("secret"):
    problems.append("no secret found: the secrets scanner did not read the tree")
if not found("iac"):
    problems.append("no IaC finding: the IaC checker did not read the tree")
if not found("sast", os.environ["SAST_RULE"]):
    problems.append("no " + os.environ["SAST_RULE"] + " finding: the SAST engine did not read the tree with the bundled rules")
if not found("vulnerability", os.environ["ADVISORY"]):
    problems.append("no " + os.environ["ADVISORY"] + " on " + os.environ["PACKAGE"]
                    + ": the matcher did not read the SBOM against the database published for it")
if problems:
    print("\n".join("✗ " + p for p in problems), file=sys.stderr); sys.exit(1)'
}

# **In agent mode, the agent's own word that it ran the scan**: its log names the scan when it claims
# it and again when it hands the result back. A completed scan already implies an executor, and the
# control plane's worker is off here — but "implies" is how a check ends up green over a run in which
# the agent claimed nothing (a worker switched back on, a scan the queue settled some other way), and
# the `previous-agent` job exists to say that this agent, of that release, did the work. Then, once,
# the agent's row: the contract it announced, and the version, when the run names the one expected.
claimed_by_the_agent() {
  [ "$MODE" = agent ] || return 0
  local logs row
  logs="$("${compose[@]}" logs --no-color --no-log-prefix agent 2>/dev/null)"
  case "$DIALECT" in
    java)
      case "$logs" in *"Scan $scanned: "*) ;; *) fail "the agent's log never names scan $scanned: it did not claim it" ;; esac
      case "$logs" in *"Scan $scanned submitted."*) ;; *) fail "the agent's log never says scan $scanned was submitted" ;; esac
      ;;
    rust)
      # Vectispire 2's agent logs JSON events, the scan a field of each: read as events, not searched as
      # text, where `"scan":12` would also be found in `"scan":123`.
      said() { # message -> whether the agent logged it for this scan
        printf '%s\n' "$logs" | MESSAGE="$1" SCAN="$scanned" python3 -c '
import json, os, sys
for line in sys.stdin:
    try:
        fields = json.loads(line).get("fields", {})
    except ValueError:
        continue
    if fields.get("message") == os.environ["MESSAGE"] and str(fields.get("scan")) == os.environ["SCAN"]:
        sys.exit(0)
sys.exit(1)'
      }
      said "scan claimed" || fail "the agent's log never names scan $scanned: it did not claim it"
      said "result submitted" || fail "the agent's log never says scan $scanned was submitted"
      ;;
  esac
  row="$(bearer "$session" | curl -sf -K - "$base/api/v1/admin/agents" \
    | AGENT_ID="$agent_id" python3 -c '
import json, os, sys
row = next((a for a in json.load(sys.stdin) if a["id"] == os.environ["AGENT_ID"]), None)
print("" if row is None else (row["version"] or "?") + " " + (row["contractVersion"] or "?"))')"
  [ -n "$row" ] || fail "agent $agent_id is not in the agents' list"
  if [ -n "$EXPECT_AGENT_VERSION" ] && [ "${row%% *}" != "$EXPECT_AGENT_VERSION" ]; then
    fail "the agent that ran scan $scanned reports version ${row%% *}, not $EXPECT_AGENT_VERSION"
  fi
  echo "✓ scan $scanned claimed and submitted by agent $agent_id: version ${row%% *}, contract ${row#* }"
}

# Assigned before use: a registration refused inside `scan "$(…)"` would not stop the script.
plain_repo="$(register "{\"url\":\"git://$git_host/fixture.git\",\"branch\":\"main\",\"name\":\"scan-check\"}")"
scan "$plain_repo"
scanned_the_tree
claimed_by_the_agent
echo "✓ the composition scans: the tree reached every scanner, and each read it"

# ── Over SSH, with a managed key.
echo "── the same repository over SSH, with a deployment key registered through the API"
# The private key was piped already; it now shares stdin with the session, as one `data-raw` line —
# `json.dumps` writes its line breaks as `\n`, so the body has none of its own.
# The members are snake_case for Java, camelCase for Rust's screen route, which refuses the other spelling.
key_id="$({ bearer "$session"; body "$(DIALECT="$DIALECT" python3 -c 'import json, os, sys
private, public = ("private_key", "public_key") if os.environ["DIALECT"] == "java" else ("privateKey", "publicKey")
print(json.dumps({"name": "scan-check",
    private: open(sys.argv[1]).read(), public: open(sys.argv[2]).read().strip()}))' \
    "$work/ssh/deploy" "$work/ssh/deploy.pub")"; } \
  | curl -sf -K - -X POST -H 'Content-Type: application/json' "$base/api/v1/ssh-keys" | json 'd["id"]')"
ssh_repo="$(register "{\"url\":\"ssh://git@sshfixture/srv/fixture.git\",\"branch\":\"main\",\"name\":\"scan-check-ssh\",\"sshKeyId\":\"$key_id\"}")"
scan "$ssh_repo"
scanned_the_tree
claimed_by_the_agent
# Read through a container: the directory is 0700 and the executor's user's, not this script's.
recorded="$(docker run --rm --network none -u "$EXECUTOR_USER" --entrypoint cat -v "$executor_dir:/w:ro" "$BASE_IMAGE" \
  /w/home/.ssh/known_hosts 2>&1 || true)"
printf '%s\n' "$recorded" | grep -qF "$(cut -d' ' -f2 "$work/ssh/host_a.pub")" \
  || fail "the fixture's host key was not written to the executor's known_hosts: $recorded"
# Captured, then searched: `logs | grep -q` stops reading at the first match, `logs` dies of SIGPIPE,
# and under `pipefail` the pipeline reads as "not found" — a check that passes by breaking.
# JGit's own words, so Java's alone: Vectispire 2 clones with git, under a home private to each clone, and a
# known-hosts file it could not prepare fails the clone itself — which the scan above would have shown.
if [ "$DIALECT" = java ]; then
  logs="$("${compose[@]}" logs --no-color "$executor" 2>/dev/null)"
  case "$logs" in
    *"Creating directories for"*) fail "the executor has no writable home: JGit could not create its configuration directory" ;;
  esac
fi
echo "✓ an SSH clone with a managed key reads the tree, and the host's key is written down"

echo "── the fixture changes its host key: the next scan must be refused, not accepted"
FIXTURE_HOST_KEY=b "${compose[@]}" up -d --no-build sshfixture >/dev/null
deadline=$(( $(date +%s) + 120 ))
until [[ "$("${compose[@]}" logs sshfixture 2>/dev/null)" == *"Server listening"* ]]; do
  [ "$(date +%s)" -lt "$deadline" ] || fail "the SSH fixture did not come back with its new host key"
  sleep 2
done
changed="has changed since the last clone"
# Read off the scan in both modes. An agent hands no result back for a scan it could not run — an
# empty one would resolve the backlog — and it used to hand back nothing at all: the scan waited for
# its lease to lapse, and the refusal was in the agent's log alone. It reports the failure now, so
# the scan fails with the reason, each attempt in one poll — a lapse would take twenty minutes each.
started=$(date +%s)
scan "$ssh_repo"
printf '%s' "$detail" | CHANGED="$changed" MODE="$MODE" python3 -c '
import json, os, sys
s = json.load(sys.stdin)["scan"]; error = s["error"] or ""
problems = []
if s["status"] != "failed" or os.environ["CHANGED"] not in error:
    problems.append("a changed host key was not refused as one: " + s["status"] + " — " + error)
if os.environ["MODE"] == "agent" and "could not run on agent" not in error:
    problems.append("the agent did not report the failure: " + error)
if problems:
    print("\n".join("✗ " + p for p in problems), file=sys.stderr); sys.exit(1)'
if [ "$MODE" = agent ] && [ $(( $(date +%s) - started )) -ge 600 ]; then
  fail "the agent's failure took $(( $(date +%s) - started ))s to reach the scan: it waited for a lease, not a report"
fi
echo "✓ a changed host key is refused, and said to be one"

# Waits for scan $1's first attempt to end, and leaves its detail in $detail. Not `scan`, which waits
# for the scan to finish: a failure read as transient would take its three attempts first, six minutes.
first_attempt() {
  local ended deadline=$(( $(date +%s) + 300 ))
  while :; do
    detail="$(bearer "$session" | curl -sf -K - "$base/api/v1/scans/$1")"
    ended="$(printf '%s' "$detail" | json 'd["scan"]["attempts"] >= 1 and d["scan"]["status"] != "scanning"')"
    [ "$ended" = True ] && return
    [ "$(date +%s)" -lt "$deadline" ] || fail "scan $1 did not end its first attempt in 300s"
    sleep 2
  done
}

# ── A repository that is not there: failed at once, and why.
echo "── a repository the fixture does not serve: failed at its first attempt, nothing scheduled"
missing_repo="$(register "{\"url\":\"git://$git_host/missing.git\",\"branch\":\"main\",\"name\":\"scan-check-missing\"}")"
missing_scan="$(queue "$missing_repo")"
first_attempt "$missing_scan"
printf '%s' "$detail" | MISSING="git://$git_host/missing.git could not be found." python3 -c '
import json, os, sys
s = json.load(sys.stdin)["scan"]; error = s["error"] or ""
problems = []
if s["status"] != "failed":
    problems.append("the scan is " + s["status"] + ", not failed")
if s["attempts"] != 1:
    problems.append("it took " + str(s["attempts"]) + " attempts: a missing repository was retried")
if s["notBefore"] is not None:
    problems.append("a retry is scheduled for " + s["notBefore"])
if "another attempt would meet the same refusal" not in error or os.environ["MISSING"] not in error:
    problems.append("the reason is not that the repository could not be found: " + error)
if problems:
    print("\n".join("✗ " + p for p in problems), file=sys.stderr); sys.exit(1)'
echo "✓ a missing repository fails at its first attempt, and says it could not be found"

# ── A host that cannot be reached: back in the queue, a minute later.
echo "── a host that does not resolve: back in the queue, not before a minute after the failure"
# Over `git://` for Java; over https for Vectispire 2, where `git://` names loopback only — a name that does
# not resolve fails the same way on either transport, and is read as the same kind.
case "$DIALECT" in
  java) unreachable_url=git://unreachable.invalid/fixture.git ;;
  rust) unreachable_url=https://unreachable.invalid/fixture.git ;;
esac
unreachable_repo="$(register "{\"url\":\"$unreachable_url\",\"branch\":\"main\",\"name\":\"scan-check-unreachable\"}")"
queued_at=$(date +%s)
unreachable_scan="$(queue "$unreachable_repo")"
first_attempt "$unreachable_scan"
observed_at=$(date +%s)
printf '%s' "$detail" | QUEUED_AT="$queued_at" OBSERVED_AT="$observed_at" python3 -c '
import datetime, json, os, re, sys
s = json.load(sys.stdin)["scan"]; error = s["error"] or ""
problems = []
if s["status"] != "pending" or s["attempts"] != 1:
    problems.append("after its first attempt the scan is " + s["status"] + " at attempt " + str(s["attempts"])
                    + ", not pending at attempt 1: " + error)
if "could not reach its host" not in error:
    problems.append("the reason is not an unreachable host: " + error)
stated = re.search(r"not before (\S+): ", error)
if s["notBefore"] is None or stated is None:
    problems.append("no retry is scheduled: " + str(s["notBefore"]) + " — " + error)
else:
    def epoch(text):  # microseconds at most: what every Python 3 reads
        return datetime.datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", text).replace("Z", "+00:00")).timestamp()
    not_before = epoch(s["notBefore"])
    # The failure happened between the queueing and the observation; a few seconds of slack for the
    # clocks, and for the sentence stating the instant to the second.
    low, high = int(os.environ["QUEUED_AT"]) + 60 - 5, int(os.environ["OBSERVED_AT"]) + 60 + 5
    if not low <= not_before <= high:
        problems.append("notBefore " + s["notBefore"] + " is not a minute after the failure")
    if abs(epoch(stated.group(1)) - not_before) >= 1:
        problems.append("the sentence says " + stated.group(1) + ", the scan " + s["notBefore"])
if problems:
    print("\n".join("✗ " + p for p in problems), file=sys.stderr); sys.exit(1)'
echo "✓ an unreachable host is retried, a minute after the failure"
echo "── done in $(elapsed "$started_at")"
