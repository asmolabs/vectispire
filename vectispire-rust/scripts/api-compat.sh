#!/usr/bin/env bash
#
# The Rust API's contract against the last Vectispire 2 release: fails on a change that breaks a client of it.
#
# **Why this exists beside `tests/openapi.rs`.** That test keeps `contracts/openapi.json` equal to the document the
# code generates (`vectispire_server::openapi`); regenerating the file makes it pass again. It detects a change, it
# does not refuse a breaking one. A response field renamed in a wire type breaks the interface's clients, the CLI,
# the CI templates and every integration without touching anything else; this is where it is caught.
#
# **What it compares.** `vectispire-rust/contracts/openapi.json` at HEAD — the generated document, by that test —
# against the same file at the newest `v2.*` tag reachable from HEAD, release candidates included
# (`versionsort.suffix=-rc` puts `v2.1.0` after `v2.1.0-rc.3`; a tag on a line HEAD does not descend from is not
# what HEAD's users run). Java's 1.x tags (`v1.*`) are another API: 2.0.0 owns its contracts.
#
# **Before the first `v2.*` tag there is nothing to break**, and the run says so and passes — out loud, as a
# GitHub notice and in the log, never as a silent skip. A shallow clone is refused instead: there, no tag reachable
# says nothing about which release is last.
#
# **With what.** oasdiff at the pinned v1.33.0 digest: the rules for what breaks a client of an
# OpenAPI document are many (some 750 checks) and a hand-written diff would cover the half its author thought of.
# Its levels are adjusted below, each with its reason.
#
# **The escape hatch is a reviewed file, never a flag.** `contracts/accepted-breaks.txt` lists an intentional
# break with the tag it breaks against and why. An entry for another tag, or one that matches no break any more,
# fails the run: the list only shrinks back to empty at each release.
#
# Usage, from anywhere in the repository:
#   vectispire-rust/scripts/api-compat.sh                    # against the newest reachable v2.* tag
#   BASE_TAG=v2.0.0 vectispire-rust/scripts/api-compat.sh    # against a named one

set -euo pipefail

# Capture before `cd` to repo root so `./scripts/api-compat.sh` works from `vectispire-rust/` as well.
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

# v1.33.0 digest pinned for OpenAPI breaking-change checks.
OASDIFF_IMAGE="tufin/oasdiff@sha256:6263a96dd2ef0726c54e21fea9b8e1607eac4841add0079324b424c1f52b819c"
SPEC="vectispire-rust/contracts/openapi.json"
ACCEPTED="vectispire-rust/contracts/accepted-breaks.txt"

fail() { printf '\033[31mFAILED: %s\033[0m\n' "$*" >&2; exit 1; }

cd "$(git rev-parse --show-toplevel)"

[ -f "$ACCEPTED" ] || fail "$ACCEPTED is missing — it is the only way to accept a break, and an empty one accepts none"
[ -f "$SPEC" ] || fail "$SPEC is missing — regenerate it: VECTISPIRE_REGENERATE_CONTRACT=1 cargo test -p vectispire-server --test openapi"

if [ -z "${BASE_TAG:-}" ]; then
  [ "$(git rev-parse --is-shallow-repository)" = false ] \
    || fail "a shallow clone cannot say which release is last — the checkout needs its history and tags (fetch-depth: 0)"
  BASE_TAG="$(git -c versionsort.suffix=-rc tag -l 'v2.*' --merged HEAD --sort=-v:refname | head -n 1)"
  if [ -z "$BASE_TAG" ]; then
    # Stated, not skipped: the run passes because there is no release to break, and the log and the run's
    # summary say exactly that. The accepted-breaks file must then be empty — a break accepted against no
    # release accepts nothing, and a line written now would be read against the first tag unseen.
    if grep -Ev '^[[:space:]]*(#|$)' "$ACCEPTED" >/dev/null; then
      fail "no v2.* release yet, so $ACCEPTED must hold no entry"
    fi
    message="No v2.* release reachable from HEAD: the Rust API has no released contract to break yet. Nothing compared — passing on purpose."
    echo "::notice title=api-compat::$message"
    echo "$message"
    [ -z "${GITHUB_STEP_SUMMARY:-}" ] || echo "**api-compat**: $message" >> "$GITHUB_STEP_SUMMARY"
    exit 0
  fi
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
chmod 0755 "$WORK"

git show "$BASE_TAG:$SPEC" > "$WORK/base.json" 2>/dev/null \
  || fail "$SPEC does not exist at $BASE_TAG — every v2.* release carries it"
cp "$SPEC" "$WORK/head.json"
chmod 0644 "$WORK/base.json" "$WORK/head.json"

# oasdiff reads no comment in this file and refuses an unknown rule id, so the reasons live here:
#
#   api-operation-id-removed            an operationId is what a generated client calls; ours is the handler's
#                                       module and name (`scans_detail`), so a handler renamed is an operation
#                                       renamed for such a client
#   response-optional-property-removed  a member skipped when empty (`skip_serializing_if`) is optional in the
#                                       written contract; to a client reading it when present, its removal is
#                                       a removed field
#   response-property-type-compatible,  the raw bodies (an import's report) and the answers the contract cannot
#   response-body-type-compatible,      type (`x-vectispire-untyped`: a file, a document) are `*/*`, which oasdiff
#   request-property-type-compatible,   takes for a weakly typed medium where `string` → `integer` is harmless;
#   request-body-type-compatible        the API speaks JSON on every typed one, where it is not
#   response-media-type-name-changed    a client asks for the media type it parses
#
# and one lowered, the other way:
#
#   response-property-enum-value-added  a stored vocabulary is read leniently (`Lenient<T>`: the known values or
#                                       any string), so a client meeting a value it does not know shows it as
#                                       sent; left an error, one value added multiplies by every operation
#                                       returning the type, and a list that loud is one nobody reads
cat > "$WORK/severity-levels.txt" <<'LEVELS'
api-operation-id-removed ERR
response-optional-property-removed ERR
response-property-type-compatible ERR
response-body-type-compatible ERR
request-property-type-compatible ERR
request-body-type-compatible ERR
response-media-type-name-changed ERR
response-property-enum-value-added INFO
LEVELS
chmod 0644 "$WORK/severity-levels.txt"

# **A green check is only worth what it read**: the two documents are counted before the diff, and a run over a
# document with no operation refuses rather than passes.
python3 - "$WORK/base.json" "$WORK/head.json" "$BASE_TAG" <<'PY'
import json, sys
methods = {"get", "put", "post", "delete", "patch", "head", "options", "trace"}
for path, label in ((sys.argv[1], sys.argv[3]), (sys.argv[2], "HEAD")):
    with open(path) as f:
        doc = json.load(f)
    ops = sum(1 for item in doc.get("paths", {}).values() for m in item if m in methods)
    if ops == 0:
        sys.exit(f"FAILED: {label}'s openapi.json holds no operation — nothing would be compared")
    print(f"  {label:<14} {len(doc['paths'])} paths, {ops} operations")
PY

docker run --rm -v "$WORK:/s:ro" "$OASDIFF_IMAGE" breaking /s/base.json /s/head.json \
  --severity-levels /s/severity-levels.txt --format json > "$WORK/breaks.json" \
  || fail "oasdiff could not compare the two documents"
# The readable form, for the log; the verdict is taken from the JSON above.
docker run --rm -v "$WORK:/s:ro" "$OASDIFF_IMAGE" breaking /s/base.json /s/head.json \
  --severity-levels /s/severity-levels.txt --format text || true

python3 "$SCRIPT_DIR/api_compat_verdict.py" "$WORK/breaks.json" "$ACCEPTED" "$BASE_TAG"
