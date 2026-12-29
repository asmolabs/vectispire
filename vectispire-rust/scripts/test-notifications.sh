#!/bin/sh
# Runs the live notification webhook suite (crates/vectispire-server/tests/notifications_live.rs) for any
# combination of Discord, Slack, Microsoft Teams and generic signed webhooks.
#
#   VECTISPIRE_TEST_DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/... \
#   VECTISPIRE_TEST_SLACK_WEBHOOK_URL=https://hooks.slack.com/services/... \
#   VECTISPIRE_TEST_TEAMS_WEBHOOK_URL=https://... \
#   VECTISPIRE_TEST_WEBHOOK_URL=https://... \
#   scripts/test-notifications.sh [extra cargo test arguments]
#
# Optional:
#   VECTISPIRE_TEST_WEBHOOK_SECRET=...
#   VECTISPIRE_TEST_WEBHOOK_ALLOW_PRIVATE=true   (for a local generic webhook receiver)
#   VECTISPIRE_TEST_PUBLIC_URL=https://vectispire.example
#
# Without at least one webhook URL the suite fails and never skips.
set -eu
here="$(cd "$(dirname "$0")/.." && pwd)"

if [ -z "${VECTISPIRE_TEST_DISCORD_WEBHOOK_URL:-}" ] \
  && [ -z "${VECTISPIRE_TEST_SLACK_WEBHOOK_URL:-}" ] \
  && [ -z "${VECTISPIRE_TEST_TEAMS_WEBHOOK_URL:-}" ] \
  && [ -z "${VECTISPIRE_TEST_WEBHOOK_URL:-}" ]; then
  echo "test-notifications.sh: set at least one of VECTISPIRE_TEST_{DISCORD,SLACK,TEAMS,WEBHOOK}_WEBHOOK_URL" >&2
  exit 2
fi

cd "$here"
cargo test --locked -p vectispire-server --features notification-live-tests --test notifications_live "$@"
