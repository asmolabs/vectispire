#!/bin/sh
# Runs the Jira Cloud ticketing suite (crates/vectispire-server/tests/jira.rs) against a real Jira Cloud instance
# and a real database (MySQL 9.4 through scripts/test-databases.sh).
#
#   VECTISPIRE_TEST_JIRA_URL=https://<site>.atlassian.net \
#   VECTISPIRE_TEST_JIRA_PROJECT=SEC \
#   VECTISPIRE_TEST_JIRA_USER=bot@example.com \
#   VECTISPIRE_TEST_JIRA_TOKEN=<api-token> \
#   scripts/test-jira.sh [extra cargo test arguments]
#
# Optional:
#   VECTISPIRE_TEST_JIRA_ISSUE_TYPE=Bug          (default: Bug)
#   VECTISPIRE_TEST_JIRA_ALLOW_PRIVATE=true      (default: false — leave false for Jira Cloud)
#
# Vectispire targets Jira Cloud REST API v3 (/rest/api/3/issue, ADF descriptions), so unlike GitLab CE there is
# no free self-hosted Docker image that serves the same API. Create a free Jira Cloud sandbox project and pass its
# credentials above; without them the suite fails and never skips.
set -eu
here="$(cd "$(dirname "$0")/.." && pwd)"

for var in \
  VECTISPIRE_TEST_JIRA_URL \
  VECTISPIRE_TEST_JIRA_PROJECT \
  VECTISPIRE_TEST_JIRA_USER \
  VECTISPIRE_TEST_JIRA_TOKEN
do
  eval "val=\${$var:-}"
  if [ -z "$val" ]; then
    echo "test-jira.sh: $var is required (see header comment for Jira Cloud setup)" >&2
    exit 2
  fi
done

"$here/scripts/test-databases.sh" mysql --features vectispire-server/jira-tests --test jira "$@"
