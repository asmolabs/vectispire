#!/bin/sh
# Runs the GitLab ticketing suite (crates/vectispire-server/tests/gitlab.rs) against a real GitLab CE and a real
# database: starts GitLab from the pinned image (or reuses the one this script started before), waits for
# /-/readiness, ensures a test group, project and short-lived API token exist, then runs the suite on MySQL 9.4
# through scripts/test-databases.sh.
#
#   scripts/test-gitlab.sh [extra cargo test arguments]
#
# The container is this script's own (`vectispire-rust-test-gitlab`): it never touches another GitLab. Omnibus runs
# trimmed for test use (Prometheus, Grafana, Registry, Pages, Mattermost and KAS disabled) so it starts with ~3-4 GB
# RAM in roughly 2-3 minutes. Keep the container running between local iterations to skip startup.
#
# Without GitLab or the database the suite fails: it never skips.
set -eu
here="$(cd "$(dirname "$0")/.." && pwd)"

# Pinned by digest, multi-arch (linux/amd64 and linux/arm64), as every image the pipelines run.
image="gitlab/gitlab-ce:19.7.0-ce.0@sha256:ee679d1bf127f7494bf39b8028193b4fab2dc71705856c19fc6f78ef94fc3716"
name=vectispire-rust-test-gitlab
port="${VECTISPIRE_TEST_GITLAB_PORT:-8929}"
case "$port" in
  ''|*[!0-9]*)
    echo "test-gitlab.sh: VECTISPIRE_TEST_GITLAB_PORT must be an integer port (1..65535)" >&2
    exit 2
    ;;
esac
if [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
  echo "test-gitlab.sh: VECTISPIRE_TEST_GITLAB_PORT must be in 1..65535" >&2
  exit 2
fi
group="vectispire-test"
project_slug="security-findings"
project="$group/$project_slug"

managed=0
if [ -z "${VECTISPIRE_TEST_GITLAB_URL:-}" ]; then
  managed=1
  if ! docker ps --format '{{.Names}}' | grep -qx "$name"; then
    docker rm -f "$name" >/dev/null 2>&1 || true
    # Matching the listen port to the published port keeps GitLab's returned web_url reachable from the host.
    omnibus="external_url 'http://127.0.0.1:${port}'
nginx['listen_port'] = ${port}
prometheus_monitoring['enable'] = false
alertmanager['enable'] = false
gitlab_exporter['enable'] = false
postgres_exporter['enable'] = false
redis_exporter['enable'] = false
registry['enable'] = false
pages_nginx['enable'] = false
mattermost['enable'] = false
gitlab_kas['enable'] = false
puma['worker_processes'] = 2
sidekiq['concurrency'] = 5
postgresql['shared_buffers'] = '128MB'"
    docker run -d --name "$name" --shm-size=256m \
      -p "127.0.0.1:$port:$port" \
      -e "GITLAB_OMNIBUS_CONFIG=$omnibus" \
      "$image" >/dev/null
  fi
  VECTISPIRE_TEST_GITLAB_URL="http://127.0.0.1:$port"
fi

# GitLab restricts /-/readiness to loopback inside the container (Docker NAT gets 404), so check it via exec
# when we manage the container, and fall back to /users/sign_in for an externally supplied URL.
ready() {
  if [ "$managed" = 1 ]; then
    docker exec "$name" curl -fsS "http://127.0.0.1:$port/-/readiness" >/dev/null 2>&1
  else
    curl -fsS "$VECTISPIRE_TEST_GITLAB_URL/users/sign_in" >/dev/null 2>&1
  fi
}

# GitLab CE Omnibus takes ~2-3 minutes on first boot.
tries=0
until ready; do
  tries=$((tries + 1))
  if [ "$tries" -gt 600 ]; then
    echo "test-gitlab.sh: GitLab at $VECTISPIRE_TEST_GITLAB_URL did not become ready within 600s" >&2
    docker logs --tail 40 "$name" >&2 || true
    exit 1
  fi
  if [ $((tries % 30)) -eq 0 ]; then
    echo "test-gitlab.sh: waiting for GitLab readiness (${tries}s)..." >&2
  fi
  sleep 1
done

if [ -z "${VECTISPIRE_TEST_GITLAB_PROJECT:-}" ]; then
  VECTISPIRE_TEST_GITLAB_PROJECT="$project"
fi

if [ -z "${VECTISPIRE_TEST_GITLAB_TOKEN:-}" ]; then
  # Provision group, project and a fresh short-lived PAT inside the container (never hardcoded or stored in git).
  token_line="$(docker exec \
    -e "VECTISPIRE_GL_GROUP=$group" \
    -e "VECTISPIRE_GL_PROJECT_SLUG=$project_slug" \
    -e "VECTISPIRE_GL_PROJECT=$project" \
    "$name" gitlab-rails runner "
    group_name = ENV.fetch('VECTISPIRE_GL_GROUP')
    project_slug = ENV.fetch('VECTISPIRE_GL_PROJECT_SLUG')
    project_path = ENV.fetch('VECTISPIRE_GL_PROJECT')
    root = User.find_by!(username: 'root')
    org = defined?(Organizations::Organization) ? Organizations::Organization.first : nil
    group = Group.find_by_full_path(group_name)
    unless group
      params = { name: group_name, path: group_name, visibility_level: Gitlab::VisibilityLevel::PRIVATE }
      params[:organization_id] = org.id if org
      res = Groups::CreateService.new(root, params).execute
      group = res.respond_to?(:payload) ? res.payload[:group] : res
    end
    raise \"group creation failed: #{group&.errors&.full_messages}\" unless group&.persisted?
    project = Project.find_by_full_path(project_path)
    unless project
      res = Projects::CreateService.new(root, name: project_slug, path: project_slug, namespace_id: group.id, visibility_level: Gitlab::VisibilityLevel::PRIVATE, issues_enabled: true).execute
      project = res.respond_to?(:payload) ? res.payload[:project] : res
    end
    raise \"project creation failed: #{project&.errors&.full_messages}\" unless project&.persisted?
    root.personal_access_tokens.where(name: 'vectispire-rust-test').destroy_all
    pat = root.personal_access_tokens.create!(name: 'vectispire-rust-test', scopes: [:api], expires_at: 2.days.from_now.to_date)
    puts \"VECTISPIRE_GITLAB_PAT=#{pat.token}\"
  " | grep '^VECTISPIRE_GITLAB_PAT=' | tail -n1)"
  VECTISPIRE_TEST_GITLAB_TOKEN="${token_line#VECTISPIRE_GITLAB_PAT=}"
  if [ -z "$VECTISPIRE_TEST_GITLAB_TOKEN" ]; then
    echo "test-gitlab.sh: failed to provision GitLab personal access token" >&2
    exit 1
  fi
fi

export VECTISPIRE_TEST_GITLAB_URL VECTISPIRE_TEST_GITLAB_PROJECT VECTISPIRE_TEST_GITLAB_TOKEN

"$here/scripts/test-databases.sh" mysql --features vectispire-server/gitlab-tests --test gitlab "$@"
