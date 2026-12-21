# 04 — Runtime and deployment

What a deployment is allowed to be, what it refuses at startup, how load and failures are shaped,
and how multiple instances coordinate.

## Single-process embedded worker vs remote agents

There is one control-plane binary (`vectispire`) and one switch, `VECTISPIRE_EMBEDDED_WORKER`,
deciding whether the control plane also executes containers locally:

| | Embedded worker (`true`, default) | Remote agents (`false`) |
|---|---|---|
| Who holds Docker / Kubernetes access | the control plane (`BuiltInWorker` + `Reports`) | each `vectispire-agent` |
| Who reaches the database | the control plane | the control plane, **only** |
| Who holds `ENCRYPTION_KEY` / Vault token | the control plane | the control plane, **only** |
| What an agent receives | — | an `agent`-scoped key and X25519-sealed per-scan material |

When `VECTISPIRE_EMBEDDED_WORKER=false`, `main.rs` constructs `BuiltInWorker::off()` and
`Reports::of_instance(None, …)` so `POST /api/v1/projects/{id}/reports` refuses with `409
report-executor-unavailable` instead of queueing work nobody claims, and the `built-in-worker` and
`report-worker` background jobs explicitly mark themselves idle via `Pulse::idle`.

Remote agents (`vectispire-agent`) choose their executor once at startup via
`VECTISPIRE_AGENT_EXECUTOR` (`docker` by default, or `kubernetes` per
[decision 0045](decisions/0045-on-a-cluster-without-docker-agents-run-each-scanner-as-a-pod.md)). They receive work by HTTP long polling
([0003](decisions/0003-long-polling-for-agents.md)) over HTTPS (plain HTTP is refused for any
non-loopback URL), announce `agent::CURRENT` at `POST /api/v1/agent/hello` (served over the range
`OLDEST_SERVED..=CURRENT`, answering `409 ContractMismatch` fatally outside it), and report
failures via `POST /api/v1/agent/jobs/{id}/failure`.

- **Docker sidecar in Helm (`docker:dind`)**: agent pods in Kubernetes may run either the
  Kubernetes pod executor (each scanner step as a `restricted` Pod with `activeDeadlineSeconds` and
  `terminationGracePeriodSeconds: 0`) or a `docker:dind` sidecar (`privileged`; `dind-rootless`
  fails Helm rendering unless explicitly acknowledged because uid 1000 cannot read root-owned
  workspaces, decision 0038).
- **Agent graceful drain (`settle()`)**: on `SIGTERM` / Ctrl-C, the agent stops claiming new work,
  waits up to `VECTISPIRE_AGENT_DRAIN_TIMEOUT` (60 s default) for active scans, interrupts any
  remaining runs to clean up containers/pods and send signed transient failure reports (15 s report
  grace), and then calls `agent.executor().settle(15 s)` to await all pending container/pod removals.

### A scan that could not run

Agent failure reports, built-in worker failures, and lapsed leases all pass through
`dispatch::end_attempt` and `domain::failure::FailureKind`: a **permanent** failure fails the scan
immediately; a **transient** failure requeues it with `t_scan.not_before` back-off (1 min, 5 min,
15 min). On the agent side, failed claims back off exponentially up to 2 minutes with jitter.

## Single-authority startup validation (`Config`)

`vectispire_server::config::Config` reads every environment variable and `/run/secrets/<NAME>` /
`<NAME>_FILE` secret once at startup before binding the listening socket:

- **Required custody & database**: refuses loudly without `VECTISPIRE_DB_URL` or without sealing
  custody (`ENCRYPTION_KEY` or `VECTISPIRE_ENCRYPTION_KMS_TYPE=vault`, where `Transit::start` verifies
  the Transit key before serving). A plain-HTTP `VECTISPIRE_ENCRYPTION_VAULT_ENDPOINT` is refused
  unless Vault is on this machine: the token and every sealed secret would cross the network in clear.
- **Database TLS**: a root certificate given (`VECTISPIRE_DB_SSL_ROOT_CERT`) implies
  `verify-identity` unless `VECTISPIRE_DB_SSL_MODE` says otherwise; a connection whose certificate is
  not checked is logged as a warning at every start, except to a database on this machine.
- **Pool & timeouts**: `VECTISPIRE_DB_POOL_SIZE` (default 16, valid `1..=1000`),
  `VECTISPIRE_DB_STATEMENT_TIMEOUT` (defaults to the 60 s request deadline; disabled on the
  two-connection migration pool), `VECTISPIRE_TRUSTED_PROXIES` (empty by default, validated at
  start), `VECTISPIRE_METRICS_SCRAPE_TOKEN` (≥ 32 chars if set).
- **Startup security checks**: `VECTISPIRE_BOOTSTRAP_PASSWORD` is validated through
  `NewPassword::parse` when creating the first user; `VECTISPIRE_BREACHED_PASSWORDS_FILE` is opened
  and format-checked before serving; `VECTISPIRE_CLAMAV_ADDRESS` is tested at start with `PING` and
  a stream equal to the largest upload ceiling (32 MiB) so an undersized `StreamMaxLength` stops
  boot instead of failing user uploads. The variable stays optional for the binary; the Helm chart
  refuses to render without `clamav.address` unless `clamav.acknowledgeUnscanned: true` says uploads
  may be stored unscanned — an omission must not be what decides it.

## Database

**Two database engines (MySQL — 8.4 LTS and 9.x — and PostgreSQL — 17 and 19)** are supported and
exercised identically in CI (`scripts/test-databases.sh`), selected by `VECTISPIRE_DB_URL`. SQLite
is unsupported and refused. Legacy Java 1.0 databases are refused at startup with instructions to
run `vectispire migrate`.

## Request pipeline and class-isolated load shedding (`pipeline.rs`)

Every HTTP request traverses `pipeline::layered` from outside in:

1. **`x-request-id`**: preserves a clean client token (≤ 64 chars) or generates a UUID, echoed on
   every response and attached as `correlationId` on 500 problems.
2. **Structured tracing span & security headers** (`headers::security_headers`) and **Prometheus
   metrics** (`metrics`) + **panic catcher** (maps panics to 500 `unexpected-failure`).
3. **Client address & bearer ceiling** (`client_address`, `bearer_ceiling`).
4. **Class-isolated load shedding (`admission_of`)**: total in-flight concurrency defaults to
   `4 × pool_size` (**64** for a pool of 16; `VECTISPIRE_MAX_CONCURRENT_REQUESTS`), returning `503
   Retry-After: 1` when full:
   - **Probes and metrics** (`/actuator/health*`, `/actuator/prometheus`) are **never shed**.
   - **Sign-in routes** (`SIGN_IN_ROUTES`) hold their own reserved permit pool (`max(4, bound / 8)`),
     isolating login Argon2id derivations from dashboard/UI traffic.
   - **Agent long-polls** (`WAITING_ROUTES`) have an independent cap (`1,024`) and acquire a look
     permit only while inspecting the queue, releasing it via `pipeline::Hold` while sleeping
     between polls so UI saturation never starves the agent fleet.
5. **Deadlines & `ReadBy`**: standard routes time out at **60 s**; document exports, PDFs, and
   uploads listed in `LONG_ROUTES` get **10 min** (`VECTISPIRE_LONG_REQUEST_TIMEOUT`). `ReadBy`
   enforces the same deadline while reading the request body.
6. **Detachment (`detach` and `detach_future`)**: state-changing methods (`POST`/`PUT`/`PATCH`/
   `DELETE`) run in detached tasks via `pipeline::detach`, and OIDC `GET /login/oauth2/code/oidc`
   detaches its `sign_in` transaction via `pipeline::detach_future`. Each detached task keeps its
   load permit until completion, runs under the process's `TaskTracker`, and is bounded by `Cut` at
   `2 × deadline` (auditing `REQUEST_CUT` if cut) so client disconnects never abort an audit append
   after a database commit.

## 22 supervised background jobs (`maintenance::JOBS`) and health probes

All **22 background jobs** (`outbox-relay`, `lease-reclaim`, `triage-expiry`, `housekeeping`,
`scan-scheduler`, `ticket-sweep`, `forge-discovery`, `forge-token-watch`, `change-reviews`,
`compliance-history`, `owasp-weekly`, `threat-feeds`, `posture-digest`, `checklist-reminders`,
`built-in-worker`, `credentialed-backlog`, `report-worker`, `report-run-sweep`,
`report-evidence-retention`, `vault-token`, `audit-anchoring`, `audit-held`) are started together by
`maintenance::spawn` under `maintenance::supervise`:

- **Supervision & `Pulse`**: each job beats `Pulse::beat(next_within)` at every pass or declares
  `Pulse::idle()` when inactive by design. Any panic or unannounced return restarts the job with
  exponential backoff (1 s doubling to 5 min) and marks readiness `DOWN` until stable for 2 min. A
  job overdue past `3 × next_within + 5 min` is flagged stalled.
- **Per-run worker tasks (`spawn_in_slot` & `LeaseKeeper`)**: `forges::worker` and `reports` run
  individual jobs under `maintenance::spawn_in_slot`, which wraps tasks in `AbortOnDrop` so panics
  or shutdown cancellation unwind `LeaseKeeper` drop guards and release semaphore permits cleanly.
- **Multi-instance coordination**: `scan-scheduler` coordinates via `t_leader_lease` (`scheduler`)
  plus per-target row locks; `outbox-relay`, `forge-discovery`, `change-reviews`, `report-worker`,
  `ticket-sweep`, `threat-feeds`, and `built-in-worker` use conditional database claims;
  `housekeeping`, `compliance-history`, `owasp-weekly`, and `audit-anchoring` are idempotent or
  key-arbitrated; `audit-held` moves each held audit entry by deleting its row under the chain's
  lock, so two instances chain it once.
- **Liveness vs readiness (`routes::health`)**:
  - `/actuator/health/liveness` fails **only** when a supervised job stalls — never on a database
    outage or during crash-loop restarts.
  - `/actuator/health` (readiness) reports `DOWN` on database failure, crash-looping/stalled jobs,
    or a refused Vault token (`Kms::token_refused`), and stays `UP` if ClamAV is down (uploads
    already fail closed with `503 antivirus-unavailable`). Neither probe is ever shed.

## 75 s graceful shutdown and Helm 90 s grace

On `SIGTERM` or Ctrl-C (`main.rs`), the control plane executes an ordered 75-second drain:

1. **HTTP listener (`SHUTDOWN_GRACE = 35 s`)**: cancels the shutdown token and waits up to 35 s for
   in-flight HTTP requests (exceeding the 30 s agent long-poll) before dropping remaining sockets.
2. **Background jobs (`JOBS_GRACE = 10 s`)**: `maintenance::stop` aborts/awaits all 22 supervisors.
3. **Detached tasks & audit appends (`TASKS_GRACE = 15 s`)**: `pipeline::drain` closes and awaits
   the `TaskTracker` holding detached mutations, OIDC completions, and audit writes.
4. **Container removals (`REMOVALS_GRACE = 15 s`)**: `tokio::join!(worker.settle(15 s),
   reports.settle(15 s))` waits for any in-flight Docker container cleanups from cancelled runs.

In `deploy/helm/vectispire/`, `terminationGracePeriodSeconds` defaults to **90** (schema minimum 75)
for the control plane and `agents.shutdown.drainTimeoutSeconds + 15 + marginSeconds` (**90** s) for
agents so Kubernetes never sends `SIGKILL` mid-drain.

## Metrics, containers, and Compose

- **Prometheus (`GET /actuator/prometheus`)**: requires `VECTISPIRE_METRICS_SCRAPE_TOKEN` (≥ 32
  chars, constant-time `Scraper` extractor). Never shed; database queue/agent counts are bounded to
  2 s (`vectispire_database_counts_up 0` if timed out, absent rather than zero). Labels use matched
  route templates (`MatchedPath`), never raw identifiers.
- **Container images & Compose**: `vectispire-rust/Dockerfile` and `Dockerfile.agent` build on
  `debian:trixie-slim` with `git` and `openssh-client` as uid/gid `1000:1000`, using `vectispire
  probe` as `HEALTHCHECK` (no `curl`/`wget`). `docker-compose.yml` deploys the Rust images, named audit
  mirror volume, `work` directory mounts, and a Caddy TLS proxy (`agent-tls`) isolating `/api/v1/agent/*`.
  The control plane's port is plain HTTP, so Compose publishes it on `127.0.0.1` by default
  (`VECTISPIRE_PUBLISH_ADDRESS`) for a TLS proxy on the host; `0.0.0.0` is set knowingly. Release tags (`2.Y.Z`, `2.Y`,
  `2`) never move `latest`.
