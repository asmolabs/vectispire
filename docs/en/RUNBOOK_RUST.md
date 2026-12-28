# Operating Vectispire 2 (Rust): runbook

For whoever is on call for a Vectispire 2 installation. It says how to start and stop it, which
variables it needs, what each probe judges, what a `503` means, and — one sheet each — what to do for the
failures already met: Vault, ClamAV, the database, MySQL's error 1615, a full disk, an agent that claims
nothing. To convert a Java installation, see [`SWITCH_TO_RUST.md`](SWITCH_TO_RUST.md); for backups and the
encryption key, [`BACKUP_AND_RESTORE_RUST.md`](BACKUP_AND_RESTORE_RUST.md) and [`KEY_ROTATION_RUST.md`](KEY_ROTATION_RUST.md).

**How this page was written.** Every statement was read in the code or the configuration, and the file
is named beside it (paths from the repository's root). What could not be found is said as such, and the
places where the documentation and the code disagree are gathered in
[Known gaps](#known-gaps-between-the-documentation-and-the-code): **when they disagree, the code is right.**
Nothing here was run for this page — no build, no container.

Logs are JSON, one object per line, on standard output (`tracing_subscriber … .json()`,
`vectispire-rust/crates/vectispire-server/src/main.rs`). The level is read from `RUST_LOG` (default `info`).
A request's `request_id` is the `x-request-id` header of its answer
(`crates/vectispire-server/src/http/pipeline.rs`): ask the person who met an error for it, and filter the log on it.

## 1. Starting and stopping

### What starts, in order

`main.rs` does this, and the first step that fails ends the process with the error printed:

1. **Configuration** (`Config::from_env`): a variable that is refused stops the start with a sentence naming
   it (`the configuration stops the start`).
2. **Encryption keys**: **a start that serves needs a key that seals** — `ENCRYPTION_KEY` (or `ENCRYPTION_KEY_FILE`, or
   `/run/secrets/ENCRYPTION_KEY`), or Vault Transit. Without either, the configuration refuses the start and names `ENCRYPTION_KEY`
   with the command that generates one; `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS` alone opens old values and seals none, so it is refused too
   (`config.rs`, `sealing_custody`). The one start without `ENCRYPTION_KEY` is under Vault, and the log says so
   (`ENCRYPTION_KEY is not set: Vault Transit seals every new secret…`, `main.rs`).
3. **Migrations**, on a connection of their own with no statement timeout; a changed, failed or out-of-order
   migration, a database that is not Vectispire's, or a conversion left unfinished stops the start
   (`crates/vectispire-storage/src/migration/migrate.rs`). The log says `schema up to date` with the number applied.
4. **Key custody** (Vault, when configured): checked at start, see [Vault](#41-vault-unreachable-or-its-token-refused).
5. **Antivirus** (ClamAV, when configured): checked at start, see [ClamAV](#42-clamav-absent-or-its-signatures-stale).
6. The audit mirror, the first administrator, the signing key, the listener, the background jobs
   (`background jobs started`, then `listening`).

`starting` is logged with the configuration at `info` — secrets are redacted types (`Secret`), not text.

### Variables a start needs

| Variable | What happens without it | Source |
|---|---|---|
| `VECTISPIRE_DB_URL` | **required**: refused at start with a sentence naming it (`is not set: name the database, e.g. jdbc:mysql://db:3306/vectispire…`) — Java's fallback to `localhost:3306` is gone | `crates/vectispire-server/src/config.rs` (`database_url`) |
| `VECTISPIRE_DB_USER` | defaults to `vectispire` | `config.rs` (`database_url`) |
| `VECTISPIRE_DB_PASSWORD` | empty | `config.rs` (`database_url`) |
| `VECTISPIRE_DB_POOL_SIZE` | optional: the serving pool's connections, **16** by default, **1 to 1000** — `0` or above 1000 stops the start | `config.rs` (`pool_size`, `DEFAULT_POOL_SIZE`, `MAX_POOL_SIZE`) |
| `VECTISPIRE_METRICS_SCRAPE_TOKEN` (or `_FILE`) | optional: without it **nobody** can read `/actuator/prometheus`; with it, at least 32 characters | `config.rs`, `crates/vectispire-server/src/http/metrics.rs` |
| `ENCRYPTION_KEY` | **required to serve**, unless Vault Transit seals (above); a value that is surely a mistake — a template's placeholder (`CHANGE_ME_…`), a password-length passphrase — is refused too, naming the setting | `main.rs`, `config.rs` (`encryption_keys`) |
| `VECTISPIRE_BOOTSTRAP_USERNAME` and `VECTISPIRE_BOOTSTRAP_PASSWORD` | both set: the first administrator is created if none exists; either missing: nothing is created | `config.rs`, `crates/vectispire-server/src/cli/bootstrap.rs` |
| `VECTISPIRE_PUBLIC_URL` | required once single sign-on is configured (`https://…`; plain `http://` on `localhost` only) | `config.rs`, [`SWITCH_TO_RUST.md`](SWITCH_TO_RUST.md) |
| `VECTISPIRE_PORT` | defaults to `3180`; the control plane listens on `0.0.0.0` | `config.rs` |

Every secret can be given as the variable, as `<NAME>_FILE` naming a file, or as `/run/secrets/<NAME>`
(a variable wins), its trailing newline cut (`config.rs`, `read_secret`). The optional settings
(`VECTISPIRE_REQUEST_TIMEOUT`, `VECTISPIRE_MAX_CONCURRENT_REQUESTS`, `VECTISPIRE_CLAMAV_ADDRESS`,
`VECTISPIRE_ENCRYPTION_KMS_TYPE`, …) are read in `config.rs`; the database's accounts and TLS are in
[`SWITCH_TO_RUST.md`](SWITCH_TO_RUST.md#database-accounts-and-their-privileges).

### With Docker Compose

Vectispire 2 runs directly from [`docker-compose.yml`](../../docker-compose.yml) (images `ghcr.io/asmolabs/vectispire:2.0.0-rc.1` and `ghcr.io/asmolabs/vectispire-agent:2.0.0-rc.1`), with secrets as files, `docker-socket-proxy`, `db`, `clamav`, and the agent's Caddy TLS link (`agent-tls`):

```bash
docker compose up -d
docker compose --profile with-agent up -d   # with the agent
docker compose logs -f control-plane        # the JSON log
docker compose ps                           # `healthy` is the HEALTHCHECK, below
docker compose stop control-plane           # SIGTERM, see "Stopping"
```

**Convert first**: started on a legacy Java 1.0 database,
the control plane refuses and names `vectispire migrate` ([`SWITCH_TO_RUST.md`](SWITCH_TO_RUST.md#3-convert)). The composition sets `TMPDIR` and
`HOME` to `${VECTISPIRE_WORK_DIR:-/var/lib/vectispire/work}`: the scans' workspaces are created there and handed to the Docker daemon as binds.
It makes `MYSQL_PASSWORD`, `MYSQL_ROOT_PASSWORD`, `ENCRYPTION_KEY` and `VECTISPIRE_BOOTSTRAP_PASSWORD` required (`:?`): Compose
refuses to render without them.

The image's health check is the binary asking itself: `HEALTHCHECK --interval=30s --timeout=5s --start-period=40s CMD ["vectispire", "probe"]`
(`vectispire-rust/Dockerfile`; the overlay repeats it for the service). `vectispire probe` requests `GET /actuator/health` on
`127.0.0.1:$VECTISPIRE_PORT` (3180 by default), waits 4 seconds at most, exits `0` on a `200` and `1` otherwise
(`crates/vectispire-server/src/cli/probe.rs`). The image has no `curl` and no `wget` on purpose; from outside, use your own client on the published port.
**Not shown by anything in this repository: this composition run as a whole in production** — say so in your change record.

### With Helm

The chart (`deploy/helm/vectispire/`, version `2.0.0-rc.1`) deploys **Vectispire 2's images only**, by the digests the release notes name: the
chart leaves `image.digest` and `agents.image.digest` empty until the release has pushed them, and refuses to render without them. Java's 1.0 is
deployed by the 1.0 chart, from its own tag. Its pieces: `database.caCert` (the database's CA as PEM, named by `VECTISPIRE_DB_SSL_ROOT_CERT`),
`agents.caBundle` (`VECTISPIRE_TLS_CA_BUNDLE`), the secret files under the names the binaries read; the mail relay's and the OIDC provider's CA
go in `extraEnv`. `scripts/check-chart.sh` renders and refuses it in CI (`chart` job); an install with two accounts was run on k3d on 2026-12-21.

**Schema first, under its owner.** Each pod starts with an init container, `upgrade-schema`, under `database.owner` (the schema's owner, whose
password is mounted there alone); the control plane then serves under `database.user`, the application's account. A failed upgrade keeps the pod
from starting: read `kubectl logs <pod> -c upgrade-schema`, then restore the backup or fix and start again. `database.acknowledgeSingleAccount`
removes the init container for an installation whose single account owns the schema. From a 1.0 chart release, `helm upgrade
--reset-then-reuse-values`: `--reuse-values` carries the previous chart's Java keys, which the schema refuses.

The stop grace is set to cover the Rust stop: `terminationGracePeriodSeconds` (`values.yaml`, "How long Kubernetes waits between SIGTERM and SIGKILL").

### Stopping

On `SIGTERM` or Ctrl-C (`main.rs`) the process, in order:

1. stops accepting connections and gives the requests in flight **35 s** (`SHUTDOWN_GRACE`; an agent's long poll is up to 30 s);
2. stops the background jobs, waiting **10 s** (`JOBS_GRACE`);
3. waits **15 s** for the changes whose client went away and the audit entries still being written (`TASKS_GRACE`);
4. waits **15 s** (`REMOVALS_GRACE`) in parallel (`tokio::join!(state.work.worker.settle(REMOVALS_GRACE), state.work.reports.settle(REMOVALS_GRACE))`) for both the built-in worker's scanner containers and the report plugin containers a stopped run left to settle;
5. logs `stopped`.

That is up to **75 s**. A supervisor that kills earlier — Docker's default stop timeout is 10 s, Kubernetes' is
30 s — can cut a change between its commit and its audit entry, the case step 3 exists for. With Compose, give
the service a `stop_grace_period` of at least `90s`; with Helm, the chart's value already covers it.
The agent drains its running scans up to `VECTISPIRE_AGENT_DRAIN_TIMEOUT` and reports each unfinished one as a
transient failure, which puts it back in the queue at once (`values.yaml`, `agents.shutdown`).

**Upgrading** a version: stop every instance, run `vectispire upgrade-schema` with the owner's account, start
the instances ([`SWITCH_TO_RUST.md`](SWITCH_TO_RUST.md#database-accounts-and-their-privileges)).
That path is drilled before a release goes out: `vectispire-rust/scripts/upgrade-drill.sh` (the `upgrade-drill` job of
`.github/workflows/rust.yml`) has the previous release write accounts, targets, sealed secrets, keys, imported
issues, triage decisions and audit entries through its API, starts the new image on the same database, and fails
on any field that does not read back the same — unless `vectispire-rust/upgrade/accepted-rewrites.txt` declares
the migration that rewrites it, which the release notes then name.

## 2. The probes

Three, all `GET`, all anonymous (`ANONYMOUS`, `crates/vectispire-server/src/http/auth.rs`), registered in `crates/vectispire-server/src/routes/platform.rs` (`health_routes`)
and **never shed** (`pipeline.rs`, `shed`: an instance at its limit is busy, not down, and a shed probe would have it killed). The answer is
`{"status":"UP"}` with 200 or `{"status":"DOWN"}` with 503, nothing else: **what failed is in the log, never in the answer**
(`crates/vectispire-server/src/routes/platform/health.rs`).

| Route | Asks | `DOWN` (503) when | Used by |
|---|---|---|---|
| `/actuator/health/liveness` | whether only a restart would help | a background job is **stalled**: its next pass is more than 3 times overdue, plus 5 minutes (`LIVENESS_FACTOR`, `LIVENESS_SLACK`, `crates/vectispire-server/src/jobs/maintenance.rs`). **Nothing else — the database is not asked**, and a crash-looping job is not a reason (its supervisor restarts it with a back-off) | the chart's `startupProbe` and `livenessProbe` (`deployment.yaml`) |
| `/actuator/health/readiness` | whether to route requests here | a job is stalled, **or** crash-looping, **or** Vault refuses the token of the key custody (`health: Vault refuses the token of its custody`, error), **or** the database does not answer (`select 1`) | the chart's `readinessProbe` |
| `/actuator/health` | the same as readiness — `readiness` is its answer under Kubernetes' name | as readiness | the image's `HEALTHCHECK` (`vectispire probe`), Compose |

Log lines: `health: background jobs have stopped beating — hung on a pass` (error, stalled), `health: background jobs are failing`, `jobs=[…]` (warn,
crash-looping), `health: the database does not answer` with the cause (warn). The jobs supervised are `outbox-relay`, `lease-reclaim`,
`triage-expiry`, `housekeeping`, `scan-scheduler`, `ticket-sweep` and others (`maintenance.rs`, `JOBS`); the name in the line is the one to look for.

What none of them judges — all read `UP`:

- **ClamAV.** The probes do not ask clamd on purpose (`antivirus.rs`, header comment; `vectispire-rust/ARCHITECTURE.md`): an instance whose clamd stopped serves
  everything but uploads.
- **Migrations.** They ran before the listener opened: an answer means they finished, a start that failed never answers.
- **The agents.** A control plane with no agent connected is `UP`.

Consequence for Kubernetes: a **database outage, or a Vault token refused, takes the pod out of the service** (readiness `DOWN`) **without restarting it**
(liveness stays `UP`: a restart fixes neither); a job hung on an await restarts it. With Compose there is the one health check, so an unhealthy container means any of the three.

### Metrics

`GET /actuator/prometheus` (Prometheus text format, `crates/vectispire-server/src/http/metrics.rs`) is the diagnostic for what the probes do not say. **Only the
holder of `VECTISPIRE_METRICS_SCRAPE_TOKEN[_FILE]`, sent as a bearer token, can read it** — no session, API key or agent key — and without the
variable nobody can: the answer is the 401 of any route without a credential. It is never shed. Labels are route templates, never raw paths. Gauges worth
looking at in an incident: `vectispire_scans_queued` and `vectispire_scans_running` (the queue), `vectispire_agents_known`, `…_enabled` and `…_online`
(the agents), `vectispire_db_pool_open_connections`, `…_idle_connections` and `…_max_connections` (the pool), `vectispire_http_requests_in_flight` against
`vectispire_http_max_in_flight` (the shedding bound), `vectispire_http_requests_shed_total` by `class` (`general`, `sign_in`,
`agent_poll`: the refusals of [section 3](#3-a-503-and-load-shedding)), `vectispire_agent_polls_waiting` and
`vectispire_agent_poll_checks_skipped_total` (the agents' long polls, which hold no permit while they wait),
`vectispire_http_requests_total` by status and `vectispire_http_request_duration_seconds` (latencies). A scan queue that grows while `agents_online` is 0 is [sheet 4.6](#46-an-agent-that-claims-nothing).

```bash
curl -s -H "Authorization: Bearer $(cat /path/to/scrape-token)" http://localhost:3180/actuator/prometheus | grep -E '^vectispire_(scans|agents|db_pool)'
```

## 3. A `503`, and load shedding

A `503` from the control plane is one of five things. The body is `application/problem+json` with
`code: "unavailable"` (`ProblemCode::Unavailable`) and a `detail` that tells them apart:

| `detail` | Cause | `Retry-After` | Source |
|---|---|---|---|
| `The service is at capacity. Try again in a moment.` | **Load shedding**: `VECTISPIRE_MAX_CONCURRENT_REQUESTS` requests (default **four per pool connection**, 64 for the default pool of 16) are already in flight — or, on a sign-in route, the sign-in's own bound (an eighth of that, at least 4) is full | 1 s | `pipeline.rs` (`shed`) |
| `The service is busy. Try again in a few seconds.` | the database pool (`VECTISPIRE_DB_POOL_SIZE`, 16 by default) had no free connection | 5 s | `error.rs` (`Busy::PoolExhausted`) |
| `The request needed longer than the database allows one statement, and was stopped.` | a statement ran past `VECTISPIRE_DB_STATEMENT_TIMEOUT` (default: the request deadline; `0` none) | none | `error.rs`, `config.rs` |
| `The request took longer than 60 seconds and was stopped.` (or `… its answer was abandoned; the change it asked for may still complete. Check before repeating it.`) | the **deadline**: `VECTISPIRE_REQUEST_TIMEOUT` (default 60 s), or `VECTISPIRE_LONG_REQUEST_TIMEOUT` (default 600 s) on `LONG_ROUTES` — rendered documents/exports (including `GET /api/v1/audit-log/dossier.zip`), imports/uploads (including checklist template uploads), forge imports (`POST .../forge-connections/{id}/imports`), rule-set catalogue import (`POST .../rule-sets/catalogue`), AI advisor & OWASP review (`POST .../ai-advisor/explain/{issue,cve}`, `POST .../owasp-review`), and threat-intel/EPSS sync (`POST .../threat-intel/sync`, `POST .../epss/sync`) | none | `pipeline.rs` (`deadline`, `LONG_ROUTES`) |
| `The request ran past … and was stopped; the change it asked for may be partly applied.` | a detached change ran past **twice** its deadline and was cut (error log `a detached change ran past its bound and was stopped`) | none | `pipeline.rs` (`DETACHED_FACTOR`) |

Also a 503, from other causes: `antivirus-unavailable` ([ClamAV](#42-clamav-absent-or-its-signatures-stale)) and an
`unavailable` naming Vault ([Vault](#41-vault-unreachable-or-its-token-refused)).

**How shedding works** (`pipeline.rs`). Every request takes a permit before its route. When none is left, the answer is the
503 above *at once* — there is no queue, because a queue that grows ends with every request timing out.
**The bound follows the pool**: unset, `VECTISPIRE_MAX_CONCURRENT_REQUESTS` is four times `VECTISPIRE_DB_POOL_SIZE`. A request holds
its connection for part of its life only, so a few per connection keep the pool busy; more only queue for a connection, and pay
the pool's ten-second acquire wait before their 503. Until 2.0.0 the bound was a constant 1,024 over a pool of 16: under
saturation the load test held 356 requests in flight, every list took 10 to 17 s, and not one request was shed
([`LOAD_TEST_RUST.md`](LOAD_TEST_RUST.md) §3.4). Four classes (`pipeline::admission_of`):

- the three probes and the metrics are never shed: an overloaded instance still says it is alive;
- **the sign-in** (`/api/v1/auth/login`, `…/methods`, `…/mfa/verify`, `…/session/exchange`, single sign-on's start and
  callback) has a bound of its own, an eighth of the general one and at least 4: a saturated instance still lets people
  sign in, and a flood of sign-ins — each a password derivation — cannot take it;
- **the agent's long poll** (`GET /api/v1/agent/jobs`) is admitted to *wait*, not to work: it holds a permit of the
  agents' own bound (an eighth of the general one, at least 4) only while it looks at the queue, a second apart, and none
  while it waits. A look that bound refuses — the first included — is skipped and counted
  (`vectispire_agent_poll_checks_skipped_total`), not answered 503: the poll waits on and ends 204 as an empty queue's
  would. A poll is refused on arrival only past 16 waiting polls per general permit (1,024 by default,
  `vectispire_agent_polls_max_waiting`). Fifty idle agents used to hold fifty general permits for thirty seconds each, and
  people saturating the interface kept the agents from the queue;
- everything else shares the general bound.

A request that
may change something (any method but `GET`, `HEAD`, `OPTIONS`, `TRACE`) runs in a task of its own and **keeps its
permit until the work ends**, not until its answer is sent — so a client that posts and disconnects over and over
fills the bound with abandoned changes and is shed like any other. In addition, the OIDC callback
`GET /login/oauth2/code/oidc` detaches its sign-in and audit commit onto `state.work.tasks` via
`pipeline::detach_future` with `Cut` deadline enforcement (`single_sign_on.rs`), so database commits and audit entries
stay atomic across client disconnects. A shed request writes
`a request was shed: the instance is at its limit` (warn, with `limit` and `class`) and counts in
`vectispire_http_requests_shed_total{class=…}`.

**Confirm** which one it is:

```bash
# the answer says which: its `detail` and `Retry-After`
curl -s -i -H 'Authorization: Bearer …' https://vectispire.example.org/api/v1/<route> | head -20
# the log: shedding, pool, deadline, cut changes
docker compose logs control-plane | grep -E 'was shed|could not serve a request in time|ran past'
```

Every answered request logs `answered` with `status` and `latency_ms` on its span; a 5xx is logged at warn.

**Remedy.**

- *At capacity, persistently*: something holds the permits. Look at `latency_ms` of the slow routes: a client
  that exports in a loop, or a slow database. Waiting agents are not it — they hold no permit while they wait
  (`vectispire_agent_polls_waiting` counts them apart). Raise the pool with the database's headroom, and the bound follows
  it; set `VECTISPIRE_MAX_CONCURRENT_REQUESTS` yourself only after finding the cause, and keep it within a few times the
  pool — a bound far above it queues requests for a connection instead of refusing them, which is the latency this
  shedding exists to prevent. A burst that clears is shedding working as designed; clients retry after `Retry-After`.
- *Skipped looks climbing* (`vectispire_agent_poll_checks_skipped_total`): the agents look faster than the instance
  serves their claims — the database pool is saturated (`…_idle_connections` at 0). Work is handed out late, not lost; the
  fix is the pool's or the database's, as for *pool exhausted* below. `class="agent_poll"` refusals mean more than the
  cap of polls at once: a client opening polls in a loop with an agent's key — revoke the key.
- *`class="sign_in"` refusals*: more people (or a script) signing in at once than an eighth of the bound. A burst at
  nine o'clock clears in seconds; a steady count is a client looping on the sign-in — the sign-in throttle
  (`VECTISPIRE_SECURITY_LOGIN_ATTEMPTS_PER_WINDOW`) answers 429 per account and address, this bound the rest.
- *Pool exhausted*: the pool is `VECTISPIRE_DB_POOL_SIZE` (16 by default, 1 to 1000; `config.rs`). A database that is slow holds connections,
  so fix the database first ([sheet 4.3](#43-database-unreachable-or-migrations-failing)); raise the size only if the database has headroom for more
  connections. `vectispire_db_pool_open_connections`, `…_idle_connections` and `…_max_connections` show it ([metrics](#metrics)).
- *Deadline on an export*: the route is probably not in `LONG_ROUTES`, or the estate is larger than ten minutes allows.
  Raise `VECTISPIRE_LONG_REQUEST_TIMEOUT` (it must be at least `VECTISPIRE_REQUEST_TIMEOUT`, which must exceed the agents'
  30 s long poll, or the start is refused: `config.rs`, `pipeline_settings`).
- *A change cut at twice its deadline*: **it may be partly applied and without its audit entry.** Look at the log line
  (`method`, `route`, `caller`) and check the object by hand before repeating the request.

## 4. Known failures

Each sheet: what you see, how to confirm, what to do.

### 4.1 Vault unreachable, or its token refused

Applies when `VECTISPIRE_ENCRYPTION_KMS_TYPE=vault`. Vault Transit seals the secrets; the control plane reads
the Transit key's description **at start** and calls Vault at every seal and every opening.

**At start.** Vault unreachable, its token refused or its key missing **stops the start**, with a sentence naming
Vault and never the token (`crates/vectispire-server/src/egress/kms.rs`, `Transit::start`; `vectispire-rust/ARCHITECTURE.md`):

```
Vault Transit at https://vault:8200 could not be reached for the reading of the Transit key: …
Vault Transit at https://vault:8200 refused the reading of the Transit key (HTTP 403): permission denied
Vault Transit at …  refused the reading of the Transit key (HTTP 404) — the key does not exist, or the mount is not a Transit engine
```

Also a start-time stop: `kms-type=vault` with no endpoint or token (`Vault KMS is configured … Refusing to start rather than falling back
to local encryption`), a `VECTISPIRE_ENCRYPTION_KMS_TYPE` other than `local` or `vault`, and both `…_VAULT_TOKEN` and `…_VAULT_TOKEN_FILE` set
(`config.rs`, `vault_settings`).

**Running.** The token is **tended**: the `vault-token` job (`kms.rs`, `Transit::tend_token`; listed in `maintenance.rs`) looks at it every minute —
it reads `VECTISPIRE_ENCRYPTION_VAULT_TOKEN_FILE` again and adopts a new token once Vault accepts it (a token in the file that Vault refuses is logged,
`Vault token: the token now in its file is not accepted by Vault; the one in use is kept`, and the one in use is kept), renews the token at half its life and
says when it cannot (not renewable, at its maximum TTL). A token **Vault refuses** — expired or revoked — is marked, and:

- **`/actuator/health` and `/actuator/health/readiness` answer `DOWN`** (`health: Vault refuses the token of its custody`, error), **`/actuator/health/liveness`
  does not** (`routes/health.rs`): the pod leaves the service and is not killed. Vault being *unreachable* does not do this — that is Vault's outage, met by each seal and open as it comes;
- a save of a secret (a forge connection, a webhook secret, a second factor…): refused with a **503 `unavailable` naming Vault**, the cause in the log only;
  nothing is ever sealed locally instead (`kms.rs`: `Vault did not seal a value; nothing was stored`);
- a read of a value sealed by Vault: not opened, log `a value sealed by Vault was not opened`; a second factor that cannot be opened counts as a wrong code (sign-in is refused);
  signing a document is refused.

**Confirm.**

```bash
docker compose logs control-plane | grep -iE 'vault'          # the sentences above, at start; at runtime the two lines quoted
vault token lookup -address=https://vault:8200               # with the token the instance holds: ttl, expiry, policies
curl -s -H "X-Vault-Token: $T" https://vault:8200/v1/transit/keys/vectispire   # mount and key names: VECTISPIRE_ENCRYPTION_VAULT_MOUNT_PATH / _KEY_NAME (defaults transit, vectispire)
```

**Remedy.**

1. Fix the cause on Vault's side: reach (network, `VECTISPIRE_ENCRYPTION_VAULT_ENDPOINT`, TLS — a private CA is
   `VECTISPIRE_ENCRYPTION_VAULT_CA`, PEM), a valid token whose policy allows the Transit key (read the key, encrypt, decrypt),
   the key and mount names.
2. Put the new token where the instance reads it. **From a file** (`VECTISPIRE_ENCRYPTION_VAULT_TOKEN_FILE`, or `/run/secrets/VECTISPIRE_ENCRYPTION_VAULT_TOKEN`), the
   `vault-token` job adopts it within a minute once Vault accepts it — **no restart**, and readiness returns to `UP`. From the variable, restart the instance:
   a restart reads the token afresh, and one that still holds a dead token stops at start.
3. Keep the token alive: a renewable token is renewed by the job at half its life; one that cannot be renewed (non-renewable, at its maximum TTL) needs
   replacing before it ends — the log says how long it has left. The procedure, and what goes wrong, are in [`KEY_ROTATION_RUST.md`](KEY_ROTATION_RUST.md#the-vault-token).
4. Do **not** set `…KMS_TYPE=local` to get started again: values sealed by Vault stay unreadable and the next saves would be sealed under a local
   key (`config.rs` comment on `vault_settings`). If the Vault itself is lost, the sealed values are lost with it
   ([`KEY_ROTATION_RUST.md`](KEY_ROTATION_RUST.md#under-vaults-custody)).

A key that is not `derived` is accepted at start with an **error** log and seals nothing new (`kms.rs`): create it with `derived=true`.

### 4.2 ClamAV absent, or its signatures stale

Applies when `VECTISPIRE_CLAMAV_ADDRESS` is set (`host[:port]`). Every upload is then scanned by clamd before
anything is parsed or stored. Unset, uploads are accepted **unscanned** and the start says so.

**At start**, clamd configured and wrong stops the start (`crates/vectispire-server/src/antivirus.rs`, `StartRefused`):

```
ClamAV is configured (VECTISPIRE_CLAMAV_ADDRESS) and does not answer: … Refusing to start rather than refuse every upload: start clamd …, or unset … deliberately.
ClamAV at … would refuse the largest upload Vectispire accepts — N bytes, on …: raise clamd's StreamMaxLength to at least N bytes …
ClamAV at … would not scan an upload of N bytes whole (it answered …): raise clamd's MaxFileSize and MaxScanSize to at least N bytes.
```

The check is a `PING`, then a stream of the largest upload (32 MiB of zeros). A start after a clamd restart can therefore fail
only because clamd is still loading its signatures: **wait for it to answer `PONG`**, as `vectispire-rust/scripts/test-clamav.sh`
does (it polls `zPING` for up to 180 s — a first start loads the signatures for some seconds).

**Running**, clamd stops, hangs or errors: every upload route answers **503 `antivirus-unavailable`**, nothing is stored, the cause is
in the log only (`antivirus.rs`). Everything else keeps working, `/actuator/health` stays `UP`. clamd is given 5 s to connect and 50 s
per file (`VECTISPIRE_CLAMAV_CONNECT_TIMEOUT`, `VECTISPIRE_CLAMAV_SCAN_TIMEOUT`); a rule set is scanned file by file, four at a
time, within 5 minutes in all (`LANES`, `UPLOAD_BUDGET`). A malware verdict is another answer: **422 `upload-infected`**, audited
`UPLOAD_INFECTED`.

**Stale signatures.** **I found nothing in the code that reads the age of clamd's signature database** — Vectispire
neither checks it nor warns of it. An instance with old signatures scans, answers, and passes files that fresh ones would catch.
The signature update is clamd's own (`freshclam`): in the image the repository's Compose file ships (`clamav/clamav`, pinned
by digest in `docker-compose.yml`) it runs alongside clamd, with its database on a volume (`vectispire_clamav_db`); the test
script switches it off (`CLAMAV_NO_FRESHCLAMD=true`) and says why. Check it on clamd's side:

```bash
docker compose logs clamav | grep -iE 'freshclam|database|updated|error'     # freshclam's updates and failures
docker compose exec clamav clamdcheck.sh                                      # the image's own check (clamd answers PING)
printf 'zPING\0' | nc -w 3 <host> 3310 | tr -d '\0'                           # PONG when it answers
printf 'zVERSION\0' | nc -w 3 <host> 3310 | tr -d '\0'                        # the engine and signature version, with the database date
```

**Remedy.**

- clamd down: restart it, and let it load; uploads recover by themselves at the next one — **no restart of Vectispire is needed** for a clamd
  that comes back (each file opens its own connection). The restart is needed only if the control plane was stopped by the start check.
- Unreachable from the control plane: clamd speaks no TLS and authenticates nobody, and its address is held to the strict
  outbound policy — a public or unresolvable address is refused (`ARCHITECTURE.md`, "clamd's address and the outbound guard"). It must be on the
  private network, a name resolving to a private address.
- A legitimate file refused as a detection with `AlertExceedsMax`: raise `MaxFileSize`/`MaxScanSize`/`StreamMaxLength` (clamd's `CLAMD_CONF_*`
  in the image).
- Stale database: restore freshclam's access to the mirrors (egress, proxy, disk of the signatures' volume — see
  [sheet 4.5](#45-disk-full)) and restart clamd so it loads the new files. Do not unset `VECTISPIRE_CLAMAV_ADDRESS` to "get uploads back":
  that disables the scan, with a warning at the next start only.
- `docker-compose.yml` notes clamd uses about 1 GiB of memory: an OOM kill looks like "clamd down" and `docker inspect` says so.

### 4.3 Database unreachable, or migrations failing

**At start**, the database not answering ends the process in `Database::connect` (`main.rs`) with the driver's error;
a migration that fails, changed after having been applied, or out of order stops it (`migrate::migrate`). In both
cases the process exits non-zero and Compose/Kubernetes restarts it: the log shows the same sentence at each
attempt, no `listening` line. A conversion `vectispire migrate` left **unfinished** is refused by name, as is a
Java database (the sentence names `vectispire migrate`) — see [`SWITCH_TO_RUST.md`](SWITCH_TO_RUST.md#3-convert).
An unset `VECTISPIRE_DB_URL` is refused at start, naming it ([variables](#variables-a-start-needs)).

**Running**, the database going away does not stop the process:

- `/actuator/health` answers **503** `DOWN` (`health: the database does not answer`); Compose marks the container
  `unhealthy`, Kubernetes pulls it from the service;
- requests answer **503 `unavailable`** when the pool has no free connection or a statement times out
  ([section 3](#3-a-503-and-load-shedding)); others, a 500 with a `correlationId` that is the log's reference.

**Confirm.**

```bash
docker compose logs control-plane | grep -E 'the database does not answer|could not serve a request in time|schema up to date|migration'
docker compose exec db mysqladmin ping                        # is the server up (the compose file's own healthcheck does this with credentials)
docker compose exec control-plane vectispire probe; echo $?   # 0 up, 1 down
```

**Remedy.**

- Unreachable: restore the database, then **nothing else** — the pool reconnects, the probe returns `UP`. If a start was
  looping, the next attempt goes through.
- TLS: with nothing set, a database that is not on loopback or a one-label (container) name **requires TLS**; set `VECTISPIRE_DB_SSL_MODE=disabled`
  deliberately if yours has none, or give its CA in `VECTISPIRE_DB_SSL_ROOT_CERT`, which then checks the certificate and its host name (`verify-identity`) ([`SWITCH_TO_RUST.md`](SWITCH_TO_RUST.md)).
  Without a CA or a `verify-*` mode, the start logs `the database's certificate is not checked` at warning level, unless the database is on this machine.
- A migration refused for **privileges**: the application's account has no right on the schema by design; run `vectispire upgrade-schema`
  under the owner's account, which applies what is missing, then start (`SWITCH_TO_RUST.md`, "Upgrading"). Exit status `1` is a failed
  connection or migration, `2` a refused setting.
- A migration that **failed half-way**: do not edit the history table. Restore the backup taken before the upgrade
  ([`BACKUP_AND_RESTORE_RUST.md`](BACKUP_AND_RESTORE_RUST.md)) and report the migration's name and the log.
- The audit chain is in the database; a restore brings back the database **with the keys of the backup's day** and **leaves the live audit
  mirror in place** (`VECTISPIRE_AUDIT_MIRROR`): restored together, the mirror and the table agree by construction and what the restore lost
  leaves no trace ([`BACKUP_AND_RESTORE_RUST.md`](BACKUP_AND_RESTORE_RUST.md#4-checking-a-restore)).

### 4.4 MySQL error 1615 under a table-definition cache that is too small

**Symptom.** A write fails with a 500 that nothing about the request explains. The cause is MySQL's error **1615**,
"Prepared statement needs to be re-prepared": a table definition was evicted from the server's cache between a statement's
preparation and its execution; MySQL itself re-prepares three times, then gives up (`crates/vectispire-storage/src/eviction.rs`).
It happens when the server's `table_definition_cache` is smaller than its working set — a server shared with many schemas, or a
write that opens a table and every table whose foreign keys name it (nine name `t_user`, one `t_api_key`).

**What the code does.** Every write that can meet it is run again, **six attempts in all**, as a whole transaction, with a pause that doubles from 25 ms to 400 ms between
them, each drawn at random between half and all of its step so that writes meeting the same burst do not return together (`rerun_on_eviction`, `ATTEMPTS = 6`,
`FIRST_PAUSE`; nothing of the statement ran when 1615 is raised). Running again does not help one shape, a
**prepared deletion from a table others reference** (an account, an API key, a team, a project, a credential, a target): once the
open tables alone fill the definition cache — `table_open_cache` is 4000 by default, `table_definition_cache` 2000 — it fails on every
attempt. Those deletions are sent as text rather than prepared, which MySQL does not refuse with 1615; a test of `eviction.rs` holds it. So an occasional 1615 is absorbed; a 500 that reaches the user means the six
attempts, spread over most of a second, all met it.

**Confirm.**

```sql
SHOW VARIABLES LIKE 'table_definition_cache';
SHOW GLOBAL STATUS LIKE 'Opened_table_definitions';   -- grows fast while `Open_table_definitions` stays at the cache's size
SHOW GLOBAL STATUS LIKE 'Open_table_definitions';
```

and in the control plane's log the 500's `correlationId`, whose line carries the database error with `1615`.

**Remedy.** Raise the server's `table_definition_cache` (a MySQL system variable — dynamic, `SET GLOBAL`, and persisted in
`my.cnf`) above the working set; MySQL sizes it by default from `max_connections` and `table_open_cache`, so a server with many schemas
needs more. **I found no recommended value in the repository** (`vectispire-rust/scripts/test-databases.sh` notes only that the
test servers' evictions are what exposed it): measure with the status counters above and set it higher than the number of tables the
installation and its neighbours hold. Give Vectispire a server of its own where you can.

### 4.5 Disk full

**The code has no special handling of a full disk.** What fills, and what each one does, from the code:

| What | Effect when full | Source |
|---|---|---|
| **The database's volume** | writes fail; the database stops answering or refuses them → section [4.3](#43-database-unreachable-or-migrations-failing), `/actuator/health` `DOWN`, 503/500 | MySQL, not this code |
| **The audit mirror** (`VECTISPIRE_AUDIT_MIRROR`, one JSON line per entry, opened at each append) | the entry is **in the table but not in the file**: log `an audit entry could not be mirrored` at **error** level, the request still succeeds; the chain's verification then shows the entry as missing from the mirror | `crates/vectispire-server/src/audit_mirror.rs` |
| **The temporary directory** (clones, the SBOM and census working directories are under `std::env::temp_dir()`; `TMPDIR` is `VECTISPIRE_WORK_DIR` in the Compose overlay, `/tmp` in the chart) | the built-in worker's and the agent's clones and scans fail | `crates/vectispire-scanning/src/clone.rs`, `dependencies.rs` |
| **clamd's signature volume** (`vectispire_clamav_db`) | freshclam cannot update: the signatures age silently ([4.2](#42-clamav-absent-or-its-signatures-stale)) | `docker-compose.yml` |
| **The container engine's disk** (scanner images, 3 GB of vulnerability database on first use) | scans fail to pull or to run | `vectispire-rust/scripts/test-docker.sh` (comment) |

**Confirm.**

```bash
df -h                                          # on the host, and on each volume's mount
docker system df                               # images, containers, volumes
docker compose exec control-plane df -h /var/lib/vectispire/work   # the clone directory (`VECTISPIRE_WORK_DIR`); with Helm it is `/tmp`, a 1Gi volume (`tmpSize`)
docker compose logs control-plane | grep -E 'could not be mirrored|No space left'
```

**Remedy.** Free space on the volume first (`docker image prune`, old images, rotated logs), then restart whatever stopped. Entries that
failed to mirror while the disk was full **are not re-written** (the code logs and moves on: I found no replay), so after such an
incident keep the log lines with their entry ids and verify the audit chain afterwards; and take a fresh backup of the database and the mirror
([`BACKUP_AND_RESTORE_RUST.md`](BACKUP_AND_RESTORE_RUST.md)). On the MySQL volume itself, do not delete files from the data directory by hand.

### 4.6 An agent that claims nothing

**Symptom.** Scans stay `pending`; the agent's screen shows it, or no longer shows it, as alive.

**What the protocol does** (`crates/vectispire-server/src/routes/platform/agent.rs`, `dispatch.rs`, `crates/vectispire-agent/src/`).
The agent long-polls `GET /api/v1/agent/jobs?wait=…` (30 s at most) with its token; the control plane answers a task (200), or **204** when
nothing is for it. 204 for a long time is not a fault in itself — read the causes below. Each poll also marks the agent as heard from.

**Why a healthy agent gets 204**, from `dispatch::claim`:

- **no executor it can use is up**: an agent whose executors are all down claims nothing, with no error (`Executors::claimable` empty;
  the agents screen says which; the agent logs `the executor cannot run scans`);
- the scan's **labels** do not match the agent's (`VECTISPIRE_WORKER_LABELS` is the built-in worker's; where an agent's labels are set I did not trace);
- the agent is **at its concurrency limit** (the control plane answers with `x-vectispire-max-concurrent`);
- a scan carries a **credential the agent cannot be handed**: the claim answers **412** and the agent logs `could not claim: …`; it re-announces
  its sealing key once if one was accepted (`agent.rs`, `CredentialWithheld`);
- the control plane's **built-in worker** takes the scans first (`VECTISPIRE_EMBEDDED_WORKER`, on by default): with it on, an agent may see
  nothing to take.

**Why an agent stops for good** — `is_fatal` errors end the agent's process (`protocol.rs`): the control plane **refused its key** (401:
`Check VECTISPIRE_AGENT_TOKEN`), **does not serve its contract**, or the link's certificate is untrusted (`VECTISPIRE_TLS_CA_BUNDLE`). The contract is a
**range**: the control plane serves the agents from `OLDEST_SERVED` to `CURRENT` (`crates/vectispire-domain-platform/src/agent.rs`; **1 to 1** in this tree, so one number,
and a change the previous agent would not understand is made in two releases). An agent outside it is answered **409** `conflict`, at two places: at the **hello**
(`This agent speaks contract "…" and Vectispire serves contract …`) and, for an agent left running across an upgrade, at the **claim** (`This agent last announced
contract "…" … so no work is handed to it`; refused before anything leaves the queue, so no scan is leased to it). Both end the agent. The sentence names the
fix: *Update the agent* when it is older (or never announced), *Upgrade the control plane first, then its agents* when it is newer (`Refusal::remedy`).
Other errors are a lost turn, logged `could not claim: …`, retried after `VECTISPIRE_AGENT_RETRY_DELAY`.

A scan whose agent died goes back to the queue: the `lease-reclaim` job puts it back or fails it once its attempts are spent, and the
agent's heartbeat renews the lease (`POST /api/v1/agent/jobs/{id}/heartbeat`, 409 when the lease was taken over). If that
job is crash-looping, **readiness (`/actuator/health`) is `DOWN`**, and if it is stalled liveness is too (section 2): a stuck scan with a `DOWN` probe starts there.

**Confirm.**

```bash
docker compose logs agent | grep -E 'could not claim|executor cannot|scan claimed|refused|contract'   # the agent's side
docker compose logs control-plane | grep -E 'lease-reclaim|background jobs'                          # the job, in the control plane's
curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $AGENT_TOKEN" \
  "https://vectispire.example.org/api/v1/agent/jobs?wait=0"                                           # 200 a task, 204 none, 401 refused key
```

Treat `$AGENT_TOKEN` as a secret: this claim takes a scan if one is waiting. Prefer reading the agents screen.

**Remedy.** 401 → give the agent the key the control plane knows (the registration, then `VECTISPIRE_AGENT_TOKEN[_FILE]`). Contract
mismatch (409) → do what the sentence says: update the agent, or upgrade the control plane first. Executor down → fix the executor (the Docker daemon, or the Kubernetes
executor's namespace); the agent claims again at the next probe of its executors. Labels or concurrency → adjust them (the limit reaches the agent in `x-vectispire-max-concurrent`).
`lease-reclaim` failing → find its error in the control plane's log, restart the control plane if it is stalled.
After a stop, the agent waits `VECTISPIRE_AGENT_DRAIN_TIMEOUT` for running scans and reports the rest as transient failures: they requeue by
themselves.

## 5. Rotating the keys, and personal data

- **Rotating `ENCRYPTION_KEY`**: put the new key in `ENCRYPTION_KEY`, the old one in `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS`, count what is left, run
  `vectispire reseal-secrets` (`--check` counts without writing; it seals every value a previous key still opens under the current one, and under
  Vault's custody moves local values into Vault, resolving DNS-hostname Vault Transit endpoints via `SystemResolver` + `outbound_settings` while
  still refusing reserved database endpoints), then remove the old key. A value no key opens is said and never touched. The whole
  procedure is [`KEY_ROTATION_RUST.md`](KEY_ROTATION_RUST.md); `GET /actuator/encryption` (administrator session) tells whether it is finished.
- **The Vault token**: [sheet 4.1](#41-vault-unreachable-or-its-token-refused) and [`KEY_ROTATION_RUST.md`](KEY_ROTATION_RUST.md#the-vault-token).
- **Personal data** — what is kept about people, for how long, and how an account's data is erased when it is deleted without breaking the audit chain:
  [`PERSONAL_DATA.md`](PERSONAL_DATA.md).

## Known gaps between the documentation and the code

None known at the time of writing. The earlier ones — the probes and the compose overlay, then the key and the database URL that were not required,
the pool's fixed size and the missing metrics — were corrected in the code; where the code and this page disagree, the code is right: say so.
