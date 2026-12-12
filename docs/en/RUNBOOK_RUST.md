# Operating Vectispire 2 (Rust): runbook

For whoever is on call for a Vectispire 2 installation. It says how to start and stop it, which
variables it needs, what each probe judges, what a `503` means, and — one sheet each — what to do for the
failures already met: Vault, ClamAV, the database, MySQL's error 1615, a full disk, an agent that claims
nothing. To convert a Java installation, see [`SWITCH_TO_RUST.md`](SWITCH_TO_RUST.md); for backups and the
encryption key, [`BACKUP_AND_RESTORE.md`](BACKUP_AND_RESTORE.md) and [`KEY_ROTATION.md`](KEY_ROTATION.md).

**How this page was written.** Every statement was read in the code or the configuration, and the file
is named beside it (paths from the repository's root). What could not be found is said as such, and the
places where the documentation and the code disagree are gathered in
[Known gaps](#known-gaps-between-the-documentation-and-the-code): **when they disagree, the code is right.**
Nothing here was run for this page — no build, no container.

Logs are JSON, one object per line, on standard output (`tracing_subscriber … .json()`,
`vectispire-rust/crates/vectispire-server/src/main.rs`). The level is read from `RUST_LOG` (default `info`).
A request's `request_id` is the `x-request-id` header of its answer
(`crates/vectispire-server/src/pipeline.rs`): ask the person who met an error for it, and filter the log on it.

## 1. Starting and stopping

### What starts, in order

`main.rs` does this, and the first step that fails ends the process with the error printed:

1. **Configuration** (`Config::from_env`): a variable that is refused stops the start with a sentence naming
   it (`the configuration stops the start`).
2. **Encryption keys**: without `ENCRYPTION_KEY` the start **does not stop** — it warns
   (`ENCRYPTION_KEY is not set: no secret can be stored or read`) and every feature that seals a secret then
   fails. Treat that warning as an error in production.
3. **Migrations**, on a connection of their own with no statement timeout; a changed, failed or out-of-order
   migration, a database that is not Vectispire's, or a conversion left unfinished stops the start
   (`crates/vectispire-storage/src/migrate.rs`). The log says `schema up to date` with the number applied.
4. **Key custody** (Vault, when configured): checked at start, see [Vault](#41-vault-unreachable-or-its-token-refused).
5. **Antivirus** (ClamAV, when configured): checked at start, see [ClamAV](#42-clamav-absent-or-its-signatures-stale).
6. The audit mirror, the first administrator, the signing key, the listener, the background jobs
   (`background jobs started`, then `listening`).

`starting` is logged with the configuration at `info` — secrets are redacted types (`Secret`), not text.

### Variables a start needs

| Variable | What happens without it | Source |
|---|---|---|
| `VECTISPIRE_DB_URL` | **Falls back to `jdbc:mysql://localhost:3306/vectispire`** — it never stops the start by being missing, so an unset one shows up as a connection error | `crates/vectispire-server/src/config.rs` (`configured_database`) |
| `VECTISPIRE_DB_USER` | defaults to `vectispire` | `config.rs` (`database_url`) |
| `VECTISPIRE_DB_PASSWORD` | empty | `config.rs` (`database_url`) |
| `ENCRYPTION_KEY` | start continues, warns, **no secret can be stored or read** (above); a value that is surely a mistake — a template's placeholder (`CHANGE_ME_…`), a password-length passphrase — stops the start naming the setting | `main.rs`, `config.rs` (`encryption_keys`) |
| `VECTISPIRE_BOOTSTRAP_USERNAME` and `VECTISPIRE_BOOTSTRAP_PASSWORD` | both set: the first administrator is created if none exists; either missing: nothing is created | `config.rs`, `crates/vectispire-server/src/bootstrap.rs` |
| `VECTISPIRE_PUBLIC_URL` | required once single sign-on is configured (`https://…`; plain `http://` on `localhost` only) | `config.rs`, [`SWITCH_TO_RUST.md`](SWITCH_TO_RUST.md) |
| `VECTISPIRE_PORT` | defaults to `3180`; the control plane listens on `0.0.0.0` | `config.rs` |

Every secret can be given as the variable, as `<NAME>_FILE` naming a file, or as `/run/secrets/<NAME>`
(a variable wins), its trailing newline cut (`config.rs`, `read_secret`). The optional settings
(`VECTISPIRE_REQUEST_TIMEOUT`, `VECTISPIRE_MAX_CONCURRENT_REQUESTS`, `VECTISPIRE_CLAMAV_ADDRESS`,
`VECTISPIRE_ENCRYPTION_KMS_TYPE`, …) are read in `config.rs`; the database's accounts and TLS are in
[`SWITCH_TO_RUST.md`](SWITCH_TO_RUST.md#database-accounts-and-their-privileges).

### With Docker Compose

**There is no Compose file for Vectispire 2 in the repository.** Neither `vectispire-rust/docker-compose.rust.yml`
nor any other is tracked (`git ls-files` finds `docker-compose.yml` at the root only). That file's
control plane is the **Java** image (`ghcr.io/asmolabs/vectispire:1.0.0-rc.1`), with Java-shaped settings
(`jdbc:mysql://…`). Its `clamav` service and `VECTISPIRE_CLAMAV_ADDRESS` are the ones Vectispire 2 reads
(the file says so, `docker-compose.yml`), and its secrets are handed over as `/run/secrets/…` files, which
Vectispire 2 reads too (`ENCRYPTION_KEY_FILE`, `VECTISPIRE_BOOTSTRAP_PASSWORD`…).

To run Vectispire 2 with it, replace the `control-plane` image with the Rust image
([`SWITCH_TO_RUST.md`](SWITCH_TO_RUST.md#4-start-vectispire-2): `vectispire:2`, built from
`vectispire-rust/Dockerfile`) and, **before** the first start, convert or create the database as that page says.
Nothing in this repository shows that composition tested as a whole: say so in your change record.

```bash
docker compose up -d                       # starts what the file declares; Compose refuses to render without the three required secrets
docker compose logs -f control-plane       # the JSON log
docker compose ps                          # `healthy` is the image's HEALTHCHECK, below
docker compose stop control-plane          # SIGTERM, see "Stopping"
```

The image's health check is the binary asking itself: `HEALTHCHECK --interval=30s --timeout=5s --start-period=40s
CMD ["vectispire", "probe"]` (`vectispire-rust/Dockerfile`). `vectispire probe` requests `GET /actuator/health`
on `127.0.0.1:$VECTISPIRE_PORT` (3180 by default), waits 4 seconds at most, exits `0` on a `200` and `1` otherwise
(`crates/vectispire-server/src/probe.rs`). The image has no `curl` and no `wget` on purpose; from outside, use your
own client on the published port.

### With Helm

The chart (`deploy/helm/vectispire/`) **deploys the Java images**: its `values.yaml` says so
(`tag: "1.0.0-rc.1"`) and its README says the chart "renders nothing" for the Rust-only commands.
Using it for Vectispire 2 means overriding the image (`image.repository`, `image.digest` — the chart refuses
to render without one) and handling the three differences below. None of this was exercised by a complete
chart install in this repository (`vectispire-rust/TODO-develop.md`, "La bascule réelle").

1. **Schema first.** Run `vectispire upgrade-schema` under the schema owner's account as a `pre-install,pre-upgrade`
   hook Job before the control plane starts; the example is in `deploy/helm/vectispire/README.md` ("the schema owner
   migrates"). A failed hook stops `helm upgrade` before the pod is replaced.
2. **The probes do not match** — see [Known gaps](#known-gaps-between-the-documentation-and-the-code), the first one.
   The chart's `startupProbe`, `livenessProbe` and `readinessProbe` call `/actuator/health/liveness` and
   `/actuator/health/readiness` (`deploy/helm/vectispire/templates/deployment.yaml`). The Rust control plane serves
   `/actuator/health` only. Until the chart is changed, override the probes to `/actuator/health` (e.g. through
   the chart's values, or a post-render patch).
3. **Trust stores are the JVM's.** A private CA is given to Vectispire 2 as PEM (`VECTISPIRE_DB_SSL_ROOT_CERT`,
   `VECTISPIRE_TLS_CA_BUNDLE`…), see `deploy/helm/vectispire/README.md`, "Certificate authorities".

Where the chart's own file states a Rust figure, it is the stop grace: `terminationGracePeriodSeconds` is
set to cover the Rust stop (`deploy/helm/vectispire/values.yaml`, "How long Kubernetes waits between SIGTERM and SIGKILL").

### Stopping

On `SIGTERM` or Ctrl-C (`main.rs`) the process, in order:

1. stops accepting connections and gives the requests in flight **35 s** (`SHUTDOWN_GRACE`; an agent's long poll is up to 30 s);
2. stops the background jobs, waiting **10 s** (`JOBS_GRACE`);
3. waits **15 s** for the changes whose client went away and the audit entries still being written (`TASKS_GRACE`);
4. waits **15 s** for the built-in worker to remove the scanner containers a stopped scan left (`REMOVALS_GRACE`);
5. logs `stopped`.

That is up to **75 s**. A supervisor that kills earlier — Docker's default stop timeout is 10 s, Kubernetes' is
30 s — can cut a change between its commit and its audit entry, the case step 3 exists for. With Compose, give
the service a `stop_grace_period` of at least `90s`; with Helm, the chart's value already covers it.
The agent drains its running scans up to `VECTISPIRE_AGENT_DRAIN_TIMEOUT` and reports each unfinished one as a
transient failure, which puts it back in the queue at once (`values.yaml`, `agents.shutdown`).

**Upgrading** a version: stop every instance, run `vectispire upgrade-schema` with the owner's account, start
the instances ([`SWITCH_TO_RUST.md`](SWITCH_TO_RUST.md#database-accounts-and-their-privileges)).

## 2. The probes

**There is one probe: `GET /actuator/health`.** It is registered in `crates/vectispire-server/src/routes/mod.rs`
beside `/actuator/encryption`, it is anonymous (`ANONYMOUS`, `crates/vectispire-server/src/auth.rs`) and it
never reaches the request limiter (below). `/actuator/health/liveness`, `/actuator/health/readiness` and
`/liveness`, `/readiness` **do not exist in the Rust control plane**: no route of that name is registered, and
`vectispire-rust/TODO-develop.md` lists "separate live / ready probes" among the work still to do. They exist in the
Java control plane only. I did not run the Rust server to see what it answers on those paths; what is certain is
that nothing serves them.

What `/actuator/health` judges (`crates/vectispire-server/src/routes/health.rs`), in this order:

| Check | `DOWN` (HTTP 503) when | Log line |
|---|---|---|
| A job is **crash-looping** (`JobHealth::failing`) | a supervised background job keeps panicking or returning | `health: background jobs are failing`, `jobs=[…]` (warn) |
| A job is **stalled** (`JobHealth::stalled`) | its next pass is more than 3 times overdue, plus 5 minutes (`LIVENESS_FACTOR`, `LIVENESS_SLACK`, `crates/vectispire-server/src/maintenance.rs`) | `health: background jobs have stopped beating — hung on a pass` (error) |
| The **database** | `select 1` fails | `health: the database does not answer` with the cause (warn) |

The answer is `{"status":"UP"}` with 200 or `{"status":"DOWN"}` with 503, nothing else: **what failed is in the log,
never in the answer.** The jobs supervised are `outbox-relay`, `lease-reclaim`, `triage-expiry`, `housekeeping`,
`scan-scheduler`, `ticket-sweep` and others (`maintenance.rs`, `JOBS`); the name in the log line is the one to look for.

What it does **not** judge — all four read `UP`:

- **ClamAV.** `/actuator/health` does not ask clamd on purpose (`antivirus.rs`, header comment; `vectispire-rust/ARCHITECTURE.md`):
  an instance whose clamd stopped serves everything but uploads.
- **Vault.** The probe does not call Vault either. I found no code path that does.
- **Migrations.** They ran before the listener opened; a health answer means they finished, a start that failed
  never answers.
- **The agents.** A control plane with no agent connected is `UP`.

The readiness a Kubernetes pod needs ("database reachable and migrations applied") is the **same** question here:
the listener opens after the migrations, and the probe pings the database. What is missing is a *liveness*
that does not depend on the database: with `/actuator/health` as the liveness probe, a database outage restarts
every pod, which does not help. Use it for readiness, and use a TCP probe on the port as the liveness until the
split exists.

## 3. A `503`, and load shedding

A `503` from the control plane is one of five things. The body is `application/problem+json` with
`code: "unavailable"` (`ProblemCode::Unavailable`) and a `detail` that tells them apart:

| `detail` | Cause | `Retry-After` | Source |
|---|---|---|---|
| `The service is at capacity. Try again in a moment.` | **Load shedding**: `VECTISPIRE_MAX_CONCURRENT_REQUESTS` requests (default **1024**) are already in flight | 1 s | `pipeline.rs` (`shed`) |
| `The service is busy. Try again in a few seconds.` | the database pool (16 connections, `config.rs`) had no free connection | 5 s | `error.rs` (`Busy::PoolExhausted`) |
| `The request needed longer than the database allows one statement, and was stopped.` | a statement ran past `VECTISPIRE_DB_STATEMENT_TIMEOUT` (default: the request deadline; `0` none) | none | `error.rs`, `config.rs` |
| `The request took longer than 60 seconds and was stopped.` (or `… its answer was abandoned; the change it asked for may still complete. Check before repeating it.`) | the **deadline**: `VECTISPIRE_REQUEST_TIMEOUT` (default 60 s), or `VECTISPIRE_LONG_REQUEST_TIMEOUT` (default 600 s) on the long routes — documents, exports, uploads | none | `pipeline.rs` (`deadline`, `LONG_ROUTES`) |
| `The request ran past … and was stopped; the change it asked for may be partly applied.` | a detached change ran past **twice** its deadline and was cut (error log `a detached change ran past its bound and was stopped`) | none | `pipeline.rs` (`DETACHED_FACTOR`) |

Also a 503, from other causes: `antivirus-unavailable` ([ClamAV](#42-clamav-absent-or-its-signatures-stale)) and an
`unavailable` naming Vault ([Vault](#41-vault-unreachable-or-its-token-refused)).

**How shedding works** (`pipeline.rs`). Every request takes a permit before its route. When none is left, the answer is the
503 above *at once* — there is no queue, because a queue that grows ends with every request timing out.
`GET /actuator/health` is never shed: an overloaded instance still says it is alive. A request that
may change something (any method but `GET`, `HEAD`, `OPTIONS`, `TRACE`) runs in a task of its own and **keeps its
permit until the work ends**, not until its answer is sent — so a client that posts and disconnects over and over
fills the bound with abandoned changes and is shed like any other. A shed request writes
`a request was shed: the instance is at its limit` (warn, with `limit`).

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
  that exports in a loop, an agent fleet polling (a claim holds a connection-less wait of up to 30 s and a permit),
  or a slow database. Raise `VECTISPIRE_MAX_CONCURRENT_REQUESTS` only after finding the cause — shedding is what keeps
  the instance answering. A burst that clears is shedding working as designed; clients retry after `Retry-After`.
- *Pool exhausted*: the pool is **16** and not configurable by an environment variable I found (`database_connections: 16`,
  `config.rs`). A database that is slow holds connections; fix the database first ([sheet 4.3](#43-database-unreachable-or-migrations-failing)).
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
Vault and never the token (`crates/vectispire-server/src/kms.rs`, `Transit::start`; `vectispire-rust/ARCHITECTURE.md`):

```
Vault Transit at https://vault:8200 could not be reached for the reading of the Transit key: …
Vault Transit at https://vault:8200 refused the reading of the Transit key (HTTP 403): permission denied
Vault Transit at …  refused the reading of the Transit key (HTTP 404) — the key does not exist, or the mount is not a Transit engine
```

Also a start-time stop: `kms-type=vault` with no endpoint or token (`Vault KMS is configured … Refusing to start rather than falling back
to local encryption`), a `VECTISPIRE_ENCRYPTION_KMS_TYPE` other than `local` or `vault`, and both `…_VAULT_TOKEN` and `…_VAULT_TOKEN_FILE` set
(`config.rs`, `vault_settings`).

**Running.** The token is **read once, at start** (`VaultSettings`, `config.rs`): I found no renewal and no re-read of
`VECTISPIRE_ENCRYPTION_VAULT_TOKEN_FILE` in the code. A token that expires or is revoked while the instance runs
therefore makes every Vault call fail until the instance is restarted with a valid one. The effects:

- a save of a secret (a forge connection, a webhook secret, a second factor…): refused with a **503 `unavailable` naming Vault**, the cause in the log only;
  nothing is ever sealed locally instead (`kms.rs`: `Vault did not seal a value; nothing was stored`);
- a read of a value sealed by Vault: not opened, log `a value sealed by Vault was not opened`; a second factor that cannot be opened counts as a wrong code (sign-in is refused);
  signing a document is refused;
- `/actuator/health` stays `UP` (it does not call Vault).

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
2. Put the new token where the instance reads it (`VECTISPIRE_ENCRYPTION_VAULT_TOKEN_FILE` or the variable) and **restart** the instance — a
   restart is the only way the code picks a new token up.
3. Use a token that does not expire in the instance's lifetime (a periodic token renewed outside the process, or one
   long enough), since nothing renews it here.
4. Do **not** set `…KMS_TYPE=local` to get started again: values sealed by Vault stay unreadable and the next saves would be sealed under a local
   key (`config.rs` comment on `vault_settings`). If the Vault itself is lost, the sealed values are lost with it
   ([`KEY_ROTATION.md`](KEY_ROTATION.md)).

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
An unset `VECTISPIRE_DB_URL` is not an error: it points at `localhost:3306` ([variables](#variables-a-start-needs)).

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
  deliberately if yours has none, or give its CA in `VECTISPIRE_DB_SSL_ROOT_CERT` ([`SWITCH_TO_RUST.md`](SWITCH_TO_RUST.md)).
- A migration refused for **privileges**: the application's account has no right on the schema by design; run `vectispire upgrade-schema`
  under the owner's account, which applies what is missing, then start (`SWITCH_TO_RUST.md`, "Upgrading"). Exit status `1` is a failed
  connection or migration, `2` a refused setting.
- A migration that **failed half-way**: do not edit the history table. Restore the backup taken before the upgrade
  ([`BACKUP_AND_RESTORE.md`](BACKUP_AND_RESTORE.md)) and report the migration's name and the log.
- The audit chain is in the database; a restore must bring the audit mirror file back with it (`VECTISPIRE_AUDIT_MIRROR`).

### 4.4 MySQL error 1615 under a table-definition cache that is too small

**Symptom.** A write fails with a 500 that nothing about the request explains. The cause is MySQL's error **1615**,
"Prepared statement needs to be re-prepared": a table definition was evicted from the server's cache between a statement's
preparation and its execution; MySQL re-prepares three times, then gives up (`crates/vectispire-storage/src/eviction.rs`).
It happens when the server's `table_definition_cache` is smaller than its working set — a server shared with many schemas, or a
write that opens a table and every table whose foreign keys name it (nine name `t_user`, one `t_api_key`).

**What the code does.** Every write that can meet it is run again, **three attempts in all**, as a whole transaction
(`rerun_on_eviction`, `ATTEMPTS = 3`; nothing of the statement ran when 1615 is raised). The target's deletion sends its statements as text
rather than prepared, to avoid it (`target_admin.rs`). So an occasional 1615 is absorbed; a 500 that reaches the user means the three
attempts all met it.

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
| **The temporary directory** (clones, the SBOM and census working directories are under `std::env::temp_dir()`) | the built-in worker's and the agent's clones and scans fail | `crates/vectispire-scanning/src/clone.rs`, `dependencies.rs` |
| **clamd's signature volume** (`vectispire_clamav_db`) | freshclam cannot update: the signatures age silently ([4.2](#42-clamav-absent-or-its-signatures-stale)) | `docker-compose.yml` |
| **The container engine's disk** (scanner images, 3 GB of vulnerability database on first use) | scans fail to pull or to run | `vectispire-rust/scripts/test-docker.sh` (comment) |

**Confirm.**

```bash
df -h                                          # on the host, and on each volume's mount
docker system df                               # images, containers, volumes
docker compose exec control-plane df -h /tmp   # the clone directory — the Helm chart gives it a 1Gi `tmp` volume (`tmpSize`)
docker compose logs control-plane | grep -E 'could not be mirrored|No space left'
```

**Remedy.** Free space on the volume first (`docker image prune`, old images, rotated logs), then restart whatever stopped. Entries that
failed to mirror while the disk was full **are not re-written** (the code logs and moves on: I found no replay), so after such an
incident keep the log lines with their entry ids and verify the audit chain afterwards; and take a fresh backup of the database and the mirror
([`BACKUP_AND_RESTORE.md`](BACKUP_AND_RESTORE.md)). On the MySQL volume itself, do not delete files from the data directory by hand.

### 4.6 An agent that claims nothing

**Symptom.** Scans stay `pending`; the agent's screen shows it, or no longer shows it, as alive.

**What the protocol does** (`crates/vectispire-server/src/routes/agent.rs`, `dispatch.rs`, `crates/vectispire-agent/src/`).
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
`Check VECTISPIRE_AGENT_TOKEN`), **does not serve its contract** (the agent's announced contract is outside the range the control plane serves; I did not trace the Rust
range itself), or the link's certificate is untrusted (`VECTISPIRE_TLS_CA_BUNDLE`). Other errors are a lost turn, logged
`could not claim: …`, retried after `VECTISPIRE_AGENT_RETRY_DELAY`.

A scan whose agent died goes back to the queue: the `lease-reclaim` job puts it back or fails it once its attempts are spent, and the
agent's heartbeat renews the lease (`POST /api/v1/agent/jobs/{id}/heartbeat`, 409 when the lease was taken over). If that
job is crash-looping or stalled, **`/actuator/health` is `DOWN`** (section 2): a stuck scan with a `DOWN` probe starts there.

**Confirm.**

```bash
docker compose logs agent | grep -E 'could not claim|executor cannot|scan claimed|refused|contract'   # the agent's side
docker compose logs control-plane | grep -E 'lease-reclaim|background jobs'                          # the job, in the control plane's
curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $AGENT_TOKEN" \
  "https://vectispire.example.org/api/v1/agent/jobs?wait=0"                                           # 200 a task, 204 none, 401 refused key
```

Treat `$AGENT_TOKEN` as a secret: this claim takes a scan if one is waiting. Prefer reading the agents screen.

**Remedy.** 401 → give the agent the key the control plane knows (the registration, then `VECTISPIRE_AGENT_TOKEN[_FILE]`). Contract
mismatch → bring the agent and the control plane to compatible releases. Executor down → fix the executor (the Docker daemon, or the Kubernetes
executor's namespace); the agent claims again at the next probe of its executors. Labels or concurrency → adjust them (the limit reaches the agent in `x-vectispire-max-concurrent`).
`lease-reclaim` failing → find its error in the control plane's log, restart the control plane if it is stalled.
After a stop, the agent waits `VECTISPIRE_AGENT_DRAIN_TIMEOUT` for running scans and reports the rest as transient failures: they requeue by
themselves.

## Known gaps between the documentation and the code

These were met while writing this page. In each, the code is right.

1. **The Helm chart's probes point at routes the Rust control plane does not serve.**
   `deploy/helm/vectispire/templates/deployment.yaml` calls `/actuator/health/liveness` and `/actuator/health/readiness`;
   the Rust router registers `/actuator/health` and `/actuator/encryption` only (`crates/vectispire-server/src/routes/mod.rs`). Those paths belong to
   the Java control plane (the Spring Boot probes). The task that ordered this runbook named `/liveness` and `/readiness`; they do not exist
   in the Rust code either. The Rust-side fix is on `vectispire-rust/TODO-develop.md` (separate probes); until then override the probes.
2. **No Docker Compose file exists for Vectispire 2.** `vectispire-rust/docker-compose.rust.yml`, which the brief of this page named, is not
   in the repository. The root `docker-compose.yml` runs the Java 1.0.0-rc.1 image.
3. **`docker-compose.yml` and the chart's `values.yaml` still name the Java images** while parts of their comments (ClamAV, the stop grace) describe
   Vectispire 2.
4. **`ENCRYPTION_KEY` is not required by the Rust start** — it warns. `docker-compose.yml` makes it required (`:?`), which is the safer
   rule; for a Rust start outside that file nothing stops an instance without a key.
5. **`VECTISPIRE_DB_URL` has a default** (`localhost:3306`), so a missing variable becomes a connection error instead of a configuration error.
6. **The pool size is fixed at 16** (`config.rs`: `database_connections: 16`) — I found no environment variable for it, although the
   TODO lists "pool SQL" among the metrics still to write.
7. **No metrics endpoint.** The only introspection is `/actuator/health` (and `/actuator/encryption`, administrator only);
   `vectispire-rust/TODO-develop.md` lists Prometheus metrics as not done.
