# Load test — Vectispire 2 (Rust)

A backlog of **100,000 issues** read by people while **50 agents** wait on the queue, against the release
build of the Rust control plane and its own MySQL. The targets it is judged against, the figures measured and
what was found are in [`docs/en/LOAD_TEST_RUST.md`](../../docs/en/LOAD_TEST_RUST.md)
([`docs/fr/LOAD_TEST_RUST.fr.md`](../../docs/fr/LOAD_TEST_RUST.fr.md)).

Independent of the Java harness in the repository's `load/`: different schema, different binary, its own
containers. It shares only the load generator — the same k6 image, by digest.

## What it needs

Docker, Python 3.9 or later (standard library only), `openssl`, `curl`, and the release binary:

```bash
cd vectispire-rust
cargo build --release -p vectispire-server     # target/release/vectispire
```

| | |
|---|---|
| Database | `mysql:9.4.0` by digest (`LOAD_ENGINE=mysql84`: `mysql:8.4.13`), the images the suites pin; buffer pool 1 GB, slow log at 200 ms |
| Control plane | `target/release/vectispire` on the host, port 3291; the default pool (16) and in-flight bound (four per connection: 64) unless `LOAD_POOL_SIZE` / `LOAD_MAX_IN_FLIGHT` say otherwise |
| Load generator | `grafana/k6:1.3.0` by digest, in a container that reaches the host through `host.docker.internal` |

## Run it

From `vectispire-rust/`:

```bash
load/env.sh up         # vectispire-rust-test-charge-mysql94 on 127.0.0.1:3391, empty
load/env.sh app        # the server: migrates, creates the bootstrap account, starts
load/env.sh seed       # 100,000 issues by SQL (seconds), then the agents, the reader and the sessions
DURATION=3m load/run.sh mylabel
load/env.sh down       # server stopped, container and volume removed, .state/ deleted
```

A second run needs no new seed: `run.sh` signs both accounts in again before it starts. To measure a change,
stop the server (`load/env.sh stop`), rebuild, `load/env.sh app` — the new migrations apply to the seeded
rows, which is itself worth timing.

**Wait for the threat feeds before measuring.** At its first start the server downloads the KEV catalogue
and the EPSS file and re-scores the open backlog; on 2.0.0 that was some fifty seconds of single-row
updates (fixed since — see the report). `GET /api/v1/threat-intel/status` says `SYNCED` when it is done.

Knobs of `run.sh` (environment): `VUS` (8 administrators), `READERS` (4 restricted readers), `EXPORT_VUS`
(2), `AGENTS` (50), `THINK` (1 s between two clicks, jittered), `DURATION` (3m). A saturation run is
`VUS=300 THINK=0 READERS=0 EXPORT_VUS=6 DURATION=60s`.

## The pieces

| File | What it does |
|---|---|
| `env.sh` | the container, the server, the seed, the teardown — and `env.sh sql …` for a SQL session on the harness's database |
| `seed.py` | the backlog as SQL on stdout: 300 targets (240 repositories, 60 images), 3 scans each, 100,000 issues — 52,000 of them on `monorepo`, past `MAX_EXPORTED` (50,000), the rest by a Zipf-like weight —, a finding per issue, 34,000 triage events; deterministic for a `--seed` |
| `prepare.py` | what only the API can make: the bootstrap account's password changed and its TOTP enrolled (an administrator must have one), 50 agents declared and said hello, a `USER` reader in a team granted one project; the sessions' tokens in `.state/prepared.json` |
| `scenario.js` | k6: `agents` (50 long polls of `GET /api/v1/agent/jobs?wait=30`), `people` (the backlog's first page, nine filters, a deep page, an issue, the dashboard and its trends), `readers` (the backlog through a team's visibility), `exports` (the monorepo's CSV, complete CSV and SARIF, cut at `MAX_EXPORTED`) |
| `run.sh` | one run: the environment, k6's per-route table (p50, p95, p99, max, count, failures, 503s; then the requests served alone, 2xx, and the latency of the 503s — under saturation the first figures mix the two), the server's pool and in-flight figures before and after, the CPU of the database, of k6 and of the server, the slow log |

What a run leaves, in `results/<date>-<label>/` (not committed): `environment.txt`, `summary.txt`,
`summary.json`, `metrics-{before,after}.txt`, `cpu.txt`, `slow.log`.

**Statements**: the server prepares its statements, which MySQL does not count in
`events_statements_summary_by_digest`. Read them from `performance_schema.prepared_statements_instances`
— cumulative since the server's connections opened:

```bash
load/env.sh sql -e "select sum(count_execute) calls, round(sum(sum_timer_execute)/1e9/greatest(sum(count_execute),1),1) avg_ms,
  round(sum(sum_rows_examined)/greatest(sum(count_execute),1)) rows_examined, left(regexp_replace(sql_text,'[[:space:]]+',' '),200) q
  from performance_schema.prepared_statements_instances group by q order by sum(sum_timer_execute) desc limit 15"
```

## Nothing here touches what is not the harness's

The database container is `vectispire-rust-test-charge-<engine>`, labelled `com.asmolabs.vectispire.rust-load`;
`env.sh` refuses to start, stop or remove a container of that name it did not label. k6 runs as
`vectispire-rust-test-charge-k6`, removed at the end of each run. The server is the PID `env.sh app` recorded,
stopped by that PID. The suites' shared servers (`vectispire-rust-test-mysql`, …) are never used.

## Why it is not a CI job

A run is a quarter of an hour with the build, needs a machine to itself to give figures worth comparing
(CI's shared runners do not), and its verdict is a reading of latencies against targets, not a pass or a
fail. What it found is held by ordinary tests instead, which CI does run: the backlog's order by
`severity_rank` (`issues::tests::v7_ranks_severities_in_their_order`), the EPSS re-scoring
(`tests/backlog.rs`, `the_epss_file_rescores_the_open_backlog_a_page_at_a_time`), the dashboard's bound
(`posture::dashboard::tests`, `tests/render_posture.rs`). Run it before a release, and after a change to a
query the backlog, the dashboard or an export reads.
