# Architecture Document — 04. Infrastructure & Deployment View

* **Project:** Vectispire — ASPM & Security Control Plane (2.0.0 — Rust + Dioxus 0.7)
* **Template:** `bflorat/modele-da` — Architecture Document Template (Bertrand Florat)
* **Status:** Approved · **Version:** 2.0

---

## 1. Deployment Topology & Physical Architecture

Vectispire 2.0.0 ships as native Linux binaries inside minimal `debian:trixie-slim` images
(`vectispire-rust/Dockerfile` and `Dockerfile.agent`, UID/GID `1000:1000`) carrying `ca-certificates`,
`git`, and `openssh-client` — with no `curl` or `wget` (healthchecks call `vectispire probe`). Two
deployment topologies are supported:

```mermaid
flowchart TB
    subgraph Mono["Monolithic Mode (Single Instance)"]
        Ctrl1["vectispire Binary (Axum + Precompressed UI + Built-in Worker)"]
        Proxy1["docker-socket-proxy (Read-only internal network)"]
        Docker1["Local Docker Daemon"]
        DB1[("MySQL 8.4/9.x or PostgreSQL 17/19")]
        Ctrl1 --> Proxy1 --> Docker1
        Ctrl1 --> DB1
    end

    subgraph Dist["Distributed Multi-Agent Mode"]
        Ctrl2["Clustered Control Plane (vectispire)"]
        DB2[("MySQL 8.4/9.x or PostgreSQL 17/19")]
        TLSProxy["HTTPS Reverse Proxy (/api/v1/agent/*)"]
        AgentA["vectispire-agent (Docker / dind sidecar)"]
        AgentB["vectispire-agent (Kubernetes Executor)"]
        Verifier["vectispire-verify (Offline Auditor CLI)"]

        Ctrl2 --> DB2
        AgentA -.->|"HTTPS Long-Polling + X25519/Ed25519"| TLSProxy --> Ctrl2
        AgentB -.->|"HTTPS Long-Polling + X25519/Ed25519"| TLSProxy
    end
```

### 1.1 Shipped Artifacts
- **`vectispire`** (`vectispire-server`): Single binary hosting the Axum control plane, static UI
  bundle (`/app/ui`, precompressed `.br`/`.gz`), 22 background jobs, optional built-in worker, and
  operational subcommands (`migrate`, `upgrade-schema`, `reseal-secrets`, `reset-second-factor`,
  `verify`, `probe`).
- **`vectispire-agent`**: Standalone remote scanning agent supporting `docker` and `kubernetes`
  executors.
- **`vectispire-verify`**: Standalone offline auditor CLI (also bundled in the control-plane image
  at `/usr/local/bin/vectispire-verify` and attached as a signed release asset) with zero network or
  SQL dependencies.

---

## 2. Database Compatibility Matrix & Native SQL Migrations

Vectispire 2.0.0 supports **two database families (MySQL 8.4 LTS / 9.x and PostgreSQL 17 / 19)**
through `sqlx` 0.9 (`on!` macro and `Engine::sql` dialect adaptation, no ORM).

| RDBMS Family | Tested Versions | Schema Dialect | Target Usage |
|---|---|---|---|
| **PostgreSQL** | 17.6, 19.0 | `postgresql` | Production (Enterprise Cluster) |
| **MySQL** | 8.4 LTS, 9.4 | `mysql` | Production (Cloud / RDS / Single-node) |

### 2.1 Schema Authority (`vectispire_schema_history`) & Least-Privilege Upgrades
- **Hand-Written SQL (V1–V19)**: Migrations live under
  `vectispire-rust/crates/vectispire-storage/schema/` (`common/` with `MigrationDialect` type
  placeholders, and `mysql/` / `postgresql/` where DDL diverges), verified with SHA-256 checksums
  in `vectispire_schema_history`.
- **Dedicated Schema Upgrade (`vectispire upgrade-schema`)**: Applies pending migrations under the
  schema owner's database account and exits without starting HTTP listeners or requiring
  `ENCRYPTION_KEY`, allowing the serving instance to run under a least-privilege application account.
- **Offline Conversion (`vectispire migrate`)**: Legacy Java 1.0 (V106) databases are refused at
  server startup and migrated offline one-way into an empty target database via `vectispire migrate
  --from <java> --to <empty>` ([`SWITCH_TO_RUST.md`](../../../en/SWITCH_TO_RUST.md)).
- **Database TLS**: A root certificate given (`VECTISPIRE_DB_SSL_ROOT_CERT`) verifies the server's
  identity (`verify-identity`) unless `VECTISPIRE_DB_SSL_MODE` says otherwise; an unverified
  connection to a database off this machine is logged at every start.

---

## 3. Host Docker Daemon Confinement, Compose & Kubernetes (Helm)

1. **No Direct Socket Mount in Compose**: As defined in
   [ADR 0018](../../en/decisions/0018-the-docker-socket-is-never-mounted.md), the Docker socket is
   isolated behind `docker-socket-proxy` (allowing `PING`, `VERSION`, `INFO`, `CONTAINERS`, `IMAGES`,
   `POST`; denying `EXEC`) on an internal network.
2. **Compose Deployment ([`docker-compose.yml`](../../../../docker-compose.yml))**:
   Runs the Rust images (`ghcr.io/asmolabs/vectispire:2.0.0-rc.1` and `vectispire-agent:2.0.0-rc.1`),
   uses `vectispire probe` as `HEALTHCHECK`, sets `TMPDIR`/`HOME` under the UID `1000` work
   directory, and routes remote agents through Caddy (`agent-tls` on `https://agent-tls:8443`,
   exposing `/api/v1/agent/*` only, 404 otherwise) with `VECTISPIRE_TLS_CA_BUNDLE`. The control
   plane's port is plain HTTP, so it is published on `127.0.0.1` by default
   (`VECTISPIRE_PUBLISH_ADDRESS`) for a TLS proxy on the host; `0.0.0.0` is an operator's stated choice.
3. **Helm Chart ([`deploy/helm/vectispire/values.yaml`](../../../../deploy/helm/vectispire/values.yaml))**:
   - **Control Plane Shutdown**: `terminationGracePeriodSeconds: 90` (schema minimum `75` —
     `35 s` HTTP drain, `10 s` background jobs, `15 s` detached mutations/audit appends, `15 s`
     built-in worker container sweep via `BuiltInWorker::settle()`).
   - **Agent Shutdown & Executors**: `terminationGracePeriodSeconds` defaults to `90`
     (`drainTimeoutSeconds: 60` rendered as `VECTISPIRE_AGENT_DRAIN_TIMEOUT` + `15 s` failure
     report upload + `marginSeconds: 15`). Supports **`dind` sidecar** (`docker:29.9.2-dind` on a
     shared Unix socket, never TCP) or **`kubernetes` pod executor**
     ([decision 0045](../../en/decisions/0045-on-a-cluster-without-docker-agents-run-each-scanner-as-a-pod.md))
     running scan pods in a dedicated `PodSecurity: restricted` namespace guarded by a
     `ValidatingAdmissionPolicy` and matcher cache PVC.
   - **Workload Separation**: Required pod anti-affinity prevents agent pods from co-locating on
     nodes running the control plane (which holds `ENCRYPTION_KEY`).
   - **Schema Upgrade & Upload Screening**: an `upgrade-schema` init container applies pending
     migrations under the schema owner before anything serves (ASVS V13.2.2), and the chart refuses
     to render without `clamav.address` unless `clamav.acknowledgeUnscanned: true` states that
     uploads may be stored unscanned (ASVS V5.4.3).

---

## 4. Remote Agent (`vectispire-agent`) & Offline Verifier (`vectispire-verify`)

- **Transport & Pinning**: Outbound unidirectional HTTPS long-polling (`GET
  /api/v1/agent/jobs?wait=30`); plain HTTP is refused at startup except for explicit loopback
  addresses. Private CAs are pinned via `VECTISPIRE_TLS_CA_BUNDLE` (`PinnedCa`).
- **Zero Database Access**: `vectispire-agent` has zero SQL drivers in its dependency graph and
  never holds `ENCRYPTION_KEY` ([ADR 0003](../../en/decisions/0003-long-polling-for-agents.md)).
- **Crash Sweep & Graceful Drain**: On startup after `hello`, `Docker::adopt` sweeps orphaned
  scanner containers tagged `dev.vectispire.agent=<agent_id>`; on `SIGTERM`, the agent stops
  claiming, waits up to `VECTISPIRE_AGENT_DRAIN_TIMEOUT`, aborts remaining scans, and returns signed
  transient failure reports so the queue reschedules them immediately.

---

## 5. Health Probes & Prometheus Metrics

- **Separated Health Probes (`routes::health`)**:
  - `GET /actuator/health/liveness`: Reports `DOWN` **only** when a supervised background job is
    stalled/hung — never fails when the database is unreachable, avoiding simultaneous fleet-wide
    pod restarts.
  - `GET /actuator/health/readiness` (alias `GET /actuator/health`): Checks database connectivity,
    background job health (hung or crash-looping), and Vault Transit token validity. Neither probe
    is shed under load.
- **Metrics (`GET /actuator/prometheus`)**: Strictly authenticated by bearer scrape token
  (`VECTISPIRE_METRICS_SCRAPE_TOKEN[_FILE]`, never a browser session), exposing HTTP latency/counts
  (`vectispire_http_requests_total`, `vectispire_http_request_duration_seconds`), shedding counters,
  pool metrics, and live queue/agent gauges (2-second query budget, `vectispire_database_counts_up`
  status).
