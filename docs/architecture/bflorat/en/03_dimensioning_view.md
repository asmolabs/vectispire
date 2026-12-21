# Architecture Document — 03. Dimensioning & Performance View

* **Project:** Vectispire — ASPM & Security Control Plane (2.0.0 — Rust + Dioxus 0.7)
* **Template:** `bflorat/modele-da` — Architecture Document Template (Bertrand Florat)
* **Status:** Approved · **Version:** 2.0

---

## 1. Non-Functional Performance Requirements & Request Pipeline

1. **Quality Gate & Backlog Latency (`LOAD_TEST_RUST.md`)**: `POST /api/v1/gate` evaluates a
   target's indexed open backlog in $< 300\text{ ms}$. Under load testing on 100,000 issues
   (300 targets), V7's generated `t_issue.severity_rank` index (`idx_issue_state_rank_seen`)
   reduced first-page backlog sorting from `101 ms` to `0.09 ms` (`36 ms` p50 / `252 ms` p95
   end-to-end), and batched EPSS re-scoring (`500` rows per statement) reduced 20,030 updates from
   `~50 s` to `0.8 s`.
2. **Class-Isolated Load Shedding (`crates/vectispire-server/src/http/pipeline.rs`)**:
   - **Pool-Scaled General Bound**: Defaults to `REQUESTS_PER_CONNECTION * pool_size` (`4 × 16 = 64`
     in-flight requests via `VECTISPIRE_MAX_CONCURRENT_REQUESTS`), returning `503 Retry-After: 1`
     instead of piling up behind the 10-second `sqlx` acquire timeout.
   - **Class Isolation (`admission_of`)**: Health probes (`/actuator/health*`) and Prometheus
     metrics (`/actuator/prometheus`) are **never shed**. Sign-in routes (`SIGN_IN_ROUTES`) hold a
     dedicated reserved bound (`1/8` of general bound, minimum 4) so backlog traffic cannot lock out
     authentication. Agent long-polls (`WAITING_ROUTES`) use `Hold::release` and `Hold::retake`
     so an idle poll holds **zero** permits while waiting in memory (capped at `waiting_cap =
     1,024` concurrent polls), taking an agent permit only during the brief queue check.
3. **Non-Idle Deadlines, `ReadBy` & Detached Mutations**:
   - **Deadlines**: Standard routes enforce a `60 s` total deadline (`VECTISPIRE_REQUEST_TIMEOUT`);
     document exports, PDF renders, AI explanations, and large uploads listed in `LONG_ROUTES`
     enforce a `600 s` deadline (`VECTISPIRE_LONG_REQUEST_TIMEOUT`).
   - **`ReadBy`**: Wraps the HTTP request body so the full payload must arrive within the route
     deadline — preventing slow-loris stalls beyond `tower-http` idle timeouts.
   - **`detach` & `detach_future`**: All mutating HTTP methods (and explicitly `detach_future` on
     the OIDC `GET /login/oauth2/code/oidc` callback) execute inside a `tokio_util::task::TaskTracker`
     task holding the load permit until completion, bounded at `DETACHED_FACTOR = 2`× deadline
     (emitting `REQUEST_CUT` if exceeded). A client disconnect never aborts a committed write
     before its audit entry is recorded.
4. **Blocking & Bounded Concurrency Helpers**:
   - CPU-bound and synchronous OS work (Argon2id derivations, `pdf-writer` rendering, ZIP
     deflate/verification, and `SystemResolver` DNS lookups) is offloaded via
     `tokio::task::spawn_blocking`.
   - Fan-out operations (credential status checks, forge statuses, checklist template enrichment)
     use `join_bounded` (`limit = 8`) over `JoinSet`, preserving input order without unbounded task
     spawning.
5. **WebAssembly Bundle & Server Binary Profiles (`Cargo.toml`)**:
   - **`[profile.release]`** (control plane & agent): `opt-level = 3`, `lto = "fat"`,
     `codegen-units = 1`, `overflow-checks = true` for CPU-intensive server/crypto paths.
   - **`[profile.wasm-release]`** (`vectispire-ui` browser bundle): `opt-level = "z"`,
     `strip = "none"` (post-processed by `wasm-opt -Oz` and `scripts/precompress-ui.sh` into `.br`
     and `.gz`), and `overflow-checks = false` — yielding `~8.09 MB` raw (`8,087,084 B` on 18/12/2026 vs
     `WASM_BUDGET_BYTES = 9,300,000`) and `~1.89 MB` Brotli (`1,893,020 B` vs
     `WASM_BROTLI_BUDGET_BYTES = 2,177,000`), each budget the measure plus 15 % (`rust.yml`).

---

## 2. Volumetrics, Database Sizing, Retention & GDPR Erasure

| Entity / Table | Volumetric Estimate (100 Targets, 10,000 Scans) | Management, Indexing & Retention Strategy |
|---|---|---|
| **`t_scan` (Scan history)** | ~ 100,000 rows / year | `(repo_id, id)` and `(container_id, id)` indexes; old raw scan payloads purged hourly past `retention_keep_per_target` and `retention_max_age_days`. |
| **`t_finding` (Raw findings)** | ~ 500,000 rows | Indexed on `(scan_id)`, `(package_name)`, and `(issue_id)`; swept in children-first batches when deleted targets are purged. |
| **`t_issue` (Reconciled backlog)** | ~ 10,000 to 50,000 unique issues | Generated `severity_rank` (V7) with `(state, severity_rank, last_seen_at desc, id desc)`, `(state, repo_id)`, `(state, container_id)`, `(fingerprint)`, and `(identifier)`. |
| **`t_scan_evidence` (Raw tool output)** | Bounded per scan | Compressed gzip blobs capped by `VECTISPIRE_EVIDENCE_RAW_MAX_BYTES` (`16 MiB` default, configurable `1 B` to `48 MiB`), re-enforced by the control plane. |
| **`t_audit_log` & `t_audit_anchor`** | ~ 50,000 audit entries / year | Hash-chained (`t_audit_chain_head`) and externally anchored; **never expired by retention**, only pseudonymized on account deletion via GDPR `erasure` (`erased_by`). |
| **`t_rate_window` & Auth Tables** | Ephemeral windows | Hourly `housekeeping` purges expired `t_session`, `t_mfa_challenge`, `t_login_attempt`, `t_rate_window`, `t_sign_in_client`, decided `t_account_request`s, and old gate verdicts / build SBOMs / report runs / suggestion exchanges (`evidence_retention_days`) in bounded batches. |

### 2.1 GDPR Account Erasure (`storage::erasure`)
Deleting an account (`DELETE /api/v1/users/{id}` or SCIM `DELETE`) executes in one transaction:
every attribution column across ~50 references is cleared or pseudonymized to `erased:<id>`, known
clients and checklist contacts are removed, and audit rows are stripped of personal identifiers
while keeping `erased_by` linked to the chained `USER_DELETED` entry so the hash chain remains
verifiable.

---

## 3. Scale Coordination (`t_leader_lease` & `t_rate_window`)

### 3.1 Leader Leases (`t_leader_lease`) & Conditional Claims
The control plane runs **22 supervised background jobs** (`maintenance::JOBS`) on every instance.
Only **`scan-scheduler`** uses `t_leader_lease` via optimistic compare-and-swap (never `SELECT … FOR
UPDATE`) plus per-target row locks; all other periodic jobs (`outbox-relay`, `lease-reclaim`,
`triage-expiry`, `housekeeping`, `ticket-sweep`, `forge-discovery`, `forge-token-watch`,
`change-reviews`, `compliance-history`, `owasp-weekly`, `threat-feeds`, `posture-digest`,
`checklist-reminders`, `built-in-worker`, `credentialed-backlog`, `report-worker`,
`report-run-sweep`, `report-evidence-retention`, `vault-token`, `audit-anchoring`, `audit-held`) rely on
conditional SQL updates or unique keys so horizontal replicas coordinate conflict-free.

```sql
update t_leader_lease
   set holder = ?, expires_at = ?, acquired_at = ?, updated_at = ?
 where name = ? and holder = ? and expires_at = ?;
```

### 3.2 Shared Rate Windows (`t_rate_window`)
For multi-instance tracker webhook throttling (`VECTISPIRE_WEBHOOK_REQUESTS_PER_WINDOW`, default 300
per minute per IP / `/64`), `storage::rate_windows::hit` executes an atomic upsert and reads the
row's hit count inside **one transaction** under the row lock, preventing concurrent replicas from
overshooting the configured ceiling.

---

## 4. Resource Caps & Memory Budgets (`MemoryBudget`, `BoundedOutput`, Containers)

### 4.1 Control Plane Native Sizing
Compiled as a native Rust binary (`vectispire`) with no JVM heap, the control plane requires no
`-Xmx` tuning; Helm defaults to `500m` CPU / `1 GiB` memory request and `2 GiB` memory limit.

### 4.2 Agent Memory Budget (`MemoryBudget`, `vectispire-scanning/src/budget.rs`)
Because an agent runs up to 16 concurrent scans and each buffer can reach 256 MiB, `MemoryBudget`
enforces a shared process-wide byte ceiling (`VECTISPIRE_AGENT_MEMORY_BUDGET_MIB`, default `1024 MiB`,
minimum `256 MiB`, maximum `1 TiB`) backed by a KiB-granularity `tokio::sync::Semaphore`:
- A reader (scanner stdout/stderr, plugin output, or result upload) reserves its full ceiling up
  front (`MemoryBudget::reserve`), blocking if the fleet of active slots would exceed the budget.
- Once reading completes, `Reservation::keep(actual_bytes)` returns unused permits immediately,
  preventing OOM kills on the agent host.

### 4.3 Bounded Output Directories (`BoundedOutput`) & Container Limits
Every container executed by `vectispire-scanning` (Docker or Kubernetes) enforces strict ceilings:
- **Container Memory**: `2 GiB` (`Limits::default_for_host`), `512` PIDs, `15 minutes` timeout, and
  **`all_but_one` CPU cores** (floored at 1 CPU, clamped against `docker info` on Docker).
- **Scanner Stdout / Scratch**: `256 MiB` stdout cap (`Limits::DEFAULT_OUTPUT_BYTES`), `1 MiB`
  stderr cap (`STDERR_BYTES`), and `512 MiB` `noexec` `/tmp` scratch `tmpfs`.
- **`BoundedOutput`**: Size-limited `tmpfs` volume with an explicit inode ceiling (`OUTPUT_INODES`:
  `4,096` files for scanner plugins up to `256 MiB`, `16` files for report plugins up to
  `MAX_OUTPUT_BYTES = 50 MiB`), plus a `64 MiB` `tools` `emptyDir` margin on Kubernetes and `64 MiB`
  file inspection ceilings in `clone` / `secrets`.
