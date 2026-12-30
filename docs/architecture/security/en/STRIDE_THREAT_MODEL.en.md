# DFD-Based STRIDE Threat Model — Vectispire 2.0.0

This document presents the formal threat model for **Vectispire 2.0.0** (the full-stack Rust +
Dioxus 0.7 implementation in [`vectispire-rust/`](../../../../vectispire-rust/)) based on **Data
Flow Diagram (DFD)** modeling and **STRIDE Risk Mapping per Individual System Entity**.

---

## 1. Data Flow Diagram (DFD)

```mermaid
flowchart TB
    subgraph TB1["Trust Boundary 1: External Edge Perimeter (TB1)"]
        E1["E1: Security Analyst / Admin (Dioxus 0.7 WASM UI)"]
        E2["E2: CI/CD Pipeline (Jenkins / GitLab / GitHub)"]
        E3["E3: Remote Git Repo / Image Registry (Untrusted Code)"]
    end

    subgraph TB2["Trust Boundary 2: Control Plane Backend (TB2 — vectispire-server / vectispire-storage)"]
        P1["P1: API Handlers & Auth (axum / Caller<R, A>)"]
        P2["P2: Scan Orchestrator (ContainerExecutor / worker)"]
        P3["P3: Ingestor & Reconciler (results / backlog)"]
        P4["P4: Compliance, ASVS 5.0 & Gate Engine (compliance / asvs / gate)"]

        DS1[("DS1: SQL Database via sqlx 0.9<br/>(MySQL & PostgreSQL: Targets, Scans, Issues, ASVS 5.0, t_audit_log, t_audit_anchor, Sessions)")]
        DS2[("DS2: Ephemeral Disk Storage<br/>(Workspace / tmp / Clones)")]
    end

    subgraph TB3["Trust Boundary 3: Isolated Scanner Containers / Pods (TB3)"]
        P5["P5: Analysis Containers & Pods (Syft, Grype, Gitleaks, Checkov, Semgrep)"]
    end

    subgraph TB4["Trust Boundary 4: Remote Agent (TB4 — vectispire-agent)"]
        E4["E4: Remote Agent Worker (No DB/sqlx in crate graph)"]
    end

    subgraph TB5["Trust Boundary 5: Model Review Endpoint (TB5) — a host you run, or a third party"]
        E7["E7: Model Endpoint (Ollama / OpenAI-compatible API)"]
    end

    %% Data Flows
    E1 -->|"F1: Authentication & VEX Triage (HTTPS)"| P1
    E2 -->|"F2: Gate Evaluation (POST /api/v1/gate - API Key)"| P1
    E3 -->|"F3: Code Clone / Pull Archive Image"| DS2

    P1 -->|"F4: Read / Write Sessions, Users & Roles"| DS1
    P1 -->|"F5: Scan Trigger (Queue t_scan)"| DS1
    P1 -->|"F6: Compliance, ASVS 5.0 & Gate Evaluation"| P4
    P4 -->|"F7: Query Posture, Issues, SBOM, Excerpts & ASVS Decisions"| DS1

    P2 -->|"F8: Claim Queued Scans (Leader Lease)"| DS1
    P2 -->|"F9: Workspace Preparation & Source Mount"| DS2
    P2 -->|"F10: Launch Ephemeral Scanner Containers / Pods"| P5
    DS2 -->|"F11: Read-Only Source Mount"| P5

    P5 -->|"F12: Return Raw Artifacts (ScanArtifacts)"| P2
    P2 -->|"F13: Forward Artifacts for Ingestion"| P3
    P3 -->|"F14: Normalization, Fingerprinting & Immutable Write"| DS1

    E4 -.->|"F15: Long-Polling Job Fetch (GET /api/v1/agent/jobs)"| P1
    E4 -->|"F16: Launch Local Analysis Containers / Pods"| P5

    P1 ==>|"F17: Findings or Sealed ASVS Excerpts for Model Review (HTTPS)"| E7
```

---

## 2. STRIDE Threat Matrix per Individual Entity

---

### Entity E1: Security Analyst / Admin

| STRIDE Category | Threat Scenario / Attack Vector | Potential Impact | Implemented Control & Mitigation |
|---|---|---|---|
| **Spoofing** | User session impersonation by theft of the opaque session bearer token, or brute-force / credential-stuffing on `/api/v1/auth/login`. | Unauthorized admin dashboard access, falsification of VEX triage. | Passwords hashed with **Argon2id** (`vectispire-crypto/src/password.rs`, 19 MiB), derivations bounded by a **semaphore of 4** (`state.rs`, 10 s wait → `503 Retry-After: 5`). Passwords must pass `password_policy` (≥ 12 UTF-16 units, 46,296 embedded common passwords, context-word ban) and offline **HIBP** SHA-1 bisection lookup (`VECTISPIRE_BREACHED_PASSWORDS_FILE`, `breached_passwords.rs`, failing closed). Attempt ceilings in `t_login_attempt`, known-client budget (`t_sign_in_client`), and per-address bucket (`sign_in_bucket`). **A second factor owed by every role but the plain account** (`Role::owes_second_factor`, ASVS V6.3.3) — developers included since the RC 1 review, because their triage requests, tickets and registered repositories carry their name: TOTP (`vectispire-crypto/src/totp.rs`), `Standing::EnrolmentRequired` restricting a password-only session to enrolment and sign-out, and a single sign-on refused when the provider states no second factor (`oidc::Candidate::admits`). Sessions are 256-bit CSPRNG opaque tokens stored only as **SHA-256 hashes** in `t_session` (`token_hash`); in the Dioxus 0.7 WASM UI ([`session.rs`](../../../../vectispire-rust/crates/vectispire-ui/src/session.rs)), the token lives **in memory only** (never `localStorage`, `sessionStorage`, or cookies). |
| **Repudiation** | User changing a critical vulnerability triage to `NOT_AFFECTED` then denying having performed the action. | Lack of accountability in risk sign-off. | Mandatory recording of `user_id` and UTC timestamp in `t_issue_triage_event` and `t_audit_log` (serialized under `t_audit_chain_head` lock), linked by a **SHA-256 hash chain** (`audit::verify_chain`), mirrored post-commit on a dedicated **OS thread** (`audit-mirror` in `vectispire-storage/src/audit.rs`) to an append-only **NDJSON** file (`VECTISPIRE_AUDIT_MIRROR`), anchored externally via **RFC 3161 TSA** tokens (`audit_anchoring.rs`, `t_audit_anchor`), and verifiable offline by [`vectispire-verify`](../../../../vectispire-rust/crates/vectispire-verify/src/lib.rs). **The action and its entry commit together**: a governance action (triage, exception, standing rule, account and its requests, API key) holds its entry in its own transaction (`t_audit_held`, V19) and chains it right after the commit, or within a minute by the `audit-held` job — a process stopped in between no longer leaves an approval the log says nothing of. Each accepted scan also records its sanitized container commands (`recorded_command` / `audit_command_entries` — admission-filtered to `MAX_RECORDS`, capped in count, re-scrubbed for ANSI/bidi controls and secrets, and chunked inside `t_audit_log.description`). |
| **Elevation of Privilege** | Restricted user or `AUDIT_READER` attempting to access admin endpoints, credential management, or probe hidden routes. | Bypassing Role-Based Access Control (RBAC) or enumerating estate endpoints. | Compile-time typed axum extractor **`Caller<R, A>`** ([`auth.rs`](../../../../vectispire-rust/crates/vectispire-server/src/http/auth.rs)): every handler declares its `Requirement` (`OwnAccount`, `Personal`, `Enrolling`, `AnyAccount`, `Writer`, `ChecklistWriter`, `AuditLogReader`, `CoverageReader`, `EstateInventoryReader`, `InstallationReader`, `GovernanceReader`, `SecurityLead`, `Administrator`, `PlatformGovernor`) and accepted credential `Admission`. Anonymous routes are restricted to `routes::ANONYMOUS`, enforced by `every_route_refuses_the_anonymous_unless_listed` (`tests/http.rs`). **Stealth `AuditReader` confinement**: `Role::AuditReader` reaches only its own account, the audit trail/dossier, scan coverage/forge inventory, and what the installation runs; any other route answers **404 `no-such-route`** identically to an unserved path (`ApiError::no_such_route`), still audited `ACCESS_DENIED`, enforced by `the_audit_reader_reaches_the_trail_and_its_own_account_only`. |
| **Elevation of Privilege** | A signed-in account naming a repository, container, scan, or finding that belongs to another account's estate (object-level authorization, BOLA). | Another team's repositories, findings, and triage read or changed. | **The main risk on this API, and the one `Caller<R>` does not cover alone**: a role extractor proves the caller's identity and role, not whose estate the response describes. Every route naming a target takes its caller as `Scoped<R>`, whose extractor resolves the **`Visibility`** (account grants ∪ team grants ∪ project grants, intersected with any API key restriction) and hands it to the service, which passes it to the SQL query before paging, or refuses via `Visibility::require` answering **404, never 403**, so a refusal cannot confirm existence. `every_target_route_resolves_visibility` (`tests/http.rs`) reads each route's extractors from the router: a route taking a path parameter or a query from a caller who may not see every target takes that caller as `Scoped<R>` — the visibility resolved as the request is admitted — or fails the suite, unless it is named with its reason as installation-wide; no handler is excused otherwise. |
| **Information Disclosure** | Any signed-in account reading the transparency screen (`GET /api/v1/transparency`) to map the network or pick an exploit — the internal registry scanner images are mirrored from, the database's exact version — or asking for the signed dossier in a loop. | Reconnaissance handed to the least-privileged account; the installation's signing key and every SBOM read on demand. | `transparency::Detail` gives the mirror's registry and the exact database version to the administrative roles and the audit reader only; any other reader gets the image without its registry and the major version, on the screen and in the dossier alike. The signed dossier is held to **5 per account in 10 minutes**, counted across instances in `t_rate_window` (`Ceiling::TRANSPARENCY_DOSSIER`, `429` with `Retry-After`). |

---

### Entity E2: CI/CD Pipeline (Jenkins / GitLab / GitHub Actions)

| STRIDE Category | Threat Scenario / Attack Vector | Potential Impact | Implemented Control & Mitigation |
|---|---|---|---|
| **Spoofing** | Theft of a CI/CD integration API token stored in pipeline secrets. | Fraudulent Gate API queries and security posture exfiltration. | Integration keys (`zsk_...`) looked up by 12-character prefix, stored strictly as **Argon2id hashes** (`api_keys.rs`, 1-minute SHA-256 `key_cache` re-reading the DB row each call), with configurable expiration, target restrictions, and typed scopes (`ReadScope`, `ScanScope`, `ExportScope` on `Caller<R, A>`), throttled at 600 req/min (`KeyBudget`). A role change or a deactivation revokes the account's keys with its sessions, in the same transaction: a key owes no second factor and would otherwise outlive the gesture that answers an incident. |
| **Information Disclosure** | Leakage of confidential details in Quality Gate responses (`POST /api/v1/gate`). | Disclosing unresolved vulnerability details to unauthorized parties. | Gate evaluation (`routes::gate::evaluate`, `Scoped<Writer, ScanScope>`, decided in `gate_service`) returns only the binary verdict (`passed`), policy violations, and issue severity counts — never cleartext secrets or source code. |

---

### Entity E3: Remote Git Repository / Container Image (Untrusted Code)

| STRIDE Category | Threat Scenario / Attack Vector | Potential Impact | Implemented Control & Mitigation |
|---|---|---|---|
| **Tampering** | Scanned repository embedding a malicious `.gitleaks.toml` configuration to ignore secret detection. | Concealing security flaws and bypassing audit controls. | **Server-side enforced configuration**: `vectispire-scanning/src/secrets.rs` passes an internal `--config` and ignores target repository configs ([ADR 0006](../../en/decisions/0006-semgrep-rules-written-here.md)). Inline waivers (`# nosemgrep`, `gitleaks:allow`, `#checkov:skip=`) are reported as `suppressedInSource` rather than obeyed. |
| **Tampering** | Scanned repository shipping a `.checkov.yaml`/`.checkov.yml`, `.gitleaksignore`, or `.semgrepignore` — files the scanners read from the analysed tree whatever their command line says — to skip checks, drop secret fingerprints, exclude source files, or execute custom Checkov Python checks. | Findings silenced, a clean report resolving the backlog and passing the gate ([ADR 0007](../../en/decisions/0007-none-is-not-an-empty-list.md)); arbitrary code of the target executed in the IaC scanner's container. | **Removed from the clone before any scanner runs**: `config_files::remove_from` (`vectispire-scanning/src/config_files.rs`), called by [`ContainerExecutor`](../../../../vectispire-rust/crates/vectispire-scanning/src/runner.rs) on the built-in worker and on agents, deletes them at any depth without following symlinks and logs what it removed. |
| **Elevation of Privilege** | Exploit attempt in scanner container parser to escape to host via Docker socket or Kubernetes cluster credentials. | Complete takeover of the Vectispire host machine or cluster. | **No container mounts the Docker socket — the control plane included** ([ADR 0018](../../en/decisions/0018-the-docker-socket-is-never-mounted.md)). On Docker ([`docker.rs`](../../../../vectispire-rust/crates/vectispire-scanning/src/docker.rs)), a `docker-socket-proxy` on an internal network restricts API endpoints, and scanners run with `CapDrop: ["ALL"]`, `no-new-privileges`, `ReadonlyRootfs: true`, read-only source mounts, and `NetworkMode: "none"` for code/secret scanners. On Kubernetes ([`pods.rs`](../../../../vectispire-rust/crates/vectispire-scanning/src/kubernetes/pods.rs), [ADR 0045](../../en/decisions/0045-on-a-cluster-without-docker-agents-run-each-scanner-as-a-pod.md)), scan pods enforce `automountServiceAccountToken: false`, `enableServiceLinks: false`, `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`, and `NetworkPolicy` isolation. **Residual**: `POST /containers/create` on Docker accepts `Binds`, so code execution *in the control plane* still reaches the host; only a remote agent separates the two. |

---

### Entity E4: Remote Agent Worker (`vectispire-agent`)

| STRIDE Category | Threat Scenario / Attack Vector | Potential Impact | Implemented Control & Mitigation |
|---|---|---|---|
| **Spoofing** | Unauthorized agent attempting to connect to control plane to claim scan jobs. | Source code exfiltration or scan result falsification. | Mandatory token authentication via revocable `agent`-scope keys (`agent_auth.rs`, Argon2id), HTTPS via `rustls` (`VECTISPIRE_TLS_CA_BUNDLE`, plain HTTP refused off loopback), exclusive HTTPS long-polling (`/api/v1/agent/jobs`), and strict `AgentContract` version range (`OLDEST_SERVED..=CURRENT`). Refused bearer tokens are capped per address (`bearer_ceiling`, 60/5 min) and audited (`BEARER_TOKEN_THROTTLED`). |
| **Tampering** | A **stolen agent API key** used to hand back an empty result, resolving the target's whole backlog of that type. | Every open vulnerability on a target silently disappears from the screens, exports, and gate verdict, leaving a scan that looks like it ran. | **Result attestation** ([`attestation.rs`](../../../../vectispire-rust/crates/vectispire-crypto/src/attestation.rs)): an operator pins an Ed25519 public key on the agent's row out of band, and that agent's results and failure reports must carry an Ed25519 signature over the scan id and exact body (`attestation::verify`). **The key is never one the agent announces.** Refusals are audited (`AGENT_RESULT_REFUSED`). **Opt-in per agent**: an agent without a pinned key behaves without signature checks. |
| **Information Disclosure** | A **TLS-terminating proxy** between agent and control plane removes or replaces the agent's sealing key to read a delegated SSH key or HTTPS token. | A repository's deployment credential read by whoever administers the proxy — the one party sealing exists to exclude. | **Signed sealing key** ([`sealing.rs`](../../../../vectispire-rust/crates/vectispire-crypto/src/sealing.rs), `recipient.rs`, [ADR 0031](../../en/decisions/0031-a-sealing-key-is-believed-only-on-the-pinned-key.md)): the agent generates an ephemeral **X25519** pair per process start and signs its announcement with its pinned **Ed25519** result-signing key over its id and generation (`sealing::verify_announcement`); the control plane accepts only a verified key, keeps the newest, and seals delegated credentials via X25519 + HKDF-SHA256 + AES-256-GCM (refusing low-order points via `was_contributory()` on both seal and open). **No clear delivery**: an agent with no pinned signing key receives no delegated credential. Refusals are audited (`AGENT_SEALING_KEY_REFUSED`) and sent to the SIEM (`VECTI-SEC-020`). |
| **Elevation of Privilege** | Compromised remote agent attempting to execute SQL queries directly on the central database or read master secrets. | Unauthorized reading/modification of enterprise database or decryption of all stored credentials. | **Compile-time crate-graph isolation**: `vectispire-agent` and `vectispire-scanning` hold **zero dependency** on `vectispire-storage`, `sqlx`, or any MySQL/PostgreSQL driver — enforced by [`deny.toml`](../../../../vectispire-rust/deny.toml) and [`isolation.rs`](../../../../vectispire-rust/crates/vectispire-agent/tests/isolation.rs) (`no_database_crate_is_in_the_agents_graph`). The agent never possesses `ENCRYPTION_KEY` ([ADR 0003](../../en/decisions/0003-long-polling-for-agents.md)). Graceful shutdown calls `agent.executor().settle(...)` to drain and clean up running containers before exit. |

---

### Entity E5: Identity Provider (OIDC sign-on, SCIM 2.0 provisioning)

*Added after the first version of this model: neither federation nor provisioning existed when the
entities above were drawn, and an entity that is not drawn is not reasoned about.*

| STRIDE Category | Threat Scenario / Attack Vector | Potential Impact | Implemented Control & Mitigation |
|---|---|---|---|
| **Spoofing** | An identity from the provider claiming a Vectispire account it was never granted, or a second subject binding to a name that already belongs to someone. | Silent takeover of an existing account, including an administrator's. | Sign-on (`single_sign_on.rs`, `vectispire-crypto/src/oidc.rs`) uses Authorization Code + PKCE `S256`, constant-time state verification, RS256 ID token verification via `ring` (rejecting `none`, `HS256`, and embedded keys), and strict **binding, not provisioning**: an identity with no account is refused and logged (`Single sign-on refused: no account named …`), and `sub` (`keycloak_id`) binds under row lock only via verified email by default (never to privileged or local-MFA accounts). Lifting a password requirement clears pending `t_mfa_challenge` rows in the same transaction, and federated accounts reject stale local password hashes via `sign_in_password()` during password change and MFA enrolment/replacement. Callback completion uses `pipeline::detach_future` so a client disconnect does not abort mid-transaction. |
| **Elevation of Privilege** | An IdP administrator raising a role through SCIM rather than through Vectispire, bypassing four-eyes and audit paths. | Role change with no Vectispire-side accountability. | `/scim/v2/Users` and `/scim/v2/Groups` (`routes::scim`, `scim_auth::ScimClient`) require `VECTISPIRE_SCIM_ENABLED` and a ≥ 32-char bearer token compared in constant time via `Secret::matches`; sessions and API keys on `/scim` receive `403` (`ACCESS_DENIED`). SCIM cannot create or elevate administrative accounts (`Role::is_privileged`). |
| **Repudiation** | A privilege granted through the provider leaving no trace on this side. | A change nobody here can account for. | OIDC sign-ons and SCIM provisioning write through the same storage and audit paths (`t_audit_log`, actor `SCIM provisioning`). |

---

### Entity E6: External Issue Tracker (Jira, GitLab, GitHub, ServiceNow webhooks)

*Also added afterwards. This is the only inbound entry point reachable without an account, which
is the whole reason it is worth a table of its own.*

| STRIDE Category | Threat Scenario / Attack Vector | Potential Impact | Implemented Control & Mitigation |
|---|---|---|---|
| **Spoofing** | Anyone on the network posting a forged webhook to move a triage decision. | An unpatched vulnerability marked resolved by a stranger. | `routes::tickets` / `domain::tickets` verifies each provider's convention — `X-Gitlab-Token`, GitHub HMAC-SHA256 over the raw body, or shared token — using **`Secret::matches`** ([`secret.rs`](../../../../vectispire-rust/crates/vectispire-kernel/src/secret.rs)), which compares SHA-256 digests with `subtle::ConstantTimeEq` so timing leaks neither length nor prefix, behind a 300/min per-address bucket and shared `t_rate_window`. |
| **Spoofing** | The same, on a deployment that has not configured a secret. | The above. | **Mitigated: an unset secret closes the route.** With `ticket_webhook_secret` empty, every call is refused with `403`; an unreadable sealed secret fails closed like a wrong signature (`401`). Accepted "not affected" decisions queue as `pending_approval` for a second human approver. |
| **Tampering** | A replayed legitimate payload re-applying a decision that has since been reversed. | A reopened issue silently re-resolved. | **Mitigated for thirty days (`REPLAY_DAYS`).** `t_webhook_delivery` records the SHA-256 of each accepted body with its provider; replays within 30 days answer `200` and change nothing. **Residual**: a body captured and replayed after 30 days is accepted again — and still lands in the approval queue rather than settling. |

---

### Entity E7: Model Review Endpoint (Ollama, or an OpenAI-compatible API)

*Added last, and it should have been first. Any flow to an external model endpoint is governed as an
untrusted egress boundary even when self-hosted, because "the destination is a machine I control" is
a configuration value, not a property of the design.*

| STRIDE Category | Threat Scenario / Attack Vector | Potential Impact | Implemented Control & Mitigation |
|---|---|---|---|
| **Information Disclosure** | The endpoint is a public address, so findings or sealed ASVS source excerpts leave the estate in a request body under a third party's retention policy and jurisdiction. | Exposure of estate vulnerability posture or selected source excerpts repository by repository. | The outbound guard (`vectispire_domain::outbound`, `crate::ai::validated_url`) runs `Policy::InternalRequired` by default — **resolving the hostname** and refusing public, link-local, metadata, and reserved addresses rather than pattern-matching strings. Lifting it requires `ai_review_allow_remote_url` (`true`). Revalidated on **every call**, so direct DB writes cannot bypass it. (`ai-advisor` and `owasp-review` send finding facts only; `checklist_ai_suggestions` is off by default twice and sends `asvs-excerpts` only when explicitly enabled; the dedicated project OWASP ASVS 5.0 module in `P4` stays deterministic inside `TB2` and never reaches `E7`.) |
| **Repudiation** | Nobody can say who decided data could leave to a public model endpoint, or when. | An unanswerable question at the first audit that asks it. | `ai_review_risk_acknowledged_by` / `_at` are stamped **by the server** from the authenticated session and `Clock`, refused on the wire (`routes::settings`, `settings_admin`), erased when the switch turns off, and recorded in `t_audit_log`. |
| **Spoofing** | A destination on the internal network that is not the model — a typo, or DNS rebinding under the deployment. | Data posted to an unintended host or internal service. | `OutboundGuard` + **`PinnedSender`** ([`pinned.rs`](../../../../vectispire-rust/crates/vectispire-server/src/egress/pinned.rs)) pin the TCP socket to the exact IP addresses resolved during validation with no redirects and `rustls` certificate verification. **Residual**: internal `http://` destinations remain exposed to local network spoofing if TLS is not enabled. |
| **Tampering** | The endpoint returns findings or suggestions the operator acts on; a compromised one can hide a real vulnerability or invent one. | Misdirected remediation effort, or a real issue dismissed. | Model outputs are **advisory and additive**: `ai_review` findings never suppress scanner findings, `include_ai_review` defaults to `false` in gate evaluation ([ADR 0005](../../en/decisions/0005-quality-never-blocks-the-gate.md)), and checklist suggestions remain proposals until a human answers. |
| **Denial of Service** | A slow or unavailable endpoint holding the request path open. | Reviews pile up; the screen that asked for one waits. | `ai_review_timeout_seconds` bounds every call; `PinnedSender` enforces read timeouts, `DEADLINE_IN_TIMEOUTS` (2×), and a 4 MiB body ceiling; failed reviews stay absent (`None` / deterministic fallback, [ADR 0007](../../en/decisions/0007-none-is-not-an-empty-list.md)). |
| **Information Disclosure** | The API key for a third-party endpoint read out of the settings table or a screen. | An account somebody else can spend. | `ai_review_openai_key` is sealed in one of the **14 sealed stores** (`Context::openai_key()`), written only through `PUT /api/v1/settings/ai-openai-key`, refused by the generic settings route, and returned by no route at all (`GET` reports presence only). |

---

### Process P1: API Handlers & Backend Security Layer (`axum` / `vectispire-server`)

| STRIDE Category | Threat Scenario / Attack Vector | Potential Impact | Implemented Control & Mitigation |
|---|---|---|---|
| **Denial of Service** | HTTP request flooding on login, scan trigger, or expensive export/upload routes; malicious uploads (XXE, zip bombs, malware). | Thread/pool exhaustion, OOM, or parser compromise. | Bounded pipeline (`pipeline.rs`): `VECTISPIRE_MAX_CONCURRENT_REQUESTS` (64 default, shedding immediately with `503 Retry-After: 1`; health probes exempt), `VECTISPIRE_REQUEST_TIMEOUT` (60 s; 10 min for `LONG_ROUTES`), **Argon2id semaphore of 4** (10 s wait → `503`), DB statement timeouts (`VECTISPIRE_DB_STATEMENT_TIMEOUT`), DB pool wait timeout (10 s → `503`), body ceilings (`RawBody<LIMIT>`, 1 MiB default), IP rate limiting (`sign_in_bucket`, `bearer_ceiling`), asynchronous scan queue (`t_scan`), and leader leases (`t_leader_lease`). All 8 upload routes are scanned via **ClamAV** (`antivirus.rs` / `clamd.rs`, `zINSTREAM` when `VECTISPIRE_CLAMAV_ADDRESS` is configured; the Helm chart refuses to render without `clamav.address` unless `clamav.acknowledgeUnscanned` — failing closed: `422 upload-infected` + `UPLOAD_INFECTED` / `MALWARE_UPLOAD_REFUSED`, or `503 antivirus-unavailable`) before bounded parsing (`safe_xml` without DTDs, `strict_json`, zip inflation caps). |
| **Information Disclosure** | Sensitive information leak via error responses or debug routes. | Internal structural disclosure, SQL errors, or stack traces. | Typed `ApiError` (`error.rs`) emitting sanitized **RFC 9457** `application/problem+json` responses with `ProblemCode` and `x-request-id` correlation id; no stack traces, SQL, or secrets ever serialized (`Secret` redacts `Debug`). |
| **Information Disclosure** | An account without administration reading the settings to learn who is alerted, which tracker account acts and where findings are sent; a shared proxy keeping a SCIM listing of every account or the key census. | Targets for phishing or redirection named to any reader; directory and custody data served from a cache to somebody else. | The alert recipients (`notification_mail_to`), the tracker account (`ticket_user`) and the OpenAI-compatible URL (`ai_review_openai_url`) are `Sensitivity::Secret`, hidden from non-administrators as the webhook URLs are. `Cache-Control: no-store` covers `/api/`, `/scim/`, `/actuator/` and `/v3/api-docs` (`headers::PRIVATE_PREFIXES`), not `/api/` alone. |

---

### Process P2: Scan Orchestrator (`ContainerExecutor` / `worker.rs`)

| STRIDE Category | Threat Scenario / Attack Vector | Potential Impact | Implemented Control & Mitigation |
|---|---|---|---|
| **Elevation of Privilege** | Built-in worker using host SSH key to clone unauthorized Git repositories. | Unauthorized cloning of confidential private repos not assigned to the target. | **Partially mitigated, residual risk accepted rather than absent.** A target's sealed `t_ssh_key` wins; a repository with its own key never touches the host's. However, `VECTISPIRE_HOST_SSH` (`WithoutKey::HostSsh` in `worker.rs::docker_executor`) is **`true` by default** — falling back to `~/.ssh` for repositories without a key. The shipped `docker-compose.yml` mounts none and sets `VECTISPIRE_HOST_SSH=false`. **On a shared install, set `VECTISPIRE_HOST_SSH=false`** so adding a URL cannot clone using the host's identity. |
| **Denial of Service** | Massive repository, infinite loop in SAST rule, or huge scanner output exhausting worker RAM/disk. | Worker hang, OOM kill taking concurrent scans down, or disk exhaustion. | Per-container CPU/RAM limits (`Limits`) and timeouts in `ContainerExecutor` ([`runner.rs`](../../../../vectispire-rust/crates/vectispire-scanning/src/runner.rs)), **`MemoryBudget`** ([`budget.rs`](../../../../vectispire-rust/crates/vectispire-scanning/src/budget.rs), default 1024 MiB semaphore bounding concurrent output buffers across up to 16 slots), and **`BoundedOutput`** (`container.rs`, size- and inode-bounded tmpfs for plugin outputs). |

---

### Process P3: Ingestor & Reconciler (`results` / `backlog`)

| STRIDE Category | Threat Scenario / Attack Vector | Potential Impact | Implemented Control & Mitigation |
|---|---|---|---|
| **Tampering** | Crashed scanner returning empty list `[]`, causing backlog issues to be resolved. | Silent resolution of unpatched vulnerabilities in historical tracking. | **"None is not empty" principle** ([ADR 0007](../../en/decisions/0007-none-is-not-an-empty-list.md)): Failed scan step remains `None` and leaves the existing backlog intact. |
| **Tampering** | Duplicate issue injection during scanner output processing. | Backlog clutter and loss of existing VEX qualifications. | Deterministic SHA-256 fingerprinting ([`Issue::fingerprint`](../../../../vectispire-rust/crates/vectispire-domain-findings/src/issue.rs), `uq_issue_fingerprint`) with location deduplication `(filePath + line)`. |

---

### Process P4: Compliance, ASVS 5.0 & Quality Gate Engine (`compliance` / `asvs` / `gate`)

| STRIDE Category | Threat Scenario / Attack Vector | Potential Impact | Implemented Control & Mitigation |
|---|---|---|---|
| **Tampering** | Attempting to alter Gate verdict result stored in the database. | Deploying a vulnerable component into production. | The answer a pipeline receives is never read back from storage: `routes::gate::evaluate` recomputes it on each request via `gate::evaluate` over the target's current open issues and active policy, then records the verdict in `t_gate_verdict`. **Residual**: `t_gate_verdict` itself is not hash-chained; whoever can write to the database can rewrite historical verdict rows, just as they can rewrite the issues the gate reads. |
| **Tampering** | Scanner re-runs overwriting human OWASP ASVS 5.0 decisions, breaking `Issue::fingerprint` when tagging `cwes`/`asvs_refs`, or injecting `javascript:` URLs into evidence links. | Silent loss of audit rationale/VEX triage or stored XSS via clicked evidence URLs. | `cwes` and `asvs_refs` (V15) are excluded from `Issue::fingerprint`, keeping existing issues and triage intact across re-scans. Deterministic evaluation (`domain::asvs::evaluate`) computes `measured` / `divergence` / advisory suggestions without mutating `t_project_asvs_entry`. `ValidatedEntry::parse` enforces catalogue IDs, required justification on `NotApplicable`, and HTTP/HTTPS-only `evidenceUrl`; writes record `AsvsLevelUpdated` / `AsvsRequirementDecided` audit events. |
| **Information Disclosure** | Exposing regulatory compliance posture (NIS 2, DORA, ISO 27001) or partial project OWASP ASVS 5.0 assessments/exports to unauthorized users (BOLA / CSV formula injection). | Disclosing organizational security weaknesses or compromising analyst spreadsheets on CSV export. | Strict `Visibility` filtering (`Scoped<R>`'s allowance) and `Caller<GovernanceReader>` role checks on evidence bundles, verdict registers, and PDF compliance export reports (`vectispire-server/src/pdf`). For ASVS 5.0 (`routes::asvs`), reads require `Scoped<AnyAccount>` and writes `Scoped<Writer>`, while `sees_whole_project` (in `asvs_service`) demands `Visibility::Everything`, a project grant, or visibility over every repository in the project (answering **404** for partial, hidden, or absent projects); sealed `t_scan_asvs_excerpts` are opened under row-bound `Sealing::scan_excerpts(scan_id)` inside `TB2`, and CSV exports (`asvs::to_csv`) neutralise spreadsheet formulas (`=`, `+`, `-`, `@`, `\t`, `\r`). |

---

### Process P5: Isolated Analysis Containers & Pods (Syft, Grype, Gitleaks, Checkov, Semgrep)

| STRIDE Category | Threat Scenario / Attack Vector | Potential Impact | Implemented Control & Mitigation |
|---|---|---|---|
| **Information Disclosure** | Analyzer container attempting to transmit scanned source code or secrets to external servers. | Exfiltration of intellectual property and valid tokens. | **Total network isolation** (`NetworkMode: "none"` on Docker, `vectispire.dev/network: none` `NetworkPolicy` on Kubernetes) for code and secret scanner containers (Gitleaks, Checkov, Semgrep). |
| **Elevation of Privilege** | Compromised analyzer binary attempting to write to host filesystem or reach Kubernetes API. | Host filesystem alteration or cluster privilege escalation. | Source directory mounted **read-only**, unprivileged execution with `CapDrop: ["ALL"]`, `no-new-privileges`, `ReadonlyRootfs: true`; on Kubernetes pods (`pods.rs`), `automountServiceAccountToken: false`, `enableServiceLinks: false`, `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, and `seccompProfile: RuntimeDefault`. |

---

### Data Store DS1: Relational SQL Database (MySQL 8.4 LTS / 9.x & PostgreSQL 17 / 19 via `vectispire-storage`)

| STRIDE Category | Threat Scenario / Attack Vector | Potential Impact | Implemented Control & Mitigation |
|---|---|---|---|
| **Tampering** | SQL injection or unauthorized schema drift across database engines. | Arbitrary database read/write or silent schema divergence. | **Compile-time SQL confinement & parameterization**: `sqlx` 0.9 parameterized queries are strictly confined to `vectispire-storage` ([`deny.toml`](../../../../vectispire-rust/deny.toml) bans `sqlx` and drivers from every other crate); [`Engine::sql`](../../../../vectispire-rust/crates/vectispire-storage/src/lib.rs) uniformly translates `?` and backtick quoting between MySQL and PostgreSQL; `char(36)` IDs are trimmed (`trim_end()`) to eliminate PostgreSQL blank-padding mismatches. Hand-written migrations **`V1`–`V19`** (`vectispire_schema_history`, SHA-256 checksums) are the sole schema authority, applied by a separate schema-owner account (`vectispire upgrade-schema`) while the serving process runs with row-only DML privileges. |
| **Information Disclosure** | Theft of private SSH keys, integration secrets, or sealed source excerpts during a SQL dump or leaked backup. | Compromise of Git credentials, webhooks, MFA secrets, or AI suggestion excerpts. | Mandatory encryption at rest using **AES-256-GCM** (`v2:` format, 96-bit nonce, row context AAD, `vectispire-crypto/src/cipher.rs`) or **HashiCorp Vault Transit** (`vault:v<n>:…`, `VECTISPIRE_ENCRYPTION_KMS_TYPE=vault`) across **14 sealed stores** (`Store::ALL` in `encryption_census.rs`, audited by `GET /actuator/encryption` and rotated via `vectispire reseal-secrets`). In-memory secrets use `Secret(Zeroizing<String>)` (`secret.rs`), and CLI subcommands wire `SystemResolver` + `outbound_settings` (`main.rs`). |
| **Information Disclosure** | Indefinite retention of raw secret scanner reports (`Gitleaks`) containing cleartext tokens. | Token leaks upon direct database read. | Automatic raw payload purging (`t_scan.cves`, `sbom`) by `retention` task. On the executor ([ADR 0049](../../en/decisions/0049-each-scan-keeps-its-evidence.md)), Gitleaks evidence is reduced to an allowlist of locating fields and Semgrep/Checkov strip quoted source/code blocks; `Finding` and `Issue` store **only file path and line number** — never cleartext secret values. |
| **Tampering** | Malicious deletion or modification of rows in `t_audit_log`, including truncation of the newest entries. | Erasure of administrative action evidence. | **SHA-256 Hash Chain** (`t_audit_log`, serialized by `t_audit_chain_head` lock, verified by `audit::verify_chain`), mirrored post-commit on an **OS thread** to an append-only NDJSON file (`VECTISPIRE_AUDIT_MIRROR`), externally anchored via **RFC 3161 TSA** tokens (`t_audit_anchor`), and verifiable offline without the server or database via [`vectispire-verify`](../../../../vectispire-rust/crates/vectispire-verify/src/lib.rs) (DSSE verification also rejects any mismatched non-empty `keyid`). |
| **Spoofing / Information Disclosure** | A host answering in the database's or Vault's place, or listening between them and the control plane. | Every stored row, the Vault token and every secret sealed or opened read or altered in transit. | A root certificate given (`VECTISPIRE_DB_SSL_ROOT_CERT`, or the URL's) implies `verify-identity` — the default used to ignore it and accept any certificate; a connection whose certificate is not checked is said at every start unless the database is on this machine. A plain-HTTP Vault endpoint stops the start unless Vault is on this machine (`config::vault_settings`), as the agent refuses a plain-HTTP control plane. **Residual**: without a root certificate and off this machine, the database's identity is not verified — said in the log, not refused. |

---

### Data Store DS2: Ephemeral Disk Storage (`Workspace` / `tmp`)

| STRIDE Category | Threat Scenario / Attack Vector | Potential Impact | Implemented Control & Mitigation |
|---|---|---|---|
| **Information Disclosure** | Temporary cloning directories or credentials left on host disk after scan completion. | Local reading of source code or secrets by other system processes. | Recursive cleanup of `Workspace` on completion/drop; SSH deployment keys written `0600` outside scanner mounts and removed with the clone; HTTPS tokens passed to `git` via host-scoped environment headers. |
| **Tampering** | Modifying cloned source code in temporary directory before scanner execution. | Falsification of analysis findings. | Workspace created in a secure temporary directory (`0700`) accessible only by the Vectispire process user, and mounted `read-only` into analysis containers. |

---

### Data Flows in Transit — the flows whose *transit* carries a threat of its own

*Every flow in the diagram **is** analysed — at its two endpoints, in the entity, process and
data-store matrices above, which is where a threat against `P5` or `DS2` belongs. What follows is
the smaller set where the crossing itself is the exposure, independently of what sits at either end.
The others are deliberately not repeated here.*

| DFD Flow | STRIDE Category | Threat Scenario / Attack Vector | Potential Impact | Implemented Control & Mitigation |
|---|---|---|---|---|
| **F1, F2 (HTTP API & Dioxus 0.7 WASM UI)** | **Information Disclosure / XSS** | Interception of credentials or API tokens in transit over network, or script/style injection in the browser UI. | Theft of user sessions or CI API tokens. | **Vectispire does not enforce TLS**: transport encryption and HSTS belong to the reverse proxy in front of it (`headers.rs` omits HSTS so internal plain-HTTP origins stay reachable). Every response sets strict security headers ([`headers.rs`](../../../../vectispire-rust/crates/vectispire-server/src/http/headers.rs)): `Content-Security-Policy` with `default-src 'self'`, **`style-src 'self'`** (no `'unsafe-inline'`), **`script-src 'self' 'wasm-unsafe-eval'`** (no `'unsafe-eval'`), `object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'`, plus `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, COOP/COEP/CORP, and `Cache-Control: no-store` on `/api/`, `/scim/`, `/actuator/` and `/v3/api-docs`. In the Dioxus 0.7 WASM UI: bearer tokens live **in memory only** ([`session.rs`](../../../../vectispire-rust/crates/vectispire-ui/src/session.rs)), clipboard writes use safe **`Reflect::get`** (`clipboard.rs`), and file downloads use revoked **`Blob`** Object URLs (`download.rs`). **Residual**: a deployment exposed without a TLS proxy carries sessions and API keys in clear — the shipped `docker-compose.yml` publishes the port on `127.0.0.1` by default (`VECTISPIRE_PUBLISH_ADDRESS`), so that takes an operator's choice rather than an omission. |
| **F12, F14 (Ingestion)** | **Tampering** | Injecting duplicate issues or altering findings during DB transit. | Backlog clutter and loss of VEX triage state. | Deterministic SHA-256 fingerprinting ([`Issue::fingerprint`](../../../../vectispire-rust/crates/vectispire-domain-findings/src/issue.rs)) with location deduplication `(filePath + line)`. |
| **F15 (Long-Polling Agent)** | **Elevation of Privilege** | Remote agent attempting SQL injection or unauthorized reads via job fetching stream. | SQL injection and direct database access. | HTTPS via `rustls` (`VECTISPIRE_TLS_CA_BUNDLE`), typed JSON DTOs (`vectispire-contracts`), and **compile-time absence** of `vectispire-storage` / `sqlx` in `vectispire-agent` and `vectispire-scanning` ([`isolation.rs`](../../../../vectispire-rust/crates/vectispire-agent/tests/isolation.rs), [`deny.toml`](../../../../vectispire-rust/deny.toml), [ADR 0003](../../en/decisions/0003-long-polling-for-agents.md)). |
| **F17 (Model Review & Outbound Egress)** | **Information Disclosure / SSRF** | Outbound HTTP/TLS/syslog calls (model endpoints, webhooks, forges, trackers, SIEM, ClamAV, TSA) reaching cloud metadata, internal services, or public destinations via DNS rebinding. | Loss of confidentiality or internal network SSRF. | `OutboundGuard` + **`PinnedSender`** ([`pinned.rs`](../../../../vectispire-rust/crates/vectispire-server/src/egress/pinned.rs)) / `SyslogSender` (`siem/syslog.rs`) validate resolved IPs on every call and pin the socket to checked addresses with no redirects; model endpoints require internal addresses by default unless `ai_review_allow_remote_url` is set with a server-stamped acknowledgement. See **E7**. |
