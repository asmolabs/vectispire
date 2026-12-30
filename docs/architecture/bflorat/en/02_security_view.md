# Architecture Document — 02. Security View

* **Project:** Vectispire — ASPM & Security Control Plane (2.0.0 — Rust + Dioxus 0.7)
* **Template:** `bflorat/modele-da` — Architecture Document Template (Bertrand Florat)
* **Status:** Approved · **Version:** 2.0

---

## 1. Non-Functional Security Requirements (NFR)

1. **Memory Safety & Panic-Free Workspace**: `unsafe_code = "forbid"` is enforced across every
   workspace crate in `Cargo.toml`, alongside Clippy `deny` rules for `unwrap_used`, `expect_used`,
   `panic`, `todo`, `unimplemented`, `dbg_macro`, `print_stdout`, `print_stderr`, and `mem_forget`.
2. **Data Confidentiality at Rest**: Systematic AEAD encryption of all **14 sealed stores** under
   `ENCRYPTION_KEY` or HashiCorp Vault Transit custody, combined with `Secret(Zeroizing<String>)`
   redaction and zeroization in memory.
3. **Watertight Source Code & Upload Isolation**: Zero risk of source code exfiltration by scanner
   containers, combined with fail-closed ClamAV malware scanning on every user upload route.
4. **Audit Log Tamper-Evidence & External Anchoring**: Any selective edit or deletion in
   `t_audit_log` is detected by the SHA-256 hash chain, tail deletions are detected by the
   off-database file mirror, and full-log rewrites are detected by RFC 3161 TSA anchoring.
5. **Least Privilege for Remote Agents**: Remote agents cannot reach the SQL database — enforced by
   the crate graph (`deny.toml` and `isolation.rs`), so any violation fails to compile — and never
   hold `ENCRYPTION_KEY`. They receive repository deployment keys only in `DELEGATED` mode, sealed
   (X25519 → HKDF → AES-256-GCM) to an ephemeral public key attested by the agent's pinned Ed25519
   signing key ([decision 0031](../../en/decisions/0031-a-sealing-key-is-believed-only-on-the-pinned-key.md));
   `LOCAL`, the default, sends nothing ([decision 0003](../../en/decisions/0003-long-polling-for-agents.md)).

---

## 2. Authentication, Session Security & RBAC

### 2.1 Password Hashing, HIBP Policy & Anti-Brute-Force Protection
- **Argon2id with Concurrency Semaphore**: User passwords and API keys are hashed with **Argon2id**
  (`m=19456`, `t=2`, `p=1`, OWASP parameters). Derivations on the control plane are bounded by a
  dedicated semaphore (`CONCURRENT_DERIVATIONS = 4` in `state.rs`) so credential bursts cannot
  exhaust CPU or starve unrelated handlers; unknown users still run a dummy hash for uniform timing.
- **Offline Breached-Password & Policy Enforcement (`NewPassword::parse`, `breached_passwords`)**:
  Every password creation/change (including the bootstrap `SUPERUSER`) checks at least 12 characters,
  rejects 46,296 embedded common passwords from SecLists (NFKC and case folded), rejects derivatives
  of username/brand/product, and queries an optional sorted SHA-1 Have I Been Pwned file offline on
  disk (`VECTISPIRE_BREACHED_PASSWORDS_FILE`), failing closed at startup if unreadable (`400
  password-breached`).
- **In-Memory Sign-In Bucket & Trusted Proxies**: A per-process token bucket (`sign_in_bucket`, 10
  attempts/min per client IP or `/64` IPv6 prefix) guards password sign-in, MFA verification,
  password change, MFA removal, SSO start/callback, and SSO hand-off exchange before any database
  lookup or Argon2id derivation. `X-Forwarded-For` is trusted only from `VECTISPIRE_TRUSTED_PROXIES`.
- **Persistent Brute-Force Throttle (`t_login_attempt`, `t_sign_in_client`)**: Counts failures across
  all instances in SQL (5 per account from one client, 50 per account globally, 20 per client
  across accounts per 15-minute window). Past the global account ceiling, unknown clients are shed
  with `429 account-throttled`, while known clients (`t_sign_in_client`) or requests carrying an
  MFA code proceed under a uniform 1-second refusal floor.
- **Bearer Refusal Ceiling (`bearer_ceiling`)**: Caps refused bearer tokens (sessions, API keys,
  SCIM token) at 60 failures in 5 minutes per client address (`429`, audited `ACCESS_DENIED`,
  signalled `BEARER_TOKEN_THROTTLED`).
- **Integration API Keys & SCIM 2.0**: Keys (`zsk_` prefix) use Argon2id with a 60-second
  in-memory derivation cache (`key_cache`, 4,096 entries) validated on every request against the live
  SQL row (`id` and stored hash) so revocations take effect immediately across instances. SCIM
  routes accept only `ScimClient` (`VECTISPIRE_SCIM_TOKEN[_FILE]`, ≥ 32 chars).
- **OIDC Single Sign-On**: Mandatory `S256` PKCE, constant-time `state`, nonce binding in an
  `HttpOnly` `SameSite=Lax` cookie (`zs_sso`), RS256 verification (≥ 2048-bit key via `ring`), and
  one-time `zs_handoff` cookie (`Secure` under HTTPS `VECTISPIRE_PUBLIC_URL`).

### 2.2 Mandatory Second Factor, RBAC, `AuditReader` & `Visibility`
Authorization has two halves enforced at compile time and verified across the whole router:

- **Typed Route Extractor (`Caller<R, A>`)**: Every protected Axum handler requires `Caller<R, A>`
  with a compile-time `Requirement` (`Administrator`, `SecurityLead`, `GovernanceReader`,
  `PlatformGovernor`, `Writer`, `ChecklistWriter`, `AnyAccount`, `CoverageReader`,
  `InstallationReader`, etc.) and credential scope
  (`SessionOnly`, `ReadScope`, `ScanScope`, `ExportScope`). Anonymous routes must be listed
  explicitly in `routes::ANONYMOUS`; `every_route_states_its_requirement` and
  `every_route_refuses_the_anonymous_unless_listed` verify the entire router automatically.
- **Mandatory Second Factor (`Role::owes_second_factor`, `t_session.second_factor`)**: In 2.0.0
  (ASVS V6.3.3), **every role but the plain account** owes a second factor — the privileged roles
  and, since the RC 1 review, the developer, whose triage requests, tickets and registered
  repositories carry its name. A session that has not proved it (`Standing`) can only enrol TOTP
  (`POST /api/v1/auth/mfa/enable`) and sign out — every other endpoint returns `403
  second-factor-required` — and a single sign-on is refused when the provider states no second
  factor. Enrolment terminates the restricted session so a fresh two-factor login is required. Such
  an account cannot delete its own factor (only replace it via `POST /api/v1/auth/mfa/replace` on
  proof of the current one, or recover via CLI `vectispire reset-second-factor` when lone). Linking
  an account on an identity provider's claim stays refused for the privileged roles alone
  (`Role::is_privileged`).
- **Stealth `AuditReader` Confinement (`Role::AuditReader`, `AUDIT_READER`)**: Reads only the audit
  trail, audit verification/dossier, scan coverage (names/dates, no findings), what the installation runs, and its own account
  (`Requirement::OPEN_TO_THE_AUDIT_READER`). Every other route answers **`404 no-such-route`**,
  indistinguishable from an unserved path, and audits `ACCESS_DENIED`. Never bound via SSO or SCIM.
- **Estate `Visibility` (404-Never-403)**: A target route resolves `Visibility` (account grants
  intersected with API key restriction; half-restricted keys fail closed) and passes it into SQL
  queries or refuses with `ApiError::not_found` (**404, never 403**), preventing existence
  enumeration.
- **Four-Eyes Governance & Approver Independence**: Under `triage_four_eyes_required`, exemptions,
  checklist sign-offs, template publications, report plugin approvals, and privileged account
  requests (`t_account_request`) require two distinct identities. `t_account_administration` and
  `t_administrator_removal` (V4, surviving account deletion) block self-created or recently
  administered approvers (`approver-not-independent`) and lone-admin circumvention.
- **Transparency Without Reconnaissance (`InstallationReader`, `transparency::Detail`)**: Any account
  and the audit reader read what the installation runs; the registry a scanner image is mirrored
  from and the database's exact version go to the administrative roles and the audit reader only
  (others read the image without its registry and the major version). The signed dossier is held to
  5 per account in 10 minutes across instances (`Ceiling::TRANSPARENCY_DOSSIER`, `429`).
- **Settings Naming a Destination**: `notification_mail_to`, `ticket_user`, and
  `ai_review_openai_url` are `Sensitivity::Secret`, hidden from non-administrators like webhook URLs.

| Requirement / Role | Roles Admitted | Scope |
|---|---|---|
| `Administrator` | `SUPERUSER`, `ADMIN` | Accounts, teams, keys, agents, clone credentials, forges, settings |
| `SecurityLead` | `SUPERUSER`, `ADMIN`, `CISO` | Write gate policies, rule sets, SIEM config, licence policy, SoA, certified scope |
| `GovernanceReader` | + `AUDITOR` | Read-only audit log, compliance evidence/bundles, gate register, rules, SIEM |
| `PlatformGovernor` | `SUPERUSER` only | `target_visibility`, `triage_four_eyes_required`, `integrations` switches, SARIF sources, plugins |
| `Writer` | `ADMIN`, `CISO`, `SECURITY_CHAMPION`, `DEVELOPER` | Triage issues, open tracker tickets, OWASP/AI reviews — not the auditor, the governor, nor the plain account |
| `ChecklistWriter` | `Writer` roles + `USER` | Open, answer, prove, confirm, and submit a project checklist |
| `AuditReader` | `AUDIT_READER` | Stealth 404 everywhere except audit log, coverage inventory, transparency, and own account |
| `AnyAccount` / `ReadScope` | Any active account but the audit reader / API key | Estate views and `POST /api/v1/gate`, narrowed by `Visibility` |

---

## 3. Data Protection at Rest, Key Custody & Memory Safety

### 3.1 `Secret(Zeroizing<String>)` & Constant-Time Comparison
Every password, token, private key, and signing seed is held in `vectispire_kernel::secret::Secret`
(`Zeroizing<String>`). Its `Debug` prints `<redacted>`, it implements no `Display` and no
`Default`, its bytes are wiped on drop, and `Secret::matches` compares SHA-256 digests in constant
time via `subtle::ConstantTimeEq`.

### 3.2 AES-256-GCM, Vault Transit & the 14 Sealed Stores
All sensitive persisted values are encrypted using `SecretCipher` (**AES-256-GCM**, `v2:` context
bound to row/store identity) via `Keyring::seal` under `ENCRYPTION_KEY`, or delegated to **HashiCorp
Vault Transit** (`VECTISPIRE_ENCRYPTION_KMS_TYPE=vault`, context-bound `vault:v1:`), with
`VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS` supported for decryption-only rotation.

- **Key Custody & Rotation (`GET /actuator/encryption`, `vectispire reseal-secrets`)**: Every
  sealed value is tracked across **14 sealed stores** (`encryption_census::Store`):
  1. `SshKeys` (`t_ssh_key`)
  2. `GitTokens` (`t_git_token`)
  3. `ForgeConnections` (`t_forge_connection`)
  4. `DocumentSigningKey` (`internal.document_signing_key`)
  5. `PublishedSigningKeys` (`internal.published_signing_keys`)
  6. `TotpSecrets` (`user:totp_secret:<id>`)
  7. `TotpBackupCodes` (`user:backup_codes:<id>`)
  8. `TrackerToken`
  9. `TrackerWebhookSecret`
  10. `NotificationSigningSecret`
  11. `OpenaiKey`
  12. `SiemAuthorization`
  13. `AsvsExcerpts` (`t_scan_asvs_excerpts`)
  14. `SuggestionExchanges` (`t_checklist_suggestion_exchange`)
- **CLI Custody & `SystemResolver`**: Offline CLI commands (`vectispire migrate` and `vectispire
  reseal-secrets`) instantiate `Outbound` with `SystemResolver` to resolve Vault Transit endpoints
  safely against SSRF rules.
- **Vault Token Watchdog**: `vault-token` refreshes file-based tokens (`_TOKEN_FILE`) and calls
  `renew-self` every minute; a refused token marks `/actuator/health` `DOWN`.

### 3.3 Agent Cryptographic Sealing & Attestation
- **Result Attestation**: Agents sign results (`ScanArtifacts` and failure reports) with **Ed25519**
  (`ed25519-dalek`) when a key is pinned on the agent row.
- **Ephemeral Credential Sealing**: In `DELEGATED` mode, agents generate an ephemeral **X25519**
  (`x25519-dalek`) keypair per process, sign its announcement with their Ed25519 key, and receive
  target SSH keys / HTTPS tokens sealed via X25519 → HKDF-SHA256 → AES-256-GCM.

---

## 4. Outbound Guard, Upload Antivirus, Confinement & CSP

### 4.1 SSRF & DNS-Rebinding Defense (`Guard` & `PinnedSender`)
Every outbound call (webhooks, issue trackers, GitLab/GitHub forges, OIDC provider, AI model
endpoints, threat feeds, ClamAV, and SIEM syslog over TLS) passes through
`vectispire_domain::outbound::Guard` and `PinnedSender` (`SyslogSender::pinned` for syslog TLS).
DNS resolution (`SystemResolver`) runs on a blocking thread, every resolved IP is validated against
policy (`PublicOnly`, `InternalAllowed`, `InternalRequired`) and reserved infrastructure endpoints
(Docker daemon, database, Kubernetes API), and the underlying HTTP/TLS client is pinned directly to
the checked IP addresses with redirects, environment proxies, and retries disabled. Custom private
CAs (`PinnedCa`) replace public webpki roots strictly for that destination.

### 4.2 Fail-Closed Malware Screening (`antivirus::clamd`)
When `VECTISPIRE_CLAMAV_ADDRESS` is set (checked via `Policy::InternalRequired` + startup `PING`
and max-size stream check), `antivirus::screen` streams every uploaded file (proofs, workbooks,
SARIF, coverage, test reports, build SBOMs, VEX documents, and rule sets up to 4 files concurrently)
to `clamd` **before** parsing or storage. Infected uploads return `422 upload-infected` and emit
`UPLOAD_INFECTED` / `MALWARE_UPLOAD_REFUSED` (`VECTI-SEC-044`); an unreachable `clamd` fails closed
with `503 antivirus-unavailable`.

### 4.3 Analysis Container Confinement
All scanner and report-plugin containers executed by `vectispire-scanning` (Docker or Kubernetes)
enforce a closed shape:

| Security Measure | Implementation | Confinement Objective |
|---|---|---|
| **Privilege Dropping** | `cap_drop: ["ALL"]`, `no-new-privileges`, seccomp `RuntimeDefault` | Prevent privilege escalation inside containers. |
| **Non-Root Enforcement** | `RunAs` numeric `uid:gid` (never UID 0; `1000:1000` in images) | Prohibit running hostile code as root on either backend. |
| **Read-Only Root & Mounts** | Read-only root FS + read-only source mount + `noexec` scratch `tmpfs` | Guarantee analyzer cannot tamper with scanned trees or host. |
| **Network Isolation** | `Network::None` (Secrets, SAST, IaC, report plugins) | Prevent code or secret exfiltration. |
| **Socket & API Isolation** | No Docker socket inside containers; Pod Security `restricted` on k8s | Prohibit host daemon or cluster takeover. |

### 4.4 Content Security Policy (CSP)
Because the UI compiles to WebAssembly with one external stylesheet (`vectispire.css`) and external
JS loader, `headers::security_headers` enforces a strict CSP without inline scripts or inline styles:
```
default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'
```
The CI `browser` job rejects any build containing `<style>`, `style=`, or inline `<script>` tags.
The same layer sets `Cache-Control: no-store` on `/api/`, `/scim/`, `/actuator/`, and `/v3/api-docs`, so neither a
SCIM listing nor the key census stays in a shared proxy's cache.

### 4.5 Transport to the Database, Vault & the Browser
- **Database**: a root certificate given (`VECTISPIRE_DB_SSL_ROOT_CERT`) implies `verify-identity`;
  an unverified connection is logged at every start unless the database is on this machine.
- **Vault**: a plain-HTTP endpoint stops the start unless Vault is on this machine
  (`config::vault_settings`).
- **Browser & agents**: TLS belongs to the proxy in front; `docker-compose.yml` publishes the
  plain-HTTP port on `127.0.0.1` by default (`VECTISPIRE_PUBLISH_ADDRESS`).

---

## 5. Audit Log Tamper-Evidence, Mirror & RFC 3161 TSA Anchoring

1. **Hash Chain (`t_audit_log`)**: Appends are serialized across instances under `t_audit_chain_head`
   row locks with strictly monotonic timestamps (`head + 1 ms`), computing an unkeyed SHA-256 chain
   over NUL-separated fields (`Hash_N = SHA256(Hash_{N-1} | Timestamp_N | Operation_N | Resource_N |
   User_N | IP_N | UserAgent_N | Description_N)`). A governance action holds its entry in its own
   transaction (`t_audit_held`, V19) and chains it right after the commit — or within a minute by
   the `audit-held` job — so an approval never commits without its entry.
2. **Off-Database Mirror (`VECTISPIRE_AUDIT_MIRROR`, `FileMirror`)**: Appends each entry as JSONL
   immediately after commit; verification compares entry hashes as a multiset to expose tail
   deletions.
3. **RFC 3161 TSA Anchoring (`t_audit_anchor`, `audit_anchoring`)**: Periodically stamps the chain
   head and entry count (`vectispire-audit-anchor/1`) against an external Time-Stamping Authority via
   `PinnedSender` (`vectispire_crypto::timestamp` strict DER verification), catching full-chain
   rewrites.
4. **GDPR Erasure & Offline Verification (`vectispire-verify`)**: Deleted accounts erase PII across
   `t_audit_log` while recording `erased_by` pointing to the chained `USER_DELETED` entry;
   `vectispire-verify` independently validates the chain, erased links, and RFC 3161 tokens offline.

---

## 6. STRIDE Threat Model & ASVS 5.0 Level 2 Register

* **DFD STRIDE Threat Model**: [`STRIDE_THREAT_MODEL.en.md`](../../security/en/STRIDE_THREAT_MODEL.en.md)
* **OWASP ASVS 5.0 Level 2 Verification Register**: [`ASVS_RUST.en.md`](../../security/en/ASVS_RUST.en.md)
