# 03 — Security

> The formal analyses live beside this chapter: the
> **[STRIDE threat model](../security/en/STRIDE_THREAT_MODEL.en.md)** walks each category with the
> control that answers it, and the
> **[OWASP ASVS 5.0 register (Rust)](../security/en/ASVS_RUST.en.md)** links every level 2
> requirement to its mechanism and its test.

Vectispire is a security tool, which does not make it secure: it makes it **interesting to attack**.
It holds deployment keys, reaches Docker or Kubernetes, renders data produced by hostile trees, and
returns compliance verdicts someone has an interest in making lie.

## Compile-time and memory guarantees

In Vectispire 2.0.0, core safety rules are compiler gates rather than review conventions:

- **`#![forbid(unsafe_code)]`** across all 14 workspace crates, plus `overflow-checks = true` in
  `[profile.release]` for the control plane and agent.
- **No panics in production code**: `[workspace.lints.clippy]` denies `unwrap_used`, `expect_used`,
  `panic`, `todo`, `unimplemented`, `dbg_macro`, `print_stdout`, `print_stderr`, and `mem_forget`.
- **One secret wrapper (`vectispire_kernel::secret::Secret`)**: wraps `Zeroizing<String>`, redacts
  `Debug` as `<redacted>`, implements no `Display`, requires explicit `.expose()` to read, wipes on
  drop (`zeroize`), and provides `Secret::matches` comparing SHA-256 digests in constant time via
  `subtle`.
- **All 14 crates enforce `#![warn(unreachable_pub)]`** so the public surface of every crate is
  deliberate.

## Assets and protection

| Asset | Where / Custody | Protection mechanism |
|---|---|---|
| SSH deployment keys, HTTPS clone tokens, forge tokens, document signing key(s), TOTP secrets & backup codes, tracker & notification secrets, OpenAI key, SIEM auth header, ASVS excerpts, checklist suggestion exchanges | **14 sealed stores** (`encryption_census::Store::ALL`) | AES-256-GCM (`v2:`, `SecretCipher`) bound to row-specific `Context` (`ssh_key:<id>`, `scan:<id>:asvs_excerpts`, …) or delegated to **HashiCorp Vault Transit** (`vault:v1:`, `Kms`), verified at startup (`Transit::start`) and audited via `GET /actuator/encryption` |
| `ENCRYPTION_KEY` / Vault token | Environment or `/run/secrets/*` (`*_FILE`) | `EncryptionKey` is `ZeroizeOnDrop` with redacted `Debug`; rotated via `vectispire reseal-secrets`; Vault token refreshed every minute (`vault-token` job: file re-read + `renew-self`) |
| Passwords & MFA | `t_user`, `t_mfa_challenge` | Argon2id (`m=19 MiB, t=2, p=1`) under a derivation semaphore; `NewPassword::parse` enforces 12+ chars, 46,296 offline SecLists passwords, context words, and optional offline HIBP breached-password file (`VECTISPIRE_BREACHED_PASSWORDS_FILE`); a second factor owed by **every role but the plain account** — developers included, whose triage requests, tickets and registered repositories a stolen password should not sign (`Role::owes_second_factor`, `Standing::EnrolmentRequired` / `t_session.second_factor`; a single sign-on without the provider's second factor is refused) |
| Docker / Kubernetes execution | `vectispire-scanning` (`ContainerExecutor`) | `docker-socket-proxy` or Kubernetes `restricted` Pod Security ([0018](decisions/0018-the-docker-socket-is-never-mounted.md), [0045](decisions/0045-on-a-cluster-without-docker-agents-run-each-scanner-as-a-pod.md)); `cap_drop ALL`, `no-new-privileges`, read-only root, never uid 0, network off except Syft/Grype |
| Audit trail | `t_audit_log`, `t_audit_held`, `VECTISPIRE_AUDIT_MIRROR`, `t_audit_anchor` | SHA-256 hash chain serialised under `t_audit_chain_head` row lock; a governance action's entry (triage, exceptions, triage rules, accounts and their requests, API keys) held in the action's own transaction (`t_audit_held`, V19) and chained right after its commit, or within a minute by `audit-held` if the process stopped; external JSON-lines mirror written after commit, RFC 3161 TSA anchoring (`audit-anchoring`), offline verification via `vectispire-verify`, GDPR in-place erasure (`erased_by`) |

## Trust boundaries

```mermaid
flowchart LR
    subgraph hostile["Hostile data"]
        CODE["Scanned source code & images"]
        FEED["Advisory feeds, forges, trackers, AI endpoints"]
    end
    subgraph proc["vectispire-server — holds ENCRYPTION_KEY / Vault token"]
        APP["Axum routes, pipeline & services<br/>Caller&lt;R, A&gt;, Visibility, CSP"]
        PIN["PinnedSender & OutboundGuard<br/>DNS pinned per request, no redirects"]
    end
    subgraph scan["vectispire-scanning / vectispire-agent — NEVER storage"]
        EXEC["Ephemeral containers<br/>cap_drop ALL, non-root, network off"]
    end
    subgraph edge["Edge"]
        USER["Analyst's browser (Dioxus 0.7 WASM)"]
        CI["CI pipeline / SCIM — scoped key"]
        AGENT["Remote agent — Ed25519 + X25519"]
        AUD["Auditor — vectispire-verify (offline)"]
    end

    CODE --> EXEC
    EXEC -->|"results = typed data (Ed25519 signed by agent)"| APP
    APP -->|"HTTPS / pinned TLS (X25519 sealed credentials)"| AGENT
    FEED -->|"guarded & pinned"| PIN --> APP
    APP -->|"CSP: base-uri 'none', style-src 'self', wasm-unsafe-eval"| USER
    CI --> APP
    APP -->|"signed zips, DSSE & audit log"| AUD
```

## Authentication, visibility, and stealth 404 confinement

1. **Typed route admission (`auth::Caller<R, A>`)**: every handler declares both its role
   requirement `R` (`Administrator`, `GovernanceReader`, `SecurityLead`, `AuditLogReader`, `AnyAccount`, …)
   and credential form `A` (`SessionOnly` by default, or `ReadScope` / `ScanScope` / `ExportScope`
   for API keys). Any handler without `Caller` must be listed in `routes::ANONYMOUS`, verified
   against the live router by `tests/http.rs`.
2. **404, never 403, for target visibility**: `Visibility` intersects the account's direct and
   team grants (including project grants resolved per request) with any API key restriction. A target
   outside that estate returns **404**, indistinguishable from absence. `tests/http.rs`
   (`every_target_route_resolves_visibility`) reads each route's extractors from the router itself:
   a route that takes a path parameter or a query from a caller who may not see every target takes
   that caller as `Scoped<R>`, whose visibility is resolved as the request is admitted — or is named,
   with its reason, as installation-wide. Every such route takes `Scoped`: no list excuses a handler
   written before it.
3. **`Role::AuditReader` stealth confinement**: an `AuditReader` may inspect the audit log, verify
   the chain, download the audit dossier, read the scan coverage report (names and dates only, no
   findings) and what the installation runs, and manage its own account
   (`Requirement::OPEN_TO_THE_AUDIT_READER`). Every other
   route answers **`404 no-such-route`**, audited `ACCESS_DENIED`.
4. **What the installation says of itself (`/api/v1/transparency`, `InstallationReader`)**: any
   account and the audit reader read the build, the schema, the scanner images and their isolation.
   Two details map the network or name the published defects to try, so `transparency::Detail`
   keeps them to the administrative roles and the audit reader: the registry a scanner image is
   mirrored from, and the database's exact version (anybody else reads the image without its registry
   and the major version). The signed dossier is a signature and a read of every SBOM: five per
   account in ten minutes, counted across instances (`Ceiling::TRANSPARENCY_DOSSIER`, `429`).
5. **Settings that name a destination are an administrator's to read**: the alert recipients
   (`notification_mail_to`), the tracker account (`ticket_user`) and the OpenAI-compatible URL
   (`ai_review_openai_url`) are `Sensitivity::Secret` like the webhook URLs — a reader of the
   settings learns neither who is alerted nor where findings are sent.
6. **Throttling across instances and edges**: password attempts are counted in `t_login_attempt`
   before verification (uniform Argon2 timing on unknown users), tracker webhooks share fixed
   windows in `t_rate_window`, refused bearer credentials hit `bearer_ceiling` (60/5 min per IP or
   IPv6 `/64`), and `VECTISPIRE_TRUSTED_PROXIES` governs `X-Forwarded-For` parsing across exact
   address families.

## Outbound SSRF & DNS-rebinding pinning, agent & verifier isolation

- **SSRF & DNS-rebinding defense (`PinnedSender` + `OutboundGuard`)**: `Guard` validates URLs and
  every resolved IP against `ReservedEndpoints` (Docker daemon, database, Kubernetes API, metadata
  ranges, link-local, loopback according to per-use `Policy`). `PinnedSender` (`OutboundPost`,
  `OutboundHttp`, `OutboundDownload`, `OutboundBinary`) builds a one-shot HTTP client pinned to the
  exact checked IP addresses with redirects disabled, no ambient proxy, strict body caps, and
  private CAs trusted alone via `PinnedCa`. ClamAV (`antivirus::clamd`, scanning every upload before
  parsing or storing) and SIEM TLS (`syslog`) enforce the same guard and pinning. CLI subcommands
  (`migrate` and `reseal-secrets`) construct the same `Outbound` + `SystemResolver` guard when
  connecting to Vault Transit.
- **Agent isolation (`vectispire-agent` & `vectispire-scanning`)**: neither crate has any path to
  `vectispire-storage` or any SQL driver (`vectispire-agent/tests/isolation.rs` and `deny.toml`,
  [0003](decisions/0003-long-polling-for-agents.md)). Delegated credentials are sealed per scan to
  the agent's verified ephemeral X25519 public key, and results/failures are signed with the agent's
  pinned Ed25519 key. Plain HTTP is refused for non-loopback control-plane URLs.
- **Offline verifier isolation (`vectispire-verify`)**: `vectispire-verify/tests/footprint.rs`
  proves the verifier links no database driver, no Tokio runtime, no HTTP stack, and no TLS crate.
  Auditors check signed exports, compliance bundles, hash chains, and RFC 3161 tokens against a
  pinned public key without trusting the server.
- **Content Security Policy**: `headers::security_headers` sets `base-uri 'none'`, `style-src 'self'`,
  `script-src 'self' 'wasm-unsafe-eval'`, `frame-ancestors 'none'`, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` on `/api/`, `/scim/`,
  `/actuator/` and `/v3/api-docs` — a SCIM listing of every account or the key census must not stay in a shared
  proxy's cache any more than an API answer. No component emits
  inline `<style>` or `style=` attributes, verified in Chromium on every push.

## Transport to what the control plane depends on

- **Vault**: a plain-HTTP `VECTISPIRE_ENCRYPTION_VAULT_ENDPOINT` endpoint stops the start unless Vault is
  on this machine (`config::vault_settings`) — the token and every secret sealed or opened would
  cross the network in clear. The rule is the agent's for its control plane.
- **Database**: a root certificate given (`VECTISPIRE_DB_SSL_ROOT_CERT`, or the URL's own) implies
  `verify-identity`; before, the default mode ignored it and any certificate was accepted. An
  explicit `VECTISPIRE_DB_SSL_MODE` keeps its word, and a connection whose certificate is not checked
  is said at every start unless the database is on this machine.
- **Browsers and agents**: Vectispire serves plain HTTP and leaves TLS to a proxy. The shipped
  `docker-compose.yml` therefore publishes the port on `127.0.0.1` (`VECTISPIRE_PUBLISH_ADDRESS`),
  where a TLS proxy on the host reaches it; `0.0.0.0` is a choice an operator states.

## Residual risks, stated rather than implied

- **Remote agent's local Docker/cluster endpoints**: `ReservedEndpoints` protects the control
  plane's own daemon, database, and cluster API; a remote agent's local `DOCKER_HOST` is outside the
  control plane's visibility, though clone commands only invoke `git`/`ssh` over allowed schemes
  (with `git://` refused except on loopback).
- **Local `ENCRYPTION_KEY` vs HashiCorp Vault**: under local key custody, a host compromise of the
  control plane exposes `ENCRYPTION_KEY`; deploying with `VECTISPIRE_ENCRYPTION_KMS_TYPE=vault`
  moves sealing custody to Vault Transit.
- **Standalone embedded worker**: running with `VECTISPIRE_EMBEDDED_WORKER=true` keeps the
  container endpoint beside the control plane ([0018](decisions/0018-the-docker-socket-is-never-mounted.md));
  setting it to `false` with remote agents on separate hosts provides full host isolation.
