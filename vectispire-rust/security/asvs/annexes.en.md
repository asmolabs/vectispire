## Annexes — the documentation ASVS asks for

Several ASVS requirements ask not for a control but for a document: this one. Each annex describes what
**this version** of the code does; what is not ported is said to be.

### Authentication pathways

*V6.1.3, V6.3.4*

| Pathway | State | Where |
|---|---|---|
| Username and password → session | **in service** | `POST /api/v1/auth/login`, `crates/vectispire-server/src/routes/auth.rs` |
| Second factor (TOTP, backup codes) | not ported — an account that has one is **refused** at sign-in (503) | same |
| OIDC single sign-on | not ported — `GET /api/v1/auth/methods` answers `configured: false` | — |
| Integration API keys | not ported — no route accepts them | — |
| Agent keys → `/api/v1/agent/*` | **in service** — an integration key with the `agent` scope, belonging to an enabled agent, as `Authorization: Bearer` or `X-API-Key`; looked up by its 12-character prefix, verified by Argon2id, refused when expired; every refusal one 401 sentence, a disabled agent named | `crates/vectispire-server/src/agent_auth.rs` |
| SCIM token → `/scim/v2/*` | **in service** while `VECTISPIRE_SCIM_ENABLED` is on with a token of at least 32 characters — compared in constant time, recognised on the SCIM routes and nowhere else (every other route is 401 to it); a session or a key on `/scim` is 403 and audited `ACCESS_DENIED` | `crates/vectispire-server/src/scim_auth.rs` |

No other pathway exists: the only routes reachable without a session are listed in `ANONYMOUS`
(`crates/vectispire-server/src/auth.rs`) — health, sign-in, sign-in methods — and a test calls every route
without a credential to check it.

### Limits and anti-automation

*V6.1.1, V2.1.3, V15.1.3*

| Limit | Value | Scope | Answer |
|---|---|---|---|
| Sign-in failures of an account from one client | 5 / 15 min | per account **and** per typed name (case folded), per address | 429, `Retry-After`, `retryAfterSeconds` |
| Sign-in failures of an account from everywhere | 50 / 15 min | per account and per typed name | same |
| Sign-in failures of a client, all accounts | 20 / 15 min | per address | same |
| Refused bearer credentials (session tokens, API keys, the SCIM token) | 60 / 5 min (`VECTISPIRE_BEARER_FAILURES_PER_WINDOW`, `_WINDOW`); only failures, only requests carrying one | per address (/64 in IPv6) | 429, `Retry-After`, `retryAfterSeconds`; one `ACCESS_DENIED` entry when the budget empties, signalled to the SIEM (`BEARER_TOKEN_THROTTLED`) |
| Concurrent Argon2 derivations | 4, 10 s wait | process | 503, `Retry-After: 5` |
| Request body | 1 MiB | every route | 413 |
| Page size | 1 to 500 on a page boundary (`ListWindow`), on every list — anything else refused, never cut | route | 400 |

**Against malicious lockout**: the low ceiling (5) counts an account *from one client*; whoever knows a
name does not lock its owner out, who signs in from another address. A successful sign-in clears the
counters it proves (this account, this name, this client) and only those.

**A difference with Java, accepted for this version**: the windows are kept in memory, per process (Java
shares them in `t_rate_window`), and the global budget does not let through a client known to the account.
An installation of this version therefore runs **one instance**.

**Expensive operations**: Argon2 derivation (19 MiB of memory a verification) — bounded above;
migrations at start-up — under a lock, one instance at a time.

### Sessions

*V7.1.1, V7.1.2*

- **Token**: 256 bits from the operating system's generator, base64url-encoded; `t_session` keeps its
  SHA-256 only.
- **Idle**: 60 minutes; **absolute**: 12 hours after sign-in, whatever the activity. An expired session is
  deleted at its next use, not merely refused.
- **Concurrent sessions**: not limited. Each sign-in opens one more; none is closed to make room.
- **Termination**: sign-out (the row is deleted); password change (every other session of the account is
  closed, and its API keys revoked); account deactivated (refused at the next request) or deleted
  (sessions deleted by cascade).
- **In the browser**: the token lives in memory only. Reloading the page signs out — the accepted price of
  leaving nothing in browser storage.

### Authorization

*V8.1.1*

**By function** — the account's role, read at every request, and the requirement each route declares:

| Requirement (`Caller<…>`) | Roles admitted | Routes of this version |
|---|---|---|
| `OwnAccount` | all, including an account that owes a password change | `me`, sign-out, password change |
| `AnyAccount` | all | repository list |
| `Writer` | ADMIN, CISO, SECURITY_CHAMPION, USER | gate verdict (`POST /gate`, recorded in the register) |
| `GovernanceReader` | SUPERUSER, ADMIN, CISO, AUDITOR | audit log, its operation types, its verification; gate policies |
| `SecurityLead` | SUPERUSER, ADMIN, CISO | store or remove a gate policy |
| `Administrator`, `PlatformGovernor` | per `Role` (`crates/vectispire-domain/src/role.rs`, the table of `Role.java`) | no route yet |

A role refusal answers 403 and writes `ACCESS_DENIED` to the audit log.

**By data** — a role is not authorization over data. Global-scope roles (SUPERUSER, ADMIN, CISO, AUDITOR)
and the `everyone` mode see every target; otherwise an account sees the union of the targets granted to it,
to its teams, and those filed in the projects granted to either. A list is narrowed in the query, **before**
paging; a target out of sight answers **404, never 403**, so that a refusal does not confirm existence.

### Cryptographic inventory

*V11.1.2*

| Use | Algorithm | Parameters | Key or secret | Where |
|---|---|---|---|---|
| Secrets at rest (SSH keys, tokens, settings) | AES-256-GCM | 96-bit random nonce, 128-bit tag, the row as associated data, `v2:` format | `ENCRYPTION_KEY` (+ previous keys for rotation) | `crates/vectispire-crypto/src/cipher.rs` |
| Deriving `ENCRYPTION_KEY` from a passphrase | scrypt | N = 2¹⁵, r = 8, p = 1, fixed public salt, NFKC | the operator's passphrase (≥ 20 characters) | `crates/vectispire-crypto/src/key.rs` |
| Passwords | Argon2id v1.3 | m = 19 MiB, t = 2, p = 1, 16-byte salt, 32-byte output, PHC format | — | `crates/vectispire-crypto/src/password.rs` |
| Session tokens | OS randomness + SHA-256 at rest | 32 bytes | — | `crates/vectispire-crypto/src/token.rs` |
| Issue fingerprint, audit chain | SHA-256 | NUL-separated fields | — | `crates/vectispire-domain/src/digest.rs` |
| Webhook signatures | HMAC-SHA256 | — | the webhook's secret (encrypted at rest) | `digest.rs` (sending not ported) |
| The agent's outbound TLS | rustls | public roots, no redirect | — | `crates/vectispire-agent/src/protocol.rs` |
| Signed documents (project export, checklist packages, VEX/CSAF helpers, DSSE) | ECDSA P-256 with SHA-256 (`p256`, RFC 6979) | DER signatures base64 as cosign writes them; DSSE's PAE; key id = SHA-256 of the SPKI | the document signing key: `VECTISPIRE_SIGNING_KEY`, or generated and sealed (AES-256-GCM, bound to its row) under `ENCRYPTION_KEY`; every public half published, a revoked one verifying nothing | `crates/vectispire-crypto/src/cosign.rs`, `crates/vectispire-server/src/signing.rs` |

**`ENCRYPTION_KEY`'s life cycle**: supplied by file or variable; a template key or a passphrase under 20
characters stops the start; rotation reads with the previous keys and says which one opened a value; batch
re-encryption is not ported.

**The document signing key's life cycle**: configured (checked at start: a malformed, non-P-256 or revoked
key stops it) or generated once and stored sealed, never replaced when it cannot be opened; re-sealed under
the current `ENCRYPTION_KEY` at the next start; rotated by configuring another, the previous one recorded as
retired in a record sealed for its row and still published; revoked by listing its id, published as such and
verifying nothing. The secret scalar is zeroized on drop and prints as the key's id.

### Communications

*V13.1.1*

| From | To | Protocol | Authentication | Note |
|---|---|---|---|---|
| Browser | control plane | HTTPS through the TLS proxy | bearer token | one origin for the interface and the API |
| Control plane | MySQL or PostgreSQL | the engine's protocol, TLS when the URL asks for it | the operator's user and password | only `vectispire-storage` connects |
| Agent | control plane | HTTPS (rustls); HTTP accepted with a warning | agent key as a bearer | long polling; no redirect followed |
| Control plane | the Internet (forges, webhooks, tickets, SIEM, threat feeds) | — | — | **none** in this version; will come behind the outbound guard |

The agent has no way to the database: no database crate is in its build graph
(`crates/vectispire-agent/tests/isolation.rs`).

### Sensitive data

*V14.1.1, V14.1.2*

| Class | Examples | Protection |
|---|---|---|
| Access secrets | SSH keys, clone tokens, forge tokens, SIEM header, webhook secrets | AES-256-GCM, bound to their row; never returned, logged or audited |
| Account credentials | password hashes, session tokens | Argon2id; SHA-256 only for sessions; redacting `Debug` |
| Master key | `ENCRYPTION_KEY` | outside the database, as a file; wiped from memory when dropped (`zeroize`); never printed |
| Scan results | findings, SBOMs, raw secret reports | read through the reader's visibility; retention to port |
| Audit trail | who did what, from where | hash chain, write lock, read by governance roles only |
| Account data | name, display name, role | read by their holder only in this version (`me`); account administration is not ported |

### Logging

*V16.1.1*

| Layer | What | Where | Format |
|---|---|---|---|
| Control plane, process | start-up, migrations, unexpected failures (with a correlation id), a broken audit chain, the database unreachable | standard output | JSON (`tracing`) |
| Control plane, audit | sign-ins succeeded, failed and blocked, password changes, keys revoked, access refused | `t_audit_log`, chained | typed columns, UTC |
| Agent | announcement, contract refusal, plain-text link | standard output | JSON (`tracing`) |

Never logged: passwords, tokens, keys, decrypted values, the full database URL. The off-database audit
mirror and the SIEM export are not ported.
