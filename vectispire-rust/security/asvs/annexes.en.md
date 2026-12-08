## Annexes — the documentation ASVS asks for

Several ASVS requirements ask not for a control but for a document: this one. Each annex describes what
**this version** of the code does; what is not ported is said to be.

### Authentication pathways

*V6.1.3, V6.3.4*

| Pathway | State | Where |
|---|---|---|
| Username and password → session | **in service** — the per-address bucket and the account's failure ceilings in front; refused (403, `LOGIN_BLOCKED`) when `VECTISPIRE_PASSWORD_LOGIN=false` closes the door behind a provider | `POST /api/v1/auth/login`, `crates/vectispire-server/src/routes/auth.rs` |
| Second factor (TOTP, backup codes) | **in service** — once enrolled, the password step opens no session but answers `mfa_required` with a challenge (five minutes, three codes); `POST /api/v1/auth/mfa/verify` opens it on a current code or a backup code spent once | `crates/vectispire-server/src/routes/mfa.rs` |
| OIDC single sign-on → hand-off → session | **in service** when `VECTISPIRE_OIDC_ISSUER` is set — authorization code with PKCE `S256`, state and nonce bound to the browser, the ID token's RS256 signature and claims checked, the account bound by `sub` under the binding rules, a provider's second factor required on demand (`VECTISPIRE_OIDC_REQUIRE_MFA`); the browser receives a 60-second `HttpOnly` hand-off cookie, traded once for a session by `POST /api/v1/auth/session/exchange` | `crates/vectispire-server/src/single_sign_on.rs`, `routes/single_sign_on.rs` |
| Integration API keys | **in service** on the routes that name a scope (`read`, `scan`, `export`), as `Authorization: Bearer` or `X-API-Key` — looked up by prefix, verified by Argon2id, refused when expired or when its owner is deactivated; acts for its owner, its restriction intersected with the owner's visibility; 600 requests a minute a key | `crates/vectispire-server/src/auth.rs` (`ReadScope`, `ScanScope`, `ExportScope`) |
| Agent keys → `/api/v1/agent/*` | **in service** — an integration key with the `agent` scope, belonging to an enabled agent, as `Authorization: Bearer` or `X-API-Key`; looked up by its 12-character prefix, verified by Argon2id, refused when expired; every refusal one 401 sentence, a disabled agent named | `crates/vectispire-server/src/agent_auth.rs` |
| SCIM token → `/scim/v2/*` | **in service** while `VECTISPIRE_SCIM_ENABLED` is on with a token of at least 32 characters — compared in constant time, recognised on the SCIM routes and nowhere else (every other route is 401 to it); a session or a key on `/scim` is 403 and audited `ACCESS_DENIED` | `crates/vectispire-server/src/scim_auth.rs` |
| Tracker webhook → `POST /api/v1/tickets/webhook/{provider}` | **in service**, no account — the tracker's secret (GitLab's token, GitHub's HMAC over the body, a shared token) compared in constant time; 300 deliveries a minute per address before any secret is read; a decision it carries is queued for approval, never settled | `crates/vectispire-server/src/routes/tickets.rs` |
| Published badge, published signing keys, health | no credential: the badge is named by a 256-bit token (unknown and revoked are the same 404); the public keys and `/actuator/health` say nothing secret | `routes/badges.rs`, `routes/crypto.rs`, `routes/health.rs` |

No other pathway exists: the routes reachable without a session are listed in `ANONYMOUS`
(`crates/vectispire-server/src/auth.rs`) — health, the tracker webhook, the badge, sign-in, the sign-in
methods, the second factor's step, the hand-off's exchange, single sign-on's start and callback, the
published keys — and a test calls every route without a credential to check it.

### Limits and anti-automation

*V6.1.1, V2.1.3, V15.1.3*

| Limit | Value | Scope | Answer |
|---|---|---|---|
| Attempts on a door that verifies a secret (sign-in, second factor's code and removal, password change, hand-off exchange) | 10 / minute, refilled continuously (`VECTISPIRE_SECURITY_LOGIN_ATTEMPTS_PER_WINDOW`, `…_LOGIN_ATTEMPT_WINDOW`); 10,000 addresses at most | per address (/64 in IPv6), before any lookup | 429, `Retry-After`, `X-Rate-Limit-Retry-After-Seconds` |
| Sign-in failures of an account from one client | 5 / 15 min (`VECTISPIRE_SIGN_IN_FAILURES_PER_ACCOUNT_FROM_CLIENT`) | per account **and** per typed name (folded as the collation folds it), per client — counted in `t_login_attempt` by every instance | 429, `Retry-After`, `retryAfterSeconds` |
| Sign-in failures of an account from everywhere | 50 / 15 min (`VECTISPIRE_SIGN_IN_FAILURES_PER_ACCOUNT`), a **budget**: past it, only a client that signed in to the account within `VECTISPIRE_SIGN_IN_KNOWN_CLIENT_RETENTION` (30 days) reaches the password, or one sending the second factor with it | per account and per typed name | 429 `account-throttled` before any derivation; with a code, at a one-second deadline |
| Sign-in failures of a client, all accounts | 20 / 15 min (`VECTISPIRE_SIGN_IN_FAILURES_PER_CLIENT`) | per client | 429, `Retry-After`, `retryAfterSeconds` |
| Second-factor codes | 3 a challenge (five minutes, 10,000 live challenges at most); 5 wrong codes an account in 15 minutes, across challenges and removal, counted before the code is checked | per challenge, per account | 401 for a wrong code; past the ceiling the factor is locked for the window and no challenge is issued, `MFA_FAILURE_CEILING` signalled |
| Refused bearer credentials (session tokens, API keys, the SCIM token) | 60 / 5 min (`VECTISPIRE_BEARER_FAILURES_PER_WINDOW`, `_WINDOW`); only failures, only requests carrying one | per address (/64 in IPv6) | 429, `Retry-After`, `retryAfterSeconds`; one `ACCESS_DENIED` entry when the budget empties, signalled to the SIEM (`BEARER_TOKEN_THROTTLED`) |
| Requests of an integration API key | 600 / minute unless `VECTISPIRE_API_KEY_REQUESTS_PER_MINUTE` says otherwise | per key, per process | 429 |
| Tracker webhook deliveries | 300 / minute | per address (/64 in IPv6), before any secret is read | 429, `Retry-After`; refusals audited sparingly |
| Concurrent Argon2 derivations | 4, 10 s wait | process | 503, `Retry-After: 5` |
| Request body | 1 MiB unless the route sets its own (a checklist workbook 10 MiB, a checklist proof 25 MiB, each import its own) | route | 413 |
| Page size | 1 to 500 on a page boundary (`ListWindow`), on every list of the interface's routes — anything else refused, never cut | route | 400 |

**Against malicious lockout**: the low ceiling (5) counts an account *from one client*; whoever knows a
name does not lock its owner out, who signs in from another address. A successful sign-in clears the
counters it proves (this account, this name, this client) and only those.

**The client** is the address the trusted proxies resolve (`VECTISPIRE_TRUSTED_PROXIES`, Java's rule):
the peer, or behind a proxy of the deployment's the hop it names — so behind a balancer each client keeps
its own ceilings. **Shared by every instance**: the password throttle and the second factor's budget
(`t_login_attempt`) and the known clients (`t_sign_in_client`). **Per process, as in Java**: the doors'
bucket, the bearer ceiling and a key's budget. **A difference with Java, accepted for this version**: the
webhook's ceiling is per process only, where Java also counts it across instances in `t_rate_window`.

**Not counted**: a signed-in session's own requests. A person may ask for documents (PDFs, exports,
evidence bundles) as fast as they like, as on the Java control plane.

**Expensive operations**: Argon2 derivation (19 MiB of memory a verification) — bounded above;
migrations at start-up — under a lock, one instance at a time.

### Passwords

What a password set in Vectispire must be — at an administrator's creation and reset, at one's own change,
and for the bootstrap account (`VECTISPIRE_BOOTSTRAP_PASSWORD`). The rules are applied **in this order**,
and the first that fails is the answer (400, its own `code`; the password is never repeated):

| # | Rule | Code |
|---|---|---|
| 1 | present | `password-required` |
| 2 | at least 12 characters, counted in UTF-16 units as Java counts them; no maximum below the body limit, no composition rule | `password-too-short` |
| 3 | not one of the **46,296 common passwords** of 12 characters or more among SecLists' million most common (Mark Burnett's data set, public domain, redistributed under MIT — provenance, licence and SHA-256 in `crates/vectispire-domain/assets/common-passwords/NOTICE.md`), embedded in the binary and read offline, once. Compared after NFKC normalisation and lower-casing, so case and full-width forms do not evade it | `password-too-common` |
| 4 | not **built on a context word**: folded the same way and kept to its letters and digits, the password minus every occurrence of the context words holds no letter. The words: the account's username, the installation's name (`VECTISPIRE_BRAND_NAME`), the product's name `vectispire` — each whole and split into its parts, a part counting from three characters. Named in that order. A word among other letters is accepted; look-alike substitutions are not undone | `password-built-on-username`, `password-built-on-brand`, `password-built-on-product` |
| 5 | for one's own change, not the current password | `password-unchanged` |

A refused bootstrap password stops the start while no account exists, naming the variable and the rule.
Java checks rules 1 and 2 only: an account carried over by the migration keeps its password, and is held
to these rules at its next change.

### Sessions

*V7.1.1, V7.1.2, V7.1.3*

- **Token**: 256 bits from the operating system's generator, base64url-encoded; `t_session` keeps its
  SHA-256 only.
- **Idle**: 60 minutes; **absolute**: 12 hours after sign-in, whatever the activity. An expired session is
  deleted at its next use, not merely refused; one never presented again is deleted by the hourly
  housekeeping (Java's `SessionCleanupTask`), with the abandoned second-factor challenges.
- **Concurrent sessions**: not limited. Each sign-in opens one more; none is closed to make room.
- **Termination**: sign-out (the row is deleted); a password change (every other session of the account is
  closed, and its API keys revoked); an administrator deactivating the account, resetting its password or its
  second factor, or changing its role (its sessions closed in the same transaction; a reset also revokes its
  keys); SCIM deactivating it or changing its role; the account deleted (sessions deleted by cascade).
- **Single sign-on** (the one federated system, the operator's OIDC provider): a sign-on opens a Vectispire
  session of its own, held to the same lifetimes; it does not end when the provider's session does, and
  signing out of Vectispire does not end the provider's (no back-channel or RP-initiated logout). Once it
  expires the person goes through the provider again, which decides whether to ask for credentials:
  Vectispire sends no `max_age` and does not read `auth_time`. The hand-off between the callback and the
  session lives 60 seconds and is traded once.
- **In the browser**: the token lives in memory only. Reloading the page signs out — the accepted price of
  leaving nothing in browser storage. The only cookies are single sign-on's (`zs_sso`, `zs_handoff`),
  `HttpOnly`, `SameSite=Lax`, host-only.

### Authorization

*V8.1.1*

**By function** — the account's role, read at every request, and the requirement each route declares
(`crates/vectispire-server/src/auth.rs`, the roles' capabilities in `crates/vectispire-domain/src/role.rs`):

| Requirement (`Caller<…>`) | Roles admitted | For example |
|---|---|---|
| `OwnAccount` | all, including an account that owes a password change | `me`, sign-out, password change |
| `AnyAccount` | all | the reading routes — backlog, targets, scans, inventory, posture, exports, compliance figures — each narrowed by the caller's visibility; the second factor's enrolment and removal |
| `Writer` | ADMIN, CISO, SECURITY_CHAMPION, USER | gate verdict, triage, imports, tickets, checklist answers, model reviews |
| `GovernanceReader` | SUPERUSER, ADMIN, CISO, AUDITOR | audit log and its verification, gate policies, compliance's evidence bundle, SIEM configuration, rule sets |
| `SecurityLead` | SUPERUSER, ADMIN, CISO | gate policies and rule sets written, exceptions reviewed, SIEM and notification tests, licence policy, checklist templates |
| `Administrator` | SUPERUSER, ADMIN | accounts, teams and grants, integration keys, agents, clone credentials, forge connections, targets' administration, destinations in the settings |
| `PlatformGovernor` | SUPERUSER | the integrations' switches, SARIF sources, plugins' and report plugins' approval |

A role refusal answers 403 and writes `ACCESS_DENIED` to the audit log. An integration key is admitted only
on a route whose requirement names its scope; an agent key only on the agent protocol; the SCIM token only
on `/scim`.

**By data** — a role is not authorization over data. Global-scope roles (SUPERUSER, ADMIN, CISO, AUDITOR)
and the `everyone` mode see every target; otherwise an account sees the union of the targets granted to it,
to its teams, and those filed in the projects granted to either — intersected, for a key, with the key's
restriction. A list is narrowed in the query, **before** paging; a target out of sight answers **404, never
403**, so that a refusal does not confirm existence.

**Four-eyes**: when the governor requires it, a triage decision by a role that cannot approve is queued for
another person, and an account change that makes an approver — a creation, a raise, a reset of an approver's
password — waits for a second, independent administrator.

**Who waives a finding**: a person through triage (`Writer`, under four-eyes when required) — never the scanned
tree. The scanners' configuration files leave the clone before any scanner runs (`.semgrepignore`,
`.gitleaksignore`, `.checkov.yaml`), and their in-line suppressions (`# nosemgrep`, `gitleaks:allow`,
`#checkov:skip=`) are reported rather than obeyed, each finding marked `suppressedInSource` with the fingerprint
it has without the comment: a commit cannot resolve an issue or pass the gate by waiving it.

### Cryptographic inventory

*V11.1.2*

| Use | Algorithm | Parameters | Key or secret | Where |
|---|---|---|---|---|
| Secrets at rest (SSH keys, clone and forge tokens, tracker token, webhook secrets, SIEM header, model API key, TOTP secrets and backup codes) | AES-256-GCM | 96-bit random nonce, 128-bit tag, the row as associated data, `v2:` format | `ENCRYPTION_KEY` (+ previous keys for rotation) | `crates/vectispire-crypto/src/cipher.rs` |
| Deriving `ENCRYPTION_KEY` from a passphrase | scrypt | N = 2¹⁵, r = 8, p = 1, fixed public salt, NFKC | the operator's passphrase (≥ 20 characters) | `crates/vectispire-crypto/src/key.rs` |
| Passwords, API and agent keys | Argon2id v1.3 | m = 19 MiB, t = 2, p = 1, 16-byte salt, 32-byte output, PHC format | — | `crates/vectispire-crypto/src/password.rs` |
| Session tokens, the hand-off, MFA challenges | OS randomness + SHA-256 at rest | 32 bytes | — | `crates/vectispire-crypto/src/token.rs` |
| Badge tokens | OS randomness | 32 bytes, stored as issued (Java's column) — the token grants one public image | — | `crates/vectispire-storage/src/scorecard.rs` |
| Second factor | TOTP, RFC 6238 over HMAC-SHA1 | 30-second step, one step either side, 6 digits | the account's sealed secret | `crates/vectispire-crypto/src/totp.rs` |
| Single sign-on | RS256 signature check (`ring`); PKCE `S256` (SHA-256); the nonce's SHA-256 sent | RSA modulus ≥ 2048 bits; `none`, `HS256` and every other `alg` refused | the provider's published keys | `crates/vectispire-crypto/src/oidc.rs` |
| Issue fingerprint, audit chain | SHA-256 | NUL-separated fields | — | `crates/vectispire-domain/src/digest.rs` |
| Outgoing webhook signatures; the GitHub tracker webhook's check | HMAC-SHA256 | compared in constant time | the webhook's secret (sealed at rest) | `digest.rs`, `crates/vectispire-server/src/notify.rs`, `domain::tickets` |
| A credential delegated to an agent | X25519, HKDF-SHA256, AES-256-GCM | the agent's key announced signed with its pinned Ed25519 key; the secret's context as associated data | the agent's per-start X25519 pair | `crates/vectispire-crypto/src/sealing.rs` |
| An agent's reports | Ed25519 signatures | — | the key an administrator pinned for the agent | `crates/vectispire-crypto/src/attestation.rs` |
| Outbound TLS (the agent's link, the control plane's outbound calls, the mail relay, the syslog collector) | rustls | webpki roots, or a pinned CA in their place for one destination (`PinnedCa`); no redirect | — | `crates/vectispire-agent/src/protocol.rs`, `crates/vectispire-server/src/pinned.rs` |
| Signed documents (project export, checklist packages, VEX/CSAF helpers, the evidence bundle, DSSE) | ECDSA P-256 with SHA-256 (`p256`, RFC 6979) | DER signatures base64 as cosign writes them; DSSE's PAE; key id = SHA-256 of the SPKI | the document signing key: `VECTISPIRE_SIGNING_KEY`, or generated and sealed (AES-256-GCM, bound to its row) under `ENCRYPTION_KEY`; every public half published, a revoked one verifying nothing | `crates/vectispire-crypto/src/cosign.rs`, `crates/vectispire-server/src/signing.rs` |

**`ENCRYPTION_KEY`'s life cycle**: supplied by file or variable; a template key or a passphrase under 20
characters stops the start; only it seals — previous keys set without it open what they sealed and seal
nothing (`Keyring`); rotation reads with the previous keys and says which one opened a value; a
second factor opened under a previous key is re-sealed under the current one at its next check, the signing
key at the next start, every other value when it is saved again (`docs/*/KEY_ROTATION*`). Java's census is
served — `GET /actuator/encryption`, an administrator's session — counting each store's values per key and
answering `rotationFinished` when a previous key may be removed; a store still depending on one is named in
the log at every start. Not ported: the Vault Transit provider (a `vault:` value is counted unreadable, never
opened).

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
| Control plane | MySQL or PostgreSQL | the engine's protocol; TLS as the URL's options or `VECTISPIRE_DB_SSL_MODE` say (verification against `VECTISPIRE_DB_SSL_ROOT_CERT` or the public roots), **required** when nothing says and the host is neither loopback nor a one-label name; any other URL option refused at start | the operator's user and password | only `vectispire-storage` connects |
| Agent | control plane | HTTPS (rustls) against the public roots or the CA `VECTISPIRE_TLS_CA_BUNDLE` names alone; HTTP accepted with a warning | agent key as a bearer; reports signed (Ed25519) | long polling; no redirect followed; delegated credentials sealed for the agent |
| Control plane | notification webhooks, Slack, Teams, Discord, trackers, forges, the SIEM webhook, model endpoints, threat feeds, the identity provider | HTTP(S) as configured (forges HTTPS only) | each destination's own (a token, a header, HMAC-signed bodies, the OIDC client's secret) | through the outbound guard and the pinned sender: every address checked at every call, the connection pinned, no redirect, 4 MiB and a deadline; the identity provider behind the CA `VECTISPIRE_OIDC_CA` names, alone, when set |
| Control plane | the SIEM collector over syslog | UDP, TCP or TLS | — | behind the same guard; TLS against the public roots or a pinned CA |
| Control plane | the mail relay | SMTP with STARTTLS, required by default | the relay's user and password, never sent without TLS | the operator's configuration, read at start — not behind the guard |
| Control plane (its built-in worker, on with `VECTISPIRE_EMBEDDED_WORKER`) | the Docker daemon, the forges it clones from | the daemon's socket; HTTPS, SSH or `git://` | the deployment's | the agent's own executor, in process; the clone's URL held to the host list before the task; the deployment key opened in this process and handed to `git` alone, never sealed nor sent |
| Agent | the Docker daemon or the Kubernetes API, the forges it clones from | the daemon's socket or TLS; HTTPS, SSH or `git://` | the deployment's | the clone's URL checked again on the agent's network |

The agent has no way to the database: no database crate is in its build graph
(`crates/vectispire-agent/tests/isolation.rs`).

### Sensitive data

*V14.1.1, V14.1.2*

| Class | Examples | Protection |
|---|---|---|
| Access secrets | SSH keys, clone and forge tokens, the tracker token, webhook secrets, the SIEM header, the model API key, TOTP secrets and backup codes | AES-256-GCM, bound to their row; never returned, logged or audited; a setting's credential leaves for nobody, a secret only for an administrator |
| Account credentials | password, key and session hashes | Argon2id; SHA-256 only for random tokens; redacting `Debug` |
| Master key and deployment secrets | `ENCRYPTION_KEY`, the OIDC client secret, the SCIM token, the mail relay's password | outside the database, as files or variables; wiped from memory when dropped (`zeroize`); never printed |
| Scan results | findings, SBOMs, raw secret reports | read through the reader's visibility; the scans' raw payloads dropped past `retention_keep_per_target` and `retention_max_age_days`, the build SBOMs and the gate's verdicts purged past `evidence_retention_days` (V14.2.4) |
| Audit trail | who did what, from where | hash chain, write lock, read by governance roles only; security events copied to the SIEM |
| Account data | name, display name, e-mail address, role | read by their holder (`me`) and administrators; an address is never written into an audit description |

### Logging

*V16.1.1*

| Layer | What | Where | Format |
|---|---|---|---|
| Control plane, process | start-up, migrations, unexpected failures (with a correlation id), a broken audit chain, the database unreachable, deliveries abandoned | standard output | JSON (`tracing`) |
| Control plane, audit | sign-ins succeeded, failed and blocked, second-factor events, password changes, account, grant, key, agent, setting and integration changes, triage decisions, imports and their refusals, exports, sign-offs, access refused | `t_audit_log`, chained | typed columns, UTC |
| Control plane, SIEM | the security events of `SecurityEventType`, from the audit entries that signal them and the transactions that cause them | the collector: CEF over HTTP, or syslog over UDP, TCP or TLS, through the outbox | CEF |
| Agent | announcement, contract refusal, plain-text link, scans | standard output | JSON (`tracing`) |
| Control plane, audit mirror | every audit entry, as stored, with its hash (`VECTISPIRE_AUDIT_MIRROR`) | a file outside the database, appended, for a collector to ship off the host | one JSON object per line, Java's members |

Never logged: passwords, tokens, keys, decrypted values, the full database URL.
