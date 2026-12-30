## Annexes — the documentation ASVS asks for

Several ASVS requirements ask not for a control but for a document: this one. Each annex describes what
**this version** of the code does; what is not ported is said to be.

### Authentication pathways

*V6.1.3, V6.3.4*

| Pathway | State | Where |
|---|---|---|
| Username and password → session | **in service** — the per-address bucket and the account's failure ceilings in front; refused (403, `LOGIN_BLOCKED`) when `VECTISPIRE_PASSWORD_LOGIN=false` closes the door behind a provider | `POST /api/v1/auth/login`, `crates/vectispire-server/src/routes/platform/auth.rs`, `src/services/auth_service.rs` |
| Second factor (TOTP, backup codes) | **in service** — once enrolled, the password step opens no session but answers `mfa_required` with a challenge (five minutes, three codes); `POST /api/v1/auth/mfa/verify` opens it on a current code or a backup code spent once. **An administrator must have one**: its password alone opens a session that may only enrol a factor and sign out (403 `second-factor-required` everywhere else, `t_session.second_factor`), ended by the enrolment | `crates/vectispire-server/src/routes/platform/mfa.rs`, `auth.rs` (`Standing`) |
| OIDC single sign-on → hand-off → session | **in service** when `VECTISPIRE_OIDC_ISSUER` is set — authorization code with PKCE `S256`, state and nonce bound to the browser, the ID token's RS256 signature and claims checked, the account bound by `sub` under the binding rules, a provider's second factor required on demand (`VECTISPIRE_OIDC_REQUIRE_MFA`) and always for an administrator; the browser receives a 60-second `HttpOnly` hand-off cookie, traded once for a session by `POST /api/v1/auth/session/exchange` | `crates/vectispire-server/src/services/single_sign_on.rs`, `routes/single_sign_on.rs` |
| Integration API keys | **in service** on the routes that name a scope (`read`, `scan`, `export`), as `Authorization: Bearer` or `X-API-Key` — looked up by prefix, verified by Argon2id, refused when expired or when its owner is deactivated; acts for its owner, its restriction intersected with the owner's visibility; 600 requests a minute a key | `crates/vectispire-server/src/http/auth.rs` (`ReadScope`, `ScanScope`, `ExportScope`) |
| Agent keys → `/api/v1/agent/*` | **in service** — an integration key with the `agent` scope, belonging to an enabled agent, as `Authorization: Bearer` or `X-API-Key`; looked up by its 12-character prefix, verified by Argon2id, refused when expired; every refusal one 401 sentence, a disabled agent named | `crates/vectispire-server/src/http/agent_auth.rs` |
| SCIM token → `/scim/v2/*` | **in service** while `VECTISPIRE_SCIM_ENABLED` is on with a token of at least 32 characters — compared in constant time, recognised on the SCIM routes and nowhere else (every other route is 401 to it); a session or a key on `/scim` is 403 and audited `ACCESS_DENIED` | `crates/vectispire-server/src/http/scim_auth.rs` |
| Tracker webhook → `POST /api/v1/tickets/webhook/{provider}` | **in service**, no account — the tracker's secret (GitLab's token, GitHub's HMAC over the body, a shared token) compared in constant time; 300 deliveries a minute per address before any secret is read; a decision it carries is queued for approval, never settled | `crates/vectispire-server/src/routes/delivery/tickets.rs`, `src/services/tickets_service.rs` |
| Published badge, published signing keys, health | no credential: the badge is named by a 256-bit token (unknown and revoked are the same 404); the public keys and `/actuator/health` say nothing secret | `routes/badges.rs`, `routes/crypto.rs`, `routes/health.rs` |

No other pathway exists: the routes reachable without a session are listed in `ANONYMOUS`
(`crates/vectispire-server/src/http/auth.rs`) — health, the tracker webhook, the badge, sign-in, the sign-in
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
| Second-factor codes | 3 a challenge (five minutes, 10,000 live challenges at most); 5 wrong codes an account in 15 minutes **and 20 in 24 hours**, across challenges and removal, counted before the code is checked; a right code clears the first count, never the day's, which an administrator's reset of the factor clears | per challenge, per account | 401 for a wrong code; past a ceiling the factor is locked for its window and no challenge is issued, `MFA_FAILURE_CEILING` signalled |
| Audit entries of refused sign-ins | the first refusal in 10 minutes and the twentieth, 100 entries per 10 minutes across all — attempts the throttle refused before checking anything, and the closed password door; a checked failure is always recorded | per client (/64 in IPv6) for a client's own ceilings, per account for its budget across clients; per process | the refusal is answered as before; the entry says that more are counted, not recorded |
| Refused bearer credentials (session tokens, API keys, the SCIM token) | 60 / 5 min (`VECTISPIRE_BEARER_FAILURES_PER_WINDOW`, `_WINDOW`); only failures, only requests carrying one | per address (/64 in IPv6) | 429, `Retry-After`, `retryAfterSeconds`; one `ACCESS_DENIED` entry when the budget empties, signalled to the SIEM (`BEARER_TOKEN_THROTTLED`) |
| Requests of an integration API key | 600 / minute unless `VECTISPIRE_API_KEY_REQUESTS_PER_MINUTE` says otherwise | per key, per process | 429 |
| Tracker webhook deliveries | 300 / minute | per address (/64 in IPv6), before any secret is read | 429, `Retry-After`; refusals audited sparingly |
| Concurrent Argon2 derivations | 4, 10 s wait; an API key verified within the last minute is not derived again (its row is still read on every request) | process | 503, `Retry-After: 5` |
| Requests in flight | four per pool connection, 64 by default (`VECTISPIRE_MAX_CONCURRENT_REQUESTS`); the sign-in a bound of its own (an eighth, at least 4); an agent's long poll a bound of its own while it looks at the queue, none while it waits, 16 waiting per general permit at most; the health probes and the metrics never shed | process | 503, `Retry-After: 1`, at once |
| A request's duration | 60 s (`VECTISPIRE_REQUEST_TIMEOUT`, above the agents' 30 s long poll); 10 min (`VECTISPIRE_LONG_REQUEST_TIMEOUT`, `pipeline::LONG_ROUTES`) for rendered documents and exports (including `GET /api/v1/audit-log/dossier.zip`), uploads and imports (including checklist template workbooks), forge imports (`POST .../forge-connections/{id}/imports`), rule-set catalogue import (`POST .../rule-sets/catalogue`), AI advisor and OWASP review (`POST .../ai-advisor/explain/{issue,cve}`, `POST .../owasp-review`), and threat-intel/EPSS sync (`POST .../threat-intel/sync`, `POST .../epss/sync`); its body read against the same deadline; a non-safe change — and the OIDC callback `GET /login/oauth2/code/oidc` via `pipeline::detach_future` on `state.work.tasks` — past it carried out, its answer abandoned, stopped at twice the deadline (`Cut`) and audited `REQUEST_CUT` (non-safe routes also hold their load permit until completion) | route | 503 problem |
| A statement of the serving pool | the request deadline, 60 s (`VECTISPIRE_DB_STATEMENT_TIMEOUT`, `0` none): PostgreSQL `statement_timeout`, MySQL `max_execution_time` (read-only `select`s only: MySQL bounds no write's work); the migrations have none | connection | 503 problem |
| A free database connection | 10 s | pool | 503, `Retry-After: 5` |
| Request body | 1 MiB unless the route sets its own (a checklist workbook 10 MiB, a checklist proof 25 MiB, each import its own) | route | 413 |
| Page size | 1 to 500 on a page boundary (`ListWindow`), on every list of the interface's routes — anything else refused, never cut | route | 400 |

**Against malicious lockout**: the low ceiling (5) counts an account *from one client*; whoever knows a
name does not lock its owner out, who signs in from another address. A successful sign-in clears the
counters it proves (this account, this name, this client) and only those.

**The client** is the address the trusted proxies resolve (`VECTISPIRE_TRUSTED_PROXIES`, Java's rule):
the peer, or behind a proxy of the deployment's the hop it names — so behind a balancer each client keeps
its own ceilings. **Shared by every instance**: the password throttle and the second factor's budget
(`t_login_attempt`), the known clients (`t_sign_in_client`) and the webhook's ceiling (`t_rate_window`,
behind a per-process bucket that drops a flood before any statement). **Per process, as in Java**: the
doors' bucket, the bearer ceiling and a key's budget.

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
| 3 | not one of the **46,296 common passwords** of 12 characters or more among SecLists' million most common (Mark Burnett's data set, public domain, redistributed under MIT — provenance, licence and SHA-256 in `crates/vectispire-domain-platform/assets/common-passwords/NOTICE.md`), embedded in the binary and read offline, once. Compared after NFKC normalisation and lower-casing, so case and full-width forms do not evade it | `password-too-common` |
| 4 | not **built on a context word**: folded the same way and kept to its letters and digits, the password minus every occurrence of the context words holds no letter. The words: the account's username, the installation's name (`VECTISPIRE_BRAND_NAME`), the product's name `vectispire` — each whole and split into its parts, a part counting from three characters. Named in that order. A word among other letters is accepted; look-alike substitutions are not undone | `password-built-on-username`, `password-built-on-brand`, `password-built-on-product` |
| 5 | for one's own change, not the current password | `password-unchanged` |
| 6 | when `VECTISPIRE_BREACHED_PASSWORDS_FILE` names Have I Been Pwned's SHA-1 list ordered by hash, **not on it**: the SHA-1 of the password as typed, searched on disk by bisection, offline. The file is checked at the start (format, order on a sample) and a failing one stops it; a lookup that cannot read it fails closed (500). Without the variable, no such check — the start logs it | `password-breached` |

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
  keys); SCIM deactivating it or changing its role; the account deleted (sessions deleted by cascade); its owner
  ending it, or every other one, from **My sessions** (`/api/v1/me/sessions`, each named by a random
  `public_id`, never its hash; another session ended only from a sign-in of the last five minutes); an
  administrator's restricted session ended by the second factor's enrolment.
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
(`crates/vectispire-server/src/http/auth.rs`, the roles' capabilities in `crates/vectispire-domain-platform/src/role.rs`):

| Requirement (`Caller<…>`) | Roles admitted | For example |
|---|---|---|
| `OwnAccount` | all, including an account that owes a password change | `me`, sign-out, password change |
| `Enrolling` | all (including AUDIT_READER), during mandatory second-factor enrolment | `/api/v1/auth/mfa/setup`, `/api/v1/auth/mfa/enable` |
| `Personal` | all | the account's own sessions, its second factor's removal and replacement |
| `InstallationReader` | all (including AUDIT_READER) | installation build/runtime metadata (no secrets, no findings) |
| `AnyAccount` | all but AUDIT_READER | the reading routes — backlog, targets, scans, inventory, posture, exports, compliance figures — each narrowed by the caller's visibility; and the account's own choice of view (`PUT /api/v1/auth/me/view`), a preference no guard reads; the simplified home's own reads (`GET /api/v1/me/checklist-lines`, `/api/v1/me/who-to-ask`), the caller's own checklists narrowed by visibility and people named by display name, never by address; and "can I release?" (`GET /api/v1/targets/{kind}/{id}/release`), the gate's rules for a target the caller already sees — not the policy's note, author or history, which stay `GovernanceReader`'s — a hidden target answering 404 |
| `Writer` | ADMIN, CISO, SECURITY_CHAMPION, DEVELOPER | gate verdict, triage, imports, tickets, model reviews |
| `ChecklistWriter` | ADMIN, CISO, SECURITY_CHAMPION, DEVELOPER, USER | a project checklist opened, answered, proved, confirmed, submitted — the plain account's one write |
| `AuditLogReader` | SUPERUSER, ADMIN, CISO, AUDITOR, AUDIT_READER | audit log, its operation types, its verification, and `GET /api/v1/audit-log/dossier.zip` |
| `CoverageReader` | all (including AUDIT_READER) | `/api/v1/scan-coverage`, `/api/v1/scan-coverage.csv`, `/api/v1/targets/{kind}/{id}/scan-coverage` (narrowed by visibility; AUDIT_READER sees every target's coverage dates and names, no findings) |
| `EstateInventoryReader` | SUPERUSER, ADMIN, CISO, AUDITOR, AUDIT_READER | `/api/v1/scan-coverage/forges`, `/api/v1/scan-coverage/forges.csv` (forge inventory against declared targets) |
| `GovernanceReader` | SUPERUSER, ADMIN, CISO, AUDITOR | gate policies, compliance's evidence bundle, SIEM configuration, rule sets; "Is this being used?" (`GET /api/v1/adoption`), sign-ins, views and the checklists' waiting counted by role — never a name |
| `SecurityLead` | SUPERUSER, ADMIN, CISO | gate policies and rule sets written, exceptions reviewed, SIEM and notification tests, licence policy, checklist templates |
| `Administrator` | SUPERUSER, ADMIN | accounts, teams and grants, integration keys, agents, clone credentials, forge connections, targets' administration, destinations in the settings |
| `PlatformGovernor` | SUPERUSER | the integrations' switches, SARIF sources, plugins' and report plugins' approval |

A role refusal answers 403 and writes `ACCESS_DENIED` to the audit log. **AUDIT_READER is confined**: on
every route but `OwnAccount`, `Personal`, the enrolment (`Enrolling`), `AuditLogReader` (including
`/api/v1/audit-log/dossier.zip`), `CoverageReader` (`/api/v1/scan-coverage`, `.csv`, and per-target coverage),
and `EstateInventoryReader` (`/api/v1/scan-coverage/forges` and `.csv`), it is answered what a path no
route serves answers (404, `no-such-route`), byte for byte, and the refusal is audited all the same — the
account that reviews the trail learns nothing of what else exists (`the_audit_reader_reaches_the_trail_and_its_own_account_only`
sweeps the router). An integration key is admitted only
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
| Secrets at rest — 14 sealed stores (SSH deploy keys, HTTPS clone tokens, forge connection tokens, document signing key, published document signing keys record, TOTP secrets and backup codes, tracker access token, inbound tracker webhook secret, notification webhook signing secret, OpenAI API key, SIEM authorization header, scan ASVS source excerpts `t_scan_asvs_excerpts`, and checklist suggestion model exchanges `t_checklist_suggestion_exchange`) | AES-256-GCM | 96-bit random nonce, 128-bit tag, the row as associated data, `v2:` format | `ENCRYPTION_KEY` (+ previous keys for rotation) | `crates/vectispire-crypto/src/cipher.rs` |
| Deriving `ENCRYPTION_KEY` from a passphrase | scrypt | N = 2¹⁵, r = 8, p = 1, fixed public salt, NFKC | the operator's passphrase (≥ 20 characters) | `crates/vectispire-crypto/src/key.rs` |
| Passwords, API and agent keys | Argon2id v1.3 | m = 19 MiB, t = 2, p = 1, 16-byte salt, 32-byte output, PHC format | — | `crates/vectispire-crypto/src/password.rs` |
| Session tokens, the hand-off, MFA challenges | OS randomness + SHA-256 at rest | 32 bytes | — | `crates/vectispire-crypto/src/token.rs` |
| Badge tokens | OS randomness | 32 bytes, stored as issued (Java's column) — the token grants one public image | — | `crates/vectispire-storage/src/assessment/scorecard.rs` |
| Second factor | TOTP, RFC 6238 over HMAC-SHA1 | 30-second step, one step either side, 6 digits | the account's sealed secret | `crates/vectispire-crypto/src/totp.rs` |
| Single sign-on | RS256 signature check (`ring`); PKCE `S256` (SHA-256); the nonce's SHA-256 sent | RSA modulus ≥ 2048 bits; `none`, `HS256` and every other `alg` refused | the provider's published keys | `crates/vectispire-crypto/src/oidc.rs` |
| Issue fingerprint, audit chain | SHA-256 | NUL-separated fields | — | `crates/vectispire-kernel/src/digest.rs` |
| Outgoing webhook signatures; the GitHub tracker webhook's check | HMAC-SHA256 | compared in constant time | the webhook's secret (sealed at rest) | `crates/vectispire-kernel/src/digest.rs`, `crates/vectispire-server/src/egress/notify.rs`, `domain::tickets` |
| A credential delegated to an agent | X25519, HKDF-SHA256, AES-256-GCM | the agent's key announced signed with its pinned Ed25519 key; the secret's context as associated data | the agent's per-start X25519 pair | `crates/vectispire-crypto/src/sealing.rs` |
| An agent's reports | Ed25519 signatures | — | the key an administrator pinned for the agent | `crates/vectispire-crypto/src/attestation.rs` |
| Outbound TLS (the agent's link, the control plane's outbound calls, the mail relay, the syslog collector) | rustls | webpki roots, or a pinned CA in their place for one destination (`PinnedCa`); no redirect | — | `crates/vectispire-agent/src/protocol.rs`, `crates/vectispire-server/src/egress/pinned.rs` |
| Signed documents (project export, checklist packages, VEX/CSAF helpers, the evidence bundle, DSSE) | ECDSA P-256 with SHA-256 (`p256`, RFC 6979) | DER signatures base64 as cosign writes them; DSSE's PAE; key id = SHA-256 of the SPKI | the document signing key: `VECTISPIRE_SIGNING_KEY`, or generated and sealed (AES-256-GCM, bound to its row) under `ENCRYPTION_KEY`; every public half published, a revoked one verifying nothing | `crates/vectispire-crypto/src/cosign.rs`, `crates/vectispire-server/src/egress/signing.rs` |

**`ENCRYPTION_KEY`'s life cycle**: supplied by file or variable; a template key or a passphrase under 20
characters stops the start; only it seals — previous keys set without it open what they sealed and seal
nothing (`Keyring`); rotation reads with the previous keys and says which one opened a value; a
second factor opened under a previous key is re-sealed under the current one at its next check, the signing
key at the next start, every other value when it is saved again (`docs/*/KEY_ROTATION*`). Java's census is
served — `GET /actuator/encryption`, an administrator's session — counting each store's values per key and
answering `rotationFinished` when a previous key may be removed; a store still depending on one is named in
the log at every start.

**Custody in Vault Transit** (`VECTISPIRE_ENCRYPTION_KMS_TYPE=vault`, `kms`): a derived Transit key seals every
new value as `vault:v<n>:…`, bound to its row by the context. The key is read at start, and an unreachable
Vault, a refused token or a missing key stops the start. Vault's own rotation keeps old values readable. A
`v2:` value written before is still opened by the local keys and counted `previousKey` until it is re-sealed
into Vault. A Vault that stops answering seals nothing and opens nothing, with no local fallback.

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
| Control plane | MySQL or PostgreSQL | the engine's protocol; TLS as the URL's options or `VECTISPIRE_DB_SSL_MODE` say (verification against `VECTISPIRE_DB_SSL_ROOT_CERT` or the public roots), **required** when nothing says and the host is neither loopback nor a one-label name; any other URL option refused at start | the application's account: rows only, no privilege on the schema; the schema's owner only to migrate (`docs/*/SWITCH_TO_RUST*`, V13.2.2) | only `vectispire-storage` connects |
| Agent | control plane | HTTPS (rustls) against the public roots or the CA `VECTISPIRE_TLS_CA_BUNDLE` names alone; HTTP accepted with a warning | agent key as a bearer; reports signed (Ed25519) | long polling; no redirect followed; delegated credentials sealed for the agent |
| Control plane | notification webhooks, Slack, Teams, Discord, trackers, forges, the SIEM webhook, model endpoints, threat feeds, the identity provider | HTTP(S) as configured (forges HTTPS only) | each destination's own (a token, a header, HMAC-signed bodies, the OIDC client's secret) | through the outbound guard and the pinned sender: every address checked at every call, the connection pinned, no redirect, 4 MiB and a deadline; the identity provider behind the CA `VECTISPIRE_OIDC_CA` names, alone, when set |
| Control plane | the SIEM collector over syslog | UDP, TCP or TLS | — | behind the same guard; TLS against the public roots or a pinned CA |
| Control plane | the mail relay | SMTP with STARTTLS, required by default | the relay's user and password, never sent without TLS | the operator's configuration, read at start — not behind the guard |
| Control plane (its built-in worker, on with `VECTISPIRE_EMBEDDED_WORKER`) | the Docker daemon, the forges it clones from | the daemon's socket; HTTPS or SSH (`git://` to loopback only) | the deployment's | the scanning library's executor, the agent's, in process; the clone's URL held to the host list before the task; the deployment key opened in this process and handed to `git` alone, never sealed nor sent |
| Agent | the Docker daemon or the Kubernetes API, the forges it clones from | the daemon's socket or TLS; HTTPS or SSH (`git://` to loopback only) | the deployment's | the clone's URL checked again on the agent's network |

The agent has no way to the database: no database crate is in its build graph, nor in that of
`vectispire-scanning`, the executors and scanners it links — which the control plane's built-in worker links
too (`crates/vectispire-agent/tests/isolation.rs`, `deny.toml`).

### Sensitive data

*V14.1.1, V14.1.2*

| Class | Examples | Protection |
|---|---|---|
| Access secrets and sealed source data (14 stores) | SSH deploy keys, HTTPS clone tokens, forge connection tokens, document signing key and published keys record, tracker token, webhook secrets, SIEM header, OpenAI API key, TOTP secrets and backup codes, scan ASVS source excerpts (`t_scan_asvs_excerpts.sealed`), and checklist suggestion model exchanges (`t_checklist_suggestion_exchange.sealed`) | AES-256-GCM, bound to their row; never returned, logged or audited; a setting's credential leaves for nobody, a secret only for an administrator |
| Account credentials | password, key and session hashes | Argon2id; SHA-256 only for random tokens; redacting `Debug` |
| Master key and deployment secrets | `ENCRYPTION_KEY`, the OIDC client secret, the SCIM token, the mail relay's password | outside the database, as files or variables; wiped from memory when dropped (`zeroize`); never printed |
| Scan results | findings, SBOMs, raw secret reports | read through the reader's visibility; the scans' raw payloads dropped past `retention_keep_per_target` and `retention_max_age_days`, the build SBOMs and the gate's verdicts purged past `evidence_retention_days` (V14.2.4) |
| Scanner outputs kept as a scan's evidence (decision 0049) | Grype's report, Gitleaks', Semgrep's and Checkov's JSON, gzip-compressed, at most `VECTISPIRE_EVIDENCE_RAW_MAX_BYTES` each (16 MiB) | **no secret value is stored**: on the executor, before anything leaves it, Gitleaks' report is reduced to an allowlist of locating fields, Semgrep's loses the source it quotes and its metavariables, Checkov's its code blocks — the record lists what was removed; the control plane keeps an output only when it inflates, bounded, to the SHA-256 and size the executor declared. The provenance for whoever sees the scan, the outputs in the signed bundle for write accounts and auditors only (`SCAN_EVIDENCE_EXPORTED`); dropped with the SBOM by retention, the provenance kept |
| Audit trail | who did what, from where | hash chain, write lock, read by governance roles only; security events copied to the SIEM |
| Account data | name, display name, e-mail address, role | read by their holder (`me`) and administrators; an address is never written into an audit description |

### Logging

*V16.1.1*

| Layer | What | Where | Format |
|---|---|---|---|
| Control plane, process | start-up, migrations, every request answered (method, matched route, request id, caller, status, latency), unexpected failures and panics (the request id as correlation id), background jobs that panicked and were restarted, a broken audit chain, the database unreachable, deliveries abandoned | standard output | JSON (`tracing`) |
| Control plane, audit | sign-ins succeeded, failed and blocked, second-factor events, password changes, account, grant, key, agent, setting and integration changes, triage decisions, imports and their refusals, exports, sign-offs, access refused | `t_audit_log`, chained | typed columns, UTC |
| Control plane, SIEM | the security events of `SecurityEventType`, from the audit entries that signal them and the transactions that cause them | the collector: CEF over HTTP, or syslog over UDP, TCP or TLS, through the outbox | CEF |
| Agent | announcement, contract refusal, plain-text link, scans | standard output | JSON (`tracing`) |
| Control plane, audit mirror | every audit entry, as stored, with its hash (`VECTISPIRE_AUDIT_MIRROR`) | a file outside the database, appended, for a collector to ship off the host | one JSON object per line, Java's members |

Never logged: passwords, tokens, keys, decrypted values, the full database URL.

### Input validation rules

*V2.1.1*

**Where input becomes a type.** A JSON body is read by `Body<T>`, a query string by `Params<T>`, a document
by `RawBody<LIMIT>` (`server/http/extract.rs:Body`, `server/http/extract.rs:Params`, `server/http/extract.rs:RawBody`), then
turned into a domain type by a `TryFrom` or a `parse` that returns a typed error. A body that is not JSON or
not the route's shape, a query parameter given twice or of the wrong type, a path identifier that is not a
number (`domain/query_param.rs:long`) are a 400 problem; a body sent as another media type than JSON is a 415;
past the route's body ceiling, a 413. A member a body does not declare is ignored, except on the request
types marked `deny_unknown_fields` — a target, a credential, a forge connection and its imports, a ticket
link, a checklist's requests, a declaration of applicability, the exploration and history queries — where
it is refused. Code that holds the domain type never checks it again.

**The common rules**, every field unless its row below says otherwise:

- **Text** is stripped as Java's `String.strip` strips it; a value blank after stripping is absent. A length
  is counted in characters (in UTF-16 units where Java's count is kept: the password, a SARIF source's
  fields) and checked before the database: what a person or a client sends past its limit is a 400 naming
  the field and the limit, never cut (one exception kept from Java: a team's description, cut at its
  column). What a scanner or an imported document carries into a descriptive
  column is cut at the column's width instead (`kernel/text.rs:truncate_utf16`), never refused for its
  length alone.
- **An enumeration** is one of its wire spellings, exactly (`wire_enum!`, `kernel/wire.rs`); an unknown value
  is a 400 that names it and lists the accepted ones, never read as absent.
- **A page** is `ListWindow` on every list of the interface's routes: `limit` from 1 to 500
  (`domain/paging.rs:ListWindow::MAX_LIMIT = 500`), `offset` zero or a multiple of `limit` — anything else
  refused, never clamped.
- **A date** typed by a person is ISO `YYYY-MM-DD`, between 1970 and 9998 (`domain/backlog_query.rs:BacklogQueryError`,
  and the OWASP weekly series); a proof's day is neither before 1970 nor after today.
- **An address the control plane will call** (a webhook, a tracker, a forge, a SIEM collector, a model
  endpoint) is `http(s)` with a host and a port from 1 to 65535, its scheme required per destination
  (forges `https` only), and its resolved address held to the destination's class — public, or internal for
  an endpoint that receives source code — at every call (`domain/outbound.rs`).
- **A secret** (a token, a password a destination is given, a header) is taken as sent and never cut; one a
  header carries is refused when it holds a line break or a control character.

| Data | Rule | Where |
|---|---|---|
| Sign-in name | 2 to 64 ASCII letters, digits, `.`, `_`, `-`; outside it, answered as an unknown account before any lookup | `domain/account.rs:Username` |
| New password | see "Passwords": at least 12 characters (`domain/account.rs:NewPassword::MIN_LENGTH = 12`), not common, not built on a context word, not the current one | `domain/account.rs:NewPassword` |
| E-mail address, display name | `name@host` shape; at most 255 characters each (`domain/account_admin.rs:BOUNDED_COLUMN = 255`) | `domain/account_admin.rs` |
| Role, scope, target kind, triage status, VEX justification, severity, finding type, OWASP category, asset tier, SIEM protocol, ticket provider, report kinds | their enumerations, exactly | each type's `wire_enum!` |
| Team | name required, at most 100 characters (`domain/team.rs:MAX_NAME_LENGTH = 100`); description cut at 255 (`domain/team.rs:MAX_DESCRIPTION_LENGTH = 255`); webhook URL at most 500 (`domain/team.rs:MAX_WEBHOOK_URL_LENGTH = 500`) and an outbound address; members must exist | `domain/team.rs` |
| Solution, project | name required, at most 100 (`domain/solutions.rs:NAME_LENGTH = 100`); description at most 255 (`domain/solutions.rs:DESCRIPTION_LENGTH = 255`) | `domain/solutions.rs` |
| Integration key | name required, at most 100 (`domain/api_key_admin.rs:MAX_NAME_LENGTH = 100`); at least one known scope, `agent` never issued here; lifetime 1 to 3650 days or none (`domain/api_key_admin.rs:MAX_LIFETIME_DAYS = 3650`) | `domain/api_key_admin.rs` |
| Clone credential | name required, at most 255 (`domain/credentials.rs:NAME_LENGTH = 255`); an SSH private key a PEM block of at most 16,000 characters (`domain/credentials.rs:KEY_LENGTH = 16_000`); a token without space or line break, at most 8,192 (`domain/credentials.rs:TOKEN_LENGTH = 8_192`) | `domain/credentials.rs` |
| Repository URL | `https`, `ssh` or `git`, the scheme in lower case, a host, at most one `@`, no space, `#`, `?` or `\`, no credential in it, no escaped character in the host part | `domain/repository_url.rs` |
| Target fields | each at most 255 (`domain/target_admin.rs:COLUMN_LENGTH = 255`); the sub-path relative, directories of letters, digits and `. _ - @ +`, no empty, `.` or `..` segment; a cron expression of five fields; a rescan interval in minutes, zero or more; a registry `host[:port]`; an image name in lower case | `domain/target_admin.rs`, `domain/cron.rs` |
| Forge connection | name at most 255 (`domain/forges.rs:NAME_LENGTH = 255`); address `https`, at most 512 (`domain/forges.rs:MAX_ADDRESS_LENGTH = 512`); token at most 1,024 (`domain/forges.rs:MAX_TOKEN_LENGTH = 1_024`); an import of at most 1,000 repositories (`domain/forges/selection/plan.rs:MAX_IMPORT = 1_000`) | `domain/forges.rs`, `domain/forges/selection/plan.rs` (`vectispire_domain::forges::selection`) |
| Triage decision | a status; a comment of at most 16,000 characters (`domain/triage.rs:MAX_COMMENT_LENGTH = 16_000`); a review delay of 1 to 3650 days (`domain/triage.rs:MAX_REVIEW_DAYS = 3650`); at most 500 issues at once (`domain/triage.rs:MAX_BULK = 500`) | `domain/triage.rs` |
| Exception review | an outcome `CONFIRMED`, `EXTENDED` or `REVOKED`; a comment at most 16,000 | `domain/exceptions.rs` |
| Gate verdict and policy | the verdict names a target; a policy states `failOnSeverity` (a severity or `none`) and each of its four rules | `domain/gate.rs:VerdictQuery`, `domain/gate.rs:GatePolicy` |
| Backlog query | state, severity, type and OWASP category by enumeration; a search at most 500 characters (`domain/backlog_query.rs:SEARCH_MAX = 500`), an identifier at most 255 (`domain/backlog_query.rs:IDENTIFIER_MAX = 255`); a page of 1 to 500 (`domain/backlog_query.rs:MAX_PAGE_SIZE = 500`) | `domain/backlog_query.rs` |
| Other windows | a component search at most 500 characters (`domain/component_search.rs:SEARCH_MAX = 500`); a triage history of 1 to 200 scans (`domain/triage_history.rs:MAX_SCANS = 200`); a trend of at most 365 days (`domain/posture/trends.rs:WindowDays::MAX = 365`); a weekly OWASP series of at most 52 weeks (`domain/owasp/weekly.rs:MAX_WEEKS = 52`); a verdict register of at most 500 (`domain/gate_register.rs:MAX_VERDICTS = 500`) | each module |
| Settings | text at most 16,000 (`domain/settings.rs:TEXT_MAX = 16_000`), a secret at most 8,192 (`domain/settings.rs:MAX_SECRET_LENGTH = 8_192`), an independence window at most 3650 days (`domain/settings.rs:MAX_INDEPENDENCE_DAYS = 3650`), each setting by its catalogue type | `domain/settings.rs` |
| SIEM export | endpoint at most 1,024 (`domain/siem/config.rs:MAX_ENDPOINT_LENGTH = 1024`), a URL for the webhook, `host:port` for syslog; an authorization header of at most 1,500 printable ASCII characters | `domain/siem/config.rs`, `domain/siem/endpoint.rs` |
| A pinned CA | PEM of at most 16,384 characters (`domain/pinned_ca.rs:MAX_LENGTH = 16_384`) and 8 certificates (`domain/pinned_ca.rs:MAX_CERTIFICATES = 8`), CA certificates only, none lapsed | `domain/pinned_ca.rs` |
| Second factor | a current 6-digit code or an unused backup code; an enrolment's secret at most 256 characters (`domain/mfa.rs:MAX_SECRET_LENGTH = 256`) and at least 128 bits (`domain/mfa.rs:MIN_KEY_BITS = 128`) | `domain/mfa.rs` |
| SARIF source | slug 2 to 40 lower-case letters, digits and inner hyphens (`domain/sarif_sources.rs:MAX_SLUG = 40`), never renamed; name at most 100 (`domain/sarif_sources.rs:MAX_NAME = 100`); at most 20 tools (`domain/sarif_sources.rs:MAX_TOOLS = 20`), each 1 to 100 characters (`domain/imports/sarif.rs:MAX_TOOL_NAME = 100`) without comma or control character | `domain/sarif_sources.rs` |
| Agent | name required; concurrency 1 to 16 (`domain/agent.rs:concurrency::MIN = 1`, `domain/agent.rs:concurrency::MAX = 16`); a signing key 32 bytes of base64 (Ed25519); at most 8 executors announced (`domain/agent.rs:MAX_EXECUTORS = 8`) | `domain/agent_admin.rs`, `domain/agent.rs` |
| Scan plugin, report plugin | id at most 40 (`domain/plugins/registry.rs:MAX_ID = 40`), never reused or renamed; name at most 100; at most 32 arguments of 4,096 characters (`domain/plugins/registry.rs:MAX_ARGUMENTS = 32`, `domain/plugins/registry.rs:MAX_ARGUMENT = 4_096`); a report plugin's timeout 10 to 300 seconds (`domain/report_plugins.rs:MIN_TIMEOUT_SECONDS = 10`, `domain/report_plugins.rs:MAX_TIMEOUT_SECONDS = 300`) and output at most 50 MiB (`domain/report_plugins.rs:MAX_OUTPUT_BYTES = 50 * 1024 * 1024`) | `domain/plugins/registry.rs`, `domain/report_plugins.rs` |
| Statement of applicability | control id at most 64 (`domain/compliance/soa.rs:CONTROL_ID_LENGTH = 64`), owner at most 255, text at most 16,000; the control one of the framework's | `domain/compliance/soa.rs` |
| Checklist answers and proofs | comment at most 4,000 (`domain/checklists/answers.rs:MAX_COMMENT = 4_000`); link at most 2,000 (`domain/checklists/answers.rs:MAX_LINK = 2_000`), `http(s)`; a file's name at most 255 (`domain/checklists/answers.rs:MAX_FILE_NAME = 255`), its last path segment only, control characters removed | `domain/checklists/answers.rs` |
| Ticket link | provider `jira`, `github` or `gitlab`; key at most 128 (`domain/tickets/links.rs:MAX_KEY_LENGTH = 128`); URL `http(s)` at most 512 (`domain/tickets/links.rs:MAX_URL_LENGTH = 512`) | `domain/tickets/links.rs` |
| Return path after sign-in | one leading slash, printable ASCII, no backslash, no dot segment, at most 1,024 characters (`domain/return_path.rs:MAX_LENGTH = 1024`), every percent-decoding held to the same rules | `domain/return_path.rs` |
| SCIM | attributes at most 255 (`domain/scim.rs:IDENTITY_COLUMN = 255`); a filter of the supported grammar; `count` at most 500 | `domain/scim.rs`, `domain/scim/filter.rs` |
| Trusted proxies (configuration) | IP addresses or CIDR ranges, never a host name | `domain/client_address.rs` |

Imported documents have their own readers and ceilings: see "Uploads and imports".

### Combined and contextual rules

*V2.1.2*

What one field cannot say alone, checked in the domain before anything is written; each refusal is a 400,
or a 409 when the state of a stored thing decides it.

| Where | Rule |
|---|---|
| Any page (`ListWindow`) | `offset` on a page boundary of `limit`; an `offset` without a `limit` refused |
| Backlog dates | each `…_to` on or after its `…_from` |
| OWASP weekly coverage | `from` not after `to`, and the span at most 52 weeks |
| Gate verdict | exactly one of `repository_id` or `container_id` |
| Triage decision | `not_affected` requires a VEX justification; a risk accepted (`will_not_fix`) carries none and requires a review date; the review delay within 1 to 3650 days |
| Triage under four-eyes | the approver is not the requester, nor administered by the requester within the independence window, nor the one who created the requester's account, reset its password or changed its role within it (asked whatever the four-eyes setting: an exception takes two people); an approval grants the status requested or is refused (`triage-approval-differs`); where `four_eyes_champion_approves` is `developers_only`, a security champion approves only what an account that is a developer today asked for — on an issue or as a standing rule — and an unknown requester is refused (`approver-out-of-scope`); a tracker never approves; the issue unchanged since it was read, or nothing is recorded |
| Standing triage rule | one scope, a repository **or** a project, that the proposer sees whole (404 otherwise); `not_affected` or `will_not_fix`, never `fixed`; a review date within 365 days; a secret rule names one rule id exactly and a directory in its path, is reviewed within 90 days and always takes two people; the approver approves triage, is not the proposer, and — under four-eyes, and for a secret rule always — was not administered by the proposer within the independence window (a secret rule: nor administered them); it applies only to the issues a scan or an import creates, and a revocation that finds one of its issues changed meanwhile revokes nothing |
| Exception review | `EXTENDED` requires a date, in the future and at most 3650 days away |
| Repository | an SSH key **or** an HTTPS token, not both; a token only with an `https://` URL and only to the host it was issued for; an SSH key not over HTTPS; a manual-only schedule takes neither an interval nor a cron expression |
| Integration key | a restriction names both a target kind and an existing target of that kind |
| SARIF source | exactly one of a project or a repository; tools declared if and only if it delivers SARIF; its key holds the scope its kinds upload with |
| SIEM export | an enabled export has an endpoint; an authorization header only with the webhook protocol; a collector CA only with syslog over TLS; the endpoint's form follows the protocol |
| Statement of applicability | an applicable control states its implementation; an excluded one its justification; evidence held outside Vectispire says where; the review date within 3650 days either way |
| Accounts | nobody deactivates, deletes or changes the role of their own account; the last active administrator stays; only a platform governor grants or administers that role; an account's own second factor is not reset by itself; a password-change requirement is lifted by the account changing its password, unless it signs in through the provider |
| Account requests (four-eyes) | one pending change per account; the approver is neither the requester nor the account changed; a request refused once the account's role changed since it was filed |
| Password | not built on the account's name, the installation's or the product's; not the current one |
| Solutions and projects | a name unique where it lives; a solution deleted only once empty; a project moved only where its name is free |
| Credentials | deleted only once no repository uses them |
| Rule set activation | carried out only when the caller names the exact number of open issues it will lose (`accept_losing`) |
| Plugins, report plugins | an id never reused nor changed by a manifest; a manifest approved by somebody other than who registered it; a withdrawn one never runs again |
| Checklists | each change carries the revision's `edition` it was made on (refused when the revision moved); a proof's day between 1970 and today |
| Imports | a document accepted only from the source declared for that kind and that repository, with that source's key |

### Uploads and imports

*V5.1.1*

Every route that accepts a file or a document. **A ceiling is checked twice**: a declared `Content-Length`
past it is refused before the body or the credential is read (413), and a body without one is counted as it
arrives and refused at the ceiling. An archive is counted as it inflates, entry by entry, and refused at the
first bound it passes. **Nothing an upload names is fetched or expanded**: no DTD, no entity, no external
relationship, no link. A refused document records nothing — no import, no finding — and the refusal is audited.

| Route | Accepted | Maximum size | Entries and counts | Refused |
|---|---|---|---|---|
| `POST /api/v1/repositories/{id}/sarif-imports` | SARIF 2.1 JSON — `application/json`, `application/sarif+json` | 32 MiB (`domain/imports.rs:SARIF = 32 * 1024 * 1024`) | at most 20 runs (`domain/imports/sarif.rs:MAX_RUNS = 20`), 100,000 results (`domain/imports/sarif.rs:MAX_RESULTS = 100_000`); JSON nested at most 64 deep (`domain/imports/strict_json.rs:MAX_DEPTH = 64`), a string at most 1,000,000 characters (`domain/imports/strict_json.rs:MAX_STRING = 1_000_000`) | another type 415; past the ceiling 413; unreadable, empty or past a count 400 |
| `POST /api/v1/repositories/{id}/coverage-imports` | JaCoCo XML, Cobertura XML, LCOV text — `application/xml`, `text/xml`, `text/plain`, `application/octet-stream` | 16 MiB (`domain/imports.rs:COVERAGE = 16 * 1024 * 1024`) | XML at most 64 deep (`domain/imports/safe_xml.rs:MAX_DEPTH = 64`), 64 attributes an element (`domain/imports/safe_xml.rs:MAX_ATTRIBUTES = 64`), 4,000,000 elements (`domain/imports/coverage.rs:MAX_ELEMENTS = 4_000_000`), 200,000 files (`domain/imports/coverage.rs:MAX_FILES = 200_000`); no DOCTYPE | the same |
| `POST /api/v1/repositories/{id}/test-report-imports` | JUnit XML, or a zip of JUnit XML files — `application/xml`, `text/xml`, `application/zip` | 32 MiB (`domain/imports.rs:TEST_REPORT = 32 * 1024 * 1024`) | a zip: at most 5,000 entries (`domain/imports/test_report.rs:ZipBounds::READER.entries = 5_000`), 32 MiB an entry inflated (`domain/imports/test_report.rs:ZipBounds::READER.entry_bytes = 32 * 1024 * 1024`), 256 MiB inflated in all (`domain/imports/test_report.rs:ZipBounds::READER.inflated_bytes = 256 * 1024 * 1024`); 20,000 suites (`domain/imports/test_report.rs:MAX_SUITES = 20_000`), 1,000,000 tests (`domain/imports/test_report.rs:MAX_TESTS = 1_000_000`) | the same; a zip refused as it inflates |
| `POST /api/v1/repositories/{id}/build-sbom-imports` | CycloneDX JSON — `application/vnd.cyclonedx+json`, `application/json`, `application/octet-stream` | 32 MiB (`domain/imports.rs:SBOM = 32 * 1024 * 1024`) | at most 50,000 components (`domain/imports/build_sbom.rs:MAX_COMPONENTS = 50_000`); the JSON reader's bounds | the same |
| `POST /api/v1/vex/ingest` | a CycloneDX or OpenVEX JSON document, its format found from its content | 8 MiB (`domain/vex_ingest.rs:BODY_LIMIT = 8 * 1024 * 1024`) | — | not UTF-8 JSON, or neither format, 400 with each format's reason |
| `POST /api/v1/rule-sets` | Semgrep rules: a JSON body of files, each named `.yaml` or `.yml`, non-empty | the body 64 MiB (`domain/rule_set.rs:BODY_LIMIT = 64 * 1024 * 1024`) | at most 8,000 files (`domain/rule_set.rs:MAX_FILES = 8_000`), 512 KiB a file (`domain/rule_set.rs:MAX_FILE_BYTES = 512 * 1024`), 32 MiB in all (`domain/rule_set.rs:MAX_TOTAL_BYTES = 32 * 1024 * 1024`) | 400 naming the file; stored under names of Vectispire's own (`rule-0001.yaml`…), never parsed, run only by Semgrep in a container without network |
| `POST /api/v1/checklist-templates/{slug}/versions` | an `.xlsx` workbook — `application/vnd.openxmlformats-officedocument.spreadsheetml.sheet` or `application/octet-stream` | 10 MiB (`domain/checklists/template.rs:WORKBOOK_LIMIT = 10 * 1024 * 1024`) | at most 200 entries (`domain/checklists/workbook.rs:Limits::DEFAULT.max_entries = 200`), 20 MiB an entry (`domain/checklists/workbook.rs:Limits::DEFAULT.max_entry_bytes = 20 * 1024 * 1024`), 50 MiB inflated (`domain/checklists/workbook.rs:Limits::DEFAULT.max_inflated_bytes = 50 * 1024 * 1024`), 100 to one past 100 KiB (`domain/checklists/workbook.rs:Limits::DEFAULT.max_ratio = 100`), 64 sheets, 1,000,000 cells | 415, 413, or 400 for a macro-enabled or legacy workbook, an OpenDocument file, a nested archive, a part held twice, a DOCTYPE, an external relationship; the file is kept for its version and never served back |
| `POST /api/v1/checklist-packages` | a checklist package — `application/json`: a workbook in base64 with its layout, proofs and rules | 14 MiB (`contracts/checklists/template.rs:PACKAGE_LIMIT = WORKBOOK_LIMIT / 3 * 4 + 1024 * 1024`) | the workbook decoded: 10 MiB and every bound of the workbook route above; its `sha256` compared when stated; each line named must be one the layout reads | 415 not JSON; 413; 400 naming the part — and nothing written; the decoded workbook screened by the antivirus |
| `POST /api/v1/projects/{id}/checklists/{revision}/items/{item}/evidence/files` | a proof, any type: its declared media type is recorded and shown, never used to serve it | 25 MiB (`server/routes/delivery/project_checklists.rs:EVIDENCE_LIMIT = 25 * 1024 * 1024`) | one file; non-empty; a name of at most 255 characters, its last path segment only | 413, 400 empty or unnamed |
| `POST /api/v1/agent/jobs/{scan_id}/result` | the agent's result, JSON, signed by the agent's pinned key when it has one | 256 MiB (`domain/scan_artifacts.rs:MAX_RESULT_BYTES = 256 * 1024 * 1024`) | its evidence: at most 32 runs (`domain/scan_evidence.rs:MAX_RECORDS = 32`), each output kept only within `VECTISPIRE_EVIDENCE_RAW_MAX_BYTES` compressed and 1 GiB inflated (`MAX_INFLATED_BYTES`), details at most 64 Ki characters | 413; unsigned from a pinned agent, or unreadable, refused; an evidence value out of bounds is not stored, its record saying why |
| `POST /api/v1/tickets/webhook/{provider}` | a tracker's JSON event | 1 MiB (`domain/tickets.rs:BODY_LIMIT = 1024 * 1024`) | — | 413; 401 when the tracker's secret does not match; 429 past the per-address ceiling |
| Every other route | JSON | 1 MiB (`server/routes.rs:DEFAULT_BODY_LIMIT = 1024 * 1024`) | — | 413 |

**How a file is made safe for whoever downloads it.** Imports, rule sets, VEX documents and workbooks are
never served back as files: they become rows, or rules handed to Semgrep. The one uploaded file a person
downloads is a checklist proof, served only as an attachment: `Content-Type: application/octet-stream`,
`X-Content-Type-Options: nosniff`, `Content-Disposition: attachment` with a name stripped of anything a header
could carry, whatever type the uploader declared — so an HTML or SVG proof is never rendered on Vectispire's
origin. The documents Vectispire produces (PDFs, exports, evidence bundles) are written by it, never copied
from an upload.

**An antivirus scans every upload above but the last two** (*V5.4.3*; `server/antivirus.rs`): with
`VECTISPIRE_CLAMAV_ADDRESS` set, ClamAV's clamd receives each file — a rule set's files one by one — once the
caller is admitted and before a byte of it is parsed or stored (`zINSTREAM` over TCP, the default port
`server/antivirus/clamd.rs:DEFAULT_PORT = 3310`). Malware found: **422** `upload-infected` naming the signature,
nothing stored, audited `UPLOAD_INFECTED` (`VECTI-SEC-044` to the SIEM). No verdict — clamd unreachable, past
its timeout, erroring, or answering something else: **503** `antivirus-unavailable`, nothing stored. At start,
clamd must answer `PING` and accept a stream as long as the largest ceiling above (32 MiB), or the start stops.
The agent's result is the agent's own signed output and the tracker's event a JSON message, neither a file a
person chose: neither is scanned. Without the variable, uploads are stored unscanned and every start says so;
a proof is then stored and returned byte for byte, and whoever downloads it opens it with their own tools and
protections.
