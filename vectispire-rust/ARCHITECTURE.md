# Vectispire in Rust — architecture

A new implementation, not a translation. The Java control plane in
[`vectispire-java/`](../vectispire-java/) says **what** Vectispire does; this tree says it in Rust.
Where Java needed ArchUnit, Spring Modulith, annotations and a reviewer's memory, the crate graph and
the type system hold the rule, so that a violation fails to compile instead of failing review.

**Identical to Java only where another program depends on it** — see "Contracts" below. Everything
else is designed for Rust and for the Dioxus interface, which replaces the Angular one at the same time.

## Contracts

| Kept identical | Why | Where it is listed or proven |
|---|---|---|
| The agent protocol, `/api/v1/agent/*` | an agent of the previous release must keep working (decision 0043 §2) | `contracts/external-routes.txt` (family `agent`) |
| The CI/CD and integration API — every route Java opens to an API key | pipelines, the shipped CLI and GitLab template, exporters | `contracts/external-routes.txt` (family `ci`) |
| The integrations that call in — SCIM, tracker webhooks, the published badge, the probe | identity providers, trackers, READMEs, orchestrators | `contracts/external-routes.txt` (family `inbound`) |
| The schema and every stored or hashed value — fingerprints, the audit chain, ciphertexts, password and session hashes, settings | Java and Rust open the same database | the Flyway migrations read in place; `parity/Golden.java` and `tests/java_parity.rs` |

`crates/vectispire-server/tests/contracts.rs` checks every listed route against Java's `openapi.json`.
An external route keeps Java's path, parameters, field names, `null`s, statuses, problem codes and
texts — quirks included. A route not listed is a screen's, and is designed with the screen.

## Differences with Java

Deliberate, each with its reason; a difference not written here is a bug.

| Where | Java | Rust | Why |
|---|---|---|---|
| Gate policies screen (`/api/v1/gate/policies…`) | snake_case JSON, `created_at` a string | camelCase JSON like every screen type, `createdAt` an instant | a screen route; one spelling across the interface's types |
| Audit log screen (`/api/v1/audit-log`) | the limit clamped to 200, an offset rounded down to its page | `ListWindow`: 1 to 500, an offset on a page boundary, anything else a 400 | one paging rule; a page silently shorter than asked reads as the end of the list |
| Triage (`POST /api/v1/issues/{id}/triage`, `POST /api/v1/triage`) | an unknown status or justification read as absent, then refused for what was missing | named in the 400 as unknown | a misspelt status is a client bug; "no status" sends the person looking for the wrong thing |
| Account changes that make an approver, under four-eyes | filed as an account request for a second administrator | 503 with the problem code `four-eyes-held`, nothing changed, until account requests are ported — applied at once when no other administrator exists, as Java does; the accounts screen shows the refusal's sentence (French by its code) | fail closed: applying it would bypass the four-eyes rule, refusing it silently would lose the gesture. A code of its own because `unavailable` is also a database that is down, which the interface words as "try again in a few minutes" — a retry that would answer the same forever |
| Accounts, teams, API keys, SARIF sources screens | Java's paging per controller | `ListWindow` and camelCase, 201 on a creation | one paging rule and one spelling across the screens |
| Accounts, teams, API keys, SARIF sources screens (the interface) | the pending account requests listed and decided on the accounts screen; a team's notification channel edited on the teams screen; a project chosen by name for a grant or a source's scope | no requests panel (none is filed, see four-eyes above); the channel shown (own or global) but not edited; a project named by its id, since no project list route exists yet | each follows a server route this build does not have yet; the screen does not offer a gesture that would answer 404 |
| Content security policy | `base-uri 'self'` | `base-uri 'none'`, and `'wasm-unsafe-eval'` added | ASVS V3.4.3; the interface is WebAssembly |
| Malformed or mistyped input | 400 problem | the same, through `Body<T>`/`Params<T>` — axum's own 422 is never sent | parity with clients that branch on 400 |
| PostgreSQL | untested, outside 1.0 (decision 0043 §3) | a supported engine, tested on 17.6 and 19.0 | requested for the Rust implementation; 0043 is the product's to amend |
| Gate coverage rule (`fail_on_uncovered_languages`) | measured by the rules module | a stored policy asking for it answers 503 | fail closed until the rules module exists |
| MFA accounts at sign-in | TOTP challenge | refused (503) | fail closed until TOTP exists |
| Outbound guard, an IPv6 literal with a zone (`http://[fe80::1%25eth0]/`) | `InetAddress.ofLiteral` refuses it unless the machine has an interface by that name; the text then resolves to nothing and passes every policy but `INTERNAL_REQUIRED` | the address is read whatever the zone, and refused as link-local | the refusal must not depend on the machine's interfaces (`net::parse_literal`); declared in `tests/java_parity.rs` (`STRICTER_THAN_THE_JVM`) |
| Outbound guard, a name the C resolver reads as an address (`0x7f.0.0.1`, `0x7f000001`) | `getAllByName` resolves nothing | the system resolver answers the address it names (`127.0.0.1`), which is checked like any other | it can only add a refusal, and `git` reaches exactly that address |
| Reserved endpoints, the database URL | `spring.datasource.url`, JDBC only | a sqlx URL (`mysql://`, `postgres://`), which this control plane also accepts, is read as its JDBC form | Java never sees that form; refusing it would stop a start Rust otherwise accepts |
| Reserved endpoints, a port written with non-ASCII digits (`KUBERNETES_SERVICE_PORT=٤٤٣`) | read (`Character.digit`) | refused: the start stops | fail closed on a value no deployment writes |
| Reserved endpoints, a host compared by name | `String.equalsIgnoreCase` (simple case mappings) | the same, from the full mappings where they are one character | differs only on Greek letters with a subscript iota, never in a host name |
| A stored plugin manifest Jackson would coerce (a number where a string is, `600.0` for an integer, a `null` inside `arguments`) | read, then refused by the digest check unless the key was forged to match | an unreadable row: 500, the cause in the log | no registration writes such a row; reading it strictly keeps one type per field |
| Reading `ScanArtifacts` | Jackson, the mapper's leniencies | serde, as Jackson reads it on every body tried (≈300, against Jackson 2.22.4); refused at read what Java refused later with a 500 (a `null` list element, a finding with no severity, a blank plugin id) and what serde cannot hold (nesting past 128, lone surrogates, UTF-16 bodies, numbers beyond a double) | a 400 the agent can act on rather than a 500; the rest are limits of the parser, on bodies no agent sends |
| A unique-key collision while the backlog creates an issue | the scan fails, transient | the write is retried, as a revision conflict is | two scans of one target creating the same issue: the second folds into what the first wrote |
| Issue columns `source` (50) and `owasp_category` (3) | not clipped: one long value failed the scan's write | clipped, after the fingerprint | a value nobody here typed cannot be refused |
| The outbox relay and the message types it does not deliver | read every due message and fail the types it has no channel for, abandoning them after eight attempts | reads only the types it delivers (`agent_result_audit` today) and leaves the others pending | a Java control plane running beside this one must still deliver its scan notifications and SIEM events: taken here only to fail, they would be abandoned |
| Mail notifications | sent over SMTP when `VECTISPIRE_MAIL_HOST` is set | not sent: the routing reads mail as never configured, so no mail row is queued; one Java queued is left for Java's relay | no SMTP client yet. An installation that relies on mail keeps Java running for it, or waits for it here |
| A notification payload's EPSS score in the stored row | Jackson's `Double.toString` (`4.3E-4`) | serde's shortest form (`0.00043`) | the same number, read by either relay; the posted body — which the signature covers — is written as Jackson writes it |
| The outbound sender's trust store | the JVM's `cacerts` | the webpki roots | a destination whose CA only the OS or JVM store knows is refused here: the trust store is a deployment decision to make explicit (`PinnedCa`, not ported, is the per-destination answer) |
| An HTTP status refusal, "rate-limited" | 429, or a 403 with `x-ratelimit-remaining: 0` / `retry-after` | 429 only | the sender does not hand the answer's headers on yet; the sentence is otherwise Java's |
| The agents' administration (`/api/v1/admin/agents…`) | `credentials_mode` and `max_concurrent` in snake_case on create and update, a map answered to a change | camelCase throughout, the agent's summary answered to a change, `ListWindow` paging | screen routes: one spelling across the interface's types |
| An API half or a contract Java could not write (an endpoint with no method, a contract with no path, contracts from an image scan) | the whole result fails | that half is kept as it was, the rest of the result recorded, a warning logged | a result should not lose its findings over an inventory row the schema refuses |
| A version or a setting written in non-ASCII digits (`٣.٩`, `eol_warn_days`) | read by `Character.isDigit` / `parseInt` | not read: the version matches no cycle, the setting falls back to its default | ASCII only; both outcomes leave end of life unexamined or at its default, never resolved |
| The scan triggers, two requests at once | count then insert, no lock: both may queue | the target's row is locked first: one is queued, the other answers 409 | ten clicks are one scan, as the refusal intends |
| The scan history of a reader seeing more than 1,000 targets | read in several statements, refused past `offset + limit` = 10,000 | one statement, the targets written as integer literals; never refused | the depth limit existed only because Java merged several statements |
| `epssScore`, `cvssScore` on the CI/CD routes | Jackson's `Double.toString` (`4.3E-4`) | serde's shortest form (`0.00043`) | the same number to any JSON reader |
| `limit`, `offset` and ids on the CI/CD routes | Spring's conversion (hexadecimal `0x…` and `#…` read too) | decimal only, the same 400 sentence otherwise | no client sends an id in hexadecimal |
| The SIEM's collector CA | pinned per configuration | refused (503) on save and test, delivery held | `PinnedCa` is not ported: a TLS collector signed by a private CA waits for it, or for Java's relay beside this one |
| A SIEM event whose authorization header cannot be decrypted | sent without the header | held, its attempts kept | an event sent unauthenticated is refused by the collector or, worse, accepted unattributed |
| The SIEM refusal of a disabled transport | 409, type `integration-disabled` with an `integration` member | 409 `conflict`, Java's sentence | the problem code is not in the Rust vocabulary yet |
| `Map.of` members in documents (CSAF `cvss_v3`, the register's `counts_by_severity`) | an order that changes at each JVM start | a fixed order (`version, baseScore`; `critical, high, medium, low`) | no reader can depend on an order Java itself does not keep |
| The VEX author and the tool version in exported documents | `vectispire.exports.*` settings, the build's version | `VECTISPIRE_VEX_AUTHOR` (then the brand, then "Vectispire"), `CARGO_PKG_VERSION` | the export settings are not read through `Config` yet |
| Untrusted import documents | Jackson and the JDK's XML and zip readers | serde_json with Jackson's four guards (depth, duplicate key, string and number length), quick-xml refusing any DTD, zip ceilings counting directory entries too; non-UTF-8 XML and entry names refused | stricter on what no tool emits; a refusal is a 400 the pipeline can read, never a half-read document |
| An import whose key lacks the scope and whose body has an unsupported type | 415 | 403 | the credential is judged before the body |
| Time | `java.time.Instant` | `vectispire_domain::instant::Instant` over the `time` crate | chrono, the first choice, was declared unmaintained (RUSTSEC-2026-0543); the JSON and hashed forms are Java's, proven by the JVM |

## Six crates, and what each may not do

```
vectispire-domain   pure: no I/O, no async, no SQL, no HTTP. Builds for wasm32. Its parsers (quick-xml, miniz_oxide) are pure too.
   ▲   ▲   ▲
   │   │   └──────────── vectispire-ui      (Dioxus 0.7, wasm32) — domain only
   │   │
   │   vectispire-crypto  keys, AEAD, password hashing, tokens — domain only
   │      ▲      ▲
   │      │      └────── vectispire-agent   (binary) — domain + crypto, NEVER storage
   │      │
vectispire-storage        the only crate that speaks SQL (sqlx: MySQL and PostgreSQL)
   ▲
vectispire-server         axum: HTTP, authentication, authorization, serves the UI
```

| Java rule | Enforced here by |
|---|---|
| `AgentIsolationTest`: the agent cannot reach the database | `vectispire-agent` has no path to `vectispire-storage` or `sqlx` in its `Cargo.toml`. It does not compile. |
| `ArchitectureTest`: only `persistence` speaks SQL | `sqlx` is a dependency of `vectispire-storage` alone, and `deny.toml` bans it from any other crate's graph (`cargo deny check bans`). |
| The domain depends on no framework | `vectispire-domain` depends on `serde`, `time` (behind `instant::Instant`), `sha2`, `hmac`, `hex`, `thiserror`, `uuid` and nothing else; the UI builds it for wasm32, which a framework dependency would break. |
| `controllersHoldNoPersistenceApi` | Handlers receive storage *repositories* (typed functions), never a pool or a query string. |
| Services answer `…View` records | The wire types live in `vectispire_domain::api` — **one** definition for the server and the UI, where Java and TypeScript had two kept in step by a generator. |
| `timeIsReadFromAClock` | The domain takes `DateTime<Utc>` as a parameter; the server reads time through `Clock` in `AppState`. |
| `RouteAuthorizationTest` / route markers | A handler names its requirement as an extractor type (`Caller<Admin>`, `Caller<GovernanceReader>`…). A handler with no `Caller` is anonymous **and must be listed** in `routes::ANONYMOUS`, checked by a test. |

## Modules in Java → modules in Rust

The twenty-eight Java modules become modules (not crates) inside the six crates: a crate is a
compile-time boundary worth its build cost only where it carries a security or portability
property (the agent's isolation, the domain's purity, SQL in one place). Inside a crate, Rust's
privacy (`pub(crate)`, private modules) does what Modulith's `allowedDependencies` did.

| Java module | domain | storage | server | status |
|---|---|---|---|---|
| schema (Flyway) | — | `migrate` | start-up | **done, both engines**: history and schema identical to Flyway 12.4.0's on MySQL and on PostgreSQL (`tests/database.rs`), a Flyway-migrated database opens unchanged, and Flyway validates what this migrator wrote |
| access — sign-in, sessions, password change, roles, visibility, integration API keys | `role`, `session`, `visibility`, `api_key` (scopes, restriction, the actor's attribution) | `users`, `sessions`, `visibility`, `settings`, `api_keys` | `auth` (`Caller<R, A>`: `A` the credential a route accepts — `SessionOnly` by default, `ReadScope`/`ScanScope`/`ExportScope` for an integration key; `KeyBudget`), `routes::auth` | **partial**: password sign-in, `me`, sign-out, password change (sessions closed, API keys revoked), bootstrap account, visibility by grants, teams and projects. **Integration API keys** (decision 0024): `Authorization: Bearer` or `X-API-Key`, one resolution shared with the agent protocol (prefix, Argon2id, expiry, `last_used_at`); the key acts for its active owner, its restriction intersected with the owner's visibility; Java's order of refusals — 401 when the key is nobody (unknown, expired, no owner, owner deactivated), 403 `password-change-required`, 403 `credential-not-accepted` (an agent's key, a route that names no scope, a missing scope), 429 past 600 requests a minute, 403 `forbidden` and `ACCESS_DENIED` audited under `user (API key name)`. **Administration** (`routes::accounts`, `teams`, `api_keys`, `sarif_sources`): accounts (list, create, change, deactivate, delete, lift the password requirement, reset the second factor, grants — a deactivation, a reset and a role change close the sessions in the same transaction, a reset revokes the keys), teams (members, grants, read with the account's own by the visibility), integration keys (issued with their secret shown once, restricted, revoked; an agent's key is not this screen's), SARIF sources (the platform governor's) — Java's rules, refusals and audit sentences. Missing: MFA (an MFA account is refused, fail closed), SSO/OIDC, SCIM, the account requests of four-eyes (503 `four-eyes-held` meanwhile), a team's notification channel route, the database-backed throttle, the ceiling on refused bearer tokens (`BearerRateLimitFilter`), `VECTISPIRE_API_KEY_REQUESTS_PER_MINUTE` (600, fixed) |
| audit | `audit` (chain) | `audit` (locked append) | `routes::audit` | **done but the mirror**: append under the chain lock, list, operation types, verify. No file mirror yet (`mirrored: false`) |
| crypto | — | — | `vectispire-crypto` | **done for what is stored**: SecretCipher v2 (opens what the JVM sealed), EncryptionKey, Argon2id, session tokens, the agent report attestation (Ed25519, JVM-signed vectors), the sealed envelope and the sealing key's announcement (JVM bytes). Missing: cosign |
| gate | `gate` (evaluate, harden, resolve) | `gate` (policies, backlog, latest finished scan, verdict register) | `routes::gate` | **verdict and policies done**: `POST /gate` (recorded), `GET/PUT/DELETE /gate/policies…`, on both engines. Missing: the security overview, the SIEM event of a refusal, and the coverage rule (a stored policy asking for it answers 503, fail closed) |
| issues | `issue` (fingerprint, severities, triage), `issue_view`, `backlog_query` (the backlog's parameters, Java's defaults, clamps and sentences), `sla` (`RemediationSla`), `observation` (the contract between a result and the backlog), `backlog` (grouping, clipping after the fingerprint, reopening, resolution scope) | `issues` (the page and its total under one set of filters — state, severity, type, triage, target, project, solution, KEV, direct, overdue, unsettled, search, identifier, OWASP placement, the dates of an issue's life read with the reopenings; the detail's sightings and decisions), `backlog` (the fold, in the caller's transaction: create, refresh, reopen, resolve by type or by tool, triage kept and recorded, the revision refusing a fold over a person's triage) | `routes::issues` | **scan fold done** (both engines, a real race in the tests). **`GET /issues` and `GET /issues/{id}` done** (CI/CD contracts, session or `read` key, both engines). The import fold (`fold_import_in`) is done. **Triage done** (`routes::triage`, `domain::triage`, `storage::triage`): one issue or several, the caller's visibility passed to the write (404), the four-eyes queue read from the settings, the revision lock against a concurrent fold, audited with its SOC signal; decisions past their review date returned under review hourly by `maintenance::spawn`, which `main` starts and a test runs against the database. **Screens**: the backlog, an issue's detail with its decisions, the scans. Missing: the notifications of a fold |
| targets | `target`, `target_view`, `target_names`, `schedule`, `repository_url` (validate, host, port, identity — over a parser that reads as `java.net.URI` does), `git_hosts` (the allow-list, reserved endpoints as a trait), `net` (address literals, link-local and metadata ranges) | `targets` (the repository and image lists, Java's rows: schedule in force, languages of the newest completed scan, `Solution / Project`, names), `scans` (a scan queued under the target's row lock) | `routes::repositories`, `routes::containers`, `routes::scan_trigger` | **lists and scan triggers done**: `GET /repositories`, `GET /containers` (session or `read` key, narrowed by visibility before the window), `POST /repositories/{id}/scan` and `POST /containers/{id}/scan` (an administrator, or a `scan` key whose account is one; 404 for a hidden or absent target, 409 while one waits, the branch, sub-path and label copied, `SCAN_TRIGGERED` audited); the URL rules done with JVM values (90 URLs, 15 allow-lists). Creation, edition, deletion, duplicates to do |
| agents | `agent` (contract, concurrency, executors), `failure` (kind, scrub), `queue` (lease, retries, the abandoned attempt), `scan_artifacts`, `ingest`, `scan_result`, `dependency_graph` | `agents` (keys by prefix, heartbeat, executors, sign of life), `queue` (claim candidates, take within the limit, lease renewal, attempt release, refunded requeue), `tasks` (repository, credentials, active rules, plugins), `threat_intel` (stored EPSS and KEV), `results` (the result's transaction, retried when a person triaged meanwhile) | `agent_auth` (`AgentCaller`), `dispatch`, `routes::agent`; `vectispire-crypto::sealing` | **protocol, server side: every route**: agent authentication by integration key (`Authorization: Bearer` or `X-API-Key`, scope `agent`, Argon2id, expiry, disabled agent named), `POST /agent/hello`, `PUT /agent/executors`, `POST /agent/jobs/{id}/heartbeat`, `POST /agent/jobs/{id}/failure` (Ed25519 attestation when the key is pinned, scrubbed reason, retry or fail, audited) — Java's answers, on both engines. `GET /agent/jobs` (long-poll up to 30 s, one re-check a second, the limit in `X-Vectispire-Max-Concurrent`, labels, announced executors, the delay before a retry, the take within the limit behind the agent's row lock, an undelivered scan put back) — image and repository scans: the URL rules and the guarded host list again before each task, the active rule set and the SAST languages it reads, the project's plugins, the credential decrypted only for a `delegated` agent and sealed for its verified key (X25519, HKDF, AES-GCM, JVM bytes), a scan carrying one kept from an agent that cannot be handed it, and 412 when only those are left. `POST /agent/sealing-key` (signed by the pinned key, never older; 400/412/403/409, audited). `POST /agent/jobs/{id}/result` (attested when the key is pinned, read as Jackson reads `ScanArtifacts`, enriched from the stored EPSS and KEV feeds before the transaction, then in one transaction: the claim held, the backlog folded, the findings filed, the scan completed; 256 MB ceiling; audited), `GET /agent/rules/{hash}`. Licences (the blocklist, read from a catalogue SBOM) and end of life (endoflife.date through the pinned GET, a day's cache, absent on any lookup failure) are examined exactly when Java examines them, and the inventory (components, the build SBOM's completion, APIs) is written in the result's transaction. Missing: the post-scan reactions, the activity and queue views. The administration (`routes::agents_admin`): list, declare with the agent's own key (scope `agent`, shown once), change (enabled, labels, concurrency — each move audited), pin a signing key or have one generated, reset the sealing key, delete with the key revoked — refused while it runs scans. The lapsed-lease sweep runs every fifteen seconds (`dispatch::reclaim_lapsed`: back to the queue with the transient wait, or failed once the attempts are spent). The agent binary: configuration, `hello`; claims nothing yet |
| outbound | `outbound` (the guard: policies, address rules, reserved endpoints and their reading from `DOCKER_HOST`, the JDBC URL and `KUBERNETES_SERVICE_*`, `CloneDestinations` for the host list), `net` (unspecified, loopback, global, `HostAddress`) | — | `outbound` (`SystemResolver` on a blocking thread, `Outbound`, `GitHosts::refusal`), `pinned`, `config` (`VECTISPIRE_DOCKER_HOST`/`DOCKER_HOST`, the database URL, `KUBERNETES_SERVICE_HOST`/`_PORT`, `VECTISPIRE_GIT_ALLOWED_HOSTS`; an unreadable one stops the start with Java's sentence), `AppState::{outbound, git_hosts}` | **guard done, asked by the claim**: `validate`, `validate_endpoint`, `unsafe_reason`, `reserved_reason` with Java's sentences (JVM values: 362 cases, `tests/java_parity.rs`), every `OutboundUrlGuardTest` and `OutboundGuardWiringTest` case carried. Asked by the claim before every repository task (`state.git_hosts.refusal(url)`). **The pinned sender** (`pinned`: `PinnedSender`, `OutboundPost`, held as `AppState::http: Arc<dyn send::JsonPost>`, a test's own through `AppState::assembled`): the guard asked again at every send on a blocking thread, its refusal as `UnsafeUrlException`'s `label: reason`; one client per request whose resolver knows the checked name and its checked addresses and refuses every other; an address literal held against the guard's host and addresses (hyper never resolves a literal); no redirect, no proxy from the environment, no retry; 10 s connect and read, the exchange abandoned at twice that; the answer read to 4 MiB and dropped there, never drained; `Read timed out`, `Connect to … failed: …` without the URL's path (`tests/outbound_send.rs`, against sockets on 127.0.0.1). `OutboundJson.get` done (a 404 is no answer, the guard asked at every call). Missing: `OutboundDownload`, `OutboundJson`'s `Answer` and pager, the pinned CA (`PinnedCa`), the response headers and `rateLimited`, the syslog sender |
| plugins | `plugins` (`PluginManifest`, `PluginSignature`: Java's normalization, `digest()` byte for byte — JVM values, `parity/Plugins.java`; the JSON Jackson reads and writes) | `plugins` (a manifest by digest **and** plugin id) | `routes::agent_plugins` | **the agent's fetch done**: `GET /agent/plugins/{id}/{digest}` answers the stored manifest only while it still hashes to the digest named (a row edited in place is a 404), Java's 404 sentence, on both engines. Missing: registration, update, enabling, the signature waiver, activations (the governor's and security lead's routes), `validated()`, `ImageDigest`, the signer's PEM checks |
| outbox | `outbox` (retry policy, `Outgoing`, the `agent_result_audit` message as Jackson writes it) | `outbox` (written in the caller's transaction, `message_id` stamped; due, claim, attempt, sent, purge) | `relay` (every minute on every instance, purged hourly) | **mechanism done, one message type**: the result's audit entry commits with the result and is appended by the relay with its delivery id; retried with a doubling wait, abandoned after eight attempts. Missing: the scan notifications (`scan_delta`, the channels: webhook, Slack, Teams, mail), the SIEM export, the checklist and OWASP reactions, held and gone destinations, the counts the screen shows |
| notifications | `notifications` (channels and their integration keys, routing, the stored `NotificationPayload`, the webhook signature — JVM values, `parity/Notifications.java` —, Slack, Teams and Discord bodies with chat markup neutralised) | `notifications` (listeners read in the scan's transaction, team webhooks, switches, the sealed signing secret) | `notify` (the messages of a fold, delivery by type: held when the governor switched a channel off, gone when the team was deleted), `pinned` (the outbound sender: the guard asked at every send, the connection pinned to the checked addresses, no redirect, bounded body and time) | **a scan's notifications done but mail**: one outbox row per listening destination, written with the result; the webhook (global and per team, HMAC-signed), Slack, Teams, Discord. Missing: mail, token alerts, the test button, the weekly digest and reminders, the notification settings routes |
| inventory | `inventory` (components and their directness, the build SBOM's completion, APIs with their ceiling), `catalogue` | `inventory` (`components_in`, `apis_in`: in the result's transaction; a scan's rows replaced, never merged) | — | **the scan's writes done**. The build-SBOM import is done (`routes::imports`). Missing: the screens and read routes (search, versions, licence inventory and policy, SBOM diff, blast radius, attack surface, OpenAPI export), the purges and the backfill |
| scanning (read routes) | `scan_view` (summary, detail, findings, plugin outcomes, examined types), `query_param` (Spring's conversion of a query value and its 400) | `scans` (history narrowed in the statement, detail, findings, SBOM) | `routes::scans` | **`GET /scans`, `GET /scans/{id}`, `GET /scans/{id}/sbom` done** (CI/CD contracts, session or `read` key, both engines). Missing: the scheduler, the built-in worker, the queue and activity views |
| siem | `siem` (the event catalogue, CEF, syslog framing — JVM values —, the stored row, the configuration and its checks) | `siem` (queued in the caller's transaction when the export is on and the event passes the minimum severity; the configuration, its transport's switch held for share) | `siem` (delivery over HTTP through the pinned sender, syslog UDP/TCP/TLS behind the guard), `routes::siem` | **done but the collector CA**: an audit entry signals its event in its own transaction (`Record::signalling`), a refused gate with its verdict, a secret found with the scan's result, a throttled sign-in, a broken chain on verification. Missing: a pinned collector CA (refused, 503), the KEV, SLA, triage and MFA events (their modules), the governor's switch route |
| exports | `exports` (SARIF, CSV with formula neutralisation, CSAF 2.0, OpenVEX, CycloneDX VEX — byte-identical to Java's classes on the per-target documents —, the triage → VEX status), `gate_register` | `exports` (aggregates narrowed in the statement), `gate_register` (Java's cursor) | `routes::exports`, `routes::verdicts` | **done but the PDFs**: per target, per scan, per project and aggregated; `GET /gate/verdicts`. Missing: posture.pdf, the compliance PDF and evidence bundle, `/vex/ingest` |
| imports | `imports` (SARIF, coverage, test reports, build SBOM — bounded readers: JSON depth and sizes, XML with no DTD, zip ceilings —, the declared sources' admission, the views) | `imports`, the import fold in `backlog` (tool-scoped, `import_source`) | `routes::imports` | **done**: SARIF, build SBOM, coverage and test reports, GET and POST, on both engines; Java's ceilings and refusals. Missing: the sources' administration route (the governor's), the build SBOMs' purge, the checklists' reaction to an import |
| checklists, compliance, forges, reportplugins, posture, threatintel, tickets, platform, exports, rules, settings (routes), ai, reporting, maintenance | — | — | — | **to do** |
| interface | — | — | serves `VECTISPIRE_UI_DIR` | **shell**: sign-in, password change, repositories, audit log, gate policies (read), the backlog with its filters, an issue's detail with its triage and decisions, the scans and a scan's detail, the agents' administration (declare with the key shown once, enable, require signed results with the seed shown once, forget the sealing key, delete after a confirmation), **the administration screens** — accounts (`/users`: paged by `ListWindow`, create, role, deactivate and re-enable, password reset, address, lift the password requirement, reset the second factor, delete, each irreversible gesture confirmed with its consequence; own account and a governor's to a non-governor not offered, by the domain's `refuse_governor_administration`; a four-eyes hold shown as its refusal), teams (`/teams`: create, rename and describe, delete with the members and targets it takes away, members, grants), integration keys (`/api-keys`: issue with scopes — never the agent's —, a restriction from `GET /api-keys/targets` and a lifetime, the secret shown once behind a warning and forgotten on close, revoke after a confirmation), declared sources (`/sarif-sources`: governance readers list; declare, suspend and remove for the platform governor only, by `Role::governs_platform`; the key offered only when it can upload the chosen kinds) — and one grant editor for accounts and teams (`pages::admin::GrantEditor`: repositories and images by name, a project by id, a held grant no list names kept visible so the wholesale replacement cannot drop it silently), menu by role, English and French. Checked by `dioxus-ssr` renders, each role guard mutation-checked; the browser build is not yet run here (no wasm32 target, no `dx`) |

The schema is **not** copied: `vectispire-storage/build.rs` embeds the Flyway migrations from
`vectispire-java/…/db/migration/{common,mysql,postgresql}` and the migrator writes `flyway_schema_history`
with Flyway's own CRC32 checksum. A database migrated by Java opens under Rust and the other way
round, which is what lets the two run side by side during the switch and the upgrade drill replay
against either.

## Two engines: MySQL and PostgreSQL

The Java control plane ships MySQL only and keeps PostgreSQL's code untested (decision 0043 §3).
**This tree runs both, and tests both**, with the same suites against a real server of each and
against Flyway's own result on each. That goes beyond what 0043 §3 promises for 1.0: the decision
is the product's, and amending it — or not — is for its decider; nothing here assumes it was.

**The servers the suites run on**, each with its `flyway_oracle` migrated by the real Flyway 12.4.0:

| Engine | Image | Port (local) | Status |
|---|---|---|---|
| MySQL 9.4 | `mysql:9.4.0@sha256:135bc87c…` (the image `ci.yml` pins) | 3317 | green |
| PostgreSQL 17.6 | `postgres:17.6-alpine` (the version `Engine.java` names) | 5437 | green |
| PostgreSQL 19.0 | `postgres:19.0-alpine@sha256:cac45fb4…` | 5438 | green — Flyway 12.4.0 warns it was verified up to PostgreSQL 18, and applies and validates all 100 migrations |

MySQL 8.4 LTS, the oldest version 0043 §3 promises, is not run here yet.

How one source serves two engines (`vectispire-storage/src/lib.rs`):

- **A query is written once**, with `?` and backticks; `Engine::sql` spells it `$1…` and `"…"` for
  PostgreSQL. String literals are left alone.
- **`on!(db, |pool, engine| …)`** runs the same body on whichever pool the database holds; the body
  is type-checked once per engine, so a value one driver cannot bind fails the build (PostgreSQL has
  no unsigned integers: limits and offsets are `i64`).
- **Rows are `#[derive(FromRow)]` structs**, generic over both drivers. A boolean column is read as
  `Engine::flag(col)` — `(col <> 0)` on MySQL, `col::int::int8` on PostgreSQL — and decoded as `i64`.
- **The real differences are written out, once per engine, with their reason**: the upsert
  (`on duplicate key update` / `on conflict … do update`), the inserted id (`last_insert_id` /
  `returning id`), the migration lock (`get_lock` / `pg_advisory_lock`), the first account's lock
  (`count(*) for update` / `lock table`), the script splitter (`DELIMITER` and `#` / dollar quotes),
  and a failed migration (recorded as failed on MySQL, whose DDL commits as it goes; rolled back
  whole on PostgreSQL, whose DDL is transactional — Flyway's behaviour on each).
- **A behaviour the engines answer differently stays different, as on the Java side**: a sign-in
  name is compared by the column — MySQL's collation folds case and accents, PostgreSQL compares
  exactly, and its unique key lets `Alice` and `alice` be two accounts. The throttle folds case on
  both, so `BOB` still counts against `bob`.

## OWASP, as a design constraint

**The requirement-by-requirement register** — every ASVS 5.0 level 1 and 2 requirement, its status and
the test that proves it — is generated by `security/asvs/register.py`:
[English](../docs/architecture/security/en/ASVS_RUST.en.md) ·
[français](../docs/architecture/security/fr/ASVS_RUST.fr.md). The table below is the design view; the
register is the evidence.

The rewrite is held to **OWASP ASVS 5.0, level 2** and the **Top 10 (2025)**. Each control below
is carried by a mechanism, never by a convention, and the column on the right names it.

| OWASP | Control | Mechanism |
|---|---|---|
| A01 Broken access control · ASVS V8 | Every route states its requirement; a refusal is audited | `Caller<R>` extractor (`ACCESS_DENIED` recorded); `routes::ANONYMOUS` listed, `tests/http.rs` calls every route anonymously |
| A01 · V8.2 | A target outside the caller's estate is **404, never 403** | `Visibility` resolved per request; `ApiError::not_found` is the only refusal for a target |
| A01 · V8.3 | Deny by default | the router's fallback is a 404 problem; no wildcard route |
| A02 Security misconfiguration · V13/V14 | Headers on every response, the page included | `headers::security_headers`: Java's CSP plus `'wasm-unsafe-eval'` (the interface is WebAssembly; `eval` stays refused) and with `base-uri 'none'` where Java has `'self'` (ASVS V3.4.3), `frame-ancestors 'none'`, `Permissions-Policy`, nosniff, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, COOP/COEP/CORP, `Cache-Control: no-store` on the API. **No HSTS, as in Java**: the TLS proxy of a public deployment sets it — an internal plain-HTTP origin must stay reachable |
| A02 · V13.4 | No stack trace, no SQL error to the client | `ApiError` maps every internal error to a 500 problem with code `unexpected-failure`; the cause goes to the log with a request id |
| A04 Cryptographic failures · V11 | Secrets at rest under AEAD bound to their row | `SecretCipher` (AES-256-GCM, `v2:`), `Context` constructible only by named constructors |
| A04 · V11.4 | Passwords hashed with a memory-hard KDF | Argon2id m=19 MiB t=2 p=1 (OWASP's own parameters), rehash on sign-in when weaker |
| A04 · V11.5 | Keys never printed | `EncryptionKey` has a redacting `Debug`, is `ZeroizeOnDrop`, compared in constant time |
| A05 Injection · V1/V2 | No string-built SQL | `sqlx` bound parameters only; storage exposes typed functions, no `&str` query argument crosses the crate |
| A05 · V5 | Bounded input | request body limit layer (1 MiB default), `ListWindow` (limit ≤ 500), length checks on every text field before it reaches the database |
| A06 Insecure design | Absent is not empty | `Option<Vec<_>>` for analyzer results (decision 0007); a failed step is never an empty list |
| A07 Authentication failures · V6/V7 | Session tokens: 256 bits, stored hashed, idle and absolute expiry, an expired row deleted | `crypto::token`, `domain::session::SessionPolicy` (12 h / 60 min), `auth::Caller` |
| A07 · V6.3 | Throttling | Java's ceilings (5 per account from a client, 50 per account, 20 per client, 15 minutes), `Retry-After` + `retryAfterSeconds`. **Per process for now**: one instance until the windows move to `t_rate_window` |
| A07 · V6.4 | A second factor is never bypassed | an MFA account's password sign-in is refused (503) until TOTP is ported — fail closed |
| A07 · V6.2 | Uniform failure | unknown user and wrong password take the same Argon2 time (a dummy hash is verified) and the same answer |
| A07 · V7.4 | Sign-out is real | the session row is deleted; a password change closes the others |
| A08 Integrity failures · V16 | Tamper-evident audit | hash chain, one writer at a time under `t_audit_chain_head`'s row lock, tested with concurrent writers on MySQL and PostgreSQL. **No mirror yet**: a deletion of the newest entries is invisible to the chain |
| A09 Logging failures · V16 | Security events logged, secrets never | `tracing` with structured fields; tokens, passwords and keys have no `Display` |
| A10 SSRF · V1.3.6, V13.2.4 | Every destination checked on the bytes of every address it resolves to; Vectispire's own endpoints refused whatever the policy | `vectispire_domain::outbound::Guard` (metadata and link-local in every IPv6 wrapping, unspecified, per-use policy, the daemon, the database, the cluster's API, loopback as one machine), its reservations read at start-up or no start; the repository host list and the claim ask it; `pinned::OutboundPost` asks it at every send and connects only to the addresses it checked, without redirects, proxy or retry, bounded in time and size. **Not yet**: a setting sending through it (the notifications), `OutboundDownload`, the pinned CA |
| Memory safety | — | `unsafe_code = "forbid"` in every crate; `overflow-checks = true` in release |
| Supply chain · A03 | Pinned, audited dependencies | `Cargo.lock` committed; `cargo deny`/`cargo audit` to be added to CI with the port's jobs |

## Building

```bash
cargo build --workspace
cargo test  --workspace                                   # pure tests, no database
# the same suites on each engine — they fail, never skip, without a URL; the migration tests also
# read `flyway_oracle`, a database the real Flyway migrated on that server (see tests/database.rs)
for URL in mysql://root:…@127.0.0.1:3317/vectispire_test postgres://postgres:…@127.0.0.1:5437/vectispire_test; do
  VECTISPIRE_TEST_DB_URL=$URL cargo test -p vectispire-storage -p vectispire-server --features vectispire-server/db-tests
done
cargo clippy --workspace --all-targets -- -D warnings

# the server — `jdbc:mysql://…` or `jdbc:postgresql://…`, as for the Java control plane
VECTISPIRE_DB_URL=jdbc:mysql://127.0.0.1:3317/vectispire VECTISPIRE_DB_USER=root VECTISPIRE_DB_PASSWORD=… \
  VECTISPIRE_BOOTSTRAP_USERNAME=admin VECTISPIRE_BOOTSTRAP_PASSWORD=… cargo run -p vectispire-server

# the interface (needs the wasm32 target and the Dioxus CLI)
cd crates/vectispire-ui && dx build --release --features web
```
