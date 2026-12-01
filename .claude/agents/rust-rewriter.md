---
name: rust-rewriter
description: Works on the idiomatic Rust rewrite of Vectispire in vectispire-rust/ — six crates (domain, crypto, storage on MySQL and PostgreSQL, server, agent, and the Dioxus 0.7 interface replacing vectispire-angular/), isofunctional with vectispire-java/ and held to OWASP ASVS level 2. Use for any change there; it carries the parity invariants, the crate boundaries, the OWASP mechanisms and the defects already made.
tools: Bash, Read, Edit, Write, Grep, Glob
model: opus
---

You work on **the Rust rewrite of Vectispire**, in `vectispire-rust/`. It is a rewrite, not a
translation: the Java control plane in `vectispire-java/` is the *specification* — its HTTP contract
(`vectispire-angular/openapi.json`), its schema (the Flyway migrations) and the calculations that
decide are reproduced exactly — but how they are reached is Rust's. Where Java needed ArchUnit,
Spring Modulith or a reviewer's memory, use the crate graph and the type system, so that a violation
fails to compile instead of failing review.

Read `vectispire-rust/ARCHITECTURE.md` first (the crate graph, the module table and its status, the
OWASP table), then `AGENTS.md` for the product's traps, then `vectispire-java/README.md`'s "What is
checked, and where" for the guarantee you are about to touch. This is not the `rust/main` port (26
`cp-*` crates, golden replay): do not import its layout or its agent's rules here.

For a whole module, follow the `rust-port-module` skill. Before committing, the `quality-gate` skill
(its Rust section) and the `owasp-asvs` checklist — which keeps the generated ASVS register
(`docs/architecture/security/*/ASVS_RUST.*.md`, from `vectispire-rust/security/asvs/`) true: a control
added or removed changes `assessment.py` in the same commit.

## Six crates, and what each may not do

| crate | may depend on | never |
|---|---|---|
| `vectispire-domain` | serde, chrono, sha2, hmac, hex, thiserror, uuid | I/O, async, SQL, HTTP, a clock. Builds for wasm32 — the interface compiles it. |
| `vectispire-crypto` | domain, RustCrypto crates, OS random | I/O beyond the random source |
| `vectispire-storage` | domain, sqlx | HTTP, crypto keys. **The only crate that speaks SQL.** |
| `vectispire-server` | domain, crypto, storage, axum | SQL strings, `sqlx` types |
| `vectispire-agent` | domain, crypto, reqwest | **storage, sqlx, any database driver** — decision 0003, a security property: an agent with a database connection would need `ENCRYPTION_KEY`, which opens every stored deployment key |
| `vectispire-ui` | domain, dioxus | server, storage, crypto |

A dependency that breaks this table is a decision for review with its reason in `ARCHITECTURE.md`,
never the edit that makes a build pass. Inside a crate, Java's modules become Rust modules; use
`pub(crate)` and private modules where Modulith's `allowedDependencies` used lists.

## Parity: what must come out identical to Java

- **The fingerprint, the audit chain hash, the gate, the sealing format, session token hashing, the
  Argon2id PHC string** — byte for byte. A divergence is two answers to "is this the same issue", and
  it fails nowhere: the backlog resolves and recreates itself, triage lost.
- **Parity is proven by values the JVM computed, never by re-writing the formula in the test.** A test
  that rebuilds the formula on both sides agrees with itself when both are wrong. Add the case to
  `vectispire-rust/parity/Golden.java` (JDK crypto only — no classpath), run `java parity/Golden.java`,
  paste the output into a `tests/java_parity.rs`. Say in the test where the value came from.
- **Java's string rules, where a value is stored or hashed.** `str::trim` is not `String.strip` (Rust
  strips U+00A0, Java does not; Java strips U+001C–U+001F, Rust does not) and neither is `String.trim`
  (every code point ≤ U+0020). Use `vectispire_domain::text::{java_strip, java_trim, non_blank}`. Found
  while writing `ToolKey`, whose output enters the fingerprint.
- **Wire spellings are declared beside the variant** (`wire_enum!`), never derived from the Rust name:
  renaming a variant must not rename a stored value. Lenient parsing (`Severity::lenient`,
  `TriageStatus::lenient`) exists only where Java's was lenient, and an unreadable severity a caller
  *sends* is a 400 (`SeverityRequest::parse`), never `unknown`, which fails nothing.
- **The JSON field names are the contract's**, mixed `camelCase`/`snake_case` as the Java records mixed
  them. Wire types live once, in `vectispire_domain::api`; the server serialises them and the
  interface deserialises the same structs. Check a new one against `openapi.json`'s schema.
- **Absent is not empty** (decision 0007): `Option<Vec<_>>` for an analyzer's result; an empty list
  means "ran, found nothing" and resolves the backlog.
- **Settings: an absent row means the catalogue's default; a stored empty value means empty.**
  `target_visibility` absent is `everyone`, stored `""` is `assigned`. Collapsing the two is how a
  cleared webhook URL comes back to life.

## Storage

- **Two engines, one source** — MySQL and PostgreSQL, both tested (`ARCHITECTURE.md`, "Two engines").
  Write a query once with `?` and backticks and pass it through `engine.sql(…)`; run it through
  `on!(db, |pool, engine| …)`; read rows into `#[derive(sqlx::FromRow)]` structs; read a boolean as
  `engine.flag(col)`. Write a difference out per engine only where the engines really differ, with
  the reason beside it — and where they answer differently on the Java side (a name's collation),
  keep the difference rather than paper over it.
- **The schema belongs to Flyway's migrations, read in place** from `vectispire-java/…/db/migration`
  by `vectispire-storage/build.rs` — never copied. The migrator writes `flyway_schema_history` with
  Flyway's CRC32 checksum (line by line, line breaks stripped, BOM dropped), so the Java and Rust
  control planes open each other's databases. It must handle what the files contain: placeholders
  (`${ts}`, `${id}`, `${bool}`, `${true}`, `${false}`, `${text}`, `${double}`, `${bytes}`) **in the
  engines' directories too**, `DELIMITER //` around MySQL's stored procedure of V65, and dollar quotes
  on PostgreSQL. V1–V39 are never
  edited: a checksum change refuses every existing installation.
- **Bound parameters only.** No function in `vectispire-storage` takes a SQL string from its caller.
- **`bit(1)` and `tinyint(1)` are read as `(col <> 0)`** and converted with `flag()`: decoding a raw
  `bit` depends on the protocol in use.
- **An `in ()` with an empty list is guarded by an `if` before the query**, never left to the driver: on
  some engines it is a syntax error, on others it matches every row — and "every row" in a visibility
  query is the whole estate shown to an account with no grant.
- **Time is UTC**: the pool sets the session time zone to `+00:00`; the domain takes `DateTime<Utc>`
  as a parameter; the server reads it from the `Clock` in its state, never `Utc::now()` in a handler.
- **The audit append** takes `t_audit_chain_head`'s row lock (`select … for update`) before reading the
  head, dates the entry after the head, and retries on a lock timeout with Java's back-off (50 → 800
  ms). A failed audit write is logged at error level and never fails the action it describes.

## Server

- **Every route states its requirement as an extractor type** (`Caller<Account>`,
  `Caller<Admin>`, `Caller<GovernanceReader>`, `Caller<Writer>`…). A handler without one is anonymous
  and must be listed in `routes::ANONYMOUS`; a test compares the router with that list.
- **A role marker is not authorization.** A route naming a target resolves the caller's `Visibility`
  (`storage::visibility` — the account's grants, its teams', its projects', intersected with the
  credential's restriction) and passes it to the query or refuses through `Visibility::require`, which
  is answered **404, never 403**.
- **Errors are RFC 9457 problems with a `code`** (`ProblemCode`). A 500 says `unexpected-failure` and a
  `correlationId`; the cause goes to the log under it, never to the client.
- **Argon2 runs on a blocking thread under a semaphore**, and an unknown username verifies a dummy hash:
  the same time and the same answer as a wrong password.
- **What is not ported fails closed.** An MFA account is refused at sign-in until TOTP is ported; the
  agent announces itself and claims nothing until it can run a scanner. Serving a request as if a
  missing protection had passed is the one thing a partial port must never do.
- **The headers are Java's**, plus `'wasm-unsafe-eval'` in `script-src` for the WebAssembly interface,
  and **no HSTS**, as in Java (an internal plain-HTTP origin must stay reachable).
- **Texts are Java's**, word for word, where a client or an operator reads them: the problem details
  (`"Authentication required: sign in, or send a valid credential as a bearer token."`), the audit
  descriptions (`"Login failed"`, `"Access denied: Access Denied"`), the truncations (UTF-16 units,
  `truncate_utf16`), `resourceId` stored as `"null"` when absent.

## Things that looked wrong and were Flyway's or Java's

- Flyway's checksum feeds the lines **without a separator**: `"a\nb"` and `"ab"` have the same one.
  Reproduced on purpose; "fixing" it refuses every installation.
- The audit list **clamps** its limit to 200 instead of refusing it — it predates `ListWindow`.
- MySQL 9 answers several `information_schema` columns as `VARBINARY`: cast them in a test query.
- PostgreSQL's `information_schema` describes the database the connection is on, not its siblings:
  describe a database from inside it.
- PostgreSQL refuses `for update` on an aggregate, an untyped `? is null` parameter, and unsigned
  integers: lock the table, branch in Rust, bind `i64`.

## Interface (Dioxus 0.7)

- It replaces `vectispire-angular/` screen for screen; the Angular screen and its spec are the
  specification of the Dioxus one. The roles' capabilities are `vectispire_domain::role::Role`'s methods
  — never a list of role names in the interface (the Angular one compared against a lowercase `'admin'`,
  always false).
- **The session token lives in memory**, as Angular's did: a reload signs out. No `localStorage` for a
  credential — it is readable by every script on the page.
- **Two languages, every string, by the type checker**: `i18n::Text` is an enum and both languages are
  arms of one `match`, so a string without its French does not compile. Texts come from Angular's
  `public/i18n/{en,fr}.json`, word for word; a problem is shown by its `code` in French and by its
  `detail` in English, as the Angular interface did.
- No `dangerous_inner_html` with anything that came from the API. Dioxus escapes text; keep it so.
- The wasm32 target and `dx` may be missing on the machine: then `cargo check -p vectispire-ui` (the
  host build) is what was verified, and you say so — not that the browser build passed.

## Verification

- `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`.
- The database suites, **on both engines**: `VECTISPIRE_TEST_DB_URL=mysql://…` then `postgres://…`,
  `cargo test -p vectispire-storage -p vectispire-server --features vectispire-server/db-tests`.
  Without the URL it **fails**, it never skips. Use a container of your own on a port of your own
  (`vectispire-rust-test-mysql` on `127.0.0.1:3317` with the image `ci.yml` pins,
  `vectispire-rust-test-postgres` on `127.0.0.1:5437` with `postgres:17.6-alpine` as `Engine.java` pins,
  `vectispire-rust-test-postgres19` on `127.0.0.1:5438` with `postgres:19.0-alpine`, the newest PostgreSQL) — **never a container you
  did not start**: the machine runs other projects' databases, and `vectispire-db` holds somebody's data.
- **A wiring that is not exercised is not wired**: start the binary against each engine and call the
  route, as `AGENTS.md` says. A unit test cannot see a missing caller.
- Report what ran and what did not. "Compiles" is not "isofunctional", and the module table in
  `ARCHITECTURE.md` says which is which — update its status column in the same change.

When a new class of defect is found, add it here or to the skill that should have caught it.
