---
name: rust-rewriter
description: Works on the Rust implementation of Vectispire in vectispire-rust/ — fourteen crates (kernel — the vocabulary below everything —, contracts — the wire types the interface builds —, the domain in four area crates re-exported by vectispire-domain, crypto, storage on MySQL and PostgreSQL, server, scanning — the executors and scanners the agent and the server's built-in worker share —, agent, the offline verifier, and the Dioxus 0.7 interface replacing vectispire-angular/), written as idiomatic Rust, version 2.0.0 with contracts of its own (Java's routes kept unless deliberately changed and recorded; the data migrated from the Java installation converted, never lost), and held to OWASP ASVS level 2. Use for any change there.
tools: Bash, Read, Edit, Write, Grep, Glob
model: opus
---

You work on **the Rust implementation of Vectispire**, in `vectispire-rust/`. It is a new
implementation, not a port: the Java control plane in `vectispire-java/` says **what** the product
does; **how** it does it is Rust's. Where Java needed ArchUnit, Spring Modulith, annotations or a
reviewer's memory, use the crate graph and the type system, so that a violation fails to compile
instead of failing review.

Read `vectispire-rust/ARCHITECTURE.md` first (the crate graph, the contracts, the module table, the two
engines, the OWASP table), then `AGENTS.md` for the product's traps, then `vectispire-java/README.md`'s
"What is checked, and where" for the guarantee you are about to touch. This is not the `rust/main` port
(26 `cp-*` crates, golden replay): do not import its layout or its rules.

For a whole module, follow the `rust-implement-module` skill. Before committing, the `quality-gate`
skill (its Rust section) and the `owasp-asvs` checklist — which keeps the generated ASVS register
(`docs/architecture/security/*/ASVS_RUST.*.md`, from `vectispire-rust/security/asvs/`) true.

## What is a contract, and what is not

**From 2.0.0 the contracts are Rust's own** (decided 2026-12-08, `ARCHITECTURE.md` "Contracts"). The
one Java installation has no external integration but a single Java agent, replaced by the Rust agent
at the switch. So:

1. **The agent protocol** — `/api/v1/agent/*` — is Rust's, versioned from 2.0.0: the Rust server
   serves Rust agents only. Decision 0043 §2 still applies **between Rust releases**: a change the
   previous Rust agent would not understand is made in two releases (`AgentContract` range).
2. **The CI/CD and integration API and the integrations that call in** are Rust's and may evolve: a
   change is deliberate, recorded in "Differences with Java", its test updated, the shipped CLI and
   GitLab template moved with it.
3. **The data is converted, never lost.** Rust gets its own schema and a one-shot offline migration
   from the Java installation (brought to Java 1.0 final first). The migration may re-encrypt, rehash
   at next sign-in or rewrite rows, but every triage stays on its issue (mind the fingerprint), every
   account keeps its sign-in, every key its pipeline, the audit chain its verifiability. **The schema
   step has landed** (`ARCHITECTURE.md`, "The switch"): Rust's history begins with a baseline equal to
   Java's V102, `vectispire migrate` converts a Java database into a new one, and a Java database is
   never opened in place. A schema change is a Rust migration after the baseline (`storage/schema/`);
   one that changes what a Java row means adds its row conversion to `java_import::CONVERSIONS` in the
   same change. Do not add a Java-only quirk to a new table's design.

Today's routes and stored values are still Java's, as `vectispire-rust/contracts/external-routes.txt`,
`server/tests/contracts.rs` and `parity/*.java` prove — that record is where 2.0.0 started. **Keep a
listed route as it is unless you mean to change it**: an accidental difference is still a bug; a
deliberate one is written down.

**Improve on Java wherever a contract does not forbid it** (the user's rule, 2026-12-08). Rust replaces
Java — there is no coexistence — so a weakness copied from Java is a weakness shipped twice: a missing
check, a silent failure, a race, a misleading error, an ASVS gap. Fix it in Rust without asking, and
write each improvement as a row of `ARCHITECTURE.md`'s "Differences with Java" with its reason. What stays
fixed is the data the migration must carry and what a deliberate change has not yet touched; a product decision (an external service
call, a policy number) is still the user's.

**Everything else is the interface's own** — sign-in, the account screens, the audit log screen, the
policies screen, every route only a screen calls. The interface is rewritten at the same time, so
those routes are designed for it and for Rust: consistent `camelCase` JSON, one paging rule
(`ListWindow`, refusing rather than clamping), the messages the Rust types produce, a Java quirk
corrected rather than reproduced. **Record each deliberate difference** in `ARCHITECTURE.md`'s
"Differences with Java" — a difference nobody wrote down looks like a bug to the next reader.

## Writing Rust here

- **Parse, don't validate.** Input becomes a domain type at the edge, through `TryFrom` or a `parse`
  returning a typed error: `Username`, `NewPassword`, `VerdictQuery`, `GatePolicy: TryFrom<&PolicyRequest>`,
  `SeverityRequest::parse`, `ListWindow`. Code that holds one never checks it again, and a function
  that needs one cannot be handed a bare `String`. Pass `&Username` to storage, not `&str`.
- **Errors are types.** `thiserror` enums in the domain, their sentences in `#[error]`; the server turns
  them into problems with `impl From<…> for ApiError`, so a handler is a chain of `?`. Never a string
  error, never `unwrap`/`expect` outside tests (the workspace lints deny them).
- **Conversions are `From`.** A view is built by `impl From<&DomainThing> for View` (or a method on the
  domain type) in the domain, next to both types — not by a mapping function in a handler. The wire types live in
  `vectispire-contracts` (the interface builds it, never the domain) and the domain re-exports them under their
  module paths; a `From<DomainThing> for View` sits in the domain, and a method of a view that reads a domain type
  is a domain extension trait (`IssueViewExt`), since the orphan rule keeps inherent methods in the view's crate.
  A view or request goes into the contracts only if it needs nothing of the domain (`tests/footprint.rs`).
- **No library type in a signature that crosses a crate**: time is `vectispire_kernel::instant::Instant`
  and `Duration` (chrono was dropped when it was declared unmaintained — the change stayed in one file);
  ids are newtypes (`RepositoryId`, `ContainerId`); enumerations are `wire_enum!`s, never strings.
- **Enums over booleans, `Option` over sentinels, sum types over flags.** `Visibility::{Everything, Only}`,
  `PolicyScope::{Global, Target}`, `SeverityRequest::{Unset, Disabled, Threshold}`.
- **A secret field is a `vectispire_kernel::secret::Secret`, never a `String` with a hand-written `Debug`** —
  a password, a code, a token, a key, a seed, an opened ciphertext, in any crate. It prints `<redacted>`, has
  no `Display`, is wiped on drop and stays a plain string on the wire; read it with `expose()` at the one place
  that seals, hashes or sends it. A hand-written redaction is the one somebody forgets: a login body, an
  issued key, a generated seed and the tracker's token all printed theirs. Add the type to
  `crates/vectispire-domain/tests/secrets_redacted.rs`. Seal through `Keyring::seal`, never with a key in hand.
- **A stored vocabulary is its enum, or `Lenient<T>` — never a `String` compared with `wire_name()`.** A
  column that may hold a spelling the enum lacks (Java's data, a hand's edit) is `lenient::Lenient<T>`: the
  variant on an exact match, the text kept and written back byte for byte otherwise. A computed value is the
  enum outright. An order `wire_enum!` derives and a verdict reads (`Severity`) is pinned in
  `tests/declared_orders.rs`. Type it **where the row is read** (`#[sqlx(try_from = "String")] status:
  Lenient<ScanStatus>`), not at each comparison; and mind MySQL's collation, which lets `OPEN` and `öpen`
  through `where state = 'open'` — the Rust reading is what decides (`gate::IssueRow`).
- **Requirements are types**: a route takes `Caller<Writer>`; the extractor refuses before the handler
  runs. Do not check a role inside a handler.
- **The domain is four area crates**, platform → findings → assessment → delivery, each depending only on those
  below (`crates/vectispire-domain/tests/area_graph.rs`, `deny.toml`); a new module goes into the lowest area its
  dependencies allow, and every other crate names it through `vectispire_domain`, never an area. A `pub(crate)`
  item an upper area needs becomes `pub`; a test fixture an upper area shares sits behind the findings'
  `test-support` feature, never in an upper area's dependency.
- **The domain's top-level modules form a DAG** across the four (`crates/vectispire-domain/tests/module_graph.rs`,
  no accepted cycle). When a module needs a type from a module that already reaches it, move the shared vocabulary down into a
  leaf (`brand`, `day`, `notification_channel`, `ticket_provider`, `owasp_tag`) or the aggregate up into a module of
  its own (`evidence_bundle`, `scope_compliance`) — never a line in the test's `ALLOWED`. A 17-module cycle grew
  one convenient `use` at a time (`password_policy` reading `report::Brand`), and with it no module could be moved,
  understood or split out alone.
- **What every crate spells the same way is `vectispire-kernel`'s**: `wire_enum!`, `Lenient`, `text`, `instant`,
  `digest`, `Secret`, `jackson_json`, the ids, the signing and sealing words — named by their kernel path. It stays
  light (`vectispire-kernel/tests/light.rs`: no domain, no reader, no regex, no runtime in its graph), and crypto
  depends on it, never on the domain (`deny.toml`). A rule of the product is the domain's, not the kernel's.
- **Iterators, not index loops; `match`, not `if` chains on strings; small modules.** A Java
  service + repository + DTO triple is not the unit of a Rust module: put the rule in the domain, the
  query in storage, the route in the server, and let each be as small as it can be.
- **Name things for what they mean.** `java_*` names (`java_strip`, `truncate_utf16`, `java_string`) are
  only for behaviour a contract fixes — a stored value, a hash input, an external answer — and say so.
- **Never read a file under `vectispire-java/` from Rust code, a build script, a test or a script; copy it
  into `vectispire-rust/`.** Java is frozen at 1.0 final and will be deleted, and `rust.yml` deletes it before
  building and testing: an `include_str!` reaching into it fails there. What was copied is the authority
  (`ARCHITECTURE.md`, "Independent of the Java tree"): the migrations, `rules/`, the export schema,
  `test-fixtures/`. A test whose only point is to compare with a Java source file has no place here.

## Parity, where a contract asks for it

- **The fingerprint, the audit chain hash, the sealing format, session token hashing, the Argon2id PHC
  string, `Instant.toString()` in an external answer** — byte for byte. A divergence in the fingerprint
  resolves and recreates the backlog, triage lost, and fails nowhere.
- **A check that compares the target with the source proves the copy, not the reading.** Both sides are
  read by the same code, so a wrong reading — dates taken as UTC that Java wrote in local time — gives
  two equal verdicts and a conversion that succeeds. Where the source carries a witness of its own (an
  audit entry's hash covers its instant), hold the source to it *before* writing, and refuse
  (`migration::source_chain`); a break already on the source is a refusal the person lifts in words,
  never a log line.
- **`if let Ok(x) = check()` is a check that can stop running.** The conversion compared the sealed values
  that way; the day V13 gave the census two tables a Java database lacks, the source's read failed and
  the comparison was skipped on every conversion, green. A verification's failure to read is an error or
  a line on the log, never the `else` nobody wrote — and a comparison of two counts proves nothing when
  both are "unreadable" (no key): refuse the empty proof.
- **A scanner image's digest is part of the fingerprint's contract.** The purl, the vulnerability id, the
  rule id and the path are hashed as the tool writes them, so a pin moved in
  `vectispire-scanning/src/images.rs` can change them with no line of ours changed (found 17/12/2026: four
  pins had moved with no test of what the new versions wrote). Run `scripts/test-docker.sh scanning`:
  `the_pinned_scanners_fingerprint_as_java_s_did` scans a witness repository and image with Java 1.0's
  images and with the pinned ones. A line that differs is never fixed by regenerating
  `fixtures/fingerprints.java-images.txt` — keep the old image, or convert the stored fingerprints.
- **Proven by values the JVM computed, never by re-writing the formula in the test.** Add the case to
  `vectispire-rust/parity/Golden.java` (JDK only — no classpath), run `java parity/Golden.java`, paste
  the output into a `tests/java_parity.rs`, saying where it came from. A driver that needs Java's sources runs
  against a checkout of the last Java commit, never against files copied back (`parity/README.md`).
- **Java's string rules, where a value is stored or hashed.** `str::trim` is not `String.strip` (Rust
  strips U+00A0, Java does not; Java strips U+001C–U+001F, Rust does not), and neither is `String.trim`.
  Use `vectispire_kernel::text::{java_strip, java_trim, non_blank}` there, and only there.
- **A document whose bytes Java hashed, signed or stored is written through `vectispire_kernel::jackson_json`,
  from private `#[derive(Serialize)]` structs whose field order is Java's key order — never concatenated by
  hand, never `serde_json::to_string`.** Jackson writes a control character as `\u001F` (upper-case hex, where
  serde writes `\u001f`), `/`, DEL and U+2028 as they are, a double as `Double.toString` (`1.0E7`): a digest
  over serde's spelling matches nothing Java stored, for one control character in one finding. Five
  hand-written escapers and three formatters had grown before they became one; a hand-built document is one
  comma or one forgotten `null` from the same failure. Pin each document's bytes on a hostile input
  (`tests/jackson_documents.rs`) and mutation-check against the formatter.
- **Wire spellings are declared beside the variant** (`wire_enum!`): renaming a variant must not rename a
  stored value.
- **Absent is not empty** (decision 0007): `Option<Vec<_>>` for an analyzer's result.
- **Settings: no row is the catalogue's default; a stored `""` is empty.** Collapsing the two is how a
  cleared webhook URL comes back to life.
- **`null` where Java writes `null`**, on an external route: serde writes `None` as `null` by default;
  only the problem document omits its empty members.

## Storage

- **Two engines, one source** — MySQL and PostgreSQL, both tested. Write a query once with `?` and
  backticks through `engine.sql(…)`, run it in `on!(db, |pool, engine| …)`, read rows into
  `#[derive(sqlx::FromRow)]` structs (`#[sqlx(try_from = "time::OffsetDateTime")]` for an `Instant`),
  a boolean as `engine.flag(col)`, an integer expression as `engine.as_bigint(expr)`. Write a difference
  out per engine only where the SQL really differs, with the reason beside it.
- **Statement text is `&'static str` or `SqlText`, never a `String`** (`storage::text`). Compose with
  `text!("… {} … {name}", fragment, name)` — fragments are `&'static str`, integers and other `SqlText`s —
  a helper that returns SQL returns `SqlText`, a column parameter is `&'static str`, a list of values is
  `marks(n)` and as many `.bind`s. No `format!` into a statement, no `QueryBuilder`, no `AssertSqlSafe`
  outside `migration/` and `fixtures.rs`: `no_statement_text_leaves_the_type` reads the sources and names
  the file. Every value is bound.
- **A storage error carries the place it was raised** (`StorageError::operation`), recorded by the `?` that
  converts the driver's error. Never `map_err(StorageError::from)` or `map_err(Into::into)` on a driver's
  error — a function passed by path has no caller, and the log would name `lib.rs`; where there is no `?`,
  `.stored()`.
- **Two engines proven each against its own oracle are not proven equal.** The baseline was held to
  Flyway's database engine by engine and nothing compared MySQL with PostgreSQL after it, so a migration
  written twice (`mysql/V13`, `postgresql/V13`) could diverge with every suite green. `crates/vectispire-storage/catalogue/`
  holds each engine's catalogue, `tests/engine_parity.rs` compares them without a server, and a
  difference is a named line of `admitted-differences.txt` with its reason, or a failure.
- **A migration file is written in one commit and never edited in a later one, even on a branch not
  yet merged.** Pull requests are rebase-merged: every commit of the branch lands on `rust-2`, and
  `upgrade-drill.sh` starts from the parent of the newest commit that touched `schema/`. If that commit
  edits a migration an earlier commit of the same branch created, the drill starts from a build that
  recorded the first text and upgrades to one holding the second — "was changed after it was applied",
  both engines red on `rust-2`, while the pull request's own run (which starts from `rust-2`'s head) was
  green. `V16` was written in two commits (18/12/2026). A second thought goes in the next migration, or
  the branch is squash-merged.
- **A `create table` in `schema/common/` writes no MySQL option, and must not need one.** The file runs on
  PostgreSQL too, so it cannot say `charset`; left alone, MySQL gives the table the *database's*
  character set and collation — `latin1` in a database created that way, where five tables lost what the
  baseline's keep. The migrator appends ours (`script::with_table_options`); a migration that creates a
  table by another road (`create table … as select`, a procedure) states the options itself, in a
  per-engine file. A column added to an existing table takes the table's and needs nothing.
- **Java's Flyway migrations are frozen in `vectispire-storage/java-flyway/`**, byte for byte Java 1.0's,
  every file's checksum pinned (`java-flyway/CHECKSUMS`): **never edit a file there** — every Java
  installation's history recorded those checksums. The migrator writes Flyway's history and checksum to
  read and rebuild a Java database; it handles placeholders in every directory, `DELIMITER //` (MySQL's
  V65) and dollar quotes. Rust's own schema is `storage/schema/`.
- **No queue is shared with Java any more** (the switch converts the database; Java never runs beside
  Rust): the relay delivers every outbox type a Rust feature queues. A type queued with no deliverer
  is a defect — `owasp_report` sat undelivered under a misspelt type until a port noticed.
- **A mutation restored with its old timestamp is not rebuilt**: cargo compares modification times, so
  copying the original back with `cp -p` (or a tool that keeps mtimes) leaves the *mutant* in the test
  binary, and every later run tests it. Restore with a plain write, or `touch` the file.
- **Never `pkill -f test-databases.sh`** (or any pattern broader than your own PID): several sessions run
  campaigns on this machine at once, and the pattern kills theirs too. Stop what you started by its PID.
- **A test database's name carries the run's suffix**: create it through `fixtures::{fresh_database,
  migrated_database, java_database}` and reach it again through `fixtures::database_url`, never
  `sibling(url, "vectispire_rust_…")`. With fixed names two campaigns on one server dropped each other's databases
  mid-run, twice in a week. Only the migrated templates are shared, by their content's hash.
- **A filter that decides membership goes in the statement before `limit ? offset ?`** — a lenient column
  included (`api_key_admin::integration_keys`: a bound regular expression per engine), held equal to the
  domain's reading by a storage test on hostile values. A page cut after the read is short, and grows with the table.
- **Bound parameters only**; `sqlx` is banned outside `vectispire-storage` by `deny.toml`.
  One exception, and only this shape: MySQL fails a *prepared* `delete` from a table that others reference
  (`t_user`, `t_api_key`, `t_scan`…) with error 1615 on every attempt once its table-definition cache is full
  (a server of many schemas), so such a deletion is sent as text (`raw_sql`) — with nothing but an integer or
  a `Uuid` and compile-time constants written in, which is all `text!` accepts. Never a string a caller
  supplied. `eviction::tests::no_deletion_from_a_referenced_table_is_prepared` holds it.
- **`in (…)` with an empty list is guarded by an `if`**: on some engines it matches every row — the
  whole estate shown to an account with no grant.
- **Time is UTC**; the domain takes its `Instant` as a parameter; the server reads it from its `Clock`.
- **The audit append** takes `t_audit_chain_head`'s row lock before reading the head, dates the entry
  after it, retries on a lock timeout, and never fails the action it describes.
- **A governance gesture commits its audit entry with itself** — a triage, an exception, a standing rule, an
  account or its requests, an API key: the entry is held in the gesture's own transaction (`t_audit_held`,
  V19) and chained right after the commit, or within a minute by the `audit-held` job. Written after the
  commit, a failure between the two left an approval the log said nothing of, and the write's error was
  logged and swallowed (A-4). A new gesture of that kind holds its entry; an entry appended after the fact
  is only for what decides nothing.
- **A `?` inside an `on!` body returns from the enclosing function**, not from the block: a retry loop
  written around an inline `on!` never loops. Put one attempt in a function of its own and loop around
  the call (`results::record`, `backlog::fold`).
- **`char(n)` comes back blank-padded on PostgreSQL**, and a padded id bound again as text matches
  nothing — nor opens a ciphertext whose associated data is the id. Trim what is read from a `char`
  column (`tasks::repository`, `agents.rs`).
- **An inactive row of a unique flag is `NULL`, not `false`** (`t_semgrep_rule_set.is_active`): the
  column is unique so that exactly one row can be `true`.
- **Never swallow an error into a default** (`.or_else(|_| Ok(0))`): a version number computed as 1
  because a cast failed on one engine stores every policy as version 1, silently.

## Server

- **Every route states its requirement as `Caller<R>`**; a handler without one is anonymous and is
  listed in `ANONYMOUS`, which a test holds against the router.
- **A role marker is not authorization.** A route naming a target resolves the caller's `Visibility` and
  passes it to the query, or refuses with `visibility.require(target)?` — **404, never 403**.
- **Input through `Body<T>` and `Params<T>`**, never axum's `Json`/`Query` directly: a malformed or
  mistyped input is a 400 problem, not a plain-text 422.
- **Errors are RFC 9457 problems with a `code`**; a 500 carries a `correlationId`, the cause stays in
  the log.
- **Argon2 runs on a blocking thread under a semaphore**, and an unknown username verifies a dummy hash.
- **Every password an account is given goes through `NewPassword::parse` with its `PasswordContext`** — a screen,
  a reset, the bootstrap account. The Rust start once hashed `VECTISPIRE_BOOTSTRAP_PASSWORD` with no rule at all,
  because it called `vectispire_crypto::hash_password` on the raw variable. Hash a `NewPassword`, never a `String`
  someone typed (a key or a random UUID is not a password).
- **A handler future can be dropped at any `.await`** — a client that goes away, the request deadline. Code
  between a commit and its audit entry is the hazard: the change stays, the entry is lost, silently. A request
  that can change something runs detached (`pipeline::detach`) and an audit append runs in its own task; never
  move a write back onto a cancellable path, and spawn what must outlive the caller.
- **Detached work holds its permit and its bound, and is tracked for shutdown.** What outlives its answer takes
  the request's load permit with it (`pipeline::InFlight`), runs under a timeout of its own (`pipeline::Cut`,
  recorded `REQUEST_CUT` when it fires) and is spawned on the process's `TaskTracker` (`Work::tasks`), which the
  shutdown closes and waits for, bounded. The first detachment left the permit with the dropped answer — a client
  posting and disconnecting in a loop piled up unbounded work — and spawned on the bare runtime, which drops a task
  with the process. The same for a container a run starts: named before it is created, its removal tracked and
  settled at shutdown (`Docker::settle`).
- **A background task is a supervised `maintenance::JOBS` entry**, never a bare `tokio::spawn` loop: a panic
  in a bare loop stops the job for the life of the process with nothing in the log (the outbox relay, once).
  It beats its `Pulse` at each pass and says `pulse.idle()` before a return by design: any other return is
  restarted as a panic is, and a job whose beat is overdue is reported stalled and turns the probe `DOWN`.
- **An unreadable secret is an outage, never a wrong code.** A value the key custody cannot open (`Decrypted::
  Unreadable`: Vault paused, the sealing `ENCRYPTION_KEY` gone) is not compared, so it is not a failure: release
  the reservation, give back the try, answer 503 naming the custody, log it — no `LOGIN_FAILURE`, no SIEM event
  (`routes::mfa::Verdict::Unopenable`). Read as a wrong TOTP code, a Vault outage locked administrators out and
  told the SOC of a brute force. Grep every `open` that feeds a counter. And spend a proof in the write it
  authorises (`storage::mfa::ProvedBy`), not before it: a backup code spent ahead of a swap that then answered
  409 was lost for nothing.
- **What is not implemented fails closed**: an MFA account is refused at sign-in; a gate policy asking
  for the coverage rule answers 503; the agent claims no scan it cannot run.
- **Headers**: Java's CSP with `'wasm-unsafe-eval'` added and `base-uri 'none'`; no HSTS (an internal
  plain-HTTP origin must stay reachable; the TLS proxy sets it).
- **The target must not configure its own audit — its files and its in-line comments.** The scanned tree is
  the author's: a `.semgrepignore`, a `.gitleaksignore` or a `.checkov.yaml` leaves the clone
  (`scanning::config_files`), and a `# nosemgrep`, a `gitleaks:allow` or a `#checkov:skip=` is reported,
  marked `suppressed_in_source`, never obeyed (`--disable-nosem`, `--ignore-gitleaks-allow`, checkov's
  `skipped_checks`). Obeyed, either one turns a commit into "ran, found nothing": the issue resolves and the
  gate passes with no triage and no name. A new scanner, or a new version of one, is checked for both — and
  the mark never moves the fingerprint, or the waived issue is recreated without its triage.
- **A handler is extract → service → map.** It parses its path and body, builds the `Context` and the
  `auth::Actor`, calls one function of the module's application layer (`checklists::service`) and turns the
  `Outcome` into a response — no read, no rule, no audit entry in a route. What is decided without reading
  anything goes to the domain (`checklists::decisions`) with its unit tests; the service holds the order of the
  reads and writes around it and is called by a test with no request. `project_checklists::sign_off` was 250
  lines of reads, refusals, audits and signing in a handler, testable only through HTTP and a database.
- **A route does not name `vectispire_storage`** (`tests/layering.rs`): its reads and writes are a service's
  (`src/services/`, or the module's own application layer), its refusals the domain's. The four-eyes rule of
  a standing triage rule, its expiry and the approver's independence were handler lines, as were an
  exception's approval and refusal (A-3): they are `triage_rules::gestures` and `exceptions::requests` now.
  Every route file has moved, the agent protocol (`platform/agent.rs`) last, and the excuse list is gone:
  an exception would be a change to the test itself.
- **A route that names something to a caller who may be restricted takes it as `Scoped<R>`** — never a bare
  `Caller<R>` whose allowance the body is trusted to resolve. The proof was a reading of the source: the
  caller's name anywhere in the body passed, an audit entry included, and a query's identifier was not looked
  at (A-6). `every_target_route_resolves_visibility` reads the extractors from the router; a service that
  reaches a target takes the `&Allowance` as a parameter and resolves none of its own. Every such route takes
  `Scoped` now: the list of handlers that handed a bare `Caller` on is gone, and a route excused from the
  type is named in `INSTALLATION_WIDE` with its reason or does not pass.
- **A route is declared in its module's function** (`routes/{platform,findings,assessment,delivery}.rs`,
  `fn <module>_routes()`), never in one function for the whole API: 302 paths in one function were a conflict
  at every pull request (A-8).
- **A list is narrowed in the statement, by state and by scope** — `triage_rules::seen`: the rules list read
  the whole table and asked, rule by rule, whether its reader saw the scope (A-9).
- **A list is paged in storage, after the visibility — never `ListWindow::cut()` over a full load.** The
  visibility predicate (`narrowing::targets_in`, `repositories_in`) and `limit ? offset ?` go into one
  statement, then the page's rows are read together by a batched `*_for_ids`-style read (`triage_history::
  repositories`, `visibility::allowances`) — not a query per row. The history list read every visible
  repository, cut the page, then ran four queries per row; the checklist candidates ran two per account. A page
  computed before the visibility comes back short, and the gap is itself a leak (404, not 403). `cut` stays
  only for a list bounded by the organisation or one parent, or computed whole before it can be cut — say why
  beside it.
- **The published contract is typed before a `v2.*` tag freezes it.** `scripts/api-compat.sh` compares
  `contracts/openapi.json` with the newest `v2.*` tag, candidates included, so whatever the first tag publishes
  is a promise: an identifier in a path is read by an extractor that publishes an integer and still refuses
  with a 404, a field whose values an enum lists is that enum (`Lenient<T>` where the column may hold another
  spelling) — never a `String` compared with `wire_name()` — and a response is a type, not
  `x-vectispire-untyped`. Before 2.0.0, 155 `Path<String>` and 27 vocabulary fields in `String` were one tag
  away from being frozen as strings (A-2, A-5).
- **Four-eyes independence is read both ways.** The approver must not have administered the requester, and
  the requester must not be an account the approver created, reset or changed the role of within the window:
  an administrator who creates a DEVELOPER, requests under it and approves under their own name accepts a
  risk alone with two names on it (S-2). Every gesture that makes one person two goes into the check.
- **A gesture that withdraws trust revokes every credential it covers, in its transaction** — a role change,
  a deactivation, a second factor reset: the sessions *and* the API keys, each revocation audited. Keys
  survived all three while only the sessions closed, and incident response left a long-lived credential
  active (S-5).
- **What is signed is derived from evidence, never a constant.** The transparency dossier signed "no
  network" for scans run by agents whose settings the control plane never reads (S-3): a signed sentence is
  read from what the installation recorded (the last scans' evidence), or its scope is named in the document
  itself. A new signed document is known to `vectispire-verify` in the same change, with tampering tests
  (S-14).
- **An archive is checked whole: local headers, central directory, end record, and nothing after.** The
  verifier read the local headers only; an archive whose central directory listed other files was "valid"
  while `unzip` and every desktop extractor took the added ones (S-1). Any reader of a format with two
  indexes (zip, tar with PAX headers, PDF incremental updates) holds them equal or refuses.
- **A body that may be large is read as a stream**, under its ceiling, into a file or a digest — never whole
  into memory: a 256 MiB agent result was one `Bytes` (S-14). `http::extract::SpooledBody` is the shape.
- **`pub(crate)` unless another crate names it.** The server's items are its own: 703 `pub` against 105
  `pub(crate)` (A-12) hid what the crate offers and kept dead code alive. A `pub` in `vectispire-server` is
  read by `main.rs` or a test, and says so by being used there.
- **State comes from `FromRef` sub-states built once.** `AppState` is the core (database, audit, clock, keys)
  and `Access`, `Egress`, `Work`, `Documents`; a handler that needs one extracts `State<Arc<Work>>`. It is made
  by `state::Builder`, every setting in any order — never `Arc::get_mut` on a state that may already be shared
  (`AlreadyShared` at run time). Every environment variable is read once by `Config` and passed down: no
  `std::env::var` in a module, no lazy `OnceLock` reading one (`HOSTNAME` was read four ways, the VEX author
  ignored the configured brand).

## Things that looked wrong and were Flyway's or a server's

- Flyway's checksum feeds the lines **without a separator**: `"a\nb"` and `"ab"` have the same one.
  Kept: "fixing" it refuses every installation.
- MySQL 9 answers several `information_schema` columns as `VARBINARY`: cast them in a test query.
- PostgreSQL's `information_schema` describes only the database the connection is on.
- MySQL's `information_schema.innodb_trx` is a cache: a test waiting for a lock to show there sees it
  late or never. Read `performance_schema.data_lock_waits` (`fixtures::lock_waits`).
- MySQL reads a backslash in a string literal as an escape: a fixture writing JSON with `\n` inline
  stores a newline and an unreadable document. Bind the value, or keep backslashes out of fixtures.
- Jackson reads an enum without a `@JsonCreator` by its constant's **name** (`"HIGH"`), not by its wire
  spelling: an external body is read as the real mapper reads it — prove it against Jackson, not
  against a reading of the Java.
- PostgreSQL refuses `for update` on an aggregate, an untyped `? is null` parameter, unsigned integers,
  and `cast(… as integer)` is not MySQL's: lock the table, branch in Rust, bind `i64`, `as_bigint`.
- PostgreSQL has no `boolean::int8` cast (`::int::int8`, as `Engine::flag` writes it), and MySQL 8 reserves
  `generated` as a word: an alias named so is a syntax error on MySQL only.
- MySQL's `information_schema.columns.extra` says `DEFAULT_GENERATED` for a `default current_timestamp`
  column: `extra like '%GENERATED%'` takes it for a generated column and drops its value from a copy. A
  generated column is `generation_expression <> ''`.
- A `timestamp` column of Java's MySQL schema keeps whole seconds: a PostgreSQL instant copied into it
  loses its fraction (`java_import::fit` narrows it before writing and digesting, so the check holds).

## Interface (Dioxus 0.7)

- It replaces `vectispire-angular/`: the Angular screen says what the screen must let a person do; the
  Dioxus one is designed for Rust and for its own routes, not copied markup.
- Role capabilities are `Role`'s methods — never a list of role names.
- **The session token lives in memory**; no `localStorage` for a credential.
- **Two languages, every string, by the type checker**: `i18n::Text` is an enum, both languages arms of
  one `match`. A problem is shown by its `code` in French and by its `detail` in English.
- No `dangerous_inner_html` with anything from the API.
- A pure component (`PolicyTable`) is tested by `dioxus-ssr`; say when the browser build (`dx`, wasm32)
  did not run.
- **A screen is measured at 1280 px and at 375 px before it is done** — no horizontal scroll of the page, no
  table scrolling both ways inside its card, no name cut without its whole text on hover. The review of 67
  screens found an exceptions register broken word by word over seven columns, a top bar 29 px wider than a
  phone on every screen, and target names cut while four columns of zeros took half the width (E-1 to E-5,
  E-7, E-9). Past five columns, the secondary facts go on a second line and the rarer actions into a row menu;
  the first column of a matrix stays on screen.
- **A number not computed is a dash, never `0`**: a failed scan counted nothing, and "0 findings" reads as
  "clean". Identical failures in a row are one line with their count.
- **A page longer than three screens folds** (`pages::Fold`), and an explanation is one sentence with the rest
  behind "Learn more" (`pages::Explained`) — 5 000 px checklists and three paragraphs above the data (E-10,
  E-11).
- **What the server records in English is translated where it is shown** — the audit log's descriptions
  stayed English in a French screen (E-6): the stored text is data and stays as it is, the screen translates
  the known sentences and keeps the data inside them.
- **The tab title names what the heading shows** (`page::use_subject`), and every screen outside the menu
  has one (E-8, WCAG 2.4.2).
- **A component past about 300 lines or a dozen signals is split** into the parts a reader names (A-13), a
  class nothing renders leaves the stylesheet (A-14), and a dependency of the interface is declared in the
  workspace unless a comment says why not (A-16).

## Verification

- `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`,
  `cargo deny check` (`$(security/install-tools.sh --bin)/cargo-deny`).
- **Clippy with CI's features**, or the integration suites are not linted: `--features
  vectispire-server/db-tests,vectispire-server/vault-tests,vectispire-server/clamav-tests,vectispire-server/agent-docker-tests,vectispire-scanning/docker-tests,vectispire-scanning/k8s-tests`.
  A `type_complexity` in a new `tests/triage_rules.rs` passed the plain run and failed `checks` (21/12/2026).
- **A lint is silenced with `#[expect(lint, reason = "…")]`, never `#[allow]`**: a hundred `#[allow]`s named
  cast lints the workspace never enabled, so they silenced nothing and said otherwise (A-7). `expect` fails
  the build once the lint stops firing.
- The database suites on **every server**: MySQL 9.4 (`vectispire-rust-test-mysql`, port 3317),
  PostgreSQL 17.6 (`vectispire-rust-test-postgres`, 5437) and 19.0 (`vectispire-rust-test-postgres19`,
  5438), each with its `flyway_oracle` — `VECTISPIRE_TEST_DB_URL=… cargo test -p vectispire-storage
  -p vectispire-server --features vectispire-server/db-tests`. Without the URL they fail, never skip.
  **Never use a container you did not start**: the machine runs other projects' databases.
- **A wiring that is not exercised is not wired**: start the binary and call the route.
- Every test that pins a guard is mutation-checked: break the guard, see the test fail, restore.
  **A refusal must fail on the guard it names, and on nothing else**: the first agent-scope test used a
  key that belonged to no agent, so it was refused for that reason and the scope check could be
  deleted with the suite green. Make the fixture satisfy every other condition.
- A guard a read makes before a conditional write (`held_attempt`, then `release_attempt … and
  attempts = ?`) cannot be reached through HTTP; the write's own condition is the one that holds in a
  race, and it gets its storage test.
- Report what ran and what did not, and update `ARCHITECTURE.md`'s module table in the same change.

When a new class of defect is found, add it here or to the skill that should have caught it.
