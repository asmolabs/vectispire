---
name: rust-implement-module
description: Implementing one module of Vectispire (or one screen) in the Rust implementation, vectispire-rust/ — reading what the Java module does and its tests, sorting its routes into external contracts (agent, CI/CD, inbound integrations, stored data — kept identical) and screen routes (redesigned for Rust and the Dioxus interface), writing idiomatic Rust in the fourteen crates (domain types parsed at the edge, From conversions, typed errors), storage on MySQL and PostgreSQL, the route with its Caller<R> and visibility, the screen in two languages, parity proven by the JVM where a contract asks, the OWASP checklist, and the status in ARCHITECTURE.md. Use when asked to implement, port or rewrite a module, a set of routes or a screen in vectispire-rust/.
---

# Implementing a module in Rust

A module is done when its external contracts answer what Java answers on the same database, its
screen lets a person do what the Angular one did, and its Rust reads as Rust — not when it compiles.
The `rust-rewriter` agent carries the rules; this is the sequence.

## 1. Read what the module does

- `vectispire-rust/ARCHITECTURE.md`: the module's row, the contracts, the differences already recorded.
- The Java module, `vectispire-java/vectispire-core/src/main/java/com/asmolabs/vectispire/core/<module>/`,
  **and its tests** — the tests are the behaviour, case by case. Read them for *what* happens (who may,
  what is refused, what is stored, what is audited), not for *how* the classes are cut.
- The module's lines in `vectispire-java/README.md`'s "What is checked, and where": each is a guarantee
  to carry, with the test that will prove it here.
- Its tables: `grep -h "create table t_<name>\|alter table t_<name>" vectispire-rust/crates/vectispire-storage/java-flyway/*/*.sql`.

## 2. Sort its routes

For each route, look it up in `vectispire-rust/contracts/external-routes.txt`:

- **Listed (agent, CI/CD, inbound)** — an external contract. Its path, method, parameters, field names,
  `null`s, statuses, problem codes and texts are Java's, quirks included. Check the schema in
  `vectispire-angular/openapi.json` and write the HTTP test against Java's answer.
- **Not listed** — the screen's own. Design it with the screen: `camelCase` JSON, `ListWindow` paging,
  the domain's messages, a Java quirk corrected. Write each difference in `ARCHITECTURE.md`'s
  "Differences with Java", one line with its reason.
- **Data** is always a contract: what is stored or hashed is what Java stores or hashes.

A route Java opens to an API key that is missing from the list is a missing contract: add it (the
`contracts` test checks it against `openapi.json`).

## 3. Design it in Rust

| what | where |
|---|---|
| a spelling every crate shares — a `wire_enum!` helper, Java's string rules, the instant, a digest, `Secret`, Jackson's writer, an id newtype, a signing or sealing word | `vectispire-kernel` (light: serde, time, the hashes — `tests/light.rs`); never a rule of the product |
| the rule (a calculation, a state machine, a vocabulary), the input types, the wire types and their `From` conversions | the wire types in `vectispire-contracts::<module>` (what the interface builds; kernel only), the rule in the domain area that holds `<module>` (`vectispire-domain-platform`, `-findings`, `-assessment`, `-delivery`; `vectispire_domain::<module>` names it from every other crate) — the module below what reads it: a type two modules need goes into a leaf, an aggregate into a module above both; the top-level modules stay a DAG (`tests/module_graph.rs`) |
| a key, a cipher, a context, a signature | `vectispire-crypto` (a new AEAD place is a new `Context` constructor) |
| every query | `vectispire-storage::<module>`, typed functions taking domain types, bound parameters |
| the route, its requirement, its visibility | `vectispire-server::routes::<module>` — a short chain of `?` |
| how a scan runs — an executor, a scanner, the clone, its output read | `vectispire-scanning` (the agent and the built-in worker share it; never storage) |
| what the agent claims or reports | `vectispire-agent`, through the protocol only |
| the screen | `vectispire-ui::pages::<screen>`, its strings in both languages |

- **Parse, don't validate**: a request body becomes a domain value through `TryFrom` with a `thiserror`
  error (`VerdictQuery`, `GatePolicy: TryFrom<&PolicyRequest>`, `Username`, `NewPassword`); the server
  maps the error to a 400 with `impl From<…> for ApiError`.
- A state Java checked at run time with an `if` is often a type here: an enum, a newtype, a requirement
  as a type parameter.
- Views are `From` conversions in the domain; handlers hold no field-by-field mapping.
- Time is `Instant`/`Duration`, ids are newtypes, vocabularies are `wire_enum!`s.

## 4. Parity, from the JVM — where a contract asks for it

For every calculation whose output is stored, hashed, signed, or written in an external answer:

1. add the case to a driver in `vectispire-rust/parity/` (`Golden.java`, or the one of its area; JDK only, no
   classpath: copy the few lines of the Java method you need), with edge inputs — Unicode, empty versus absent,
   a value on the second. The driver **writes** the case through `parity/Jsonl.java` into the crate's
   `tests/golden/<name>.jsonl`: one case per line, a stable readable `id`, every input and every expected
   output a **named** field (`out.add("seeded-007", "posture", …, "documentSha256", …)`), a document the JVM
   wrote embedded with `Jsonl.raw` so the test compares it byte for byte;
2. `java vectispire-rust/parity/<Driver>.java` — it rewrites its files; `git diff` shows what moved;
3. the test reads the file with `include_str!` into a `#[derive(Deserialize)] #[serde(deny_unknown_fields)]`
   struct and runs every case through `golden::run` (`tests/golden/mod.rs`), recording each comparison in
   `Diffs`, and pins the number of cases. A divergence fails once, naming each case by its `id` with the field
   and both values.

**Never paste a value into a test, and never edit a `.jsonl` by hand**: a value typed in is a value nobody can
regenerate, and a tuple `(bool, i64, u64, bool, &[Row])` explained by a comment is a value nobody can review.
Never derive the expected value from the Rust formula, nor from your reading of the Java one. **Run the
generator in an English locale** (`java -Duser.language=en -Duser.country=US …`) and say so: `String.format`,
`%.1f` and friends write the JVM's default locale — a French machine prints `2,3` where the control plane's
image, which sets no locale, writes `2.3`. And compare as JSON values, not bytes, whatever Java built with
`Map.of`/`Map.copyOf`: their iteration order is salted per JVM run.

## 5. Storage

- The table exists already (Flyway owns it). Read it with explicit column lists into `FromRow`
  structs, a boolean through `engine.flag`, an integer expression through `engine.as_bigint`, and an
  `if` in front of every `in (…)` built from a list.
- A write that Java made conditional stays conditional, and a lost race is answered as Java answers it.
- Write each query once for both engines and a difference per engine only where the SQL really differs.
- **A migration that rewrites rows of a table Java had adds its row to the Java fixture**
  (`server/tests/switch/mod.rs`, `java_installation`) and its assertion to `assert_rewritten`. The
  conversion applies every Rust migration to copied Java rows; one tried only on rows Rust wrote has
  never met what Java left — V14's contacts went to the wrong template that way, and V9 exists because a
  `High` Java stored as typed was met in production data first. Compare bytes (`md5`), not values:
  MySQL's collation calls `High` equal to `high`.
- **A migration rewrites both engines' catalogue files and passes `engine_parity`.** After it,
  `VECTISPIRE_WRITE_CATALOGUE=1 scripts/test-databases.sh mysql -p vectispire-storage --test database
  the_catalogue_is`, the same on `postgres17`, then `cargo test -p vectispire-storage --test
  engine_parity`. A difference it names is fixed in the migration; it enters
  `catalogue/admitted-differences.txt` only with its reason and what the storage does about it —
  never to turn the test green. A new column type is taught to the test (`kind`), not waved through.
- Test in `tests/database.rs` (`--features db-tests`) on **MySQL 9.4 and 8.4, PostgreSQL 17.6 and 19.0**: the
  query's answer on real rows, the race where Java has a concurrency test, the 70 000-identifier case
  where Java has one.

## 6. The route

- Its requirement as an extractor (`Caller<…>`), or listed in `ANONYMOUS` with its reason.
- A target in the path or the body: `visibility.require(target)?` — 404. A list: narrowed by the
  visibility **before** paging.
- Input through `Body<T>` and `Params<T>`; bound every text before the database.
- Every effect Java audited is audited with the same `AuditOperation` — the audit log is data.
- An HTTP test per refusal (401, 403 by role, 404 by visibility, 400 by input) and per success shape;
  on an external route, the shape is Java's.

## 7. The screen

- What a person can do on the Angular screen, they can do here — designed for Dioxus, not copied.
- Role-dependent actions through `Role`'s methods. Strings in English **and** French (`i18n::Text`).
- A pure component tested with `dioxus-ssr`; nothing from the API through `dangerous_inner_html`.
- `cargo check -p vectispire-ui`; the browser build where the wasm32 target and `dx` exist — say which ran.
- Looked at in the browser at **1280 px and 375 px**, in both languages: no horizontal scroll of the page, no
  table scrolling inside its card, no name cut without its whole text on hover, a dash where nothing was
  computed, the tab title naming the heading. The `rust-rewriter` agent's interface rules say why (E-1 to
  E-12).

## 8. Close

- The `owasp-asvs` checklist, and `security/asvs/register.py --check`.
- The `quality-gate` skill's Rust section, `cargo deny check` included.
- `ARCHITECTURE.md`: the module's status, its differences with Java, any new mechanism.
- Start the binary and call the new routes once by hand.
- Mutation-check every test that pins a guard.
- Report: what is identical where a contract asks and proven, what is redesigned and why, what is left.
