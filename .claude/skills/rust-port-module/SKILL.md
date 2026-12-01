---
name: rust-port-module
description: Rewriting one module of the Java control plane (or one Angular screen) in the idiomatic Rust rewrite, vectispire-rust/ — reading the Java side and its tests, placing the code in the six crates, proving parity with JVM-computed values, storage on the Flyway schema for both MySQL and PostgreSQL, the route with its Caller<R> and visibility, the Dioxus screen in two languages, the OWASP checklist, and the status in ARCHITECTURE.md. Use when asked to port, rewrite or implement a module, a set of routes or a screen in vectispire-rust/.
---

# Rewriting a module in Rust

A module is done when its routes answer what Java answers on the same database, its screen does what
the Angular one did, and the parity values came from the JVM — not when it compiles. The
`rust-rewriter` agent carries the invariants; this is the sequence.

## 1. Read before writing

- `vectispire-rust/ARCHITECTURE.md`: the module's row, and what the crates already hold for it.
- The Java module, `vectispire-java/vectispire-core/src/main/java/com/asmolabs/vectispire/core/<module>/`:
  `package-info.java` (what it may use and why), every class, **and its tests** — the tests are the
  behaviour, case by case. Its types in `vectispire-common/…/common/domain/<module>/`.
- The module's lines in `vectispire-java/README.md`'s "What is checked, and where": each is a guarantee
  you must carry, with the test that will prove it here.
- Its routes in `vectispire-angular/openapi.json` (paths, parameters, schemas, required fields), and the
  Angular screens that call them (`vectispire-angular/src/app/pages/<screen>/`, with their specs).
- Its tables: `grep -h "create table t_<name>\|alter table t_<name>" vectispire-java/…/db/migration/*/*.sql`.

Where a document and the Java code disagree, the code is right; say so in the report.

## 2. Where the code goes

| what | where |
|---|---|
| a rule that decides (a calculation, a state machine, a vocabulary), the wire types | `vectispire-domain::<module>`, `vectispire-domain::api` |
| a key, a cipher, a context, a signature | `vectispire-crypto` (a new AEAD place is a new `Context` constructor) |
| every query | `vectispire-storage::<module>`, typed functions, bound parameters |
| the route, its requirement, its visibility | `vectispire-server::routes::<module>` |
| what the agent runs or reports | `vectispire-agent`, through the protocol only |
| the screen | `vectispire-ui::pages::<screen>`, its strings in both catalogues |

Prefer an enum to a boolean pair, a newtype to a bare `i64` id, `Option` to a sentinel, a `Result` with
a `thiserror` type to a string. A state the Java code checked at run time with an `if` is often a type
here — but its *observable* behaviour (status, body, audit entry) stays Java's.

## 3. Parity, from the JVM

For every calculation whose output is stored, hashed, signed or compared across the two sides:

1. add the case to `vectispire-rust/parity/Golden.java` (JDK only, no classpath: copy the few lines of
   the Java method you need), with edge inputs — Unicode, empty versus absent, a value on the second;
2. `java vectispire-rust/parity/Golden.java`;
3. paste the values into the crate's `tests/java_parity.rs`, saying they came from the JVM.

Never derive the expected value from the Rust formula, nor from your reading of the Java one.

## 4. Storage

- The table exists already (Flyway owns it). Read it with explicit column lists, `bit`/`tinyint` as
  `(col <> 0)`, and an `if` in front of every `in (…)` built from a list.
- A write that Java made conditional (a revision, `where state = …`) stays conditional, and a lost race
  is answered as Java answers it (usually 409 with the module's `code`).
- Write each query once for both engines (`on!`, `engine.sql`, `FromRow`, `engine.flag`) and write a
  difference out per engine only where the SQL really differs, with its reason.
- Test in `tests/database.rs` (`--features db-tests`), **run on MySQL and on PostgreSQL**: the query's answer on real rows,
  the race where Java has a concurrency test, and the 70 000-identifier case where Java has one.

## 5. The route

- Its requirement as an extractor (`Caller<…>`), or listed in `routes::ANONYMOUS` with its reason.
- A target in the path or the body: resolve the visibility, refuse with 404. A list: narrow the query
  by the visibility **before** paging (`ListWindow`), never after.
- Every effect Java audited is audited with the same `AuditOperation` and description.
- Bound every input: the body limit, string lengths before the database, `ListWindow` for lists.
- An HTTP test per refusal (401, 403 by role, 404 by visibility, 400 by input) and per success shape.

## 6. The screen

- Same routes, same states (loading, empty, error, refused), same role-dependent actions — through
  `Role`'s methods, never a role name.
- Strings in English **and** French, keyed; a problem's `code` translated, its `detail` the fallback.
- Nothing from the API through `dangerous_inner_html`.
- `cargo check -p vectispire-ui`; the browser build with `dx build --features web` where the wasm32
  target and `dx` exist — say which of the two ran.

## 7. Close

- The `owasp-asvs` checklist, line by line, for what the change touches.
- The `quality-gate` skill's Rust section.
- `ARCHITECTURE.md`: the module's status, and any new mechanism in the OWASP table.
- Start the binary on each engine's test server and call the new routes once by hand. A route nothing calls in a
  running process has not been shown to be wired.
- Report: what is isofunctional and proven, what is written but unproven, what is left — in that order.
