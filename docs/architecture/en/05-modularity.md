# 05 — Modularity and the 14-Crate Graph

Vectispire 2.0.0 does not verify module boundaries with runtime classpath scanners or ArchUnit
rules: **Cargo, `deny.toml`, Rust visibility, and build-graph tests enforce the architecture at
compile time and in `cargo test`**. A forbidden dependency fails to compile rather than failing
review.

## The 14-crate workspace DAG

```
vectispire-kernel       (leaf vocabulary, Secret, Instant, Lenient; allow-listed deps; wasm32)
   ▲           ▲
   │           └── vectispire-crypto (AEAD, Vault wire, Argon2id, Ed25519, X25519, P-256, RS256, RFC 3161)
   │
vectispire-contracts    (wire DTOs & pure validators; adds 0 crates to kernel; wasm32)
   ▲           ▲
   │           └── vectispire-ui (Dioxus 0.7 wasm32 — NEVER links domain or sqlx)
   │
vectispire-domain-platform ──▶ vectispire-domain-findings ──▶ vectispire-domain-assessment ──▶ vectispire-domain-delivery
                                                                                                       │
                                    vectispire-domain (facade re-exporting all 4 areas) ◄──────────────┘
                                       ▲         ▲         ▲
                                       │         │         └── vectispire-verify (no storage, no runtime, no network)
                                       │         │
vectispire-storage (ONLY sqlx crate) ──┼───────┐ └── vectispire-scanning (executors, scanners — NEVER storage)
                                       │       │               ▲
                                       │       └── vectispire-server (Axum control plane & CLI)
                                       │                       ▲ (dev-dep only)
                                       └─────── X ──── vectispire-agent (NEVER storage)
```

Every crate boundary carries a concrete security, portability, or compilation guarantee:

- **`vectispire-kernel`** holds only lightweight, `wasm32`-compatible types (`wire_enum!`,
  `Lenient<T>`, `Secret`, `Instant`, `digest`, `text`, `jackson_json`).
- **`vectispire-contracts`** holds the HTTP/UI wire views and requests plus shared pure validators
  (checklist rule parser, repository URL grammar, outbound address rules), keeping `vectispire-ui`
  free of XML, zip, regex, and X.509 parsers.
- **`vectispire-domain-{platform,findings,assessment,delivery}`** split the pure business domain
  into four strictly ordered bands re-exported transparently under **`vectispire-domain`**.
- **`vectispire-crypto`** sits on `vectispire-kernel` alone, independent of both domain and storage.
- **`vectispire-storage`** is the **only** crate permitted to depend on `sqlx`.
- **`vectispire-scanning`** and **`vectispire-agent`** link `vectispire-domain` and
  `vectispire-crypto` (for the agent) and **never** reach `vectispire-storage` or any SQL driver
  ([0003](decisions/0003-long-polling-for-agents.md)).
- **`vectispire-verify`** links only `vectispire-domain`, `vectispire-crypto`, and
  `vectispire-kernel` — no SQL, no Tokio runtime, no HTTP stack, no TLS.

## Enforcement mechanisms

### 1. Supply-chain and dependency bans (`vectispire-rust/deny.toml`)

`cargo deny check` runs in CI (`.github/workflows/rust.yml`) and enforces:

- **SQL confined to storage**: `sqlx`, `sqlx-core`, `sqlx-mysql`, and `sqlx-postgres` are restricted
  via `wrappers` to `vectispire-storage` (and `diesel`, `sqlx-sqlite`, `tokio-postgres`, and
  `mysql_async` are banned outright).
- **Storage confined to server**: `vectispire-storage` allows only `vectispire-server` as a wrapper.
- **Domain & area isolation**: `vectispire-domain` is permitted only to `storage`, `server`,
  `scanning`, `agent`, `ui` (dev-dependencies for host tests), and `verify`. Each domain area crate
  allows only `vectispire-domain` and the area crates above it.
- **Single-version & advisory hygiene**: `multiple-versions = "deny"` (with explicit build-time
  `skip` justifications), `wildcards = "deny"`, `yanked = "deny"`, `unmaintained = "all"`, and
  crates.io-only `sources`.

### 2. Domain area and module DAG checks (`area_graph.rs` & `module_graph.rs`)

Inside `vectispire-domain/tests/`:

- **`area_graph.rs`** runs `cargo metadata` (including dev-dependencies) and proves:
  1. `each_area_depends_only_on_the_areas_below_it`: `platform` → `findings` → `assessment` →
     `delivery` is strictly unidirectional.
  2. `only_the_domain_takes_an_area_directly`: no workspace crate outside the four areas and the
     `vectispire-domain` facade may depend directly on an area crate, so moving a module between
     bands never breaks downstream imports.
- **`module_graph.rs`** parses every `crate::` and `super::` path across all **133 top-level
  domain modules** (57 in `platform`, 42 in `findings`, 20 in `assessment`, 14 in `delivery`) and
  runs Tarjan's strongly connected components algorithm. Its `ALLOWED` exception list is **empty**
  (**0 cycles**). Shared types live in leaf modules (`brand`, `day`, `notification_channel`,
  `ticket_provider`, `owasp_tag`, `target_view`) while multi-module aggregators (`evidence_bundle`,
  `scope_compliance`) sit above them.

### 3. Footprint & isolation build-graph tests

Every boundary critical to security or WebAssembly bundle size has an automated `cargo tree` test
with all features enabled:

| Test file | Target / Scope | What it rejects |
|---|---|---|
| `vectispire-kernel/tests/light.rs` | `vectispire-kernel` & `vectispire-crypto` (`--all-features --target all`) | Any crate outside the 48-crate `KERNEL_GRAPH` allow-list; any domain, storage, runtime, regex, or network crate in `crypto` |
| `vectispire-contracts/tests/footprint.rs` | `vectispire-contracts` (`--all-features --target all`) | Any dependency not already in `vectispire-kernel`'s graph (`x509-cert`, `quick-xml`, `miniz_oxide`, `regex`, `tokio`, `sqlx`, …) |
| `vectispire-ui/tests/footprint.rs` | `vectispire-ui` (`--target wasm32-unknown-unknown --edges normal,build --features web`) | Any `vectispire-domain*`, `vectispire-storage`, or `sqlx` crate entering the browser WASM graph |
| `vectispire-verify/tests/footprint.rs` | `vectispire-verify` (`--all-features --target all`) | Any storage, SQL driver, `tokio`, `hyper`, `reqwest`, `axum`, `rustls`, or `dioxus` crate |
| `vectispire-agent/tests/isolation.rs` | `vectispire-agent` & `vectispire-scanning` (`--all-features --target all`) | Any transitive path to `vectispire-storage`, `sqlx`, MySQL/PostgreSQL/SQLite drivers, or ORMs |

### 4. Visibility discipline and `vectispire-server` layering (*extract → service → map*)

All **14 crates** (libraries and binaries alike) enable `#![warn(unreachable_pub)]` alongside the
workspace Clippy denials (`panic`, `unwrap_used`, `expect_used`). They enable the cast
lints too, and `allow_attributes`: an exception is an `#[expect]`, which fails once it excuses nothing.
In `vectispire-server`, `pub` is what `main.rs` and the integration suites name; the rest is
`pub(crate)`. Every endpoint there follows a strict three-step layering, and `tests/layering.rs`
refuses `vectispire_storage` in any file of `src/routes/`, with no exception listed:

```
routes/* (extract Caller<R, A> or Scoped<R, A>, Path, Params, Body)
   └──► service modules (services/*, forges/service, checklists/service/*)
           ├──► vectispire-domain (pure decisions & validation)
           └──► vectispire-storage (typed queries & transactions; statement text is a `SqlText`, built from constants)
   ◄── map Outcome / Failure into RFC 9457 ApiResult<_>
```

Concurrent per-item operations inside services (such as KMS seal checks or template summaries) run
through `crate::join_bounded` to cap in-flight tasks while preserving order. Route coverage is
enforced mechanically by `tests/openapi.rs` (comparing the live `routes::api` tree against
`contracts/openapi.json`) and `tests/http.rs` (`the_anonymous_operations_are_the_anonymous_routes`
and `every_target_route_resolves_visibility`).
