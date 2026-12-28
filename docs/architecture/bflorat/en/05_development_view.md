# Architecture Document — 05. Development & Operations View

* **Project:** Vectispire — ASPM & Security Control Plane (2.0.0 — Rust + Dioxus 0.7)
* **Template:** `bflorat/modele-da` — Architecture Document Template (Bertrand Florat)
* **Status:** Approved · **Version:** 2.0

---

## 1. Development Environment & Tech Stack

| Component | Technology & Version | Build Tool & Package Manager |
|---|---|---|
| **Control Plane & Agent** | Rust edition 2024 (`rustc 1.99.1` pinned in `rust-toolchain.toml`), Axum 0.8, Tokio | Cargo Workspace (14 crates, resolver v3, `Cargo.lock`) |
| **Database Layer** | `sqlx` 0.9 (`tls-rustls-ring-webpki`, `mysql-rsa`) — MySQL 8.4 LTS / 9.x & PostgreSQL 17 / 19 | Native SQL (`schema/{common,mysql,postgresql}/`, `scripts/test-databases.sh`) |
| **Browser Interface** | Dioxus 0.7 (`0.7.10`), `wasm32-unknown-unknown`, CSS design system (`vectispire.css`) | `dx` (`dioxus-cli`), `wasm-bindgen-cli`, `wasm-opt`, `esbuild` (`security/tools.txt`) |
| **Architecture & Graph Tests** | `cargo-deny`, `area_graph.rs`, `module_graph.rs`, `light.rs`, `footprint.rs`, `isolation.rs` | `cargo test --workspace` & `cargo deny check` |
| **Integration Suites** | Real MySQL (8.4/9.4), PostgreSQL (17/19), Docker, k3s, Vault, `clamd`, Playwright | `scripts/test-{databases,docker,kubernetes,vault,clamav,browser,image}.sh` |

---

## 2. Architectural Constraints & Automated Validation (14-Crate DAG)

Rather than runtime reflection checks, Vectispire 2.0.0 encodes architectural boundaries directly
in the Cargo workspace graph and compiler/test gates:

```
vectispire-kernel  ◄──  vectispire-crypto
       ▲                       ▲
       ├── vectispire-contracts ◄── vectispire-ui (wasm32; domain in dev-tests only)
       │
       └── vectispire-domain-platform
                  ▲
           vectispire-domain-findings
                  ▲
           vectispire-domain-assessment
                  ▲
           vectispire-domain-delivery
                  ▲
           vectispire-domain (re-export facade)
             ▲       ▲       ▲
             │       │       └── vectispire-verify (no storage, no runtime, no network)
             │       └── vectispire-scanning ◄── vectispire-agent (zero SQL)
             │                   ▲
       vectispire-storage ◄── vectispire-server (built-in worker links vectispire-scanning)
```

### 2.1 Automated Graph, Purity & Lint Gates
- **`deny.toml` (`cargo deny check`)**: Bans `sqlx` and `sqlx-*` drivers everywhere outside
  `vectispire-storage`; bans `vectispire-storage` everywhere outside `vectispire-server`; enforces
  strict bottom-up dependencies between the 4 domain areas (`platform` → `findings` → `assessment` →
  `delivery`) and requires all consumers to import via `vectispire-domain`; denies `multiple-versions`
  (with documented proc-macro/transitive skips), `yanked`, and `unmaintained` crates.
- **`vectispire-domain/tests/area_graph.rs` & `module_graph.rs`**: Verifies the 4-area hierarchy via
  `cargo metadata` (including dev-dependencies) and runs **Tarjan's strongly connected components**
  across every top-level domain module, enforcing **0 cycles** (`ALLOWED = &[]`).
- **`vectispire-kernel/tests/light.rs`**: Enforces a strict allow-list on `vectispire-kernel`'s
  transitive graph so `wasm32` builds never pull framework or entropy bloat.
- **`footprint.rs` (`vectispire-contracts`, `vectispire-ui`, `vectispire-verify`)**: Ensures
  `contracts` adds nothing beyond `kernel`'s graph, `ui` links no server/domain crates into `wasm32`,
  and `verify` contains zero SQL, Tokio runtime, HTTP, TLS, or UI crates.
- **`vectispire-agent/tests/isolation.rs`**: Inspects `cargo tree --all-features --target all` on
  both `vectispire-agent` and `vectispire-scanning`, failing on any transitive path to
  `vectispire-storage`, `sqlx`, or any SQL driver ([ADR 0003](../../en/decisions/0003-long-polling-for-agents.md)).
- **Workspace Lints**: `unsafe_code = "forbid"`, Clippy `unwrap_used`/`expect_used`/`panic` denied,
  `unreachable_pub` across crates to keep public surfaces minimal, the numeric cast lints, and
  `allow_attributes`, so that an exception is an `#[expect]` that fails once it excuses nothing.

---

## 3. Continuous Integration Pipeline (CI/CD) & Supply Chain Security

The Rust pipeline lives in [`.github/workflows/`](../../../../.github/workflows/) across four
dedicated workflows, beside [`docs.yml`](../../../../.github/workflows/docs.yml), which builds the
user guide on `rust-2` and pull requests and publishes it from a `v2.*` tag only:

```mermaid
flowchart LR
    Push["Push rust-2 / PR"] --> Checks["rust.yml: secrets, api-compat, checks (fmt/clippy/test/deny/ASVS/SBOM)"]
    Checks --> Vuln["vulnerabilities (Grype)"]
    Push --> Runtime["databases (MySQL 8.4/9.4, PG 17/19, cross), coverage, docker, k8s, vault, clamav, browser"]
    Runtime --> Drills["image, restore, previous-agent, upgrade-drill"]
    Nightly["Scheduled / Triggered"] --> ZAP["zap-rust.yml (OWASP ZAP + cross-account)"]
    Nightly --> Precision["precision.yml (Benchmark / Juice Shop / WebGoat)"]
    Tag["Tag v2.*"] --> Release["release-rust.yml (Cold build + Sigstore signing, never moves latest)"]
```

1. **[`rust.yml`](../../../../.github/workflows/rust.yml)**:
   - `secrets`: Full-history `gitleaks` scan failing if 0 commits are read.
   - `api-compat`: Runs `scripts/api-compat.sh` (`oasdiff`) comparing `contracts/openapi.json`
     against the newest `v2.*` tag (`contracts/accepted-breaks.txt`).
   - `checks`: Format, Clippy (`-D warnings` across all test features), workspace build & tests,
     `cargo-deny`, ASVS register check (`register.py --check` + `scripts/check-asvs-published.py`),
     and `cargo-cyclonedx` generating **CycloneDX 1.5** SBOMs for server, agent, and UI.
   - `vulnerabilities`: Runs digest-pinned **Grype** against all three SBOMs (zero fixable High/Critical).
   - `browser`: Compiles `vectispire-ui` (`dx build --release --features web`, `NO_DOWNLOADS=1`),
     verifies zero inline `<script>`/`<style>`, enforces raw (`9,300,000 B`) and Brotli
     (`2,177,000 B`) budgets, and runs Playwright + `axe-core` WCAG 2.1 AA across light/dark themes.
   - `databases`: Runs `scripts/test-databases.sh` across two database families (`mysql`, `mysql84`,
     `postgres17`, `postgres19`, plus `cross` migration checks).
   - `coverage`: Measures per-crate coverage via `cargo-llvm-cov` against `coverage-floors.txt`,
     rejecting any floor drop without explicit justification.
   - `kubernetes`, `docker`, `vault`, `clamav`: Executes real-daemon suites against k3s (`restricted`),
     Docker + pinned scanner images, HashiCorp Vault Transit, and `clamd`.
   - `image`, `restore`, `previous-agent`, `upgrade-drill`: Starts built container images
     (`scripts/test-image.sh`), executes key-rotation backup/restore drills (`scripts/restore-drill.sh`),
     runs the previous `v2.*` agent verified with cosign (`scripts/previous-agent.sh`), and verifies
     zero data loss across schema upgrades (`scripts/upgrade-drill.sh`).
2. **[`zap-rust.yml`](../../../../.github/workflows/zap-rust.yml)**: OWASP ZAP passive & active
   scanning against the built image on MySQL, plus cross-account 404 isolation checks (`scripts/zap-scan.sh`).
3. **[`precision.yml`](../../../../.github/workflows/precision.yml)**: Measures scanner detection
   precision against pinned OWASP Benchmark, Juice Shop, and WebGoat commits (`vectispire-precision`).
4. **[`release-rust.yml`](../../../../.github/workflows/release-rust.yml)**: Triggered on `v2.*`
   tags; enforces [decision 0047](../../en/decisions/0047-patch-releases-carry-no-migration.md) (no
   migrations in patch releases), builds cold images and standalone binaries (including
   `vectispire-verify`), signs everything keyless via Sigstore, attaches the precision report, and
   updates `2` / `2.Y` rolling tags while **never moving `latest`**.

---

## 4. Operational Runbooks & Maintenance Commands

### 4.1 Operational Guides
* **Operations Runbook**: [`RUNBOOK_RUST.md`](../../../en/RUNBOOK_RUST.md)
* **Key & Vault Token Rotation**: [`KEY_ROTATION_RUST.md`](../../../en/KEY_ROTATION_RUST.md)
* **Backup & Restore**: [`BACKUP_AND_RESTORE_RUST.md`](../../../en/BACKUP_AND_RESTORE_RUST.md)
* **Offline Java 1.0 Switch**: [`SWITCH_TO_RUST.md`](../../../en/SWITCH_TO_RUST.md)

### 4.2 Local Build, Test & CLI Subcommands
```bash
# Pure workspace tests & architecture gates (no database required)
cd vectispire-rust && cargo test --workspace --locked

# Database integration suite (MySQL 9.4, MySQL 8.4 LTS, PostgreSQL 17, PostgreSQL 19, cross)
cd vectispire-rust && ./scripts/test-databases.sh mysql

# Build the Dioxus 0.7 WebAssembly UI bundle
cd vectispire-rust/crates/vectispire-ui && dx build --release --features web --locked --debug-symbols false

# Control-plane operational subcommands
vectispire migrate --from <java_v106_db_url> --to <empty_rust_db_url>
vectispire upgrade-schema
vectispire reseal-secrets [--check]
vectispire reset-second-factor <username> --confirm <username> [--force]
vectispire verify <bundle_or_archive> --key <public_key.pub> [--json]
```
