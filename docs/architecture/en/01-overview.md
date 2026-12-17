# 01 — Overview

## What Vectispire does

Vectispire watches the security of a set of **targets** — Git repositories and container images — by
periodically putting them through a battery of analyzers, and tracks what it finds **from one scan
to the next**.

That last point is what separates it from a script that runs Grype in CI. A scanner returns a list;
Vectispire returns a **backlog**: what appeared, what was triaged and by whom, what has been sitting
there for six scans, what has gone away. A report says what exists today; a backlog says what
changed, which is the only information anyone acts on.

Targets are scanned one by one, but organisations read them by product: a **solution** holds
**projects**, and a project references the repositories and container images that make it up — each
in at most one project, and "no project" treated as a group of its own
([0023](decisions/0023-solutions-projects-and-repositories.md)). A grant may name a project, and
per-project figures are computed over the repositories and images the reader may see.

The second use is the **compliance verdict**: `POST /api/v1/gate` tells a build pipeline whether a
target passes, according to an explicit policy. This is where Vectispire stops being a dashboard and
becomes a decision.

Three principles shape everything else.

**Everything is local.** The analyzers run in ephemeral containers on the same machine, with the
network cut off when the tool has nothing to fetch. No source code leaves. This is not a constraint
endured: it is what makes the tool deployable where application security is actually a question, and
it is why the Semgrep rules are bundled rather than downloaded ([decision
0006](decisions/0006-semgrep-rules-written-here.md)).

**The default deployment is one process and one file.** A single `docker run` and the tool is up.
Everything distributed — several instances, remote agents, a separate database server — is
possible, and refused at startup when the configuration does not allow it
([04](04-runtime-and-deployment.md)).

**What was not observed is not clean.** An analyzer that crashes has found nothing, and mistaking
its silence for an empty result declares the target fixed. This distinction runs through the whole
codebase ([decision 0007](decisions/0007-none-is-not-an-empty-list.md)).

## The pieces (Vectispire 2.0.0)

Vectispire 2.0.0 is implemented as a pure **Rust + Dioxus 0.7** workspace (`vectispire-rust/`,
edition 2024) of 14 crates. Existing Vectispire 1.0 (Java) databases are converted once offline
via `vectispire migrate` against the frozen Flyway schema copy embedded in
`vectispire-rust/crates/vectispire-storage/java-flyway/`.

```mermaid
flowchart TB
    subgraph proc["Vectispire control plane (vectispire-server / Axum)"]
        API["HTTP API & OpenAPI<br/>routes/* → services"]
        DOM["Pure domain<br/>vectispire-domain (4 area crates)"]
        STOR["SQL layer<br/>vectispire-storage (sqlx 0.9)"]
        JOBS["Background jobs<br/>maintenance::JOBS (21 supervised jobs)"]
        WORK["Built-in worker & report plugins<br/>vectispire-scanning"]
    end

    UI["Dioxus 0.7 WASM UI<br/>vectispire-ui (vectispire-contracts)"]
    DB[("Database<br/>MySQL 8.4/9.x or PostgreSQL 17/19")]
    EXEC["Docker / Kubernetes<br/>ephemeral analysis containers"]
    AGENT["Remote agent (vectispire-agent)<br/>HTTP long-polling + X25519/Ed25519"]
    VERIFY["Offline verifier<br/>vectispire-verify"]
    FEEDS["Public feeds<br/>EPSS, CISA KEV, endoflife.date"]
    HOOK["Webhooks, trackers & SIEM<br/>pinned outbound HTTP / SMTP / syslog"]

    UI -->|"/api/v1 over HTTPS (same origin)"| API
    API --> DOM
    API --> STOR
    JOBS --> STOR
    STOR --> DB
    WORK --> EXEC
    API -.->|"outbound, pinned & opt-in"| FEEDS
    JOBS -.->|"outbox & SIEM relay"| HOOK
    AGENT -->|"HTTPS long-polling<br/>never the database"| API
    AGENT --> EXEC
    VERIFY -.->|"offline checks<br/>signed bundles & audit log"| API
```

**Same-origin API and WebAssembly interface.** `vectispire-server` serves the HTTP API under
`/api/v1` (plus `/scim/v2`, `/v3/api-docs`, and `/actuator/*`) and serves the precompressed Dioxus
0.7 WebAssembly front end (`vectispire-ui`) from `VECTISPIRE_UI_DIR`. The browser uses the exact
same wire types (`vectispire-contracts`) that `vectispire-server` serialises and `contracts/openapi.json`
publishes.

### The 14-crate workspace

Rather than relying on runtime classpath scanners or ArchUnit annotations, the control plane splits
responsibilities across **fourteen crates** whose dependency graph is checked by Cargo,
`deny.toml`, and build-graph tests:

| Crate(s) | Role | Boundary held by the graph |
|---|---|---|
| `vectispire-kernel` | Leaf vocabulary (`wire_enum!`, `Lenient<T>`, `Instant`, `Secret`, SHA-256/HMAC) | Allow-listed dependency graph (`tests/light.rs`); `wasm32`-clean |
| `vectispire-contracts` | Wire views, requests, and shared pure validators | Adds nothing to the kernel's graph (`tests/footprint.rs`); `wasm32`-clean |
| `vectispire-domain-{platform,findings,assessment,delivery}` + `vectispire-domain` | Pure business logic across four ordered bands (128 top-level modules, 0 cycles) | Pure Rust (no I/O, no SQL, no HTTP); each area depends only on areas below it (`area_graph.rs`, `module_graph.rs`) |
| `vectispire-crypto` | `SecretCipher` (AES-256-GCM), `Keyring`, Argon2id, Ed25519, X25519, ECDSA P-256, OIDC RS256, RFC 3161 DER | Depends only on `vectispire-kernel` — never on the domain or storage |
| `vectispire-storage` | Typed query modules over `sqlx` 0.9, schema migrations (V1–V15), and Java import | The **only** crate in the workspace allowed to depend on `sqlx` |
| `vectispire-scanning` | Shared scan runner: `git`/`ssh` clone, `ContainerExecutor` (`Docker` & `KubernetesExecutor`), memory budget, ASVS excerpts | Depends on `vectispire-domain`, **never** on `vectispire-storage` |
| `vectispire-agent` | Standalone worker binary (`vectispire-agent`): HTTP long-polling, X25519 key exchange, Ed25519 result signing, `settle()` | Links `vectispire-scanning` and `vectispire-crypto`; **never** reaches storage (`tests/isolation.rs`) |
| `vectispire-server` | Axum HTTP control plane (`vectispire`): auth, pipeline, 21 supervised jobs, built-in worker, CLI subcommands (`migrate`, `upgrade-schema`, `reseal-secrets`, `reset-second-factor`, `verify`, `probe`) | Composes `domain`, `crypto`, `storage`, `scanning`, and `verify` |
| `vectispire-verify` | Offline auditor verifier (`vectispire-verify` binary + library) | Links `domain`, `crypto`, `kernel` only — no storage, no tokio, no network (`tests/footprint.rs`) |
| `vectispire-ui` | Dioxus 0.7 WebAssembly interface (`wasm32-unknown-unknown`) | Builds `vectispire-contracts` and `vectispire-kernel` only (`tests/footprint.rs`) |

What enforces this graph in CI is detailed in [05 — Modularity and the 14-Crate Graph](05-modularity.md).

## The path of a scan

```mermaid
sequenceDiagram
    participant D as Trigger<br/>(scheduler, UI, API)
    participant Q as Queue (t_scan)
    participant E as Executor<br/>(BuiltInWorker or vectispire-agent)
    participant C as ContainerExecutor<br/>(Docker or Kubernetes)
    participant R as Control plane<br/>(dispatch / results)
    participant S as Backlog & Reactions<br/>(storage::backlog)

    D->>Q: inserts a "pending" row (under target lock)
    Note over Q: returns immediately
    E->>Q: claims task (lease + X25519 sealed credentials if delegated)
    E->>C: git/ssh clone or image export
    E->>C: Syft, Grype, Gitleaks, Checkov, Semgrep, plugins, asvs-excerpts
    E-->>R: ScanArtifacts (None = did not run; Ed25519 signed by agent)
    R->>R: enriches KEV/EPSS, checks licenses & EOL
    R->>S: fingerprints & folds in one transaction
    S->>S: opens, refreshes, reopens, resolves by type/tool
    S-->>R: queues reactions (checklist_answer, owasp_report_after_scan) & outbox
```

### The analyzers

| Step | Tool | Network | Produces |
|---|---|---|---|
| SBOM | `anchore/syft` | open (registry, daemon) | component inventory (`t_component`) |
| Vulnerabilities | `anchore/grype` | open (vulnerability database cache) | `vulnerability` findings |
| Secrets | `gitleaks` (`--ignore-gitleaks-allow`) | **cut off** | `secret` findings (inline waivers marked) |
| IaC | `bridgecrew/checkov` | **cut off** | `iac` findings (`skipped_checks` marked) |
| Source code | `semgrep/semgrep` (`--disable-nosem`) | **cut off** | `sast` and `quality` findings (always active on repo scans; inline waivers marked) |
| Licenses | *(derived)* | — | derived from the SBOM against the license policy |
| End of life | endoflife.date | outbound (pinned, opt-in) | `eol` findings |
| ASVS excerpts | `vectispire_scanning::excerpts` | **cut off** | bounded chapter excerpts (`t_scan_asvs_excerpts`, sealed, when project enables `asvs_excerpts`) |
| AI review | Ollama / OpenAI-compatible | outbound (pinned, opt-in) | `ai_review` / OWASP narrative & checklist suggestions |
