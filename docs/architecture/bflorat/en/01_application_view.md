# Architecture Document — 01. Application View

* **Project:** Vectispire — ASPM & Security Control Plane (2.0.0 — Rust + Dioxus 0.7)
* **Template:** `bflorat/modele-da` — Architecture Document Template (Bertrand Florat)
* **Status:** Approved · **Version:** 2.0

---

## 1. General Overview & Scope

Vectispire is an **Application Security Posture Management (ASPM)** and compliance attestation
platform. Its primary function is to continuously monitor target security postures (Git repositories
and Docker container images), aggregate findings across multiple scanners (SCA, Secrets, IaC, SAST,
and custom plugins), and track issues from scan to scan in a **reconciled backlog**.

Starting with **2.0.0**, Vectispire is implemented in **Rust** (edition 2024) with a **Dioxus 0.7**
WebAssembly user interface, compiled as a 14-crate workspace under
[`vectispire-rust/`](../../../../vectispire-rust/ARCHITECTURE.md).

### 1.1 Major Functional Goals
1. **SBOM Inventory & Vulnerability Analysis (SCA)**: Component inventory and CVE detection via
   Syft & Grype, enriched with EPSS and CISA KEV feeds, plus CycloneDX 1.5 and OpenVEX exports.
2. **Secret Detection**: Gitleaks with server-enforced rules (including in-source suppression
   reporting via `--ignore-gitleaks-allow`), deduplicated by `FindingIdentity::fingerprint`. One engine,
   deliberately — [decision 0015](../../en/decisions/0015-one-secrets-engine.md).
3. **IaC & SAST Analysis**: Infrastructure configuration scanning (Checkov) and source code analysis
   (Semgrep, executed unconditionally on every repository scan in 2.0.0, with `--disable-nosem`
   reporting).
4. **Security Checklists & Evidence Bundles**: Interactive compliance checklists
   ([decision 0032](../../en/decisions/0032-security-checklists.md)), automated measurements, and
   AI-assisted suggestions where a model suggests and a person decides, packaged into signed
   evidence archives.
5. **Quality Gate & CI/CD Attestation**: Deterministic decision engine (`POST /api/v1/gate`),
   persisted verdict register, and in-toto scan attestations.
6. **Regulatory Compliance & Audit Packages**: Global and target-level compliance matrices across
   **6 frameworks** (NIS 2, DORA, ISO 27001, PCI-DSS v4.0, EU Cyber Resilience Act, and SOC 2)
   with **24 controls** organized across **7 categories** (plus Statement of Applicability, certified
   scope, and OWASP coverage).
7. **SBOM Drift, Attack Surface & Remediation**: Differential SBOM comparison, blast-radius and
   attack-path analysis, API endpoint discovery against OpenAPI contracts, security debt estimation,
   and high-impact upgrade ranking.
8. **Forge Discovery, Trackers & Report Plugins**: Automated repository onboarding from GitLab and
   GitHub ([decision 0037](../../en/decisions/0037-discovering-repositories-at-setup.md)),
   bidirectional issue tracker integration, and signed containerized report plugins
   ([decision 0035](../../en/decisions/0035-report-plugins.md)).

---

## 2. Application Component Breakdown

```mermaid
flowchart TB
    subgraph Frontend["Browser Interface (vectispire-ui · wasm32)"]
        UI["Dioxus 0.7 WASM SPA<br/>(68 screen routes, light/dark themes, WCAG 2.1 AA)"]
        ContractsUI["vectispire-contracts<br/>(Shared wire views & requests)"]
        UI --> ContractsUI
    end

    subgraph ControlPlane["Control Plane (vectispire-server · Axum 0.8)"]
        API["Typed Axum Router & OpenAPI 3.1<br/>(318 paths / 387 operations)"]
        Domain["4-Area Pure Domain via vectispire-domain<br/>(platform → findings → assessment → delivery)"]
        Crypto["vectispire-crypto<br/>(AEAD, Argon2id, Ed25519, X25519, P-256, RFC 3161)"]
        Storage["vectispire-storage (sqlx 0.9)<br/>(MySQL 8.4/9.x & PostgreSQL 17/19 · V1–V19)"]
        API --> Domain
        API --> Crypto
        API --> Storage
        Storage --> Domain
    end

    subgraph Execution["Scan & Report Execution"]
        Scanning["vectispire-scanning<br/>(Docker & Kubernetes executors, MemoryBudget, BoundedOutput)"]
        Agent["vectispire-agent<br/>(Remote Long-Polling binary, zero SQL)"]
        Verifier["vectispire-verify<br/>(Offline auditor CLI & library)"]
        Scanning --> Domain
        Agent --> Scanning
        Agent --> Crypto
        Verifier --> Domain
        Verifier --> Crypto
    end

    UI -->|"HTTPS / JSON (/api/v1/*)"| API
    API -.->|"Built-in worker & report runner"| Scanning
    Agent -->|"HTTPS Long-Polling (/api/v1/agent/*)"| API
```

### 2.1 Main Workspace Crates (14 Crates)

- **`vectispire-kernel`**: Leaf vocabulary shared across host and `wasm32` (`Instant`,
  `Secret(Zeroizing<String>)`, `wire_enum!` / `Lenient`, `jackson_json`, IDs, digests).
- **`vectispire-contracts`**: Pure wire DTOs, requests, enums, and edge validators (~16,000 lines)
  shared between server and browser without pulling domain logic into `wasm32`.
- **Four-Area Pure Domain (`vectispire-domain-*` + `vectispire-domain` facade)**: Zero I/O, zero
  async, zero SQL, strictly layered bottom-to-top:
  1. `vectispire-domain-platform` (accounts, access, audit, agents, settings, plugins — 57 modules)
  2. `vectispire-domain-findings` (targets, scans, evidence, issues, inventory, imports, exports — 42 modules)
  3. `vectispire-domain-assessment` (compliance, OWASP & ASVS 5.0, scorecards, posture, triage, reports — 20 modules)
  4. `vectispire-domain-delivery` (checklists, notifications, tickets, forges, signed bundles — 14 modules)
  `vectispire-domain` re-exports all four areas under stable module paths.
- **`vectispire-crypto`**: AEAD (`SecretCipher` AES-256-GCM), Vault Transit client, Argon2id,
  Ed25519 result attestation, X25519 agent key sealing, ECDSA P-256 document/DSSE signing, OIDC
  RS256 verification, TOTP, and RFC 3161 DER timestamp verification.
- **`vectispire-storage`**: Sole crate permitted to speak SQL (`sqlx` 0.9 over two database
  families: MySQL 8.4 LTS / 9.x and PostgreSQL 17 / 19). Manages Rust schema history
  (`vectispire_schema_history`, V1–V19) and offline Java V106 database conversion (`java_import`).
- **`vectispire-server` (`vectispire` binary)**: Axum 0.8 control plane serving the REST API,
  request pipeline, 22 supervised background jobs (`maintenance::JOBS`), built-in worker, and static
  precompressed UI assets. Also provides CLI subcommands: `migrate`, `upgrade-schema`,
  `reseal-secrets`, `reset-second-factor`, `verify`, and `probe`.
- **`vectispire-scanning`**: Pure-scanning library shared by the built-in worker and
  `vectispire-agent`, implementing Docker and Kubernetes executors, Git clone, SBOM/SCA/SAST/IaC/secrets
  parsers, and bounded plugin execution.
- **`vectispire-agent`**: Standalone remote agent binary communicating exclusively via HTTPS
  long-polling, with zero database driver dependencies.
- **`vectispire-ui`**: Dioxus 0.7 WebAssembly SPA compiled for `wasm32-unknown-unknown`, featuring
  68 authenticated screen routes (70 total `#[route]` entries in `Route` including `/login` and
  `NotFound`), `Blob` object URL downloads (`DownloadHref`) that keep binary payloads out of the DOM
  and revoke URLs on drop, light and dark themes with 5 selectable accents, a project checklist laid out in three zones
  (chapters, compact rows, the chosen line in full), a simplified view for the plain account and the
  developer, and WCAG 2.1 AA accessibility verified in headless Chromium.
- **`vectispire-verify`**: Standalone offline auditor CLI (and library, also exposed via
  `vectispire verify`) for checking signed project exports, scan evidence bundles, compliance
  bundles, hash-chained audit exports, and RFC 3161 anchors with zero network or database crates.

---

## 3. Data Model, Reconciliation & Schema Migration

A fundamental design rule governs Vectispire's data model:

```
Finding (Raw scanner output)  ──►  SHA-256 Fingerprint  ──►  Issue (Reconciled lifecycle)
```

- **`Finding`**: Raw output returned by a scanner during a specific scan step (`t_finding`). Immutable
  and tied to a scan execution; stores `suppressed_in_source` when an in-line waiver comment was
  present.
- **`Issue`**: Persistent vulnerability tracked across scans (`t_issue`). Maintains first seen date
  (`first_seen`), occurrence count (`times_seen`), status (`OPEN`/`RESOLVED`), computed
  `severity_rank` (V7), and VEX triage history (`NOT_AFFECTED`, `IN_TRIAGE`, etc.).

### 3.1 Fingerprint Computation (`FindingIdentity::fingerprint`)
The deterministic identity fingerprint for an `Issue` is computed as:
```
sha256( target_id + type + rule_or_cve_id + purl_or_package + file_path )
```
In-line source suppressions never alter the fingerprint, preserving issue continuity and triage
decisions across code changes.

### 3.2 Rust SQL Schema (V1–V19) & Java V106 Migration (`vectispire migrate`)
- **Native SQL migrations**: Hand-written SQL under `crates/vectispire-storage/schema/` split into
  `common/` (with `MigrationDialect` type placeholders) and `mysql/` / `postgresql/` where DDL
  diverges, tracked in `vectispire_schema_history` via normalized SHA-256 checksums.
- **V1 Baseline & V2–V19**: `V1__baseline.sql` reproduces the final Java 1.0 schema (V106) and is
  verified byte-for-byte against a real Flyway 12.4.0 oracle on both database families. Migrations
  V2–V19 add Rust capabilities: `t_schema_milestone` (V2), `suppressed_in_source` (V3),
  `t_administrator_removal` (V4), `t_session` public IDs and second-factor assurance (V5), GDPR
  audit erasure `erased_by` (V6), `t_issue.severity_rank` (V7), mandatory SAST cleanup (V8),
  canonical lowercase issue severities (V9), `t_audit_anchor` (V11), four-eyes acceptance (V12),
  checklist AI suggestions and multi-template open slots (V13), gate policy / checklist
  contacts adjustments (V14), `cwes` / `asvs_refs` metadata plus dedicated OWASP ASVS 5.0
  project assessment tables (V15), and MySQL's schema brought to PostgreSQL's — character set,
  `longtext`, microsecond instants (V16), an account's view and language (V17, V18), and the audit
  entries governance actions hold in their own transaction until they are chained (V19).
- **Offline one-way switch (`vectispire migrate --from <java> --to <empty>`)**: Reads the frozen
  Java Flyway files in `crates/vectispire-storage/java-flyway/`, copies all tables in topological
  foreign-key order with keyset pagination, verifies row counts, digests, audit-chain integrity, and
  sealed secret censuses under `ENCRYPTION_KEY` / Vault Transit, advances identity sequences, and
  applies V2–V19. A Java database passed directly to server startup is refused.

---

## 4. Interfaces & Communication Flows

1. **REST API (`/api/v1/*`, `/v3/api-docs`)**: OpenAPI 3.1 specification (`contracts/openapi.json`)
   generated directly from typed Axum handler signatures (`318` paths, `387` operations).
   `/v3/api-docs` is served exclusively to signed-in accounts, never anonymously.
2. **Quality Gate Interface (`POST /api/v1/gate`)**: Dedicated CI/CD endpoint returning
   deterministic compliance verdicts (`PASS` / `FAIL`) for integration API keys or user sessions.
3. **Agent Long-Polling Protocol (`GET /api/v1/agent/jobs?wait=30`)**: Versioned from 2.0.0
   (`OLDEST_SERVED..=CURRENT` range in `vectispire_domain::agent`), supporting `POST /agent/hello`,
   `PUT /agent/executors`, `POST /agent/sealing-key`, `POST /agent/jobs/{id}/heartbeat`,
   `POST /agent/jobs/{id}/failure`, and `POST /agent/jobs/{id}/result`.
4. **SCIM 2.0 Provisioning (`/scim/v2/Users`, `/scim/v2/Groups`)**: Authenticated strictly by
   dedicated `ScimClient` bearer token, isolated from user sessions and integration keys.
5. **Operational Endpoints (`/actuator/*`)**: Health probes (`/actuator/health`, `/liveness`,
   `/readiness`), encryption census (`GET /actuator/encryption`), and Prometheus metrics
   (`GET /actuator/prometheus`, bearer scrape token only).
