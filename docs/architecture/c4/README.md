# C4 model — Structurizr DSL / Modélisation C4 — Structurizr DSL

The **Vectispire 2.0.0** (Rust + Dioxus 0.7) C4 model lives in [`workspace-rust.dsl`](workspace-rust.dsl)
and is rendered inline below across Levels 1, 2, and 3.

> **Legacy 1.0 C4 model (`workspace.dsl`):** [`workspace.dsl`](workspace.dsl) and the generated
> PNGs under [`diagrams/`](diagrams/) are the frozen 1.0 model, kept untouched until the legacy
> `c4-drift` check is retired.

Le modèle C4 de **Vectispire 2.0.0** (Rust + Dioxus 0.7) vit dans
[`workspace-rust.dsl`](workspace-rust.dsl) et est rendu ci-dessous aux niveaux 1, 2 et 3.

> **Modèle C4 1.0 figé (`workspace.dsl`) :** [`workspace.dsl`](workspace.dsl) et les PNG générés
> dans [`diagrams/`](diagrams/) correspondent au modèle 1.0 figé, conservés intacts jusqu'au retrait
> de la vérification `c4-drift`.

---

## Level 1 — System context / Niveau 1 — Contexte système

```mermaid
flowchart TB
    ANALYST["Security Analyst / Admin<br/>Triage, checklists, compliance, admin"]
    DEV["Software Developer<br/>Findings & remediation"]
    AUD["Auditor<br/>Audit trail, coverage & offline verification"]
    CI["CI/CD Pipeline<br/>POST /api/v1/gate, SARIF/SBOM imports"]
    IDP["Identity Provider<br/>OIDC & SCIM 2.0"]

    VS["Vectispire 2.0.0 Platform<br/>Axum Control Plane, Dioxus 0.7 WASM UI,<br/>Agent, Scanners, Offline Verifier"]

    FEEDS["External Threat Feeds & Forges<br/>CISA KEV, EPSS, endoflife.date, GitHub/GitLab"]
    HOOKS["Notifications, Trackers & SIEM<br/>Webhooks, Mail, Jira/GitLab/GitHub/ServiceNow, Syslog"]
    VAULT["HashiCorp Vault Transit<br/>Optional external KMS custody"]
    CLAM["ClamAV clamd<br/>Optional upload malware screening"]
    TSA["RFC 3161 TSA<br/>Optional audit head timestamping"]

    ANALYST -->|HTTPS| VS
    DEV -->|HTTPS| VS
    AUD -->|HTTPS & CLI| VS
    CI -->|HTTPS API Key| VS
    IDP -->|OIDC / SCIM| VS

    VS -->|"Pinned HTTPS (OutboundGuard)"| FEEDS
    VS -->|"Pinned HTTPS / STARTTLS / Syslog TLS"| HOOKS
    VS -->|"Vault Transit API"| VAULT
    VS -->|"zINSTREAM (InternalRequired)"| CLAM
    VS -->|"RFC 3161 DER"| TSA
```

## Level 2 — Containers / Niveau 2 — Conteneurs

```mermaid
flowchart TB
    USER["Analyst / Developer / Auditor Browser"]
    CI["CI/CD & SCIM Clients"]

    subgraph vs["Vectispire Platform 2.0.0"]
        UI["Dioxus 0.7 WASM UI<br/>(vectispire-ui · vectispire-contracts)"]
        API["Axum Control Plane<br/>(vectispire-server · Rust 2024)"]
        DB[("Database Engine<br/>MySQL 8.4/9.x or PostgreSQL 17/19<br/>Migrations V1–V14")]
        RT["Container Runtime<br/>Docker Socket Proxy / Kubernetes Pods"]
        AGENT["Vectispire Remote Agent<br/>(vectispire-agent · never storage)"]
        VERIFY["Offline Auditor Verifier<br/>(vectispire-verify · no DB, no network)"]
    end

    USER -->|"HTTPS (same origin)"| UI
    UI -->|"/api/v1 JSON"| API
    CI -->|"/api/v1, /scim/v2"| API
    API -->|"sqlx 0.9 (TLS)"| DB
    API -->|"BuiltInWorker & Reports"| RT
    AGENT -->|"HTTPS long-poll /api/v1/agent/*<br/>X25519 + Ed25519"| API
    AGENT -->|"ContainerExecutor"| RT
    VERIFY -.->|"Verifies signed bundles & audit log offline"| USER
```

## Level 3 — Control plane components & 14-crate workspace / Niveau 3 — Composants du plan de contrôle & workspace des 14 crates

```mermaid
flowchart TB
    subgraph server["vectispire-server (Axum Control Plane)"]
        PIPE["pipeline.rs & auth.rs<br/>Load shedding (64 default), ReadBy,<br/>detach / detach_future, Caller&lt;R, A&gt;, CSP"]
        ROUTES["routes/* & openapi.rs<br/>Single router declaration → openapi.json"]
        SVC["Services (extract → service → map)<br/>accounts_service, mfa_service, scim_service,<br/>imports_service, forges/service, checklists/service"]
        JOBS["maintenance::JOBS (21 supervised jobs)<br/>Pulse, spawn_in_slot, LeaseKeeper, BuiltInWorker, Reports"]
        EGRESS["Pinned Outbound & Custody<br/>PinnedSender, OutboundGuard, Kms, clamd, syslog, mail"]
    end

    subgraph crates["Workspace Crates"]
        KERN["vectispire-kernel<br/>Secret, Lenient, Instant"]
        CONT["vectispire-contracts<br/>Wire DTOs & validators"]
        CRYP["vectispire-crypto<br/>AEAD, Argon2id, Ed25519/X25519/P-256"]
        DOM["vectispire-domain (facade)<br/>platform → findings → assessment → delivery<br/>(127 modules, 0 cycles)"]
        STOR["vectispire-storage (ONLY sqlx crate)<br/>Typed queries, V1–V14, java_import"]
        SCAN["vectispire-scanning (NEVER storage)<br/>git/ssh clone, Docker/K8s executors, excerpts"]
    end

    PIPE --> ROUTES --> SVC
    JOBS --> SVC
    SVC --> DOM
    SVC --> STOR
    SVC --> EGRESS
    JOBS --> SCAN
    STOR --> DOM
    SCAN --> DOM
    DOM --> CONT --> KERN
    CRYP --> KERN
    SVC --> CRYP
```

---

## Browsing `workspace-rust.dsl` interactively / Explorer `workspace-rust.dsl`

Structurizr Lite can render `workspace-rust.dsl` locally:

```bash
docker run --rm -it -p 8080:8080 \
  -v "$(pwd)/docs/architecture/c4:/structurizr" \
  -e STRUCTURIZR_WORKSPACE_FILENAME=workspace-rust \
  structurizr/lite
```

Then open `http://localhost:8080`. / Puis ouvrez `http://localhost:8080`.
