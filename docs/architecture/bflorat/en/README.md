# Vectispire Architecture Document (Bertrand Florat Template — bflorat/modele-da)

> **On the register.** These five views follow an imposed template — numbered sections,
> tabulated requirements, a version and a status. They read differently from the rest of the
> architecture folder because the template says so, not because the project changed.

This directory contains the English version of the **Architecture Document (DA)** for **Vectispire 2.0.0**
(Rust control plane, agent, offline verifier, and Dioxus 0.7 WebAssembly interface), written according
to the standardized **[`bflorat/modele-da`](https://github.com/bflorat/modele-da)** (Bertrand Florat)
template.

This template is structured around **5 self-contained Business & Technical Views**:

---

## 📑 Architecture Document Summary (English)

| N° | Architecture View | Markdown Document | Scope & Description |
|---|---|---|---|
| **01** | **Application View** | [`01_application_view.md`](01_application_view.md) | 14-crate Rust architecture (Axum / Dioxus 0.7 WASM / 4-area domain), generated OpenAPI 3.1 API, `Finding` vs `Issue` reconciliation, V1–V19 SQL schema & `vectispire migrate`. |
| **02** | **Security View** | [`02_security_view.md`](02_security_view.md) | Memory safety (`#![forbid(unsafe_code)]`), `Secret`, Argon2id + HIBP, second factor owed by every role but the plain account, `Visibility` 404-never-403, `AuditReader` stealth confinement, 14 sealed stores (AES-256-GCM / Vault Transit), X25519/Ed25519 agent sealing, `PinnedSender` SSRF defense, SHA-256 audit chain + mirror + RFC 3161 TSA, CSP. |
| **03** | **Dimensioning & Perf.** | [`03_dimensioning_view.md`](03_dimensioning_view.md) | Class-isolated load shedding (`pipeline.rs`), `ReadBy` & `detach`, `MemoryBudget`, `BoundedOutput`, `t_leader_lease` & `t_rate_window`, retention purges & GDPR `erasure`, WASM release budgets. |
| **04** | **Infrastructure & Deployment** | [`04_infrastructure_view.md`](04_infrastructure_view.md) | Single-binary control plane, remote `vectispire-agent` (Docker & Kubernetes), `vectispire-verify`, two database families (MySQL 8.4 LTS / 9.x and PostgreSQL 17 / 19) via `sqlx` 0.9, Helm chart, `docker-compose.yml`, separated liveness/readiness & Prometheus scrape token. |
| **05** | **Development & Operations** | [`05_development_view.md`](05_development_view.md) | Rust edition 2024 (`1.99.1`), 14-crate DAG enforced by `cargo-deny` & graph tests, CI/CD (`rust.yml`, `zap-rust.yml`, `precision.yml`, `release-rust.yml`), coverage floors, operational drills & runbooks. |
