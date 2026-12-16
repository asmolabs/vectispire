# Vectispire Architecture (English)

This folder is written for **someone picking up the code** — not for a reviewer, not for a
committee. It answers three questions, in this order: how it is built, why it is built that way, and
what breaks if you change it without knowing.

> These documents describe **Vectispire 2.0.0**, implemented as a pure **Rust + Dioxus 0.7**
> workspace under [`vectispire-rust/`](../../../vectispire-rust/ARCHITECTURE.md): an Axum control
> plane (`vectispire-server`), `sqlx` 0.9 storage (`vectispire-storage`), a Dioxus 0.7 WebAssembly
> interface (`vectispire-ui`), a standalone remote agent (`vectispire-agent`), a shared scanning
> crate (`vectispire-scanning`), and an offline auditor verifier (`vectispire-verify`). Legacy
> Vectispire 1.0 (Java) databases are migrated once offline into a 2.0.0 database through
> `vectispire migrate` using the frozen Flyway schema copy inside
> `vectispire-rust/crates/vectispire-storage/java-flyway/`.

| Document | The question it answers |
|---|---|
| [01 — Overview](01-overview.md) | What does Vectispire 2.0.0 do, what are its 14 crates, and what path does a scan take? |
| [02 — Data model](02-data-model.md) | What is stored, why is a *finding* not an *issue*, and how do Rust's V1–V14 migrations work? |
| [03 — Security](03-security.md) | What are the trust boundaries, how do the compiler and runtime enforce them, and what is open? |
| [04 — Runtime and deployment](04-runtime-and-deployment.md) | Single binary, remote agents, load shedding, 21 supervised jobs, and graceful shutdown. |
| [05 — Modularity and the 14-Crate Graph](05-modularity.md) | How the 14-crate DAG, `deny.toml`, `area_graph`, `module_graph`, and footprint tests enforce modularity at compile time. |
| [Decision register](decisions/) | One page per structural decision, with the alternative that was rejected. |

Four further bodies of work live beside these chapters, and are reached from here rather than only
from the folder above — a reader who enters at this page should not have to guess that they exist.

| Where | What it is |
|---|---|
| [`vectispire-rust/ARCHITECTURE.md`](../../../vectispire-rust/ARCHITECTURE.md) | The implementation notebook for 2.0.0: every crate, every deliberate difference with Java 1.0, and the OWASP ASVS controls. |
| [STRIDE threat model](../security/en/STRIDE_THREAT_MODEL.en.md) | The formal threat analysis behind [03](03-security.md): one pass per STRIDE category, with the control that answers it. |
| [OWASP ASVS 5.0 register (Rust)](../security/en/ASVS_RUST.en.md) | The requirement-by-requirement ASVS level 2 register, naming the mechanism and the test for every control. |
| [C4 model](../c4/README.md) | The Rust 2.0.0 architecture in [`workspace-rust.dsl`](../c4/workspace-rust.dsl) and embedded Mermaid C4 diagrams, beside the frozen Java 1.0 [`workspace.dsl`](../c4/workspace.dsl). |
| [Architecture dossier](../bflorat/en/README.md) | The five views of the Bertrand Florat model — application, security, dimensioning, infrastructure, development. |

## Elsewhere in the documentation

- [`docs/en/SWITCH_TO_RUST.md`](../../en/SWITCH_TO_RUST.md) — offline conversion from a Java 1.0
  database (`vectispire migrate`), least-privilege schema upgrades (`vectispire upgrade-schema`), and
  rollback by backup.
- [`docs/en/RUNBOOK_RUST.md`](../../en/RUNBOOK_RUST.md) — operating the Rust control plane, agents,
  health probes, Prometheus metrics, and troubleshooting.
- [`docs/en/KEY_ROTATION_RUST.md`](../../en/KEY_ROTATION_RUST.md) — rotating `ENCRYPTION_KEY`
  (`vectispire reseal-secrets`) and HashiCorp Vault Transit tokens on a live deployment.
- [`docs/en/BACKUP_AND_RESTORE_RUST.md`](../../en/BACKUP_AND_RESTORE_RUST.md) — backing up the
  database, audit mirror, and keys, and verifying restores.
- [`docs/en/LOAD_TEST_RUST.md`](../../en/LOAD_TEST_RUST.md) — k6 load targets, pool-driven load
  shedding, and measured latencies on a 100,000-issue backlog.
- [`docs/en/ACCESSIBILITY_RUST.md`](../../en/ACCESSIBILITY_RUST.md) — WCAG 2.1 AA guarantees,
  axe-core checks, keyboard navigation, and contrast verification in `vectispire-ui`.
- [`docs/en/CI_RUST.md`](../../en/CI_RUST.md) — the Rust CI/CD pipeline (`rust.yml`, `zap-rust.yml`,
  `precision.yml`, `release-rust.yml`), upgrade drill, previous-agent check, and coverage floors.
- [`docs/en/PERSONAL_DATA.md`](../../en/PERSONAL_DATA.md) — GDPR data inventory, retention schedules,
  and in-place pseudonymisation of deleted accounts inside the chained audit log.
- [`docs/en/GETTING_STARTED.md`](../../en/GETTING_STARTED.md) — install and run.
- [`docs/en/TECHNICAL_DOCUMENTATION.md`](../../en/TECHNICAL_DOCUMENTATION.md) — reference for
  modules and settings.
- [`docs/en/DEPENDENCY_UPDATES.md`](../../en/DEPENDENCY_UPDATES.md) — advisory response SLAs and
  `cargo deny` supply-chain policy.
- [`docs/analysis/en/2026-08-06_credential_exposure_incident.en.md`](../../analysis/en/2026-08-06_credential_exposure_incident.en.md) — the note on the August 2026
  credential exposure. An account of what happened, not a procedure.
- [`docs/en/api/rest_api_reference.md`](../../en/api/rest_api_reference.md) — complete REST API
  endpoints reference (complemented by `GET /v3/api-docs` and `contracts/openapi.json`).
- [`docs/en/CI_CD_INTEGRATION.md`](../../en/CI_CD_INTEGRATION.md) — CI/CD integration guide &
  vectispire-cli runner.
- [`docs/en/TICKETING_INTEGRATION.md`](../../en/TICKETING_INTEGRATION.md) — bidirectional ticketing
  sync (Jira, GitLab, GitHub, ServiceNow).
- [`docs/en/NOTIFICATIONS_INTEGRATION.md`](../../en/NOTIFICATIONS_INTEGRATION.md) — alerts &
  webhooks integration (Discord, Slack, Microsoft Teams, Mail).
- [`docs/en/ATTACK_PATH_VISUALIZER.md`](../../en/ATTACK_PATH_VISUALIZER.md) — attack path
  heuristics and exposure views.
