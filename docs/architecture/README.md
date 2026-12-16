# Vectispire Architecture Documentation / Documentation d'Architecture

Bienvenue dans la documentation d'architecture de Vectispire (**2.0.0 — Rust + Dioxus 0.7**). Veuillez choisir votre langue / Please select your preferred language:

Emoji appear on these index pages and nowhere else: a page that carries an argument carries no
decoration. / Les emoji figurent sur ces pages d'index et nulle part ailleurs : une page qui porte
un argument ne porte pas de décoration.

> **Vectispire 2.0.0** runs in Rust under [`vectispire-rust/`](../../vectispire-rust/ARCHITECTURE.md) — Axum control plane (`vectispire-server`), `sqlx` 0.9 storage (`vectispire-storage`), Dioxus 0.7 WASM UI (`vectispire-ui`), standalone remote agent (`vectispire-agent`), shared scanner executor (`vectispire-scanning`), and offline auditor verifier (`vectispire-verify`). Legacy 1.0 (Java) databases are migrated once offline via `vectispire migrate` against the frozen Flyway schema copy inside `vectispire-rust/crates/vectispire-storage/java-flyway/`.
>
> **Vectispire 2.0.0** est implémenté en Rust dans [`vectispire-rust/`](../../vectispire-rust/ARCHITECTURE.md) — plan de contrôle Axum (`vectispire-server`), stockage `sqlx` 0.9 (`vectispire-storage`), interface WASM Dioxus 0.7 (`vectispire-ui`), agent distant autonome (`vectispire-agent`), exécuteur d'analyse partagé (`vectispire-scanning`) et vérificateur hors ligne pour auditeur (`vectispire-verify`). Les bases héritées 1.0 (Java) sont converties en une passe hors ligne par `vectispire migrate` à partir de la copie figée des migrations Flyway embarquée dans `vectispire-rust/crates/vectispire-storage/java-flyway/`.

---

### 🛡️ Sécurité, Modélisation C4 & Dossier d'Architecture
- 🛡️ **[Modélisation des Menaces STRIDE / Security Threat Model](security/README.md)**
- 🔐 **[Registre OWASP ASVS 5.0 (Rust 2.0.0) — EN](security/en/ASVS_RUST.en.md) · [FR](security/fr/ASVS_RUST.fr.md)**
- 📐 **[Diagrammes C4 / Structurizr DSL (Rust 2.0.0 & Java 1.0)](c4/README.md)**
- 📑 **[Dossier d'Architecture (Modèle Bertrand Florat - bflorat/modele-da)](bflorat/README.md)**
- 🦀 **[Architecture d'implémentation Rust / Rust Implementation Architecture (`vectispire-rust/ARCHITECTURE.md`)](../../vectispire-rust/ARCHITECTURE.md)**

---

### 🇬🇧 English Architecture Documentation
- 📘 **[Architecture Overview](en/README.md)**
  - [01 — Overview](en/01-overview.md)
  - [02 — Data Model](en/02-data-model.md)
  - [03 — Security](en/03-security.md)
  - [04 — Runtime and Deployment](en/04-runtime-and-deployment.md)
  - [05 — Modularity and the 14-Crate Graph](en/05-modularity.md)
  - [Architecture Decision Records (ADR)](en/decisions/)
  - [STRIDE Threat Model](security/en/STRIDE_THREAT_MODEL.en.md)
  - [OWASP ASVS 5.0 Register (Rust)](security/en/ASVS_RUST.en.md)
  - [C4 Structurizr DSL Models](c4/README.md) ([Rust 2.0.0](c4/workspace-rust.dsl) · [Java 1.0 frozen](c4/workspace.dsl))

---

### 🇫🇷 Documentation d'Architecture en Français
- 📕 **[Vue d'ensemble de l'Architecture](fr/README.md)**
  - [01 — Vue d'ensemble](fr/01-overview.md)
  - [02 — Modèle de données](fr/02-data-model.md)
  - [03 — Sécurité](fr/03-security.md)
  - [04 — Exécution et déploiement](fr/04-runtime-and-deployment.md)
  - [05 — Modularité et graphe des 14 crates](fr/05-modularity.md)
  - [Registre des Décisions d'Architecture (ADR)](fr/decisions/)
  - [Modélisation des Menaces STRIDE](security/fr/STRIDE_THREAT_MODEL.fr.md)
  - [Registre OWASP ASVS 5.0 (Rust)](security/fr/ASVS_RUST.fr.md)
  - [Modèles C4 Structurizr DSL](c4/README.md) ([Rust 2.0.0](c4/workspace-rust.dsl) · [Java 1.0 figé](c4/workspace.dsl))
