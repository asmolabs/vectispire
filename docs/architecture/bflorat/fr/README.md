# Dossier d'Architecture Vectispire (Modèle Bertrand Florat — bflorat/modele-da)

> **Sur le registre.** Ces cinq vues suivent un gabarit imposé — sections numérotées,
> exigences tabulées, une version et un statut. Elles se lisent autrement que le reste du
> dossier d'architecture parce que le gabarit l'impose, pas parce que le projet a changé.

Ce répertoire contient le **Dossier d'Architecture (DA)** de **Vectispire 2.0.0** (plan de contrôle,
agent, vérificateur hors ligne en Rust et interface Dioxus 0.7 WebAssembly) en version française,
rédigé selon le modèle standardisé **[`bflorat/modele-da`](https://github.com/bflorat/modele-da)**
(Bertrand Florat).

Ce modèle s'appuie sur une approche documentaire structurée en **5 Vues Métier et Techniques
auto-porteuses** :

---

## 📑 Sommaire du Dossier d'Architecture (Français)

| N° | Vue d'Architecture | Document Markdown | Périmètre & Description |
|---|---|---|---|
| **01** | **Vue Applicative** | [`01_vue_applicative.md`](01_vue_applicative.md) | Architecture Rust en 14 crates (Axum / Dioxus 0.7 WASM / domaine en 4 aires), API OpenAPI 3.1 générée, rapprochement `Finding` vs `Issue`, schéma SQL V1–V19 et `vectispire migrate`. |
| **02** | **Vue Sécurité** | [`02_vue_securite.md`](02_vue_securite.md) | Sûreté mémoire (`#![forbid(unsafe_code)]`), `Secret`, Argon2id + HIBP, second facteur dû par tous les rôles sauf le compte simple, `Visibility` 404-jamais-403, confinement furtif `AuditReader`, 14 magasins scellés (AES-256-GCM / Vault Transit), scellement agent X25519/Ed25519, défense SSRF `PinnedSender`, chaîne d'audit SHA-256 + miroir + horodatage RFC 3161, CSP. |
| **03** | **Vue Dimensionnement & Perf.** | [`03_vue_dimensionnement.md`](03_vue_dimensionnement.md) | Délestage isolé par classe (`pipeline.rs`), `ReadBy` et `detach`, `MemoryBudget`, `BoundedOutput`, `t_leader_lease` et `t_rate_window`, purges de rétention et effacement RGPD (`erasure`), budgets WebAssembly. |
| **04** | **Vue Infrastructure & Déploiement** | [`04_vue_infrastructure.md`](04_vue_infrastructure.md) | Binaire unique de plan de contrôle, agent distant `vectispire-agent` (Docker et Kubernetes), `vectispire-verify`, deux familles de bases de données (MySQL 8.4 LTS / 9.x et PostgreSQL 17 / 19) via `sqlx` 0.9, chart Helm, `docker-compose.yml`, sondes liveness/readiness séparées et jeton Prometheus. |
| **05** | **Vue Développement & Exploitation** | [`05_vue_developpement.md`](05_vue_developpement.md) | Rust édition 2024 (`1.99.1`), graphe acyclique à 14 crates vérifié par `cargo-deny` et tests de graphe, chaîne CI/CD (`rust.yml`, `zap-rust.yml`, `precision.yml`, `release-rust.yml`), planchers de couverture, exercices et runbooks d'exploitation. |
