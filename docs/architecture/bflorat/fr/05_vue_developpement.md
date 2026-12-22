# Dossier d'Architecture — 05. Vue Développement & Exploitation

* **Projet :** Vectispire — ASPM & Control Plane de Sécurité (2.0.0 — Rust + Dioxus 0.7)
* **Modèle :** `bflorat/modele-da` — Modèle de Dossier d'Architecture (Bertrand Florat)
* **Statut :** Validé · **Version :** 2.0

---

## 1. Environnement de Développement & Stack Technique

| Composant | Technologie & Version | Outil de Build & Gestionnaire |
|---|---|---|
| **Plan de Contrôle & Agent** | Rust édition 2024 (`rustc 1.99.1` épinglé dans `rust-toolchain.toml`), Axum 0.8, Tokio | Workspace Cargo (14 crates, resolver v3, `Cargo.lock`) |
| **Couche Données** | `sqlx` 0.9 (`tls-rustls-ring-webpki`, `mysql-rsa`) — MySQL 8.4 LTS / 9.x & PostgreSQL 17 / 19 | SQL natif (`schema/{common,mysql,postgresql}/`, `scripts/test-databases.sh`) |
| **Interface Navigateur** | Dioxus 0.7 (`0.7.10`), `wasm32-unknown-unknown`, design system CSS (`vectispire.css`) | `dx` (`dioxus-cli`), `wasm-bindgen-cli`, `wasm-opt`, `esbuild` (`security/tools.txt`) |
| **Tests d'Architecture & Graphe** | `cargo-deny`, `area_graph.rs`, `module_graph.rs`, `light.rs`, `footprint.rs`, `isolation.rs` | `cargo test --workspace` & `cargo deny check` |
| **Suites d'Intégration** | Serveurs réels MySQL (8.4/9.4), PostgreSQL (17/19), Docker, k3s, Vault, `clamd`, Playwright | `scripts/test-{databases,docker,kubernetes,vault,clamav,browser,image}.sh` |

---

## 2. Contraintes d'Architecture & Validation Automatisée (DAG à 14 Crates)

Plutôt que des contrôles par réflexion à l'exécution, Vectispire 2.0.0 encode ses frontières
architecturales directement dans le graphe Cargo et les portes de compilation :

```
vectispire-kernel  ◄──  vectispire-crypto
       ▲                       ▲
       ├── vectispire-contracts ◄── vectispire-ui (wasm32 ; domaine en dev-tests seuls)
       │
       └── vectispire-domain-platform
                  ▲
           vectispire-domain-findings
                  ▲
           vectispire-domain-assessment
                  ▲
           vectispire-domain-delivery
                  ▲
           vectispire-domain (façade de réexport)
             ▲       ▲       ▲
             │       │       └── vectispire-verify (zéro storage, zéro runtime, zéro réseau)
             │       └── vectispire-scanning ◄── vectispire-agent (zéro SQL)
             │                   ▲
       vectispire-storage ◄── vectispire-server (le worker intégré lie vectispire-scanning)
```

### 2.1 Portes Automatisées de Graphe, Pureté & Lint
- **`deny.toml` (`cargo deny check`)** : Interdit `sqlx` et les pilotes `sqlx-*` hors de
  `vectispire-storage` ; interdit `vectispire-storage` hors de `vectispire-server` ; impose l'ordre
  strict entre les 4 aires du domaine (`platform` → `findings` → `assessment` → `delivery`) et le
  passage obligatoire par la façade `vectispire-domain` ; refuse `multiple-versions` (hors
  exceptions documentées de proc-macros/transitives), les crates retirées (`yanked`) et non
  maintenues (`unmaintained`).
- **`vectispire-domain/tests/area_graph.rs` & `module_graph.rs`** : Contrôle la hiérarchie des 4
  aires via `cargo metadata` (dépendances de test incluses) et exécute l'algorithme de **Tarjan
  (composantes fortement connexes)** sur tous les modules de premier niveau du domaine en imposant
  **0 cycle** (`ALLOWED = &[]`).
- **`vectispire-kernel/tests/light.rs`** : Impose une liste blanche stricte sur le graphe transitif
  de `vectispire-kernel` afin que la compilation `wasm32` n'embarque ni framework ni source
  d'entropie superflue.
- **`footprint.rs` (`vectispire-contracts`, `vectispire-ui`, `vectispire-verify`)** : Garantit que
  `contracts` n'ajoute rien au graphe de `kernel`, que `ui` ne lie aucune crate serveur ou domaine
  en `wasm32` et que `verify` ne contient aucune crate SQL, Tokio, HTTP, TLS ou UI.
- **`vectispire-agent/tests/isolation.rs`** : Inspecte `cargo tree --all-features --target all` sur
  `vectispire-agent` et `vectispire-scanning`, échouant sur tout chemin transitif vers
  `vectispire-storage`, `sqlx` ou un pilote SQL
  ([ADR 0003](../../fr/decisions/0003-long-polling-for-agents.md)).
- **Lints du Workspace** : `unsafe_code = "forbid"`, Clippy `unwrap_used`/`expect_used`/`panic`
  interdits, `unreachable_pub` sur les crates pour minimiser la surface publique, les lints de
  conversion numérique, et `allow_attributes` : une exception est un `#[expect]`, qui échoue dès
  qu'elle n'excuse plus rien.

---

## 3. Chaîne d'Intégration Continue (CI/CD) & Sécurité Supply Chain

Le pipeline Rust est défini dans [`.github/workflows/`](../../../../.github/workflows/) à travers
quatre workflows dédiés, à côté de [`docs.yml`](../../../../.github/workflows/docs.yml), qui construit
le guide utilisateur sur `rust-2` et les pull requests et ne le publie que depuis un tag `v2.*` :

```mermaid
flowchart LR
    Push["Push rust-2 / PR"] --> Checks["rust.yml : secrets, api-compat, checks (fmt/clippy/test/deny/ASVS/SBOM)"]
    Checks --> Vuln["vulnerabilities (Grype)"]
    Push --> Runtime["databases (MySQL 8.4/9.4, PG 17/19, cross), coverage, docker, k8s, vault, clamav, browser"]
    Runtime --> Drills["image, restore, previous-agent, upgrade-drill"]
    Nightly["Planifié / Manuel"] --> ZAP["zap-rust.yml (OWASP ZAP + inter-comptes)"]
    Nightly --> Precision["precision.yml (Benchmark / Juice Shop / WebGoat)"]
    Tag["Tag v2.*"] --> Release["release-rust.yml (Build à froid + signature Sigstore, ne déplace jamais latest)"]
```

1. **[`rust.yml`](../../../../.github/workflows/rust.yml)** :
   - `secrets` : Scan `gitleaks` sur tout l'historique, refusant toute exécution à 0 commit lu.
   - `api-compat` : Exécute `scripts/api-compat.sh` (`oasdiff`) comparant `contracts/openapi.json`
     au dernier tag `v2.*` (`contracts/accepted-breaks.txt`).
   - `checks` : Formatage, Clippy (`-D warnings` avec toutes les features de test), build et tests
     workspace, `cargo-deny`, registre ASVS (`register.py --check` +
     `scripts/check-asvs-published.py`) et génération par `cargo-cyclonedx` des SBOM **CycloneDX
     1.5** pour serveur, agent et UI.
   - `vulnerabilities` : Audite les trois SBOM avec **Grype** épinglé par condensé (zéro
     vulnérabilité High/Critical corrigeable).
   - `browser` : Compile `vectispire-ui` (`dx build --release --features web`, `NO_DOWNLOADS=1`),
     vérifie l'absence de `<script>`/`<style>` en ligne, contrôle les budgets brut (`9 300 000 o`)
     et Brotli (`2 177 000 o`) et exécute Playwright + `axe-core` WCAG 2.1 AA en thèmes clair et
     sombre.
   - `databases` : Exécute `scripts/test-databases.sh` sur les deux familles de bases de données
     (`mysql`, `mysql84`, `postgres17`, `postgres19`, plus les tests `cross`).
   - `coverage` : Mesure la couverture par crate via `cargo-llvm-cov` face à `coverage-floors.txt`,
     refusant toute baisse de plancher sans motif explicite.
   - `kubernetes`, `docker`, `vault`, `clamav` : Lance les suites réelles contre k3s (`restricted`),
     Docker + images scanners épinglées, HashiCorp Vault Transit et `clamd`.
   - `image`, `restore`, `previous-agent`, `upgrade-drill` : Démarre les images construites
     (`scripts/test-image.sh`), exécute les exercices de sauvegarde/restauration avec rotation de
     clés (`scripts/restore-drill.sh`), teste l'agent de la release `v2.*` précédente vérifié par
     cosign (`scripts/previous-agent.sh`) et valide l'absence de perte de données lors des montées
     de schéma (`scripts/upgrade-drill.sh`).
2. **[`zap-rust.yml`](../../../../.github/workflows/zap-rust.yml)** : Scan actif et passif OWASP
   ZAP sur l'image MySQL, complété par la vérification d'isolation 404 inter-comptes
   (`scripts/zap-scan.sh`).
3. **[`precision.yml`](../../../../.github/workflows/precision.yml)** : Mesure la précision des
   scanners sur des commits épinglés d'OWASP Benchmark, Juice Shop et WebGoat
   (`vectispire-precision`).
4. **[`release-rust.yml`](../../../../.github/workflows/release-rust.yml)** : Déclenché sur les
   tags `v2.*` ; applique la [décision 0047](../../fr/decisions/0047-patch-releases-carry-no-migration.md)
   (aucune migration dans un correctif), compile à froid images et binaires autonomes (dont
   `vectispire-verify`), signe sans clé via Sigstore, joint le rapport de précision et met à jour
   les tags glissants `2` / `2.Y` sans **jamais déplacer `latest`**.

---

## 4. Procédures d'Exploitation & Commandes de Maintenance

### 4.1 Guides d'Exploitation
* **Runbook d'Exploitation** : [`RUNBOOK_RUST.fr.md`](../../../fr/RUNBOOK_RUST.fr.md)
* **Rotation des Clés & Jeton Vault** : [`KEY_ROTATION_RUST.fr.md`](../../../fr/KEY_ROTATION_RUST.fr.md)
* **Sauvegarde & Restauration** : [`BACKUP_AND_RESTORE_RUST.fr.md`](../../../fr/BACKUP_AND_RESTORE_RUST.fr.md)
* **Bascule Hors Ligne depuis Java 1.0** : [`SWITCH_TO_RUST.fr.md`](../../../fr/SWITCH_TO_RUST.fr.md)

### 4.2 Compilation, Tests & Sous-Commandes CLI
```bash
# Tests workspace purs et portes d'architecture (sans base de données)
cd vectispire-rust && cargo test --workspace --locked

# Campagne d'intégration SGBD (MySQL 9.4, MySQL 8.4 LTS, PostgreSQL 17, PostgreSQL 19, cross)
cd vectispire-rust && ./scripts/test-databases.sh mysql

# Build WebAssembly de l'interface Dioxus 0.7
cd vectispire-rust/crates/vectispire-ui && dx build --release --features web --locked --debug-symbols false

# Sous-commandes d'exploitation du plan de contrôle
vectispire migrate --from <url_bdd_java_v106> --to <url_bdd_rust_vide>
vectispire upgrade-schema
vectispire reseal-secrets [--check]
vectispire reset-second-factor <utilisateur> --confirm <utilisateur> [--force]
vectispire verify <dossier_ou_archive> --key <cle_publique.pub> [--json]
```
