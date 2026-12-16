# Handoff Backend → Branche UI (Refacto écrans Vectispire 2.0.0)

Ce document résume les évolutions ajoutées sur la branche `rust-2` (contrats, domaine, stockage, scanners et règles OWASP) pour que la refonte UI en cours intègre les nouveaux comportements sans régression ni surprise au merge.

> **Aucun fichier sous `vectispire-rust/crates/vectispire-ui/` n’a été modifié sur `rust-2`**, afin d’éviter tout conflit avec la refacto des écrans.

---

## 1. Point d’attention immédiat au merge (`vectispire-contracts`)

Dans `crates/vectispire-contracts/src/owasp/coverage.rs`, la structure `Measurement` a gagné un champ :

```rust
pub struct Measurement {
    pub end_of_life_enabled: bool,
    pub code_analysis_enabled: bool,
    pub open_by_type: BTreeMap<FindingType, i64>,
    pub declared_by_rules: BTreeSet<String>,
    pub open_by_category: BTreeMap<String, i64>,
    /// Open SARIF findings (`plugin` and `imported`) carrying an OWASP 2021 category or mapped CWE.
    pub open_external_by_category: BTreeMap<String, i64>,
}
```

- **Action côté UI si besoin :** `Measurement` dérive `Default`. Si la branche UI construit `Measurement { ... }` littéralement dans un test ou une fixture, ajouter `open_external_by_category: BTreeMap::new()` ou `..Measurement::default()`.
- **Schémas HTTP / JSON :** `DeclaredGrid`, `DeclaredCoverageLine`, `CoverageReason`, `WeeklyCoverage` et `contracts/openapi.json` **n’ont pas changé de contrat filaire**. Tous les appels existants dans `vectispire-ui/src/api/owasp.rs` restent 100 % compatibles.

---

## 2. Nouveautés pour l’écran `/owasp` (OWASP Top 10:2021)

### 2.1 Alimentation sans IA via Plugins et Imports CI SARIF 2.1.0

Le backend extrait maintenant la catégorie OWASP 2021 (et/ou mappe les CWE) depuis les rapports SARIF 2.1.0 pour :
- **`FindingType::Plugin`** (type filaire `"plugin"` — plugins Docker/OCI)
- **`FindingType::Imported`** (type filaire `"imported"` — imports SARIF CI/CD)

Propriétés lues dans les résultats/règles SARIF : `owasp`, `owasp_category`, `owaspCategory`, `tags`, `cwe`, `cwes`, `cwe_id`, `cweId`, `result.taxa` et `rule.relationships`.

Conséquences directes sur l’UI :
1. **`GET /api/v1/owasp/coverage` (`DeclaredGrid`)** et **`/api/v1/owasp/coverage/export.csv`** :
   - Les constats ouverts `plugin` et `imported` catégorisés font passer la ligne correspondante en **`State::Findings`** (`ReasonCode::OpenFindings`) et s’ajoutent à `line.findings`, **même si aucune règle SAST Semgrep n’est installée**.
   - **Important côté métier (ne pas tromper l’utilisateur dans les tooltips/états) :** quand `open_external_by_category` vaut `0` pour une catégorie sans règle SAST ni type intégré (`A01`–`A04`, `A08`–`A10`), un plugin ou import SARIF ne permet pas de conclure « Rien trouvé » (`State::NoFinding`) — la catégorie reste `NotCovered` / `NotMeasured`.
2. **`GET /api/v1/owasp/coverage/weekly` (`WeeklyCoverage`)** :
   - Les flux hebdomadaires (`open`, `opened`, `resolved`, `reopened`) incluent désormais `sast`, `plugin` et `imported` via `placement_with_sarif`.
3. **Drill-down vers `/issues` (`GET /api/v1/issues?owasp_category=A0X&unsettled=true`)** :
   - Le filtre `owasp_category` retourne désormais `sast`, `plugin` et `imported` (en plus des types intégrés `iac` → `A05`, `vulnerability`/`eol` → `A06`, `secret` → `A07`).
   - Le lien existant dans `OwaspGridTable` (`category_filter(line.id, true)`) ouvre donc automatiquement la bonne liste filtrée, avec les constats de plugins et d’imports inclus.
   - **Point UI sur `/issues` :** penser à vérifier que les badges/filtres par type d’issue mettent bien en valeur les types `plugin` et `imported` (et éventuellement leur outil / catégorie OWASP) lors du drill-down depuis `/owasp`.

### 2.2 Pack Semgrep OWASP curé (non préinstallé par défaut)

- Un pack curé multi-langages (`java`, `csharp`, `python`, `rust`, `yaml`) est disponible dans `vectispire-rust/rules/owasp-pack/`.
- **Choix d’architecture conservé :** ce pack n’est **pas** embarqué dans `BUNDLED`. Une instance neuve démarre toujours avec `CoverageState::Unconfigured` dans `/rules` (une seule règle livrée) jusqu’à ce que l’administrateur importe des règles SAST, active un plugin SARIF ou importe des rapports SARIF CI.
- **Suggestion UX pour la refacto `/owasp` & `/rules` :** dans les états vides ou bandeaux d’aide (`NotCovered` / `CodeAnalysisOff`), expliquer clairement les **trois moyens déterministes (sans IA)** d’alimenter la grille OWASP :
  1. Importer des règles Semgrep (par ex. `rules/owasp-pack/` pour Java/Spring, C#, Python, Rust),
  2. Activer des plugins SARIF enrichis OWASP/CWE (`/plugins`),
  3. Importer des rapports SARIF 2.1.0 en CI (`POST /api/v1/.../imports`).

---

## 3. Nouveautés côté Dépôts, Découverte d’API & Plugins

### 3.1 Écran Dépôts (`manifestes` & `endpoints`)

- **Manifestes (`Cargo.toml`) :** `vectispire-scanning/src/manifest.rs` extrait désormais le type **`"cargo"`** (`Cargo.toml`).
  - *À vérifier dans l’UI Dépôt / Inventaire :* si un composant mappe les `manifest.kind` (`"maven"`, `"gradle"`, `"npm"`, `"cargo"`, etc.) vers une icône ou un libellé lisible, prévoir explicitement `"cargo"` (`Cargo / Rust`).
- **Surface d’API (`api_discovery.rs`) :** la découverte d’endpoints extrait maintenant :
  - **Rust** : routes **Axum** et **Actix-web** (avec détection d’authentification au niveau route/méthode),
  - **C#** : contrôleurs **ASP.NET Core** (`[Route]`, `[HttpGet/Post/Put/Patch/Delete]`, `[Authorize]`, `[AllowAnonymous]`).
  - Les routes existantes d’attaque/surface d’API (`repository_apis`) exposent automatiquement ces nouveaux endpoints sans changement de contrat.

### 3.2 Écran Plugins (`/plugins`)

Quatre gabarits de plugins multi-architecture (`linux/amd64`, `linux/arm64`, non-root, `--network none`) sont fournis sous `vectispire-rust/plugins/` :
- `cicd-zizmor` (GitHub Actions / CI-CD — taggé `A08` / `CWE-*`)
- `rust-rustsec` (advisories Rust — taggé `A06`)
- `java-pmd` (analyse source Java PMD 7 — taggé `A02` / `CWE-*`)
- `csharp-devskim` (sécurité source .NET / multi-langage Microsoft DevSkim — taggé OWASP 2021 / `CWE-*`)

Chaque plugin produit un fichier `results.sarif` avec tags `OWASP-A0X:2021` et `CWE-*`, consommé nativement par Vectispire et reflété sur `/owasp`.

---

## 4. Checklist rapide pour l’agent / dev UI

- [ ] Vérifier la compilation `vectispire-ui` (host + `wasm32`) après merge de `Measurement.open_external_by_category`.
- [ ] Vérifier le rendu du drill-down `/owasp` → `/issues?owasp_category=A0X&unsettled=true` avec des constats `plugin` et `imported`.
- [ ] Adapter si nécessaire les textes d’aide / empty states de `/owasp` (`vectispire-ui/src/i18n/owasp.rs`) pour refléter les 3 sources (règles Semgrep, plugins SARIF, imports CI SARIF) sans supposer que des règles SAST sont actives par défaut.
- [ ] Vérifier l’affichage du type de manifeste `"cargo"` et des endpoints Rust / C# dans la fiche dépôt.
