# Dossier d'Architecture — 01. Vue Applicative

* **Projet :** Vectispire — ASPM & Control Plane de Sécurité (2.0.0 — Rust + Dioxus 0.7)
* **Modèle :** `bflorat/modele-da` — Modèle de Dossier d'Architecture (Bertrand Florat)
* **Statut :** Validé · **Version :** 2.0

---

## 1. Description Générale & Périmètre Applicatif

Vectispire est une plateforme d'**Application Security Posture Management (ASPM)** et d'attestation
de conformité. Son rôle est de surveiller de manière continue la sécurité applicative de cibles
(dépôts Git et images de conteneurs Docker), d'agréger les résultats issus de multiples scanners
(SCA, Secrets, IaC, SAST et plugins personnalisés) et de suivre les vulnérabilités d'un scan à
l'autre sous forme de **backlog réconcilié**.

À compter de la version **2.0.0**, Vectispire est implémenté en **Rust** (édition 2024) avec une
interface WebAssembly **Dioxus 0.7**, compilés au sein d'un workspace de 14 crates sous
[`vectispire-rust/`](../../../../vectispire-rust/ARCHITECTURE.md).

### 1.1 Objectifs Fonctionnels Majeurs
1. **Inventaire SBOM & Analyse de Vulnérabilités (SCA)** : Inventaire des composants et détection
   de CVE via Syft & Grype, enrichis par les flux EPSS et CISA KEV, avec exports CycloneDX 1.5 et
   OpenVEX.
2. **Détection de Secrets** : Gitleaks avec règles imposées côté serveur (y compris le signalement
   des suppressions en ligne via `--ignore-gitleaks-allow`), dédupliqué par `FindingIdentity::fingerprint`. Un
   seul moteur, délibérément — [décision 0015](../../fr/decisions/0015-one-secrets-engine.md).
3. **Analyse IaC & SAST** : Analyse de la configuration d'infrastructure (Checkov) et du code source
   (Semgrep, exécuté systématiquement sur chaque analyse de dépôt en 2.0.0, avec signalement
   `--disable-nosem`).
4. **Checklists de Sécurité & Dossiers de Preuves** : Checklists de conformité interactives
   ([décision 0032](../../fr/decisions/0032-security-checklists.md)), mesures automatisées et
   suggestions assistées par IA où le modèle suggère et l'humain tranche, assemblées en archives de
   preuves signées.
5. **Quality Gate & Attestation CI/CD** : Moteur de décision déterministe (`POST /api/v1/gate`),
   registre des verdicts persisté et attestations in-toto des analyses.
6. **Conformité Réglementaire & Packs d'Audit** : Matrices de conformité globales et par cible
   pour **6 référentiels** (NIS 2, DORA, ISO 27001, PCI-DSS v4.0, Cyber Resilience Act européen et
   SOC 2) avec **24 contrôles** répartis en **7 catégories** (complétés par la Déclaration
   d'Applicabilité, le périmètre certifié et la couverture OWASP).
7. **Comparateur SBOM, Surface d'Attaque & Remédiation** : Comparaison différentielle de SBOM,
   analyse du rayon d'impact et des chemins d'attaque, découverte d'API confrontée aux contrats
   OpenAPI, estimation de la dette de sécurité et classement des montées de version à fort impact.
8. **Découverte de Forges, Trackers & Plugins de Rapports** : Intégration automatisée de dépôts
   depuis GitLab et GitHub ([décision 0037](../../fr/decisions/0037-discovering-repositories-at-setup.md)),
   synchronisation bidirectionnelle avec les gestionnaires de tickets et plugins de rapports en
   conteneurs signés ([décision 0035](../../fr/decisions/0035-report-plugins.md)).

---

## 2. Découpage en Composants Applicatifs

```mermaid
flowchart TB
    subgraph Frontend["Interface Navigateur (vectispire-ui · wasm32)"]
        UI["SPA WebAssembly Dioxus 0.7<br/>(68 routes applicatives, thèmes clair/sombre, WCAG 2.1 AA)"]
        ContractsUI["vectispire-contracts<br/>(Vues & requêtes partagées)"]
        UI --> ContractsUI
    end

    subgraph ControlPlane["Plan de Contrôle (vectispire-server · Axum 0.8)"]
        API["Routeur Axum Typé & OpenAPI 3.1<br/>(318 chemins / 387 opérations)"]
        Domain["Domaine Pur en 4 Aires via vectispire-domain<br/>(platform → findings → assessment → delivery)"]
        Crypto["vectispire-crypto<br/>(AEAD, Argon2id, Ed25519, X25519, P-256, RFC 3161)"]
        Storage["vectispire-storage (sqlx 0.9)<br/>(MySQL 8.4/9.x & PostgreSQL 17/19 · V1–V19)"]
        API --> Domain
        API --> Crypto
        API --> Storage
        Storage --> Domain
    end

    subgraph Execution["Exécution des Analyses & Vérification"]
        Scanning["vectispire-scanning<br/>(Exécuteurs Docker & Kubernetes, MemoryBudget, BoundedOutput)"]
        Agent["vectispire-agent<br/>(Binaire distant Long-Polling, zéro SQL)"]
        Verifier["vectispire-verify<br/>(CLI & bibliothèque d'audit hors ligne)"]
        Scanning --> Domain
        Agent --> Scanning
        Agent --> Crypto
        Verifier --> Domain
        Verifier --> Crypto
    end

    UI -->|"HTTPS / JSON (/api/v1/*)"| API
    API -.->|"Worker intégré & exécuteur de rapports"| Scanning
    Agent -->|"HTTPS Long-Polling (/api/v1/agent/*)"| API
```

### 2.1 Crates Applicatives Principales (14 Crates)

- **`vectispire-kernel`** : Vocabulaire feuille partagé entre l'hôte et `wasm32` (`Instant`,
  `Secret(Zeroizing<String>)`, `wire_enum!` / `Lenient`, `jackson_json`, identifiants, empreintes).
- **`vectispire-contracts`** : DTO filaires purs, requêtes, énumérations et validateurs de bordure
  (~16 000 lignes) partagés entre serveur et navigateur sans embarquer le domaine dans `wasm32`.
- **Domaine Pur en 4 Aires (`vectispire-domain-*` + façade `vectispire-domain`)** : Zéro E/S, zéro
  asynchrone, zéro SQL, strictement stratifié du bas vers le haut :
  1. `vectispire-domain-platform` (comptes, accès, audit, agents, paramètres, plugins — 57 modules)
  2. `vectispire-domain-findings` (cibles, analyses, preuves, anomalies, inventaire, imports, exports — 42 modules)
  3. `vectispire-domain-assessment` (conformité, OWASP & ASVS 5.0, scorecards, posture, triage, rapports — 20 modules)
  4. `vectispire-domain-delivery` (checklists, notifications, tickets, forges, dossiers signés — 14 modules)
  `vectispire-domain` réexporte les quatre aires sous leurs chemins de modules historiques.
- **`vectispire-crypto`** : Chiffrement AEAD (`SecretCipher` AES-256-GCM), client Vault Transit,
  Argon2id, attestation de résultats Ed25519, scellement X25519 pour agent, signature de documents et
  enveloppes DSSE ECDSA P-256, vérification RS256 OIDC, TOTP et vérification DER d'horodatage
  RFC 3161.
- **`vectispire-storage`** : Seule crate autorisée à parler SQL (`sqlx` 0.9 sur deux familles de
  bases de données : MySQL 8.4 LTS / 9.x et PostgreSQL 17 / 19). Gère l'historique de schéma Rust
  (`vectispire_schema_history`, V1–V19) et la conversion hors ligne depuis Java V106 (`java_import`).
- **`vectispire-server` (binaire `vectispire`)** : Plan de contrôle Axum 0.8 servant l'API REST, le
  pipeline de requêtes, 22 tâches de fond supervisées (`maintenance::JOBS`), le worker intégré et les
  fichiers statiques précompressés de l'interface. Fournit également les sous-commandes CLI :
  `migrate`, `upgrade-schema`, `reseal-secrets`, `reset-second-factor`, `verify` et `probe`.
- **`vectispire-scanning`** : Bibliothèque d'analyse partagée par le worker intégré et
  `vectispire-agent`, implémentant les exécuteurs Docker et Kubernetes, le clone Git, les parseurs
  SBOM/SCA/SAST/IaC/secrets et l'exécution bornée de plugins.
- **`vectispire-agent`** : Binaire d'agent distant autonome communiquant exclusivement par
  long-polling HTTPS, sans aucune dépendance de pilote de base de données.
- **`vectispire-ui`** : SPA WebAssembly Dioxus 0.7 compilée pour `wasm32-unknown-unknown`, offrant
  68 routes d'écrans authentifiés (70 entrées `#[route]` au total dans `Route` avec `/login` et
  `NotFound`), des téléchargements via URL objet `Blob` (`DownloadHref`) évitant d'injecter de gros
  octets dans le DOM avec révocation à la libération, des thèmes clair/sombre à 5 accents, une checklist de
  projet en trois zones (chapitres, lignes compactes, la ligne choisie en entier), une vue simplifiée
  pour le compte simple et le développeur, et une accessibilité WCAG 2.1 AA vérifiée sous Chromium
  headless.
- **`vectispire-verify`** : Binaire CLI autonome d'audit hors ligne (et bibliothèque, également
  exposé par `vectispire verify`) vérifiant les exports de projet signés, les paquets de preuves
  d'analyse, les dossiers de conformité, les exports d'audit chaînés et les jetons RFC 3161 sans
  aucune crate réseau ou SQL.

---

## 3. Modèle de Données, Rapprochement & Migration de Schéma

Une règle fondamentale régit le modèle de données de Vectispire :

```
Finding (Constat brut d'un scan)  ──►  Empreinte SHA-256  ──►  Issue (Cycle de vie réconcilié)
```

- **`Finding` (Constat)** : Élément brut renvoyé par un scanner lors d'une étape d'analyse
  (`t_finding`). Immuable et rattaché à une exécution ; enregistre `suppressed_in_source` lorsqu'un
  commentaire d'exception en ligne était présent.
- **`Issue` (Anomalie suivie)** : Vulnérabilité persistante suivie à travers les analyses
  (`t_issue`). Conserve la date de première détection (`first_seen`), le compteur d'occurrences
  (`times_seen`), le statut (`OPEN`/`RESOLVED`), la colonne calculée `severity_rank` (V7) et
  l'historique de qualification VEX (`NOT_AFFECTED`, `IN_TRIAGE`, etc.).

### 3.1 Calcul de l'Empreinte (`FindingIdentity::fingerprint`)
L'empreinte déterministe qui identifie une `Issue` est calculée par :
```
sha256( target_id + type + rule_or_cve_id + purl_or_package + file_path )
```
Les suppressions en ligne dans le code source ne modifient jamais l'empreinte, préservant ainsi la
continuité des anomalies et leur qualification VEX d'un commit à l'autre.

### 3.2 Schéma SQL Rust (V1–V19) & Migration depuis Java V106 (`vectispire migrate`)
- **Migrations SQL natives** : SQL rédigé à la main sous `crates/vectispire-storage/schema/`, réparti
  entre `common/` (avec les marqueurs de type `MigrationDialect`) et `mysql/` / `postgresql/` lorsque
  le DDL diverge, suivi dans `vectispire_schema_history` par empreintes SHA-256 normalisées.
- **Socle V1 & V2–V19** : `V1__baseline.sql` reproduit exactement le schéma final Java 1.0 (V106) et
  est prouvé identique à un oracle Flyway 12.4.0 réel sur les deux familles de bases de données. Les
  migrations V2–V19 apportent les évolutions Rust : `t_schema_milestone` (V2), `suppressed_in_source`
  (V3), `t_administrator_removal` (V4), identifiants publics et assurance de second facteur de
  `t_session` (V5), effacement d'audit RGPD `erased_by` (V6), `t_issue.severity_rank` (V7), SAST
  toujours actif (V8), casse canonique des sévérités (V9), `t_audit_anchor` (V11), acceptation
  quatre-yeux (V12), suggestions IA et emplacements ouverts multi-modèles des checklists (V13),
  politiques de gate et contacts de checklist (V14), les métadonnées `cwes` / `asvs_refs` et
  les tables d'évaluation OWASP ASVS 5.0 par projet sans IA (V15), puis le schéma MySQL ramené à celui
  de PostgreSQL — jeu de caractères, `longtext`, instants à la microseconde (V16), la vue et la langue
  d'un compte (V17, V18), et les entrées d'audit qu'un geste de gouvernance garde dans sa propre
  transaction jusqu'à leur chaînage (V19).
- **Bascule hors ligne à sens unique (`vectispire migrate --from <java> --to <empty>`)** : Lit les
  fichiers Flyway Java figés dans `crates/vectispire-storage/java-flyway/`, copie chaque table dans
  l'ordre topologique des clés étrangères par pagination par curseur, vérifie les comptages, les
  condensés, la chaîne d'audit et le recensement des secrets scellés sous `ENCRYPTION_KEY` / Vault
  Transit, recale les séquences d'identité et applique V2–V19. Une base Java présentée directement au
  démarrage du serveur est refusée.

---

## 4. Interfaces & Flux de Communication

1. **API REST (`/api/v1/*`, `/v3/api-docs`)** : Spécification OpenAPI 3.1 (`contracts/openapi.json`)
   générée directement depuis les signatures typées des handlers Axum (`318` chemins, `387`
   opérations). `/v3/api-docs` n'est servi qu'aux comptes authentifiés, jamais de façon anonyme.
2. **Interface Quality Gate (`POST /api/v1/gate`)** : Point d'entrée dédié aux pipelines CI/CD
   retournant un verdict de conformité déterministe (`PASS` / `FAIL`) pour les clés d'API
   d'intégration ou sessions utilisateur.
3. **Protocole Long-Polling Agent (`GET /api/v1/agent/jobs?wait=30`)** : Versionné à partir de 2.0.0
   (plage `OLDEST_SERVED..=CURRENT` dans `vectispire_domain::agent`), incluant `POST /agent/hello`,
   `PUT /agent/executors`, `POST /agent/sealing-key`, `POST /agent/jobs/{id}/heartbeat`,
   `POST /agent/jobs/{id}/failure` et `POST /agent/jobs/{id}/result`.
4. **Provisioning SCIM 2.0 (`/scim/v2/Users`, `/scim/v2/Groups`)** : Authentifié strictement par le
   jeton porteur dédié `ScimClient`, isolé des sessions utilisateur et des clés d'intégration.
5. **Points de Terminaison d'Exploitation (`/actuator/*`)** : Sondes de santé (`/actuator/health`,
   `/liveness`, `/readiness`), recensement du chiffrement (`GET /actuator/encryption`) et métriques
   Prometheus (`GET /actuator/prometheus`, jeton porteur de collecte uniquement).
