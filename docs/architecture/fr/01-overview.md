# 01 — Vue d'ensemble

## Ce que fait Vectispire

Vectispire surveille la sécurité d'un ensemble de **cibles** — dépôts Git et images de conteneurs —
en les soumettant périodiquement à une batterie d'analyseurs, et suit ce qu'il trouve **d'un scan à
l'autre**.

Ce dernier point est ce qui le différencie d'un simple script exécutant Grype en CI. Un analyseur
renvoie une liste ; Vectispire renvoie un **backlog** : ce qui est apparu, ce qui a été qualifié et
par qui, ce qui est présent depuis six scans, ce qui a disparu. Un rapport dit ce qui existe
aujourd'hui ; un backlog dit ce qui a changé, ce qui est la seule information sur laquelle on agit.

Les cibles sont analysées une à une, mais les organisations les lisent par produit : une
**solution** contient des **projets**, et un projet référence les dépôts et les images de conteneur
qui le composent — chacun dans un projet au plus, et « sans projet » traité comme un groupe à part
entière ([0023](decisions/0023-solutions-projects-and-repositories.md)). Une attribution peut nommer
un projet, et les chiffres par projet sont calculés sur les dépôts et les images que le lecteur a le
droit de voir.

Le second usage est le **verdict de conformité** : `POST /api/v1/gate` indique à un pipeline de
build si une cible passe les contrôles selon une politique explicite. C'est là que Vectispire cesse
d'être un tableau de bord pour devenir une décision.

Trois principes façonnent tout le reste :

**Tout est local.** Les analyseurs s'exécutent dans des conteneurs éphémères sur la même machine,
avec le réseau coupé lorsque l'outil n'a rien à récupérer. Aucun code source ne sort. Ce n'est pas
une contrainte subie : c'est ce qui rend l'outil déployable là où la sécurité applicative est
réellement un sujet, et c'est pourquoi les règles Semgrep sont intégrées au binaire plutôt que
téléchargées ([décision 0006](decisions/0006-semgrep-rules-written-here.md)).

**Le déploiement par défaut est un seul processus et un seul fichier.** Un simple `docker run` et
l'outil est opérationnel. Tout ce qui est distribué — plusieurs instances, agents distants, un
serveur de base de données dédié — est possible, et refusé au démarrage lorsque la configuration ne
le permet pas ([04](04-runtime-and-deployment.md)).

**Ce qui n'a pas été observé n'est pas sain.** Un analyseur qui plante n'a rien trouvé, et confondre
son silence avec un résultat vide revient à déclarer la cible corrigée. Cette distinction traverse
l'ensemble de la codebase ([décision 0007](decisions/0007-none-is-not-an-empty-list.md)).

## Les composants (Vectispire 2.0.0)

Vectispire 2.0.0 est implémenté comme un workspace **Rust + Dioxus 0.7** autonome
(`vectispire-rust/`, édition 2024) de 14 crates. Les bases existantes Vectispire 1.0 (Java) sont
converties en une passe hors ligne par `vectispire migrate` à l'aide de la copie figée du schéma
Flyway embarquée dans `vectispire-rust/crates/vectispire-storage/java-flyway/`.

```mermaid
flowchart TB
    subgraph proc["Plan de contrôle Vectispire (vectispire-server / Axum)"]
        API["API HTTP & OpenAPI<br/>routes/* → services"]
        DOM["Domaine pur<br/>vectispire-domain (4 crates de bande)"]
        STOR["Couche SQL<br/>vectispire-storage (sqlx 0.9)"]
        JOBS["Tâches de fond<br/>maintenance::JOBS (21 tâches supervisées)"]
        WORK["Worker intégré & plugins de rapport<br/>vectispire-scanning"]
    end

    UI["Interface WASM Dioxus 0.7<br/>vectispire-ui (vectispire-contracts)"]
    DB[("Base de données<br/>MySQL 8.4/9.x ou PostgreSQL 17/19")]
    EXEC["Docker / Kubernetes<br/>conteneurs d'analyse éphémères"]
    AGENT["Agent distant (vectispire-agent)<br/>HTTP long-polling + X25519/Ed25519"]
    VERIFY["Vérificateur hors ligne<br/>vectispire-verify"]
    FEEDS["Flux publics<br/>EPSS, CISA KEV, endoflife.date"]
    HOOK["Webhooks, trackers & SIEM<br/>sorties HTTP / SMTP / syslog épinglées"]

    UI -->|"/api/v1 sur HTTPS (même origine)"| API
    API --> DOM
    API --> STOR
    JOBS --> STOR
    STOR --> DB
    WORK --> EXEC
    API -.->|"sortant, épinglé & optionnel"| FEEDS
    JOBS -.->|"relais outbox & SIEM"| HOOK
    AGENT -->|"HTTPS long-polling<br/>jamais la base de données"| API
    AGENT --> EXEC
    VERIFY -.->|"contrôles hors ligne<br/>dossiers signés & journal d'audit"| API
```

**API et interface WebAssembly sur la même origine.** `vectispire-server` sert l'API HTTP sous
`/api/v1` (ainsi que `/scim/v2`, `/v3/api-docs` et `/actuator/*`) et sert le frontend WebAssembly
Dioxus 0.7 précompressé (`vectispire-ui`) depuis `VECTISPIRE_UI_DIR`. Le navigateur utilise exactement
les mêmes types de contrat (`vectispire-contracts`) que `vectispire-server` sérialise et que
`contracts/openapi.json` publie.

### Le workspace des 14 crates

Plutôt que de s'appuyer sur des analyseurs de classpath à l'exécution ou sur des annotations
ArchUnit, le plan de contrôle répartit les responsabilités entre **quatorze crates** dont le graphe
de dépendances est vérifié par Cargo, `deny.toml` et des tests d'empreinte :

| Crate(s) | Rôle | Frontière tenue par le graphe |
|---|---|---|
| `vectispire-kernel` | Vocabulaire socle (`wire_enum!`, `Lenient<T>`, `Instant`, `Secret`, SHA-256/HMAC) | Liste blanche de dépendances (`tests/light.rs`) ; compatible `wasm32` |
| `vectispire-contracts` | Vues, requêtes et validateurs purs partagés | N'ajoute rien au graphe du kernel (`tests/footprint.rs`) ; compatible `wasm32` |
| `vectispire-domain-{platform,findings,assessment,delivery}` + `vectispire-domain` | Logique métier pure en quatre bandes ordonnées (128 modules de premier niveau, 0 cycle) | Rust pur (sans E/S, ni SQL, ni HTTP) ; chaque bande ne dépend que de celles en dessous (`area_graph.rs`, `module_graph.rs`) |
| `vectispire-crypto` | `SecretCipher` (AES-256-GCM), `Keyring`, Argon2id, Ed25519, X25519, ECDSA P-256, OIDC RS256, DER RFC 3161 | Ne dépend que de `vectispire-kernel` — jamais du domaine ni du stockage |
| `vectispire-storage` | Modules de requêtes typées sur `sqlx` 0.9, migrations de schéma (V1–V19) et import Java | Le **seul** crate du workspace autorisé à dépendre de `sqlx` |
| `vectispire-scanning` | Exécuteur de scan partagé : clonage `git`/`ssh`, `ContainerExecutor` (`Docker` & `KubernetesExecutor`), budget mémoire, extraits ASVS | Dépend de `vectispire-domain`, **jamais** de `vectispire-storage` |
| `vectispire-agent` | Binaire d'agent autonome (`vectispire-agent`) : long-polling HTTP, échange X25519, signature Ed25519 des résultats, `settle()` | Lie `vectispire-scanning` et `vectispire-crypto` ; n'atteint **jamais** le stockage (`tests/isolation.rs`) |
| `vectispire-server` | Plan de contrôle HTTP Axum (`vectispire`) : auth, pipeline, 21 tâches supervisées, worker intégré, sous-commandes CLI (`migrate`, `upgrade-schema`, `reseal-secrets`, `reset-second-factor`, `verify`, `probe`) | Compose `domain`, `crypto`, `storage`, `scanning` et `verify` |
| `vectispire-verify` | Vérificateur hors ligne pour auditeur (binaire `vectispire-verify` + bibliothèque) | Lie uniquement `domain`, `crypto`, `kernel` — ni stockage, ni tokio, ni réseau (`tests/footprint.rs`) |
| `vectispire-ui` | Interface WebAssembly Dioxus 0.7 (`wasm32-unknown-unknown`) | Ne compile que `vectispire-contracts` et `vectispire-kernel` (`tests/footprint.rs`) |

Le détail des vérifications qui tiennent ce graphe en CI est décrit dans [05 — Modularité et graphe des 14 crates](05-modularity.md).

## Le déroulement d'un scan

```mermaid
sequenceDiagram
    participant D as Déclencheur<br/>(planificateur, UI, API)
    participant Q as File d'attente (t_scan)
    participant E as Exécutant<br/>(BuiltInWorker ou vectispire-agent)
    participant C as ContainerExecutor<br/>(Docker ou Kubernetes)
    participant R as Plan de contrôle<br/>(dispatch / results)
    participant S as Backlog & Réactions<br/>(storage::backlog)

    D->>Q: insère une ligne "pending" (sous verrou de la cible)
    Note over Q: retourne immédiatement
    E->>Q: réclame la tâche (bail + secrets scellés X25519 si délégué)
    E->>C: clone git/ssh ou export de l'image
    E->>C: Syft, Grype, Gitleaks, Checkov, Semgrep, plugins, asvs-excerpts
    E-->>R: ScanArtifacts (None = n'a pas tourné ; signé Ed25519 par l'agent)
    R->>R: enrichit KEV/EPSS, évalue licences & fin de vie
    R->>S: calcule l'empreinte et consolide en une transaction
    S->>S: ouvre, rafraîchit, rouvre, résout par type/outil
    S-->>R: met en file les réactions (checklist_answer, owasp_report_after_scan) & l'outbox
```

### Les analyseurs

| Étape | Outil | Réseau | Produit |
|---|---|---|---|
| SBOM | `anchore/syft` | ouvert (registre, démon) | inventaire des composants (`t_component`) |
| Vulnérabilités | `anchore/grype` | ouvert (cache de base de vulnérabilités) | constats `vulnerability` |
| Secrets | `gitleaks` (`--ignore-gitleaks-allow`) | **coupé** | constats `secret` (dispenses en source marquées) |
| IaC | `bridgecrew/checkov` | **coupé** | constats `iac` (`skipped_checks` marqués) |
| Code source | `semgrep/semgrep` (`--disable-nosem`) | **coupé** | constats `sast` et `quality` (toujours actif sur les dépôts ; dispenses en source marquées) |
| Licences | *(dérivé)* | — | dérivé du SBOM selon la politique de licences |
| Fin de vie | endoflife.date | sortant (épinglé, optionnel) | constats `eol` |
| Extraits ASVS | `vectispire_scanning::excerpts` | **coupé** | extraits bornés par chapitre (`t_scan_asvs_excerpts`, scellés, si le projet active `asvs_excerpts`) |
| Revue IA | Ollama / compatible OpenAI | sortant (épinglé, optionnel) | constats `ai_review`, narration OWASP et suggestions de checklist |
