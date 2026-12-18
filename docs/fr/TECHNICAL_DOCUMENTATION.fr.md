# Vectispire — Documentation Technique

Ce document décrit l'architecture interne de Vectispire, son schéma de base de données et le
déroulement du pipeline d'analyse à l'exécution. Pour les fonctionnalités et le démarrage rapide,
voir [`README.md`](../../README.md). Pour le raisonnement derrière les choix structurels, voir
[`docs/architecture/`](../architecture/fr/) et son
[registre de décisions](../architecture/fr/decisions/).

---

*Le nom réunit* vectis, *le levier ou le verrou en latin — la barrière — et* spire, *un point
élevé d'où voir tout le parc.*

---

## 1. Architecture des crates et en couches

Un seul espace de travail Rust 2024 dans [`vectispire-rust/`](../../vectispire-rust/) produit le plan de
contrôle (`vectispire-server`, Axum 0.8) et son interface WebAssembly Dioxus 0.7 (`vectispire-ui`),
dialoguant via la même API HTTP qu'un pipeline CI ou un agent distant, ainsi que l'agent distant
(`vectispire-agent`) et le vérifieur hors ligne (`vectispire-verify`).

```mermaid
flowchart TB
    subgraph front["Interface WASM Dioxus 0.7 — crates/vectispire-ui/"]
        Pages["Pages & composants (types partagés via vectispire-contracts)"]
    end

    subgraph agent["vectispire-agent — zéro dépendance base de données"]
        AG["Boucle de poll agent · X25519/Ed25519 · ContainerExecutor"]
    end

    subgraph server["vectispire-server — plan de contrôle Axum 0.8"]
        Web["routes/* + pipeline.rs + Caller<R, A> + Visibility"]
        Svc["services extraits + 21 maintenance::JOBS supervisés + BuiltInWorker"]
    end

    subgraph storage["vectispire-storage — seule crate sqlx 0.9"]
        Per["requêtes typées · Engine::sql · migrations V1–V17"]
    end

    subgraph domain["vectispire-domain — 4 crates ordonnées par domaine"]
        D["platform -> findings -> assessment -> delivery (+ kernel, contracts, crypto)"]
    end

    Pages -->|"/api/v1 JSON"| Web
    AG -->|"/api/v1/agent HTTPS"| Web
    Web --> Svc
    Svc --> Per
    Svc --> D
    Per --> D
    AG --> vectispire-scanning
    vectispire-scanning --> D
```

**Pas d'injection de dépendances lourde** : l'état (`AppState`) est transmis explicitement aux gestionnaires
et services. **L'isolation des crates est imposée à la compilation par [`cargo-deny`](../../vectispire-rust/deny.toml)**
et les suites d'intégration (`area_graph.rs`, `module_graph.rs` — 0 cycle SCC, [`isolation.rs`](../../vectispire-rust/crates/vectispire-agent/tests/isolation.rs),
et `#![forbid(unsafe_code)]` sur tout l'espace de travail). `vectispire-agent` et `vectispire-scanning` ne
peuvent pas dépendre de `vectispire-storage` ni de `sqlx`, faisant de la [décision 0003](../architecture/fr/decisions/0003-long-polling-for-agents.md)
une propriété de compilation.

## 2. Schéma de base de données

Le schéma appartient aux migrations SQL natives sous
[`crates/vectispire-storage/schema/`](../../vectispire-rust/crates/vectispire-storage/schema/) (`V1`–`V14`) —
écrites une fois dans `common/` avec substitutions de types par moteur et une fois par dialecte
(`mysql/`, `postgresql/`) lorsque la structure diverge
([ADR 0027](../architecture/fr/decisions/0027-common-migrations-with-type-placeholders.md)).

**Les deux moteurs sont de premier rang et testés de bout en bout** : **MySQL (8.4 LTS et 9.x)** et
**PostgreSQL (17 et 19)** passent tous l'intégralité de la campagne d'intégration (`vectispire-rust/scripts/test-databases.sh`),
plus la migration croisée d'une base Java 1.0 (`vectispire migrate`). Voir [`vectispire-rust/ARCHITECTURE.md`](../../vectispire-rust/ARCHITECTURE.md).

### Le modèle des analyses et des anomalies

Toutes les tables portent le préfixe `t_`, dans le diagramme comme dans les migrations.

```mermaid
erDiagram
    t_repository ||--o{ t_scan : "est analysé par"
    t_container  ||--o{ t_scan : "est analysé par"
    t_scan       ||--o{ t_finding : "produit"
    t_scan       ||--o{ t_issue : "ouvre (first_seen)"
    t_scan       ||--o{ t_ai_review_result : "porte"
    t_scan       }o--o| t_agent : "réclamé par"
    t_issue      }o--|| t_repository : "concerne"
    t_issue      }o--|| t_container : "concerne"
    t_repository ||--o| t_ssh_key : "clone avec"
    t_repository ||--o| t_gate_policy : "évalué par"
    t_container  ||--o| t_gate_policy : "évalué par"

    t_repository {
        int id PK
        string url
        string name
        string branch
        string sub_path
        uuid ssh_key_id FK
        int scan_interval_minutes
        string scan_cron
        bool scan_manual_only
        string required_agent_label
        datetime last_scheduled_scan_at
    }
    t_container {
        int id PK
        string image
        string platform
        int scan_interval_minutes
        string scan_cron
        bool scan_manual_only
        string required_agent_label
        datetime last_scheduled_scan_at
    }
    t_scan {
        int id PK
        int repo_id FK
        int container_id FK
        string status "pending|scanning|completed|failed"
        string branch
        json sbom "purgé par la rétention"
        json cves "purgé par la rétention"
        json summary "compteurs, conservés"
        string claimed_by
        datetime claimed_at
        datetime lease_expires_at
        int attempts
        datetime not_before "reprenable à partir de, après une tentative échouée"
        string examined_types "types intégrés dont l'étape a produit ; null = non enregistré"
        text error
        datetime created_at
    }
    t_finding {
        int id PK
        int scan_id FK
        string type "vulnerability|secret|iac|license|eol|sast|quality|ai_review"
        string severity
        string identifier "CVE ou id de règle"
        string purl
        string package_name
        string package_version
        bool is_direct_dependency
        string file_path
        int line
        float cvss_score
        float epss_score
        bool is_kev
        string fix_state
        string fix_versions
        text description
        string source
    }
    t_issue {
        int id PK
        string fingerprint UK "unique par cible"
        int repo_id FK
        int container_id FK
        string state "open|resolved"
        string triage_status "vocabulaire VEX"
        string triage_justification
        text triage_comment
        string triaged_by
        datetime triaged_at
        datetime triage_expires_at
        int times_seen
        datetime first_seen_at
        datetime last_seen_at
        string ticket_ref
        string ticket_url
        string reachability "dormante : rien ne l'écrit, toujours UNKNOWN"
    }
    t_ai_review_result {
        int id PK
        int scan_id FK
        string model
        string status
        text content
        text error
    }
    t_gate_policy {
        int id PK
        string target_kind "global|repository|container"
        int target_id
        int version
        bool is_active
        string fail_on_severity
        bool fail_on_kev
        bool fixable_only
        bool include_triaged
        bool include_ai_review
        string note
        string created_by
    }
    t_agent {
        uuid id PK
        string name
        string kind "embedded|remote"
        string labels "séparés par des virgules"
        string credentials_mode "local|delegated"
        bool enabled
        int max_concurrent
        uuid api_key_id FK
        string hostname
        string platform
        string version
        text sealing_public_key
        datetime last_seen_at
    }
```

### Les tables de service

Hors du modèle principal, et chacune porteuse :

| Table | Ce qu'elle contient | Pourquoi elle existe |
|---|---|---|
| `t_user` | comptes, mot de passe **Argon2id**, rôle, `must_change_password` | — |
| `t_session` | le **SHA-256** du jeton comme clé primaire — jamais le jeton, `created_at`, `last_seen_at`, `expires_at`, IP, agent utilisateur | une session **révocable** : un jeton qu'on ne peut pas invalider, et personne ne peut plus être déconnecté. Stocker le jeton lui-même ferait de chaque dump de cette table un jeu de sessions vivantes |
| `t_team_webhook` | le canal de notification d'une équipe | sa propre table plutôt qu'une colonne sur `t_team` : une URL de webhook est une capacité porteuse qui n'a rien à faire dans chaque requête sur les équipes — et `addColumn` sur `t_team` détruisait les clés étrangères des tables d'accès sur la fixture SQLite d'alors |
| `t_team` / `t_team_member` / `t_team_target` | les équipes, qui en fait partie, ce qu'elles possèdent | visibilité restreinte, rendue administrable : un compte voit l'union de ce que possèdent ses équipes et de ce qui lui a été assigné directement. La table par compte demeure pour l'exception qu'une équipe ne peut pas exprimer |
| `t_login_attempt` | `counter_key`, `occurred_at` | anti-bourrage compté par utilisateur **et** par client ; un seul axe se contourne |
| `t_api_key` | empreinte **Argon2id**, préfixe d'affichage, portées, restriction de cible, expiration | le secret brut est renvoyé une fois et jamais stocké. Le préfixe est ce qui rend ici une empreinte à coût mémoire abordable : il réduit la recherche à quelques lignes avant hachage |
| `t_ssh_key` | chiffré AES-GCM lié à sa ligne par les données associées | sans ce lien, le chiffré de la clé A recopié dans la ligne B se déchiffre parfaitement |
| `t_setting` | clé/valeur, dont les quatre fenêtres de remédiation | le catalogue `Setting` décide de ce qui est exposé. Une échéance est un réglage et non une colonne : c'est une politique qu'une organisation écrit, et la stocker par anomalie figerait chacune sur la politique en vigueur le jour de sa découverte |
| `t_audit_log` | empreinte de l'entrée, empreinte précédente, IP, agent utilisateur | chaînée : rend détectable une modification **sélective** |
| `t_outbox_message` | charge utile, `status`, `attempts`, `next_attempt_at`, `team_id` (nul = le webhook global) | écrite dans la transaction qui produit le résultat, de sorte qu'un plantage avant le POST ne perd rien |
| `t_processed_message` | `message_id`, `agent_id` | **créée par `V1` et jamais écrite** : plus rien ne la mappe. Le compte rendu répété d'un agent est refusé par le scan lui-même — le résultat n'est enregistré que tant que le scan est `scanning` et loué à cet agent (`ScanQueue.holdForWrite`), et l'enregistrer met fin aux deux, si bien qu'une seconde copie n'écrit rien et que `times_seen` ne bouge pas. La table reste parce que `V1` n'est jamais modifiée |
| `t_leader_lease` | `name`, `holder`, `expires_at` | une seule instance porte le tic périodique ; une table plutôt qu'un verrou consultatif parce qu'elle est **observable** |

## 3. Pipeline d'analyse

Déclencher n'exécute pas. Un déclenchement insère une ligne `pending` et rend la main ; une boucle
de travail la réclame et l'exécute. C'est ce qui permet à un agent distant, ou à une seconde
instance, de prendre le travail
([décision 0002](../architecture/fr/decisions/0002-the-database-carries-the-queue.md)).

```mermaid
sequenceDiagram
    participant T as Déclencheur<br/>(ordonnanceur, UI, API)
    participant Q as table scan
    participant W as ScanWorker
    participant R as ScanRunner
    participant I as ScanIngestor
    participant S as IssueSyncService
    participant DB as Base de données

    T->>Q: INSERT t_scan(status="pending")
    T-->>T: rend la main immédiatement
    W->>Q: réclame (mise à jour conditionnelle + bail)
    W->>R: run(task)
    R->>R: clone (depth 1) ou export de l'image
    R->>R: syft → grype → gitleaks → checkov → semgrep
    R-->>W: ScanArtifacts (Optional vide = n'a pas tourné)
    W->>I: ingestion
    I->>DB: INSERT t_finding, UPDATE t_scan(summary)
    I->>S: synchronisation depuis l'analyse
    S->>S: empreinte, réconciliation, ouverture / résolution
    S->>DB: ligne d'outbox, dans la même transaction
    Note over W,DB: Un scanner en échec inscrit un échec sur l'analyse<br/>et laisse son artefact vide. L'analyse s'achève quand même —<br/>sauf si toutes les étapes sont vides et l'une a échoué : rien n'a alors été examiné, et elle échoue.
```

Les points que le diagramme ne montre pas :

- **Absent n'est pas `[]`.** Chaque champ de `ScanArtifacts` est un `Optional`. Un `[]` présent est
  l'affirmation positive *« l'étape a tourné et n'a rien trouvé »*, qui **résout** les anomalies de ce
  type ; un `Optional` vide signifie qu'elle n'a pas tourné, et le backlog est laissé intact. Un
  portage qui changerait un résultat absent en liste vide résoudrait silencieusement des centaines d'anomalies de sécurité sans la moindre erreur
  ([décision 0007](../architecture/fr/decisions/0007-none-is-not-an-empty-list.md)).
- **L'échec ne se lit pas seulement dans le code de sortie.** Une exécution Semgrep où la plupart
  des fichiers ont expiré sort en 0 avec une liste courte. `errors[]` et `paths.scanned` sont
  inspectés, et au-delà de 25 % d'erreurs le résultat est absent.
- **Semgrep produit deux types d'anomalies en une passe.** Le `metadata.category` de chaque règle
  tranche : `security` devient une anomalie `sast`, soumise à la gate comme n'importe quelle
  vulnérabilité ; tout le reste devient `quality`, qu'aucune politique ne peut faire entrer dans un
  verdict ([décision 0005](../architecture/fr/decisions/0005-quality-never-blocks-the-gate.md)).
  Les deux viennent de la même exécution, donc elles entrent ensemble dans la liste des types
  analysés.
- **La configuration des analyseurs vient de Vectispire, jamais de la cible.** gitleaks se rabat
  sur le `.gitleaks.toml` du dépôt analysé quand aucun `--config` ne lui est donné, et Semgrep
  honore le `.gitignore` de l'arbre analysé sauf indication contraire — dans les deux cas, le dépôt
  audité déciderait de ce qu'on cherche en lui. Trois fichiers qu'aucune option ne neutralise sont
  **retirés du clone avant qu'un analyseur ne tourne**, à toute profondeur et sans suivre de lien :
  `.checkov.yaml` et `.checkov.yml` (contrôles ignorés, contrôles externes exécutés),
  `.gitleaksignore` (empreintes écartées malgré `--config`) et tout `.semgrepignore` (fichiers exclus
  malgré `--no-git-ignore`). Chacun a fait taire une anomalie plantée sur l'image épinglée, et le
  rapport propre d'un analyseur réduit au silence résout le backlog. Le retrait a lieu dans
  `ScanRunner`, donc sur le worker intégré comme sur les agents, et il est journalisé (`config_files::remove_from` dans
  [`config_files.rs`](../../vectispire-rust/crates/vectispire-scanning/src/config_files.rs)).
- **Les règles sont recopiées dans l'espace de travail de l'analyse.** Contre-intuitif mais
  obligatoire : les chemins de volume sont résolus par le *démon* Docker, donc un répertoire situé
  dans l'image de Vectispire est invisible pour le conteneur de scan voisin (`RulePlacement` dans
  [`rules.rs`](../../vectispire-rust/crates/vectispire-scanning/src/rules.rs), qui fusionne aussi `VECTISPIRE_SEMGREP_RULES_DIR`).
- **Secrets, IaC et SAST ne tournent jamais sur une image de conteneur.** Ils cherchent dans du
  code source ; les déclarer analysés résoudrait silencieusement tout l'historique de cette cible
  pour ces types. Ils restent absents.

## 4. Les scanners

Chacun est un conteneur éphémère, épinglé **par digest**, avec `cap_drop: ALL`,
`no-new-privileges`, des plafonds de mémoire et de PID, et le réseau coupé quand l'outil n'a rien
à aller chercher.

| Étape | Image | Réseau | Produit |
|---|---|---|---|
| SBOM | `anchore/syft` | ouvert (registre) | inventaire des composants |
| Vulnérabilités | `anchore/grype` | ouvert (base de vulnérabilités) | anomalies `vulnerability` |
| Secrets | `gitleaks` | **coupé** | anomalies `secret` |
| IaC | `bridgecrew/checkov` | **coupé** | anomalies `iac` |
| Code source | `semgrep/semgrep` | **coupé** | anomalies `sast` et `quality` |
| Licences | *(aucune)* | — | dérivé du SBOM |
| Fin de vie | endoflife.date | sortant, sur activation | anomalies `eol` |
| Revue IA | Ollama local | local, sur activation | anomalies `ai_review` |
| Plugins | les vôtres, épinglés par digest, par projet | **coupé** sauf déclaration justifiée | anomalies `plugin` — produit, non applicable ou absent |

L'architecture d'exécution repose sur [`ContainerExecutor`](../../vectispire-rust/crates/vectispire-scanning/src/runner.rs), avec backends Docker et Kubernetes. Déplacer l'exécution ailleurs se fait en lançant un agent ailleurs.

**Un plugin est un scanner de plus, pas une exception aux scanners**
([décision 0017](../architecture/fr/decisions/0017-custom-checks-as-container-images.md)) : le même
`ContainerRunner` et la même forme fermée, sous le propriétaire de l'espace de travail, l'arbre analysé
en lecture seule et rien d'autre de l'espace de travail, un seul répertoire accessible en écriture pour
son SARIF. Il ne tourne que là où l'un de ses langages déclarés est présent ; sinon il est *non
applicable*, un troisième état à côté de « a tourné » et « n'a pas tourné », qui ne résout rien et ne
fait rien échouer. Le SARIF d'un outil interne — jamais d'un service hors de l'organisation — est
importé par une source déclarée.

**Aucun conteneur d'analyse ne voit la socket Docker.** L'étape de SBOM d'image la montait
autrefois pour que Syft tire l'image lui-même — ce qui revient à donner root sur l'hôte à un
processus dont l'entrée est hostile par définition. Vectispire tire et exporte désormais l'image,
et présente au conteneur une archive en lecture seule.

### Revue de code par IA (Ollama / compatible OpenAI), désactivée par défaut

Le module de revue IA ([`ai.rs`](../../vectispire-rust/crates/vectispire-server/src/egress/ai.rs)) est un
complément léger aux scanners, pas un moteur SAST : une invite, aucune reproductibilité garantie.
L'échantillon envoyé est une concaténation triée et filtrée par extension de fichiers source
plafonnée à 40 000 caractères — sans découpage, donc les gros dépôts sont tronqués.

Trois choses le concernant sont des décisions de sécurité, pas des fonctionnalités :

- **Le garde d'URL est inversé ici.** Cet endpoint reçoit le code source du dépôt analysé, donc le
  risque n'est pas qu'il pointe vers l'intérieur mais vers l'**extérieur**. Une URL publique bien
  formée est exactement ce à quoi ressemble un canal d'exfiltration, donc une destination publique
  est refusée sauf autorisation explicite.
- **Ses constats n'entrent dans aucun verdict de gate par défaut.** Un dépôt hostile peut orienter
  un modèle à qui on a remis son code, et un `critical` inventé ferait échouer la construction de
  quelqu'un.
- **Un LLM n'est pas une frontière de confiance.** L'échantillon est encadré par un délimiteur
  explicite et l'invite demande au modèle de *signaler* une tentative d'injection plutôt que d'y
  obéir. C'est une atténuation, et la raison pour laquelle son verdict ne bloque rien.

La liste des modèles est lue en direct depuis le `GET /api/tags` d'Ollama, de sorte que ce que
l'exploitant a réellement tiré est ce qui compte : **Tester la connexion**, dans l'onglet IA des
paramètres, dit si le point d'accès répond et si le modèle configuré fait partie de ceux qu'il
détient. Là où une liste est montrée, un repli à deux entrées tient lieu de *suggestion* quand Ollama
est injoignable, jamais de modèle installé. L'analyse est
défensive — une réponse qui ne se parse pas donne une liste vide et ne lève jamais.

## 5. Référence des services et des repositories

| Service | Responsabilité |
|---|---|
| `ScanDispatcher` | Réclame les analyses de façon transactionnelle et remet les tâches aux agents ; porte la décision sur les identifiants (`credentialsMode`) et le scellement. |
| `ScanWorker` | Le worker intégré : réclame, exécute, ingère. |
| `ScanIngestor` | Normalise les artefacts en lignes `Finding` et met l'analyse à jour. Connaît la base ; ne lance aucun conteneur. |
| `IssueSyncService` | Réconcilie les constats avec les anomalies d'une analyse à l'autre : empreinte, `times_seen`, ouverture/résolution. Écrit la ligne d'outbox dans la même transaction. |
| `IssueTriageService` | Applique une décision de triage validée, et fait expirer celles qui ont dépassé leur date de revue. |
| `EnrichmentService` | Scores EPSS et statut KEV, tous deux lus dans les flux stockés — un scan n'interroge aucun tiers. Avant la première synchronisation d'un flux, il ne pose rien : inconnu, jamais zéro. |
| `ThreatIntelFeedService` | Le catalogue CISA KEV : récupéré hors de toute transaction (`KevCatalogSource`, `VECTISPIRE_KEV_URL`), refusé s'il n'est pas complet ou s'il est plus ancien que celui en usage, stocké — les nouvelles entrées 500 par instruction — puis appliqué aux constats ouverts 500 à la fois, chaque page dans sa propre transaction sous le verrou de la ligne de synchronisation, de sorte que `CRITICAL_KEV_DETECTED` n'est émis qu'une fois pour un constat nouvellement listé, quel que soit le nombre de synchronisations en cours. Toutes les six heures via `KevCatalogueSyncTask`, une seule instance élue par une mise à jour conditionnelle ; audité sous `THREAT_INTEL_SYNCED`, échec compris. |
| `EpssFeed` | Le fichier EPSS quotidien du FIRST : téléchargé hors de toute transaction (`EpssFileSource`, `VECTISPIRE_EPSS_URL`, une redirection vers la même origine), lu en flux par `EpssFile` — refusé s'il n'est pas complet (somme de contrôle gzip, au moins 100 000 lignes et neuf dixièmes du fichier en usage, scores dans [0, 1], 128 Mio décompressés au plus) ou s'il est plus ancien que celui en usage — écrit sous une nouvelle génération de `t_epss_score` par transactions de 5 000 lignes, basculé par une seule mise à jour conditionnelle, puis appliqué aux constats ouverts page par page ; la génération remplacée est conservée jusqu'à l'application du fichier suivant — un lecteur qui a lu la ligne de synchronisation juste avant la bascule retrouve ses lignes — et celle d'avant est supprimée par lots. Un bail sur la ligne de synchronisation garantit une seule synchronisation à la fois. Quotidien via `EpssScoresSyncTask` ; chaque tentative auditée sous `THREAT_INTEL_SYNCED`. |
| `EndOfLifeService` · `LicenseService` | Correspondance de fin de vie, et liste de licences interdites sur les données SBOM déjà collectées. |
| `AiReviewService` | Voir §4. |
| `NotificationService` · `OutboxService` | Choisit ce qui mérite un message, et relaie l'outbox avec un backoff plafonné. |
| `TicketService` · `TicketSweepService` | Ouvre un ticket de suivi par anomalie qui ferait échouer une construction, sous la même politique de gate — pas de second seuil. |
| `SchedulerService` | La réanalyse périodique : met en file les cibles dues, par intervalle ou par cron. |
| `LeaderElection` | Le bail qui rend la part périodique d'un tic — répartir les cibles dues, la purge, l'expiration des triages, le relais de l'outbox — unique dans la flotte ; chaque instance continue de réclamer du travail pour son propre worker. |
| `RetentionService` · `MaintenanceJobs` | Purge des charges utiles brutes ; et les tours d'entretien périodiques, chacun exécutant les `MaintenanceTask` que chaque module apporte à sa cadence. |
| `AuthService` · `PasswordHasher` · `SessionCleanupService` | Connexion, bridage, hachage (Argon2id, `PasswordHasher` dans `common/domain/crypto`), expiration des sessions. |
| `ApiKeyAuthService` | Vérification des clés, portées, restriction de cible, expiration. |
| `AuditLogService` | Entrées d'audit chaînées. L'enregistrement ne lève jamais : un échec de journalisation ne doit pas casser l'action auditée. |
| `EncryptionService` | AES-GCM au repos, avec le contexte lié à la ligne, et rotation multi-clés. |
| `SettingsService` · `BootstrapService` | Réglages clé/valeur, et création du compte au premier démarrage. |

Un repository par entité lue pour elle-même, dans le `persistence` de son module et nommé
d'après l'entité — `ScanRepository`, `IssueRepository`, `GitRepositoryRepository`, `ContainerRepository`,
`AuditLogRepository`, `SessionRepository`… —
chacun une fine enveloppe autour des requêtes dont ses appelants ont réellement besoin. Il n'y a pas de repository
de base générique. Un service n'écrit aucun SQL, et un repository ne porte aucune règle métier ;
`ArchitectureTest` impose les deux.

## 6. Le frontal

**Dioxus 0.7** compilé en WebAssembly (`wasm32-unknown-unknown`) dans [`crates/vectispire-ui/`](../../vectispire-rust/crates/vectispire-ui/), servi depuis la même origine que l'API (assets précompressés Brotli/gzip, CSP sans script ni style en ligne). Elle ne dépend que de `vectispire-contracts` et `vectispire-kernel` (`ui/tests/footprint.rs`).

Les modèles de vue que le navigateur reçoit sont calculés côté serveur (`vectispire-contracts`) : le verdict de gate affiché sur l'écran Sécurité utilise le même évaluateur `vectispire-domain-assessment` que `POST /api/v1/gate`.

La suite Playwright + `axe-core` (`vectispire-rust/e2e/`) vérifie contrastes WCAG 2.1 AA, navigation au clavier, modales et conformité CSP face au serveur réel.

## 7. Approche des tests

`cargo test --workspace --locked` exécute les tests unitaires, domaine, crypto, contrats et isolation. `vectispire-rust/scripts/test-databases.sh <engine>` lance les suites stockage et HTTP sur de vrais conteneurs (`mysql`, `mysql84`, `postgres17`, `postgres19`, plus `cross`), chaque test étant isolé dans son schéma suffixé.

```bash
cd vectispire-rust
cargo test --workspace --locked
scripts/test-databases.sh mysql          # mysql | mysql84 | postgres17 | postgres19 | cross
```

Deux règles que le harnais s'impose à lui-même :

- **Il ne s'esquive pas quand Docker manque.** Une exécution qui ne vérifie rien doit échouer
  bruyamment. C'est un défaut que ce harnais a déjà eu.
- **Une garantie de concurrence non exécutée contre un serveur réel n'est pas une garantie.** Dix
  réclamants simultanés contre un moteur réel, c'est ce qui a révélé que six d'entre eux
  revenaient bredouilles pendant que vingt analyses attendaient — invisible sur SQLite et à la
  lecture attentive.

## 8. Graphe de dépendances & explorateur de rayon d'impact

- **Moteur d'analyse du rayon d'impact (`BlastRadiusService`)** : cartographie relationnelle en mémoire reliant Cible (dépôt Git / image de conteneur) $\rightarrow$ Dépendance de paquet (directe ou transitive) $\rightarrow$ Avis de sécurité CVE.
- **Score de risque organisationnel** : score de 0 à 100 pondérant la dispersion des cibles dans la flotte, l'inclusion directe ou transitive, et le score CVSS maximal. L'atteignabilité n'en est pas un terme : aucune analyse n'établit si le code vulnérable d'un composant est appelé — il n'y a pas d'analyse de graphe d'appels — et le rapport ne porte aucune atteignabilité par cible.
- **Endpoints REST** :
  - `GET /api/v1/blast-radius/explore?q={package|CVE}` : graphe complet nœuds/arêtes des dépendances et ventilation des cibles impactées.
  - `GET /api/v1/blast-radius/top-impact?limit=10` : paquets au plus fort rayon d'impact dans l'entreprise.

## 9. Plan de remédiation

- **Ce à quoi il répond.** La liste des constats dit ce qui ne va pas ; le plan de remédiation dit
  ce qu'on en fait. Une ligne est une action — une montée de version — et non une vulnérabilité :
  quatorze constats de la même bibliothèque sur six dépôts ne sont pas quatorze décisions, et une
  équipe qui n'a que la liste des constats trie du bruit au lieu de réduire du risque.
- **Classement (`SecurityDebtService.rank`)** : levier = (CVE distincts x 2 + critiques x 3 +
  élevés x 1,5) / effort, l'effort valant 1 h plus 0,1 h par CVE distinct. Les égalités se
  départagent par le nom du paquet, pour que deux exécutions sur les mêmes données s'accordent. Dix
  lignes au plus, et le parc est classé sur des lignes agrégées — les identifiants et les noms de
  cibles ne sont lus que pour les survivants.
- **Version conseillée.** Prise dans les `fix_versions` que les scanners remontent sur chaque
  constat, et comparée par `Versions` plutôt que comme du texte : « 2.9.0 » passe après « 2.17.1 »
  dans un tri de chaînes, et la conseiller laisserait la faille ouverte. Nulle quand aucun constat
  n'annonce de correctif, et l'écran le dit au lieu de conseiller une mise à jour inexistante. Ce
  champ portait auparavant la chaîne littérale `latest-patch` pour tous les paquets.
- **Points d'entrée REST** :
  - `GET /api/v1/remediation/high-impact-fixes?repoId=&containerId=&limit=` : l'ordre de travail
    classé, cadré par la visibilité. `limit` vaut 10 par défaut et est ramené dans [1, 50]
    plutôt que refusé — un plan n'est pas un endroit où répondre 400.
  - `GET /api/v1/remediation/debt` : les totaux qui donnent son échelle au plan.
- **Écran** : `/remediation`, ouvert à tout compte connecté. Chaque ligne se déplie sur les CVE
  qu'elle ferme — chacun renvoyant vers la liste filtrée — et sur les cibles concernées.

## 10. Centre de notifications multi-canaux & outbox transactionnelle

- **Canaux de notification pris en charge** :
  - **Slack** (`SlackNotificationChannel`, `SlackBlockKit`) : cartes Block Kit interactives avec en-tête, ventilation des constats et liens profonds directs.
  - **Microsoft Teams** (`TeamsNotificationChannel`, `TeamsCard`) : Adaptive Cards v1.4 envoyées via des workflows Power Automate.
  - **Discord** (`DiscordNotificationChannel`, `DiscordEmbed`) : Rich Embeds avec codes couleur dynamiques par sévérité.
  - **Courriel** (`MailNotificationChannel`) : remise multipart HTML/texte vers des listes de diffusion.
  - **Webhook générique** (`NotificationService`) : POST JSON. **Non signé tant qu'aucun secret de signature n'est défini** (`notification_webhook_secret`, vide par défaut) : avec un secret, un en-tête `X-Vectispire-Signature` porte un HMAC-SHA256 sur l'horodatage et le corps exact, pour un récepteur qui le vérifie (Slack, Teams et Discord ne le font pas).
- **Résilience & garantie d'outbox** :
  - Les lignes d'outbox sont insérées dans `t_outbox_message` dans la transaction exacte qui réconcilie les résultats d'analyse. Les remises utilisent un backoff exponentiel plafonné avec isolation par destination.
- **Endpoints REST** :
  - `GET /api/v1/notifications/channels` : vue d'ensemble des canaux configurés et des événements souscrits.
  - `POST /api/v1/notifications/test/{channelType}` : test de remise simulée immédiate avec résultats de diagnostic.

## 11. Conseiller IA local d'explication des vulnérabilités et de triage

- **Moteur d'explication et de remédiation (`AiReviewService`, `AiAdvisorController`)** :
  - Génère des explications contextuelles de vulnérabilité, ce que l'on sait de son exploitation, une commande de mise à niveau suggérée lorsqu'une version corrigée est enregistrée et que le purl du composant désigne un écosystème pour lequel elle peut être écrite — une seule commande, pour cet écosystème (Maven, npm, PyPI, Cargo, NuGet, Composer, Go), aucune sinon — et une suggestion de statut VEX — `affected` ou `under_investigation`, jamais une justification ; `affected` seulement pour une CVE listée que porte une anomalie, jamais pour un identifiant qu'aucune anomalie visible ne porte. Aucune atteignabilité n'est transmise au modèle ni au repli, puisque rien ne la calcule : le repli indique que l'exposition n'a pas été évaluée, et `not_affected` n'est jamais proposé, même lorsqu'un modèle le répond.
  - **L'exploitation est lue dans les flux enregistrés, jamais supposée.** L'inscription KEV vient du catalogue CISA synchronisé (`deterministic.kev` : `LISTED`, `NOT_LISTED`, ou `UNKNOWN` avant la première synchronisation et pour un identifiant qui n'est pas une CVE) et le score EPSS du fichier EPSS en vigueur (`deterministic.exploitProbability`, null s'il est inconnu) ; l'indicateur et le score propres à une anomalie sont utilisés lorsqu'elle les porte. Une valeur inconnue est affichée comme inconnue à l'écran et envoyée au modèle comme `unknown`, avec la consigne de ne pas l'estimer. Un composant, une version ou une version corrigée que personne n'a enregistré vaut null, et aucune mise à niveau n'est proposée sans version corrigée.
  - Fonctionnement double : le modèle configuré (Ollama ou une API compatible OpenAI, tenue à une adresse interne sauf acceptation du risque distant) ou un repli déterministe instantané. L'explication d'une CVE que le parc ne porte pas est toujours la déterministe : rien la concernant n'est envoyé à un modèle.
- **Endpoints REST** :
  - `GET /api/v1/ai-advisor/status` : état du moteur d'inférence IA local et modèles disponibles.
  - `POST /api/v1/ai-advisor/explain/issue/{issueId}?language=` : explication contextuelle et déclaration VEX pour une anomalie persistée.
  - `POST /api/v1/ai-advisor/explain/cve/{cveId}?language=` : explication à la volée pour tout identifiant CVE — à partir de la première anomalie visible qui le porte, ou de sa seule inscription KEV et de son score EPSS dans les flux enregistrés. Les paramètres `reachability`, `packageName`, `currentVersion` et `fixVersion` ne sont plus lus : la parole de l'appelant était imprimée comme les faits de l'avis. La route n'accepte aucune clé d'intégration.
  - Le modèle est prié de répondre dans la langue du lecteur — celle de l'écran, transmise en `language` (`en`, `fr` ; anglais en son absence, toute autre valeur refusée en 400). Aucun réglage de compte ni d'instance n'enregistre de langue.

## 12. Risque juridique des licences open source & matrice de copyleft

- **Matrice de compatibilité croisée et de contamination virale (`LicenseConflictMatrix`, `LicenseGovernanceService`)** :
  - Identifie les risques de copyleft viral (GPL-3.0, AGPL-3.0) qui imposent juridiquement de divulguer du code source propriétaire lors de la distribution.
  - Classe les exigences de liaison dynamique pour le copyleft faible (LGPL, MPL, EPL) et les avis d'attribution permissifs (MIT, Apache-2.0, BSD).
  - Conseils de remédiation juridique actionnables par cible (recommandations de remplacement ou isolation architecturale du composant).
  - Ce que coûtent les lectures de tout le parc : les résumés (`GET /api/v1/licenses/summary` sans cible, celui du dossier de preuves) et le terme de licences de la fiche du portefeuille (`LicenseGovernanceService.violations`, son `total`, lu avec celui de chaque cible en un passage) sont comptés sur les décomptes de licences par cible que tient le classement de maturité (`violationsByTarget`, section 13), les analyses rattachées à aucune cible décomptées ensemble pour un lecteur qui voit tout le parc ; le `GET /api/v1/licenses/inventory` d'un lecteur restreint est lu sur les seules analyses de ses cibles ; l'inventaire et les conflits sans cible d'un administrateur relisent toujours le SBOM et les lignes de composants de chaque analyse, sous forme des seules colonnes utiles (`ScanCatalog.ScanSbom`, `ComponentName`) plutôt que d'entités.
- **Endpoints REST** :
  - `GET /api/v1/licenses/conflicts?proprietary=true` : liste détaillée des incompatibilités juridiques détectées et justifications de risque.
  - `GET /api/v1/licenses/matrix` : règles de référence officielles de compatibilité croisée des licences.

## 13. Tendances de posture de sécurité & analyse MTTR multi-échelons

- **Moteur d'analyse de posture (`PostureTrendAnalytics`, `DashboardController`)** :
  - Calcul en Java pur, par jour calendaire, du délai moyen de remédiation (MTTR) ventilé par échelon de sévérité (Critical, High, Medium, Low).
  - Indicateur de vélocité de résolution nette suivant la vitesse de résolution face au rythme de découverte.
  - Tableau de maturité des cibles classant dépôts et conteneurs selon **le score et la note de leur scorecard** (`A_PLUS` à `F`, `SecurityGrade`) : `SecurityScorecardService.gradeEach` exécute le calcul même de la fiche par cible (décision 0036 : `100 × e^(−points de risque / 55)`, points de risque 25 par problème exploité quelle que soit sa sévérité, 10 par critique, 4 par haute, 0,5 par moyenne, 0,125 par basse, 4 par licence non autorisée ; tout problème exploité plafonne à 54 ; jamais moins de 1 ; triage réglé — `not_affected`, `fixed` — exclu) sur une lecture groupée de l'allocation de l'appelant (`IssueCatalog.countForGradingByTarget`, que les fiches lisent aussi), les cibles des scans terminés restreintes en Java, et les violations de licence de chaque cible visible (`LicenseGovernanceService.violationsByTarget` : le compte même de l'inventaire, conservé par cible sous forme du nombre d'entrées déclarant chaque licence et recompté seulement quand un recensement des scans de la cible, lu à chaque affichage — nombre, identifiant le plus récent, statuts, SBOM conservés, scans à SBOM pourvus de composants — a bougé ; la politique juge les licences à chaque lecture, et un décompte n'est jamais servi au-delà de l'allocation du lecteur) ; `PostureScoreboards` ne fait que lister et ordonner. Le classement liste toute cible visible portant un problème ouvert ou un scan terminé — une cible scannée sans constat à 100, `A_PLUS` — et celles dont les problèmes sont tous clos. Une cible sans scan terminé est classée en dernier comme `NO_DATA`, sans score, comme sur sa fiche : l'absence n'est pas le vide (décision 0007). `openMedium` et `openLow` sont affichés et pèsent 0,5 et 0,125 ; un problème sans sévérité compte comme moyen. Chaque ligne porte ses `riskPoints`, qui départagent deux scores égaux, le moins d'abord. L'ancienne règle propre au classement (100 moins 25/10/3/1 par problème ouvert, A ≥ 90…) a disparu : elle saturait à 0 et contredisait la fiche et la pastille.
  - **Distinct du scorecard de sécurité** (`SecurityScorecardService`, `GET /api/v1/scorecards/...`), qui note de A+ à F sur les problèmes ouverts dont le triage n'est pas réglé — la formule de la décision 0036, ses `riskPoints` à côté du score — et alimente la pastille README publique, la lettre seule. Aucune cible avec un scan terminé, c'est `NO_DATA`, sans score ; un projet ou une solution est noté par sa cible analysée la plus faible (`weakestTarget`), plafonné à la part analysée ; le portefeuille (`/scorecards/global`) n'a pas de note — la répartition des notes de ses cibles, sa cible la plus faible et ses points de risque. La page « Dépôts » du guide utilisateur donne la règle complète.
- **Endpoints REST** :
  - `GET /api/v1/dashboard/posture-analytics?days=30` : MTTR agrégé par sévérité, taux de résolution nette, séries temporelles quotidiennes et classements de maturité des cibles.

## 14. Découverte de la surface d'attaque & inventaire des API exposées

- **Moteur d'extraction statique d'API et de routes (`ApiDiscoveryScanner`, `ApiInventoryService`)** :
  - Analyse statique sans AST, par expressions régulières, découvrant les endpoints HTTP sur Spring Boot (`@GetMapping`, `@PostMapping`, `@RequestMapping`), Express / NestJS (`app.get`, `router.post`), FastAPI / Flask (`@app.get`, `@bp.route`) et Go Gin (`r.GET`, `group.POST`).
  - Analyseur de spécifications OpenAPI 3.0 / Swagger 2.0 (`ApiContract`) lisant les contrats JSON/YAML.
  - Extracteur de routes Kubernetes Ingress associant les chemins d'hôtes publics directement aux services découverts.
  - Au plus **50 000 endpoints par dépôt**, et 50 000 chemins par contrat (`ApiEndpoint.MAX_PER_REPOSITORY`). Au-delà, l'étape de découverte échoue avec un message qui le dit, et le dépôt garde son inventaire précédent : une liste coupée au plafond retirerait tous les endpoints au-delà. Le rapport d'un agent distant au-delà du plafond est lu de la même façon.
- **Détection des API fantômes et de la dérive de surface d'attaque** :
  - Identifie automatiquement les **API fantômes** (endpoints HTTP actifs découverts dans le code source mais absents des spécifications OpenAPI).
  - Compte les **endpoints sensibles non protégés** : les routes non authentifiées dont le chemin contient `/admin`, `/actuator`, `/debug`, `/internal`, `/metrics`, `/env` ou `/health` — une correspondance sur le nom du chemin, non un rattachement à une liste OWASP.
  - Exporte les routes découvertes d'un dépôt en document OpenAPI 3.0.3 squelette : chemins et méthodes, un résumé et un identifiant d'opération chacun, et une réponse `200` de convention — ni paramètres, ni schémas, ni schémas de sécurité. Un point de départ pour documenter un service qui ne l'est pas, pas sa spécification.
- **Endpoints REST** :
  - `GET /api/v1/attack-surface` : synthèse globale inter-dépôts de la surface d'attaque, inventaire des frameworks et endpoints exposés à haut risque.
  - `DELETE /api/v1/attack-surface` : purge atomique de tous les endpoints et contrats découverts sur la plateforme.
  - `GET /api/v1/repositories/{id}/apis` : endpoints découverts, contrats et statut d'API fantôme pour un dépôt.
  - `DELETE /api/v1/repositories/{id}/apis` : purge des endpoints et contrats d'un dépôt précis.
  - `GET /api/v1/repositories/{id}/apis/export/openapi` : document OpenAPI 3.0.3 squelette listant les routes découvertes du dépôt.

## 15. Documentation OpenAPI 3.0 & référence REST

- **Documentation de référence statique** :
  - [`docs/fr/api/rest_api_reference.md`](api/rest_api_reference.md) : référence bilingue d'une sélection commentée des endpoints REST — pas toutes —, avec les en-têtes d'authentification et des exemples `curl`. Le contrat complet est [`vectispire-rust/contracts/openapi.json`](../../vectispire-rust/contracts/openapi.json), généré par `openapi.rs` et vérifié par `scripts/api-compat.sh`.
- **OpenAPI 3.1 facultatif** :
  - Exposé sur `/v3/api-docs` uniquement aux comptes authentifiés (`Caller`), fermé par défaut aux anonymes.

## 16. Métriques d'exploitation (Prometheus)

Le plan de contrôle sert les métriques Prometheus sur `/actuator/prometheus` (`metrics.rs`). La page [Supervision](../../docs-site/administration/monitoring.fr.md) du guide liste chaque métrique, ses labels et des alertes suggérées ; cette section en donne la conception.

- **Qui peut la lire.** Uniquement des requêtes authentifiées portant le **jeton de collecte** (`VECTISPIRE_METRICS_SCRAPE_TOKEN` ou `…_FILE`, d'au moins 32 caractères, validé en temps constant par l'extracteur `Scraper` sur `/actuator/prometheus` seul).
- **Ce qui est mesuré.** Taille et âge de file, compteurs et durées d'analyses, disponibilité des agents, outbox et instantanés SQL bornés (`VECTISPIRE_DB_STATEMENT_TIMEOUT` / plafond 2 s avec `vectispire_database_counts_up`), sans aucune étiquette à haute cardinalité (`MatchedPath`).
- **Les jauges ne bloquent jamais à la collecte** et **les compteurs démarrent à zéro**.
