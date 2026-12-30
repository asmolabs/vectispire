# Modélisation des Menaces STRIDE basée sur DFD — Vectispire 2.0.0

Ce document présente l'analyse formelle des menaces de **Vectispire 2.0.0** (l'implémentation
full-stack Rust + Dioxus 0.7 dans [`vectispire-rust/`](../../../../vectispire-rust/)) basée sur la
modélisation par **Diagramme de Flux de Données (DFD)** et la cartographie des risques **STRIDE par
Entité Individuelle du Système**.

---

## 1. Diagramme de Flux de Données (DFD - Data Flow Diagram)

```mermaid
flowchart TB
    subgraph TB1["Frontière de Confiance 1 : Périmètre Externe / Edge (TB1)"]
        E1["E1 : Analyste Security / Administrateur (Interface WASM Dioxus 0.7)"]
        E2["E2 : Pipeline CI/CD (Jenkins / GitLab / GitHub)"]
        E3["E3 : Dépôt Git Distant / Registre d'Images (Code Hostile)"]
    end

    subgraph TB2["Frontière de Confiance 2 : Plan de Contrôle Backend (TB2 — vectispire-server / vectispire-storage)"]
        P1["P1 : Gestionnaires API & Authentification (axum / Caller<R, A>)"]
        P2["P2 : Orchestrateur de Scan (ContainerExecutor / worker)"]
        P3["P3 : Ingesteur & Réconciliateur (results / backlog)"]
        P4["P4 : Moteur Conformité, ASVS 5.0 & Gate (compliance / asvs / gate)"]

        DS1[("DS1 : Base de Données SQL via sqlx 0.9<br/>(MySQL & PostgreSQL : Cibles, Scans, Issues, ASVS 5.0, t_audit_log, t_audit_anchor, Sessions)")]
        DS2[("DS2 : Espace de Stockage Éphémère<br/>(Workspace / tmp / Clones)")]
    end

    subgraph TB3["Frontière de Confiance 3 : Conteneurs et Pods de Scan Isolés (TB3)"]
        P5["P5 : Conteneurs & Pods d'Analyse (Syft, Grype, Gitleaks, Checkov, Semgrep)"]
    end

    subgraph TB4["Frontière de Confiance 4 : Agent Distant (TB4 — vectispire-agent)"]
        E4["E4 : Agent Distant Worker (Aucune dépendance DB/sqlx dans le graphe)"]
    end

    subgraph TB5["Frontière de Confiance 5 : Endpoint de Revue par Modèle (TB5) — une machine que vous exploitez, ou un tiers"]
        E7["E7 : Endpoint de Modèle (Ollama / API compatible OpenAI)"]
    end

    %% Flux de données (Data Flows)
    E1 -->|"F1 : Authentification & Triage VEX (HTTPS)"| P1
    E2 -->|"F2 : Évaluation Gate (POST /api/v1/gate - API Key)"| P1
    E3 -->|"F3 : Clonage Code / Pull Archive Image"| DS2

    P1 -->|"F4 : Lecture / Écriture Sessions, Utilisateurs & Rôles"| DS1
    P1 -->|"F5 : Déclenchement de Scan (Queue t_scan)"| DS1
    P1 -->|"F6 : Évaluation Conformité, ASVS 5.0 & Gate"| P4
    P4 -->|"F7 : Lecture Posture, Issues, SBOM, Extraits & Décisions ASVS"| DS1

    P2 -->|"F8 : Prise en charge des Scans Queued (Leader Lease)"| DS1
    P2 -->|"F9 : Préparation Workspace & Montage Source"| DS2
    P2 -->|"F10 : Lancement des Conteneurs / Pods d'Analyse éphémères"| P5
    DS2 -->|"F11 : Montage Read-Only du Code Source"| P5

    P5 -->|"F12 : Restitution des Artefacts Bruts (ScanArtifacts)"| P2
    P2 -->|"F13 : Transmission des Artefacts pour Ingestion"| P3
    P3 -->|"F14 : Normalisation, Empreintes & Écriture Scellée"| DS1

    E4 -.->|"F15 : Long-Polling Job Fetch (GET /api/v1/agent/jobs)"| P1
    E4 -->|"F16 : Lancement des Conteneurs / Pods d'Analyse Locaux"| P5

    P1 ==>|"F17 : Constats ou extraits ASVS scellés pour revue par modèle (HTTPS)"| E7
```

---

## 2. Matrice des Menaces STRIDE par Entité Individuelle

---

### Entité E1 : Analyste Security / Administrateur

| Catégorie STRIDE | Scénario de Menace / Vecteur d'Attaque | Impact Potentiel | Mesure de Contrôle & Mitigation Implémentée |
|---|---|---|---|
| **Spoofing** | Usurpation de session utilisateur par vol du jeton de session opaque (bearer) ou attaque par force brute / bourrage d'identifiants sur `/api/v1/auth/login`. | Accès non autorisé au tableau de bord d'administration, falsification des triages VEX. | Mots de passe hachés en **Argon2id** (`vectispire-crypto/src/password.rs`, 19 Mio), dérivations bornées par un **sémaphore de 4** (`state.rs`, attente 10 s → `503 Retry-After: 5`). Les mots de passe passent `password_policy` (≥ 12 unités UTF-16, 46 296 mots de passe courants embarqués, interdiction des mots du contexte) et la recherche hors ligne par dichotomie dans le fichier SHA-1 **HIBP** (`VECTISPIRE_BREACHED_PASSWORDS_FILE`, `breached_passwords.rs`, échec fermé). Plafonds d'échecs dans `t_login_attempt`, budget des clients connus (`t_sign_in_client`) et seau par adresse (`sign_in_bucket`). **Second facteur dû par tous les rôles sauf le compte simple** (`Role::owes_second_factor`, ASVS V6.3.3) — développeurs compris depuis la revue RC 1, parce que leurs demandes de triage, tickets et dépôts enregistrés portent leur nom : TOTP (`vectispire-crypto/src/totp.rs`), `Standing::EnrolmentRequired` qui restreint la session ouverte par seul mot de passe à l'enrôlement et à la déconnexion, et authentification unique refusée quand le fournisseur n'atteste aucun second facteur (`oidc::Candidate::admits`). Sessions : jetons aléatoires de 256 bits stockés uniquement sous forme d'**empreinte SHA-256** dans `t_session` (`token_hash`) ; côté interface WASM Dioxus 0.7 ([`session.rs`](../../../../vectispire-rust/crates/vectispire-ui/src/session.rs)), le jeton vit **en mémoire uniquement** (jamais dans `localStorage`, `sessionStorage` ni cookie). |
| **Repudiation** | Un utilisateur modifie la qualification d'une vulnérabilité critique en `NOT_AFFECTED` puis nie en être l'auteur. | Absence de responsabilité et impossibilité d'imputer la validation d'un risque. | Enregistrement obligatoire du `user_id` et de l'horodatage UTC dans `t_issue_triage_event` et `t_audit_log` (sérialisé sous le verrou `t_audit_chain_head`), reliés par une **chaîne d'empreintes SHA-256** (`audit::verify_chain`), doublés après commit sur un **thread système dédié** (`audit-mirror` dans `vectispire-storage/src/audit.rs`) vers un fichier **NDJSON** en ajout seul (`VECTISPIRE_AUDIT_MIRROR`), ancrés hors base par des jetons **RFC 3161 TSA** (`audit_anchoring.rs`, `t_audit_anchor`) et vérifiables hors ligne par [`vectispire-verify`](../../../../vectispire-rust/crates/vectispire-verify/src/lib.rs). **Le geste et son entrée sont validés ensemble** : un geste de gouvernance (triage, exception, règle permanente, compte et ses demandes, clé d'API) met son entrée en attente dans sa propre transaction (`t_audit_held`, V19) et la chaîne juste après le commit, ou dans la minute par la tâche `audit-held` — un processus arrêté entre les deux ne laisse plus une approbation dont le journal ne dit rien. Chaque scan accepté consigne aussi ses commandes conteneurs épurées (`recorded_command` / `audit_command_entries` — filtrées à `MAX_RECORDS`, plafonnées, ré-épurées contre les séquences ANSI/bidi et les secrets, et découpées dans `t_audit_log.description`). |
| **Elevation of Privilege** | Un utilisateur au rôle restreint ou un `AUDIT_READER` tente d'accéder aux fonctions d'administration, aux identifiants ou de sonder les routes cachées. | Contournement du contrôle d'accès basé sur les rôles (RBAC) ou énumération du parc. | Extracteur axum typé à la compilation **`Caller<R, A>`** ([`auth.rs`](../../../../vectispire-rust/crates/vectispire-server/src/http/auth.rs)) : chaque gestionnaire déclare son `Requirement` (`OwnAccount`, `Personal`, `Enrolling`, `AnyAccount`, `Writer`, `ChecklistWriter`, `AuditLogReader`, `CoverageReader`, `EstateInventoryReader`, `InstallationReader`, `GovernanceReader`, `SecurityLead`, `Administrator`, `PlatformGovernor`) et son `Admission`. Les routes anonymes sont tenues à `routes::ANONYMOUS`, vérifié par `every_route_refuses_the_anonymous_unless_listed` (`tests/http.rs`). **Confinement furtif d'`AUDIT_READER`** : `Role::AuditReader` n'atteint que son compte propre, la piste/dossier d'audit, la couverture de scan/inventaire des forges et ce que l'installation exécute ; toute autre route lui répond **404 `no-such-route`**, octet pour octet comme un chemin non servi (`ApiError::no_such_route`), tout en journalisant `ACCESS_DENIED` (`the_audit_reader_reaches_the_trail_and_its_own_account_only`). |
| **Elevation of Privilege** | Un compte connecté désigne un dépôt, un conteneur, un scan ou un constat appartenant au périmètre d'un autre compte (autorisation au niveau de l'objet, BOLA). | Les dépôts, constats et triages d'une autre équipe lus ou modifiés. | **Le risque principal de cette API, et celui que `Caller<R>` ne couvre pas seul** : l'extracteur prouve l'identité et le rôle de l'appelant, pas à qui appartient la ressource. Chaque route nommant une cible prend son appelant comme `Scoped<R>`, dont l'extracteur résout la **`Visibility`** (droits du compte ∪ droits des équipes ∪ droits des projets, croisés avec la restriction éventuelle d'une clé d'API) et la remet au service, qui la passe à la requête SQL avant pagination, ou refuse par `Visibility::require` en répondant **404, jamais 403**, afin qu'un refus ne confirme jamais l'existence. `every_target_route_resolves_visibility` (`tests/http.rs`) lit les extracteurs de chaque route dans le routeur : une route qui prend un paramètre de chemin ou de requête d'un appelant susceptible de ne pas voir toutes les cibles prend cet appelant comme `Scoped<R>` — la visibilité résolue à l'admission de la requête — ou fait échouer la suite, sauf à être nommée avec sa raison comme valable pour toute l'installation ; aucun gestionnaire n'est excusé autrement. |
| **Information Disclosure** | Un compte connecté quelconque lit l'écran de transparence (`GET /api/v1/transparency`) pour cartographier le réseau ou choisir un exploit — le registre interne d'où les images d'analyseurs sont mises en miroir, la version exacte de la base — ou demande le dossier signé en boucle. | Reconnaissance offerte au compte le moins privilégié ; clé de signature de l'installation et chaque SBOM lus à la demande. | `transparency::Detail` ne donne le registre du miroir et la version exacte de la base qu'aux rôles d'administration et au lecteur d'audit ; tout autre lecteur reçoit l'image sans son registre et la version majeure, à l'écran comme dans le dossier. Le dossier signé est tenu à **5 par compte en 10 minutes**, comptés entre instances dans `t_rate_window` (`Ceiling::TRANSPARENCY_DOSSIER`, `429` avec `Retry-After`). |

---

### Entité E2 : Pipeline CI/CD (Jenkins / GitLab / GitHub Actions)

| Catégorie STRIDE | Scénario de Menace / Vecteur d'Attaque | Impact Potentiel | Mesure de Contrôle & Mitigation Implémentée |
|---|---|---|---|
| **Spoofing** | Vol d'un jeton d'API d'intégration CI/CD stocké dans les secrets du pipeline. | Interrogation frauduleuse des API de Gate et exfiltration de la posture de sécurité des projets. | Clés d'API (`zsk_...`) cherchées par préfixe sur 12 caractères, stockées exclusivement sous forme d'**empreinte Argon2id** (`api_keys.rs`, cache `key_cache` SHA-256 d'une minute relisant tout de même la ligne en base), expirations configurables, restrictions par cible, portées typées (`ReadScope`, `ScanScope`, `ExportScope` sur `Caller<R, A>`) et budget de 600 req/min (`KeyBudget`). Un changement de rôle ou une désactivation révoque les clés du compte avec ses sessions, dans la même transaction : une clé ne doit aucun second facteur et survivrait sinon au geste qui répond à un incident. |
| **Information Disclosure** | Fuite d'informations confidentielles dans la réponse de l'évaluation du Quality Gate (`POST /api/v1/gate`). | Divulgation de la liste des vulnérabilités non corrigées à des tiers non autorisés. | L'évaluation (`routes::gate::evaluate`, `Scoped<Writer, ScanScope>`, décidée dans `gate_service`) ne renvoie que le verdict binaire (`passed`), les règles enfreintes et les compteurs par sévérité — jamais de secrets ni de code source. |

---

### Entité E3 : Dépôt Git Distant / Image de Conteneur (Code Hostile)

| Catégorie STRIDE | Scénario de Menace / Vecteur d'Attaque | Impact Potentiel | Mesure de Contrôle & Mitigation Implémentée |
|---|---|---|---|
| **Tampering** | Le code scanné inclut un fichier `.gitleaks.toml` malveillant pour ignorer la détection des secrets. | Masquage de failles de sécurité et contournement des contrôles d'audit. | **Règles imposées côté serveur** : `vectispire-scanning/src/secrets.rs` passe un `--config` interne et ignore la configuration du dépôt analysé ([ADR 0006](../../fr/decisions/0006-semgrep-rules-written-here.md)). Les suppressions en ligne (`# nosemgrep`, `gitleaks:allow`, `#checkov:skip=`) sont signalées comme `suppressedInSource` au lieu d'être obéies. |
| **Tampering** | Le dépôt scanné livre un `.checkov.yaml`/`.checkov.yml`, un `.gitleaksignore` ou un `.semgrepignore` — fichiers lus par les analyseurs dans l'arbre analysé — pour sauter des contrôles, écarter des secrets ou exécuter du Python Checkov arbitraire. | Anomalies réduites au silence, rapport propre résolvant le backlog et passant le gate ([ADR 0007](../../fr/decisions/0007-none-is-not-an-empty-list.md)) ; code cible exécuté dans le conteneur IaC. | **Retirés du clone avant qu'un analyseur ne tourne** : `config_files::remove_from` (`vectispire-scanning/src/config_files.rs`), appelé par [`ContainerExecutor`](../../../../vectispire-rust/crates/vectispire-scanning/src/runner.rs) sur le worker intégré comme sur les agents, les supprime à toute profondeur sans suivre les liens symboliques et journalise les suppressions. |
| **Elevation of Privilege** | Tentative d'évasion du conteneur d'analyse vers le socket Docker hôte ou les jetons Kubernetes du cluster. | Prise de contrôle totale de la machine hôte ou du cluster. | **Aucun conteneur ne monte le socket Docker — le plan de contrôle compris** ([ADR 0018](../../fr/decisions/0018-the-docker-socket-is-never-mounted.md)). Sous Docker ([`docker.rs`](../../../../vectispire-rust/crates/vectispire-scanning/src/docker.rs)), un `docker-socket-proxy` sur réseau interne filtre les appels, et les analyseurs tournent avec `CapDrop: ["ALL"]`, `no-new-privileges`, `ReadonlyRootfs: true`, source montée en lecture seule et `NetworkMode: "none"` pour le code/les secrets. Sous Kubernetes ([`pods.rs`](../../../../vectispire-rust/crates/vectispire-scanning/src/kubernetes/pods.rs), [ADR 0045](../../fr/decisions/0045-on-a-cluster-without-docker-agents-run-each-scanner-as-a-pod.md)), les pods imposent `automountServiceAccountToken: false`, `enableServiceLinks: false`, `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault` et une `NetworkPolicy`. **Résiduel** : `POST /containers/create` sur Docker accepte des `Binds`, donc une exécution de code *dans le plan de contrôle* atteint encore l'hôte ; seul un agent distant isole les deux. |

---

### Entité E4 : Agent Distant Worker (`vectispire-agent`)

| Catégorie STRIDE | Scénario de Menace / Vecteur d'Attaque | Impact Potentiel | Mesure de Contrôle & Mitigation Implémentée |
|---|---|---|---|
| **Spoofing** | Un agent non autorisé tente de se connecter au plan de contrôle pour récupérer des travaux de scan. | Exfiltration du code des projets ou falsification des rapports d'analyse. | Authentification obligatoire par clé révocable de portée `agent` (`agent_auth.rs`, Argon2id), HTTPS via `rustls` (`VECTISPIRE_TLS_CA_BUNDLE`, HTTP en clair refusé hors boucle locale), protocole exclusif HTTPS long polling (`/api/v1/agent/jobs`) et plage de contrat `AgentContract` (`OLDEST_SERVED..=CURRENT`). Les jetons porteurs refusés sont plafonnés par adresse (`bearer_ceiling`, 60/5 min) et audités (`BEARER_TOKEN_THROTTLED`). |
| **Tampering** | Une **clé API d'agent volée** sert à rendre un résultat vide, ce qui résout tout le backlog de la cible pour ce type. | Toutes les vulnérabilités ouvertes d'une cible disparaissent en silence des écrans, exports et verdict de gate. | **Attestation du résultat** ([`attestation.rs`](../../../../vectispire-rust/crates/vectispire-crypto/src/attestation.rs)) : un opérateur épingle une clé publique Ed25519 hors bande sur la ligne de l'agent, et ses résultats comme ses rapports d'échec doivent alors porter une signature Ed25519 sur l'identifiant du scan et le corps exact (`attestation::verify`). **La clé n'est jamais annoncée par l'agent.** Refus audités (`AGENT_RESULT_REFUSED`). **Opt-in par agent.** |
| **Information Disclosure** | Un **proxy qui termine TLS** entre l'agent et le plan de contrôle retire ou remplace la clé de scellement de l'agent pour lire une clé SSH ou un jeton HTTPS délégué. | Identifiant de déploiement d'un dépôt lu par l'administrateur du proxy. | **Clé de scellement signée** ([`sealing.rs`](../../../../vectispire-rust/crates/vectispire-crypto/src/sealing.rs), `recipient.rs`, [ADR 0031](../../fr/decisions/0031-a-sealing-key-is-believed-only-on-the-pinned-key.md)) : l'agent génère une paire **X25519** éphémère à chaque démarrage et signe son annonce avec sa clé **Ed25519** épinglée sur son identifiant et sa génération (`sealing::verify_announcement`) ; le plan de contrôle n'accepte qu'une clé vérifiée, garde la plus récente et scelle les identifiants délégués via X25519 + HKDF-SHA256 + AES-256-GCM (points d'ordre faible refusés par `was_contributory()` au scellement comme à l'ouverture). **Aucune remise en clair.** Refus audités (`AGENT_SEALING_KEY_REFUSED`) et signalés au SIEM (`VECTI-SEC-020`). |
| **Elevation of Privilege** | Un agent distant compromis tente d'exécuter des requêtes SQL sur la base centrale ou de lire les secrets maîtres. | Lecture/modification non autorisée de la base d'entreprise ou déchiffrement des identifiants stockés. | **Isolation garantie à la compilation par le graphe de crates** : `vectispire-agent` et `vectispire-scanning` n'ont **aucune dépendance** envers `vectispire-storage`, `sqlx` ni aucun pilote MySQL/PostgreSQL — contrôlé par [`deny.toml`](../../../../vectispire-rust/deny.toml) et [`isolation.rs`](../../../../vectispire-rust/crates/vectispire-agent/tests/isolation.rs) (`no_database_crate_is_in_the_agents_graph`). L'agent ne détient jamais `ENCRYPTION_KEY` ([ADR 0003](../../fr/decisions/0003-long-polling-for-agents.md)). L'arrêt gracieux appelle `agent.executor().settle(...)` pour drainer et nettoyer les conteneurs en cours. |

---

### Entité E5 : Fournisseur d'identité (connexion OIDC, provisionnement SCIM 2.0)

*Ajoutée après la première version de ce modèle : ni la fédération ni le provisionnement
n'existaient quand les entités ci-dessus ont été dessinées, et une entité qu'on ne dessine pas est
une entité sur laquelle on ne raisonne pas.*

| Catégorie STRIDE | Scénario de menace / Vecteur | Impact potentiel | Contrôle implémenté |
|---|---|---|---|
| **Spoofing** | Une identité du fournisseur revendique un compte Vectispire qu'on ne lui a jamais accordé, ou un second sujet se lie à un nom déjà attribué. | Prise de contrôle silencieuse d'un compte existant, administrateur compris. | La connexion (`single_sign_on.rs`, `vectispire-crypto/src/oidc.rs`) utilise Authorization Code + PKCE `S256`, comparaison d'état en temps constant, vérification RS256 du jeton d'identité via `ring` (`none`, `HS256` et clés embarquées refusés) et **rattachement strict sans provisionnement** : une identité sans compte est refusée et journalisée (`Single sign-on refused: no account named …`), et `sub` (`keycloak_id`) ne se lie sous verrou de ligne par défaut que sur adresse e-mail vérifiée (jamais sur un compte privilégié ou à MFA locale). Lever l'obligation de changer le mot de passe purge aussi les `t_mfa_challenge` en attente dans la même transaction, et les comptes fédérés refusent l'ancien hash local via `sign_in_password()` au changement de mot de passe comme à l'enrôlement/remplacement MFA. Le retour utilise `pipeline::detach_future` afin qu'une fermeture de connexion navigateur n'interrompe pas une transaction en cours. |
| **Elevation of Privilege** | Un administrateur de l'IdP élève un rôle par SCIM plutôt que par Vectispire, contournant son quatre-yeux et son journal. | Changement de rôle sans imputabilité côté Vectispire. | `/scim/v2/Users` et `/scim/v2/Groups` (`routes::scim`, `scim_auth::ScimClient`) exigent `VECTISPIRE_SCIM_ENABLED` et un jeton ≥ 32 caractères comparé en temps constant via `Secret::matches` ; sessions et clés d'API sur `/scim` reçoivent `403` (`ACCESS_DENIED`). SCIM ne peut ni créer ni élever un compte administratif (`Role::is_privileged`). |
| **Repudiation** | Un privilège accordé via le fournisseur ne laisse aucune trace ici. | Un changement dont personne ici ne peut rendre compte. | La connexion OIDC et le provisionnement SCIM écrivent via les mêmes chemins de stockage et d'audit (`t_audit_log`, acteur `SCIM provisioning`). |

---

### Entité E6 : Outil de ticketing externe (webhooks Jira, GitLab, GitHub, ServiceNow)

*Ajoutée après coup également. C'est le seul point d'entrée joignable sans compte, et c'est toute
la raison pour laquelle il mérite son propre tableau.*

| Catégorie STRIDE | Scénario de menace / Vecteur | Impact potentiel | Contrôle implémenté |
|---|---|---|---|
| **Spoofing** | N'importe qui sur le réseau poste un webhook forgé pour déplacer une décision de triage. | Une vulnérabilité non corrigée marquée résolue par un inconnu. | `routes::tickets` / `domain::tickets` vérifie chaque fournisseur — `X-Gitlab-Token`, HMAC-SHA256 GitHub sur le corps brut ou jeton partagé — via **`Secret::matches`** ([`secret.rs`](../../../../vectispire-rust/crates/vectispire-kernel/src/secret.rs)), comparant les empreintes SHA-256 avec `subtle::ConstantTimeEq` pour éviter toute fuite temporelle de longueur ou de préfixe, derrière un seau à 300 req/min par adresse et `t_rate_window` partagé. |
| **Spoofing** | Le même, sur un déploiement sans secret configuré. | Le précédent. | **Mitigé : un secret non configuré ferme la route.** Tant que `ticket_webhook_secret` est vide, tout appel reçoit `403` ; un secret scellé illisible échoue fermé (`401`) comme une mauvaise signature. Un « non affecté » accepté est mis en attente `pending_approval` pour une seconde personne. |
| **Tampering** | Un payload légitime rejoué ré-applique une décision entre-temps annulée. | Un constat rouvert silencieusement re-résolu. | **Mitigé pendant trente jours (`REPLAY_DAYS`).** `t_webhook_delivery` enregistre le SHA-256 de chaque corps accepté avec son fournisseur ; tout rejeu sous 30 jours répond `200` sans effet. **Résiduel** : un rejeu après 30 jours est réaccepté — et atterrit toujours dans la file d'approbation. |

---

### Entité E7 : Endpoint de revue par modèle (Ollama, ou une API compatible OpenAI)

*Ajoutée en dernier, alors qu'elle aurait dû l'être en premier. Tout flux vers un endpoint de
modèle est traité comme une frontière sortante non fiable même lorsque l'opérateur l'héberge lui-même :
« la destination est une machine que je contrôle » est une valeur de configuration, pas une propriété
de la conception.*

| Catégorie STRIDE | Scénario de Menace / Vecteur d'Attaque | Impact Potentiel | Mesure de Contrôle & Mitigation Implémentée |
|---|---|---|---|
| **Information Disclosure** | L'endpoint est une adresse publique : des constats ou des extraits sources ASVS scellés quittent le patrimoine sous la politique de rétention et la juridiction d'un tiers. | Exposition de la posture de vulnérabilités ou d'extraits choisis dépôt par dépôt. | La garde sortante (`vectispire_domain::outbound`, `crate::ai::validated_url`) applique `Policy::InternalRequired` par défaut — **résolvant le nom DNS** et refusant adresses publiques, link-local, métadonnées et points réservés. La lever exige `ai_review_allow_remote_url` (`true`). Revalidée à **chaque appel**, empêchant tout contournement en base. (`ai-advisor` et `owasp-review` n'envoient que des métadonnées de constats ; `checklist_ai_suggestions`, désactivé par défaut par deux verrous, n'envoie `asvs-excerpts` que s'il est activé ; le module dédié ASVS 5.0 sans IA dans `P4` reste strictement déterministe dans `TB2` et n'émet rien vers `E7`.) |
| **Repudiation** | Personne ne peut dire qui a décidé que des données pouvaient sortir vers un endpoint public, ni quand. | Une question sans réponse au premier audit qui la pose. | `ai_review_risk_acknowledged_by` / `_at` sont estampillés **par le serveur** depuis la session authentifiée et `Clock`, refusés sur le fil (`routes::settings`, `settings_admin`), effacés à la désactivation et journalisés dans `t_audit_log`. |
| **Spoofing** | Une destination du réseau interne qui n'est pas le modèle — faute de frappe ou rebinding DNS. | Données postées à un hôte ou service interne non prévu. | `OutboundGuard` + **`PinnedSender`** ([`pinned.rs`](../../../../vectispire-rust/crates/vectispire-server/src/egress/pinned.rs)) épinglent la connexion TCP aux adresses IP résolues lors de la validation, sans redirection et avec validation TLS `rustls`. **Résiduel** : une URL interne `http://` reste exposée à une usurpation locale sans TLS. |
| **Tampering** | L'endpoint renvoie des constats ou suggestions compromis visant à cacher une vulnérabilité ou en inventer une. | Effort de remédiation mal dirigé ou vrai problème écarté. | Les sorties du modèle sont **consultatives et additives** : les constats `ai_review` n'effacent jamais ceux d'un scanner, `include_ai_review` vaut `false` par défaut dans le gate ([ADR 0005](../../fr/decisions/0005-quality-never-blocks-the-gate.md)) et les suggestions de checklist restent des propositions jusqu'à validation humaine. |
| **Denial of Service** | Un endpoint lent ou indisponible retenant le chemin de requête ouvert. | Accumulation des requêtes ; blocage de l'écran appelant. | `ai_review_timeout_seconds` borne chaque appel ; `PinnedSender` applique des délais de lecture, un plafond global `DEADLINE_IN_TIMEOUTS` (2×) et une limite de corps de 4 Mio ; un échec reste absent (`None` / repli déterministe, [ADR 0007](../../fr/decisions/0007-none-is-not-an-empty-list.md)). |
| **Information Disclosure** | La clé d'API d'un endpoint tiers lue dans la table des réglages ou sur un écran. | Compte tiers exploitable par un tiers. | `ai_review_openai_key` est scellée dans l'un des **14 magasins scellés** (`Context::openai_key()`), écrite uniquement via `PUT /api/v1/settings/ai-openai-key`, refusée par la route générique des réglages et jamais renvoyée (`GET` n'indique que sa présence). |

---

### Processus P1 : Gestionnaires API & Couche de Sécurité Backend (`axum` / `vectispire-server`)

| Catégorie STRIDE | Scénario de Menace / Vecteur d'Attaque | Impact Potentiel | Mesure de Contrôle & Mitigation Implémentée |
|---|---|---|---|
| **Denial of Service** | Bombardement de requêtes HTTP sur la connexion, les scans ou les exports/imports lourds ; téléversements malveillants (XXE, bombes zip, malwares). | Épuisement des connexions/threads, OOM ou compromission des parseurs. | Pipeline borné (`pipeline.rs`) : `VECTISPIRE_MAX_CONCURRENT_REQUESTS` (64 par défaut, délestage immédiat `503 Retry-After: 1` ; sondes de santé exemptées), `VECTISPIRE_REQUEST_TIMEOUT` (60 s ; 10 min pour `LONG_ROUTES`), **sémaphore Argon2id de 4** (attente 10 s → `503`), délais d'instruction SQL (`VECTISPIRE_DB_STATEMENT_TIMEOUT`), attente pool DB (10 s → `503`), plafonds de corps (`RawBody<LIMIT>`, 1 Mio par défaut), limitation par IP (`sign_in_bucket`, `bearer_ceiling`), file asynchrone `t_scan` et baux `t_leader_lease`. Les 8 routes de téléversement sont analysées par **ClamAV** (`antivirus.rs` / `clamd.rs`, `zINSTREAM` si `VECTISPIRE_CLAMAV_ADDRESS` est défini ; le chart Helm refuse de se rendre sans `clamav.address` sauf `clamav.acknowledgeUnscanned` — échec fermé : `422 upload-infected` + audit `UPLOAD_INFECTED` / SIEM `MALWARE_UPLOAD_REFUSED`, ou `503 antivirus-unavailable`) avant tout parsing borné (`safe_xml` sans DTD, `strict_json`, limites de décompression zip). |
| **Information Disclosure** | Fuite d'informations sensibles via les réponses d'erreur ou routes de débogage. | Divulgation de la structure interne, erreurs SQL ou traces de pile. | `ApiError` typé (`error.rs`) renvoyant des réponses **RFC 9457** `application/problem+json` assainies avec `ProblemCode` et identifiant de corrélation `x-request-id` ; aucune trace de pile, requête SQL ni secret (`Secret` masque `Debug`). |
| **Information Disclosure** | Un compte sans administration lit les paramètres pour apprendre qui est alerté, quel compte du tracker agit et où partent les constats ; un proxy partagé conserve une liste SCIM de tous les comptes ou le recensement des clés. | Cibles d'hameçonnage ou de détournement désignées à tout lecteur ; données d'annuaire et de garde des clés servies depuis un cache à quelqu'un d'autre. | Les destinataires des alertes (`notification_mail_to`), le compte du tracker (`ticket_user`) et l'URL compatible OpenAI (`ai_review_openai_url`) sont `Sensitivity::Secret`, masqués aux non-administrateurs comme les URL de webhooks. `Cache-Control: no-store` couvre `/api/`, `/scim/`, `/actuator/` et `/v3/api-docs` (`headers::PRIVATE_PREFIXES`), et non plus `/api/` seul. |

---

### Processus P2 : Orchestrateur de Scan (`ContainerExecutor` / `worker.rs`)

| Catégorie STRIDE | Scénario de Menace / Vecteur d'Attaque | Impact Potentiel | Mesure de Contrôle & Mitigation Implémentée |
|---|---|---|---|
| **Elevation of Privilege** | Le worker intégré utilise la clé SSH du serveur hôte pour cloner des dépôts réservés. | Clonage non autorisé de projets confidentiels non assignés à la cible. | **Partiellement mitigé, risque résiduel accepté plutôt qu'absent.** Une `t_ssh_key` scellée attachée à une cible l'emporte et ne touche jamais celle de l'hôte. Mais `VECTISPIRE_HOST_SSH` (`WithoutKey::HostSsh` dans `worker.rs::docker_executor`) vaut **`true` par défaut**, retombant sur `~/.ssh` pour les dépôts sans clé. Le `docker-compose.yml` livré n'en monte aucune et fixe `VECTISPIRE_HOST_SSH=false`. **Sur une installation partagée, poser `VECTISPIRE_HOST_SSH=false`** afin qu'ajouter une URL ne puisse pas cloner avec l'identité de l'hôte. |
| **Denial of Service** | Dépôt massif, boucle infinie SAST ou sortie démesurée saturant la RAM ou le disque du worker. | Blocage du worker, OOM tuant les scans parallèles ou saturation disque. | Quotas CPU/RAM (`Limits`) et délais d'exécution par conteneur dans `ContainerExecutor` ([`runner.rs`](../../../../vectispire-rust/crates/vectispire-scanning/src/runner.rs)), **`MemoryBudget`** ([`budget.rs`](../../../../vectispire-rust/crates/vectispire-scanning/src/budget.rs), sémaphore de 1024 Mio par défaut bornant les tampons concurrents sur 16 créneaux) et **`BoundedOutput`** (`container.rs`, tmpfs borné en octets et inodes pour les sorties de plugins). |

---

### Processus P3 : Ingesteur & Réconciliateur (`results` / `backlog`)

| Catégorie STRIDE | Scénario de Menace / Vecteur d'Attaque | Impact Potentiel | Mesure de Contrôle & Mitigation Implémentée |
|---|---|---|---|
| **Tampering** | Un scanner plante et renvoie une liste vide `[]`, entraînant la clôture du backlog d'issues. | Suppression silencieuse des failles non corrigées dans le suivi historique. | **Principe « None is not empty »** ([ADR 0007](../../fr/decisions/0007-none-is-not-an-empty-list.md)) : une étape en échec reste `None` et laisse le backlog existant intact. |
| **Tampering** | Injection de doublons d'issues lors du traitement des résultats des scanners. | Pollution du backlog et perte des qualifications VEX existantes. | Calcul d'empreinte SHA-256 déterministe ([`Issue::fingerprint`](../../../../vectispire-rust/crates/vectispire-domain-findings/src/issue.rs), `uq_issue_fingerprint`) avec déduplication par emplacement `(filePath + line)`. |

---

### Processus P4 : Moteur de Conformité, ASVS 5.0 & Quality Gate (`compliance` / `asvs` / `gate`)

| Catégorie STRIDE | Scénario de Menace / Vecteur d'Attaque | Impact Potentiel | Mesure de Contrôle & Mitigation Implémentée |
|---|---|---|---|
| **Tampering** | Tentative de modification du résultat du verdict de Gate stocké en base. | Passage en production d'un composant vulnérable. | La réponse que reçoit un pipeline n'est jamais relue depuis la base : `routes::gate::evaluate` la recalcule à chaque requête via `gate::evaluate` sur les issues ouvertes et la politique active, puis enregistre le verdict dans `t_gate_verdict`. **Résiduel** : `t_gate_verdict` n'est pas chaîné par empreintes ; qui peut écrire en base peut réécrire l'historique des verdicts comme les issues lues par la barrière. |
| **Tampering** | Écrasement des décisions humaines ASVS 5.0 par les scans automatiques, rupture d'`Issue::fingerprint` lors de l'ajout de `cwes`/`asvs_refs`, ou injection d'URL `javascript:` dans les liens de preuve. | Perte silencieuse de justification d'audit/triage VEX ou XSS stocké au clic sur un lien de preuve. | `cwes` et `asvs_refs` (V15) sont exclus d'`Issue::fingerprint`, préservant l'identité et le triage des anomalies existantes d'un scan à l'autre. L'évaluation déterministe (`domain::asvs::evaluate`) calcule `measured` / `divergence` / suggestions consultatives sans écraser `t_project_asvs_entry`. `ValidatedEntry::parse` impose les identifiants du catalogue, une justification sur `NotApplicable` et une URL `evidenceUrl` HTTP/HTTPS ; chaque écriture audite `AsvsLevelUpdated` / `AsvsRequirementDecided`. |
| **Information Disclosure** | Exposition de scores réglementaires (NIS 2, DORA, ISO 27001) ou d'évaluations/exports OWASP ASVS 5.0 d'un projet partiellement visible à des tiers non autorisés (BOLA / injection de formules CSV). | Divulgation de faiblesses organisationnelles ou compromission des tableurs à l'ouverture d'un export CSV. | Filtrage strict par `Visibility` (celle que résout `Scoped<R>`) et contrôle `Caller<GovernanceReader>` sur les lots de preuves, registres de verdicts et exports PDF (`vectispire-server/src/pdf`). Pour ASVS 5.0 (`routes::asvs`), lectures/exports exigent `Scoped<AnyAccount>` et écritures `Scoped<Writer>`, et `sees_whole_project` (dans `asvs_service`) impose `Visibility::Everything`, un droit projet explicite ou la visibilité de tous les dépôts du projet (réponse **404** sinon) ; les `t_scan_asvs_excerpts` sont déchiffrés dans `TB2` sous `Sealing::scan_excerpts(scan_id)` et les exports CSV (`asvs::to_csv`) neutralisent les formules (`=`, `+`, `-`, `@`, `\t`, `\r` préfixés par `'`). |

---

### Processus P5 : Conteneurs et Pods d'Analyse Isolés (Syft, Grype, Gitleaks, Checkov, Semgrep)

| Catégorie STRIDE | Scénario de Menace / Vecteur d'Attaque | Impact Potentiel | Mesure de Contrôle & Mitigation Implémentée |
|---|---|---|---|
| **Information Disclosure** | Le conteneur d'analyse tente de transmettre le code source ou les secrets détectés vers un serveur externe. | Exfiltration de propriété intellectuelle et d'identifiants valides. | **Isolation réseau totale** (`NetworkMode: "none"` sous Docker, `NetworkPolicy` `vectispire.dev/network: none` sous Kubernetes) pour les analyseurs de code et de secrets (Gitleaks, Checkov, Semgrep). |
| **Elevation of Privilege** | Un binaire d'analyse compromis tente de modifier le système de fichiers hôte ou d'appeler l'API Kubernetes. | Altération du système de fichiers ou escalade sur le cluster. | Répertoire source monté en **lecture seule**, exécution non privilégiée avec `CapDrop: ["ALL"]`, `no-new-privileges`, `ReadonlyRootfs: true` ; sur les pods Kubernetes (`pods.rs`), `automountServiceAccountToken: false`, `enableServiceLinks: false`, `runAsNonRoot: true`, `allowPrivilegeEscalation: false` et `seccompProfile: RuntimeDefault`. |

---

### Stockage DS1 : Base de Données SQL Relationnelle (MySQL 8.4 LTS / 9.x & PostgreSQL 17 / 19 via `vectispire-storage`)

| Catégorie STRIDE | Scénario de Menace / Vecteur d'Attaque | Impact Potentiel | Mesure de Contrôle & Mitigation Implémentée |
|---|---|---|---|
| **Tampering** | Injection SQL ou dérive silencieuse du schéma entre moteurs. | Lecture/écriture arbitraire en base ou divergence de schéma. | **Confinement SQL et paramétrage à la compilation** : les requêtes paramétrées `sqlx` 0.9 sont strictement confinées à `vectispire-storage` ([`deny.toml`](../../../../vectispire-rust/deny.toml) interdit `sqlx` et les pilotes à toute autre crate) ; [`Engine::sql`](../../../../vectispire-rust/crates/vectispire-storage/src/lib.rs) traduit uniformément `?` et les guillemets entre MySQL et PostgreSQL ; les identifiants `char(36)` sont rognés (`trim_end()`) contre le remplissage d'espaces PostgreSQL. Les migrations manuelles **`V1`–`V19`** (`vectispire_schema_history`, empreintes SHA-256) font seules autorité, appliquées par le compte propriétaire (`vectispire upgrade-schema`) tandis que le processus applicatif ne détient que des droits DML sur les lignes. |
| **Information Disclosure** | Vol des clés SSH privées, secrets d'intégration ou extraits scellés lors d'un dump SQL ou d'une sauvegarde divulguée. | Compromission des accès Git, webhooks, secrets MFA ou extraits de suggestions IA. | Chiffrement obligatoire au repos en **AES-256-GCM** (format `v2:`, nonce 96 bits, donnée associée de ligne, `vectispire-crypto/src/cipher.rs`) ou **HashiCorp Vault Transit** (`vault:v<n>:…`, `VECTISPIRE_ENCRYPTION_KMS_TYPE=vault`) sur **14 magasins scellés** (`Store::ALL` dans `encryption_census.rs`, inventoriés par `GET /actuator/encryption` et rescellés via `vectispire reseal-secrets`). En mémoire, les secrets utilisent `Secret(Zeroizing<String>)` (`secret.rs`), et les sous-commandes CLI câblent `SystemResolver` + `outbound_settings` (`main.rs`). |
| **Information Disclosure** | Conservation indéfinie des rapports bruts de secrets (`Gitleaks`) contenant des jetons en clair. | Fuite d'identifiants valides en cas d'accès direct à la base. | Purge automatique des charges brutes (`t_scan.cves`, `sbom`) par la tâche `retention`. Sur l'exécutant ([ADR 0049](../../fr/decisions/0049-each-scan-keeps-its-evidence.md)), la preuve Gitleaks est réduite à une liste blanche de champs de localisation et Semgrep/Checkov perdent les extraits de code ; `Finding` et `Issue` ne conservent **que le fichier et la ligne**, jamais la valeur du secret en clair. |
| **Tampering** | Suppression ou modification malveillante de lignes dans `t_audit_log`, y compris troncature des dernières entrées. | Effacement de la preuve d'actions d'administration. | **Chaîne de hachage SHA-256** (`t_audit_log`, sérialisée par le verrou `t_audit_chain_head`, vérifiée par `audit::verify_chain`), doublée après commit sur un **thread système dédié** vers un fichier NDJSON en ajout seul (`VECTISPIRE_AUDIT_MIRROR`), ancrée hors base par jetons **RFC 3161 TSA** (`t_audit_anchor`) et vérifiable hors ligne sans serveur ni base par [`vectispire-verify`](../../../../vectispire-rust/crates/vectispire-verify/src/lib.rs) (la vérification DSSE refuse également tout `keyid` non vide qui ne correspond pas). |
| **Spoofing / Information Disclosure** | Un hôte répond à la place de la base ou de Vault, ou écoute entre eux et le plan de contrôle. | Chaque ligne stockée, le jeton Vault et chaque secret scellé ou ouvert lus ou altérés en transit. | Un certificat racine fourni (`VECTISPIRE_DB_SSL_ROOT_CERT`, ou celui de l'URL) implique `verify-identity` — le mode par défaut l'ignorait et acceptait tout certificat ; une connexion dont le certificat n'est pas vérifié est signalée à chaque démarrage sauf si la base est sur cette machine. Un point d'accès Vault en HTTP simple arrête le démarrage sauf si Vault est sur cette machine (`config::vault_settings`), comme l'agent refuse un plan de contrôle en HTTP simple. **Résiduel** : sans certificat racine et hors de cette machine, l'identité de la base n'est pas vérifiée — c'est dit dans le journal, pas refusé. |

---

### Stockage DS2 : Espace de Stockage Éphémère (`Workspace` / `tmp`)

| Catégorie STRIDE | Scénario de Menace / Vecteur d'Attaque | Impact Potentiel | Mesure de Contrôle & Mitigation Implémentée |
|---|---|---|---|
| **Information Disclosure** | Maintien des répertoires temporaires de clonage ou identifiants sur le disque hôte après la fin de l'analyse. | Lecture locale du code source ou de secrets par d'autres processus système. | Nettoyage récursif garanti du dossier `Workspace` à la fin ou libération ; clés SSH de déploiement écrites en `0600` hors des montages analyseurs et supprimées avec le clone ; jetons HTTPS transmis à `git` par en-têtes d'environnement restreints à l'hôte. |
| **Tampering** | Modification du code source cloné dans l'espace temporaire avant l'exécution du scanner. | Falsification des constats d'analyse. | Espace de travail créé dans un répertoire temporaire sécurisé (`0700`) accessible uniquement par l'utilisateur du processus Vectispire, et monté en lecture seule dans les conteneurs d'analyse. |

---

### Flux de Données en Transit — les flux dont le *transit* porte une menace propre

*Chaque flux du diagramme **est** analysé — à ses deux extrémités, dans les matrices d'entités,
de processus et de magasins de données ci-dessus, là où une menace visant `P5` ou `DS2` a sa place.
Ce qui suit est l'ensemble plus restreint où la traversée elle-même est l'exposition,
indépendamment de ce qui se trouve à chaque bout. Les autres ne sont délibérément pas répétés ici.*

| Flux DFD | Catégorie STRIDE | Scénario de Menace / Vecteur d'Attaque | Impact Potentiel | Mesure de Contrôle & Mitigation Implémentée |
|---|---|---|---|---|
| **F1, F2 (API HTTP & Interface WASM Dioxus 0.7)** | **Information Disclosure / XSS** | Interception des identifiants ou des jetons d'API en transit sur le réseau, ou injection de script/style dans l'interface navigateur. | Vol de sessions utilisateur ou de jetons d'accès CI. | **Vectispire n'impose pas TLS** : le chiffrement du transport et HSTS reviennent au proxy inverse placé devant lui (`headers.rs` omet HSTS afin de laisser joignable une origine interne en HTTP simple). Chaque réponse pose des en-têtes stricts ([`headers.rs`](../../../../vectispire-rust/crates/vectispire-server/src/http/headers.rs)) : `Content-Security-Policy` avec `default-src 'self'`, **`style-src 'self'`** (sans `'unsafe-inline'`), **`script-src 'self' 'wasm-unsafe-eval'`** (sans `'unsafe-eval'`), `object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'`, ainsi que `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, COOP/COEP/CORP et `Cache-Control: no-store` sur `/api/`, `/scim/`, `/actuator/` et `/v3/api-docs`. Dans l'interface WASM Dioxus 0.7 : les jetons porteurs vivent **en mémoire uniquement** ([`session.rs`](../../../../vectispire-rust/crates/vectispire-ui/src/session.rs)), le presse-papiers passe par un **`Reflect::get`** sûr (`clipboard.rs`) et les téléchargements passent par des URL d'objet **`Blob`** révoquées à la libération (`download.rs`). **Résiduel** : un déploiement exposé sans proxy TLS transporte sessions et clés d'API en clair — le `docker-compose.yml` livré publie le port sur `127.0.0.1` par défaut (`VECTISPIRE_PUBLISH_ADDRESS`) : il y faut un choix de l'opérateur, plus un oubli. |
| **F12, F14 (Ingestion)** | **Tampering** | Injection de doublons d'issues ou altération des constats lors du transfert vers la base. | Pollution du backlog et perte des décisions VEX. | Empreinte SHA-256 déterministe ([`Issue::fingerprint`](../../../../vectispire-rust/crates/vectispire-domain-findings/src/issue.rs)) avec déduplication par emplacement `(filePath + line)`. |
| **F15 (Long-Polling Agent)** | **Elevation of Privilege** | Un agent distant tente d'injecter du SQL ou d'accéder à la base à travers le flux de récupération de tâches. | Injection SQL et accès direct aux données. | HTTPS via `rustls` (`VECTISPIRE_TLS_CA_BUNDLE`), DTO JSON typés (`vectispire-contracts`) et **absence garantie à la compilation** de `vectispire-storage` et `sqlx` dans `vectispire-agent` et `vectispire-scanning` ([`isolation.rs`](../../../../vectispire-rust/crates/vectispire-agent/tests/isolation.rs), [`deny.toml`](../../../../vectispire-rust/deny.toml), [ADR 0003](../../fr/decisions/0003-long-polling-for-agents.md)). |
| **F17 (Revue par Modèle & Sorties)** | **Information Disclosure / SSRF** | Appels sortants HTTP/TLS/syslog (modèles, webhooks, forges, trackers, SIEM, ClamAV, TSA) atteignant des métadonnées cloud, services internes ou destinations publiques par rebinding DNS. | Perte de confidentialité ou SSRF vers le réseau interne. | `OutboundGuard` + **`PinnedSender`** ([`pinned.rs`](../../../../vectispire-rust/crates/vectispire-server/src/egress/pinned.rs)) / `SyslogSender` (`siem/syslog.rs`) valident les adresses IP résolues à chaque appel et épinglent la socket aux adresses vérifiées sans redirection ; les endpoints de modèles exigent des adresses internes par défaut sauf activation explicite de `ai_review_allow_remote_url` avec acquittement estampillé côté serveur. Voir **E7**. |
