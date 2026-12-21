# 04 — Exécution et déploiement

Ce qu'un déploiement a le droit d'être, ce qu'il refuse au démarrage, comment la charge et les
échecs sont encadrés, et comment plusieurs instances se coordonnent.

## Worker embarqué vs agents distants

Il existe un seul binaire de plan de contrôle (`vectispire`) et un interrupteur,
`VECTISPIRE_EMBEDDED_WORKER`, qui décide si le plan de contrôle exécute aussi les conteneurs
localement :

| | Worker embarqué (`true`, par défaut) | Agents distants (`false`) |
|---|---|---|
| Qui détient l'accès Docker / Kubernetes | le plan de contrôle (`BuiltInWorker` + `Reports`) | chaque `vectispire-agent` |
| Qui atteint la base de données | le plan de contrôle | le plan de contrôle, **uniquement** |
| Qui détient `ENCRYPTION_KEY` / jeton Vault | le plan de contrôle | le plan de contrôle, **uniquement** |
| Ce qu'un agent reçoit | — | une clé de portée `agent` et des secrets scellés par scan en X25519 |

Lorsque `VECTISPIRE_EMBEDDED_WORKER=false`, `main.rs` construit `BuiltInWorker::off()` et
`Reports::of_instance(None, …)` : `POST /api/v1/projects/{id}/reports` répond `409
report-executor-unavailable` au lieu de mettre en file des travaux sans exécutant, et les tâches de
fond `built-in-worker` et `report-worker` se déclarent oisives via `Pulse::idle`.

Les agents distants (`vectispire-agent`) choisissent leur exécutant une fois au démarrage via
`VECTISPIRE_AGENT_EXECUTOR` (`docker` par défaut, ou `kubernetes` selon la
[décision 0045](decisions/0045-on-a-cluster-without-docker-agents-run-each-scanner-as-a-pod.md)). Ils reçoivent les tâches par long polling
HTTP ([0003](decisions/0003-long-polling-for-agents.md)) sur HTTPS (le HTTP en clair est refusé hors
loopback), annoncent `agent::CURRENT` sur `POST /api/v1/agent/hello` (servi sur la plage
`OLDEST_SERVED..=CURRENT`, toute divergence répondant `409 ContractMismatch` fatale) et signalent
les échecs via `POST /api/v1/agent/jobs/{id}/failure`.

- **Sidecar Docker sous Helm (`docker:dind`)** : sous Kubernetes, les pods d'agent exécutent soit
  l'exécutant Kubernetes (un Pod `restricted` par étape avec `activeDeadlineSeconds` et
  `terminationGracePeriodSeconds: 0`), soit un sidecar `docker:dind` (`privileged` ; `dind-rootless`
  est refusé au rendu Helm sauf acquittement explicite car l'uid 1000 ne peut lire les espaces de
  travail créés sous root, décision 0038).
- **Drain gracieux de l'agent (`settle()`)** : sur `SIGTERM` / Ctrl-C, l'agent cesse de réclamer,
  attend jusqu'à `VECTISPIRE_AGENT_DRAIN_TIMEOUT` (60 s par défaut) la fin des scans en cours,
  interrompt les restants pour nettoyer conteneurs/pods et envoyer des rapports d'échec transitoire
  signés (grâce de 15 s), puis appelle `agent.executor().settle(15 s)` pour attendre toutes les
  suppressions en cours.

### Une analyse qui n'a pas pu s'exécuter

Les échecs rapportés par un agent, par le worker intégré ou par expiration de bail passent tous par
`dispatch::end_attempt` et `domain::failure::FailureKind` : un échec **permanent** fait échouer
l'analyse aussitôt ; un échec **transitoire** la remet en file avec un repli `t_scan.not_before`
(1 min, 5 min, 15 min). Côté agent, les échecs de réclamation appliquent un repli exponentiel
plafonné à 2 minutes avec gigue.

## Validation unique au démarrage (`Config`)

`vectispire_server::config::Config` lit chaque variable d'environnement et secret
`/run/secrets/<NOM>` / `<NOM>_FILE` une seule fois au démarrage avant d'ouvrir le port d'écoute :

- **Garde des secrets et base obligatoires** : refuse de démarrer sans `VECTISPIRE_DB_URL` ou sans
  garde de chiffrement (`ENCRYPTION_KEY` ou `VECTISPIRE_ENCRYPTION_KMS_TYPE=vault`, où
  `Transit::start` vérifie la clé Transit avant de servir). Un `VECTISPIRE_ENCRYPTION_VAULT_ENDPOINT`
  en HTTP simple est refusé sauf si Vault est sur cette machine : le jeton et chaque secret scellé
  traverseraient le réseau en clair.
- **TLS de la base** : un certificat racine fourni (`VECTISPIRE_DB_SSL_ROOT_CERT`) implique
  `verify-identity` sauf si `VECTISPIRE_DB_SSL_MODE` dit autre chose ; une connexion dont le
  certificat n'est pas vérifié est journalisée en avertissement à chaque démarrage, sauf vers une
  base sur cette machine.
- **Pool et délais** : `VECTISPIRE_DB_POOL_SIZE` (16 par défaut, `1..=1000`),
  `VECTISPIRE_DB_STATEMENT_TIMEOUT` (aligné sur le délai de requête de 60 s ; désactivé sur le pool
  de migration à 2 connexions), `VECTISPIRE_TRUSTED_PROXIES` (vide par défaut, validé au
  démarrage), `VECTISPIRE_METRICS_SCRAPE_TOKEN` (≥ 32 caractères si défini).
- **Contrôles de démarrage** : `VECTISPIRE_BOOTSTRAP_PASSWORD` est validé via `NewPassword::parse`
  à la création du premier compte ; `VECTISPIRE_BREACHED_PASSWORDS_FILE` est ouvert et vérifié avant
  de servir ; `VECTISPIRE_CLAMAV_ADDRESS` est éprouvé au démarrage par `PING` et un flux de 32 Mio
  (le plus grand téléversement) afin qu'un `StreamMaxLength` insuffisant bloque le démarrage plutôt
  que les utilisateurs. La variable reste facultative pour le binaire ; le chart Helm refuse de se
  rendre sans `clamav.address` sauf si `clamav.acknowledgeUnscanned: true` dit que les téléversements
  peuvent être stockés sans analyse — ce n'est pas à un oubli d'en décider.

## Base de données

**Deux familles de bases de données (MySQL 8.4 LTS / 9.x et PostgreSQL 17 / 19)** sont supportées
et testées à l'identique en CI (`scripts/test-databases.sh`), choisies par `VECTISPIRE_DB_URL`.
SQLite est refusé. Une base Java 1.0 est refusée au démarrage en renvoyant vers `vectispire migrate`.

## Pipeline de requêtes et délestage par classe (`pipeline.rs`)

Chaque requête HTTP traverse `pipeline::layered` de l'extérieur vers l'intérieur :

1. **`x-request-id`** : conserve un jeton client sain (≤ 64 caractères) ou génère un UUID, renvoyé
   dans chaque réponse et cité comme `correlationId` sur les erreurs 500.
2. **Span de trace structuré, en-têtes de sécurité** (`headers::security_headers`), **métriques
   Prometheus** (`metrics`) et **capture de panics** (convertis en 500 `unexpected-failure`).
3. **Adresse client et plafond de jetons porteurs** (`client_address`, `bearer_ceiling`).
4. **Délestage isolé par classe (`admission_of`)** : la concurrence générale suit le pool
   (`4 × pool_size`, soit **64** par défaut pour un pool de 16 ;
   `VECTISPIRE_MAX_CONCURRENT_REQUESTS`), répondant `503 Retry-After: 1` à saturation :
   - **Sondes et métriques** (`/actuator/health*`, `/actuator/prometheus`) ne sont **jamais délestées**.
   - **Routes de connexion** (`SIGN_IN_ROUTES`) disposent d'un quota réservé (`max(4, bound / 8)`),
     isolant les dérivations Argon2id du trafic d'interface.
   - **Long-polls des agents** (`WAITING_ROUTES`) disposent de leur propre plafond (`1 024`) et
     ne détiennent un permis que pendant l'examen de la file, le relâchant via `pipeline::Hold`
     durant l'attente afin que la charge UI n'affame jamais la flotte d'agents.
5. **Délais et `ReadBy`** : les routes standard expirent à **60 s** ; les exports, PDF et
   téléversements listés dans `LONG_ROUTES` disposent de **10 min**
   (`VECTISPIRE_LONG_REQUEST_TIMEOUT`). `ReadBy` applique le même délai à la lecture du corps.
6. **Détachement (`detach` et `detach_future`)** : les méthodes modificatrices (`POST`/`PUT`/
   `PATCH`/`DELETE`) s'exécutent dans des tâches détachées via `pipeline::detach`, et le retour
   OIDC `GET /login/oauth2/code/oidc` détache sa transaction `sign_in` via `pipeline::detach_future`.
   Chaque tâche détachée conserve son permis jusqu'à la fin, s'exécute sous le `TaskTracker` du
   processus et est bornée par `Cut` à `2 × délai` (journalisant `REQUEST_CUT` en cas de coupure)
   afin qu'une déconnexion client ne perde jamais une écriture d'audit après commit.

## 22 tâches de fond supervisées (`maintenance::JOBS`) et sondes

Les **22 tâches de fond** (`outbox-relay`, `lease-reclaim`, `triage-expiry`, `housekeeping`,
`scan-scheduler`, `ticket-sweep`, `forge-discovery`, `forge-token-watch`, `change-reviews`,
`compliance-history`, `owasp-weekly`, `threat-feeds`, `posture-digest`, `checklist-reminders`,
`built-in-worker`, `credentialed-backlog`, `report-worker`, `report-run-sweep`,
`report-evidence-retention`, `vault-token`, `audit-anchoring`, `audit-held`) sont lancées ensemble par
`maintenance::spawn` sous `maintenance::supervise` :

- **Supervision et `Pulse`** : chaque tâche bat son pouls `Pulse::beat(next_within)` à chaque passe
  ou se déclare oisive (`Pulse::idle()`) lorsqu'elle est désactivée par configuration. Un panic ou un
  retour non annoncé relance la tâche avec pause exponentielle (1 s jusqu'à 5 min) et bascule la
  disponibilité à `DOWN` pendant 2 min de stabilité. Une tâche en retard au-delà de `3 × next_within
  + 5 min` est signalée bloquée (*stalled*).
- **Tâches par exécution (`spawn_in_slot` et `LeaseKeeper`)** : `forges::worker` et `reports`
  exécutent leurs tâches unitaires sous `maintenance::spawn_in_slot`, protégées par `AbortOnDrop`
  pour annuler les gardes `LeaseKeeper` et libérer les sémaphores en cas de panic ou d'arrêt.
- **Coordination multi-instance** : `scan-scheduler` s'appuie sur `t_leader_lease` (`scheduler`) et
  un verrou de ligne par cible ; `outbox-relay`, `forge-discovery`, `change-reviews`, `report-worker`,
  `ticket-sweep`, `threat-feeds` et `built-in-worker` procèdent par réservation conditionnelle en
  base ; `housekeeping`, `compliance-history`, `owasp-weekly` et `audit-anchoring` sont idempotents
  ou arbitrés par clé unique ; `audit-held` déplace chaque entrée d'audit en attente en supprimant sa
  ligne sous le verrou de la chaîne, si bien que deux instances ne la chaînent qu'une fois.
- **Vivacité vs disponibilité (`routes::health`)** :
  - `/actuator/health/liveness` échoue **uniquement** sur une tâche bloquée — jamais sur une panne
    de base de données ou pendant des redémarrages en boucle.
  - `/actuator/health` (disponibilité) répond `DOWN` sur panne base de données, tâche en boucle
    d'échec ou bloquée, ou jeton Vault refusé (`Kms::token_refused`), mais reste `UP` si ClamAV
    tombe (les téléversements échouant déjà en fail-closed `503 antivirus-unavailable`). Aucune
    sonde n'est jamais délestée.

## Arrêt gracieux en 75 s et grâce Helm de 90 s

Sur `SIGTERM` ou Ctrl-C (`main.rs`), le plan de contrôle déroule un arrêt ordonné sur 75 secondes :

1. **Écouteur HTTP (`SHUTDOWN_GRACE = 35 s`)** : annule le jeton d'arrêt et attend jusqu'à 35 s les
   requêtes en vol (au-delà des 30 s du long-poll agent) avant de fermer les sockets restants.
2. **Tâches de fond (`JOBS_GRACE = 10 s`)** : `maintenance::stop` interrompt et attend les 22
   superviseurs.
3. **Tâches détachées et audit (`TASKS_GRACE = 15 s`)** : `pipeline::drain` ferme et attend le
   `TaskTracker` des mutations détachées, finalisations OIDC et écritures d'audit.
4. **Nettoyage des conteneurs (`REMOVALS_GRACE = 15 s`)** : `tokio::join!(worker.settle(15 s),
   reports.settle(15 s))` attend la suppression des conteneurs Docker issus des exécutions
   interrompues.

Dans `deploy/helm/vectispire/`, `terminationGracePeriodSeconds` vaut **90** par défaut (minimum 75
au schéma) pour le plan de contrôle et `agents.shutdown.drainTimeoutSeconds + 15 + marginSeconds`
(**90** s) pour les agents afin que Kubernetes n'envoie jamais `SIGKILL` en plein drain.

## Métriques, conteneurs et Compose

- **Prometheus (`GET /actuator/prometheus`)** : exige `VECTISPIRE_METRICS_SCRAPE_TOKEN` (≥ 32
  caractères, extracteur `Scraper` en temps constant). Jamais délesté ; les comptages SQL sont bornés
  à 2 s (`vectispire_database_counts_up 0` en cas d'expiration, métriques absentes plutôt que nulles).
  Les étiquettes n'emploient que les gabarits de route (`MatchedPath`).
- **Images et Compose** : `vectispire-rust/Dockerfile` et `Dockerfile.agent` s'appuient sur
  `debian:trixie-slim` avec `git` et `openssh-client` sous uid/gid `1000:1000`, et `vectispire probe`
  en `HEALTHCHECK` (sans `curl` ni `wget`). `docker-compose.yml` déploie les images Rust, le volume
  nommé du miroir d'audit, les répertoires `work` et un proxy TLS Caddy (`agent-tls`) limitant le
  réseau agent à `/api/v1/agent/*`. Le port du plan de contrôle est en HTTP simple : Compose le
  publie donc sur `127.0.0.1` par défaut (`VECTISPIRE_PUBLISH_ADDRESS`), pour un proxy TLS de l'hôte ;
  `0.0.0.0` se règle en connaissance de cause. Les
  étiquettes de version (`2.Y.Z`, `2.Y`, `2`) ne déplacent jamais `latest`.
