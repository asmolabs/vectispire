# Dossier d'Architecture — 04. Vue Infrastructure & Déploiement

* **Projet :** Vectispire — ASPM & Control Plane de Sécurité (2.0.0 — Rust + Dioxus 0.7)
* **Modèle :** `bflorat/modele-da` — Modèle de Dossier d'Architecture (Bertrand Florat)
* **Statut :** Validé · **Version :** 2.0

---

## 1. Topologie de Déploiement & Architecture Physique

Vectispire 2.0.0 est livré sous forme de binaires Linux natifs dans des images minimales
`debian:trixie-slim` (`vectispire-rust/Dockerfile` et `Dockerfile.agent`, UID/GID `1000:1000`)
embarquant `ca-certificates`, `git` et `openssh-client` — sans `curl` ni `wget` (les sondes
appellent `vectispire probe`). Deux topologies de déploiement sont prises en charge :

```mermaid
flowchart TB
    subgraph Mono["Mode Monolithique (Instance Unique)"]
        Ctrl1["Binaire vectispire (Axum + UI précompressée + Worker intégré)"]
        Proxy1["docker-socket-proxy (Réseau interne lecture seule)"]
        Docker1["Démon Docker Local"]
        DB1[("MySQL 8.4/9.x ou PostgreSQL 17/19")]
        Ctrl1 --> Proxy1 --> Docker1
        Ctrl1 --> DB1
    end

    subgraph Dist["Mode Distribué Multi-Agents"]
        Ctrl2["Plan de Contrôle Clusterisé (vectispire)"]
        DB2[("MySQL 8.4/9.x ou PostgreSQL 17/19")]
        TLSProxy["Proxy Inverse HTTPS (/api/v1/agent/*)"]
        AgentA["vectispire-agent (Docker / sidecar dind)"]
        AgentB["vectispire-agent (Exécuteur Kubernetes)"]
        Verifier["vectispire-verify (CLI Auditeur Hors Ligne)"]

        Ctrl2 --> DB2
        AgentA -.->|"HTTPS Long-Polling + X25519/Ed25519"| TLSProxy --> Ctrl2
        AgentB -.->|"HTTPS Long-Polling + X25519/Ed25519"| TLSProxy
    end
```

### 1.1 Artefacts Livrés
- **`vectispire`** (`vectispire-server`) : Binaire unique hébergeant le plan de contrôle Axum,
  l'interface statique (`/app/ui`, précompressée `.br`/`.gz`), 22 tâches de fond, le worker intégré
  optionnel et les sous-commandes d'exploitation (`migrate`, `upgrade-schema`, `reseal-secrets`,
  `reset-second-factor`, `verify`, `probe`).
- **`vectispire-agent`** : Agent distant autonome prenant en charge les exécuteurs `docker` et
  `kubernetes`.
- **`vectispire-verify`** : Binaire CLI autonome d'audit hors ligne (également inclus dans l'image
  du plan de contrôle sous `/usr/local/bin/vectispire-verify` et publié en actif de release signé)
  sans aucune dépendance réseau ou SQL.

---

## 2. Matrice de Compatibilité SGBD & Migrations SQL Natives

Vectispire 2.0.0 prend en charge **deux familles de bases de données (MySQL 8.4 LTS / 9.x et
PostgreSQL 17 / 19)** via `sqlx` 0.9 (macro `on!` et adaptation de dialecte `Engine::sql`, sans ORM).

| Famille de SGBD | Versions Testées | Dialecte de Schéma | Usage Cible |
|---|---|---|---|
| **PostgreSQL** | 17.6, 19.0 | `postgresql` | Production (Cluster d'Entreprise) |
| **MySQL** | 8.4 LTS, 9.4 | `mysql` | Production (Environnements Cloud / RDS / Mono-nœud) |

### 2.1 Autorité du Schéma (`vectispire_schema_history`) & Montées de Version à Moindre Privilège
- **SQL natif rédigé à la main (V1–V19)** : Les migrations résident sous
  `vectispire-rust/crates/vectispire-storage/schema/` (`common/` avec les marqueurs de type
  `MigrationDialect`, et `mysql/` / `postgresql/` lorsque le DDL diverge), contrôlées par empreintes
  SHA-256 dans `vectispire_schema_history`.
- **Mise à jour dédiée (`vectispire upgrade-schema`)** : Applique les migrations en attente sous le
  compte propriétaire du schéma puis quitte sans ouvrir de port d'écoute ni exiger `ENCRYPTION_KEY`,
  permettant à l'instance applicative de tourner avec un compte à moindre privilège.
- **Conversion hors ligne (`vectispire migrate`)** : Les bases Java 1.0 (V106) existantes sont
  refusées au démarrage du serveur et converties hors ligne à sens unique vers une base cible vide
  via `vectispire migrate --from <java> --to <empty>`
  ([`SWITCH_TO_RUST.fr.md`](../../../fr/SWITCH_TO_RUST.fr.md)).
- **TLS de la base** : Un certificat racine fourni (`VECTISPIRE_DB_SSL_ROOT_CERT`) vérifie l'identité
  du serveur (`verify-identity`) sauf si `VECTISPIRE_DB_SSL_MODE` dit autre chose ; une connexion non
  vérifiée vers une base hors de cette machine est journalisée à chaque démarrage.

---

## 3. Confinement du Démon Docker, Compose & Kubernetes (Helm)

1. **Aucun montage direct du socket sous Compose** : Conformément à l'[ADR
   0018](../../fr/decisions/0018-the-docker-socket-is-never-mounted.md), le socket Docker est isolé
   derrière `docker-socket-proxy` (autorisant `PING`, `VERSION`, `INFO`, `CONTAINERS`, `IMAGES`,
   `POST` ; refusant `EXEC`) sur un réseau interne.
2. **Déploiement Compose ([`docker-compose.yml`](../../../../docker-compose.yml))** :
   Déploie les images Rust (`ghcr.io/asmolabs/vectispire:2.0.0-rc.1` et `vectispire-agent:2.0.0-rc.1`),
   utilise `vectispire probe` en `HEALTHCHECK`, place `TMPDIR`/`HOME` sous le répertoire de
   travail UID `1000` et fait transiter les agents par un proxy Caddy (`agent-tls` sur
   `https://agent-tls:8443`, `/api/v1/agent/*` uniquement, 404 ailleurs) avec
   `VECTISPIRE_TLS_CA_BUNDLE`. Le port du plan de contrôle est en HTTP simple : il est publié sur
   `127.0.0.1` par défaut (`VECTISPIRE_PUBLISH_ADDRESS`), pour un proxy TLS de l'hôte ; `0.0.0.0` est
   un choix que l'opérateur énonce.
3. **Chart Helm ([`deploy/helm/vectispire/values.yaml`](../../../../deploy/helm/vectispire/values.yaml))** :
   - **Arrêt gracieux du Plan de Contrôle** : `terminationGracePeriodSeconds: 90` (plancher du
     schéma à `75 s` : `35 s` requêtes HTTP, `10 s` tâches de fond, `15 s` mutations détachées et
     entrées d'audit, `15 s` balayage des conteneurs du worker intégré via
     `BuiltInWorker::settle()`).
   - **Arrêt & Exécuteurs de l'Agent** : `terminationGracePeriodSeconds` vaut `90` par défaut
     (`drainTimeoutSeconds: 60` injecté en `VECTISPIRE_AGENT_DRAIN_TIMEOUT` + `15 s` d'envoi des
     rapports d'échec + `marginSeconds: 15`). Prend en charge le **sidecar `dind`**
     (`docker:29.9.2-dind` sur socket Unix partagé, jamais TCP) ou l'**exécuteur pods
     `kubernetes`**
     ([décision 0045](../../fr/decisions/0045-on-a-cluster-without-docker-agents-run-each-scanner-as-a-pod.md))
     exécutant chaque scanner dans un namespace `PodSecurity: restricted` protégé par une
     `ValidatingAdmissionPolicy` et un PVC de cache pour la base de vulnérabilités.
   - **Séparation des Nœuds** : Une anti-affinité obligatoire interdit aux pods d'agents de partager
     les nœuds du plan de contrôle (qui détient `ENCRYPTION_KEY`).
   - **Mise à Niveau du Schéma & Analyse des Téléversements** : un conteneur d'initialisation
     `upgrade-schema` applique les migrations en attente sous le propriétaire du schéma avant que
     rien ne serve (ASVS V13.2.2), et le chart refuse de se rendre sans `clamav.address` sauf si
     `clamav.acknowledgeUnscanned: true` énonce que les téléversements peuvent être stockés sans
     analyse (ASVS V5.4.3).

---

## 4. Architecture de l'Agent Distant (`vectispire-agent`) & Vérificateur (`vectispire-verify`)

- **Transport & Épinglage** : Long-polling HTTPS unidirectionnel sortant (`GET
  /api/v1/agent/jobs?wait=30`) ; le HTTP en clair est refusé au démarrage hors adresses loopback
  explicites. Les AC privées sont épinglées via `VECTISPIRE_TLS_CA_BUNDLE` (`PinnedCa`).
- **Zéro Accès Base de Données** : `vectispire-agent` ne contient aucun pilote SQL dans son graphe
  de dépendances et ne détient jamais `ENCRYPTION_KEY`
  ([ADR 0003](../../fr/decisions/0003-long-polling-for-agents.md)).
- **Nettoyage après Crash & Drainage** : Au démarrage après `hello`, `Docker::adopt` supprime les
  conteneurs orphelins marqués `dev.vectispire.agent=<agent_id>` ; sur `SIGTERM`, l'agent cesse de
  réclamer, attend `VECTISPIRE_AGENT_DRAIN_TIMEOUT`, interrompt les scans restants et renvoie des
  rapports d'échec transitoires signés pour ré-enfilement immédiat.

---

## 5. Sondes de Santé & Métriques Prometheus

- **Sondes Séparées (`routes::health`)** :
  - `GET /actuator/health/liveness` : Répond `DOWN` **uniquement** lorsqu'une tâche de fond
    supervisée est bloquée/figée — jamais si la base de données est injoignable, évitant le
    redémarrage simultané de tous les pods.
  - `GET /actuator/health/readiness` (alias `GET /actuator/health`) : Vérifie la connectivité SGBD,
    la santé des tâches de fond (bloquées ou en boucle de crash) et la validité du jeton Vault
    Transit. Aucune sonde n'est délestée sous charge.
- **Métriques (`GET /actuator/prometheus`)** : Authentification stricte par jeton porteur de collecte
  (`VECTISPIRE_METRICS_SCRAPE_TOKEN[_FILE]`, jamais une session utilisateur), exposant latences et
  compteurs HTTP (`vectispire_http_requests_total`, `vectispire_http_request_duration_seconds`),
  compteurs de délestage, métriques de pool et jauges file/agents (budget de requête 2 s, état
  `vectispire_database_counts_up`).
