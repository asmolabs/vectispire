# Dossier d'Architecture — 03. Vue Dimensionnement & Performances

* **Projet :** Vectispire — ASPM & Control Plane de Sécurité (2.0.0 — Rust + Dioxus 0.7)
* **Modèle :** `bflorat/modele-da` — Modèle de Dossier d'Architecture (Bertrand Florat)
* **Statut :** Validé · **Version :** 2.0

---

## 1. Exigences Non Fonctionnelles de Performance & Pipeline de Requêtes

1. **Latence Quality Gate & Backlog (`LOAD_TEST_RUST.fr.md`)** : `POST /api/v1/gate` évalue le
   backlog ouvert indexé d'une cible en $< 300\text{ ms}$. Sous charge de 100 000 anomalies
   (300 cibles), l'index sur la colonne générée `t_issue.severity_rank` (V7,
   `idx_issue_state_rank_seen`) a ramené le tri de la première page de `101 ms` à `0,09 ms`
   (`36 ms` p50 / `252 ms` p95 de bout en bout), et le recalcul EPSS par pages de `500` lignes a
   réduit 20 030 mises à jour de `~50 s` à `0,8 s`.
2. **Délestage Isolé par Classe (`crates/vectispire-server/src/http/pipeline.rs`)** :
   - **Plafond Général Indexé sur le Pool** : Par défaut `REQUESTS_PER_CONNECTION * pool_size`
     (`4 × 16 = 64` requêtes simultanées via `VECTISPIRE_MAX_CONCURRENT_REQUESTS`), répondant
     `503 Retry-After: 1` plutôt que d'empiler les requêtes jusqu'au timeout d'acquisition `sqlx` de
     10 secondes.
   - **Isolation des Classes (`admission_of`)** : Les sondes de santé (`/actuator/health*`) et les
     métriques Prometheus (`/actuator/prometheus`) ne sont **jamais délestées**. Les routes de
     connexion (`SIGN_IN_ROUTES`) disposent d'une réserve dédiée (`1/8` du plafond général, minimum
     4) afin qu'un pic sur le backlog ne bloque pas l'authentification. Les long-polls des agents
     (`WAITING_ROUTES`) utilisent `Hold::release` et `Hold::retake` : un agent en attente en mémoire
     (plafonné à `waiting_cap = 1 024` scrutations) ne retient **aucun** permis général, ne prenant
     un permis agent que durant la brève lecture de la file.
3. **Échéances Non Oisives, `ReadBy` & Détachement des Mutations** :
   - **Échéances** : `60 s` par défaut (`VECTISPIRE_REQUEST_TIMEOUT`), portées à `600 s`
     (`VECTISPIRE_LONG_REQUEST_TIMEOUT`) pour les exports, rendus PDF, explications IA et uploads
     volumineux listés dans `LONG_ROUTES`.
   - **`ReadBy`** : Encapsule le corps de requête HTTP pour exiger sa réception complète avant
     l'échéance de la route — éliminant les blocages lents au-delà des simples timeouts d'inactivité
     `tower-http`.
   - **`detach` & `detach_future`** : Toutes les méthodes HTTP mutatrices (et explicitement
     `detach_future` sur le rappel OIDC `GET /login/oauth2/code/oidc`) s'exécutent dans une tâche
     suivie par `tokio_util::task::TaskTracker` en conservant le permis de charge jusqu'à la fin,
     bornées à `DETACHED_FACTOR = 2`× l'échéance (avec trace d'audit `REQUEST_CUT` en dernier
     recours). Une coupure client n'interrompt jamais une écriture validée avant son entrée d'audit.
4. **Exécution Bloquante & Parallélisme Borné** :
   - Les traitements CPU ou E/S synchrones (dérivations Argon2id, génération PDF `pdf-writer`,
     compression/vérification ZIP et résolution DNS `SystemResolver`) sont déportés via
     `tokio::task::spawn_blocking`.
   - Les appels multiples (états de clés/identifiants, forges, enrichissement de modèles) passent
     par `join_bounded` (`limit = 8`) sur `JoinSet`, préservant l'ordre sans prolifération de tâches.
5. **Profils WebAssembly & Binaire Serveur (`Cargo.toml`)** :
   - **`[profile.release]`** (plan de contrôle et agent) : `opt-level = 3`, `lto = "fat"`,
     `codegen-units = 1`, `overflow-checks = true` pour les chemins serveur et cryptographiques.
   - **`[profile.wasm-release]`** (bundle navigateur `vectispire-ui`) : `opt-level = "z"`,
     `strip = "none"` (post-traité par `wasm-opt -Oz` et `scripts/precompress-ui.sh` en `.br` et
     `.gz`) et `overflow-checks = false` — produisant `~8,09 Mo` brut (`8 087 084 octets` le 18/12/2026 vs
     plafond `WASM_BUDGET_BYTES = 9 300 000`) et `~1,89 Mo` Brotli (`1 893 020 octets` vs plafond
     `WASM_BROTLI_BUDGET_BYTES = 2 177 000`), chaque plafond valant la mesure plus 15 % (`rust.yml`).

---

## 2. Volumétrie, Dimensionnement SGBD, Rétention & Effacement RGPD

| Entité / Table | Estimation Volumétrique (100 Cibles, 10 000 Scans) | Stratégie de Gestion, Indexation & Rétention |
|---|---|---|
| **`t_scan` (Historique scans)** | ~ 100 000 lignes / an | Index `(repo_id, id)` et `(container_id, id)` ; purge horaire des payloads bruts au-delà de `retention_keep_per_target` et `retention_max_age_days`. |
| **`t_finding` (Constats bruts)** | ~ 500 000 lignes | Index `(scan_id)`, `(package_name)` et `(issue_id)` ; purgé en cascade enfants d'abord lors de la suppression des cibles effacées. |
| **`t_issue` (Backlog réconcilié)** | ~ 10 000 à 50 000 anomalies uniques | Colonne générée `severity_rank` (V7) avec `(state, severity_rank, last_seen_at desc, id desc)`, `(state, repo_id)`, `(state, container_id)`, `(fingerprint)` et `(identifier)`. |
| **`t_scan_evidence` (Sorties brutes)** | Borné par analyse | Blobs gzip compressés plafonnés par `VECTISPIRE_EVIDENCE_RAW_MAX_BYTES` (`16 Mio` par défaut, réglable de `1 o` à `48 Mio`), réappliqué côté plan de contrôle. |
| **`t_audit_log` & `t_audit_anchor`** | ~ 50 000 entrées d'audit / an | Chaîné par empreintes (`t_audit_chain_head`) et ancré à l'extérieur ; **jamais purgé par rétention**, uniquement pseudonymisé à la suppression de compte par `erasure` (`erased_by`). |
| **`t_rate_window` & Tables Auth** | Fenêtres éphémères | La tâche horaire `housekeeping` purge par lots bornés `t_session`, `t_mfa_challenge`, `t_login_attempt`, `t_rate_window`, `t_sign_in_client`, les `t_account_request` tranchées, ainsi que verdicts, SBOM de build, exécutions de rapports et échanges IA au-delà de `evidence_retention_days`. |

### 2.1 Effacement RGPD des Comptes (`storage::erasure`)
La suppression d'un compte (`DELETE /api/v1/users/{id}` ou SCIM `DELETE`) s'exécute en une seule
transaction : près de 50 colonnes d'attribution sont effacées ou pseudonymisées en `erased:<id>`,
les clients connus et contacts de checklist sont supprimés et les lignes du journal d'audit sont
expurgées tout en conservant `erased_by` pointant vers l'entrée `USER_DELETED` chaînée, maintenant
la vérifiabilité complète de la chaîne.

---

## 3. Coordination d'Échelle (`t_leader_lease` & `t_rate_window`)

### 3.1 Baux de Leadership (`t_leader_lease`) & Prises Conditionnelles
Le plan de contrôle exécute **22 tâches de fond supervisées** (`maintenance::JOBS`) sur chaque
instance. Seul **`scan-scheduler`** s'appuie sur `t_leader_lease` via compare-and-swap optimiste
(jamais de `SELECT … FOR UPDATE`) complété par un verrou de ligne par cible ; toutes les autres
tâches (`outbox-relay`, `lease-reclaim`, `triage-expiry`, `housekeeping`, `ticket-sweep`,
`forge-discovery`, `forge-token-watch`, `change-reviews`, `compliance-history`, `owasp-weekly`,
`threat-feeds`, `posture-digest`, `checklist-reminders`, `built-in-worker`,
`credentialed-backlog`, `report-worker`, `report-run-sweep`, `report-evidence-retention`,
`vault-token`, `audit-anchoring`, `audit-held`) reposent sur des `UPDATE` conditionnels ou des clés uniques afin
de coordonner les réplicas sans conflit.

```sql
update t_leader_lease
   set holder = ?, expires_at = ?, acquired_at = ?, updated_at = ?
 where name = ? and holder = ? and expires_at = ?;
```

### 3.2 Fenêtres de Débit Partagées (`t_rate_window`)
Pour la limitation multi-instances des webhooks de trackers (`VECTISPIRE_WEBHOOK_REQUESTS_PER_WINDOW`,
300/min par IP ou `/64` par défaut), `storage::rate_windows::hit` exécute un upsert atomique et lit
le rang du compteur dans **une seule transaction** sous verrou de ligne, empêchant les réplicas de
dépasser le plafond configuré.

---

## 4. Quotas de Ressources & Budgets Mémoire (`MemoryBudget`, `BoundedOutput`, Conteneurs)

### 4.1 Dimensionnement Natif du Plan de Contrôle
Compilé en binaire natif Rust (`vectispire`) sans tas JVM, le plan de contrôle n'exige aucun réglage
`-Xmx` ; le chart Helm prévoit par défaut `500m` CPU / `1 Gio` de requête mémoire et `2 Gio` de
limite.

### 4.2 Budget Mémoire de l'Agent (`MemoryBudget`, `vectispire-scanning/src/budget.rs`)
Parce qu'un agent peut exécuter jusqu'à 16 analyses en parallèle avec des tampons pouvant atteindre
256 Mio chacun, `MemoryBudget` impose un plafond global par processus
(`VECTISPIRE_AGENT_MEMORY_BUDGET_MIB`, `1024 Mio` par défaut, plancher `256 Mio`, plafond `1 Tio`)
via un `tokio::sync::Semaphore` compté en Kio :
- Chaque lecteur (stdout/stderr de scanner, sortie de plugin ou téléversement de résultat) réserve
  son plafond d'un bloc (`MemoryBudget::reserve`) et attend si la flotte de slots en cours sature le
  budget.
- Dès la lecture achevée, `Reservation::keep(actual_bytes)` restitue aussitôt les permis non
  utilisés, évitant tout déclenchement de l'OOM killer sur l'hôte.

### 4.3 Sorties Bornées (`BoundedOutput`) & Limites des Conteneurs
Chaque conteneur lancé par `vectispire-scanning` (Docker ou Kubernetes) respecte des bornes strictes :
- **Mémoire Conteneur** : `2 Gio` (`Limits::default_for_host`), `512` PID, timeout de `15 minutes` et
  **`all_but_one` cœurs CPU** (plancher à 1 CPU, borné sur `docker info` côté Docker).
- **Flux & Scratch** : Plafond stdout de `256 Mio` (`Limits::DEFAULT_OUTPUT_BYTES`), stderr de
  `1 Mio` (`STDERR_BYTES`) et scratch `tmpfs` `noexec` `/tmp` de `512 Mio`.
- **`BoundedOutput`** : Volume `tmpfs` borné en octets et en inodes (`OUTPUT_INODES` : `4 096`
  fichiers pour les plugins d'analyse jusqu'à `256 Mio`, `16` fichiers pour les plugins de rapports
  jusqu'à `MAX_OUTPUT_BYTES = 50 Mio`), complété par une marge `emptyDir` de `64 Mio` pour `/vectispire`
  sous Kubernetes et des plafonds d'inspection de `64 Mio` dans `clone` / `secrets`.
