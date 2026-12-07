# Tableau de bord — Vectispire en Rust

Le suivi de la réécriture Rust (`vectispire-rust/`). **Les sections marquées « généré » sont lues dans le
code** par `scripts/dashboard.py` — ne les modifiez pas à la main, elles seraient réécrites. Les autres
sections s'écrivent à la main.

```bash
python3 vectispire-rust/scripts/dashboard.py            # met à jour les chiffres
python3 vectispire-rust/scripts/dashboard.py --record   # et ajoute le commit courant à l'évolution
```

## En bref _(généré)_

<!-- generated:overview -->
État au 07/12/2026, `cdd9957bb` sur `rust-2` + 132 fichier(s) non commités.

| Indicateur | Valeur | Progression |
|---|---|---|
| Routes Java servies par Rust | 293 / 322 | ██████████████████░░ 91 % |
| Contrats externes (agent, CI/CD, entrants) | 63 / 70 | ██████████████████░░ 90 % |
| Exigences ASVS niveau 2 implémentées | 128 / 202 applicables | █████████████░░░░░░░ 63 % |
| Exigences ASVS partielles / à faire | 28 / 41 | |
| Tests (déclarés) | 1447 | |
| Lignes de Rust (`src/`) | 164207 | |
<!-- /generated:overview -->

## Décisions en attente

| Posée le | Question | Pour qui | Contexte |
|---|---|---|---|
| 02/12/2026 | Durcir l'acceptation des URL de dépôt côté Java, Rust suivant ? `https://0169.254.169.254/x` et `git@169.254.169.254.:a/b` passent (lus comme des noms, rattrapés par le DNS au clone), `https://github.com:99999/a` passe avec le port 99999. | équipe Java | Reproduit à l'identique en Rust : c'est un contrat. |
| 02/12/2026 | Le garde sortant Java laisse passer `http://docker_proxy:2375/` (hôte lu `docker_proxy:2375`, port 80) ; une URL de base sans `jdbc:` est recopiée dans le refus (un mot de passe y serait affiché) ; le refus d'un `KUBERNETES_SERVICE_PORT` illisible nomme `KUBERNETES_SERVICE_HOST`. Corriger côté Java ? | équipe Java | Reproduit à l'identique en Rust. |
| 05/12/2026 | Le curseur du registre des verdicts (`GET /gate/verdicts`) porte des millisecondes alors que la colonne garde des microsecondes : à la page suivante, des verdicts de la même milliseconde que la ligne frontière sont sautés. Corriger dans les deux plans de contrôle ensemble (un client peut envoyer le curseur à l'un ou l'autre) ? | équipe Java | Reproduit à l'identique en Rust. |
| 06/12/2026 | ✅ **Décidé** : Rust a son propre schéma, migration unique depuis Java 1.0 final, bascule hors ligne sans cohabitation (retour = restauration de la sauvegarde). | utilisateur | `ARCHITECTURE.md`, « The switch ». Java est à 1.0.0-rc.3 (V106), le portage lit encore V102. |
| 01/12/2026 | Amender la décision 0043 §3 : PostgreSQL est testé et supporté par Rust (17.6, 19.0), hors 1.0 côté Java. | produit | Écart noté dans `ARCHITECTURE.md`. |
| 07/12/2026 | ✅ **Décidé** : MySQL 8.4 LTS rejoint la campagne Rust (`mysql84`, `mysql:8.4.13`, l'image du `docker-compose.yml`), en local et dans `rust.yml`. | utilisateur | Première campagne en cours sur `cdd9957bb`. |

## Prochaines étapes

_Fait (07/12/2026), campagne des quatre serveurs en cours : **la signature et les documents** (clé ECDSA P-256 cosign prouvée dans les deux sens avec la JVM, `p256` 0.14 contre RUSTSEC-2026-0387, routes `/crypto`, export de projet signé, document de checklist et approbation finale, attestations), **la posture** (tableau de bord, scorecards, remédiation, conformité par projet et par solution, historique et paquet de preuves signé), **l'exploration** (inventaire, diff de SBOM, surface et chemins d'attaque, rayon d'impact, historique et son CSV aux octets de Java, EPSS et KEV, exceptions, ingestion VEX par les règles du triage, canaux de notification, file des agents, conseiller sans modèle). Non portés : le module OWASP, l'exécution des plugins de rapport, les synchronisations programmées des flux, les PDF, les écrans des checklists._

1. **Projets et conformité** (voir 3) — prochain lot.
2. **SSO/OIDC** et le seau de connexion par adresse (`LoginRateLimitFilter`).
3. **Les checklists et le rapport OWASP** : modèles (12 routes), checklists de projet (~20 routes), lecture et rendu XLSX, mesure des règles, document signé, livraison de `checklist_answer` et `owasp_report` ; puis la conformité par projet et par solution (attend la scorecard de périmètre de la posture), l'historique de conformité et le paquet de preuves.
4. **Le côté sortant des tickets** (ouverture, fermeture, balayage, réglages) et les routes de scorecard.
5. **L'agent Rust** : types du domaine, annonce de sa clé de scellement, signature de ses rapports, exécution.
6. **Les rapports et l'export de projet** (contrat CI/CD : rendu par plugin de rapport, signature cosign), le catalogue de règles amont, l'AC épinglée des trackers et le client IA. Les PDF (posture, conformité), le mail (SMTP), le miroir d'audit, l'autorité de certification épinglée (`PinnedCa`).
7. **Le schéma Rust et la migration depuis Java 1.0 final** (décidé le 06/12/2026) : un schéma propre à Rust, une migration unique hors ligne, sans cohabitation. Le schéma se conçoit d'un seul tenant, une fois les modules portés ; la migration se teste sur une base migrée par le vrai Java 1.0, qui doit donc être publié.

## Points d'attention

- **Les notifications par mail ne partent pas côté Rust** : aucune ligne mail n'est mise en file (étape 6) — sans cohabitation, ce manque bloque la bascule.
- **`checklist_answer` et `owasp_report` sont mis en file mais pas livrés par le relais Rust** : seul un relais Java les traiterait. Sans cohabitation, ils s'accumulent jusqu'au portage des checklists (étape 3).
- **Le répertoire de build** était remonté à 97 Go (cache incrémental de plusieurs compilations parallèles) : `incremental = false` dans le profil dev, binaires de test périmés supprimés, 31 Go maintenant.
- **La campagne MySQL dépasse une heure** (chaque test crée une base et rejoue plus de 100 migrations) : durabilité relâchée sur le serveur de test ; si cela ne suffit pas, une base modèle migrée une fois puis clonée.
- **Le portage lit encore le schéma Java V102** alors que Java est à V106 : sans conséquence tant que le schéma Rust et la migration (étape 7) remplacent cette lecture.
- **Le magasin de confiance TLS sortant est webpki** (pas le `cacerts` de la JVM) : une destination signée par une AC interne est refusée tant que `PinnedCa` n'est pas porté.
- **Le plafond de requêtes par clé d'API est fixe (600/min)** : `VECTISPIRE_API_KEY_REQUESTS_PER_MINUTE` n'est pas lu. Les plafonds par adresse comptent l'adresse du pair : derrière un proxy, tous les clients en partagent un (proxys de confiance non portés).
- **`cargo deny` n'est pas installé sur cette machine** : la vérification des licences et des avis tourne seulement en CI, qui n'a jamais tourné.
- **Rien n'est poussé** : la branche `rust-2` n'existe qu'en local, le workflow `.github/workflows/rust.yml` n'a jamais tourné.
- **Le build navigateur (wasm32, `dx`) n'a jamais tourné** : la chaîne d'outils locale n'a pas la cible ; l'interface n'est vérifiée que par rendu `dioxus-ssr`.
- **RUSTSEC-2023-0071** (`rsa`, via `sqlx-mysql`) ignoré avec sa raison dans `deny.toml` : aucune clé RSA n'est utilisée.
- Les suites base de données tournent sur les conteneurs `vectispire-rust-test-*` uniquement — jamais sur un autre conteneur de la machine.

## Contrats externes _(généré)_

Ce qu'un autre programme appelle — l'agent de la version précédente, les pipelines CI/CD, les
intégrations — et qui doit répondre exactement comme Java.

<!-- generated:contracts -->
| Famille | Servies | Progression |
|---|---|---|
| Protocole agent | 9 / 9 | ████████████████████ 100 % |
| API CI/CD et intégrations | 38 / 43 | ██████████████████░░ 88 % |
| Intégrations entrantes | 16 / 18 | ██████████████████░░ 89 % |

<details><summary>Le détail, route par route</summary>

**Protocole agent**

- ✅ `PUT /api/v1/agent/executors`
- ✅ `POST /api/v1/agent/hello`
- ✅ `GET /api/v1/agent/jobs`
- ✅ `POST /api/v1/agent/jobs/{}/failure`
- ✅ `POST /api/v1/agent/jobs/{}/heartbeat`
- ✅ `POST /api/v1/agent/jobs/{}/result`
- ✅ `GET /api/v1/agent/plugins/{}/{}`
- ✅ `GET /api/v1/agent/rules/{}`
- ✅ `POST /api/v1/agent/sealing-key`

**API CI/CD et intégrations**

- ✅ `POST /api/v1/gate`
- ✅ `GET /api/v1/gate/verdicts`
- ✅ `POST /api/v1/repositories/{}/scan`
- ✅ `POST /api/v1/containers/{}/scan`
- ✅ `GET /api/v1/scans`
- ✅ `GET /api/v1/scans/{}`
- ✅ `GET /api/v1/scans/{}/sbom`
- ✅ `GET /api/v1/repositories`
- ✅ `GET /api/v1/containers`
- ✅ `GET /api/v1/solutions`
- ⬜ `GET /api/v1/solutions/{}/compliance`
- ✅ `GET /api/v1/projects/{}`
- ⬜ `GET /api/v1/projects/{}/compliance`
- ✅ `GET /api/v1/projects/{}/components`
- ✅ `GET /api/v1/projects/{}/export`
- ✅ `GET /api/v1/projects/{}/checklists/{}/document`
- ✅ `GET /api/v1/schemas/project-export/{}`
- ✅ `GET /api/v1/issues`
- ✅ `GET /api/v1/issues/{}`
- ✅ `GET /api/v1/repositories/{}/sarif-imports`
- ✅ `POST /api/v1/repositories/{}/sarif-imports`
- ✅ `GET /api/v1/repositories/{}/build-sbom-imports`
- ✅ `POST /api/v1/repositories/{}/build-sbom-imports`
- ✅ `GET /api/v1/repositories/{}/coverage-imports`
- ✅ `POST /api/v1/repositories/{}/coverage-imports`
- ✅ `GET /api/v1/repositories/{}/test-report-imports`
- ✅ `POST /api/v1/repositories/{}/test-report-imports`
- ✅ `GET /api/v1/targets/{}/{}/issues.sarif`
- ✅ `GET /api/v1/targets/{}/{}/issues.csv`
- ✅ `GET /api/v1/targets/{}/{}/issues.csaf.json`
- ✅ `GET /api/v1/targets/{}/{}/vex`
- ⬜ `GET /api/v1/targets/{}/{}/posture.pdf`
- ✅ `GET /api/v1/csaf/aggregate.json`
- ✅ `GET /api/v1/csaf/scans/{}/csaf.json`
- ✅ `GET /api/v1/cyclonedx/aggregate.json`
- ✅ `GET /api/v1/cyclonedx/projects/{}/cyclonedx-vex.json`
- ✅ `GET /api/v1/cyclonedx/scans/{}/cyclonedx-vex.json`
- ✅ `GET /api/v1/vex/aggregate.json`
- ✅ `GET /api/v1/vex/scans/{}/openvex.json`
- ✅ `GET /api/v1/compliance/summary`
- ✅ `GET /api/v1/compliance/frameworks/{}`
- ⬜ `GET /api/v1/compliance/export.pdf`
- ⬜ `GET /api/v1/compliance/evidence-bundle.zip`

**Intégrations entrantes**

- ✅ `GET /api/v1/crypto/public-key.pub`
- ✅ `GET /api/v1/crypto/public-keys`
- ⬜ `GET /api/v1/crypto/public-keys/{}.pub`
- ✅ `GET /scim/v2/Users`
- ✅ `POST /scim/v2/Users`
- ✅ `GET /scim/v2/Users/{}`
- ✅ `PUT /scim/v2/Users/{}`
- ✅ `PATCH /scim/v2/Users/{}`
- ✅ `DELETE /scim/v2/Users/{}`
- ✅ `GET /scim/v2/Groups`
- ✅ `POST /scim/v2/Groups`
- ✅ `GET /scim/v2/Groups/{}`
- ✅ `PUT /scim/v2/Groups/{}`
- ✅ `PATCH /scim/v2/Groups/{}`
- ✅ `DELETE /scim/v2/Groups/{}`
- ✅ `POST /api/v1/tickets/webhook/{}`
- ⬜ `GET /api/v1/scorecards/badges/{}.svg`
- ✅ `GET /actuator/health`

</details>
<!-- /generated:contracts -->

## Modules _(généré)_

<!-- generated:modules -->
| Module Java | État | Détail |
|---|---|---|
| schema (Flyway) | ✅ done, both engines | history and schema identical to Flyway 12.4.0's on MySQL and on PostgreSQL (`tests/database.rs`), a Flyway-migrated database opens unchanged, and Flyway validates what this migrator wrote |
| access — sign-in, sessions, password change, the second factor, roles, visibility, integration API keys, SCIM provisioning, the account requests of four-eyes | 🟡 verify`): TOTP as Java — RFC 6238 over HMAC-SHA1, Java's lenient Base32, the `otpauth://` URI, a step either side, eight backup codes `xxxx-xxxx` — JVM-proven (`parity/Totp.java`, `vectispire-crypto/tests/java_parity.rs`: RFC 6238's vectors, the window, the trim, the URI's encoding); the secret and the codes sealed under `user:totp_secret:<id>` and `user:backup_codes:<id>` with the JVM's bytes, re-sealed under the current key when a previous one opened them; enrolment asks the current password (the sign-in's budget, audited) and a first code, whose step opens no sign-in after; sign-in is two steps — the password opens no session and answers `mfa_required` with a challenge's token held hashed in `t_mfa_challenge` (five minutes, three tries counted by the database, ten thousand at most), the code opens it — a code accepted only for a step past the last one used (the replay refused), a backup code spent once under a conditional write (`MFA_BACKUP_CODE_USED`), a deactivated account refused at the code, every code counted before it is checked against the account's five wrong codes a window — challenge, disabling, across challenges, cleared by no password — and a locked factor issuing no challenge (`MFA_FAILURE_CEILING`); removal with a current or backup code; Java's sentences and audit entries (`tests/access.rs`). **The single sign-on hand-off** (`POST /api/v1/auth/session/exchange`): the `zs_handoff` cookie traded once for a session of its own, sixty seconds, the account active, the cookie cleared; no hand-off is opened here (OIDC is not ported). **Four-eyes on accounts** (`/api/v1/account-requests`, list, approve, reject): a creation with an approving role, a raise to one, a reset of an approver's password filed (202) — refused when one already waits, or when the requester created the account or reset its password within the window (`password-known-to-administrator`), its activation and address applied at once in the same transaction; approved by another administrator (`own-account-request`), not on their own account, while its requester still administers, not by an approver either administered within the window (`approver-not-independent`, both ways), not over a role that moved since, the change judged again with the approver acting, both recorded in `t_account_administration`, the request's hash dropped; rejected or withdrawn by any administrator; `ACCOUNT_REQUEST_FILED`/`APPROVED`/`REJECTED` with Java's sentences. **A team's own channel** (`PUT /api/v1/teams/{id}/webhook`): set under the `notification.webhook` switch held for share (409 `integration-disabled` before anything is resolved), the URL held to the global webhook's outbound policy (422 `unsafe-url`), never answered nor audited; cleared whatever the switch. **Integration API keys** (decision 0024): `Authorization: Bearer` or `X-API-Key`, one resolution shared with the agent protocol (prefix, Argon2id, expiry, `last_used_at`); the key acts for its active owner, its restriction intersected with the owner's visibility; Java's order of refusals — 401 when the key is nobody (unknown, expired, no owner, owner deactivated), 403 `password-change-required`, 403 `credential-not-accepted` (an agent's key, a route that names no scope, a missing scope), 429 past 600 requests a minute, 403 `forbidden` and `ACCESS_DENIED` audited under `user (API key name)`. **Administration** (`routes::accounts`, `teams`, `api_keys`, `sarif_sources`): accounts (list, create, change, deactivate, delete, lift the password requirement, reset the second factor, grants — a deactivation, a reset and a role change close the sessions in the same transaction, a reset revokes the keys), teams (members, grants, read with the account's own by the visibility), integration keys (issued with their secret shown once, restricted, revoked; an agent's key is not this screen's), SARIF sources (the platform governor's) — Java's rules, refusals and audit sentences. **SCIM 2.0** (`scim_auth::ScimClient`, `routes::scim`, `storage::scim`; external contracts): `/scim/v2/Users` and `/Groups` — list (the two filters, any other `400 invalidFilter`; RFC 7644 paging, read and never refused), read, create (201, `Location`), replace, patch, delete (idempotent) — with Java's bodies, statuses, SCIM error documents (`status` a string, `scimType` `uniqueness`/`invalidFilter`) and sentences, Spring's 415 and 406 before the route, and Java's audit (`USER_CREATED`/`USER_UPDATED`/`USER_DELETED`, `TEAM_UPDATED` under the team's name, the actor `SCIM provisioning`); the token (`VECTISPIRE_SCIM_ENABLED`, `VECTISPIRE_SCIM_TOKEN[_FILE]`, 32 characters at least or no start) compared in constant time and recognised by the SCIM routes' extractor alone — a session, a key or an agent on `/scim` is 403 audited `ACCESS_DENIED`; an administrative account is not the directory's (403), the directory grants only the scoped roles, an absent role keeps the role, `externalId` bound once and never to a privileged, second-factor or just-lowered account (`VECTISPIRE_OIDC_LINK_PRIVILEGED_ACCOUNTS`), a role change and a deactivation close the sessions in the write's transaction, decided under the row's lock; memberships marked `scim`, a group's write one transaction, a refused step rolling back the steps before it. The string rules proven by the JVM (`parity/Scim.java`, Jackson 3.1.5 measured for the bodies). **The ceiling on refused bearer tokens** (`bearer_ceiling`, Java's `BearerRateLimitFilter`): 60 in 5 minutes per address (`VECTISPIRE_BEARER_FAILURES_PER_WINDOW`, `_WINDOW`), only failures, only credentialed requests — the extractors say whether the credential was somebody, a route none ran on resolves it after — then 429 for every credentialed request from the address, the emptying audited `ACCESS_DENIED` and signalled `BEARER_TOKEN_THROTTLED`. Both engines (`tests/scim.rs`). Missing: SSO/OIDC (and with it the hand-offs, the federated second factor), the database-backed throttle and the known clients (the second factor's budget per process too), the per-address sign-in bucket (`LoginRateLimitFilter`), `VECTISPIRE_API_KEY_REQUESTS_PER_MINUTE` (600, fixed), `VECTISPIRE_TRUSTED_PROXIES` (the ceilings count the peer address) |  |
| audit | ✅ done but the mirror | append under the chain lock, list, operation types, verify. No file mirror yet (`mirrored: false`) |
| crypto | ✅ done for what is stored | SecretCipher v2 (opens what the JVM sealed), EncryptionKey, Argon2id, session tokens, the agent report attestation (Ed25519, JVM-signed vectors), the sealed envelope and the sealing key's announcement (JVM bytes). **The document signing key, done**: both directions proven on the JVM (`tests/java_parity_cosign.rs`, `parity/Cosign.java` running `CosignSigner` and `SecretCipher`: a key the JVM generated and sealed opens and signs here, JVM signatures and a DSSE envelope verify here, the key id, public PEM and PAE are the JVM's bytes; and the JVM opened, parsed and verified what Rust generated, sealed and signed — "ALL OK"); `/api/v1/crypto/public-key.pub`, `public-keys`, `public-keys/{keyId}.pub` (anonymous, external), `POST verify`, `cosign-cli-helper` as Java answers them, on both engines (`tests/signing.rs`). Missing: the encryption census (`/actuator/encryption`), a Vault Transit KMS |
| gate | 🟡 verdict and policies done | `POST /gate` (recorded), `GET/PUT/DELETE /gate/policies…`, on both engines. Missing: the security overview, the SIEM event of a refusal, and the coverage rule (a stored policy asking for it answers 503, fail closed) |
| issues | 🟡 scan fold done | (both engines, a real race in the tests). **`GET /issues` and `GET /issues/{id}` done** (CI/CD contracts, session or `read` key, both engines). The import fold (`fold_import_in`) is done. **Triage done** (`routes::triage`, `domain::triage`, `storage::triage`): one issue or several, the caller's visibility passed to the write (404), the four-eyes queue read from the settings, the revision lock against a concurrent fold, audited with its SOC signal; decisions past their review date returned under review hourly by `maintenance::spawn`, which `main` starts and a test runs against the database. **Screens**: the backlog, an issue's detail with its decisions, the scans. Missing: the notifications of a fold |
| targets | 🟡 containers/{id}`): the project first, the target as the caller sees it (404), filed where it is changes nothing, a move audited as one (`PROJECT_REPOSITORIES_CHANGED`, `PROJECT_CONTAINERS_CHANGED`, signalled as an access change), and the project's grantees see it at the next request. **The scheduler** (every minute, from `maintenance::spawn`): Java's `scheduler` lease, then each due target — manual never, a cron expression when an occurrence passed since its last round (a missed night caught up once, an unreadable expression never), its interval, else the default (no row: the catalogue's seven days) on its own slot — stamped and queued as a manual scan would be, unless one is pending or running, under its row lock and judged again (`tests/scheduler.rs`, the composition included). **The duplicates** (`GET /repositories/duplicates`, administrators): the filings the caller sees grouped by `RepositoryIdentity` computed from their URLs, each group oldest first, groups by their oldest member, all or one `ListWindow` of groups (`duplicates` in the domain and the store) |  |
| targets — solutions and projects (decision 0023) | ✅ done | `GET /api/v1/solutions`, `GET /api/v1/projects/{id}` and `GET /api/v1/projects/{id}/components` (CI/CD contracts, session or `read` key, Java's fields, `null`s and orders, 404 "Project not found." for absent and hidden alike); the screen's `POST`/`PATCH`/`DELETE /api/v1/solutions…`, `POST /api/v1/solutions/{id}/projects`, `PATCH`/`DELETE /api/v1/projects/{id}`, administrators only, audited as Java audits (`SOLUTION_UPDATED`, `PROJECT_UPDATED`, a deletion revoking grants signalling `ACCESS_GRANT_CHANGED`), on both engines. The compliance views are the posture row's. Left to their modules: `/projects/{id}/checklists…` (checklists), `/projects/{id}/plugins`, `/report-plugins`, `/reports…` and `/export` (plugins, report plugins) |
| agents | 🟡 protocol, server side: every route | agent authentication by integration key (`Authorization: Bearer` or `X-API-Key`, scope `agent`, Argon2id, expiry, disabled agent named), `POST /agent/hello`, `PUT /agent/executors`, `POST /agent/jobs/{id}/heartbeat`, `POST /agent/jobs/{id}/failure` (Ed25519 attestation when the key is pinned, scrubbed reason, retry or fail, audited) — Java's answers, on both engines. `GET /agent/jobs` (long-poll up to 30 s, one re-check a second, the limit in `X-Vectispire-Max-Concurrent`, labels, announced executors, the delay before a retry, the take within the limit behind the agent's row lock, an undelivered scan put back) — image and repository scans: the URL rules and the guarded host list again before each task, the active rule set and the SAST languages it reads, the project's plugins, the credential decrypted only for a `delegated` agent and sealed for its verified key (X25519, HKDF, AES-GCM, JVM bytes), a scan carrying one kept from an agent that cannot be handed it, and 412 when only those are left. `POST /agent/sealing-key` (signed by the pinned key, never older; 400/412/403/409, audited). `POST /agent/jobs/{id}/result` (attested when the key is pinned, read as Jackson reads `ScanArtifacts`, enriched from the stored EPSS and KEV feeds before the transaction, then in one transaction: the claim held, the backlog folded, the findings filed, the scan completed; 256 MB ceiling; audited), `GET /agent/rules/{hash}`. Licences (the blocklist, read from a catalogue SBOM) and end of life (endoflife.date through the pinned GET, a day's cache, absent on any lookup failure) are examined exactly when Java examines them, and the inventory (components, the build SBOM's completion, APIs) is written in the result's transaction. Missing: the post-scan reactions, the activity and queue views. The administration (`routes::agents_admin`): list, declare with the agent's own key (scope `agent`, shown once), change (enabled, labels, concurrency — each move audited), pin a signing key or have one generated, reset the sealing key, delete with the key revoked — refused while it runs scans. The lapsed-lease sweep runs every fifteen seconds (`dispatch::reclaim_lapsed`: back to the queue with the transient wait, or failed once the attempts are spent). The agent binary: configuration, `hello`; claims nothing yet |
| outbound | 🟡 guard done, asked by the claim | `validate`, `validate_endpoint`, `unsafe_reason`, `reserved_reason` with Java's sentences (JVM values: 362 cases, `tests/java_parity.rs`), every `OutboundUrlGuardTest` and `OutboundGuardWiringTest` case carried. Asked by the claim before every repository task (`state.git_hosts.refusal(url)`). **The pinned sender** (`pinned`: `PinnedSender`, `OutboundPost`, held as `AppState::http: Arc<dyn send::JsonPost>`, a test's own through `AppState::assembled`): the guard asked again at every send on a blocking thread, its refusal as `UnsafeUrlException`'s `label: reason`; one client per request whose resolver knows the checked name and its checked addresses and refuses every other; an address literal held against the guard's host and addresses (hyper never resolves a literal); no redirect, no proxy from the environment, no retry; 10 s connect and read, the exchange abandoned at twice that; the answer read to 4 MiB and dropped there, never drained; `Read timed out`, `Connect to … failed: …` without the URL's path (`tests/outbound_send.rs`, against sockets on 127.0.0.1). `OutboundJson.get` done (a 404 is no answer, the guard asked at every call). Missing: `OutboundDownload`, `OutboundJson`'s `Answer` and pager, the pinned CA (`PinnedCa`), the response headers and `rateLimited`, the syslog sender |
| plugins | ✅ done | the agent's fetch; `GET/POST /plugins`, `GET/PUT /plugins/{id}`, `PUT …/enabled`, `PUT/DELETE …/unsigned-waiver`, `GET …/projects`, `GET /projects/{id}/plugins`, `PUT/DELETE /projects/{id}/plugins/{pluginId}` — the governor's registry, the security lead's activations, Java's refusals and audit sentences, `PLUGIN_CHANGED` to the SIEM, on both engines (`tests/configuration.rs`). The key check is written from BouncyCastle's behaviour, not measured on it (the JDK has no PEM reader) |
| report plugins | 🟡 registry and activations done | `GET/POST /report-plugins`, `GET/PUT /report-plugins/{id}`, `PUT …/enabled`, `POST …/manifests/{digest}/approval` and `…/withdrawal`, `GET /projects/{id}/report-plugins`, `PUT/DELETE /projects/{id}/report-plugins/{pluginId}` (the whole-project guard). **The project export, done** (`project_export` in domain, storage and server; `routes::project_documents`): `GET /projects/{id}/export` (CI contract, export-scope key) — `export.json` in Java's shape and Jackson's pretty print, `export.json.sig` by the platform's key, bounded (409 `project-export-too-large` with part, found, limit), refused 404 to whoever does not see the whole project images included and 403 to the governor, audited `PROJECT_EXPORTED` (VECTI-SEC-032) —, `GET /schemas/project-export/{major}` (Java's schema file, read in place). **The reports, read**: `GET /projects/{id}/reports`, `…/{run}`, `…/{run}/document` (as stored, `sandbox`, `Vectispire-Document-Status`), `GET /report-documents/{sha256}` — what a Java control plane produced (`report_runs`); `POST /projects/{id}/reports` judged then answered 409 `report-executor-unavailable`. **Missing**: running a report plugin (no container endpoint on this control plane: the executor, the queue, the worker, the package's DSSE provenance), the evidence-window purge |
| settings | ✅ done but three checks failed closed | `GET/PUT /settings`, `GET/PUT` of `ticket-token`, `webhook-secret`, `ai-openai-key`, `ticket-webhook-secret`, `GET ticket-ca`, `POST ollama-test`; the governor's rules, the administrator's destinations, four-eyes honoured, credentials sealed under their contexts, the AI endpoint held internal through the guard, `SECURITY_SETTING_CHANGED` to the SIEM as Java signals it, on both engines. A new tracker CA, a pinned CA's description and the model endpoint's test answer 503 (`PinnedCa` and the AI client are not ported); the tracker is not asked about a token when it is saved |
| rules | ✅ done but the upstream catalogue | `GET/POST /rule-sets` (64 MB), `GET coverage`, `GET {id}/impact`, `POST {id}/activate`, `GET deactivate/impact`, `POST deactivate`; 409 `rule-set-activation-loses-issues` with `affectedIssues` and `losingIssues`; Java's audit sentences; both engines. `GET/POST /rule-sets/catalogue` answer 503 (no clone of the upstream here); the coverage carries no OWASP tagging yet (the owasp module's) |
| licences | ✅ done | `GET inventory`, `summary`, `conflicts`, `matrix`, `GET/PUT policy`; a hidden target 404, the estate's counts refused to a restricted reader, both engines |
| outbox | 🟡 mechanism done, one message type | the result's audit entry commits with the result and is appended by the relay with its delivery id; retried with a doubling wait, abandoned after eight attempts. Missing: the scan notifications (`scan_delta`, the channels: webhook, Slack, Teams, mail), the SIEM export, the delivery of the checklist and OWASP reactions (queued, see compliance), held and gone destinations, the counts the screen shows |
| notifications | 🟡 a scan's notifications done but mail | one outbox row per listening destination, written with the result; the webhook (global and per team, HMAC-signed), Slack, Teams, Discord. Missing: mail, token alerts, the test button, the weekly digest and reminders, the notification settings routes |
| inventory | 🟡 the scan's writes done | . The build-SBOM import is done (`routes::imports`). **A repository's API surface done, both engines** (`api_inventory` in the domain and the store, `routes::api_inventory`): `GET /repositories/{id}/apis` (the endpoints deduplicated by method and path, the later row kept; every endpoint of a repository declaring a contract a shadow one, since a stored contract keeps no declared path; the counts), `DELETE` (the security lead's), `GET …/export/openapi` (the synthesized OpenAPI 3.0.3 document **byte for byte Java's** — Jackson 2.22's pretty printer, UTF-16 path order, Java's operation names — JVM-proven, `parity/ApiInventory.java`), a hidden or absent repository "Target not found." (`tests/repository_apis.rs`). Missing: the other read routes (search, versions, SBOM diff, blast radius, the global attack surface), the purges and the backfill |
| scanning (read routes) | 🟡 `GET /scans`, `GET /scans/{id}`, `GET /scans/{id}/sbom` done | (CI/CD contracts, session or `read` key, both engines). The scheduler is the targets row's. Missing: the built-in worker, the queue and activity views |
| siem | ✅ done but the collector CA | an audit entry signals its event in its own transaction (`Record::signalling`), a refused gate with its verdict, a secret found with the scan's result, a throttled sign-in, a broken chain on verification. Missing: a pinned collector CA (refused, 503), the KEV, SLA, triage and MFA events (their modules), the governor's switch route |
| exports | ✅ done but the PDFs | per target, per scan, per project and aggregated; `GET /gate/verdicts`. `GET /attestations/scans/{scanId}` (`in_toto`, `storage::attestation`, `routes::attestations`): the in-toto statement of a scan — its SBOM by digest, the verdict recorded between it and the next completed scan or none, counted in findings — 409 `not-attestable` rather than invented, hidden like absent. Missing: posture.pdf, the compliance PDF, `/vex/ingest` (the evidence bundle is the compliance row's) |
| imports | ✅ done | SARIF, build SBOM, coverage and test reports, GET and POST, on both engines; Java's ceilings and refusals. Missing: the sources' administration route (the governor's), the build SBOMs' purge, the checklists' answer to an import (queued, see compliance) |
| tickets (the tracker webhook, the outbound side) | 🟡 webhook done, both engines | `POST /api/v1/tickets/webhook/{provider}` with Java's order of refusals (429, 413, 400, 403, 401), replay, suspension (decision 0040 §3), queue for approval, contradiction (`TRIAGE_CONTRADICTED_BY_TRACKER`, `VECTI-SEC-037`), sparing audit of refusals; HMAC, the replay hash (the JDK's UTF-8 decoding of malformed bytes) and the comment's clipping are JVM values (`parity/Inbound.java`). **The outbound side done, both engines** (`tickets::tracker`, `tickets::sweep`, `tickets::token`, `tickets::links`; `storage::issue_tickets`, `storage::tracker_token`; `tracker`, `routes::issue_tickets`): **the sweep** — hourly from `maintenance::spawn` (composition test `the_maintenance_the_binary_starts_opens_tickets`) — opens a ticket for each open, unsettled issue the gate policy in force for its target would fail (issue by issue, most severe first, twenty a pass), claimed first (`ticket_claimed_by`, ten minutes, its own claim included) so two instances never open two, the reference written only where none is, and closes on the tracker what Vectispire opened once the issue is resolved (`CLOSED:` marked, never a reference a person attached); GitLab, GitHub, Jira (the transition to a done status asked of its workflow) and ServiceNow (a number resolved to its `sys_id`, checked), every reference held to its tracker's grammar before it becomes a path segment and the GitHub project to `owner/repository` (JVM-proven, `parity/Tickets.java`, with the body's EPSS rounding); **the token's life** — asked when saved and daily (GitLab's self-description, GitHub's header), a 401 or a 403 that is no rate limit recorded, a change announced once by a conditional update with its `token_alert_audit` in the same transaction, which the relay writes `INTEGRATION_TOKEN_*`; **a suspended tracker** sends nothing and says so once; `GET`/`POST /issues/{id}/tickets` (links, Writer, `TICKET_LINKED`, a suspended tracker 409) and `PUT /issues/{id}/ticket` (the issue's reference, attached by a person and recorded as theirs, `ISSUE_TRIAGED`), the issue's visibility first, "Issue not found." for absent and hidden (`tests/trackers.rs`). Missing: a pinned tracker CA (see Differences) |
| posture (decision 0036) | ✅ done, both engines | (`tests/posture.rs`): the badge (`GET /api/v1/scorecards/badges/{token}.svg`, anonymous; Java's bytes and headers) and its screen routes; **`GET /api/v1/projects/{id}/compliance` and `GET /api/v1/solutions/{id}/compliance`** (CI/CD contracts, session or `read` key: the estate summary narrowed to the scope's visible targets and the scope's card, `partial` for a partial reader, "Project not found." / "Solution not found." for absent and hidden alike); the screens' `GET /api/v1/dashboard`, `/dashboard/trends`, `/dashboard/posture-analytics`, `/security/overview`, `/quality/overview`, `/scorecards/global`, `/scorecards/repositories/{id}`, `/scorecards/containers/{id}` ("Target not found." for hidden and absent), `/scorecards/simulation` (administrators), `/remediation/debt`, `/high-impact-fixes`, `/coverage`, `/distribution` — every figure narrowed to the caller before it is computed. Missing: `posture.pdf`, the weekly digest, the attack paths (another module's), the badge's place on the repositories screen |
| compliance | 🟡 summary, frameworks, Statement of Applicability and certified scope done, both engines | `GET /compliance/summary` and `GET /compliance/frameworks/{framework}` (CI/CD contracts, session or `read` key; the assessment JVM-proven, `parity/Compliance.java`: 450 assessments of the six frameworks on six platforms, byte for byte, the target scores, the MTTR, the identifiers), `GET /compliance/soa`, `GET /compliance/soa/{framework}`, `GET /compliance/soa/reviews/overdue` (governance readers), `PUT /compliance/soa/{framework}/{control}` (security lead, `CONTROL_DECLARED`), `GET /compliance/scope`, `PUT /compliance/scope/{repositories,containers}/{id}` (security lead, `CERTIFIED_SCOPE_CHANGED`). **The post-scan reactions are queued**: a repository's completed scan queues `checklist_answer` (switch `checklist_auto_answer`, on by default) and `owasp_report` (`ai_review_owasp_after_scan` and `ai_review_enabled`), an accepted SARIF, coverage or test report queues `checklist_answer` — in the evidence's transaction, Java's payloads; not delivered here (see Differences). Screens: `/compliance` (the frameworks, one framework's controls, the figures, the per-target matrix, a target chosen from it) and `/compliance/soa` (the statement, the overdue reviews, a security lead's declaration form). **The progression** (`GET /compliance/history`, governance readers; `compliance::history`, `storage::compliance_history`, `compliance_history`): this month's capture per measured framework written or rewritten at every hourly pass — the summary's own targets, observed and fresh counts, the freshness window, end-of-life detection, whether code analysis reaches the repositories it examined (`OwaspCoverage.Evidence` as the record reads it), the declaration's totals —, an unmeasured framework's row of the month dropped, the captures past `evidence_retention_days` purged; Java's period, framework and status spellings; started by `maintenance::spawn` (a composition test). **The evidence bundle** (`GET /compliance/evidence-bundle.zip`, governance readers, session or `export` key; `compliance::bundle`, `routes::evidence_bundle`): Java's sections in Java's order and words, the manifest and the audit trail written as Java's bundle mapper writes them (JVM-proven, `parity/EvidenceBundle.java`), every entry's size and SHA-256 in the manifest, the manifest and the three VEX documents signed by the instance's document key, the twenty newest attestations with their DSSE envelopes or the reason they carry none, the gate register capped at 10,000 and 2,000 refusals, the exceptions at 500; a key restricted to some targets takes its own archive with the trail and the progression withheld and said so; audited `REPORT_EXPORTED` before it is built. Missing: the PDF (`/compliance/export.pdf`), section 15 (the OWASP grid — withheld, see Differences), the evidence vault and the AI review purge, the certified scope's screen; the whole OWASP module (`/owasp/coverage…`, the weekly coverage, the report after a scan's delivery); the whole checklists module (`/checklist-templates/**`, `/projects/{id}/checklists/**` — the XLSX workbook reader and renderer, the rules and their measurement, the answers from evidence that `checklist_answer` asks for, the signed document) |
| checklists (decision 0032) | 🟡 templates, the lifecycle and the measurement done; the document not | the 12 template routes (`Caller<GovernanceReader>` / `Caller<SecurityLead>`, four-eyes and approver independence on publish and retire, the trial at publication); the project's routes — 18 of the 19 (all but the document) and the 4 contacts routes — behind the whole-project guard (404) — open, move, reopen with answers carried (changed lines to confirm), answer, confirm, link and file proofs (25 MiB, served only as an `application/octet-stream` attachment, `nosniff`), withdraw, submit, return, the sign-off's every refusal in Java's order (role 403, four-eyes and independence audited `CHECKLIST_SIGN_OFF_REFUSED`, a lapsed proof) — on both engines (`tests/checklists.rs` in server and storage). Measured lines measured for a read of a draft, an answer resting on its measurement (`checklist-measurement-changed`), the one-act answer, the submission (`checklist-measurement-contradicted`, the measurements stored with it) and the sign-off (`checklist-measurement-changed` against the submission's, audited), the live measurements; Vectispire's own answers after an opening and from the relay's `checklist_answer`. ****The document, done** (`checklists::statement`, `render` — `ChecklistRenderer`, `EvidenceSheet`, `XmlCursor` —, `document_zip`, `document`; `crate::checklist_document`): the sign-off renders the workbook and `checklist.json`, signs both with the platform's key and stores the package with the sign-off in one transaction (`t_checklist_document`), audited `CHECKLIST_SIGNED_OFF` with its digest; `GET …/{revision}/document` (CI contract, export-scope key accepted) serves a signed-off revision's package as stored and renders any other unsigned, audited `CHECKLIST_EXPORTED`, a closed revision read only by those who see every repository its stored measurements carry (decision 0042). JVM-proven: `checklist.json` byte for byte and every part of the rendered workbook byte for byte (`tests/java_parity_render.rs`, `parity/Renderer.java` running `ChecklistRenderer`). **Missing**: the reminders; the screens |
| forges (decision 0037) | ✅ done, both engines | (`tests/forges.rs`, a GitLab over TLS on 127.0.0.1): the fourteen `/forge-connections/**` routes, administrators only — the token probed before anything is kept, sealed under `forge_connection:<id>:token` (JVM bytes, `parity/Golden.java`), never answered; refusals in Java's words, the two that look like an attack (a blocked address, a scope broader than read-only) audited `FORGE_CONNECTION_REFUSED` and signalled `VECTI-SEC-036`; a disabled forge 409 before the form's other words; discoveries queued (202), one per connection (409 `forge-discovery-in-progress`), carried out by the worker on every instance with Java's bounds and ends, a next page elsewhere refused before it is sent and recorded; the selection from the latest ended run only (409 `forge-discovery-not-selectable`, `-superseded`), the preview writing nothing, the import replanned in its transaction (a replay creates nothing), each creation audited as the forms audit it and `FORGE_IMPORT_APPLIED` signalled `VECTI-SEC-035` once. Missing: a pinned forge CA, the token watch (`ForgeTokenWatch`), the change-review readings (`ForgeReviewService`) |
| integrations (decision 0040) | ✅ done, both engines | (`tests/trackers.rs`): `GET /integrations` (any account; who switched it shown to governance readers only), `PUT /integrations/{key}/enabled` (the platform governor; 404 for an unknown key, 400 without a state, 409 `integration-in-use` naming it, `INTEGRATION_ENABLED_CHANGED` once per change, signalled `VECTI-SEC-019`); `integration-disabled` answered by every route of a disabled forge or tracker |
| exploration and threats (inventory search, SBOM diff, blast radius, attack surface and paths, triage history, exceptions, VEX import, threat intelligence, EPSS, notification centre, the queue's activity, the advisor) | 🟡 issue/{id}` — every one a screen's route. **Screens** (`pages::exploration`, `pages::threats`, `tests/render_exploration.rs`): the inventory and the comparison, the blast radius, the attack surface (the purge a lead's), the attack paths, the trail and a repository's dossier with its CSV, the exceptions register and its review, the threat feeds with the lookup, the explanation, the ranking and the VEX import, the notification channels and their test, the scan queue. **Not ported**: the scheduled synchronisations, the history PDF, the OWASP module (below) |  |
| compliance (the PDF), owasp (the coverage grid, its CSV and weekly history, the declarations, the report and its delivery `owasp_report` — which asks the model), reportplugins (the reports and the export), posture (the PDF, the digest), platform, exports, ai (the model client), reporting, maintenance | ⬜ to do |  |
| interface | 🟡 shell | sign-in — and its second step, a code or a backup code on the challenge the password step answered, back to the password when the challenge is over —, password change, **one's own account** (`/account`, from the name in the menu: the second factor turned on — the secret in groups of four and its `otpauth` link, the current password and a first code, the backup codes shown once and forgotten — or off with a code; `tests/render_access.rs`), **repositories and images** (`/repositories`, `/containers`: the list for everyone, and for an administrator file, change, scan and delete — the deletion confirmed with the outstanding issues it takes; a credential chosen by name, a token offered only for the URL's host, the masked URL shown and sent back as it is, the schedule's four choices, and a target filed into a project, moved or taken out of it from the projects `GET /projects` lists, the access change said before it is made), **solutions and projects** (`/solutions`: the tree as the reader may see it, partial projects said so in words, the figures by severity, the languages and what is unknown; for an administrator create, rename and describe a solution or a project, move a project to another solution, delete either after a confirmation saying what it takes away, file a target from the tree into a project, move it, or take it out, each filing said to be an access change; `/projects/{id}`: its solution, figures, and its components merged across its visible targets with each target's inventory state and a filter — the compliance, reports and export sections are their modules'), **the clone credentials** (`/credentials`: SSH keys and HTTPS tokens listed with their encryption state and use, added with the secret typed once — a masked field for a token — and emptied when sent, deleted after a confirmation only when nothing uses them), audit log, gate policies (read), **the compliance matrix and the Statement of Applicability** (`/compliance`, `/compliance/soa`: the frameworks and one's controls, the per-target matrix, the overdue reviews, a security lead's declaration form), the backlog with its filters, an issue's detail with its triage and decisions, the scans and a scan's detail, the agents' administration (declare with the key shown once, enable, require signed results with the seed shown once, forget the sealing key, delete after a confirmation), **the administration screens** — accounts (`/users`: paged by `ListWindow`, create, role, deactivate and re-enable, password reset, address, lift the password requirement, reset the second factor, delete, each irreversible gesture confirmed with its consequence; own account and a governor's to a non-governor not offered, by the domain's `refuse_governor_administration`; a change four-eyes holds said filed, and the changes waiting listed above the accounts — approve one another administrator filed, reject one, withdraw one's own, never offered to approve one's own), teams (`/teams`: create, rename and describe, delete with the members and targets it takes away, members, grants, its own notification channel set or removed — the field opens empty, the URL is never read back), integration keys (`/api-keys`: issue with scopes — never the agent's —, a restriction from `GET /api-keys/targets` and a lifetime, the secret shown once behind a warning and forgotten on close, revoke after a confirmation), declared sources (`/sarif-sources`: governance readers list; declare, suspend and remove for the platform governor only, by `Role::governs_platform`; the key offered only when it can upload the chosen kinds) — and one grant editor for accounts and teams (`pages::admin::GrantEditor`: repositories and images by name, a project by id, a held grant no list names kept visible so the wholesale replacement cannot drop it silently), menu by role, English and French. Checked by `dioxus-ssr` renders, each role guard mutation-checked; the browser build is not yet run here (no wasm32 target, no `dx`); **the configuration screens** (`/settings`: the catalogue by section, each field offered only where `Setting::writable_by` lets the reader change it, a save sending only what changed, the four credentials set or cleared and never shown, the tracker token's health; `/rule-sets`: the coverage banner, an upload of YAML files read in the browser, an activation offered only after its impact and sent with that exact loss; `/plugins`: the scanner plugins, the report plugins with their manifests' history, the governor's registration as the manifest document, waivers, approvals and withdrawals asking their justification; `/licenses`: figures, inventory by pages, conflicts, matrix and the policy), their words in `i18n::configuration` and `i18n::setting_words`, pure components rendered by `dioxus-ssr` (`tests/render_configuration.rs`) — the browser build (`dx`, wasm32) did not run; **the integrations** (`/integrations`: the registry for every account, its switch for the platform governor by `Role::governs_platform`, a refusal shown with its sentence), **the forge connections** (`/forge-connections`, administrators: connect with the token typed once in a masked field and emptied when sent, what the forge said of it — a writing token flagged, a suspended or unreadable one said so, never the token —, discover, the latest run with what it could not read, tick a selection — the proposal ticked, a repository that may not be ticked saying why —, preview, import, rotate the token, rename, delete after a confirmation saying the targets stay), **an issue's tickets** on its detail (the reference it carries, attached by whom may cause effects, and the links), **a repository's API surface** (`/repositories/:id/apis` from an API button on each row: the endpoints with their contract status, the contracts, the synthesized document shown as the server wrote it, a security lead's purge after a confirmation) and **the repositories filed twice** on the repositories screen for an administrator — their words in `i18n::integrations`, pure components rendered by `dioxus-ssr` (`tests/render_integrations.rs`); the browser build (`dx`, wasm32) did not run; **the posture screens** (`/`: the gate's banner, the open backlog by severity with quality apart, the backlog over 30, 90 or 365 days drawn from the server's points, the failing targets with what the gate names, the latest scans, the grades' distribution and the weakest target; `/security`: every target judged by the gate, a target's card opened from its row; `/quality`; `/remediation`: the debt, the upgrades worth doing first — "no fixed version published" said, never an empty arrow —, what upgrades cannot close, remediation time per severity; `/posture`: the analytics and the maturity ranking; `/scorecards`: the distribution, and for an administrator the simulation with its weights; `/projects/:id/compliance` and `/solutions/:id/compliance`: the scope's card, frameworks and matrix, partial said in words; `/compliance/history` for governance readers: each month with what moved it, comparable or not said first) — no data said as no data, never a hundred; a card's recommendations and a month's reason said in the reader's language from the figures, not from the server's English; their words in `i18n::posture`, pure components rendered by `dioxus-ssr` (`tests/render_posture.rs`) — the browser build (`dx`, wasm32) did not run |

_Lu dans le tableau des modules d'`ARCHITECTURE.md`: c'est là qu'un état se met à jour._
<!-- /generated:modules -->

## OWASP ASVS 5.0 niveau 2 _(généré)_

Le registre complet: [`ASVS_RUST.fr.md`](../docs/architecture/security/fr/ASVS_RUST.fr.md).

<!-- generated:asvs -->
| Chapitre | ✅ | 🟡 | ❌ | ⚠️ | ➖ | Implémenté (sur l'applicable) |
|---|---|---|---|---|---|---|
| V1 Encoding and Sanitization | 13 | 1 | 0 | 0 | 13 | █████████░ 93 % |
| V2 Validation and Business Logic | 8 | 2 | 1 | 0 | 0 | ███████░░░ 73 % |
| V3 Web Frontend Security | 11 | 0 | 0 | 1 | 7 | █████████░ 92 % |
| V4 API and Web Service | 2 | 1 | 0 | 0 | 7 | ███████░░░ 67 % |
| V5 File Handling | 6 | 2 | 1 | 0 | 0 | ███████░░░ 67 % |
| V6 Authentication | 18 | 6 | 7 | 0 | 4 | ██████░░░░ 58 % |
| V7 Session Management | 12 | 1 | 2 | 0 | 3 | ████████░░ 80 % |
| V8 Authorization | 6 | 0 | 0 | 0 | 1 | ██████████ 100 % |
| V9 Self-contained Tokens | 0 | 0 | 0 | 0 | 7 | — |
| V10 OAuth and OIDC | 0 | 0 | 29 | 0 | 0 | ░░░░░░░░░░ 0 % |
| V11 Cryptography | 13 | 1 | 0 | 0 | 0 | █████████░ 93 % |
| V12 Secure Communication | 1 | 3 | 0 | 4 | 1 | █░░░░░░░░░ 12 % |
| V13 Configuration | 9 | 4 | 0 | 0 | 0 | ███████░░░ 69 % |
| V14 Data Protection | 8 | 1 | 0 | 0 | 0 | █████████░ 89 % |
| V15 Secure Coding and Architecture | 8 | 3 | 1 | 0 | 1 | ███████░░░ 67 % |
| V16 Security Logging and Error Handling | 13 | 3 | 0 | 0 | 0 | ████████░░ 81 % |
| V17 WebRTC | 0 | 0 | 0 | 0 | 7 | — |
| Total | 128 | 28 | 41 | 5 | 51 | ██████░░░░ 63 % |
<!-- /generated:asvs -->

## Tests et taille _(généré)_

<!-- generated:tests -->
| Crate | Tests | Lignes (`src/`) |
|---|---|---|
| `agent` | 5 | 285 |
| `crypto` | 42 | 2520 |
| `domain` | 848 | 84192 |
| `server` | 408 | 28707 |
| `storage` | 82 | 28123 |
| `ui` | 62 | 20380 |

_Déclarés, pas exécutés: les suites base de données tournent par `scripts/test-databases.sh` sur MySQL 9.4, PostgreSQL 17.6 et 19.0._
<!-- /generated:tests -->

## Évolution _(généré)_

Un relevé par commit, ajouté par `--record`; l'écart avec le relevé précédent entre parenthèses.

<!-- generated:history -->
| Date | Commit | Routes | Contrats ext. | ASVS ✅ / 🟡 / ❌ | Tests | Lignes |
|---|---|---|---|---|---|---|
| 2026-12-02 | `8087a8381+` | 19 | 8 | 118 / 20 / 51 | 133 | 14387 |
| 2026-12-02 | `3e04fcc89+` | 20 (+1) | 9 (+1) | 118 / 23 / 48 | 197 (+64) | 18236 (+3849) |
| 2026-12-03 | `9f7946777` | 23 (+3) | 12 (+3) | 118 / 23 / 48 | 318 (+121) | 24930 (+6694) |
| 2026-12-03 | `25c7a4c56+` | 23 (+0) | 12 (+0) | 118 / 23 / 48 | 322 (+4) | 25451 (+521) |
| 2026-12-03 | `8e952c103+` | 23 (+0) | 12 (+0) | 118 / 23 / 48 | 388 (+66) | 28482 (+3031) |
| 2026-12-04 | `4904a96ba+` | 29 (+6) | 12 (+0) | 118 / 23 / 48 | 504 (+116) | 33916 (+5434) |
| 2026-12-04 | `6f9154e5c+` | 40 (+11) | 20 (+8) | 118 / 24 / 47 | 634 (+130) | 42603 (+8687) |
| 2026-12-05 | `ead0c7924+` | 60 (+20) | 40 (+20) | 118 / 24 / 47 | 810 (+176) | 55391 (+12788) |
| 2026-12-06 | `ea939dfa0+` | 85 (+25) | 40 (+0) | 118 / 24 / 47 | 865 (+55) | 63616 (+8225) |
| 2026-12-06 | `26b0fe4f2+` | 85 (+0) | 40 (+0) | 118 / 24 / 47 | 876 (+11) | 66718 (+3102) |
| 2026-12-06 | `3bcdf0197+` | 95 (+10) | 41 (+1) | 118 / 24 / 47 | 969 (+93) | 74448 (+7730) |
| 2026-12-07 | `431279080+` | 117 (+22) | 53 (+12) | 118 / 24 / 47 | 1038 (+69) | 82169 (+7721) |
| 2026-12-07 | `2c7b6e585+` | 183 (+66) | 58 (+5) | 120 / 22 / 47 | 1166 (+128) | 101650 (+19481) |
| 2026-12-07 | `239b97c6a+` | 250 (+67) | 58 (+0) | 128 / 28 / 41 | 1303 (+137) | 136753 (+35103) |
| 2026-12-07 | `cdd9957bb+` | 293 (+43) | 63 (+5) | 128 / 28 / 41 | 1447 (+144) | 164207 (+27454) |
<!-- /generated:history -->

## Commits _(généré)_

<!-- generated:commits -->
| Date | Commit | Sujet |
|---|---|---|
| 2026-12-07 | `cdd9957bb` | feat(rust): checklists, strong authentication and four-eyes requests, forges and tickets |
| 2026-12-07 | `239b97c6a` | feat(rust): projects and solutions, compliance in part, and the configuration modules |
| 2026-12-07 | `2c7b6e585` | feat(rust): repository credentials, filing into projects, the scheduler and SCIM |
| 2026-12-06 | `431279080` | feat(rust): targets' administration, the tracker webhook and the published badge |
| 2026-12-06 | `3bcdf0197` | feat(rust): the administration screens — accounts, teams, API keys, SARIF sources |
| 2026-12-06 | `26b0fe4f2` | feat(rust): triage, the backlog and scans screens, and the administration server side |
| 2026-12-05 | `ea939dfa0` | docs(rust): the dashboard — triage, screens and the administration in progress |
| 2026-12-05 | `004ea4d9b` | feat(rust): the CI/CD imports and exports, and the gate's verdict register |
| 2026-12-05 | `ead0c7924` | docs(rust): the dashboard — the CI/CD imports and exports in progress |
| 2026-12-04 | `9326d6ba4` | feat(rust): the SIEM export, and the CI/CD API's first block with integration keys |
| 2026-12-04 | `6f9154e5c` | docs(rust): the dashboard — the SIEM export and the CI/CD API in progress |
| 2026-12-04 | `5e6b32d92` | feat(rust): licences, end of life and the inventory on agent results; the agents' administration |
| 2026-12-04 | `4904a96ba` | docs(rust): the dashboard — licences, end of life and the inventory in progress |
| 2026-12-03 | `47e40307b` | feat(rust): a scan's notifications, through the outbox and the pinned sender; lapsed leases reclaimed |
| 2026-12-03 | `8e952c103` | feat(rust): the outbox — a result's audit entry commits with the result, relayed every minute |
| 2026-12-03 | `25c7a4c56` | docs(rust): the dashboard brought up to date — every agent route served, the guard asked by the claim |
| 2026-12-03 | `9f7946777` | feat(rust): agent results ingested — the backlog fold, findings, enrichment, rules and plugin fetches |
| 2026-12-02 | `2d341cb7b` | feat(rust): repository tasks for agents — the outbound guard, sealed credentials, rules and plugins |
| 2026-12-02 | `3e04fcc89` | feat(rust): the claim for image scans, the repository URL rules, and a dashboard |
| 2026-12-02 | `8087a8381` | feat(rust): the agent protocol, server side — authentication, hello, executors, heartbeat, failure |
| 2026-12-02 | `f4ad34bc8` | refactor(rust): Rust first, identical to Java only on external contracts |
| 2026-12-02 | `23b303d57` | feat(rust): the gate — verdicts recorded, policies versioned, on both engines |
| 2026-12-01 | `4844133cf` | chore(agents): the rust-rewriter agent and the rust-port-module and owasp-asvs skills |
| 2026-12-01 | `c49ae09b3` | docs(security): the Rust rewrite's OWASP ASVS 5.0 register, in English and French |
| 2026-12-01 | `52defdace` | feat(rust): an idiomatic rewrite in six crates, on MySQL and PostgreSQL |
| 2026-11-09 | `bb5cb76c1` | Vectispire 1.0.0-rc.1 |
<!-- /generated:commits -->
