# Dossier d'Architecture — 02. Vue Sécurité

* **Projet :** Vectispire — ASPM & Control Plane de Sécurité (2.0.0 — Rust + Dioxus 0.7)
* **Modèle :** `bflorat/modele-da` — Modèle de Dossier d'Architecture (Bertrand Florat)
* **Statut :** Validé · **Version :** 2.0

---

## 1. Exigences Non Fonctionnelles de Sécurité (ENF)

1. **Sûreté Mémoire & Zéro Panique dans le Workspace** : `unsafe_code = "forbid"` est imposé sur
   l'ensemble des crates dans `Cargo.toml`, complété par des règles Clippy `deny` interdisant
   `unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented`, `dbg_macro`, `print_stdout`,
   `print_stderr` et `mem_forget`.
2. **Confidentialité des Données au Repos** : Chiffrement AEAD systématique des **14 magasins
   scellés** sous `ENCRYPTION_KEY` ou sous garde HashiCorp Vault Transit, associé à l'enveloppe
   mémoire `Secret(Zeroizing<String>)` expurgée des journaux et effacée à la libération.
3. **Isolation Étanche du Code Scanné & des Téléversements** : Aucun risque d'exfiltration par les
   conteneurs d'analyse, combiné à un filtrage antivirus ClamAV à sécurité positive sur chaque route
   d'upload.
4. **Altération Détectable du Journal d'Audit & Ancrage Externe** : Toute modification ou
   suppression sélective dans `t_audit_log` est détectée par la chaîne SHA-256, les suppressions en
   queue par le miroir hors base et la réécriture intégrale par l'ancrage RFC 3161.
5. **Moindre Privilège des Agents Distants** : Les agents distants ne peuvent pas atteindre la base
   SQL — imposé par le graphe de crates (`deny.toml` et `isolation.rs`), toute violation échouant à
   la compilation — et ne détiennent jamais `ENCRYPTION_KEY`. Ils ne reçoivent des clés de
   déploiement qu'en mode `DELEGATED`, scellées (X25519 → HKDF → AES-256-GCM) pour une clé publique
   éphémère signée par leur clé Ed25519 épinglée
   ([décision 0031](../../fr/decisions/0031-a-sealing-key-is-believed-only-on-the-pinned-key.md)) ;
   `LOCAL`, le défaut, n'envoie rien ([décision 0003](../../fr/decisions/0003-long-polling-for-agents.md)).

---

## 2. Authentification, Sécurité des Sessions & RBAC

### 2.1 Hachage des Mots de Passe, Politique HIBP & Protection Anti-Brute-Force
- **Argon2id borné par sémaphore** : Mots de passe et clés API sont hachés avec **Argon2id**
  (`m=19456`, `t=2`, `p=1`, paramètres OWASP). Sur le plan de contrôle, les dérivations sont bornées
  par un sémaphore dédié (`CONCURRENT_DERIVATIONS = 4` dans `state.rs`) afin qu'une rafale
  n'épuise pas le CPU ; un utilisateur inconnu exécute un hachage factice à temps constant.
- **Politique de Mot de Passe & Liste HIBP Hors Ligne (`NewPassword::parse`, `breached_passwords`)** :
  Toute création ou modification (y compris le compte bootstrap `SUPERUSER`) exige au moins 12
  caractères, rejette 46 296 mots de passe courants issus de SecLists (normalisés NFKC et casse),
  rejette les dérivés du nom d'utilisateur/marque/produit et interroge hors ligne sur disque un
  fichier trié de hachages SHA-1 Have I Been Pwned (`VECTISPIRE_BREACHED_PASSWORDS_FILE`), bloquant
  le démarrage si le fichier est illisible (`400 password-breached`).
- **Seau de Connexion en Mémoire & Proxys de Confiance** : Un seau par processus (`sign_in_bucket`,
  10 tentatives/min par IP ou préfixe IPv6 `/64`) protège connexion par mot de passe, vérification
  MFA, changement de mot de passe, retrait MFA, démarrage/rappel SSO et échange de hand-off avant
  toute requête SQL ou dérivation Argon2id. `X-Forwarded-For` n'est accepté que depuis
  `VECTISPIRE_TRUSTED_PROXIES`.
- **Protection Persistante (`t_login_attempt`, `t_sign_in_client`)** : Compte les échecs entre
  toutes les instances en SQL (5 par compte depuis un client, 50 par compte globalement, 20 par
  client tous comptes confondus sur 15 minutes). Au-delà du plafond global, un client inconnu reçoit
  `429 account-throttled`, tandis qu'un client connu (`t_sign_in_client`) ou présentant un code MFA
  suit un délai uniforme minimal d'une seconde.
- **Plafond sur Jetons Porteurs Refusés (`bearer_ceiling`)** : Limite les jetons refusés (sessions,
  clés API, jeton SCIM) à 60 échecs en 5 minutes par adresse client (`429`, audité `ACCESS_DENIED`,
  signalé `BEARER_TOKEN_THROTTLED`).
- **Clés API d'Intégration & SCIM 2.0** : Clés (`zsk_`) hachées Argon2id avec cache de
  dérivation de 60 s en mémoire (`key_cache`, 4 096 entrées) vérifié à chaque requête contre la ligne
  SQL (`id` et hash) pour une révocation immédiate sur toutes les instances. Les routes SCIM
  n'acceptent que `ScimClient` (`VECTISPIRE_SCIM_TOKEN[_FILE]`, ≥ 32 caractères).
- **Single Sign-On OIDC** : PKCE `S256` obligatoire, `state` en temps constant, nonce lié dans un
  cookie `HttpOnly` `SameSite=Lax` (`zs_sso`), vérification RS256 (≥ 2048 bits via `ring`) et
  cookie à usage unique `zs_handoff` (`Secure` sous `VECTISPIRE_PUBLIC_URL` HTTPS).

### 2.2 Second Facteur Obligatoire, RBAC, `AuditReader` & `Visibility`
L'autorisation repose sur deux moitiés imposées à la compilation et vérifiées sur tout le routeur :

- **Extracteur Typé de Route (`Caller<R, A>`)** : Chaque handler Axum protégé exige
  `Caller<R, A>` avec un marqueur statique `Requirement` (`Administrator`, `SecurityLead`,
  `GovernanceReader`, `PlatformGovernor`, `Writer`, `ChecklistWriter`, `AnyAccount`,
  `CoverageReader`, `InstallationReader`, etc.) et un
  périmètre de justificatif (`SessionOnly`, `ReadScope`, `ScanScope`, `ExportScope`). Les routes
  anonymes doivent être listées explicitement dans `routes::ANONYMOUS` ; les tests
  `every_route_states_its_requirement` et `every_route_refuses_the_anonymous_unless_listed`
  balayent l'intégralité du routeur.
- **Second Facteur Obligatoire (`Role::owes_second_factor`, `t_session.second_factor`)** : En 2.0.0
  (ASVS V6.3.3), **tous les rôles sauf le compte simple** doivent un second facteur — les rôles
  privilégiés et, depuis la revue RC 1, le développeur, dont les demandes de triage, tickets et
  dépôts enregistrés portent le nom. Une session qui ne l'a pas prouvé (`Standing`) ne peut
  qu'enrôler son TOTP (`POST /api/v1/auth/mfa/enable`) et se déconnecter — toute autre route répond
  `403 second-factor-required` — et une authentification unique est refusée quand le fournisseur
  n'atteste aucun second facteur. L'enrôlement clôt la session restreinte pour imposer une nouvelle
  connexion à deux facteurs. Un tel compte ne peut pas supprimer son propre facteur (remplacement
  via `POST /api/v1/auth/mfa/replace` sur preuve de l'ancien, ou commande CLI `vectispire
  reset-second-factor` s'il est seul). Le rattachement d'un compte sur une revendication du
  fournisseur d'identité reste refusé aux seuls rôles privilégiés (`Role::is_privileged`).
- **Confinement Furtif `AuditReader` (`Role::AuditReader`, `AUDIT_READER`)** : Consulte uniquement
  le journal d'audit, sa vérification/dossier, la couverture des analyses (noms et dates, sans
  vulnérabilité), ce que l'installation exécute et son propre compte
  (`Requirement::OPEN_TO_THE_AUDIT_READER`). Toute autre route
  lui répond **`404 no-such-route`**, indiscernable d'un chemin inexistant, avec audit
  `ACCESS_DENIED`. Jamais attribué par SSO ou SCIM.
- **Visibilité du Parc (`Visibility`, 404-jamais-403)** : Toute route nommant une cible résout une
  `Visibility` (droits du compte croisés avec la restriction de clé API ; une clé à restriction
  incomplète échoue à périmètre vide) et la passe aux requêtes SQL, ou refuse par
  `ApiError::not_found` (**404, jamais 403**) afin d'empêcher toute énumération.
- **Double Validation Quatre-Yeux & Indépendance d'Approbation** : Lorsque
  `triage_four_eyes_required` est activé, les dérogations, validations de checklist, publications
  de modèles, approbations de plugins de rapports et demandes de comptes privilégiés
  (`t_account_request`) imposent deux identités distinctes. `t_account_administration` et
  `t_administrator_removal` (V4, survivant à la suppression du compte) bloquent les approbateurs
  créés ou administrés récemment (`approver-not-independent`) ainsi que le contournement par
  suppression des pairs administrateurs.
- **Transparence sans Reconnaissance (`InstallationReader`, `transparency::Detail`)** : Tout compte
  et le lecteur d'audit lisent ce que l'installation exécute ; le registre d'où une image
  d'analyseur est mise en miroir et la version exacte de la base ne vont qu'aux rôles
  d'administration et au lecteur d'audit (les autres lisent l'image sans son registre et la version
  majeure). Le dossier signé est tenu à 5 par compte en 10 minutes entre instances
  (`Ceiling::TRANSPARENCY_DOSSIER`, `429`).
- **Paramètres Désignant une Destination** : `notification_mail_to`, `ticket_user` et
  `ai_review_openai_url` sont `Sensitivity::Secret`, masqués aux non-administrateurs comme les URL
  de webhooks.

| Exigence / Rôle | Rôles Admis | Périmètre |
|---|---|---|
| `Administrator` | `SUPERUSER`, `ADMIN` | Comptes, équipes, clés, agents, identifiants de clone, forges, paramètres |
| `SecurityLead` | `SUPERUSER`, `ADMIN`, `CISO` | Écriture barrières, jeux de règles, config SIEM, licences, SoA, périmètre certifié |
| `GovernanceReader` | + `AUDITOR` | Lecture seule journal d'audit, preuves/dossiers conformité, registre gate, règles, SIEM |
| `PlatformGovernor` | `SUPERUSER` seul | `target_visibility`, `triage_four_eyes_required`, interrupteurs `integrations`, sources SARIF, plugins |
| `Writer` | `ADMIN`, `CISO`, `SECURITY_CHAMPION`, `DEVELOPER` | Qualification, tickets tracker, revues OWASP/IA — ni l'auditeur, ni le gouverneur, ni le compte simple |
| `ChecklistWriter` | Rôles de `Writer` + `USER` | Ouvrir, répondre, prouver, confirmer et soumettre une checklist de projet |
| `AuditReader` | `AUDIT_READER` | 404 furtif partout sauf journal d'audit, inventaire couverture, transparence et propre compte |
| `AnyAccount` / `ReadScope` | Tout compte actif sauf le lecteur d'audit / clé API | Vues du parc et `POST /api/v1/gate`, restreints par `Visibility` |

---

## 3. Protection des Données au Repos, Garde des Clés & Sûreté Mémoire

### 3.1 `Secret(Zeroizing<String>)` & Comparaison en Temps Constant
Tout mot de passe, jeton, clé privée ou graine de signature est encapsulé dans
`vectispire_kernel::secret::Secret` (`Zeroizing<String>`). Son `Debug` affiche `<redacted>`, il
n'implémente ni `Display` ni `Default`, sa mémoire est effacée à la destruction et `Secret::matches`
compare les condensés SHA-256 en temps constant via `subtle::ConstantTimeEq`.

### 3.2 AES-256-GCM, Vault Transit & les 14 Magasins Scellés
Toutes les valeurs sensibles persistées sont chiffrées via `SecretCipher` (**AES-256-GCM**, `v2:`
avec contexte lié à la ligne et au magasin) par `Keyring::seal` sous `ENCRYPTION_KEY`, ou confiées à
**HashiCorp Vault Transit** (`VECTISPIRE_ENCRYPTION_KMS_TYPE=vault`, contexte `vault:v1:`), avec
prise en charge de `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS` en lecture seule pour la rotation.

- **Garde & Rotation (`GET /actuator/encryption`, `vectispire reseal-secrets`)** : Chaque valeur
  scellée est recensée parmi **14 magasins scellés** (`encryption_census::Store`) :
  1. `SshKeys` (`t_ssh_key`)
  2. `GitTokens` (`t_git_token`)
  3. `ForgeConnections` (`t_forge_connection`)
  4. `DocumentSigningKey` (`internal.document_signing_key`)
  5. `PublishedSigningKeys` (`internal.published_signing_keys`)
  6. `TotpSecrets` (`user:totp_secret:<id>`)
  7. `TotpBackupCodes` (`user:backup_codes:<id>`)
  8. `TrackerToken`
  9. `TrackerWebhookSecret`
  10. `NotificationSigningSecret`
  11. `OpenaiKey`
  12. `SiemAuthorization`
  13. `AsvsExcerpts` (`t_scan_asvs_excerpts`)
  14. `SuggestionExchanges` (`t_checklist_suggestion_exchange`)
- **Garde CLI & `SystemResolver`** : Les commandes hors ligne (`vectispire migrate` et `vectispire
  reseal-secrets`) câblent `Outbound` avec `SystemResolver` pour résoudre les adresses Vault
  Transit dans le respect des règles SSRF.
- **Veille du Jeton Vault** : La tâche `vault-token` relit les jetons sur fichier (`_TOKEN_FILE`) et
  renouvelle par `renew-self` chaque minute ; un jeton refusé place `/actuator/health` à `DOWN`.

### 3.3 Scellement Cryptographique & Attestation des Agents
- **Attestation des Résultats** : Les agents signent résultats (`ScanArtifacts`) et rapports d'échec
  en **Ed25519** (`ed25519-dalek`) dès qu'une clé publique est épinglée sur leur fiche.
- **Scellement Éphémère des Identifiants** : En mode `DELEGATED`, chaque agent génère une paire
  **X25519** (`x25519-dalek`) par processus, signe son annonce avec sa clé Ed25519 et reçoit clés
  SSH / jetons HTTPS scellés via X25519 → HKDF-SHA256 → AES-256-GCM.

---

## 4. Garde Sortante, Antivirus sur Upload, Confinement & CSP

### 4.1 Défense SSRF & DNS-Rebinding (`Guard` & `PinnedSender`)
Tout appel sortant (webhooks, trackers, forges GitLab/GitHub, fournisseur OIDC, modèles IA, flux
de menaces, ClamAV et syslog SIEM sur TLS) traverse `vectispire_domain::outbound::Guard` et
`PinnedSender` (`SyslogSender::pinned` pour syslog TLS). La résolution DNS (`SystemResolver`)
s'exécute sur thread bloquant, chaque adresse IP résolue est contrôlée selon la politique
(`PublicOnly`, `InternalAllowed`, `InternalRequired`) et les points réservés (démon Docker, base de
données, API Kubernetes), puis la connexion HTTP/TLS est épinglée aux adresses vérifiées sans
redirection, proxy d'environnement ni relance. Les AC privées (`PinnedCa`) remplacent les racines
webpki uniquement pour la destination cible.

### 4.2 Filtrage Antivirus à Sécurité Positive (`antivirus::clamd`)
Lorsque `VECTISPIRE_CLAMAV_ADDRESS` est configuré (contrôlé par `Policy::InternalRequired` et testé
au démarrage par `PING` et flux maximal), `antivirus::screen` transmet chaque fichier téléversé
(preuves, classeurs, SARIF, couverture, rapports de test, SBOM de build, VEX et jeux de règles
jusqu'à 4 fichiers en parallèle) vers `clamd` **avant** tout parsing ou stockage. Un fichier
infecté répond `422 upload-infected` et émet `UPLOAD_INFECTED` / `MALWARE_UPLOAD_REFUSED`
(`VECTI-SEC-044`) ; un `clamd` injoignable échoue en sécurité positive (`503 antivirus-unavailable`).

### 4.3 Confinement des Conteneurs d'Analyse
Tous les conteneurs de scanners et de plugins de rapports lancés par `vectispire-scanning` (Docker
ou Kubernetes) appliquent une enveloppe fermée :

| Mesure de Sécurité | Implémentation | Objectif de Confinement |
|---|---|---|
| **Suppression des Privilèges** | `cap_drop: ["ALL"]`, `no-new-privileges`, seccomp `RuntimeDefault` | Empêcher toute élévation de privilège dans le conteneur. |
| **Interdiction Root** | `RunAs` numérique `uid:gid` (jamais UID 0 ; `1000:1000` dans les images) | Interdire l'exécution de dépôts hostiles en root sur les deux backends. |
| **Racine & Montages Lecture Seule** | FS racine lecture seule + sources lecture seule + scratch `tmpfs` `noexec` | Garantir l'intégrité du code scanné et de l'hôte. |
| **Isolation Réseau** | `Network::None` (Secrets, SAST, IaC, plugins de rapports) | Empêcher toute exfiltration de code ou de secret. |
| **Isolation Socket & API** | Aucun socket Docker dans les conteneurs ; Pod Security `restricted` sous k8s | Interdire la prise de contrôle du démon ou du cluster. |

### 4.4 Politique de Sécurité de Contenu (CSP)
L'interface étant compilée en WebAssembly avec une feuille de style externe (`vectispire.css`) et
un chargeur JS externe, `headers::security_headers` impose une CSP stricte sans script ni style en
ligne :
```
default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'
```
Le job CI `browser` échoue si une balise `<style>`, un attribut `style=` ou un `<script>` en ligne
apparaît. La même couche pose `Cache-Control: no-store` sur `/api/`, `/scim/`, `/actuator/` et `/v3/api-docs` : ni
une liste SCIM ni le recensement des clés ne restent dans le cache d'un proxy partagé.

### 4.5 Transport vers la Base, Vault & le Navigateur
- **Base de données** : un certificat racine fourni (`VECTISPIRE_DB_SSL_ROOT_CERT`) implique
  `verify-identity` ; une connexion non vérifiée est journalisée à chaque démarrage sauf si la base
  est sur cette machine.
- **Vault** : un point d'accès en HTTP simple arrête le démarrage sauf si Vault est sur cette
  machine (`config::vault_settings`).
- **Navigateur et agents** : TLS revient au proxy placé devant ; `docker-compose.yml` publie le
  port HTTP simple sur `127.0.0.1` par défaut (`VECTISPIRE_PUBLISH_ADDRESS`).

---

## 5. Journal d'Audit Chaîné, Miroir & Ancrage RFC 3161

1. **Chaîne d'Empreintes (`t_audit_log`)** : Les ajouts sont sérialisés entre instances sous verrou de
   ligne `t_audit_chain_head` avec horodatage strictement croissant (`head + 1 ms`), calculant un
   SHA-256 sans clé sur champs séparés par octet NUL (`Hash_N = SHA256(Hash_{N-1} | Timestamp_N |
   Operation_N | Resource_N | User_N | IP_N | UserAgent_N | Description_N)`). Un geste de
   gouvernance met son entrée en attente dans sa propre transaction (`t_audit_held`, V19) et la
   chaîne juste après le commit — ou dans la minute par la tâche `audit-held` — : une approbation
   n'est jamais validée sans son entrée.
2. **Miroir Hors Base (`VECTISPIRE_AUDIT_MIRROR`, `FileMirror`)** : Écrit chaque entrée en JSONL
   immédiatement après validation de la transaction ; la vérification compare les empreintes comme un
   multi-ensemble afin de révéler les suppressions en queue.
3. **Ancrage RFC 3161 (`t_audit_anchor`, `audit_anchoring`)** : Horodate périodiquement la tête et
   le nombre d'entrées chaînées (`vectispire-audit-anchor/1`) auprès d'une autorité externe via
   `PinnedSender` (vérification DER stricte dans `vectispire_crypto::timestamp`), décelant toute
   réécriture intégrale du journal.
4. **Effacement RGPD & Vérification Hors Ligne (`vectispire-verify`)** : La suppression d'un compte
   efface ses données personnelles dans `t_audit_log` en marquant `erased_by` vers l'entrée
   `USER_DELETED` chaînée ; `vectispire-verify` vérifie hors ligne la chaîne, les maillons effacés
   et les jetons RFC 3161.

---

## 6. Analyse de Menaces STRIDE & Registre ASVS 5.0 Niveau 2

* **Modèle de Menaces STRIDE par DFD** : [`STRIDE_THREAT_MODEL.fr.md`](../../security/fr/STRIDE_THREAT_MODEL.fr.md)
* **Registre de Vérification OWASP ASVS 5.0 Niveau 2** : [`ASVS_RUST.fr.md`](../../security/fr/ASVS_RUST.fr.md)
