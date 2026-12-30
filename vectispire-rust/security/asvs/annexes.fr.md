## Annexes — la documentation que l'ASVS exige

Plusieurs exigences de l'ASVS ne demandent pas un contrôle mais un document : celui-ci. Chaque annexe
décrit ce que fait **cette version** du code ; ce qui n'est pas porté est dit comme tel.

### Parcours d'authentification

*V6.1.3, V6.3.4*

| Parcours | État | Où |
|---|---|---|
| Nom et mot de passe → session | **en service** — précédé du seau par adresse et des plafonds d'échecs du compte ; refusé (403, `LOGIN_BLOCKED`) quand `VECTISPIRE_PASSWORD_LOGIN=false` ferme cette porte derrière un fournisseur | `POST /api/v1/auth/login`, `crates/vectispire-server/src/routes/platform/auth.rs`, `src/services/auth_service.rs` |
| Second facteur (TOTP, codes de secours) | **en service** — une fois enrôlé, l'étape du mot de passe n'ouvre aucune session mais répond `mfa_required` avec un défi (cinq minutes, trois codes) ; `POST /api/v1/auth/mfa/verify` l'ouvre sur un code courant ou un code de secours dépensé une fois. **Un administrateur doit en avoir un** : son seul mot de passe ouvre une session qui ne peut qu'enrôler un facteur et se déconnecter (403 `second-factor-required` partout ailleurs, `t_session.second_factor`), terminée par l'enrôlement | `crates/vectispire-server/src/routes/platform/mfa.rs`, `auth.rs` (`Standing`) |
| Authentification unique OIDC → relais → session | **en service** quand `VECTISPIRE_OIDC_ISSUER` est défini — code d'autorisation avec PKCE `S256`, état et nonce liés au navigateur, signature RS256 et revendications du jeton d'identité vérifiées, le compte lié par `sub` selon les règles de liaison, un second facteur du fournisseur exigé à la demande (`VECTISPIRE_OIDC_REQUIRE_MFA`) et toujours pour un administrateur ; le navigateur reçoit un cookie de relais `HttpOnly` de 60 secondes, échangé une fois contre une session par `POST /api/v1/auth/session/exchange` | `crates/vectispire-server/src/services/single_sign_on.rs`, `routes/single_sign_on.rs` |
| Clés d'API d'intégration | **en service** sur les routes qui nomment une portée (`read`, `scan`, `export`), en `Authorization: Bearer` ou `X-API-Key` — cherchée par son préfixe, vérifiée par Argon2id, refusée une fois expirée ou quand son titulaire est désactivé ; agit pour son titulaire, sa restriction croisée avec la visibilité de celui-ci ; 600 requêtes par minute et par clé | `crates/vectispire-server/src/http/auth.rs` (`ReadScope`, `ScanScope`, `ExportScope`) |
| Clés d'agent → `/api/v1/agent/*` | **en service** — une clé d'intégration de portée `agent`, appartenant à un agent actif, en `Authorization: Bearer` ou `X-API-Key` ; cherchée par son préfixe de 12 caractères, vérifiée par Argon2id, refusée une fois expirée ; tout refus est une même phrase 401, un agent désactivé est nommé | `crates/vectispire-server/src/http/agent_auth.rs` |
| Jeton SCIM → `/scim/v2/*` | **en service** tant que `VECTISPIRE_SCIM_ENABLED` est actif avec un jeton d'au moins 32 caractères — comparé en temps constant, reconnu sur les routes SCIM et nulle part ailleurs (toute autre route lui répond 401) ; une session ou une clé sur `/scim` reçoit 403, audité `ACCESS_DENIED` | `crates/vectispire-server/src/http/scim_auth.rs` |
| Webhook des gestionnaires de tickets → `POST /api/v1/tickets/webhook/{provider}` | **en service**, sans compte — le secret du gestionnaire (jeton de GitLab, HMAC du corps chez GitHub, jeton partagé) comparé en temps constant ; 300 livraisons par minute et par adresse avant qu'aucun secret ne soit lu ; une décision qu'il porte est mise en attente d'approbation, jamais réglée | `crates/vectispire-server/src/routes/delivery/tickets.rs`, `src/services/tickets_service.rs` |
| Badge publié, clés de signature publiées, santé | aucun identifiant : le badge est nommé par un jeton de 256 bits (inconnu et révoqué donnent le même 404) ; les clés publiques et `/actuator/health` ne disent rien de secret | `routes/badges.rs`, `routes/crypto.rs`, `routes/health.rs` |

Aucun autre parcours n'existe : les routes atteignables sans session sont listées dans `ANONYMOUS`
(`crates/vectispire-server/src/http/auth.rs`) — santé, webhook des gestionnaires de tickets, badge, connexion,
méthodes de connexion, étape du second facteur, échange du relais, début et retour de l'authentification
unique, clés publiées — et un test appelle chaque route sans identifiant pour le vérifier.

### Limites et anti-automatisation

*V6.1.1, V2.1.3, V15.1.3*

| Limite | Valeur | Portée | Réponse |
|---|---|---|---|
| Tentatives sur une porte qui vérifie un secret (connexion, code et retrait du second facteur, changement de mot de passe, échange du relais) | 10 / minute, rechargées en continu (`VECTISPIRE_SECURITY_LOGIN_ATTEMPTS_PER_WINDOW`, `…_LOGIN_ATTEMPT_WINDOW`) ; 10 000 adresses au plus | par adresse (/64 en IPv6), avant toute recherche | 429, `Retry-After`, `X-Rate-Limit-Retry-After-Seconds` |
| Échecs de connexion d'un compte depuis un client | 5 / 15 min (`VECTISPIRE_SIGN_IN_FAILURES_PER_ACCOUNT_FROM_CLIENT`) | par compte **et** par nom saisi (replié comme la collation le replie), par client — comptés dans `t_login_attempt` par toutes les instances | 429, `Retry-After`, `retryAfterSeconds` |
| Échecs de connexion d'un compte depuis partout | 50 / 15 min (`VECTISPIRE_SIGN_IN_FAILURES_PER_ACCOUNT`), un **budget** : au-delà, seul un client qui s'est connecté au compte depuis moins de `VECTISPIRE_SIGN_IN_KNOWN_CLIENT_RETENTION` (30 jours) atteint le mot de passe, ou un client qui envoie le second facteur avec | par compte et par nom saisi | 429 `account-throttled` avant toute dérivation ; avec un code, à une échéance d'une seconde |
| Échecs de connexion d'un client, tous comptes | 20 / 15 min (`VECTISPIRE_SIGN_IN_FAILURES_PER_CLIENT`) | par client | 429, `Retry-After`, `retryAfterSeconds` |
| Codes du second facteur | 3 par défi (cinq minutes, 10 000 défis vivants au plus) ; 5 mauvais codes par compte en 15 minutes **et 20 en 24 heures**, à travers les défis et le retrait, comptés avant d'être vérifiés ; un bon code vide le premier compteur, jamais celui de la journée, que vide la réinitialisation du facteur par un administrateur | par défi, par compte | 401 pour un mauvais code ; au-delà d'un plafond le facteur est verrouillé pour sa fenêtre et aucun défi n'est émis, `MFA_FAILURE_CEILING` signalé |
| Entrées d'audit des connexions refusées | le premier refus en 10 minutes et le vingtième, 100 entrées par 10 minutes en tout — les tentatives que la limitation a refusées avant de rien vérifier, et la porte du mot de passe fermée ; un échec vérifié est toujours enregistré | par client (/64 en IPv6) pour les plafonds d'un client, par compte pour son budget tous clients confondus ; par processus | le refus est répondu comme avant ; l'entrée dit que les suivants sont comptés, non enregistrés |
| Identifiants porteurs refusés (jetons de session, clés d'API, jeton SCIM) | 60 / 5 min (`VECTISPIRE_BEARER_FAILURES_PER_WINDOW`, `_WINDOW`) ; seuls les échecs, seules les requêtes qui en portent un | par adresse (/64 en IPv6) | 429, `Retry-After`, `retryAfterSeconds` ; une entrée `ACCESS_DENIED` quand le budget s'épuise, signalée au SIEM (`BEARER_TOKEN_THROTTLED`) |
| Requêtes d'une clé d'API d'intégration | 600 / minute sauf si `VECTISPIRE_API_KEY_REQUESTS_PER_MINUTE` en dit autrement | par clé, par processus | 429 |
| Livraisons du webhook des gestionnaires de tickets | 300 / minute | par adresse (/64 en IPv6), avant qu'aucun secret ne soit lu | 429, `Retry-After` ; refus audités avec parcimonie |
| Dérivations Argon2 simultanées | 4, attente 10 s ; une clé d'API vérifiée dans la dernière minute n'est pas dérivée à nouveau (sa ligne est toujours lue à chaque requête) | processus | 503, `Retry-After: 5` |
| Requêtes en cours | quatre par connexion du pool, 64 par défaut (`VECTISPIRE_MAX_CONCURRENT_REQUESTS`) ; la connexion une borne propre (un huitième, au moins 4) ; l'attente longue d'un agent une borne propre pendant qu'elle regarde la file, aucune pendant qu'elle attend, 16 attentes par permis général au plus ; les sondes et les métriques jamais délestées | processus | 503, `Retry-After: 1`, aussitôt |
| Durée d'une requête | 60 s (`VECTISPIRE_REQUEST_TIMEOUT`, au-delà des 30 s de l'attente longue des agents) ; 10 min (`VECTISPIRE_LONG_REQUEST_TIMEOUT`, `pipeline::LONG_ROUTES`) pour les documents rendus et exports (y compris `GET /api/v1/audit-log/dossier.zip`), les téléversements et imports (y compris les classeurs de modèles de checklist), les imports de forges (`POST .../forge-connections/{id}/imports`), l'import du catalogue de règles (`POST .../rule-sets/catalogue`), le conseiller IA et la revue OWASP (`POST .../ai-advisor/explain/{issue,cve}`, `POST .../owasp-review`), et les synchronisations threat-intel/EPSS (`POST .../threat-intel/sync`, `POST .../epss/sync`) ; son corps lu dans le même délai ; une modification non sûre — ainsi que le retour OIDC `GET /login/oauth2/code/oidc` via `pipeline::detach_future` sur `state.work.tasks` — qui la dépasse menée à son terme, sa réponse abandonnée, et arrêtée au double du délai (`Cut`) avec audit `REQUEST_CUT` (les routes non sûres gardent aussi leur jeton de charge jusqu'à leur fin) | route | problème 503 |
| Une instruction du pool de service | le délai des requêtes, 60 s (`VECTISPIRE_DB_STATEMENT_TIMEOUT`, `0` aucune) : `statement_timeout` de PostgreSQL, `max_execution_time` de MySQL (les `select` en lecture seule uniquement : MySQL ne borne le travail d'aucune écriture) ; les migrations n'en ont aucune | connexion | problème 503 |
| Une connexion libre à la base | 10 s | pool | 503, `Retry-After: 5` |
| Corps de requête | 1 Mio sauf si la route fixe le sien (classeur de checklist 10 Mio, preuve de checklist 25 Mio, chaque import le sien) | route | 413 |
| Taille de page | 1 à 500 sur une frontière de page (`ListWindow`), sur chaque liste des routes de l'interface — tout autre valeur refusée, jamais tronquée | route | 400 |

**Contre le verrouillage malveillant** : le plafond bas (5) compte un compte *depuis un client* ; qui
connaît un nom ne verrouille pas son titulaire, qui se connecte depuis une autre adresse. Une connexion
réussie remet à zéro les compteurs qu'elle prouve (ce compte, ce nom, ce client) et eux seuls.

**Le client** est l'adresse que résolvent les proxys de confiance (`VECTISPIRE_TRUSTED_PROXIES`, la règle
de Java) : le pair, ou derrière un proxy du déploiement le saut qu'il nomme — si bien que derrière un
répartiteur chaque client garde ses propres plafonds. **Partagés par toutes les instances** : le throttle
des mots de passe et le budget du second facteur (`t_login_attempt`), les clients connus
(`t_sign_in_client`) et le plafond du webhook (`t_rate_window`, derrière un seau par processus qui écarte un
flot avant toute requête). **Par processus, comme en Java** : le seau des portes, le plafond des porteurs et
le budget d'une clé.

**Non comptées** : les requêtes d'une session ouverte. Une personne peut demander des documents (PDF,
exports, lots de preuves) aussi vite qu'elle le veut, comme sur le plan de contrôle Java.

**Opérations coûteuses** : la dérivation Argon2 (19 Mio de mémoire par vérification) — bornée ci-dessus ; les migrations au démarrage — sous un verrou, une instance à la fois.

### Mots de passe

Ce qu'un mot de passe défini dans Vectispire doit être — à la création et à la réinitialisation par un
administrateur, au changement par son titulaire, et pour le compte d'amorçage (`VECTISPIRE_BOOTSTRAP_PASSWORD`).
Les règles s'appliquent **dans cet ordre**, et la première qui échoue fait la réponse (400, son propre `code` ;
le mot de passe n'est jamais répété) :

| # | Règle | Code |
|---|---|---|
| 1 | présent | `password-required` |
| 2 | au moins 12 caractères, comptés en unités UTF-16 comme Java les compte ; aucun maximum en deçà de la limite de corps, aucune règle de composition | `password-too-short` |
| 3 | pas l'un des **46 296 mots de passe courants** de 12 caractères ou plus du million le plus courant de SecLists (le jeu de Mark Burnett, domaine public, redistribué sous MIT — provenance, licence et SHA-256 dans `crates/vectispire-domain-platform/assets/common-passwords/NOTICE.md`), embarqué dans le binaire et lu hors ligne, une fois. Comparé après normalisation NFKC et passage en minuscules : la casse et les formes pleine chasse ne le contournent pas | `password-too-common` |
| 4 | pas **construit sur un mot du contexte** : replié de même et réduit à ses lettres et chiffres, le mot de passe privé de toutes les occurrences des mots du contexte ne contient plus aucune lettre. Les mots : le nom d'utilisateur du compte, le nom de l'installation (`VECTISPIRE_BRAND_NAME`), le nom du produit `vectispire` — chacun entier et découpé en ses parties, une partie comptant à partir de trois caractères. Nommés dans cet ordre. Un mot parmi d'autres lettres est accepté ; les substitutions de caractères ressemblants ne sont pas défaites | `password-built-on-username`, `password-built-on-brand`, `password-built-on-product` |
| 5 | pour un changement par son titulaire, différent du mot de passe actuel | `password-unchanged` |
| 6 | quand `VECTISPIRE_BREACHED_PASSWORDS_FILE` désigne la liste SHA-1 de Have I Been Pwned triée par empreinte, **absent de celle-ci** : le SHA-1 du mot de passe tel que saisi, cherché sur le disque par dichotomie, hors ligne. Le fichier est vérifié au démarrage (format, ordre sur un échantillon) et un fichier en défaut l'arrête ; une recherche qui ne peut pas le lire échoue fermée (500). Sans la variable, pas de ce contrôle — le démarrage le signale | `password-breached` |

Un mot de passe d'amorçage refusé arrête le démarrage tant qu'aucun compte n'existe, en nommant la variable
et la règle. Java ne vérifie que les règles 1 et 2 : un compte repris par la migration garde son mot de
passe, et ces règles s'appliquent à son prochain changement.

### Sessions

*V7.1.1, V7.1.2, V7.1.3*

- **Jeton** : 256 bits du générateur du système, encodé en base64url ; la table `t_session` n'en
  garde que l'empreinte SHA-256.
- **Inactivité** : 60 minutes ; **durée maximale** : 12 heures après la connexion, quelle que soit
  l'activité. Une session échue est supprimée à son usage suivant, pas seulement refusée ; une session
  jamais représentée est supprimée par le ménage horaire (le `SessionCleanupTask` de Java), avec les défis
  de second facteur abandonnés.
- **Sessions parallèles** : non limitées. Chaque connexion ouvre une session de plus ; aucune n'est
  fermée pour faire place.
- **Fin de session** : déconnexion (la ligne est supprimée) ; changement de mot de passe (toutes les
  autres sessions du compte sont fermées, et ses clés d'API révoquées) ; un administrateur qui désactive le
  compte, réinitialise son mot de passe ou son second facteur, ou change son rôle (ses sessions fermées dans
  la même transaction ; une réinitialisation révoque aussi ses clés) ; SCIM qui le désactive ou change son
  rôle ; le compte supprimé (sessions supprimées en cascade) ; son titulaire qui la termine, ou toutes les
  autres, depuis **Mes sessions** (`/api/v1/me/sessions`, chacune nommée par un `public_id` aléatoire, jamais
  son empreinte ; une autre session terminée seulement depuis une connexion des cinq dernières minutes) ; la
  session restreinte d'un administrateur terminée par l'enrôlement du second facteur.
- **Authentification unique** (le seul système fédéré, le fournisseur OIDC de l'opérateur) : une
  authentification unique ouvre une session Vectispire propre, tenue aux mêmes durées ; elle ne se termine
  pas quand celle du fournisseur se termine, et se déconnecter de Vectispire ne termine pas celle du
  fournisseur (ni déconnexion par canal arrière ni initiée par l'application). Une fois expirée, la personne
  repasse par le fournisseur, qui décide de redemander ou non ses identifiants : Vectispire n'envoie pas de
  `max_age` et ne lit pas `auth_time`. Le relais entre le retour du fournisseur et la session vit 60
  secondes et s'échange une fois.
- **Côté navigateur** : le jeton ne vit qu'en mémoire. Recharger la page déconnecte ; c'est le prix,
  accepté, de ne rien laisser dans le stockage du navigateur. Les seuls cookies sont ceux de
  l'authentification unique (`zs_sso`, `zs_handoff`), `HttpOnly`, `SameSite=Lax`, sans domaine.

### Autorisation

*V8.1.1*

**Par fonction** — le rôle du compte, lu à chaque requête, et l'exigence que chaque route déclare
(`crates/vectispire-server/src/http/auth.rs`, les capacités des rôles dans `crates/vectispire-domain-platform/src/role.rs`) :

| Exigence (`Caller<…>`) | Rôles admis | Par exemple |
|---|---|---|
| `OwnAccount` | tous, y compris un compte qui doit changer son mot de passe | `me`, déconnexion, changement de mot de passe |
| `Enrolling` | tous (y compris AUDIT_READER), pendant l'enrôlement obligatoire du second facteur | `/api/v1/auth/mfa/setup`, `/api/v1/auth/mfa/enable` |
| `Personal` | tous | les sessions du compte lui-même, le retrait et le remplacement de son second facteur |
| `InstallationReader` | tous (y compris AUDIT_READER) | métadonnées de build et d'exécution de l'installation (ni secret, ni constat) |
| `AnyAccount` | tous sauf AUDIT_READER | les routes de lecture — backlog, cibles, scans, inventaire, posture, exports, chiffres de conformité — chacune restreinte à la visibilité de l'appelant ; et le choix de vue du compte lui-même (`PUT /api/v1/auth/me/view`), une préférence qu'aucune garde ne lit ; les lectures propres à l'accueil simplifié (`GET /api/v1/me/checklist-lines`, `/api/v1/me/who-to-ask`), les checklists de l'appelant restreintes à sa visibilité et des personnes nommées par leur nom d'affichage, jamais par leur adresse ; et « puis-je livrer ? » (`GET /api/v1/targets/{kind}/{id}/release`), les règles du gate d'une cible que l'appelant voit déjà — ni la note de la politique, ni son auteur, ni son historique, qui restent à `GovernanceReader` — une cible cachée répondant 404 |
| `Writer` | ADMIN, CISO, SECURITY_CHAMPION, DEVELOPER | verdict du gate, triage, imports, tickets, revues par modèle |
| `ChecklistWriter` | ADMIN, CISO, SECURITY_CHAMPION, DEVELOPER, USER | une checklist de projet ouverte, répondue, prouvée, confirmée, soumise — la seule écriture du compte simple |
| `AuditLogReader` | SUPERUSER, ADMIN, CISO, AUDITOR, AUDIT_READER | journal d'audit, ses types d'opération, sa vérification et `GET /api/v1/audit-log/dossier.zip` |
| `CoverageReader` | tous (y compris AUDIT_READER) | `/api/v1/scan-coverage`, `/api/v1/scan-coverage.csv`, `/api/v1/targets/{kind}/{id}/scan-coverage` (restreints par la visibilité ; AUDIT_READER voit les dates et noms de couverture de toutes les cibles, sans constats) |
| `EstateInventoryReader` | SUPERUSER, ADMIN, CISO, AUDITOR, AUDIT_READER | `/api/v1/scan-coverage/forges`, `/api/v1/scan-coverage/forges.csv` (inventaire des forges face aux cibles déclarées) |
| `GovernanceReader` | SUPERUSER, ADMIN, CISO, AUDITOR | politiques du gate, lot de preuves de conformité, configuration SIEM, jeux de règles ; « Est-ce utilisé ? » (`GET /api/v1/adoption`), connexions, vues et attente des checklists comptées par rôle — jamais un nom |
| `SecurityLead` | SUPERUSER, ADMIN, CISO | politiques du gate et jeux de règles écrits, exceptions revues, tests SIEM et de notification, politique de licences, modèles de checklist |
| `Administrator` | SUPERUSER, ADMIN | comptes, équipes et accès, clés d'intégration, agents, identifiants de clonage, connexions aux forges, administration des cibles, destinations dans les paramètres |
| `PlatformGovernor` | SUPERUSER | les interrupteurs des intégrations, les sources SARIF, l'approbation des plugins et des plugins de rapport |

Un refus de rôle répond 403 et écrit `ACCESS_DENIED` au journal d'audit. **AUDIT_READER est confiné** : sur
toute route hors `OwnAccount`, `Personal`, l'enrôlement (`Enrolling`), `AuditLogReader` (y compris
`/api/v1/audit-log/dossier.zip`), `CoverageReader` (`/api/v1/scan-coverage`, `.csv` et couverture par cible)
et `EstateInventoryReader` (`/api/v1/scan-coverage/forges` et `.csv`), il reçoit ce que reçoit un chemin
qu'aucune route ne sert (404, `no-such-route`), octet pour octet, et le refus est journalisé tout de même — le
compte qui relit la piste n'apprend rien de ce qui existe d'autre (`the_audit_reader_reaches_the_trail_and_its_own_account_only`
parcourt le routeur). Une clé d'intégration n'est
admise que sur une route dont l'exigence nomme sa portée ; une clé d'agent, que sur le protocole des
agents ; le jeton SCIM, que sur `/scim`.

**Par donnée** — un rôle n'est pas une autorisation sur les données. Les rôles à portée globale
(SUPERUSER, ADMIN, CISO, AUDITOR) et le mode `everyone` voient toutes les cibles ; sinon un compte voit
l'union des cibles qui lui sont accordées, de celles de ses équipes, et de celles rangées dans les projets
accordés à l'un ou l'autre — croisée, pour une clé, avec la restriction de la clé. Une liste est restreinte
dans la requête, **avant** la pagination ; une cible hors de vue répond **404, jamais 403**, pour qu'un
refus ne confirme pas l'existence.

**Quatre yeux** : quand le gouverneur l'exige, une décision de triage par un rôle qui ne peut pas approuver
attend une autre personne, et un changement de compte qui fait un approbateur — une création, une
élévation, la réinitialisation du mot de passe d'un approbateur — attend un second administrateur
indépendant.

**Qui lève un constat** : une personne, par le triage (`Writer`, sous quatre yeux quand c'est exigé) — jamais
l'arbre analysé. Les fichiers de configuration des scanners quittent le clone avant qu'aucun ne s'exécute
(`.semgrepignore`, `.gitleaksignore`, `.checkov.yaml`), et leurs suppressions en ligne (`# nosemgrep`,
`gitleaks:allow`, `#checkov:skip=`) sont rapportées au lieu d'être obéies, chaque constat marqué
`suppressedInSource` avec l'empreinte qu'il a sans le commentaire : un commit ne peut ni résoudre un problème ni
passer le gate en le levant.

### Inventaire cryptographique

*V11.1.2*

| Usage | Algorithme | Paramètres | Clé ou secret | Où |
|---|---|---|---|---|
| Secrets au repos — 14 magasins scellés (clés SSH de déploiement, jetons de clonage HTTPS, jetons des connexions aux forges, clé de signature des documents, registre des clés de signature publiées, secrets TOTP et codes de secours, jeton du gestionnaire de tickets, secret du webhook entrant, secret de signature des webhooks de notification, clé d'API OpenAI, en-tête d'autorisation SIEM, extraits sources ASVS des scans `t_scan_asvs_excerpts` et échanges avec le modèle de suggestion de checklist `t_checklist_suggestion_exchange`) | AES-256-GCM | nonce 96 bits aléatoire, étiquette 128 bits, la ligne en donnée associée, format `v2:` | `ENCRYPTION_KEY` (+ clés précédentes pour la rotation) | `crates/vectispire-crypto/src/cipher.rs` |
| Dérivation de `ENCRYPTION_KEY` depuis une phrase | scrypt | N = 2¹⁵, r = 8, p = 1, sel fixe public, NFKC | la phrase de l'opérateur (≥ 20 caractères) | `crates/vectispire-crypto/src/key.rs` |
| Mots de passe, clés d'API et d'agent | Argon2id v1.3 | m = 19 Mio, t = 2, p = 1, sel 16 octets, sortie 32 octets, format PHC | — | `crates/vectispire-crypto/src/password.rs` |
| Jetons de session, relais, défis MFA | aléatoire système + SHA-256 au stockage | 32 octets | — | `crates/vectispire-crypto/src/token.rs` |
| Jetons de badge | aléatoire système | 32 octets, stockés tels qu'émis (la colonne de Java) — le jeton donne accès à une image publique | — | `crates/vectispire-storage/src/assessment/scorecard.rs` |
| Second facteur | TOTP, RFC 6238 sur HMAC-SHA1 | pas de 30 secondes, un pas de part et d'autre, 6 chiffres | le secret scellé du compte | `crates/vectispire-crypto/src/totp.rs` |
| Authentification unique | vérification de signature RS256 (`ring`) ; PKCE `S256` (SHA-256) ; l'empreinte SHA-256 du nonce envoyée | module RSA ≥ 2048 bits ; `none`, `HS256` et tout autre `alg` refusés | les clés publiées du fournisseur | `crates/vectispire-crypto/src/oidc.rs` |
| Empreinte des problèmes, chaîne d'audit | SHA-256 | champs séparés par NUL | — | `crates/vectispire-kernel/src/digest.rs` |
| Signature des webhooks sortants ; vérification du webhook GitHub entrant | HMAC-SHA256 | comparée en temps constant | secret du webhook (scellé au repos) | `crates/vectispire-kernel/src/digest.rs`, `crates/vectispire-server/src/egress/notify.rs`, `domain::tickets` |
| Un identifiant délégué à un agent | X25519, HKDF-SHA256, AES-256-GCM | la clé de l'agent annoncée signée par sa clé Ed25519 épinglée ; le contexte du secret en donnée associée | la paire X25519 de l'agent, renouvelée à chaque démarrage | `crates/vectispire-crypto/src/sealing.rs` |
| Les rapports d'un agent | signatures Ed25519 | — | la clé qu'un administrateur a épinglée pour l'agent | `crates/vectispire-crypto/src/attestation.rs` |
| TLS sortant (le lien de l'agent, les appels sortants du plan de contrôle, le relais de courriel, le collecteur syslog) | rustls | racines webpki, ou une AC épinglée à leur place pour une destination (`PinnedCa`) ; aucune redirection | — | `crates/vectispire-agent/src/protocol.rs`, `crates/vectispire-server/src/egress/pinned.rs` |
| Documents signés (export de projet, paquets de checklist, aides VEX/CSAF, lot de preuves, DSSE) | ECDSA P-256 avec SHA-256 (`p256`, RFC 6979) | signatures DER en base64 comme cosign les écrit ; PAE de DSSE ; identifiant = SHA-256 du SPKI | la clé de signature des documents : `VECTISPIRE_SIGNING_KEY`, ou générée et scellée (AES-256-GCM, liée à sa ligne) sous `ENCRYPTION_KEY` ; chaque moitié publique publiée, une clé révoquée ne vérifiant rien | `crates/vectispire-crypto/src/cosign.rs`, `crates/vectispire-server/src/egress/signing.rs` |

**Cycle de vie de `ENCRYPTION_KEY`** : fournie par fichier ou variable ; une clé de gabarit ou une phrase
de moins de 20 caractères arrête le démarrage ; elle seule scelle — des clés précédentes données sans elle
ouvrent ce qu'elles ont scellé et ne scellent rien (`Keyring`) ; la rotation lit avec les clés précédentes et dit laquelle a
ouvert une valeur ; un second facteur ouvert sous une clé précédente est rescellé sous la courante à sa
prochaine vérification, la clé de signature au démarrage suivant, toute autre valeur quand elle est
enregistrée à nouveau (`docs/*/KEY_ROTATION*`). Le recensement de Java est servi — `GET /actuator/encryption`,
session d'administrateur — qui compte les valeurs de chaque magasin par clé et répond `rotationFinished`
quand une clé précédente peut être retirée ; un magasin qui en dépend encore est nommé au journal à chaque
démarrage.

**Garde dans Vault Transit** (`VECTISPIRE_ENCRYPTION_KMS_TYPE=vault`, `kms`) : une clé Transit dérivée scelle
toute nouvelle valeur en `vault:v<n>:…`, liée à sa ligne par le contexte. La clé est lue au démarrage, et un
Vault injoignable, un jeton refusé ou une clé absente arrête le démarrage. La rotation propre à Vault garde
lisibles les anciennes valeurs. Une valeur `v2:` écrite auparavant est toujours ouverte par les clés locales
et comptée `previousKey` jusqu'à ce qu'elle soit rescellée dans Vault. Un Vault qui cesse de répondre ne
scelle rien et n'ouvre rien, sans repli local.

**Cycle de vie de la clé de signature des documents** : configurée (vérifiée au démarrage : une clé
illisible, hors P-256 ou révoquée l'arrête) ou générée une fois et stockée scellée, jamais remplacée quand
elle ne s'ouvre pas ; rescellée sous l'`ENCRYPTION_KEY` courante au démarrage suivant ; changée en en
configurant une autre, la précédente consignée retirée dans un registre scellé pour sa ligne et toujours
publiée ; révoquée en listant son identifiant, publiée comme telle et ne vérifiant rien. Le scalaire secret
est effacé à la libération et s'affiche comme l'identifiant de la clé.

### Communications

*V13.1.1*

| De | Vers | Protocole | Authentification | Remarque |
|---|---|---|---|---|
| Navigateur | plan de contrôle | HTTPS via le proxy TLS | jeton porteur | même origine pour l'interface et l'API |
| Plan de contrôle | base MySQL ou PostgreSQL | protocole du moteur ; TLS selon les options de l'URL ou `VECTISPIRE_DB_SSL_MODE` (vérification contre `VECTISPIRE_DB_SSL_ROOT_CERT` ou les racines publiques), **exigé** quand rien n'est dit et que l'hôte n'est ni local ni un nom à un seul label ; toute autre option d'URL refusée au démarrage | le compte de l'application : des lignes seulement, aucun privilège sur le schéma ; le propriétaire du schéma seulement pour migrer (`docs/*/SWITCH_TO_RUST*`, V13.2.2) | seul `vectispire-storage` s'y connecte |
| Agent | plan de contrôle | HTTPS (rustls) contre les racines publiques ou la seule AC que nomme `VECTISPIRE_TLS_CA_BUNDLE` ; HTTP accepté avec avertissement | clé d'agent en jeton porteur ; rapports signés (Ed25519) | long polling ; aucune redirection suivie ; identifiants délégués scellés pour l'agent |
| Plan de contrôle | webhooks de notification, Slack, Teams, Discord, gestionnaires de tickets, forges, webhook SIEM, points d'accès des modèles, flux de menaces, fournisseur d'identité | HTTP(S) selon la configuration (HTTPS seul pour les forges) | celle de chaque destination (un jeton, un en-tête, des corps signés HMAC, le secret du client OIDC) | par la garde sortante et l'émetteur épinglé : chaque adresse vérifiée à chaque appel, la connexion épinglée, aucune redirection, 4 Mio et une échéance ; le fournisseur d'identité derrière la seule AC que nomme `VECTISPIRE_OIDC_CA`, si elle est donnée |
| Plan de contrôle | le collecteur SIEM en syslog | UDP, TCP ou TLS | — | derrière la même garde ; TLS contre les racines publiques ou une AC épinglée |
| Plan de contrôle | le relais de courriel | SMTP avec STARTTLS, exigé par défaut | utilisateur et mot de passe du relais, jamais envoyés sans TLS | configuration de l'opérateur, lue au démarrage — hors de la garde |
| Plan de contrôle (son exécuteur intégré, actif avec `VECTISPIRE_EMBEDDED_WORKER`) | le démon Docker, les forges d'où il clone | le socket du démon ; HTTPS ou SSH (`git://` vers la boucle locale seulement) | celle du déploiement | l'exécuteur de la bibliothèque d'analyse, celui de l'agent, dans le processus ; l'URL du clonage tenue à la liste d'hôtes avant la tâche ; la clé de déploiement ouverte dans ce processus et confiée à `git` seul, jamais scellée ni envoyée |
| Agent | le démon Docker ou l'API Kubernetes, les forges d'où il clone | le socket du démon ou TLS ; HTTPS ou SSH (`git://` vers la boucle locale seulement) | celle du déploiement | l'URL du clonage revérifiée sur le réseau de l'agent |

L'agent n'a aucune voie vers la base : aucune crate de base de données n'est dans son graphe de
compilation, ni dans celui de `vectispire-scanning`, les exécuteurs et scanners qu'il lie — que l'exécuteur
intégré du plan de contrôle lie aussi (`crates/vectispire-agent/tests/isolation.rs`, `deny.toml`).

### Données sensibles

*V14.1.1, V14.1.2*

| Classe | Exemples | Protection |
|---|---|---|
| Secrets d'accès et données sources scellées (14 magasins) | clés SSH de déploiement, jetons de clonage HTTPS, jetons des connexions aux forges, clé de signature des documents et registre des clés publiées, jeton du gestionnaire de tickets, secrets de webhook, en-tête SIEM, clé d'API OpenAI, secrets TOTP et codes de secours, extraits sources ASVS des scans (`t_scan_asvs_excerpts.sealed`) et échanges avec le modèle de suggestion de checklist (`t_checklist_suggestion_exchange.sealed`) | chiffrés AES-256-GCM, liés à leur ligne ; jamais renvoyés, journalisés ni audités ; l'identifiant d'un paramètre ne sort pour personne, un secret pour un administrateur seulement |
| Identifiants des comptes | empreintes de mot de passe, de clés et de sessions | Argon2id ; SHA-256 seul pour les jetons aléatoires ; `Debug` masqué |
| Clé maîtresse et secrets du déploiement | `ENCRYPTION_KEY`, le secret du client OIDC, le jeton SCIM, le mot de passe du relais de courriel | hors base, en fichiers ou variables ; effacés de la mémoire à la libération (`zeroize`) ; jamais imprimés |
| Résultats d'analyse | constats, SBOM, rapports bruts de secrets | lus à travers la visibilité du lecteur ; les charges brutes des scans supprimées au-delà de `retention_keep_per_target` et `retention_max_age_days`, les SBOM de build et les verdicts du gate purgés au-delà de `evidence_retention_days` (V14.2.4) |
| Sorties des scanners gardées comme preuves d'un scan (décision 0049) | le rapport de Grype, le JSON de Gitleaks, de Semgrep et de Checkov, compressés en gzip, au plus `VECTISPIRE_EVIDENCE_RAW_MAX_BYTES` chacun (16 Mio) | **aucune valeur de secret n'est stockée** : sur l'exécutant, avant que rien n'en sorte, le rapport de Gitleaks est réduit à une liste de champs qui situent un constat, celui de Semgrep perd la source qu'il cite et ses métavariables, celui de Checkov ses blocs de code — l'enregistrement liste ce qui a été retiré ; le plan de contrôle ne garde une sortie que si elle se décompresse, bornée, au SHA-256 et à la taille que l'exécutant a déclarés. La provenance pour qui voit le scan, les sorties dans le paquet signé pour les comptes en écriture et les auditeurs seulement (`SCAN_EVIDENCE_EXPORTED`) ; supprimées avec le SBOM par la rétention, la provenance gardée |
| Piste d'audit | qui a fait quoi, d'où | chaîne d'empreintes, verrou d'écriture, lue par les rôles de gouvernance seulement ; événements de sécurité copiés vers le SIEM |
| Données de compte | nom, nom affiché, adresse électronique, rôle | lues par leur titulaire (`me`) et les administrateurs ; une adresse n'est jamais écrite dans une description d'audit |

### Journalisation

*V16.1.1*

| Couche | Quoi | Où | Format |
|---|---|---|---|
| Plan de contrôle, processus | démarrage, migrations, chaque requête répondue (méthode, route, identifiant de requête, appelant, statut, durée), échecs inattendus et paniques (l'identifiant de requête comme identifiant de corrélation), tâches de fond qui ont paniqué et ont été relancées, chaîne d'audit rompue, base injoignable, livraisons abandonnées | sortie standard | JSON (`tracing`) |
| Plan de contrôle, audit | connexions réussies, échouées et bloquées, événements du second facteur, changements de mot de passe, changements de comptes, d'accès, de clés, d'agents, de paramètres et d'intégrations, décisions de triage, imports et leurs refus, exports, validations, refus d'accès | table `t_audit_log`, chaînée | colonnes typées, UTC |
| Plan de contrôle, SIEM | les événements de sécurité de `SecurityEventType`, depuis les entrées d'audit qui les signalent et les transactions qui les causent | le collecteur : CEF en HTTP, ou syslog en UDP, TCP ou TLS, via l'outbox | CEF |
| Agent | annonce, refus du contrat, lien en clair, scans | sortie standard | JSON (`tracing`) |
| Plan de contrôle, miroir d'audit | chaque entrée d'audit, telle que stockée, avec son empreinte (`VECTISPIRE_AUDIT_MIRROR`) | un fichier hors de la base, en ajout, qu'un collecteur expédie hors de l'hôte | un objet JSON par ligne, les membres de Java |

Jamais journalisés : mots de passe, jetons, clés, valeurs déchiffrées, l'URL complète de la base.

### Règles de validation des entrées

*V2.1.1*

**Où une entrée devient un type.** Un corps JSON est lu par `Body<T>`, une chaîne de requête par `Params<T>`,
un document par `RawBody<LIMIT>` (`server/http/extract.rs:Body`, `server/http/extract.rs:Params`,
`server/http/extract.rs:RawBody`), puis transformé en type du domaine par un `TryFrom` ou un `parse` qui renvoie
une erreur typée. Un corps qui n'est pas du JSON ou n'a pas la forme de la route, un paramètre de requête
donné deux fois ou du mauvais type, un identifiant de chemin qui n'est pas un nombre
(`domain/query_param.rs:long`) donnent un problème 400 ; un corps envoyé sous un autre type que JSON, un 415 ;
au-delà du plafond de corps de la route, un 413. Un membre qu'un corps ne déclare pas est ignoré, sauf sur les
types de requête marqués `deny_unknown_fields` — une cible, un identifiant de clonage, une connexion de forge
et ses imports, un lien de ticket, les requêtes d'une checklist, une déclaration d'applicabilité, les
requêtes d'exploration et d'historique — où il est refusé. Le code qui tient le type du domaine ne le vérifie
plus jamais.

**Les règles communes**, pour chaque champ sauf si sa ligne ci-dessous dit autre chose :

- **Un texte** est épuré comme `String.strip` de Java l'épure ; une valeur vide après épuration est absente.
  Une longueur se compte en caractères (en unités UTF-16 là où le compte de Java est gardé : le mot de passe,
  les champs d'une source SARIF) et se vérifie avant la base : ce qu'une personne ou un client envoie au-delà
  de sa limite est un 400 qui nomme le champ et la limite, jamais coupé (une exception gardée de Java : la
  description d'une équipe, coupée à sa colonne). Ce qu'un scanner ou un document importé porte dans une
  colonne descriptive y est coupé à la largeur de la colonne (`kernel/text.rs:truncate_utf16`), jamais refusé
  pour sa seule longueur.
- **Une énumération** est l'une de ses graphies de fil, exactement (`wire_enum!`, `kernel/wire.rs`) ; une
  valeur inconnue est un 400 qui la nomme et liste celles acceptées, jamais lue comme absente.
- **Une page** est `ListWindow` sur chaque liste des routes de l'interface : `limit` de 1 à 500
  (`domain/paging.rs:ListWindow::MAX_LIMIT = 500`), `offset` nul ou multiple de `limit` — tout le reste refusé,
  jamais borné.
- **Une date** saisie par une personne est ISO `AAAA-MM-JJ`, entre 1970 et 9998
  (`domain/backlog_query.rs:BacklogQueryError`, et la série hebdomadaire OWASP) ; le jour d'une preuve n'est ni
  avant 1970 ni après aujourd'hui.
- **Une adresse que le plan de contrôle appellera** (un webhook, un outil de suivi, une forge, un collecteur
  SIEM, un point d'accès de modèle) est en `http(s)` avec un hôte et un port de 1 à 65535, son schéma imposé
  par destination (`https` seulement pour les forges), et son adresse résolue tenue à la classe de la
  destination — publique, ou interne pour un point d'accès qui reçoit du code source — à chaque appel
  (`domain/outbound.rs`).
- **Un secret** (un jeton, un mot de passe donné à une destination, un en-tête) est pris tel qu'envoyé et
  jamais coupé ; celui que porte un en-tête est refusé s'il contient un saut de ligne ou un caractère de
  contrôle.

| Donnée | Règle | Où |
|---|---|---|
| Nom de connexion | de 2 à 64 lettres ASCII, chiffres, `.`, `_`, `-` ; hors de là, traité comme un compte inconnu avant toute recherche | `domain/account.rs:Username` |
| Nouveau mot de passe | voir « Mots de passe » : au moins 12 caractères (`domain/account.rs:NewPassword::MIN_LENGTH = 12`), pas courant, pas bâti sur un mot de contexte, pas l'actuel | `domain/account.rs:NewPassword` |
| Adresse e-mail, nom affiché | forme `nom@hôte` ; au plus 255 caractères chacun (`domain/account_admin.rs:BOUNDED_COLUMN = 255`) | `domain/account_admin.rs` |
| Rôle, portée, type de cible, statut de triage, justification VEX, sévérité, type de constat, catégorie OWASP, niveau d'actif, protocole SIEM, fournisseur de tickets, types de rapport | leurs énumérations, exactement | le `wire_enum!` de chaque type |
| Équipe | nom requis, au plus 100 caractères (`domain/team.rs:MAX_NAME_LENGTH = 100`) ; description coupée à 255 (`domain/team.rs:MAX_DESCRIPTION_LENGTH = 255`) ; URL de webhook d'au plus 500 (`domain/team.rs:MAX_WEBHOOK_URL_LENGTH = 500`) et adresse sortante ; les membres doivent exister | `domain/team.rs` |
| Solution, projet | nom requis, au plus 100 (`domain/solutions.rs:NAME_LENGTH = 100`) ; description d'au plus 255 (`domain/solutions.rs:DESCRIPTION_LENGTH = 255`) | `domain/solutions.rs` |
| Clé d'intégration | nom requis, au plus 100 (`domain/api_key_admin.rs:MAX_NAME_LENGTH = 100`) ; au moins une portée connue, `agent` jamais émise ici ; durée de 1 à 3650 jours ou aucune (`domain/api_key_admin.rs:MAX_LIFETIME_DAYS = 3650`) | `domain/api_key_admin.rs` |
| Identifiant de clonage | nom requis, au plus 255 (`domain/credentials.rs:NAME_LENGTH = 255`) ; une clé privée SSH en bloc PEM d'au plus 16 000 caractères (`domain/credentials.rs:KEY_LENGTH = 16_000`) ; un jeton sans espace ni saut de ligne, au plus 8 192 (`domain/credentials.rs:TOKEN_LENGTH = 8_192`) | `domain/credentials.rs` |
| URL de dépôt | `https`, `ssh` ou `git`, le schéma en minuscules, un hôte, au plus un `@`, ni espace, ni `#`, `?` ou `\`, aucun identifiant dedans, aucun caractère échappé dans la partie hôte | `domain/repository_url.rs` |
| Champs d'une cible | chacun au plus 255 (`domain/target_admin.rs:COLUMN_LENGTH = 255`) ; le sous-chemin relatif, des répertoires de lettres, chiffres et `. _ - @ +`, sans segment vide, `.` ou `..` ; une expression cron à cinq champs ; un intervalle de rescan en minutes, nul ou plus ; un registre `hôte[:port]` ; un nom d'image en minuscules | `domain/target_admin.rs`, `domain/cron.rs` |
| Connexion de forge | nom d'au plus 255 (`domain/forges.rs:NAME_LENGTH = 255`) ; adresse `https`, au plus 512 (`domain/forges.rs:MAX_ADDRESS_LENGTH = 512`) ; jeton d'au plus 1 024 (`domain/forges.rs:MAX_TOKEN_LENGTH = 1_024`) ; un import d'au plus 1 000 dépôts (`domain/forges/selection/plan.rs:MAX_IMPORT = 1_000`) | `domain/forges.rs`, `domain/forges/selection/plan.rs` (`vectispire_domain::forges::selection`) |
| Décision de triage | un statut ; un commentaire d'au plus 16 000 caractères (`domain/triage.rs:MAX_COMMENT_LENGTH = 16_000`) ; un délai de revue de 1 à 3650 jours (`domain/triage.rs:MAX_REVIEW_DAYS = 3650`) ; au plus 500 problèmes à la fois (`domain/triage.rs:MAX_BULK = 500`) | `domain/triage.rs` |
| Revue d'exception | un résultat `CONFIRMED`, `EXTENDED` ou `REVOKED` ; un commentaire d'au plus 16 000 | `domain/exceptions.rs` |
| Verdict et politique de gate | le verdict nomme une cible ; une politique énonce `failOnSeverity` (une sévérité ou `none`) et chacune de ses quatre règles | `domain/gate.rs:VerdictQuery`, `domain/gate.rs:GatePolicy` |
| Requête du backlog | état, sévérité, type et catégorie OWASP par énumération ; une recherche d'au plus 500 caractères (`domain/backlog_query.rs:SEARCH_MAX = 500`), un identifiant d'au plus 255 (`domain/backlog_query.rs:IDENTIFIER_MAX = 255`) ; une page de 1 à 500 (`domain/backlog_query.rs:MAX_PAGE_SIZE = 500`) | `domain/backlog_query.rs` |
| Autres fenêtres | une recherche de composant d'au plus 500 caractères (`domain/component_search.rs:SEARCH_MAX = 500`) ; un historique de triage de 1 à 200 scans (`domain/triage_history.rs:MAX_SCANS = 200`) ; une tendance d'au plus 365 jours (`domain/posture/trends.rs:WindowDays::MAX = 365`) ; une série OWASP hebdomadaire d'au plus 52 semaines (`domain/owasp/weekly.rs:MAX_WEEKS = 52`) ; un registre de verdicts d'au plus 500 (`domain/gate_register.rs:MAX_VERDICTS = 500`) | chaque module |
| Paramètres | texte d'au plus 16 000 (`domain/settings.rs:TEXT_MAX = 16_000`), un secret d'au plus 8 192 (`domain/settings.rs:MAX_SECRET_LENGTH = 8_192`), une fenêtre d'indépendance d'au plus 3650 jours (`domain/settings.rs:MAX_INDEPENDENCE_DAYS = 3650`), chaque paramètre selon son type au catalogue | `domain/settings.rs` |
| Export SIEM | point d'accès d'au plus 1 024 (`domain/siem/config.rs:MAX_ENDPOINT_LENGTH = 1024`), une URL pour le webhook, `hôte:port` pour syslog ; un en-tête d'autorisation d'au plus 1 500 caractères ASCII imprimables | `domain/siem/config.rs`, `domain/siem/endpoint.rs` |
| Une AC épinglée | PEM d'au plus 16 384 caractères (`domain/pinned_ca.rs:MAX_LENGTH = 16_384`) et 8 certificats (`domain/pinned_ca.rs:MAX_CERTIFICATES = 8`), des certificats d'AC seulement, aucun expiré | `domain/pinned_ca.rs` |
| Second facteur | un code courant à 6 chiffres ou un code de secours inutilisé ; le secret d'un enrôlement d'au plus 256 caractères (`domain/mfa.rs:MAX_SECRET_LENGTH = 256`) et d'au moins 128 bits (`domain/mfa.rs:MIN_KEY_BITS = 128`) | `domain/mfa.rs` |
| Source SARIF | identifiant de 2 à 40 lettres minuscules, chiffres et tirets intérieurs (`domain/sarif_sources.rs:MAX_SLUG = 40`), jamais renommé ; nom d'au plus 100 (`domain/sarif_sources.rs:MAX_NAME = 100`) ; au plus 20 outils (`domain/sarif_sources.rs:MAX_TOOLS = 20`), chacun de 1 à 100 caractères (`domain/imports/sarif.rs:MAX_TOOL_NAME = 100`) sans virgule ni caractère de contrôle | `domain/sarif_sources.rs` |
| Agent | nom requis ; concurrence de 1 à 16 (`domain/agent.rs:concurrency::MIN = 1`, `domain/agent.rs:concurrency::MAX = 16`) ; une clé de signature de 32 octets en base64 (Ed25519) ; au plus 8 exécuteurs annoncés (`domain/agent.rs:MAX_EXECUTORS = 8`) | `domain/agent_admin.rs`, `domain/agent.rs` |
| Plugin de scan, plugin de rapport | identifiant d'au plus 40 (`domain/plugins/registry.rs:MAX_ID = 40`), jamais réutilisé ni renommé ; nom d'au plus 100 ; au plus 32 arguments de 4 096 caractères (`domain/plugins/registry.rs:MAX_ARGUMENTS = 32`, `domain/plugins/registry.rs:MAX_ARGUMENT = 4_096`) ; le délai d'un plugin de rapport de 10 à 300 secondes (`domain/report_plugins.rs:MIN_TIMEOUT_SECONDS = 10`, `domain/report_plugins.rs:MAX_TIMEOUT_SECONDS = 300`) et sa sortie d'au plus 50 Mio (`domain/report_plugins.rs:MAX_OUTPUT_BYTES = 50 * 1024 * 1024`) | `domain/plugins/registry.rs`, `domain/report_plugins.rs` |
| Déclaration d'applicabilité | identifiant de contrôle d'au plus 64 (`domain/compliance/soa.rs:CONTROL_ID_LENGTH = 64`), responsable d'au plus 255, texte d'au plus 16 000 ; le contrôle est l'un de ceux du référentiel | `domain/compliance/soa.rs` |
| Réponses et preuves de checklist | commentaire d'au plus 4 000 (`domain/checklists/answers.rs:MAX_COMMENT = 4_000`) ; lien d'au plus 2 000 (`domain/checklists/answers.rs:MAX_LINK = 2_000`), en `http(s)` ; le nom d'un fichier d'au plus 255 (`domain/checklists/answers.rs:MAX_FILE_NAME = 255`), son dernier segment de chemin seulement, caractères de contrôle retirés | `domain/checklists/answers.rs` |
| Lien de ticket | fournisseur `jira`, `github` ou `gitlab` ; clé d'au plus 128 (`domain/tickets/links.rs:MAX_KEY_LENGTH = 128`) ; URL `http(s)` d'au plus 512 (`domain/tickets/links.rs:MAX_URL_LENGTH = 512`) | `domain/tickets/links.rs` |
| Chemin de retour après connexion | une seule barre oblique en tête, ASCII imprimable, sans barre oblique inverse ni segment point, au plus 1 024 caractères (`domain/return_path.rs:MAX_LENGTH = 1024`), chaque décodage pour-cent tenu aux mêmes règles | `domain/return_path.rs` |
| SCIM | attributs d'au plus 255 (`domain/scim.rs:IDENTITY_COLUMN = 255`) ; un filtre de la grammaire prise en charge ; `count` d'au plus 500 | `domain/scim.rs`, `domain/scim/filter.rs` |
| Mandataires de confiance (configuration) | adresses IP ou plages CIDR, jamais un nom d'hôte | `domain/client_address.rs` |

Les documents importés ont leurs propres lecteurs et plafonds : voir « Téléversements et imports ».

### Règles combinées et contextuelles

*V2.1.2*

Ce qu'un champ ne peut pas dire seul, vérifié dans le domaine avant toute écriture ; chaque refus est un 400,
ou un 409 quand c'est l'état d'une chose stockée qui en décide.

| Où | Règle |
|---|---|
| Toute page (`ListWindow`) | `offset` sur une limite de page de `limit` ; un `offset` sans `limit` refusé |
| Dates du backlog | chaque `…_to` le même jour ou après son `…_from` |
| Couverture OWASP hebdomadaire | `from` pas après `to`, et l'étendue d'au plus 52 semaines |
| Verdict de gate | exactement l'un de `repository_id` ou `container_id` |
| Décision de triage | `not_affected` exige une justification VEX ; un risque accepté (`will_not_fix`) n'en porte aucune et exige une date de revue ; le délai de revue entre 1 et 3650 jours |
| Triage sous double validation | l'approbateur n'est pas le demandeur, ni administré par lui dans la fenêtre d'indépendance, ni celui qui a créé le compte du demandeur, réinitialisé son mot de passe ou changé son rôle dans cette fenêtre (demandé quel que soit le réglage de double validation : une exception prend deux personnes) ; une approbation accorde le statut demandé ou est refusée (`triage-approval-differs`) ; quand `four_eyes_champion_approves` vaut `developers_only`, un champion sécurité n'approuve que ce qu'a demandé un compte aujourd'hui développeur — sur un problème ou comme règle permanente — et un demandeur inconnu est refusé (`approver-out-of-scope`) ; un outil de suivi n'approuve jamais ; le problème inchangé depuis sa lecture, sinon rien n'est enregistré |
| Règle de triage permanente | une seule portée, un dépôt **ou** un projet, que le proposant voit en entier (404 sinon) ; `not_affected` ou `will_not_fix`, jamais `fixed` ; une date de revue à au plus 365 jours ; une règle sur les secrets nomme exactement un identifiant de règle et un répertoire dans son chemin, se revoit à au plus 90 jours et demande toujours deux personnes ; l'approbateur approuve le triage, n'est pas le proposant et — sous double validation, et toujours pour une règle sur les secrets — n'a pas été administré par le proposant dans la fenêtre d'indépendance (pour les secrets : ni ne l'a administré) ; elle ne s'applique qu'aux problèmes qu'une analyse ou un import crée, et une révocation qui trouve l'un de ses problèmes changé entre-temps ne révoque rien |
| Revue d'exception | `EXTENDED` exige une date, dans le futur et à au plus 3650 jours |
| Dépôt | une clé SSH **ou** un jeton HTTPS, pas les deux ; un jeton seulement avec une URL `https://` et seulement vers l'hôte pour lequel il a été émis ; une clé SSH pas sur HTTPS ; un planning manuel seulement ne prend ni intervalle ni expression cron |
| Clé d'intégration | une restriction nomme à la fois un type de cible et une cible existante de ce type |
| Source SARIF | exactement l'un d'un projet ou d'un dépôt ; des outils déclarés si et seulement si elle livre du SARIF ; sa clé porte la portée avec laquelle ses types téléversent |
| Export SIEM | un export activé a un point d'accès ; un en-tête d'autorisation seulement avec le protocole webhook ; une AC de collecteur seulement avec syslog sur TLS ; la forme du point d'accès suit le protocole |
| Déclaration d'applicabilité | un contrôle applicable énonce sa mise en œuvre ; un contrôle exclu sa justification ; une preuve tenue hors de Vectispire dit où ; la date de revue à au plus 3650 jours dans un sens ou dans l'autre |
| Comptes | personne ne désactive, ne supprime ni ne change le rôle de son propre compte ; le dernier administrateur actif reste ; seul un gouverneur de plateforme accorde ou administre ce rôle ; le second facteur d'un compte n'est pas réinitialisé par lui-même ; une obligation de changer de mot de passe se lève en changeant son mot de passe, sauf pour un compte qui se connecte par le fournisseur |
| Demandes de compte (double validation) | une seule modification en attente par compte ; l'approbateur n'est ni le demandeur ni le compte modifié ; une demande refusée si le rôle du compte a changé depuis son dépôt |
| Mot de passe | pas bâti sur le nom du compte, celui de l'installation ou celui du produit ; pas l'actuel |
| Solutions et projets | un nom unique là où il vit ; une solution supprimée seulement une fois vide ; un projet déplacé seulement là où son nom est libre |
| Identifiants de clonage | supprimés seulement quand plus aucun dépôt ne les utilise |
| Activation d'un jeu de règles | exécutée seulement quand l'appelant nomme le nombre exact de problèmes ouverts qu'elle fera perdre (`accept_losing`) |
| Plugins, plugins de rapport | un identifiant jamais réutilisé ni changé par un manifeste ; un manifeste approuvé par quelqu'un d'autre que qui l'a enregistré ; un manifeste retiré ne tourne plus jamais |
| Checklists | chaque modification porte l'`edition` de la révision sur laquelle elle a été faite (refusée si la révision a bougé) ; le jour d'une preuve entre 1970 et aujourd'hui |
| Imports | un document accepté seulement de la source déclarée pour ce type et ce dépôt, avec la clé de cette source |

### Téléversements et imports

*V5.1.1*

Chaque route qui accepte un fichier ou un document. **Un plafond se vérifie deux fois** : un `Content-Length`
déclaré au-delà est refusé avant que le corps ou l'identifiant ne soit lu (413), et un corps qui n'en déclare
pas est compté à mesure qu'il arrive et refusé au plafond. Une archive est comptée à mesure qu'elle se
décompresse, entrée par entrée, et refusée à la première borne dépassée. **Rien de ce que nomme un
téléversement n'est récupéré ni développé** : ni DTD, ni entité, ni relation externe, ni lien. Un document
refusé n'enregistre rien — ni import, ni constat — et le refus est audité.

| Route | Accepté | Taille maximale | Entrées et comptes | Refusé |
|---|---|---|---|---|
| `POST /api/v1/repositories/{id}/sarif-imports` | SARIF 2.1 JSON — `application/json`, `application/sarif+json` | 32 Mio (`domain/imports.rs:SARIF = 32 * 1024 * 1024`) | au plus 20 exécutions (`domain/imports/sarif.rs:MAX_RUNS = 20`), 100 000 résultats (`domain/imports/sarif.rs:MAX_RESULTS = 100_000`) ; JSON imbriqué sur au plus 64 niveaux (`domain/imports/strict_json.rs:MAX_DEPTH = 64`), une chaîne d'au plus 1 000 000 caractères (`domain/imports/strict_json.rs:MAX_STRING = 1_000_000`) | autre type 415 ; au-delà du plafond 413 ; illisible, vide ou au-delà d'un compte 400 |
| `POST /api/v1/repositories/{id}/coverage-imports` | JaCoCo XML, Cobertura XML, LCOV texte — `application/xml`, `text/xml`, `text/plain`, `application/octet-stream` | 16 Mio (`domain/imports.rs:COVERAGE = 16 * 1024 * 1024`) | XML sur au plus 64 niveaux (`domain/imports/safe_xml.rs:MAX_DEPTH = 64`), 64 attributs par élément (`domain/imports/safe_xml.rs:MAX_ATTRIBUTES = 64`), 4 000 000 éléments (`domain/imports/coverage.rs:MAX_ELEMENTS = 4_000_000`), 200 000 fichiers (`domain/imports/coverage.rs:MAX_FILES = 200_000`) ; pas de DOCTYPE | de même |
| `POST /api/v1/repositories/{id}/test-report-imports` | JUnit XML, ou un zip de fichiers JUnit XML — `application/xml`, `text/xml`, `application/zip` | 32 Mio (`domain/imports.rs:TEST_REPORT = 32 * 1024 * 1024`) | un zip : au plus 5 000 entrées (`domain/imports/test_report.rs:ZipBounds::READER.entries = 5_000`), 32 Mio par entrée décompressée (`domain/imports/test_report.rs:ZipBounds::READER.entry_bytes = 32 * 1024 * 1024`), 256 Mio décompressés en tout (`domain/imports/test_report.rs:ZipBounds::READER.inflated_bytes = 256 * 1024 * 1024`) ; 20 000 suites (`domain/imports/test_report.rs:MAX_SUITES = 20_000`), 1 000 000 tests (`domain/imports/test_report.rs:MAX_TESTS = 1_000_000`) | de même ; un zip refusé pendant sa décompression |
| `POST /api/v1/repositories/{id}/build-sbom-imports` | CycloneDX JSON — `application/vnd.cyclonedx+json`, `application/json`, `application/octet-stream` | 32 Mio (`domain/imports.rs:SBOM = 32 * 1024 * 1024`) | au plus 50 000 composants (`domain/imports/build_sbom.rs:MAX_COMPONENTS = 50_000`) ; les bornes du lecteur JSON | de même |
| `POST /api/v1/vex/ingest` | un document JSON CycloneDX ou OpenVEX, son format trouvé d'après son contenu | 8 Mio (`domain/vex_ingest.rs:BODY_LIMIT = 8 * 1024 * 1024`) | — | pas du JSON UTF-8, ou aucun des deux formats : 400 avec la raison de chaque format |
| `POST /api/v1/rule-sets` | des règles Semgrep : un corps JSON de fichiers, chacun nommé `.yaml` ou `.yml`, non vide | le corps 64 Mio (`domain/rule_set.rs:BODY_LIMIT = 64 * 1024 * 1024`) | au plus 8 000 fichiers (`domain/rule_set.rs:MAX_FILES = 8_000`), 512 Kio par fichier (`domain/rule_set.rs:MAX_FILE_BYTES = 512 * 1024`), 32 Mio en tout (`domain/rule_set.rs:MAX_TOTAL_BYTES = 32 * 1024 * 1024`) | 400 qui nomme le fichier ; stockés sous des noms propres à Vectispire (`rule-0001.yaml`…), jamais analysés, exécutés seulement par Semgrep dans un conteneur sans réseau |
| `POST /api/v1/checklist-templates/{slug}/versions` | un classeur `.xlsx` — `application/vnd.openxmlformats-officedocument.spreadsheetml.sheet` ou `application/octet-stream` | 10 Mio (`domain/checklists/template.rs:WORKBOOK_LIMIT = 10 * 1024 * 1024`) | au plus 200 entrées (`domain/checklists/workbook.rs:Limits::DEFAULT.max_entries = 200`), 20 Mio par entrée (`domain/checklists/workbook.rs:Limits::DEFAULT.max_entry_bytes = 20 * 1024 * 1024`), 50 Mio décompressés (`domain/checklists/workbook.rs:Limits::DEFAULT.max_inflated_bytes = 50 * 1024 * 1024`), 100 pour un au-delà de 100 Kio (`domain/checklists/workbook.rs:Limits::DEFAULT.max_ratio = 100`), 64 feuilles, 1 000 000 cellules | 415, 413, ou 400 pour un classeur à macros ou ancien format, un fichier OpenDocument, une archive imbriquée, une partie présente deux fois, un DOCTYPE, une relation externe ; le fichier est gardé pour sa version et jamais resservi |
| `POST /api/v1/checklist-packages` | un paquet de checklist — `application/json` : un classeur en base64 avec sa disposition, ses preuves et ses règles | 14 Mio (`contracts/checklists/template.rs:PACKAGE_LIMIT = WORKBOOK_LIMIT / 3 * 4 + 1024 * 1024`) | le classeur décodé : 10 Mio et toutes les bornes de la route du classeur ci-dessus ; son `sha256` comparé s'il est indiqué ; chaque ligne nommée doit être lue par la disposition | 415 si ce n'est pas du JSON ; 413 ; 400 qui nomme la partie — et rien n'est écrit ; le classeur décodé passe par l'antivirus |
| `POST /api/v1/projects/{id}/checklists/{revision}/items/{item}/evidence/files` | une preuve, de tout type : son type déclaré est enregistré et affiché, jamais utilisé pour la servir | 25 Mio (`server/routes/delivery/project_checklists.rs:EVIDENCE_LIMIT = 25 * 1024 * 1024`) | un fichier ; non vide ; un nom d'au plus 255 caractères, son dernier segment de chemin seulement | 413, 400 si vide ou sans nom |
| `POST /api/v1/agent/jobs/{scan_id}/result` | le résultat de l'agent, en JSON, signé par la clé épinglée de l'agent quand il en a une | 256 Mio (`domain/scan_artifacts.rs:MAX_RESULT_BYTES = 256 * 1024 * 1024`) | ses preuves : au plus 32 exécutions (`domain/scan_evidence.rs:MAX_RECORDS = 32`), chaque sortie gardée seulement dans `VECTISPIRE_EVIDENCE_RAW_MAX_BYTES` compressés et 1 Gio décompressé (`MAX_INFLATED_BYTES`), détails d'au plus 64 Ki caractères | 413 ; non signé d'un agent épinglé, ou illisible, refusé ; une valeur de preuve hors bornes n'est pas stockée, son enregistrement dit pourquoi |
| `POST /api/v1/tickets/webhook/{provider}` | un événement JSON d'un outil de suivi | 1 Mio (`domain/tickets.rs:BODY_LIMIT = 1024 * 1024`) | — | 413 ; 401 quand le secret de l'outil ne correspond pas ; 429 au-delà du plafond par adresse |
| Toute autre route | JSON | 1 Mio (`server/routes.rs:DEFAULT_BODY_LIMIT = 1024 * 1024`) | — | 413 |

**Comment un fichier est rendu sûr pour qui le télécharge.** Les imports, les jeux de règles, les documents
VEX et les classeurs ne sont jamais resservis comme fichiers : ils deviennent des lignes, ou des règles
confiées à Semgrep. Le seul fichier téléversé qu'une personne télécharge est une preuve de checklist, servie
uniquement en pièce jointe : `Content-Type: application/octet-stream`, `X-Content-Type-Options: nosniff`,
`Content-Disposition: attachment` avec un nom débarrassé de tout ce qu'un en-tête pourrait porter, quel que
soit le type déclaré par qui l'a téléversée — une preuve HTML ou SVG n'est donc jamais rendue sur l'origine de
Vectispire. Les documents que produit Vectispire (PDF, exports, dossiers de preuves) sont écrits par lui,
jamais copiés d'un téléversement.

**Un antivirus analyse chaque téléversement ci-dessus sauf les deux derniers** (*V5.4.3* ;
`server/antivirus.rs`) : avec `VECTISPIRE_CLAMAV_ADDRESS` définie, le clamd de ClamAV reçoit chaque fichier — les
fichiers d'un jeu de règles un par un — une fois l'appelant admis et avant qu'un octet n'en soit lu ou
enregistré (`zINSTREAM` sur TCP, le port par défaut `server/antivirus/clamd.rs:DEFAULT_PORT = 3310`). Logiciel
malveillant trouvé : **422** `upload-infected` qui nomme la signature, rien d'enregistré, audité
`UPLOAD_INFECTED` (`VECTI-SEC-044` vers le SIEM). Pas de verdict — clamd injoignable, hors délai, en erreur, ou
qui répond autre chose : **503** `antivirus-unavailable`, rien d'enregistré. Au démarrage, clamd doit répondre à
`PING` et accepter un flux aussi long que le plus grand plafond ci-dessus (32 Mio), sinon le démarrage s'arrête.
Le résultat de l'agent est sa propre sortie signée et l'événement d'un outil de suivi un message JSON, ni l'un
ni l'autre un fichier choisi par une personne : aucun des deux n'est analysé. Sans la variable, les
téléversements sont enregistrés sans analyse et chaque démarrage le dit ; une preuve est alors stockée et
rendue octet pour octet, et qui la télécharge l'ouvre avec ses propres outils et protections.
