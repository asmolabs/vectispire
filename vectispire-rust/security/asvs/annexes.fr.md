## Annexes — la documentation que l'ASVS exige

Plusieurs exigences de l'ASVS ne demandent pas un contrôle mais un document : celui-ci. Chaque annexe
décrit ce que fait **cette version** du code ; ce qui n'est pas porté est dit comme tel.

### Parcours d'authentification

*V6.1.3, V6.3.4*

| Parcours | État | Où |
|---|---|---|
| Nom et mot de passe → session | **en service** — précédé du seau par adresse et des plafonds d'échecs du compte ; refusé (403, `LOGIN_BLOCKED`) quand `VECTISPIRE_PASSWORD_LOGIN=false` ferme cette porte derrière un fournisseur | `POST /api/v1/auth/login`, `crates/vectispire-server/src/routes/auth.rs` |
| Second facteur (TOTP, codes de secours) | **en service** — une fois enrôlé, l'étape du mot de passe n'ouvre aucune session mais répond `mfa_required` avec un défi (cinq minutes, trois codes) ; `POST /api/v1/auth/mfa/verify` l'ouvre sur un code courant ou un code de secours dépensé une fois | `crates/vectispire-server/src/routes/mfa.rs` |
| Authentification unique OIDC → relais → session | **en service** quand `VECTISPIRE_OIDC_ISSUER` est défini — code d'autorisation avec PKCE `S256`, état et nonce liés au navigateur, signature RS256 et revendications du jeton d'identité vérifiées, le compte lié par `sub` selon les règles de liaison, un second facteur du fournisseur exigé à la demande (`VECTISPIRE_OIDC_REQUIRE_MFA`) ; le navigateur reçoit un cookie de relais `HttpOnly` de 60 secondes, échangé une fois contre une session par `POST /api/v1/auth/session/exchange` | `crates/vectispire-server/src/single_sign_on.rs`, `routes/single_sign_on.rs` |
| Clés d'API d'intégration | **en service** sur les routes qui nomment une portée (`read`, `scan`, `export`), en `Authorization: Bearer` ou `X-API-Key` — cherchée par son préfixe, vérifiée par Argon2id, refusée une fois expirée ou quand son titulaire est désactivé ; agit pour son titulaire, sa restriction croisée avec la visibilité de celui-ci ; 600 requêtes par minute et par clé | `crates/vectispire-server/src/auth.rs` (`ReadScope`, `ScanScope`, `ExportScope`) |
| Clés d'agent → `/api/v1/agent/*` | **en service** — une clé d'intégration de portée `agent`, appartenant à un agent actif, en `Authorization: Bearer` ou `X-API-Key` ; cherchée par son préfixe de 12 caractères, vérifiée par Argon2id, refusée une fois expirée ; tout refus est une même phrase 401, un agent désactivé est nommé | `crates/vectispire-server/src/agent_auth.rs` |
| Jeton SCIM → `/scim/v2/*` | **en service** tant que `VECTISPIRE_SCIM_ENABLED` est actif avec un jeton d'au moins 32 caractères — comparé en temps constant, reconnu sur les routes SCIM et nulle part ailleurs (toute autre route lui répond 401) ; une session ou une clé sur `/scim` reçoit 403, audité `ACCESS_DENIED` | `crates/vectispire-server/src/scim_auth.rs` |
| Webhook des gestionnaires de tickets → `POST /api/v1/tickets/webhook/{provider}` | **en service**, sans compte — le secret du gestionnaire (jeton de GitLab, HMAC du corps chez GitHub, jeton partagé) comparé en temps constant ; 300 livraisons par minute et par adresse avant qu'aucun secret ne soit lu ; une décision qu'il porte est mise en attente d'approbation, jamais réglée | `crates/vectispire-server/src/routes/tickets.rs` |
| Badge publié, clés de signature publiées, santé | aucun identifiant : le badge est nommé par un jeton de 256 bits (inconnu et révoqué donnent le même 404) ; les clés publiques et `/actuator/health` ne disent rien de secret | `routes/badges.rs`, `routes/crypto.rs`, `routes/health.rs` |

Aucun autre parcours n'existe : les routes atteignables sans session sont listées dans `ANONYMOUS`
(`crates/vectispire-server/src/auth.rs`) — santé, webhook des gestionnaires de tickets, badge, connexion,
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
| Codes du second facteur | 3 par défi (cinq minutes, 10 000 défis vivants au plus) ; 5 mauvais codes par compte en 15 minutes, à travers les défis et le retrait, comptés avant d'être vérifiés | par défi, par compte | 401 pour un mauvais code ; au-delà du plafond le facteur est verrouillé pour la fenêtre et aucun défi n'est émis, `MFA_FAILURE_CEILING` signalé |
| Identifiants porteurs refusés (jetons de session, clés d'API, jeton SCIM) | 60 / 5 min (`VECTISPIRE_BEARER_FAILURES_PER_WINDOW`, `_WINDOW`) ; seuls les échecs, seules les requêtes qui en portent un | par adresse (/64 en IPv6) | 429, `Retry-After`, `retryAfterSeconds` ; une entrée `ACCESS_DENIED` quand le budget s'épuise, signalée au SIEM (`BEARER_TOKEN_THROTTLED`) |
| Requêtes d'une clé d'API d'intégration | 600 / minute sauf si `VECTISPIRE_API_KEY_REQUESTS_PER_MINUTE` en dit autrement | par clé, par processus | 429 |
| Livraisons du webhook des gestionnaires de tickets | 300 / minute | par adresse (/64 en IPv6), avant qu'aucun secret ne soit lu | 429, `Retry-After` ; refus audités avec parcimonie |
| Dérivations Argon2 simultanées | 4, attente 10 s | processus | 503, `Retry-After: 5` |
| Corps de requête | 1 Mio sauf si la route fixe le sien (classeur de checklist 10 Mio, preuve de checklist 25 Mio, chaque import le sien) | route | 413 |
| Taille de page | 1 à 500 sur une frontière de page (`ListWindow`), sur chaque liste des routes de l'interface — tout autre valeur refusée, jamais tronquée | route | 400 |

**Contre le verrouillage malveillant** : le plafond bas (5) compte un compte *depuis un client* ; qui
connaît un nom ne verrouille pas son titulaire, qui se connecte depuis une autre adresse. Une connexion
réussie remet à zéro les compteurs qu'elle prouve (ce compte, ce nom, ce client) et eux seuls.

**Le client** est l'adresse que résolvent les proxys de confiance (`VECTISPIRE_TRUSTED_PROXIES`, la règle
de Java) : le pair, ou derrière un proxy du déploiement le saut qu'il nomme — si bien que derrière un
répartiteur chaque client garde ses propres plafonds. **Partagés par toutes les instances** : le throttle
des mots de passe et le budget du second facteur (`t_login_attempt`) et les clients connus
(`t_sign_in_client`). **Par processus, comme en Java** : le seau des portes, le plafond des porteurs et le
budget d'une clé. **Écart avec Java, assumé pour cette version** : le plafond du webhook n'est tenu que par
processus, là où Java le compte aussi entre instances dans `t_rate_window`.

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
| 3 | pas l'un des **46 296 mots de passe courants** de 12 caractères ou plus du million le plus courant de SecLists (le jeu de Mark Burnett, domaine public, redistribué sous MIT — provenance, licence et SHA-256 dans `crates/vectispire-domain/assets/common-passwords/NOTICE.md`), embarqué dans le binaire et lu hors ligne, une fois. Comparé après normalisation NFKC et passage en minuscules : la casse et les formes pleine chasse ne le contournent pas | `password-too-common` |
| 4 | pas **construit sur un mot du contexte** : replié de même et réduit à ses lettres et chiffres, le mot de passe privé de toutes les occurrences des mots du contexte ne contient plus aucune lettre. Les mots : le nom d'utilisateur du compte, le nom de l'installation (`VECTISPIRE_BRAND_NAME`), le nom du produit `vectispire` — chacun entier et découpé en ses parties, une partie comptant à partir de trois caractères. Nommés dans cet ordre. Un mot parmi d'autres lettres est accepté ; les substitutions de caractères ressemblants ne sont pas défaites | `password-built-on-username`, `password-built-on-brand`, `password-built-on-product` |
| 5 | pour un changement par son titulaire, différent du mot de passe actuel | `password-unchanged` |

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
  rôle ; le compte supprimé (sessions supprimées en cascade).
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
(`crates/vectispire-server/src/auth.rs`, les capacités des rôles dans `crates/vectispire-domain/src/role.rs`) :

| Exigence (`Caller<…>`) | Rôles admis | Par exemple |
|---|---|---|
| `OwnAccount` | tous, y compris un compte qui doit changer son mot de passe | `me`, déconnexion, changement de mot de passe |
| `AnyAccount` | tous | les routes de lecture — backlog, cibles, scans, inventaire, posture, exports, chiffres de conformité — chacune restreinte à la visibilité de l'appelant ; l'enrôlement et le retrait du second facteur |
| `Writer` | ADMIN, CISO, SECURITY_CHAMPION, USER | verdict du gate, triage, imports, tickets, réponses de checklist, revues par modèle |
| `GovernanceReader` | SUPERUSER, ADMIN, CISO, AUDITOR | journal d'audit et sa vérification, politiques du gate, lot de preuves de conformité, configuration SIEM, jeux de règles |
| `SecurityLead` | SUPERUSER, ADMIN, CISO | politiques du gate et jeux de règles écrits, exceptions revues, tests SIEM et de notification, politique de licences, modèles de checklist |
| `Administrator` | SUPERUSER, ADMIN | comptes, équipes et accès, clés d'intégration, agents, identifiants de clonage, connexions aux forges, administration des cibles, destinations dans les paramètres |
| `PlatformGovernor` | SUPERUSER | les interrupteurs des intégrations, les sources SARIF, l'approbation des plugins et des plugins de rapport |

Un refus de rôle répond 403 et écrit `ACCESS_DENIED` au journal d'audit. Une clé d'intégration n'est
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
| Secrets au repos (clés SSH, jetons de clonage et de forge, jeton du gestionnaire de tickets, secrets de webhook, en-tête SIEM, clé d'API du modèle, secrets TOTP et codes de secours) | AES-256-GCM | nonce 96 bits aléatoire, étiquette 128 bits, la ligne en donnée associée, format `v2:` | `ENCRYPTION_KEY` (+ clés précédentes pour la rotation) | `crates/vectispire-crypto/src/cipher.rs` |
| Dérivation de `ENCRYPTION_KEY` depuis une phrase | scrypt | N = 2¹⁵, r = 8, p = 1, sel fixe public, NFKC | la phrase de l'opérateur (≥ 20 caractères) | `crates/vectispire-crypto/src/key.rs` |
| Mots de passe, clés d'API et d'agent | Argon2id v1.3 | m = 19 Mio, t = 2, p = 1, sel 16 octets, sortie 32 octets, format PHC | — | `crates/vectispire-crypto/src/password.rs` |
| Jetons de session, relais, défis MFA | aléatoire système + SHA-256 au stockage | 32 octets | — | `crates/vectispire-crypto/src/token.rs` |
| Jetons de badge | aléatoire système | 32 octets, stockés tels qu'émis (la colonne de Java) — le jeton donne accès à une image publique | — | `crates/vectispire-storage/src/scorecard.rs` |
| Second facteur | TOTP, RFC 6238 sur HMAC-SHA1 | pas de 30 secondes, un pas de part et d'autre, 6 chiffres | le secret scellé du compte | `crates/vectispire-crypto/src/totp.rs` |
| Authentification unique | vérification de signature RS256 (`ring`) ; PKCE `S256` (SHA-256) ; l'empreinte SHA-256 du nonce envoyée | module RSA ≥ 2048 bits ; `none`, `HS256` et tout autre `alg` refusés | les clés publiées du fournisseur | `crates/vectispire-crypto/src/oidc.rs` |
| Empreinte des problèmes, chaîne d'audit | SHA-256 | champs séparés par NUL | — | `crates/vectispire-domain/src/digest.rs` |
| Signature des webhooks sortants ; vérification du webhook GitHub entrant | HMAC-SHA256 | comparée en temps constant | secret du webhook (scellé au repos) | `digest.rs`, `crates/vectispire-server/src/notify.rs`, `domain::tickets` |
| Un identifiant délégué à un agent | X25519, HKDF-SHA256, AES-256-GCM | la clé de l'agent annoncée signée par sa clé Ed25519 épinglée ; le contexte du secret en donnée associée | la paire X25519 de l'agent, renouvelée à chaque démarrage | `crates/vectispire-crypto/src/sealing.rs` |
| Les rapports d'un agent | signatures Ed25519 | — | la clé qu'un administrateur a épinglée pour l'agent | `crates/vectispire-crypto/src/attestation.rs` |
| TLS sortant (le lien de l'agent, les appels sortants du plan de contrôle, le relais de courriel, le collecteur syslog) | rustls | racines webpki, ou une AC épinglée à leur place pour une destination (`PinnedCa`) ; aucune redirection | — | `crates/vectispire-agent/src/protocol.rs`, `crates/vectispire-server/src/pinned.rs` |
| Documents signés (export de projet, paquets de checklist, aides VEX/CSAF, lot de preuves, DSSE) | ECDSA P-256 avec SHA-256 (`p256`, RFC 6979) | signatures DER en base64 comme cosign les écrit ; PAE de DSSE ; identifiant = SHA-256 du SPKI | la clé de signature des documents : `VECTISPIRE_SIGNING_KEY`, ou générée et scellée (AES-256-GCM, liée à sa ligne) sous `ENCRYPTION_KEY` ; chaque moitié publique publiée, une clé révoquée ne vérifiant rien | `crates/vectispire-crypto/src/cosign.rs`, `crates/vectispire-server/src/signing.rs` |

**Cycle de vie de `ENCRYPTION_KEY`** : fournie par fichier ou variable ; une clé de gabarit ou une phrase
de moins de 20 caractères arrête le démarrage ; elle seule scelle — des clés précédentes données sans elle
ouvrent ce qu'elles ont scellé et ne scellent rien (`Keyring`) ; la rotation lit avec les clés précédentes et dit laquelle a
ouvert une valeur ; un second facteur ouvert sous une clé précédente est rescellé sous la courante à sa
prochaine vérification, la clé de signature au démarrage suivant, toute autre valeur quand elle est
enregistrée à nouveau (`docs/*/KEY_ROTATION*`). Le recensement de Java est servi — `GET /actuator/encryption`,
session d'administrateur — qui compte les valeurs de chaque magasin par clé et répond `rotationFinished`
quand une clé précédente peut être retirée ; un magasin qui en dépend encore est nommé au journal à chaque
démarrage. Non porté : le fournisseur Vault Transit (une valeur `vault:` est comptée illisible, jamais
ouverte).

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
| Plan de contrôle | base MySQL ou PostgreSQL | protocole du moteur ; TLS selon les options de l'URL ou `VECTISPIRE_DB_SSL_MODE` (vérification contre `VECTISPIRE_DB_SSL_ROOT_CERT` ou les racines publiques), **exigé** quand rien n'est dit et que l'hôte n'est ni local ni un nom à un seul label ; toute autre option d'URL refusée au démarrage | utilisateur et mot de passe de l'opérateur | seul `vectispire-storage` s'y connecte |
| Agent | plan de contrôle | HTTPS (rustls) contre les racines publiques ou la seule AC que nomme `VECTISPIRE_TLS_CA_BUNDLE` ; HTTP accepté avec avertissement | clé d'agent en jeton porteur ; rapports signés (Ed25519) | long polling ; aucune redirection suivie ; identifiants délégués scellés pour l'agent |
| Plan de contrôle | webhooks de notification, Slack, Teams, Discord, gestionnaires de tickets, forges, webhook SIEM, points d'accès des modèles, flux de menaces, fournisseur d'identité | HTTP(S) selon la configuration (HTTPS seul pour les forges) | celle de chaque destination (un jeton, un en-tête, des corps signés HMAC, le secret du client OIDC) | par la garde sortante et l'émetteur épinglé : chaque adresse vérifiée à chaque appel, la connexion épinglée, aucune redirection, 4 Mio et une échéance ; le fournisseur d'identité derrière la seule AC que nomme `VECTISPIRE_OIDC_CA`, si elle est donnée |
| Plan de contrôle | le collecteur SIEM en syslog | UDP, TCP ou TLS | — | derrière la même garde ; TLS contre les racines publiques ou une AC épinglée |
| Plan de contrôle | le relais de courriel | SMTP avec STARTTLS, exigé par défaut | utilisateur et mot de passe du relais, jamais envoyés sans TLS | configuration de l'opérateur, lue au démarrage — hors de la garde |
| Plan de contrôle (son exécuteur intégré, actif avec `VECTISPIRE_EMBEDDED_WORKER`) | le démon Docker, les forges d'où il clone | le socket du démon ; HTTPS, SSH ou `git://` | celle du déploiement | l'exécuteur de l'agent lui-même, dans le processus ; l'URL du clonage tenue à la liste d'hôtes avant la tâche ; la clé de déploiement ouverte dans ce processus et confiée à `git` seul, jamais scellée ni envoyée |
| Agent | le démon Docker ou l'API Kubernetes, les forges d'où il clone | le socket du démon ou TLS ; HTTPS, SSH ou `git://` | celle du déploiement | l'URL du clonage revérifiée sur le réseau de l'agent |

L'agent n'a aucune voie vers la base : aucune crate de base de données n'est dans son graphe de
compilation (`crates/vectispire-agent/tests/isolation.rs`).

### Données sensibles

*V14.1.1, V14.1.2*

| Classe | Exemples | Protection |
|---|---|---|
| Secrets d'accès | clés SSH, jetons de clonage et de forge, jeton du gestionnaire de tickets, secrets de webhook, en-tête SIEM, clé d'API du modèle, secrets TOTP et codes de secours | chiffrés AES-256-GCM, liés à leur ligne ; jamais renvoyés, journalisés ni audités ; l'identifiant d'un paramètre ne sort pour personne, un secret pour un administrateur seulement |
| Identifiants des comptes | empreintes de mot de passe, de clés et de sessions | Argon2id ; SHA-256 seul pour les jetons aléatoires ; `Debug` masqué |
| Clé maîtresse et secrets du déploiement | `ENCRYPTION_KEY`, le secret du client OIDC, le jeton SCIM, le mot de passe du relais de courriel | hors base, en fichiers ou variables ; effacés de la mémoire à la libération (`zeroize`) ; jamais imprimés |
| Résultats d'analyse | constats, SBOM, rapports bruts de secrets | lus à travers la visibilité du lecteur ; les charges brutes des scans supprimées au-delà de `retention_keep_per_target` et `retention_max_age_days`, les SBOM de build et les verdicts du gate purgés au-delà de `evidence_retention_days` (V14.2.4) |
| Piste d'audit | qui a fait quoi, d'où | chaîne d'empreintes, verrou d'écriture, lue par les rôles de gouvernance seulement ; événements de sécurité copiés vers le SIEM |
| Données de compte | nom, nom affiché, adresse électronique, rôle | lues par leur titulaire (`me`) et les administrateurs ; une adresse n'est jamais écrite dans une description d'audit |

### Journalisation

*V16.1.1*

| Couche | Quoi | Où | Format |
|---|---|---|---|
| Plan de contrôle, processus | démarrage, migrations, échecs inattendus (avec identifiant de corrélation), chaîne d'audit rompue, base injoignable, livraisons abandonnées | sortie standard | JSON (`tracing`) |
| Plan de contrôle, audit | connexions réussies, échouées et bloquées, événements du second facteur, changements de mot de passe, changements de comptes, d'accès, de clés, d'agents, de paramètres et d'intégrations, décisions de triage, imports et leurs refus, exports, validations, refus d'accès | table `t_audit_log`, chaînée | colonnes typées, UTC |
| Plan de contrôle, SIEM | les événements de sécurité de `SecurityEventType`, depuis les entrées d'audit qui les signalent et les transactions qui les causent | le collecteur : CEF en HTTP, ou syslog en UDP, TCP ou TLS, via l'outbox | CEF |
| Agent | annonce, refus du contrat, lien en clair, scans | sortie standard | JSON (`tracing`) |
| Plan de contrôle, miroir d'audit | chaque entrée d'audit, telle que stockée, avec son empreinte (`VECTISPIRE_AUDIT_MIRROR`) | un fichier hors de la base, en ajout, qu'un collecteur expédie hors de l'hôte | un objet JSON par ligne, les membres de Java |

Jamais journalisés : mots de passe, jetons, clés, valeurs déchiffrées, l'URL complète de la base.
