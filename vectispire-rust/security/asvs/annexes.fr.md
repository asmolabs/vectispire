## Annexes — la documentation que l'ASVS exige

Plusieurs exigences de l'ASVS ne demandent pas un contrôle mais un document : celui-ci. Chaque annexe
décrit ce que fait **cette version** du code ; ce qui n'est pas porté est dit comme tel.

### Parcours d'authentification

*V6.1.3, V6.3.4*

| Parcours | État | Où |
|---|---|---|
| Nom et mot de passe → session | **en service** | `POST /api/v1/auth/login`, `crates/vectispire-server/src/routes/auth.rs` |
| Second facteur (TOTP, codes de secours) | non porté — un compte qui en a un est **refusé** à la connexion (503) | idem |
| Authentification unique OIDC | non portée — `GET /api/v1/auth/methods` répond `configured: false` | — |
| Clés d'API d'intégration | non portées — aucune route ne les accepte | — |
| Clés d'agent → `/api/v1/agent/*` | **en service** — une clé d'intégration de portée `agent`, appartenant à un agent actif, en `Authorization: Bearer` ou `X-API-Key` ; cherchée par son préfixe de 12 caractères, vérifiée par Argon2id, refusée une fois expirée ; tout refus est une même phrase 401, un agent désactivé est nommé | `crates/vectispire-server/src/agent_auth.rs` |
| Jeton SCIM → `/scim/v2/*` | **en service** tant que `VECTISPIRE_SCIM_ENABLED` est actif avec un jeton d'au moins 32 caractères — comparé en temps constant, reconnu sur les routes SCIM et nulle part ailleurs (toute autre route lui répond 401) ; une session ou une clé sur `/scim` reçoit 403, audité `ACCESS_DENIED` | `crates/vectispire-server/src/scim_auth.rs` |

Aucun autre parcours n'existe : les seules routes atteignables sans session sont listées dans
`ANONYMOUS` (`crates/vectispire-server/src/auth.rs`) — santé, connexion, méthodes de connexion — et un
test appelle chaque route sans identifiant pour le vérifier.

### Limites et anti-automatisation

*V6.1.1, V2.1.3, V15.1.3*

| Limite | Valeur | Portée | Réponse |
|---|---|---|---|
| Échecs de connexion d'un compte depuis un client | 5 / 15 min | par compte **et** par nom saisi (casse repliée), par adresse | 429, `Retry-After`, `retryAfterSeconds` |
| Échecs de connexion d'un compte depuis partout | 50 / 15 min | par compte et par nom saisi | idem |
| Échecs de connexion d'un client, tous comptes | 20 / 15 min | par adresse | idem |
| Identifiants porteurs refusés (jetons de session, clés d'API, jeton SCIM) | 60 / 5 min (`VECTISPIRE_BEARER_FAILURES_PER_WINDOW`, `_WINDOW`) ; seuls les échecs, seules les requêtes qui en portent un | par adresse (/64 en IPv6) | 429, `Retry-After`, `retryAfterSeconds` ; une entrée `ACCESS_DENIED` quand le budget est épuisé, signalée au SIEM (`BEARER_TOKEN_THROTTLED`) |
| Dérivations Argon2 simultanées | 4, attente 10 s | processus | 503, `Retry-After: 5` |
| Corps de requête | 1 Mio | chaque route | 413 |
| Taille d'une page | 1 à 500 sur une limite de page (`ListWindow`), sur toute liste — le reste est refusé, jamais tronqué | route | 400 |

**Contre le verrouillage malveillant** : le plafond bas (5) compte un compte *depuis un client* ; un
tiers qui connaît un nom ne bloque pas son titulaire, qui se connecte depuis une autre adresse. Une
connexion réussie efface les compteurs qu'elle prouve (ce compte, ce nom, ce client) et seulement eux.

**Écart avec Java, assumé pour cette version** : les fenêtres sont tenues en mémoire, par processus
(Java les partage dans `t_rate_window`), et le budget global ne laisse pas passer un client connu du
compte. Une installation de cette version tourne donc en **une seule instance**.

**Opérations coûteuses** : la dérivation Argon2 (19 Mio de mémoire par vérification) — bornée ci-dessus ; les migrations au démarrage — sous un verrou, une instance à la fois.

### Sessions

*V7.1.1, V7.1.2*

- **Jeton** : 256 bits du générateur du système, encodé en base64url ; la table `t_session` n'en
  garde que l'empreinte SHA-256.
- **Inactivité** : 60 minutes ; **durée maximale** : 12 heures après la connexion, quelle que soit
  l'activité. Une session échue est supprimée à son usage suivant, pas seulement refusée.
- **Sessions parallèles** : non limitées. Chaque connexion ouvre une session de plus ; aucune n'est
  fermée pour faire place.
- **Fin de session** : déconnexion (la ligne est supprimée) ; changement de mot de passe (toutes les
  autres sessions du compte sont fermées, et ses clés d'API révoquées) ; compte désactivé (refusé à la
  requête suivante) ou supprimé (sessions supprimées en cascade).
- **Côté navigateur** : le jeton ne vit qu'en mémoire. Recharger la page déconnecte ; c'est le prix,
  accepté, de ne rien laisser dans le stockage du navigateur.

### Autorisation

*V8.1.1*

**Par fonction** — le rôle du compte, lu à chaque requête, et l'exigence que chaque route déclare :

| Exigence (`Caller<…>`) | Rôles admis | Routes de cette version |
|---|---|---|
| `OwnAccount` | tous, y compris un compte qui doit changer son mot de passe | `me`, déconnexion, changement de mot de passe |
| `AnyAccount` | tous | liste des dépôts |
| `Writer` | ADMIN, CISO, SECURITY_CHAMPION, USER | verdict du gate (`POST /gate`, enregistré au registre) |
| `GovernanceReader` | SUPERUSER, ADMIN, CISO, AUDITOR | journal d'audit, ses types, sa vérification ; politiques du gate |
| `SecurityLead` | SUPERUSER, ADMIN, CISO | enregistrer ou retirer une politique du gate |
| `Administrator`, `PlatformGovernor` | selon `Role` (`crates/vectispire-domain/src/role.rs`, la table de `Role.java`) | aucune route encore |

Un refus de rôle répond 403 et écrit `ACCESS_DENIED` au journal d'audit.

**Par donnée** — un rôle n'est pas une autorisation sur les données. Les rôles à portée globale
(SUPERUSER, ADMIN, CISO, AUDITOR) et le mode `everyone` voient toutes les cibles ; sinon un compte voit
l'union des cibles qui lui sont accordées, de celles de ses équipes, et de celles rangées dans les projets
accordés à l'un ou l'autre. Une liste est restreinte dans la requête, **avant** la pagination ; une cible
hors de vue répond **404, jamais 403**, pour qu'un refus ne confirme pas l'existence.

### Inventaire cryptographique

*V11.1.2*

| Usage | Algorithme | Paramètres | Clé ou secret | Où |
|---|---|---|---|---|
| Secrets au repos (clés SSH, jetons, réglages) | AES-256-GCM | nonce 96 bits aléatoire, étiquette 128 bits, la ligne en donnée associée, format `v2:` | `ENCRYPTION_KEY` (+ clés précédentes pour la rotation) | `crates/vectispire-crypto/src/cipher.rs` |
| Dérivation de `ENCRYPTION_KEY` depuis une phrase | scrypt | N = 2¹⁵, r = 8, p = 1, sel fixe public, NFKC | la phrase de l'opérateur (≥ 20 caractères) | `crates/vectispire-crypto/src/key.rs` |
| Mots de passe | Argon2id v1.3 | m = 19 Mio, t = 2, p = 1, sel 16 octets, sortie 32 octets, format PHC | — | `crates/vectispire-crypto/src/password.rs` |
| Jetons de session | aléatoire système + SHA-256 au stockage | 32 octets | — | `crates/vectispire-crypto/src/token.rs` |
| Empreinte des problèmes, chaîne d'audit | SHA-256 | champs séparés par NUL | — | `crates/vectispire-domain/src/digest.rs` |
| Signature des webhooks | HMAC-SHA256 | — | secret du webhook (chiffré au repos) | `digest.rs` (envoi non porté) |
| TLS sortant de l'agent | rustls | racines publiques, aucune redirection | — | `crates/vectispire-agent/src/protocol.rs` |
| Documents signés (export de projet, paquets de checklist, DSSE) | ECDSA P-256 avec SHA-256 (`p256`, RFC 6979) | signatures DER en base64 comme cosign les écrit ; PAE de DSSE ; identifiant = SHA-256 du SPKI | la clé de signature des documents : `VECTISPIRE_SIGNING_KEY`, ou générée et scellée (AES-256-GCM, liée à sa ligne) sous `ENCRYPTION_KEY` ; chaque moitié publique publiée, une clé révoquée ne vérifiant rien | `crates/vectispire-crypto/src/cosign.rs`, `crates/vectispire-server/src/signing.rs` |

**Cycle de vie de `ENCRYPTION_KEY`** : fournie par fichier ou variable ; une clé de gabarit ou une phrase
de moins de 20 caractères arrête le démarrage ; la rotation lit avec les clés précédentes et dit laquelle a
ouvert une valeur ; le rechiffrement par lots n'est pas porté.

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
| Plan de contrôle | base MySQL ou PostgreSQL | protocole du moteur, TLS si l'URL le demande | utilisateur et mot de passe de l'opérateur | seul `vectispire-storage` s'y connecte |
| Agent | plan de contrôle | HTTPS (rustls) ; HTTP accepté avec avertissement | clé d'agent en jeton porteur | long polling ; aucune redirection suivie |
| Plan de contrôle | Internet (forges, webhooks, tickets, SIEM, flux de menaces) | — | — | **aucune** dans cette version ; viendra derrière la garde sortante |

L'agent n'a aucune voie vers la base : aucune crate de base de données n'est dans son graphe de
compilation (`crates/vectispire-agent/tests/isolation.rs`).

### Données sensibles

*V14.1.1, V14.1.2*

| Classe | Exemples | Protection |
|---|---|---|
| Secrets d'accès | clés SSH, jetons de clonage, jetons de forge, en-tête SIEM, secrets de webhook | chiffrés AES-256-GCM, liés à leur ligne ; jamais renvoyés, journalisés ni audités |
| Identifiants des comptes | empreintes de mot de passe, jetons de session | Argon2id ; SHA-256 seul pour les sessions ; `Debug` masqué |
| Clé maîtresse | `ENCRYPTION_KEY` | hors base, en fichier ; effacée de la mémoire à la libération (`zeroize`) ; jamais imprimée |
| Résultats d'analyse | constats, SBOM, rapports bruts de secrets | lus à travers la visibilité du lecteur ; rétention à porter |
| Piste d'audit | qui a fait quoi, d'où | chaîne d'empreintes, verrou d'écriture, lue par les rôles de gouvernance seulement |
| Données de compte | nom, nom affiché, rôle | lues par leur titulaire seul dans cette version (`me`) ; l'administration des comptes n'est pas portée |

### Journalisation

*V16.1.1*

| Couche | Quoi | Où | Format |
|---|---|---|---|
| Plan de contrôle, processus | démarrage, migrations, échecs inattendus (avec identifiant de corrélation), chaîne d'audit rompue, base injoignable | sortie standard | JSON (`tracing`) |
| Plan de contrôle, audit | connexions réussies, échouées et bloquées, changements de mot de passe, clés révoquées, refus d'accès | table `t_audit_log`, chaînée | colonnes typées, UTC |
| Agent | annonce, refus du contrat, lien en clair | sortie standard | JSON (`tracing`) |

Jamais journalisés : mots de passe, jetons, clés, valeurs déchiffrées, l'URL complète de la base. Le miroir
d'audit hors base et l'export SIEM ne sont pas portés.
