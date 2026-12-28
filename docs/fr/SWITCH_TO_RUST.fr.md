# Passer du plan de contrôle Java à Vectispire 2 (Rust)

Vectispire 2 est le plan de contrôle en Rust. Il n'ouvre pas la base du plan de contrôle Java telle quelle :
il la **convertit**, une fois, en une nouvelle base qui lui est propre, avec `vectispire migrate`. La bascule
se fait à l'arrêt et dans un seul sens. Revenir en arrière, c'est restaurer la sauvegarde prise à l'étape 2 —
rien d'autre.

La conversion ne fait que **lire** la base Java. Elle n'y écrit rien : tant que vous ne la restaurez ni ne la
supprimez, la base Java reste exactement telle que Java l'a laissée.

## 1. Avant de commencer

- **La version Java.** Une version de Vectispire 2 convertit une base Java à toute version jusqu'à la plus
  récente que son arbre connaît (version Flyway **V106** pour celle-ci — Java 1.0 finale). Une base Java plus
  ancienne est convertie au travers des propres migrations de Java, jouées sur les lignes copiées exactement
  comme le plan de contrôle Java les aurait jouées. Une version *plus récente* est refusée : convertissez-la
  avec une version de Vectispire 2 qui la connaît. Le plus simple est d'amener d'abord l'installation Java à
  sa dernière version.
- **Les clés.** Ayez l'`ENCRYPTION_KEY` du plan de contrôle Java (et `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS`
  si une rotation était en cours), ou la configuration Vault Transit (`VECTISPIRE_ENCRYPTION_KMS_TYPE=vault`).
  `vectispire migrate` prend en charge la garde Vault Transit par nom d'hôte DNS via `SystemResolver` et
  `outbound_settings_for`, tout en refusant les points d'accès de `--from`, `--to` et `VECTISPIRE_DB_URL` (ainsi
  que ceux de l'hôte Docker et du service Kubernetes). La conversion copie chaque valeur scellée telle quelle ;
  Vectispire 2 les ouvre avec la même clé, et la conversion compte, des deux côtés, combien s'ouvrent avec elle.
- **Le fuseau dans lequel Java a écrit ses dates.** Le `datetime` de MySQL ne porte aucun fuseau ;
  Vectispire 2 lit chaque date en UTC, ce que le plan de contrôle Java écrivait sauf si son conteneur ou sa
  JVM avait reçu un fuseau local (`TZ`, `-Duser.timezone`). Vérifiez avant la bascule : `docker inspect` ou
  l'environnement du pod pour `TZ`, et comparez l'heure d'une entrée d'audit récente avec l'horloge. La
  conversion le vérifie aussi — le hachage d'une entrée d'audit couvre son instant réel — et **refuse** une
  base dont les dates ont été écrites en heure locale, en nommant le décalage (`not written in UTC …
  UTC+02:00`) : converties telles quelles, chaque échéance et chaque première observation seraient décalées
  d'autant. Cette version ne convertit pas une telle base.
- **Une base vide pour Vectispire 2**, MySQL (8.4 LTS ou 9.x) ou PostgreSQL (17 ou plus). Elle peut être
  sur l'autre moteur que la base Java : MySQL → PostgreSQL et l'inverse sont tous deux convertis. Créez-la
  avec les deux comptes que décrit [Comptes de base de données et leurs privilèges](#comptes-de-base-de-données-et-leurs-privilèges) : le
  propriétaire du schéma y convertit, le compte de l'application y fait tourner Vectispire 2.

## 2. Arrêter Java, puis sauvegarder

1. **Arrêtez le ou les agents Java, puis le plan de contrôle Java.** Rien ne doit écrire dans la base Java
   pendant qu'elle est copiée : à la fin, la conversion compare le nombre de lignes de chaque table à celui de
   la source et échoue si une ligne est apparue entre-temps.
2. **Sauvegardez** la base, le miroir d'audit et — séparément — la clé, comme le décrit
   [`BACKUP_AND_RESTORE.fr.md`](BACKUP_AND_RESTORE.fr.md). Cette sauvegarde est votre chemin de retour.

Une fois Vectispire 2 en service, ses propres sauvegardes — sa base, `ENCRYPTION_KEY` et les clés précédentes gardées à
part, le miroir d'audit, ce qui vit dans Vault — et leur restauration sont décrites dans
[`BACKUP_AND_RESTORE_RUST.fr.md`](BACKUP_AND_RESTORE_RUST.fr.md), exercées à chaque push par
`vectispire-rust/scripts/restore-drill.sh`.

## 3. Convertir

```bash
export ENCRYPTION_KEY=…                       # celle du plan de contrôle Java
export VECTISPIRE_MIGRATE_FROM_USER=vectispire_reader VECTISPIRE_MIGRATE_FROM_PASSWORD_FILE=/run/secrets/java_db
export VECTISPIRE_MIGRATE_TO_USER=vectispire_owner   VECTISPIRE_MIGRATE_TO_PASSWORD_FILE=/run/secrets/rust_db
vectispire migrate --from jdbc:mysql://db:3306/vectispire --to jdbc:postgresql://pg:5432/vectispire2
```

- `--from` et `--to` acceptent la forme Java `jdbc:mysql://…` / `jdbc:postgresql://…` ou une URL
  `mysql://hôte/base` / `postgres://hôte/base` — **sans utilisateur ni mot de passe**, lus uniquement dans
  `VECTISPIRE_MIGRATE_FROM_USER` / `_PASSWORD` (ou `_PASSWORD_FILE`) et `VECTISPIRE_MIGRATE_TO_…`. Une URL qui
  en porte est refusée : une ligne de commande est visible dans toute liste de processus. Le journal
  n'affiche jamais de mot de passe.
- TLS est une option de chaque URL — `sslMode=VERIFY_IDENTITY` ou `useSSL`/`requireSSL` sur MySQL,
  `sslmode=verify-full` et `sslrootcert=/chemin/ca.pem` sur PostgreSQL, ou `ssl-mode` / `ssl-ca` de sqlx. Sans
  option, une base qui n'est ni sur cette machine ni jointe par un nom à un seul label (conteneur) **exige
  TLS** ; ajoutez `sslMode=DISABLED` (MySQL) ou `sslmode=disable` (PostgreSQL) pour s'en passer délibérément.
  Toute autre option de l'URL est refusée, nommée : rien n'y est ignoré en silence.
- L'utilisateur de la source n'a besoin que de lire : `SELECT` sur MySQL ; `SELECT` et `REFERENCES` sur
  PostgreSQL, qui ne montre les clés d'une table qu'à un compte qui y détient plus que `SELECT`
  ([les instructions](#comptes-de-base-de-données-et-leurs-privilèges)). L'utilisateur de la cible est le propriétaire du schéma.

Le journal va sur la sortie standard, une ligne par étape, chaque table avec son nombre de lignes (voir
l'exemple de la version anglaise, [`SWITCH_TO_RUST.md`](../en/SWITCH_TO_RUST.md)).

**Ce qu'elle vérifie avant de déclarer la cible convertie :**

- chaque table, relue, donne l'empreinte des lignes telles qu'elles ont été écrites — rien de perdu, rien
  d'altéré en chemin ;
- la source, lue une seconde fois une fois toutes les tables copiées, donne cette même empreinte — aucune
  ligne n'a été ajoutée, supprimée **ni modifiée** pendant la copie. En cas d'échec (`the source's rows
  changed while they were being copied`), un plan de contrôle Java écrit encore : arrêtez tous ses
  réplicas, supprimez la cible et relancez. Lire la source deux fois double à peu près la durée de la
  copie ;
- la chaîne d'audit se vérifie sur la cible avec le même verdict que sur la source ;
- les valeurs scellées (clés SSH, jetons Git, seconds facteurs, secrets des trackers et des webhooks, clé de
  signature) s'ouvrent avec les clés configurées comme sur la source ;
- l'historique du schéma est celui qu'un démarrage de Vectispire 2 accepte.

**Une source dont la chaîne d'audit est rompue est refusée** avant toute écriture, la première entrée
rompue étant nommée. Cherchez pourquoi — `GET /api/v1/audit/verify` sur le plan de contrôle Java dit la même
chose — car après la bascule une rupture faite en chemin ne se distinguerait plus de celle-ci. Si c'est
l'histoire connue de l'installation (une ligne réécrite ou supprimée il y a des années), relancez la
commande avec `--accept-broken-audit-chain` : le journal est reporté tel quel, et Vectispire 2 signale la
même rupture. L'option ne lève pas le refus des dates écrites en heure locale.

**Une source qui porte des valeurs scellées qu'aucune clé configurée n'ouvre est refusée** avant toute
écriture, les magasins étant nommés avec leur nombre — `ENCRYPTION_KEY` n'est pas définie là où la commande
tourne, ou n'est pas celle du plan de contrôle Java. Sans la bonne clé, la conversion compterait chaque
valeur illisible des deux côtés et ne prouverait rien. Donnez la clé du plan de contrôle Java (et
`VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS`) ; si une clé a été perdue il y a longtemps et que ces valeurs sont
déjà mortes, `--accept-unreadable-sealed-values` les reporte telles quelles.

**Politiques de barrière.** Vectispire 2 admet une seule politique active par portée et une seule politique
par numéro de version ; le schéma Java n'imposait ni l'un ni l'autre, et deux enregistrements simultanés
pouvaient en laisser deux. Quand une portée a plusieurs politiques actives, la conversion garde la plus
récente — celle que Java appliquait —, désactive les autres et nomme chacune dans son journal (`gate
policies: active alongside a later one…`) ; aucune n'est supprimée. Quand deux politiques d'une portée
partagent un numéro de version, la conversion est refusée avant toute écriture, les deux étant nommées : un
verdict désigne sa politique par ce numéro, donnez donc un numéro libre à la politique remplacée dans la
base Java et relancez.

**Code de sortie** : `0` convertie ; `2` refusée, rien n'a été écrit (une source qui n'est pas une base Java,
une version Java plus récente, une migration Flyway en échec, une cible non vide, une chaîne d'audit qui ne
se vérifie pas, des valeurs scellées qu'aucune clé n'ouvre, deux politiques de barrière de même version, une erreur
d'usage) ; `1`
échec après le début de l'écriture. Dans ce dernier cas la cible est **marquée inachevée** : Vectispire 2
refuse d'y démarrer. Supprimez-la, recréez-la vide, corrigez la cause que nomme le journal et relancez la
commande.

**Entre moteurs**, deux différences propres aux moteurs peuvent arrêter une conversion : PostgreSQL compare
les noms exactement et MySQL selon sa collation, si bien que deux comptes `Alice` et `alice` sur PostgreSQL
ne peuvent coexister sur MySQL (la conversion échoue sur cette clé unique en nommant la table) ; et quelques
colonnes du schéma MySQL de Java ne gardent que des secondes entières, si bien que les fractions de seconde
de PostgreSQL y sont abandonnées.

**De MySQL vers PostgreSQL, les lignes sont les mêmes et leur comparaison ne l'est pas.** MySQL comparait
chaque nom sans tenir compte de la casse ; PostgreSQL compare exactement. Après la bascule, une personne ne
se connecte que sous le nom de son compte tel qu'il est écrit — `alice` n'ouvre plus `Alice` — et un nom
enregistré à côté d'une décision dans une autre casse que celle de son compte n'est plus compté comme ce
compte (indépendance d'un approbateur, « mes décisions »). La conversion ne change ni l'un ni l'autre :
elle nomme, dans son journal, les comptes dont le nom contient une majuscule et chaque nom enregistré qui
correspondait à son compte sur MySQL et n'y correspondra plus sur PostgreSQL (`engines: …`). Prévenez ces
personnes avant la bascule, ou renommez d'abord les comptes en minuscules sur l'installation Java. Rester
sur MySQL ne change rien.

## 4. Démarrer Vectispire 2

Faites pointer Vectispire 2 vers la base convertie (`VECTISPIRE_DB_URL`, `VECTISPIRE_DB_USER`,
`VECTISPIRE_DB_PASSWORD`) avec le **compte de l'application**, pas le propriétaire du schéma
([ci-dessous](#comptes-de-base-de-données-et-leurs-privilèges)), et la **même** `ENCRYPTION_KEY`. Laissez `VECTISPIRE_AUDIT_MIRROR` pointer vers le
même fichier miroir : les entrées de la chaîne et leurs empreintes ont été copiées inchangées. Chacun se
connecte avec le même mot de passe ; les clés d'API continuent de fonctionner ; les sessions ouvertes au
moment de la bascule restent valides jusqu'à leur expiration — sauf celles d'un rôle autre que User :
Vectispire 2 exige qu'une telle session ait prouvé un second facteur (ASVS V6.3.3), ce
qu'aucune session Java n'a consigné ; chacun de ces comptes se reconnecte donc une fois — avec son code,
ou, sans facteur encore, directement vers son enrôlement.

Démarré par erreur sur la base Java, Vectispire 2 la refuse et nomme la commande ci-dessus.

Une fois en marche, [`RUNBOOK_RUST.fr.md`](RUNBOOK_RUST.fr.md) est le runbook d'exploitation : démarrage et arrêt, la sonde de santé, ce que
veulent dire un `503` et le délestage, et une fiche par panne connue (Vault, ClamAV, la base, l'erreur 1615 de MySQL, un disque plein, un agent qui ne réclame rien).

**Les images.** Vectispire 2 a sa propre image pour le plan de contrôle, interface comprise, et une pour l'agent,
construites depuis la racine du dépôt :

```bash
docker build -f vectispire-rust/Dockerfile -t vectispire:2 .
docker build -f vectispire-rust/Dockerfile.agent -t vectispire-agent:2 .
```

Toutes deux tournent en 1000:1000, comme les images Java, et contiennent `git` et `ssh` : Vectispire 2 clone avec
eux, là où Java utilisait JGit. La sonde de santé du plan de contrôle est le binaire lui-même
(`vectispire probe`).

Publiées, elles gardent les noms `vectispire` et `vectispire-agent`, étiquetées par leur version (`2.0.0`) et par
leur ligne (`2.0`, `2`), chacune déplacée seulement vers la plus haute release de sa ligne. **`latest` reste sur
Vectispire 1** : une installation qui la suit ne bascule pas sans l'avoir décidé. Après la conversion, remplacez
`latest` par `2`, ou mieux par le digest de la release.

**Avec la composition livrée**, `docker-compose.yml` déploie directement les images Rust 2
(`ghcr.io/asmolabs/vectispire:2.0.0-rc.1`, `ghcr.io/asmolabs/vectispire-agent:2.0.0-rc.1`) en gardant les secrets en
fichiers, les proxys de socket, les répertoires de travail et le lien TLS de l'agent. Le même `.env` sert :

```bash
docker compose up -d
```

**Avec le chart Helm**, installez le chart `2.0.0` (`deploy/helm/vectispire/`), qui ne déploie que les images de
Vectispire 2, par les digests que nomment les notes de version. Ses fichiers PEM remplacent les fichiers PKCS12
`database.trustStore` et `agents.trustStore` du chart 1.0, qu'il ne connaît plus : `database.caCert` et
`agents.caBundle`. Il demande les deux comptes de base ci-dessous : `database.user` celui de l'application,
`database.owner` celui du propriétaire du schéma, sous lequel un conteneur d'initialisation lance `vectispire
upgrade-schema` avant chaque démarrage. Pour mettre à niveau une release du chart 1.0 : `helm upgrade
--reset-then-reuse-values`, car `--reuse-values` reporte les clés Java que son schéma refuse. Les sondes ont les
mêmes chemins.

**Vérifier une release.** Chaque release `v2.*` publie les deux images sur `ghcr.io`, signées par leur digest,
avec un SBOM CycloneDX et la provenance du build attestés ; les binaires Linux et les SBOM sont joints à la release,
chacun avec son bundle Sigstore. Tout est signé par une seule identité, le workflow de release à ce tag — vérifiez-la
avant de rien exécuter :

```bash
cosign verify ghcr.io/<owner>/vectispire@sha256:<digest> \
  --certificate-identity https://github.com/<owner>/<repo>/.github/workflows/release-rust.yml@refs/tags/v2.0.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
cosign verify-blob --bundle vectispire-agent-2.0.0-linux-x86_64.cosign.bundle \
  --certificate-identity https://github.com/<owner>/<repo>/.github/workflows/release-rust.yml@refs/tags/v2.0.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com vectispire-agent-2.0.0-linux-x86_64
gh attestation verify oci://ghcr.io/<owner>/vectispire@sha256:<digest> --repo <owner>/<repo> \
  --signer-workflow <owner>/<repo>/.github/workflows/release-rust.yml --source-ref refs/tags/v2.0.0
```

L'identité nomme `release-rust.yml`, pas le `release.yml` de Java : une signature 1.x vérifiée avec elle échoue,
et l'inverse aussi.

**Dépôts clonés en `git://`.** Vectispire 2 refuse `git://` sauf vers la machine elle-même (`localhost`,
`127.0.0.0/8`, `[::1]`) : ce transport n'est ni authentifié ni chiffré, et n'importe qui sur le chemin
pourrait fournir un autre arbre à l'analyse (ASVS V12.3.1). La conversion copie ces dépôts inchangés et
nomme chacun dans son journal (`repositories cloned over git://…`) ; leurs analyses échouent tant que
l'URL n'est pas remplacée par l'adresse `https://` ou `ssh://` de la forge.

**Contacts de checklist.** Java liait un profil de checklist à un compte par projet ; Vectispire 2 le lie
par projet *et par modèle*, puisqu'un projet peut désormais remplir plusieurs checklists côte à côte. La
conversion place chaque lien sur le modèle de la dernière révision du projet — là où Java le lisait — si
bien que les profils restent liés et que leurs rappels continuent. Un lien dont le projet n'a plus aucune
checklist est conservé mais n'apparaît nulle part, et le journal le nomme (`checklist contacts kept but
shown nowhere…`) : reliez le profil une fois que le projet ouvre une checklist.

**Réglages que Vectispire 2 lit autrement.** Chacun arrête le démarrage par une phrase qui nomme le réglage,
si bien qu'aucun n'est découvert plus tard en production :

- **Les options de l'URL de base.** Seules les options TLS sont appliquées — `sslMode`, `useSSL`,
  `requireSSL`, `verifyServerCertificate`, `allowPublicKeyRetrieval` de Connector/J ; `sslmode`, `ssl`,
  `sslrootcert` de pgjdbc — et toute autre est refusée. Un magasin de clés Java (`trustCertificateKeyStoreUrl`,
  le `truststore.p12` du chart Helm) n'est pas lu : donnez l'AC du serveur en fichier PEM dans
  `VECTISPIRE_DB_SSL_ROOT_CERT`. TLS peut aussi se dire à côté de l'URL avec `VECTISPIRE_DB_SSL_MODE`
  (`disabled`, `preferred`, `required`, `verify-ca`, `verify-identity`) ; les deux doivent concorder. **Quand
  rien n'est dit, une base qui n'est ni locale ni un nom à un seul label (conteneur) exige TLS** : réglez
  `VECTISPIRE_DB_SSL_MODE=disabled` si la vôtre ne l'offre pas.
- **L'authentification unique exige `VECTISPIRE_PUBLIC_URL`** (`https://…` ; `http://` en clair seulement sur
  `localhost`). L'URI de retour est construite dessus — `<URL publique>/login/oauth2/code/oidc`, que le
  royaume doit lister — et ses cookies sont `Secure`. Java suivait l'en-tête `Host` de la requête, en HTTP clair.
- **Une première connexion lie un compte par une adresse e-mail vérifiée seulement** — le compte dont le
  nom d'utilisateur est cette adresse. Lier par `preferred_username`, la règle de Java, demande
  `VECTISPIRE_OIDC_REALM_CONTROLS_USERNAMES=true` : ne le réglez que si seuls les administrateurs du royaume
  fixent les noms (ni inscription libre, ni utilisateur qui modifie le sien). Les comptes déjà liés à leur
  sujet ne sont pas concernés.
- **`ENCRYPTION_KEY` est obligatoire pour servir.** Absente, vide, ou désignée par un `ENCRYPTION_KEY_FILE`
  illisible, le démarrage s'arrête (en générer une avec `openssl rand -base64 32`) ; Java démarrait et refusait
  ensuite chaque secret. Le seul démarrage sans elle est sous Vault Transit
  (`VECTISPIRE_ENCRYPTION_KMS_TYPE=vault`), qui scelle à sa place. **Seule `ENCRYPTION_KEY` scelle** :
  `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS` ouvrent ce qu'elles ont scellé, rien de plus, et ne suffisent donc pas
  non plus à démarrer. `vectispire migrate`, `upgrade-schema`, `reset-second-factor` et `probe` n'y sont pas
  tenus.
- **`VECTISPIRE_DB_URL` est obligatoire.** Java se rabattait sur `jdbc:mysql://localhost:3306/vectispire` ;
  Vectispire 2 arrête le démarrage, de même que `upgrade-schema` et `reset-second-factor`.
- **Le pool est `VECTISPIRE_DB_POOL_SIZE`** — seize connexions sauf indication contraire, de 1 à 1 000 ; le
  `maximum-pool-size` de Hikari n'est pas lu. Chaque instance en ouvre aussi deux à son démarrage pour les
  migrations : gardez instances × (pool + 2) sous le `max_connections` du serveur.
- **Liez les jetons HTTPS à leur hôte, une fois** : après la conversion, vérifiez l'hôte de chaque jeton sur
  l'écran des jetons, puis lancez `vectispire reseal-secrets --bind-git-token-hosts`. Vectispire 2 scelle un
  jeton pour sa ligne et son hôte ; Java le scellait pour sa seule ligne, et un tel jeton n'est pas utilisé tant
  qu'il n'est pas lié — le démarrage dit combien attendent, et un scan qui en a besoin échoue en disant que le
  jeton ne peut pas être déchiffré
  ([décision 0022](../architecture/fr/decisions/0022-https-clone-tokens-are-bound-to-a-host.md), amendée).
- **Une rotation se termine par `vectispire reseal-secrets`**, qui rescelle toutes les valeurs sous la nouvelle
  clé ; la procédure, et le renouvellement du jeton Vault, sont dans
  [`KEY_ROTATION_RUST.fr.md`](KEY_ROTATION_RUST.fr.md).
- **Pas de magasin de confiance de la JVM.** `-Djavax.net.ssl.trustStore` (dans `JAVA_TOOL_OPTIONS` ou
  `JDK_JAVA_OPTIONS`), une AC importée dans le `cacerts` de la JVM et les valeurs `trustStore` du chart Helm
  ne sont pas lus. Voir ci-dessous.

**Supervision.** `/actuator/prometheus` garde son chemin et son jeton — `VECTISPIRE_METRICS_SCRAPE_TOKEN`, ou le
fichier que nomme `VECTISPIRE_METRICS_SCRAPE_TOKEN_FILE` (il l'emporte sur la variable ; illisible ou vide, il arrête
le démarrage), ou le `secrets.metricsScrapeToken` du chart Helm — et refuse toujours un jeton de moins de
32 caractères. Trois choses changent :

- **Le jeton est la seule entrée.** La session d'un administrateur n'ouvre plus la page, et sans jeton personne ne
  la lit : une session est l'accréditation d'une personne devant l'interface, pas celle d'un système de supervision.
- **Le jeton est lu au démarrage**, pas à chaque collecte : redémarrez après l'avoir changé.
- **Les séries.** Gardées sous les noms de Java, mesurées de même : `vectispire_scans_queued` et
  `vectispire_scans_running` (sans le label `kind` : sommez celles de Java dessus pour comparer),
  `vectispire_agents_enabled`, `vectispire_agents_online`. Elles sont comptées à la collecte, en 2 secondes au plus ;
  quand la base ne répond pas à temps elles sont **absentes**, et `vectispire_database_counts_up` vaut 0 — jamais un
  zéro qui se lirait comme une file vide. Nouvelles : `vectispire_agents_known`, `vectispire_http_requests_total` et
  `vectispire_http_request_duration_seconds` (par gabarit de route, méthode et statut — jamais le chemin brut),
  `vectispire_http_requests_in_flight` et `vectispire_http_max_in_flight`, `vectispire_db_pool_open_connections`,
  `_idle_connections` et `_max_connections`, `vectispire_build_info`. Disparues : les mesures de la JVM, de Hikari
  et de Spring (`jvm_*`, `hikaricp_*`, `http_server_requests_seconds`), les compteurs d'issue des scans, les âges
  (`vectispire_scans_queued_oldest_age_seconds`, `vectispire_agents_last_seen_age_seconds`), l'outbox et
  `vectispire_metrics_snapshot_age_seconds`. Réécrivez les alertes qui les lisaient.

Le chart Helm peut désormais rendre le `ServiceMonitor` pour vous : `metrics.serviceMonitor.enabled`.

### Autorités de certification

Le plan de contrôle Java faisait confiance au `cacerts` de sa JVM, ou au magasin que
`-Djavax.net.ssl.trustStore` nommait à sa place, pour toutes les connexions à la fois. Vectispire 2 vérifie
chaque pair TLS contre les racines publiques qu'il embarque (webpki) — jamais le magasin de l'image ni celui
de l'hôte — et une destination derrière une AC privée reçoit cette AC en PEM, de confiance **à la place** des
racines publiques pour cette seule destination. Son nom reste vérifié ; un fichier qui contient un
certificat feuille, une AC expirée ou qui ne se lit pas arrête le démarrage en nommant la variable.

| Destination | Java | Vectispire 2 |
|---|---|---|
| La base | `trustCertificateKeyStoreUrl` de Connector/J (un fichier PKCS12), `sslrootcert` de pgjdbc | `VECTISPIRE_DB_SSL_ROOT_CERT`, un fichier PEM (ou `sslrootcert` / `ssl-ca` dans l'URL) ; une option de magasin de clés dans l'URL arrête le démarrage |
| Le relais de messagerie | le magasin de la JVM | `VECTISPIRE_MAIL_CA` — le PEM lui-même —, `VECTISPIRE_MAIL_CA_FILE` ou `/run/secrets/VECTISPIRE_MAIL_CA` |
| Le fournisseur OIDC | le magasin de la JVM | `VECTISPIRE_OIDC_CA`, des trois mêmes façons |
| Un tracker, une forge, un collecteur SIEM | l'AC collée dans l'interface, ou le magasin de la JVM | l'AC collée dans l'interface — reprise par la conversion, rien à faire |
| Le lien de l'agent au plan de contrôle | le magasin de la JVM de l'agent (`agents.trustStore` du chart) | `VECTISPIRE_TLS_CA_BUNDLE` sur l'agent, un fichier PEM (étape 5) |

**Avant la bascule, relevez ce que l'installation Java ne joignait que grâce à sa JVM** : une AC importée
dans `cacerts` ou un `-Djavax.net.ssl.trustStore` couvrait le relais de messagerie, le fournisseur OIDC et
tout tracker, forge ou collecteur sans AC collée pour lui. Chacun demande son AC réglée comme ci-dessus, sans
quoi son premier appel depuis Vectispire 2 échoue sur le certificat.

## 5. Remplacer l'agent Java par l'agent Rust

Vectispire 2 ne sert pas l'agent Java. Démarrez l'agent Rust (`vectispire-agent`) avec les réglages de
l'agent Java : il lit les mêmes variables (`VECTISPIRE_URL` ou `VECTISPIRE_AGENT_URL`,
`VECTISPIRE_AGENT_TOKEN`, `VECTISPIRE_AGENT_SIGNING_KEY`, `VECTISPIRE_AGENT_WAIT`…). L'enregistrement de
l'agent, sa clé d'API et sa clé de signature épinglée ont été repris par la conversion : le même jeton et la
même clé sont acceptés.

**Un plan de contrôle derrière une AC privée** : l'agent Java prenait un magasin PKCS12 par
`-Djavax.net.ssl.trustStore` ; l'agent Rust lit `VECTISPIRE_TLS_CA_BUNDLE`, le chemin d'un fichier PEM
d'AC, de confiance pour son seul lien au plan de contrôle, à la place des racines publiques. Un certificat
feuille, une AC expirée ou un `VECTISPIRE_AGENT_URL` en HTTP clair à côté arrête le démarrage. Les clonages
qu'il lance sont ceux de `git`, qui lit `SSL_CERT_FILE` et `SSL_CERT_DIR` pour une forge derrière une AC
privée.

**Mettre Vectispire 2 à jour ensuite : le plan de contrôle d'abord, puis les agents.** Un plan de contrôle 2.Y
sert les agents de la 2.Y et de la 2.(Y-1) : les agents peuvent suivre à leur rythme dans une mineure. Un agent
hors de cette plage est refusé à son hello, et à sa réclamation suivante s'il tournait pendant la mise à jour,
par un 409 qui dit quel côté mettre à jour : « Update the agent. » pour un agent trop ancien, « Upgrade the
control plane first, then its agents. » pour un agent plus récent que son plan de contrôle. L'agent refusé
s'arrête au lieu de réessayer.

## 6. Revenir en arrière

Arrêtez Vectispire 2 et son agent, restaurez la sauvegarde de l'étape 2 (la base Java, son miroir), puis
redémarrez le plan de contrôle Java et son agent. Ce qui a été fait dans Vectispire 2 depuis la bascule n'est
pas repris.

## Données personnelles après la bascule

La conversion reporte telles quelles les données personnelles de la base Java — comptes, journal d'audit,
attributions. Dès le premier démarrage, Vectispire 2 applique les durées de conservation et l'effacement
décrits dans [`PERSONAL_DATA.fr.md`](PERSONAL_DATA.fr.md) : supprimer un compte efface désormais la personne
du journal d'audit et des attributions, en une transaction, en gardant la chaîne d'audit vérifiable ; les
demandes de compte décidées partent après la fenêtre de preuve. Les comptes supprimés sous Java avant la
bascule ont laissé leurs noms derrière eux : ils ne sont pas effacés rétroactivement. Mettez votre registre
des traitements à jour avec ce document.

## Comptes de base de données et leurs privilèges

Vectispire 2 utilise deux comptes sur sa base, et la conversion un troisième sur celle de Java. Aucun n'a
besoin d'un privilège sur le serveur entier — ni `SUPER`, `PROCESS`, `FILE` ou `CREATE USER` sur MySQL, ni
superutilisateur, `CREATEDB` ou `CREATEROLE` sur PostgreSQL — et aucun ne crée de base : Vectispire ne crée
de bases que dans ses suites de tests.

| Compte | Sert à | Autorisé à |
|---|---|---|
| le propriétaire du schéma (`vectispire_owner` ci-dessous) | `vectispire migrate --to`, et `vectispire upgrade-schema` à chaque mise à jour | lire et écrire des lignes, et modifier le schéma |
| celui de l'application (`vectispire_app`) | tout autre démarrage, et Vectispire 2 en fonctionnement | lire et écrire des lignes — rien sur le schéma |
| le lecteur de la conversion (`vectispire_reader`) | `vectispire migrate --from` | lire la base Java |

**Pourquoi le compte de l'application n'a besoin de rien de plus.** En fonctionnement, Vectispire 2 envoie des
`select` (certains `for update`), des `insert`, des `update` et des `delete`, prend des verrous nommés qui ne
demandent aucun privilège (`get_lock` sur MySQL, `pg_advisory_lock` sur PostgreSQL) et, sur PostgreSQL,
`lock table t_user` quand il crée le premier compte, ce que `update` sur la table permet. Chaque `create` et
chaque `alter` appartient à une migration. À chaque démarrage, il lit l'historique de son schéma et applique
les migrations qui manquent à la base : sur une base déjà à jour c'est une lecture, et le compte de
l'application la démarre.

```sql
-- MySQL : les droits sur le schéma couvrent les tables que créeront les migrations suivantes.
create database vectispire2 character set utf8mb4 collate utf8mb4_0900_ai_ci;
create user 'vectispire_owner'@'%' identified by '…';
grant select, insert, update, delete, create, alter, index, references, drop
  on vectispire2.* to 'vectispire_owner'@'%';
create user 'vectispire_app'@'%' identified by '…';
grant select, insert, update, delete on vectispire2.* to 'vectispire_app'@'%';

-- PostgreSQL (17 ou plus) : le propriétaire possède la base, donc son schéma `public`.
create role vectispire_owner login password '…';
create role vectispire_app login password '…';
create database vectispire2 owner vectispire_owner;
\c vectispire2
revoke all on database vectispire2 from public;
revoke create on schema public from public;
grant connect on database vectispire2 to vectispire_app;
grant usage on schema public to vectispire_app;
-- ce que le propriétaire créera désormais, l'application pourra s'en servir :
alter default privileges for role vectispire_owner in schema public
  grant select, insert, update, delete on tables to vectispire_app;
alter default privileges for role vectispire_owner in schema public
  grant usage on sequences to vectispire_app;
-- et, sur une base dont les tables existent déjà (convertie avant ces lignes) :
grant select, insert, update, delete on all tables in schema public to vectispire_app;
grant usage on all sequences in schema public to vectispire_app;
```

- **La liste du propriétaire est celle des migrations.** Celles d'aujourd'hui demandent `create`, `alter`,
  `index` (un `create index`) et `references` (une clé étrangère) sur MySQL — sans l'un d'eux, le démarrage
  est refusé et nomme le privilège. `drop` n'est encore utilisé par aucune migration ; il figure dans la liste
  pour qu'une version qui supprime une table ne s'arrête pas là. Sur PostgreSQL, le propriétaire de la base
  possède son schéma et n'a besoin de rien d'autre.
- **Les séquences de l'application** (PostgreSQL) : `usage` permet à une insertion de tirer l'identifiant
  suivant (celui de `t_issue_ticket`, une séquence à part) ; sans lui, lier un problème à un ticket est
  refusé.
- **Le lecteur de la conversion** : `select` sur la base Java avec MySQL. Avec PostgreSQL, `select` **et**
  `references` sur ses tables : PostgreSQL ne montre les clés d'une table dans `information_schema` qu'à un
  compte qui y détient un autre privilège que `select`, et la conversion y lit la clé primaire de chaque
  table. `references` permet au compte de déclarer une clé étrangère vers ces tables depuis une table à lui,
  qu'il ne peut pas créer là où `create` lui a été retiré ; il ne modifie aucune ligne.

  ```sql
  -- MySQL
  create user 'vectispire_reader'@'%' identified by '…';
  grant select on vectispire.* to 'vectispire_reader'@'%';
  -- PostgreSQL, connecté à la base Java
  create role vectispire_reader login password '…';
  grant connect on database vectispire to vectispire_reader;
  grant usage on schema public to vectispire_reader;
  grant select, references on all tables in schema public to vectispire_reader;
  ```

  Une base Java antérieure à V106 y est amenée par les propres migrations de Java après la copie, sur la
  cible : sur MySQL, depuis une base antérieure à V65, le propriétaire a alors aussi besoin de
  `create routine` et `alter routine` (V65 supprime les clés étrangères en double avec une procédure qu'elle
  retire ensuite). Ce chemin n'a pas été exercé avec ces droits ; amener d'abord Java à sa version 1.0 finale
  l'évite.

**Mettre à jour.** Arrêtez toutes les instances, lancez la commande de la nouvelle version

```bash
VECTISPIRE_DB_URL=jdbc:mysql://db:3306/vectispire2 \
VECTISPIRE_DB_USER=vectispire_owner VECTISPIRE_DB_PASSWORD_FILE=/run/secrets/owner_db \
vectispire upgrade-schema
```

avec les identifiants du propriétaire, puis démarrez les instances avec le compte de l'application.
`upgrade-schema` applique les migrations qui manquent à la base — la même étape, sous le même verrou, qu'un
démarrage —, affiche la version atteinte (`schema up to date at version 5: applied [5]`, ou
`nothing to apply`) et se termine : **le compte du propriétaire ne sert jamais une requête.** Elle ne lit que
`VECTISPIRE_DB_URL`, `VECTISPIRE_DB_USER`, `VECTISPIRE_DB_PASSWORD` (ou `_FILE`, ou
`/run/secrets/VECTISPIRE_DB_PASSWORD`) et les réglages TLS de la base : aucune `ENCRYPTION_KEY` n'est remise
à la tâche qui détient les droits sur le schéma. Code de sortie : `0` le schéma à jour ; `1` la connexion ou
une migration a échoué (une base Java est refusée ici, en nommant `vectispire migrate`) ; `2` refus avant
toute connexion — un argument, ou un réglage de la base. Le nom ne commence pas par `migrate` à dessein :
`migrate` convertit une base Java en une nouvelle, une fois ; `upgrade-schema` amène la base de Vectispire 2
à sa version, à chaque mise à jour. Le chart Helm le lance en conteneur d'initialisation sous `database.owner`, une
fois le pod précédent arrêté ([le README du chart](../../deploy/helm/vectispire/README.md#the-database)).

Démarrée par erreur avec le compte de l'application sur une base en retard d'une version, une nouvelle
version s'arrête à la première instruction que ce compte ne peut pas exécuter, sans rien écrire :
`upgrade-schema` sous le propriétaire applique ensuite la migration.

Ces droits ont été exercés sur MySQL 9.4 et PostgreSQL 17.6 : une installation neuve migrée par le
propriétaire, le compte de l'application qui y démarre — premier compte créé, connexion, changement de mot de
passe, une solution, une clé d'intégration émise et utilisée, la chaîne d'audit vérifiée, les écritures des
flux de menaces de la tâche de maintenance — et refusé au démarrage sur une base vide ; `vectispire migrate`
depuis chaque moteur avec le lecteur vers une cible appartenant au propriétaire, et le compte de
l'application qui démarre sur le résultat.

## Pour les développeurs : prendre en charge une version Java plus récente

La conversion connaît exactement les versions dont l'arbre porte les fichiers Flyway
(une copie figée dans `vectispire-rust/crates/vectispire-storage/java-flyway/`, embarquée à la compilation —
l'ancien arbre source Java a été retiré de cette branche) et la ligne de base générée à partir de la plus récente. Pour prendre en
charge une migration Java ajoutée plus tard : copiez son fichier octet pour octet dans ce répertoire, ajoutez
sa somme de contrôle Flyway à `java-flyway/CHECKSUMS`, régénérez la ligne de base (`VECTISPIRE_WRITE_BASELINE=1` sur `the_baseline_is_the_schema_java_builds` —
MySQL sur 9.4, PostgreSQL sur 19), relevez `BASELINE_JAVA_VERSION` et passez les suites de migration sur
chaque moteur. Voir `vectispire-rust/ARCHITECTURE.md`, « The switch ».
