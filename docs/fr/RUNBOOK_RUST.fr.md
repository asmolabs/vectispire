# Exploiter Vectispire 2 (Rust) : runbook

Pour qui est d'astreinte sur une installation de Vectispire 2. Cette page dit comment le démarrer et l'arrêter, quelles
variables il lui faut, ce que juge chaque sonde, ce que veut dire un `503` et — une fiche chacune — que faire pour les
pannes déjà rencontrées : Vault, ClamAV, la base, l'erreur 1615 de MySQL, un disque plein, un agent qui ne réclame rien.
Pour convertir une installation Java, voir [`SWITCH_TO_RUST.fr.md`](SWITCH_TO_RUST.fr.md) ; pour les sauvegardes et la
clé de chiffrement, [`BACKUP_AND_RESTORE.fr.md`](BACKUP_AND_RESTORE.fr.md) et [`KEY_ROTATION.fr.md`](KEY_ROTATION.fr.md).

**Comment cette page a été écrite.** Chaque affirmation a été lue dans le code ou la configuration, et le fichier est
nommé à côté (chemins depuis la racine du dépôt). Ce qui n'a pas été trouvé est dit comme tel, et les endroits où la
documentation et le code se contredisent sont réunis dans
[Écarts connus](#écarts-connus-entre-la-documentation-et-le-code) : **quand ils se contredisent, le code a raison.**
Rien n'a été exécuté pour écrire cette page — ni compilation, ni conteneur.

Les journaux sont en JSON, un objet par ligne, sur la sortie standard (`tracing_subscriber … .json()`,
`vectispire-rust/crates/vectispire-server/src/main.rs`). Le niveau se lit dans `RUST_LOG` (`info` par défaut).
Le `request_id` d'une requête est l'en-tête `x-request-id` de sa réponse (`crates/vectispire-server/src/pipeline.rs`) :
demandez-le à la personne qui a rencontré une erreur et filtrez le journal dessus.

## 1. Démarrer et arrêter

### Ce qui démarre, dans l'ordre

`main.rs` fait ceci, et la première étape qui échoue termine le processus en imprimant l'erreur :

1. **La configuration** (`Config::from_env`) : une variable refusée arrête le démarrage par une phrase qui la nomme
   (`the configuration stops the start`).
2. **Les clés de chiffrement** : sans `ENCRYPTION_KEY` le démarrage **ne s'arrête pas** — il avertit
   (`ENCRYPTION_KEY is not set: no secret can be stored or read`) et toute fonction qui scelle un secret échoue ensuite.
   En production, traitez cet avertissement comme une erreur.
3. **Les migrations**, sur une connexion à part sans délai de requête ; une migration modifiée, échouée ou hors
   ordre, une base qui n'est pas celle de Vectispire ou une conversion laissée inachevée arrête le démarrage
   (`crates/vectispire-storage/src/migrate.rs`). Le journal dit `schema up to date` avec le nombre appliqué.
4. **La garde des clés** (Vault, s'il est configuré) : vérifiée au démarrage, voir [Vault](#41-vault-injoignable-ou-jeton-refusé).
5. **L'antivirus** (ClamAV, s'il est configuré) : vérifié au démarrage, voir [ClamAV](#42-clamav-absent-ou-signatures-périmées).
6. Le miroir d'audit, le premier administrateur, la clé de signature, l'écoute, les tâches de fond
   (`background jobs started`, puis `listening`).

`starting` est journalisé avec la configuration au niveau `info` — les secrets sont des types expurgés (`Secret`), pas du texte.

### Variables dont un démarrage a besoin

| Variable | Sans elle | Source |
|---|---|---|
| `VECTISPIRE_DB_URL` | **Retombe sur `jdbc:mysql://localhost:3306/vectispire`** — son absence n'arrête jamais le démarrage, donc une variable oubliée se voit comme une erreur de connexion | `crates/vectispire-server/src/config.rs` (`configured_database`) |
| `VECTISPIRE_DB_USER` | vaut `vectispire` | `config.rs` (`database_url`) |
| `VECTISPIRE_DB_PASSWORD` | vide | `config.rs` (`database_url`) |
| `ENCRYPTION_KEY` | le démarrage continue, avertit, **aucun secret ne peut être stocké ni lu** (ci-dessus) ; une valeur sûrement erronée — un modèle (`CHANGE_ME_…`), une phrase de passe de la longueur d'un mot de passe — arrête le démarrage en nommant le réglage | `main.rs`, `config.rs` (`encryption_keys`) |
| `VECTISPIRE_BOOTSTRAP_USERNAME` et `VECTISPIRE_BOOTSTRAP_PASSWORD` | les deux posées : le premier administrateur est créé s'il n'y en a pas ; l'une manque : rien n'est créé | `config.rs`, `crates/vectispire-server/src/bootstrap.rs` |
| `VECTISPIRE_PUBLIC_URL` | requise dès que l'authentification unique est configurée (`https://…` ; `http://` seulement sur `localhost`) | `config.rs`, [`SWITCH_TO_RUST.fr.md`](SWITCH_TO_RUST.fr.md) |
| `VECTISPIRE_PORT` | vaut `3180` ; le plan de contrôle écoute sur `0.0.0.0` | `config.rs` |

Chaque secret peut être donné comme variable, comme `<NOM>_FILE` désignant un fichier, ou comme `/run/secrets/<NOM>`
(la variable l'emporte), son retour à la ligne final retiré (`config.rs`, `read_secret`). Les réglages facultatifs
(`VECTISPIRE_REQUEST_TIMEOUT`, `VECTISPIRE_MAX_CONCURRENT_REQUESTS`, `VECTISPIRE_CLAMAV_ADDRESS`,
`VECTISPIRE_ENCRYPTION_KMS_TYPE`, …) se lisent dans `config.rs` ; les comptes de la base et son TLS sont dans
[`SWITCH_TO_RUST.fr.md`](SWITCH_TO_RUST.fr.md).

### Avec Docker Compose

**Il n'existe pas de fichier Compose pour Vectispire 2 dans le dépôt.** Ni `vectispire-rust/docker-compose.rust.yml` ni aucun
autre n'est suivi (`git ls-files` ne trouve que `docker-compose.yml`, à la racine). Le plan de contrôle de ce fichier est l'image
**Java** (`ghcr.io/asmolabs/vectispire:1.0.0-rc.1`), avec des réglages à la forme Java (`jdbc:mysql://…`). Son service `clamav` et
`VECTISPIRE_CLAMAV_ADDRESS` sont ceux que lit Vectispire 2 (le fichier le dit, `docker-compose.yml`), et ses secrets sont remis en
fichiers `/run/secrets/…`, que Vectispire 2 lit aussi (`ENCRYPTION_KEY_FILE`, `VECTISPIRE_BOOTSTRAP_PASSWORD`…).

Pour y faire tourner Vectispire 2, remplacez l'image de `control-plane` par l'image Rust (`vectispire:2`, construite depuis
`vectispire-rust/Dockerfile`, voir [`SWITCH_TO_RUST.fr.md`](SWITCH_TO_RUST.fr.md)) et, **avant** le premier démarrage, convertissez
ou créez la base comme cette page le décrit. Rien dans ce dépôt ne montre cette composition testée en entier : dites-le dans votre
fiche de changement.

```bash
docker compose up -d                       # démarre ce que le fichier déclare ; Compose refuse de se rendre sans les trois secrets obligatoires
docker compose logs -f control-plane       # le journal JSON
docker compose ps                          # `healthy` est le HEALTHCHECK de l'image, ci-dessous
docker compose stop control-plane          # SIGTERM, voir « Arrêter »
```

Le contrôle de santé de l'image, c'est le binaire qui s'interroge lui-même : `HEALTHCHECK --interval=30s --timeout=5s
--start-period=40s CMD ["vectispire", "probe"]` (`vectispire-rust/Dockerfile`). `vectispire probe` demande `GET /actuator/health` sur
`127.0.0.1:$VECTISPIRE_PORT` (3180 par défaut), attend 4 secondes au plus, sort en `0` sur un `200` et en `1` sinon
(`crates/vectispire-server/src/probe.rs`). L'image n'a ni `curl` ni `wget`, exprès ; de l'extérieur, servez-vous de votre client sur le
port publié.

### Avec Helm

Le chart (`deploy/helm/vectispire/`) **déploie les images Java** : son `values.yaml` le dit (`tag: "1.0.0-rc.1"`) et son README dit
qu'il « ne rend rien » pour les commandes propres à Rust. L'utiliser pour Vectispire 2 revient à surcharger l'image (`image.repository`,
`image.digest` — le chart refuse de se rendre sans un condensat) et à gérer les trois différences ci-dessous. Aucune installation
complète du chart n'a été exercée dans ce dépôt (`vectispire-rust/TODO-develop.md`, « La bascule réelle »).

1. **Le schéma d'abord.** Lancez `vectispire upgrade-schema` sous le compte propriétaire du schéma, en Job de crochet
   `pre-install,pre-upgrade`, avant que le plan de contrôle démarre ; l'exemple est dans `deploy/helm/vectispire/README.md`
   (« the schema owner migrates »). Un crochet en échec arrête `helm upgrade` avant le remplacement du pod.
2. **Les sondes ne correspondent pas** — voir [Écarts connus](#écarts-connus-entre-la-documentation-et-le-code), le premier.
   Les `startupProbe`, `livenessProbe` et `readinessProbe` du chart appellent `/actuator/health/liveness` et
   `/actuator/health/readiness` (`deploy/helm/vectispire/templates/deployment.yaml`). Le plan de contrôle Rust ne sert que
   `/actuator/health`. Tant que le chart n'est pas changé, surchargez les sondes vers `/actuator/health`
   (par les valeurs du chart, ou un correctif après rendu).
3. **Les magasins de confiance sont ceux de la JVM.** Une CA privée se donne à Vectispire 2 en PEM (`VECTISPIRE_DB_SSL_ROOT_CERT`,
   `VECTISPIRE_TLS_CA_BUNDLE`…), voir `deploy/helm/vectispire/README.md`, « Certificate authorities ».

Là où le fichier du chart énonce un chiffre Rust, c'est le délai d'arrêt : `terminationGracePeriodSeconds` est réglé pour couvrir
l'arrêt Rust (`deploy/helm/vectispire/values.yaml`, « How long Kubernetes waits between SIGTERM and SIGKILL »).

### Arrêter

Sur `SIGTERM` ou Ctrl-C (`main.rs`), le processus, dans l'ordre :

1. cesse d'accepter des connexions et laisse **35 s** aux requêtes en cours (`SHUTDOWN_GRACE` ; l'attente longue d'un agent va jusqu'à 30 s) ;
2. arrête les tâches de fond, en attendant **10 s** (`JOBS_GRACE`) ;
3. attend **15 s** les changements dont le client est parti et les entrées d'audit encore en écriture (`TASKS_GRACE`) ;
4. attend **15 s** que le worker intégré retire les conteneurs de scanner qu'un scan arrêté a laissés (`REMOVALS_GRACE`) ;
5. journalise `stopped`.

Soit jusqu'à **75 s**. Un superviseur qui tue plus tôt — le délai d'arrêt par défaut de Docker est de 10 s, celui de Kubernetes de
30 s — peut couper un changement entre son commit et son entrée d'audit, le cas pour lequel l'étape 3 existe. Avec Compose, donnez au
service un `stop_grace_period` d'au moins `90s` ; avec Helm, la valeur du chart le couvre déjà. L'agent laisse ses scans en cours finir
jusqu'à `VECTISPIRE_AGENT_DRAIN_TIMEOUT` et déclare chacun de ceux qui restent en échec transitoire, ce qui le remet aussitôt dans la file
(`values.yaml`, `agents.shutdown`).

**Monter de version** : arrêtez toutes les instances, lancez `vectispire upgrade-schema` avec le compte propriétaire, démarrez les
instances ([`SWITCH_TO_RUST.fr.md`](SWITCH_TO_RUST.fr.md)).

## 2. Les sondes

**Il n'y a qu'une sonde : `GET /actuator/health`.** Elle est enregistrée dans `crates/vectispire-server/src/routes/mod.rs` à côté de
`/actuator/encryption`, elle est anonyme (`ANONYMOUS`, `crates/vectispire-server/src/auth.rs`) et n'atteint jamais le délestage
(ci-dessous). `/actuator/health/liveness`, `/actuator/health/readiness` et `/liveness`, `/readiness` **n'existent pas dans le plan de
contrôle Rust** : aucune route de ce nom n'est enregistrée, et `vectispire-rust/TODO-develop.md` range « des sondes séparées vivant / prêt »
parmi ce qui reste à faire. Elles n'existent que dans le plan de contrôle Java. Je n'ai pas lancé le serveur Rust pour voir ce qu'il répond
sur ces chemins ; ce qui est sûr, c'est que rien ne les sert.

Ce que juge `/actuator/health` (`crates/vectispire-server/src/routes/health.rs`), dans cet ordre :

| Contrôle | `DOWN` (HTTP 503) quand | Ligne de journal |
|---|---|---|
| Une tâche **boucle en panne** (`JobHealth::failing`) | une tâche de fond supervisée panique ou rend la main sans cesse | `health: background jobs are failing`, `jobs=[…]` (warn) |
| Une tâche est **bloquée** (`JobHealth::stalled`) | sa prochaine passe a plus de 3 fois son retard, plus 5 minutes (`LIVENESS_FACTOR`, `LIVENESS_SLACK`, `crates/vectispire-server/src/maintenance.rs`) | `health: background jobs have stopped beating — hung on a pass` (error) |
| La **base** | `select 1` échoue | `health: the database does not answer` avec la cause (warn) |

La réponse est `{"status":"UP"}` en 200 ou `{"status":"DOWN"}` en 503, rien d'autre : **ce qui a échoué est dans le journal, jamais dans la
réponse.** Les tâches supervisées sont `outbox-relay`, `lease-reclaim`, `triage-expiry`, `housekeeping`, `scan-scheduler`, `ticket-sweep`
et d'autres (`maintenance.rs`, `JOBS`) ; le nom dans la ligne de journal est celui à chercher.

Ce qu'elle ne juge **pas** — les quatre disent `UP` :

- **ClamAV.** `/actuator/health` n'interroge pas clamd, exprès (`antivirus.rs`, commentaire d'en-tête ; `vectispire-rust/ARCHITECTURE.md`) :
  une instance dont clamd s'est arrêté sert tout sauf les téléversements.
- **Vault.** La sonde n'appelle pas Vault non plus. Je n'ai trouvé aucun chemin de code qui le fasse.
- **Les migrations.** Elles ont tourné avant l'ouverture de l'écoute ; une réponse de santé veut dire qu'elles ont fini, un démarrage échoué
  ne répond jamais.
- **Les agents.** Un plan de contrôle sans agent connecté est `UP`.

La disponibilité (« prêt ») qu'un pod Kubernetes demande — « base joignable et migrations appliquées » — est ici la **même** question :
l'écoute s'ouvre après les migrations, et la sonde interroge la base. Ce qui manque, c'est une *vivacité* qui ne dépende pas de la base : avec
`/actuator/health` comme sonde de vivacité, une panne de base redémarre tous les pods, ce qui n'aide pas. Servez-vous-en pour la disponibilité,
et prenez une sonde TCP sur le port pour la vivacité tant que la séparation n'existe pas.

## 3. Un `503`, et le délestage

Un `503` du plan de contrôle est l'une de cinq choses. Le corps est `application/problem+json` avec `code: "unavailable"`
(`ProblemCode::Unavailable`) et un `detail` qui les distingue :

| `detail` | Cause | `Retry-After` | Source |
|---|---|---|---|
| `The service is at capacity. Try again in a moment.` | **Délestage** : `VECTISPIRE_MAX_CONCURRENT_REQUESTS` requêtes (**1024** par défaut) sont déjà en cours | 1 s | `pipeline.rs` (`shed`) |
| `The service is busy. Try again in a few seconds.` | le pool de la base (16 connexions, `config.rs`) n'avait plus de connexion libre | 5 s | `error.rs` (`Busy::PoolExhausted`) |
| `The request needed longer than the database allows one statement, and was stopped.` | une requête SQL a dépassé `VECTISPIRE_DB_STATEMENT_TIMEOUT` (par défaut : le délai de la requête ; `0` aucun) | aucun | `error.rs`, `config.rs` |
| `The request took longer than 60 seconds and was stopped.` (ou `… its answer was abandoned; the change it asked for may still complete. Check before repeating it.`) | le **délai** : `VECTISPIRE_REQUEST_TIMEOUT` (60 s par défaut), ou `VECTISPIRE_LONG_REQUEST_TIMEOUT` (600 s) sur les routes longues — documents, exports, téléversements | aucun | `pipeline.rs` (`deadline`, `LONG_ROUTES`) |
| `The request ran past … and was stopped; the change it asked for may be partly applied.` | un changement détaché a dépassé **deux fois** son délai et a été coupé (journal d'erreur `a detached change ran past its bound and was stopped`) | aucun | `pipeline.rs` (`DETACHED_FACTOR`) |

Aussi un 503, d'autres causes : `antivirus-unavailable` ([ClamAV](#42-clamav-absent-ou-signatures-périmées)) et un `unavailable` nommant Vault
([Vault](#41-vault-injoignable-ou-jeton-refusé)).

**Comment fonctionne le délestage** (`pipeline.rs`). Chaque requête prend un permis avant sa route. Quand il n'en reste aucun, la réponse est
le 503 ci-dessus *aussitôt* — il n'y a pas de file, parce qu'une file qui grossit finit avec toutes les requêtes en délai dépassé.
`GET /actuator/health` n'est jamais délestée : une instance surchargée dit encore qu'elle est vivante. Une requête qui peut changer quelque
chose (toute méthode sauf `GET`, `HEAD`, `OPTIONS`, `TRACE`) s'exécute dans une tâche à part et **garde son permis jusqu'à la fin du travail**,
pas jusqu'à l'envoi de sa réponse — de sorte qu'un client qui poste puis se déconnecte en boucle remplit la borne de changements abandonnés
et est délesté comme les autres. Une requête délestée écrit `a request was shed: the instance is at its limit` (warn, avec `limit`).

**Confirmer** laquelle c'est :

```bash
# la réponse le dit : son `detail` et son `Retry-After`
curl -s -i -H 'Authorization: Bearer …' https://vectispire.example.org/api/v1/<route> | head -20
# le journal : délestage, pool, délai, changements coupés
docker compose logs control-plane | grep -E 'was shed|could not serve a request in time|ran past'
```

Chaque requête répondue journalise `answered` avec `status` et `latency_ms` sur son span ; un 5xx l'est en warn.

**Remède.**

- *À pleine capacité, durablement* : quelque chose garde les permis. Regardez `latency_ms` des routes lentes : un client qui exporte en boucle,
  une flotte d'agents qui interrogent (une réclamation garde un permis jusqu'à 30 s), ou une base lente. N'augmentez
  `VECTISPIRE_MAX_CONCURRENT_REQUESTS` qu'après avoir trouvé la cause — le délestage est ce qui garde l'instance répondante. Une rafale qui
  passe, c'est le délestage qui fait son travail ; les clients réessaient après `Retry-After`.
- *Pool épuisé* : le pool est de **16** et n'est pas réglable par une variable d'environnement que j'aie trouvée (`database_connections: 16`,
  `config.rs`). Une base lente retient les connexions ; soignez d'abord la base ([fiche 4.3](#43-base-injoignable-ou-migrations-en-échec)).
- *Délai sur un export* : la route n'est probablement pas dans `LONG_ROUTES`, ou le parc dépasse ce que dix minutes permettent. Augmentez
  `VECTISPIRE_LONG_REQUEST_TIMEOUT` (au moins `VECTISPIRE_REQUEST_TIMEOUT`, qui doit excéder l'attente longue de 30 s des agents, sinon le
  démarrage est refusé : `config.rs`, `pipeline_settings`).
- *Un changement coupé à deux fois son délai* : **il peut être appliqué en partie et sans son entrée d'audit.** Lisez la ligne du journal
  (`method`, `route`, `caller`) et vérifiez l'objet à la main avant de répéter la requête.

## 4. Pannes connues

Chaque fiche : ce que l'on voit, comment confirmer, que faire.

### 4.1 Vault injoignable, ou jeton refusé

S'applique quand `VECTISPIRE_ENCRYPTION_KMS_TYPE=vault`. Vault Transit scelle les secrets ; le plan de contrôle lit la description de la clé
Transit **au démarrage** et appelle Vault à chaque scellement et chaque ouverture.

**Au démarrage.** Vault injoignable, son jeton refusé ou sa clé absente **arrête le démarrage**, par une phrase qui nomme Vault et jamais le jeton
(`crates/vectispire-server/src/kms.rs`, `Transit::start` ; `vectispire-rust/ARCHITECTURE.md`) :

```
Vault Transit at https://vault:8200 could not be reached for the reading of the Transit key: …
Vault Transit at https://vault:8200 refused the reading of the Transit key (HTTP 403): permission denied
Vault Transit at …  refused the reading of the Transit key (HTTP 404) — the key does not exist, or the mount is not a Transit engine
```

Arrêtent aussi le démarrage : `kms-type=vault` sans point d'accès ni jeton (`Vault KMS is configured … Refusing to start rather than falling
back to local encryption`), un `VECTISPIRE_ENCRYPTION_KMS_TYPE` autre que `local` ou `vault`, et `…_VAULT_TOKEN` avec `…_VAULT_TOKEN_FILE` tous
deux posés (`config.rs`, `vault_settings`).

**En marche.** Le jeton est **lu une seule fois, au démarrage** (`VaultSettings`, `config.rs`) : je n'ai trouvé dans le code ni renouvellement ni
relecture de `VECTISPIRE_ENCRYPTION_VAULT_TOKEN_FILE`. Un jeton qui expire ou est révoqué pendant que l'instance tourne fait donc échouer chaque
appel à Vault jusqu'au redémarrage de l'instance avec un jeton valide. Les effets :

- l'enregistrement d'un secret (connexion à une forge, secret de webhook, second facteur…) : refusé par un **503 `unavailable` nommant Vault**,
  la cause dans le journal seulement ; rien n'est jamais scellé en local à la place (`kms.rs` : `Vault did not seal a value; nothing was stored`) ;
- la lecture d'une valeur scellée par Vault : non ouverte, journal `a value sealed by Vault was not opened` ; un second facteur qui ne
  s'ouvre pas compte pour un mauvais code (la connexion est refusée) ; signer un document est refusé ;
- `/actuator/health` reste `UP` (elle n'appelle pas Vault).

**Confirmer.**

```bash
docker compose logs control-plane | grep -iE 'vault'          # les phrases ci-dessus, au démarrage ; en marche les deux lignes citées
vault token lookup -address=https://vault:8200               # avec le jeton que détient l'instance : ttl, expiration, politiques
curl -s -H "X-Vault-Token: $T" https://vault:8200/v1/transit/keys/vectispire   # noms de montage et de clé : VECTISPIRE_ENCRYPTION_VAULT_MOUNT_PATH / _KEY_NAME (par défaut transit, vectispire)
```

**Remède.**

1. Réparez la cause côté Vault : l'accès (réseau, `VECTISPIRE_ENCRYPTION_VAULT_ENDPOINT`, TLS — une CA privée se donne en
   `VECTISPIRE_ENCRYPTION_VAULT_CA`, PEM), un jeton valide dont la politique autorise la clé Transit (lire la clé, chiffrer, déchiffrer), les noms
   de la clé et du montage.
2. Posez le nouveau jeton là où l'instance le lit (`VECTISPIRE_ENCRYPTION_VAULT_TOKEN_FILE` ou la variable) et **redémarrez** l'instance — le
   redémarrage est le seul moyen que le code prenne un nouveau jeton.
3. Utilisez un jeton qui n'expire pas pendant la vie de l'instance (un jeton périodique renouvelé hors du processus, ou assez long), puisque
   rien ne le renouvelle ici.
4. **Ne mettez pas** `…KMS_TYPE=local` pour redémarrer : les valeurs scellées par Vault resteraient illisibles et les enregistrements suivants
   seraient scellés sous une clé locale (`config.rs`, commentaire de `vault_settings`). Si Vault lui-même est perdu, les valeurs scellées le sont
   avec lui ([`KEY_ROTATION.fr.md`](KEY_ROTATION.fr.md)).

Une clé qui n'est pas `derived` est acceptée au démarrage avec un journal d'**erreur** et ne scelle rien de neuf (`kms.rs`) : créez-la avec `derived=true`.

### 4.2 ClamAV absent, ou signatures périmées

S'applique quand `VECTISPIRE_CLAMAV_ADDRESS` est posée (`hôte[:port]`). Chaque téléversement est alors analysé par clamd avant que rien soit lu
ou stocké. Non posée, les téléversements sont acceptés **sans analyse** et le démarrage le dit.

**Au démarrage**, un clamd configuré et fautif arrête le démarrage (`crates/vectispire-server/src/antivirus.rs`, `StartRefused`) :

```
ClamAV is configured (VECTISPIRE_CLAMAV_ADDRESS) and does not answer: … Refusing to start rather than refuse every upload: start clamd …, or unset … deliberately.
ClamAV at … would refuse the largest upload Vectispire accepts — N bytes, on …: raise clamd's StreamMaxLength to at least N bytes …
ClamAV at … would not scan an upload of N bytes whole (it answered …): raise clamd's MaxFileSize and MaxScanSize to at least N bytes.
```

Le contrôle est un `PING`, puis un flux du plus gros téléversement (32 MiB de zéros). Un démarrage juste après un redémarrage de clamd peut donc
échouer seulement parce que clamd charge encore ses signatures : **attendez qu'il réponde `PONG`**, comme le fait
`vectispire-rust/scripts/test-clamav.sh` (il interroge `zPING` jusqu'à 180 s — un premier démarrage charge les signatures pendant quelques secondes).

**En marche**, clamd s'arrête, se fige ou erre : chaque route de téléversement répond **503 `antivirus-unavailable`**, rien n'est stocké, la cause est
dans le journal seulement (`antivirus.rs`). Tout le reste continue, `/actuator/health` reste `UP`. clamd a 5 s pour se connecter et 50 s par fichier
(`VECTISPIRE_CLAMAV_CONNECT_TIMEOUT`, `VECTISPIRE_CLAMAV_SCAN_TIMEOUT`) ; un jeu de règles est analysé fichier par fichier, quatre à la fois, en 5 minutes
au total (`LANES`, `UPLOAD_BUDGET`). Un verdict de programme malveillant est une autre réponse : **422 `upload-infected`**, audité `UPLOAD_INFECTED`.

**Signatures périmées.** **Je n'ai rien trouvé dans le code qui lise l'âge de la base de signatures de clamd** — Vectispire ne le vérifie ni ne
l'avertit. Une instance aux signatures anciennes analyse, répond, et laisse passer des fichiers que des signatures fraîches arrêteraient. La mise à
jour des signatures est celle de clamd (`freshclam`) : dans l'image que livre le Compose du dépôt (`clamav/clamav`, épinglée par condensat dans
`docker-compose.yml`) elle tourne à côté de clamd, sa base sur un volume (`vectispire_clamav_db`) ; le script de test la coupe
(`CLAMAV_NO_FRESHCLAMD=true`) et dit pourquoi. Contrôlez-la côté clamd :

```bash
docker compose logs clamav | grep -iE 'freshclam|database|updated|error'     # les mises à jour et les échecs de freshclam
docker compose exec clamav clamdcheck.sh                                      # le contrôle de l'image (clamd répond au PING)
printf 'zPING\0' | nc -w 3 <hôte> 3310 | tr -d '\0'                           # PONG quand il répond
printf 'zVERSION\0' | nc -w 3 <hôte> 3310 | tr -d '\0'                        # version du moteur et des signatures, avec la date de la base
```

**Remède.**

- clamd à l'arrêt : redémarrez-le et laissez-le charger ; les téléversements reprennent d'eux-mêmes au suivant — **aucun redémarrage de Vectispire
  n'est nécessaire** pour un clamd qui revient (chaque fichier ouvre sa propre connexion). Le redémarrage n'est nécessaire que si le plan de contrôle
  a été arrêté par le contrôle du démarrage.
- Injoignable depuis le plan de contrôle : clamd ne parle pas TLS et n'authentifie personne, et son adresse est tenue à la politique sortante stricte —
  une adresse publique ou non résolue est refusée (`ARCHITECTURE.md`, « clamd's address and the outbound guard »). Il doit être sur le réseau privé, un nom
  se résolvant en adresse privée.
- Un fichier légitime refusé comme détection avec `AlertExceedsMax` : augmentez `MaxFileSize`/`MaxScanSize`/`StreamMaxLength` (les `CLAMD_CONF_*` de l'image).
- Base périmée : rendez à freshclam l'accès aux miroirs (sortie réseau, mandataire, disque du volume des signatures — voir la
  [fiche 4.5](#45-disque-plein)) et redémarrez clamd pour qu'il charge les nouveaux fichiers. Ne défaites pas `VECTISPIRE_CLAMAV_ADDRESS` pour « récupérer les
  téléversements » : cela supprime l'analyse, avec un avertissement au prochain démarrage seulement.
- `docker-compose.yml` note que clamd utilise environ 1 GiB de mémoire : une mort par manque de mémoire ressemble à « clamd à l'arrêt », et `docker inspect` le dit.

### 4.3 Base injoignable, ou migrations en échec

**Au démarrage**, une base qui ne répond pas termine le processus dans `Database::connect` (`main.rs`) avec l'erreur du pilote ; une migration qui
échoue, modifiée après application ou hors ordre l'arrête (`migrate::migrate`). Dans les deux cas le processus sort en erreur et Compose ou Kubernetes le
relance : le journal montre la même phrase à chaque tentative, aucune ligne `listening`. Une conversion que `vectispire migrate` a laissée **inachevée**
est refusée nommément, comme une base Java (la phrase nomme `vectispire migrate`) — voir [`SWITCH_TO_RUST.fr.md`](SWITCH_TO_RUST.fr.md). Une
`VECTISPIRE_DB_URL` absente n'est pas une erreur : elle vise `localhost:3306` ([variables](#variables-dont-un-démarrage-a-besoin)).

**En marche**, la base qui disparaît n'arrête pas le processus :

- `/actuator/health` répond **503** `DOWN` (`health: the database does not answer`) ; Compose marque le conteneur `unhealthy`, Kubernetes le retire du service ;
- les requêtes répondent **503 `unavailable`** quand le pool n'a plus de connexion libre ou qu'une requête SQL dépasse son délai
  ([section 3](#3-un-503-et-le-délestage)) ; les autres, un 500 dont le `correlationId` est la référence du journal.

**Confirmer.**

```bash
docker compose logs control-plane | grep -E 'the database does not answer|could not serve a request in time|schema up to date|migration'
docker compose exec db mysqladmin ping                        # le serveur est-il debout (le healthcheck du Compose le fait avec identifiants)
docker compose exec control-plane vectispire probe; echo $?   # 0 debout, 1 à l'arrêt
```

**Remède.**

- Injoignable : rétablissez la base, puis **rien d'autre** — le pool se reconnecte, la sonde repasse `UP`. Si un démarrage bouclait, la tentative suivante passe.
- TLS : sans rien de posé, une base qui n'est ni sur la boucle locale ni à un nom d'un seul label (conteneur) **exige TLS** ; posez `VECTISPIRE_DB_SSL_MODE=disabled`
  délibérément si la vôtre n'en offre pas, ou donnez sa CA dans `VECTISPIRE_DB_SSL_ROOT_CERT` ([`SWITCH_TO_RUST.fr.md`](SWITCH_TO_RUST.fr.md)).
- Une migration refusée pour **privilèges** : le compte de l'application n'a aucun droit sur le schéma, par conception ; lancez `vectispire upgrade-schema` sous le compte
  propriétaire, qui applique ce qui manque, puis démarrez (`SWITCH_TO_RUST.fr.md`, « Upgrading »). Le statut de sortie `1` est une connexion ou une migration échouée,
  `2` un réglage refusé.
- Une migration **échouée à mi-chemin** : ne modifiez pas la table d'historique. Restaurez la sauvegarde faite avant la montée de version
  ([`BACKUP_AND_RESTORE.fr.md`](BACKUP_AND_RESTORE.fr.md)) et signalez le nom de la migration et le journal.
- La chaîne d'audit est dans la base ; une restauration doit ramener avec elle le fichier du miroir d'audit (`VECTISPIRE_AUDIT_MIRROR`).

### 4.4 Erreur MySQL 1615 sous un cache de définitions de tables trop petit

**Symptôme.** Une écriture échoue par un 500 que rien dans la requête n'explique. La cause est l'erreur **1615** de MySQL, « Prepared statement needs to be
re-prepared » : une définition de table a été évincée du cache du serveur entre la préparation d'une requête et son exécution ; MySQL prépare de nouveau trois
fois, puis renonce (`crates/vectispire-storage/src/eviction.rs`). Cela arrive quand le `table_definition_cache` du serveur est plus petit que son ensemble de
travail — un serveur partagé entre beaucoup de schémas, ou une écriture qui ouvre une table et toutes celles dont les clés étrangères la nomment (neuf nomment
`t_user`, une `t_api_key`).

**Ce que fait le code.** Toute écriture qui peut la rencontrer est rejouée, **trois tentatives en tout**, en transaction entière (`rerun_on_eviction`,
`ATTEMPTS = 3` ; rien de la requête n'a tourné quand 1615 est levée). La suppression d'une cible envoie ses requêtes en texte plutôt que préparées, pour
l'éviter (`target_admin.rs`). Un 1615 occasionnel est donc absorbé ; un 500 qui atteint l'utilisateur veut dire que les trois tentatives l'ont toutes rencontrée.

**Confirmer.**

```sql
SHOW VARIABLES LIKE 'table_definition_cache';
SHOW GLOBAL STATUS LIKE 'Opened_table_definitions';   -- croît vite tandis que `Open_table_definitions` reste à la taille du cache
SHOW GLOBAL STATUS LIKE 'Open_table_definitions';
```

et, dans le journal du plan de contrôle, le `correlationId` du 500, dont la ligne porte l'erreur de la base avec `1615`.

**Remède.** Augmentez le `table_definition_cache` du serveur (une variable système MySQL — dynamique, `SET GLOBAL`, et à inscrire dans `my.cnf`) au-dessus de
l'ensemble de travail ; MySQL le dimensionne par défaut d'après `max_connections` et `table_open_cache`, donc un serveur à nombreux schémas en demande
davantage. **Je n'ai trouvé aucune valeur recommandée dans le dépôt** (`vectispire-rust/scripts/test-databases.sh` note seulement que les évictions des serveurs
de test l'ont révélée) : mesurez avec les compteurs ci-dessus et réglez au-delà du nombre de tables que détiennent l'installation et ses voisines. Donnez à
Vectispire un serveur à lui là où c'est possible.

### 4.5 Disque plein

**Le code ne traite pas spécialement un disque plein.** Ce qui se remplit, et l'effet de chacun, d'après le code :

| Quoi | Effet quand c'est plein | Source |
|---|---|---|
| **Le volume de la base** | les écritures échouent ; la base cesse de répondre ou les refuse → section [4.3](#43-base-injoignable-ou-migrations-en-échec), `/actuator/health` `DOWN`, 503/500 | MySQL, pas ce code |
| **Le miroir d'audit** (`VECTISPIRE_AUDIT_MIRROR`, une ligne JSON par entrée, ouvert à chaque ajout) | l'entrée est **dans la table mais pas dans le fichier** : journal `an audit entry could not be mirrored` au niveau **error**, la requête réussit quand même ; la vérification de la chaîne montre ensuite l'entrée absente du miroir | `crates/vectispire-server/src/audit_mirror.rs` |
| **Le répertoire temporaire** (les clones, les répertoires de travail du SBOM et du recensement sont sous `std::env::temp_dir()`) | les clones et analyses du worker intégré et de l'agent échouent | `crates/vectispire-scanning/src/clone.rs`, `dependencies.rs` |
| **Le volume des signatures de clamd** (`vectispire_clamav_db`) | freshclam ne peut plus mettre à jour : les signatures vieillissent sans bruit ([4.2](#42-clamav-absent-ou-signatures-périmées)) | `docker-compose.yml` |
| **Le disque du moteur de conteneurs** (images de scanners, 3 Go de base de vulnérabilités au premier usage) | les scans ne peuvent plus tirer ni lancer | `vectispire-rust/scripts/test-docker.sh` (commentaire) |

**Confirmer.**

```bash
df -h                                          # sur l'hôte, et sur le point de montage de chaque volume
docker system df                               # images, conteneurs, volumes
docker compose exec control-plane df -h /tmp   # le répertoire des clones — le chart Helm lui donne un volume `tmp` de 1Gi (`tmpSize`)
docker compose logs control-plane | grep -E 'could not be mirrored|No space left'
```

**Remède.** Libérez d'abord de la place sur le volume (`docker image prune`, vieilles images, journaux tournés), puis redémarrez ce qui s'est arrêté. Les entrées
qui n'ont pas pu être miroitées pendant que le disque était plein **ne sont pas réécrites** (le code journalise et passe : je n'ai trouvé aucun rejeu), donc après
un tel incident conservez les lignes de journal avec leurs identifiants d'entrée et vérifiez ensuite la chaîne d'audit ; puis faites une sauvegarde neuve de la base et du
miroir ([`BACKUP_AND_RESTORE.fr.md`](BACKUP_AND_RESTORE.fr.md)). Sur le volume MySQL lui-même, ne supprimez pas de fichiers du répertoire de données à la main.

### 4.6 Un agent qui ne réclame plus rien

**Symptôme.** Des scans restent `pending` ; l'écran des agents le montre, ou ne le montre plus, comme vivant.

**Ce que fait le protocole** (`crates/vectispire-server/src/routes/agent.rs`, `dispatch.rs`, `crates/vectispire-agent/src/`). L'agent interroge en attente
longue `GET /api/v1/agent/jobs?wait=…` (30 s au plus) avec son jeton ; le plan de contrôle répond une tâche (200), ou **204** quand rien ne lui revient. Un 204 durable
n'est pas une panne en soi — lisez les causes ci-dessous. Chaque interrogation marque aussi l'agent comme entendu.

**Pourquoi un agent en bonne santé reçoit 204**, d'après `dispatch::claim` :

- **aucun exécuteur utilisable n'est disponible** : un agent dont tous les exécuteurs sont à l'arrêt ne réclame rien, sans erreur (`Executors::claimable` vide ; l'écran des
  agents dit lequel ; l'agent journalise `the executor cannot run scans`) ;
- les **étiquettes** du scan ne correspondent pas à celles de l'agent (`VECTISPIRE_WORKER_LABELS` est celle du worker intégré ; où se posent les étiquettes d'un agent, je ne l'ai pas suivi) ;
- l'agent est **à sa limite de concurrence** (le plan de contrôle répond avec `x-vectispire-max-concurrent`) ;
- un scan porte un **identifiant que l'agent ne peut recevoir** : la réclamation répond **412** et l'agent journalise `could not claim: …` ; il ré-annonce une fois sa
  clé de scellement si une avait été acceptée (`agent.rs`, `CredentialWithheld`) ;
- le **worker intégré** du plan de contrôle prend les scans en premier (`VECTISPIRE_EMBEDDED_WORKER`, actif par défaut) : activé, un agent peut ne rien voir à prendre.

**Pourquoi un agent s'arrête pour de bon** — les erreurs `is_fatal` terminent le processus de l'agent (`protocol.rs`) : le plan de contrôle a **refusé sa clé** (401 :
`Check VECTISPIRE_AGENT_TOKEN`), **ne sert pas son contrat** (le contrat annoncé par l'agent est hors de la plage que sert le plan de contrôle ; je n'ai pas suivi la plage Rust
elle-même), ou le certificat du lien n'est pas de confiance (`VECTISPIRE_TLS_CA_BUNDLE`). Les autres erreurs sont un tour perdu, journalisé `could not claim: …`, réessayé après
`VECTISPIRE_AGENT_RETRY_DELAY`.

Un scan dont l'agent est mort retourne dans la file : la tâche `lease-reclaim` le remet ou le fait échouer une fois ses tentatives épuisées, et le battement de l'agent
renouvelle le bail (`POST /api/v1/agent/jobs/{id}/heartbeat`, 409 si le bail a été repris). Si cette tâche boucle en panne ou est bloquée, **`/actuator/health` est
`DOWN`** (section 2) : un scan coincé avec une sonde `DOWN` commence là.

**Confirmer.**

```bash
docker compose logs agent | grep -E 'could not claim|executor cannot|scan claimed|refused|contract'   # le côté de l'agent
docker compose logs control-plane | grep -E 'lease-reclaim|background jobs'                          # la tâche, dans le journal du plan de contrôle
curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $AGENT_TOKEN" \
  "https://vectispire.example.org/api/v1/agent/jobs?wait=0"                                           # 200 une tâche, 204 aucune, 401 clé refusée
```

Traitez `$AGENT_TOKEN` en secret : cette réclamation prend un scan s'il en attend un. Préférez lire l'écran des agents.

**Remède.** 401 → donnez à l'agent la clé que connaît le plan de contrôle (l'enregistrement, puis `VECTISPIRE_AGENT_TOKEN[_FILE]`). Contrat refusé → mettez l'agent et le plan de
contrôle à des versions compatibles. Exécuteur à l'arrêt → réparez l'exécuteur (le démon Docker, ou l'espace de noms de l'exécuteur Kubernetes) ; l'agent réclame de nouveau à la
prochaine interrogation de ses exécuteurs. Étiquettes ou concurrence → ajustez-les (la limite parvient à l'agent dans `x-vectispire-max-concurrent`). `lease-reclaim` en échec → cherchez
son erreur dans le journal du plan de contrôle, redémarrez-le si la tâche est bloquée. Après un arrêt, l'agent attend `VECTISPIRE_AGENT_DRAIN_TIMEOUT` ses scans en cours et déclare le reste
en échec transitoire : ils se remettent en file d'eux-mêmes.

## Écarts connus entre la documentation et le code

Rencontrés en écrivant cette page. Dans chacun, le code a raison.

1. **Les sondes du chart Helm visent des routes que le plan de contrôle Rust ne sert pas.**
   `deploy/helm/vectispire/templates/deployment.yaml` appelle `/actuator/health/liveness` et `/actuator/health/readiness` ; le routeur Rust n'enregistre que
   `/actuator/health` et `/actuator/encryption` (`crates/vectispire-server/src/routes/mod.rs`). Ces chemins sont ceux du plan de contrôle Java (les sondes Spring Boot).
   La tâche qui a commandé ce runbook nommait `/liveness` et `/readiness` ; ils n'existent pas non plus dans le code Rust. Le correctif côté Rust est dans
   `vectispire-rust/TODO-develop.md` (sondes séparées) ; d'ici là, surchargez les sondes.
2. **Aucun fichier Docker Compose n'existe pour Vectispire 2.** `vectispire-rust/docker-compose.rust.yml`, que nommait l'énoncé de cette page, n'est pas dans le dépôt.
   Le `docker-compose.yml` de la racine fait tourner l'image Java 1.0.0-rc.1.
3. **`docker-compose.yml` et le `values.yaml` du chart nomment encore les images Java** alors que certains de leurs commentaires (ClamAV, le délai d'arrêt) décrivent Vectispire 2.
4. **`ENCRYPTION_KEY` n'est pas exigée par le démarrage Rust** — il avertit. `docker-compose.yml` la rend obligatoire (`:?`), règle plus sûre ; pour un démarrage Rust hors de ce
   fichier, rien n'arrête une instance sans clé.
5. **`VECTISPIRE_DB_URL` a une valeur par défaut** (`localhost:3306`) : une variable manquante devient une erreur de connexion plutôt qu'une erreur de configuration.
6. **La taille du pool est fixée à 16** (`config.rs` : `database_connections: 16`) — je n'ai trouvé aucune variable d'environnement pour elle, bien que la TODO range « pool SQL »
   parmi les métriques à écrire.
7. **Pas d'endpoint de métriques.** La seule introspection est `/actuator/health` (et `/actuator/encryption`, administrateur seul) ; `vectispire-rust/TODO-develop.md` range les
   métriques Prometheus parmi ce qui n'est pas fait.
