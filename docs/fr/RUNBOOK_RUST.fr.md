# Exploiter Vectispire 2 (Rust) : runbook

Pour qui est d'astreinte sur une installation de Vectispire 2. Cette page dit comment le démarrer et l'arrêter, quelles
variables il lui faut, ce que juge chaque sonde, ce que veut dire un `503` et — une fiche chacune — que faire pour les
pannes déjà rencontrées : Vault, ClamAV, la base, l'erreur 1615 de MySQL, un disque plein, un agent qui ne réclame rien.
Pour convertir une installation Java, voir [`SWITCH_TO_RUST.fr.md`](SWITCH_TO_RUST.fr.md) ; pour les sauvegardes et la
clé de chiffrement, [`BACKUP_AND_RESTORE_RUST.fr.md`](BACKUP_AND_RESTORE_RUST.fr.md) et [`KEY_ROTATION_RUST.fr.md`](KEY_ROTATION_RUST.fr.md).

**Comment cette page a été écrite.** Chaque affirmation a été lue dans le code ou la configuration, et le fichier est
nommé à côté (chemins depuis la racine du dépôt). Ce qui n'a pas été trouvé est dit comme tel, et les endroits où la
documentation et le code se contredisent sont réunis dans
[Écarts connus](#écarts-connus-entre-la-documentation-et-le-code) : **quand ils se contredisent, le code a raison.**
Rien n'a été exécuté pour écrire cette page — ni compilation, ni conteneur.

Les journaux sont en JSON, un objet par ligne, sur la sortie standard (`tracing_subscriber … .json()`,
`vectispire-rust/crates/vectispire-server/src/main.rs`). Le niveau se lit dans `RUST_LOG` (`info` par défaut).
Le `request_id` d'une requête est l'en-tête `x-request-id` de sa réponse (`crates/vectispire-server/src/http/pipeline.rs`) :
demandez-le à la personne qui a rencontré une erreur et filtrez le journal dessus.

## 1. Démarrer et arrêter

### Ce qui démarre, dans l'ordre

`main.rs` fait ceci, et la première étape qui échoue termine le processus en imprimant l'erreur :

1. **La configuration** (`Config::from_env`) : une variable refusée arrête le démarrage par une phrase qui la nomme
   (`the configuration stops the start`).
2. **Les clés de chiffrement** : **un démarrage qui sert exige une clé qui scelle** — `ENCRYPTION_KEY` (ou `ENCRYPTION_KEY_FILE`, ou
   `/run/secrets/ENCRYPTION_KEY`), ou Vault Transit. Sans l'une ni l'autre, la configuration refuse le démarrage en nommant `ENCRYPTION_KEY` et la
   commande qui en génère une ; `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS` seule ouvre d'anciennes valeurs et n'en scelle aucune, donc elle est refusée aussi
   (`config.rs`, `sealing_custody`). Le seul démarrage sans `ENCRYPTION_KEY` est sous Vault, et le journal le dit
   (`ENCRYPTION_KEY is not set: Vault Transit seals every new secret…`, `main.rs`).
3. **Les migrations**, sur une connexion à part sans délai de requête ; une migration modifiée, échouée ou hors
   ordre, une base qui n'est pas celle de Vectispire ou une conversion laissée inachevée arrête le démarrage
   (`crates/vectispire-storage/src/migration/migrate.rs`). Le journal dit `schema up to date` avec le nombre appliqué.
4. **La garde des clés** (Vault, s'il est configuré) : vérifiée au démarrage, voir [Vault](#41-vault-injoignable-ou-jeton-refusé).
5. **L'antivirus** (ClamAV, s'il est configuré) : vérifié au démarrage, voir [ClamAV](#42-clamav-absent-ou-signatures-périmées).
6. Le miroir d'audit, le premier administrateur, la clé de signature, l'écoute, les tâches de fond
   (`background jobs started`, puis `listening`).

`starting` est journalisé avec la configuration au niveau `info` — les secrets sont des types expurgés (`Secret`), pas du texte.

### Variables dont un démarrage a besoin

| Variable | Sans elle | Source |
|---|---|---|
| `VECTISPIRE_DB_URL` | **obligatoire** : refusée au démarrage par une phrase qui la nomme (`is not set: name the database, e.g. jdbc:mysql://db:3306/vectispire…`) — le repli de Java sur `localhost:3306` a disparu | `crates/vectispire-server/src/config.rs` (`database_url`) |
| `VECTISPIRE_DB_USER` | vaut `vectispire` | `config.rs` (`database_url`) |
| `VECTISPIRE_DB_PASSWORD` | vide | `config.rs` (`database_url`) |
| `VECTISPIRE_DB_POOL_SIZE` | facultative : les connexions du pool de service, **16** par défaut, **de 1 à 1000** — `0` ou plus de 1000 arrête le démarrage | `config.rs` (`pool_size`, `DEFAULT_POOL_SIZE`, `MAX_POOL_SIZE`) |
| `VECTISPIRE_METRICS_SCRAPE_TOKEN` (ou `_FILE`) | facultative : sans elle **personne** ne peut lire `/actuator/prometheus` ; avec elle, au moins 32 caractères | `config.rs`, `crates/vectispire-server/src/http/metrics.rs` |
| `ENCRYPTION_KEY` | **obligatoire pour servir**, sauf si Vault Transit scelle (ci-dessus) ; une valeur sûrement erronée — un modèle (`CHANGE_ME_…`), une phrase de passe de la longueur d'un mot de passe — est refusée aussi, en nommant le réglage | `main.rs`, `config.rs` (`encryption_keys`) |
| `VECTISPIRE_BOOTSTRAP_USERNAME` et `VECTISPIRE_BOOTSTRAP_PASSWORD` | les deux posées : le premier administrateur est créé s'il n'y en a pas ; l'une manque : rien n'est créé | `config.rs`, `crates/vectispire-server/src/cli/bootstrap.rs` |
| `VECTISPIRE_PUBLIC_URL` | requise dès que l'authentification unique est configurée (`https://…` ; `http://` seulement sur `localhost`) | `config.rs`, [`SWITCH_TO_RUST.fr.md`](SWITCH_TO_RUST.fr.md) |
| `VECTISPIRE_PORT` | vaut `3180` ; le plan de contrôle écoute sur `0.0.0.0` | `config.rs` |

Chaque secret peut être donné comme variable, comme `<NOM>_FILE` désignant un fichier, ou comme `/run/secrets/<NOM>`
(la variable l'emporte), son retour à la ligne final retiré (`config.rs`, `read_secret`). Les réglages facultatifs
(`VECTISPIRE_REQUEST_TIMEOUT`, `VECTISPIRE_MAX_CONCURRENT_REQUESTS`, `VECTISPIRE_CLAMAV_ADDRESS`,
`VECTISPIRE_ENCRYPTION_KMS_TYPE`, …) se lisent dans `config.rs` ; les comptes de la base et son TLS sont dans
[`SWITCH_TO_RUST.fr.md`](SWITCH_TO_RUST.fr.md).

### Avec Docker Compose

Vectispire 2 tourne directement via [`docker-compose.yml`](../../docker-compose.yml) (images `ghcr.io/asmolabs/vectispire:2.0.0-rc.1` et `ghcr.io/asmolabs/vectispire-agent:2.0.0-rc.1`), avec les secrets en fichiers, les mandataires de socket, `db`, `clamav` et le lien TLS Caddy de l'agent (`agent-tls`) :

```bash
docker compose up -d
docker compose --profile with-agent up -d   # avec l'agent
docker compose logs -f control-plane        # le journal JSON
docker compose ps                           # `healthy` est le HEALTHCHECK, ci-dessous
docker compose stop control-plane           # SIGTERM, voir « Arrêter »
```

**Convertissez d'abord** : démarré sur une base Java 1.0,
le plan de contrôle refuse et nomme `vectispire migrate` ([`SWITCH_TO_RUST.fr.md`](SWITCH_TO_RUST.fr.md)). La composition pose `TMPDIR` et `HOME` à
`${VECTISPIRE_WORK_DIR:-/var/lib/vectispire/work}` : les espaces de travail des scans y sont créés et remis au démon Docker en montages. Le fichier
rend `MYSQL_PASSWORD`, `MYSQL_ROOT_PASSWORD`, `ENCRYPTION_KEY` et `VECTISPIRE_BOOTSTRAP_PASSWORD` obligatoires (`:?`) : Compose refuse de se rendre sans eux.

Le contrôle de santé de l'image, c'est le binaire qui s'interroge lui-même : `HEALTHCHECK --interval=30s --timeout=5s --start-period=40s CMD ["vectispire", "probe"]`
(`vectispire-rust/Dockerfile` et `docker-compose.yml`). `vectispire probe` demande `GET /actuator/health` sur `127.0.0.1:$VECTISPIRE_PORT` (3180 par
défaut), attend 4 secondes au plus, sort en `0` sur un `200` et en `1` sinon (`crates/vectispire-server/src/cli/probe.rs`). L'image n'a ni `curl` ni `wget`, exprès ; de
l'extérieur, servez-vous de votre client sur le port publié. **Rien dans ce dépôt ne montre cette composition exécutée en entier en production** : dites-le dans votre fiche de changement.

### Avec Helm

Le chart (`deploy/helm/vectispire/`, version `2.0.0-rc.1`) déploie **les seules images de Vectispire 2**, par les condensats que nomment les notes de
version : il laisse `image.digest` et `agents.image.digest` vides jusqu'à ce que la publication ait poussé les images, et refuse de se rendre sans eux.
La 1.0 Java se déploie avec le chart 1.0, depuis son propre tag. Ses pièces : `database.caCert` (l'AC de la base en PEM, nommée par
`VECTISPIRE_DB_SSL_ROOT_CERT`), `agents.caBundle` (`VECTISPIRE_TLS_CA_BUNDLE`), les fichiers de secrets sous les noms que lisent les binaires ; l'AC du
relais de messagerie et celle du fournisseur OIDC vont dans `extraEnv`. `scripts/check-chart.sh` le rend et vérifie ses refus en CI (job `chart`) ;
une installation à deux comptes a tourné sur k3d le 21/12/2026.

**Le schéma d'abord, sous son propriétaire.** Chaque pod démarre par un conteneur d'initialisation, `upgrade-schema`, sous `database.owner` (le
propriétaire du schéma, dont le mot de passe n'est monté que là) ; le plan de contrôle sert ensuite sous `database.user`, le compte de l'application. Une
mise à niveau en échec empêche le pod de démarrer : lisez `kubectl logs <pod> -c upgrade-schema`, puis restaurez la sauvegarde ou corrigez et relancez.
`database.acknowledgeSingleAccount` retire ce conteneur pour une installation dont le compte unique possède le schéma. Depuis une release du chart 1.0,
`helm upgrade --reset-then-reuse-values` : `--reuse-values` reporte les clés Java du chart précédent, que le schéma refuse.

Le délai d'arrêt est réglé pour couvrir l'arrêt Rust : `terminationGracePeriodSeconds` (`values.yaml`, « How long Kubernetes waits between SIGTERM and SIGKILL »).

### Arrêter

Sur `SIGTERM` ou Ctrl-C (`main.rs`), le processus, dans l'ordre :

1. cesse d'accepter des connexions et laisse **35 s** aux requêtes en cours (`SHUTDOWN_GRACE` ; l'attente longue d'un agent va jusqu'à 30 s) ;
2. arrête les tâches de fond, en attendant **10 s** (`JOBS_GRACE`) ;
3. attend **15 s** les changements dont le client est parti et les entrées d'audit encore en écriture (`TASKS_GRACE`) ;
4. attend **15 s** (`REMOVALS_GRACE`) en parallèle (`tokio::join!(state.work.worker.settle(REMOVALS_GRACE), state.work.reports.settle(REMOVALS_GRACE))`) que les conteneurs de scanner du worker intégré et les conteneurs des plugins de rapport qu'une exécution arrêtée a laissés se terminent ;
5. journalise `stopped`.

Soit jusqu'à **75 s**. Un superviseur qui tue plus tôt — le délai d'arrêt par défaut de Docker est de 10 s, celui de Kubernetes de
30 s — peut couper un changement entre son commit et son entrée d'audit, le cas pour lequel l'étape 3 existe. Avec Compose, donnez au
service un `stop_grace_period` d'au moins `90s` ; avec Helm, la valeur du chart le couvre déjà. L'agent laisse ses scans en cours finir
jusqu'à `VECTISPIRE_AGENT_DRAIN_TIMEOUT` et déclare chacun de ceux qui restent en échec transitoire, ce qui le remet aussitôt dans la file
(`values.yaml`, `agents.shutdown`).

**Monter de version** : arrêtez toutes les instances, lancez `vectispire upgrade-schema` avec le compte propriétaire, démarrez les
instances ([`SWITCH_TO_RUST.fr.md`](SWITCH_TO_RUST.fr.md)).
Ce chemin est exercé avant chaque version : `vectispire-rust/scripts/upgrade-drill.sh` (le job `upgrade-drill` de
`.github/workflows/rust.yml`) fait écrire par la version précédente, à travers son API, des comptes, des cibles, des
secrets scellés, des clés, des issues importées, des décisions de triage et des entrées d'audit, démarre la nouvelle
image sur la même base, et échoue sur tout champ qui ne se relit pas à l'identique — sauf si
`vectispire-rust/upgrade/accepted-rewrites.txt` déclare la migration qui le réécrit, que les notes de version
nomment alors.

## 2. Les sondes

Trois, toutes en `GET`, toutes anonymes (`ANONYMOUS`, `crates/vectispire-server/src/http/auth.rs`), enregistrées dans `crates/vectispire-server/src/routes/platform.rs` (`health_routes`) et **jamais
délestées** (`pipeline.rs`, `shed` : une instance à sa limite est occupée, pas morte, et une sonde délestée la ferait tuer). La réponse est `{"status":"UP"}` en 200 ou
`{"status":"DOWN"}` en 503, rien d'autre : **ce qui a échoué est dans le journal, jamais dans la réponse** (`crates/vectispire-server/src/routes/platform/health.rs`).

| Route | Demande | `DOWN` (503) quand | Utilisée par |
|---|---|---|---|
| `/actuator/health/liveness` | si seul un redémarrage aiderait | une tâche de fond est **bloquée** : sa prochaine passe a plus de 3 fois son retard, plus 5 minutes (`LIVENESS_FACTOR`, `LIVENESS_SLACK`, `crates/vectispire-server/src/jobs/maintenance.rs`). **Rien d'autre — la base n'est pas interrogée**, et une tâche qui boucle en panne n'en est pas un motif (son superviseur la relance avec un délai croissant) | le `startupProbe` et le `livenessProbe` du chart (`deployment.yaml`) |
| `/actuator/health/readiness` | s'il faut router des requêtes ici | une tâche est bloquée, **ou** boucle en panne, **ou** Vault refuse le jeton de la garde des clés (`health: Vault refuses the token of its custody`, error), **ou** la base ne répond pas (`select 1`) | le `readinessProbe` du chart |
| `/actuator/health` | la même chose que la disponibilité — `readiness` est sa réponse sous le nom de Kubernetes | comme la disponibilité | le `HEALTHCHECK` de l'image (`vectispire probe`), Compose |

Lignes de journal : `health: background jobs have stopped beating — hung on a pass` (error, bloquée), `health: background jobs are failing`, `jobs=[…]` (warn, en panne
répétée), `health: the database does not answer` avec la cause (warn). Les tâches supervisées sont `outbox-relay`, `lease-reclaim`, `triage-expiry`, `housekeeping`,
`scan-scheduler`, `ticket-sweep` et d'autres (`maintenance.rs`, `JOBS`) ; le nom dans la ligne est celui à chercher.

Ce qu'aucune ne juge — toutes disent `UP` :

- **ClamAV.** Les sondes n'interrogent pas clamd, exprès (`antivirus.rs`, commentaire d'en-tête ; `vectispire-rust/ARCHITECTURE.md`) : une instance dont clamd s'est arrêté sert tout
  sauf les téléversements.
- **Les migrations.** Elles ont tourné avant l'ouverture de l'écoute : une réponse veut dire qu'elles ont fini, un démarrage échoué ne répond jamais.
- **Les agents.** Un plan de contrôle sans agent connecté est `UP`.

Conséquence sous Kubernetes : une **panne de base, ou un jeton Vault refusé, retire le pod du service** (disponibilité `DOWN`) **sans le redémarrer**
(la vivacité reste `UP` : un redémarrage ne répare ni l'un ni l'autre) ; une tâche figée sur une attente le redémarre. Avec Compose il n'y a que le contrôle de santé, donc un conteneur `unhealthy` veut dire l'un des trois.

### Métriques

`GET /actuator/prometheus` (format texte de Prometheus, `crates/vectispire-server/src/http/metrics.rs`) est le diagnostic de ce que les sondes ne disent pas. **Seul le détenteur de
`VECTISPIRE_METRICS_SCRAPE_TOKEN[_FILE]`, envoyé en jeton porteur, peut la lire** — ni session, ni clé d'API, ni clé d'agent — et sans la variable personne ne le peut : la réponse est le
401 de toute route sans identifiant. Elle n'est jamais délestée. Les étiquettes sont des modèles de route, jamais des chemins bruts. Les jauges à regarder dans un incident :
`vectispire_scans_queued` et `vectispire_scans_running` (la file), `vectispire_agents_known`, `…_enabled` et `…_online` (les agents), `vectispire_db_pool_open_connections`,
`…_idle_connections` et `…_max_connections` (le pool), `vectispire_http_requests_in_flight` face à `vectispire_http_max_in_flight` (la borne du délestage),
`vectispire_http_requests_shed_total` par `class` (`general`, `sign_in`, `agent_poll` : les refus de la [section 3](#3-un-503-et-le-délestage)),
`vectispire_agent_polls_waiting` et `vectispire_agent_poll_checks_skipped_total` (les attentes longues des agents, qui ne gardent aucun permis pendant
qu'elles attendent), `vectispire_http_requests_total` par statut et `vectispire_http_request_duration_seconds` (les latences). Une file de scans qui grossit avec `agents_online` à 0, c'est la
[fiche 4.6](#46-un-agent-qui-ne-réclame-plus-rien).

```bash
curl -s -H "Authorization: Bearer $(cat /chemin/du/jeton-de-scrape)" http://localhost:3180/actuator/prometheus | grep -E '^vectispire_(scans|agents|db_pool)'
```

## 3. Un `503`, et le délestage

Un `503` du plan de contrôle est l'une de cinq choses. Le corps est `application/problem+json` avec `code: "unavailable"`
(`ProblemCode::Unavailable`) et un `detail` qui les distingue :

| `detail` | Cause | `Retry-After` | Source |
|---|---|---|---|
| `The service is at capacity. Try again in a moment.` | **Délestage** : `VECTISPIRE_MAX_CONCURRENT_REQUESTS` requêtes (par défaut **quatre par connexion du pool**, 64 pour le pool de 16) sont déjà en cours — ou, sur une route de connexion, la borne propre à la connexion (un huitième de la première, au moins 4) est pleine | 1 s | `pipeline.rs` (`shed`) |
| `The service is busy. Try again in a few seconds.` | le pool de la base (`VECTISPIRE_DB_POOL_SIZE`, 16 par défaut) n'avait plus de connexion libre | 5 s | `error.rs` (`Busy::PoolExhausted`) |
| `The request needed longer than the database allows one statement, and was stopped.` | une requête SQL a dépassé `VECTISPIRE_DB_STATEMENT_TIMEOUT` (par défaut : le délai de la requête ; `0` aucun) | aucun | `error.rs`, `config.rs` |
| `The request took longer than 60 seconds and was stopped.` (ou `… its answer was abandoned; the change it asked for may still complete. Check before repeating it.`) | le **délai** : `VECTISPIRE_REQUEST_TIMEOUT` (60 s par défaut), ou `VECTISPIRE_LONG_REQUEST_TIMEOUT` (600 s) sur `LONG_ROUTES` — documents rendus et exports (y compris `GET /api/v1/audit-log/dossier.zip`), imports et téléversements (y compris les classeurs de modèles de checklist), imports de forges (`POST .../forge-connections/{id}/imports`), import du catalogue de règles (`POST .../rule-sets/catalogue`), conseiller IA et revue OWASP (`POST .../ai-advisor/explain/{issue,cve}`, `POST .../owasp-review`), et synchronisations threat-intel/EPSS (`POST .../threat-intel/sync`, `POST .../epss/sync`) | aucun | `pipeline.rs` (`deadline`, `LONG_ROUTES`) |
| `The request ran past … and was stopped; the change it asked for may be partly applied.` | un changement détaché a dépassé **deux fois** son délai et a été coupé (journal d'erreur `a detached change ran past its bound and was stopped`) | aucun | `pipeline.rs` (`DETACHED_FACTOR`) |

Aussi un 503, d'autres causes : `antivirus-unavailable` ([ClamAV](#42-clamav-absent-ou-signatures-périmées)) et un `unavailable` nommant Vault
([Vault](#41-vault-injoignable-ou-jeton-refusé)).

**Comment fonctionne le délestage** (`pipeline.rs`). Chaque requête prend un permis avant sa route. Quand il n'en reste aucun, la réponse est
le 503 ci-dessus *aussitôt* — il n'y a pas de file, parce qu'une file qui grossit finit avec toutes les requêtes en délai dépassé.
**La borne suit le pool** : non réglée, `VECTISPIRE_MAX_CONCURRENT_REQUESTS` vaut quatre fois `VECTISPIRE_DB_POOL_SIZE`. Une requête ne tient sa
connexion qu'une partie de sa vie, donc quelques-unes par connexion occupent le pool ; au-delà, elles ne font qu'attendre une connexion et payent
les dix secondes d'attente du pool avant leur 503. Jusqu'à la 2.0.0, la borne était une constante de 1 024 face à un pool de 16 : en saturation,
le test de charge a tenu 356 requêtes en cours, chaque liste prenait 10 à 17 s, et aucune requête n'a été délestée
([`LOAD_TEST_RUST.fr.md`](LOAD_TEST_RUST.fr.md) §3.4). Quatre classes (`pipeline::admission_of`) :

- les trois sondes et les métriques ne sont jamais délestées : une instance surchargée dit encore qu'elle est vivante ;
- **la connexion** (`/api/v1/auth/login`, `…/methods`, `…/mfa/verify`, `…/session/exchange`, le départ et le retour de l'authentification
  unique) a sa propre borne, un huitième de la générale et au moins 4 : une instance saturée laisse encore les personnes se connecter, et un
  afflux de connexions — chacune une dérivation de mot de passe — ne peut pas la prendre ;
- **l'attente longue de l'agent** (`GET /api/v1/agent/jobs`) est admise pour *attendre*, pas pour travailler : elle ne tient un permis de la
  borne propre aux agents (un huitième de la générale, au moins 4) que pendant qu'elle regarde la file, à une seconde d'intervalle, et aucun
  pendant qu'elle attend. Un regard que cette borne refuse — le premier compris — est sauté et compté (`vectispire_agent_poll_checks_skipped_total`),
  pas répondu 503 : l'attente continue et finit en 204 comme sur une file vide. Une attente n'est refusée à l'arrivée qu'au-delà de 16 attentes
  par permis général (1 024 par défaut, `vectispire_agent_polls_max_waiting`). Cinquante agents inactifs gardaient cinquante permis généraux
  pendant trente secondes chacun, et des personnes qui saturaient l'interface privaient les agents de la file ;
- tout le reste partage la borne générale.

Une requête qui peut changer quelque
chose (toute méthode sauf `GET`, `HEAD`, `OPTIONS`, `TRACE`) s'exécute dans une tâche à part et **garde son permis jusqu'à la fin du travail**,
pas jusqu'à l'envoi de sa réponse — de sorte qu'un client qui poste puis se déconnecte en boucle remplit la borne de changements abandonnés
et est délesté comme les autres. De plus, le retour OIDC `GET /login/oauth2/code/oidc` détache sa connexion et son écriture d'audit sur
`state.work.tasks` via `pipeline::detach_future` avec application du délai `Cut` (`single_sign_on.rs`), afin que les validations en base et
les entrées d'audit restent atomiques en cas de déconnexion du client. Une requête délestée écrit `a request was shed: the instance is at its limit` (warn, avec `limit` et `class`) et
compte dans `vectispire_http_requests_shed_total{class=…}`.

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
  ou une base lente. Les agents en attente n'y sont pour rien — ils ne gardent aucun permis pendant qu'ils attendent
  (`vectispire_agent_polls_waiting` les compte à part). Augmentez le pool selon la marge de la base, la borne le suit ; ne réglez
  `VECTISPIRE_MAX_CONCURRENT_REQUESTS` vous-même qu'après avoir trouvé la cause, et gardez-la à quelques fois le pool — une borne très au-dessus
  fait attendre les requêtes une connexion au lieu de les refuser, la latence même que ce délestage doit empêcher. Une rafale qui passe, c'est
  le délestage qui fait son travail ; les clients réessaient après `Retry-After`.
- *Des regards sautés qui montent* (`vectispire_agent_poll_checks_skipped_total`) : les agents regardent plus vite que l'instance ne sert leurs
  réclamations — le pool de la base est saturé (`…_idle_connections` à 0). Le travail est distribué en retard, pas perdu ; le remède est celui du
  pool ou de la base, comme pour *pool épuisé* ci-dessous. Des refus `class="agent_poll"` veulent dire plus d'attentes à la fois que le plafond :
  un client qui ouvre des attentes en boucle avec la clé d'un agent — révoquez la clé.
- *Des refus `class="sign_in"`* : plus de personnes (ou un script) qui se connectent à la fois qu'un huitième de la borne. Une rafale à neuf heures
  passe en quelques secondes ; un compte régulier, c'est un client qui boucle sur la connexion — le frein de connexion
  (`VECTISPIRE_SECURITY_LOGIN_ATTEMPTS_PER_WINDOW`) répond 429 par compte et par adresse, cette borne le reste.
- *Pool épuisé* : le pool est `VECTISPIRE_DB_POOL_SIZE` (16 par défaut, de 1 à 1000 ; `config.rs`). Une base lente retient les connexions, donc soignez d'abord la
  base ([fiche 4.3](#43-base-injoignable-ou-migrations-en-échec)) ; n'augmentez la taille que si la base a de la marge pour davantage de connexions.
  `vectispire_db_pool_open_connections`, `…_idle_connections` et `…_max_connections` le montrent ([métriques](#métriques)).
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
(`crates/vectispire-server/src/egress/kms.rs`, `Transit::start` ; `vectispire-rust/ARCHITECTURE.md`) :

```
Vault Transit at https://vault:8200 could not be reached for the reading of the Transit key: …
Vault Transit at https://vault:8200 refused the reading of the Transit key (HTTP 403): permission denied
Vault Transit at …  refused the reading of the Transit key (HTTP 404) — the key does not exist, or the mount is not a Transit engine
```

Arrêtent aussi le démarrage : `kms-type=vault` sans point d'accès ni jeton (`Vault KMS is configured … Refusing to start rather than falling
back to local encryption`), un `VECTISPIRE_ENCRYPTION_KMS_TYPE` autre que `local` ou `vault`, et `…_VAULT_TOKEN` avec `…_VAULT_TOKEN_FILE` tous
deux posés (`config.rs`, `vault_settings`).

**En marche.** Le jeton est **entretenu** : la tâche `vault-token` (`kms.rs`, `Transit::tend_token` ; listée dans `maintenance.rs`) le regarde chaque minute — elle relit
`VECTISPIRE_ENCRYPTION_VAULT_TOKEN_FILE` et adopte un nouveau jeton dès que Vault l'accepte (un jeton du fichier que Vault refuse est journalisé,
`Vault token: the token now in its file is not accepted by Vault; the one in use is kept`, et celui en usage est gardé), renouvelle le jeton à la moitié de sa vie et dit
quand elle ne peut pas (non renouvelable, à son TTL maximal). Un jeton que **Vault refuse** — expiré ou révoqué — est marqué, et :

- **`/actuator/health` et `/actuator/health/readiness` répondent `DOWN`** (`health: Vault refuses the token of its custody`, error), **`/actuator/health/liveness` non**
  (`routes/health.rs`) : le pod quitte le service et n'est pas tué. Vault *injoignable* ne fait pas cela — c'est la panne de Vault, rencontrée par chaque scellement et ouverture au fil de l'eau ;
- l'enregistrement d'un secret (connexion à une forge, secret de webhook, second facteur…) : refusé par un **503 `unavailable` nommant Vault**, la cause dans le journal seulement ;
  rien n'est jamais scellé en local à la place (`kms.rs` : `Vault did not seal a value; nothing was stored`) ;
- la lecture d'une valeur scellée par Vault : non ouverte, journal `a value sealed by Vault was not opened` ; un second facteur qui ne s'ouvre pas compte pour un mauvais code (la
  connexion est refusée) ; signer un document est refusé.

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
2. Posez le nouveau jeton là où l'instance le lit. **Dans un fichier** (`VECTISPIRE_ENCRYPTION_VAULT_TOKEN_FILE`, ou `/run/secrets/VECTISPIRE_ENCRYPTION_VAULT_TOKEN`), la tâche
   `vault-token` l'adopte dans la minute dès que Vault l'accepte — **sans redémarrage**, et la disponibilité repasse `UP`. Dans la variable, redémarrez l'instance : un redémarrage relit
   le jeton, et une instance qui garde un jeton mort s'arrête au démarrage.
3. Gardez le jeton en vie : un jeton renouvelable est renouvelé par la tâche à la moitié de sa vie ; un jeton qui ne peut l'être (non renouvelable, à son TTL maximal) doit être remplacé avant
   sa fin — le journal dit combien de temps il lui reste. La procédure, et ce qui peut mal tourner, sont dans [`KEY_ROTATION_RUST.fr.md`](KEY_ROTATION_RUST.fr.md).
4. **Ne mettez pas** `…KMS_TYPE=local` pour redémarrer : les valeurs scellées par Vault resteraient illisibles et les enregistrements suivants
   seraient scellés sous une clé locale (`config.rs`, commentaire de `vault_settings`). Si Vault lui-même est perdu, les valeurs scellées le sont
   avec lui ([`KEY_ROTATION_RUST.fr.md`](KEY_ROTATION_RUST.fr.md)).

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
`VECTISPIRE_DB_URL` absente est refusée au démarrage, en la nommant ([variables](#variables-dont-un-démarrage-a-besoin)).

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
  délibérément si la vôtre n'en offre pas, ou donnez sa CA dans `VECTISPIRE_DB_SSL_ROOT_CERT`, qui vérifie alors le certificat et le nom de l'hôte (`verify-identity`) ([`SWITCH_TO_RUST.fr.md`](SWITCH_TO_RUST.fr.md)).
  Sans CA ni mode `verify-*`, le démarrage journalise `the database's certificate is not checked` en avertissement, sauf si la base est sur la même machine.
- Une migration refusée pour **privilèges** : le compte de l'application n'a aucun droit sur le schéma, par conception ; lancez `vectispire upgrade-schema` sous le compte
  propriétaire, qui applique ce qui manque, puis démarrez (`SWITCH_TO_RUST.fr.md`, « Upgrading »). Le statut de sortie `1` est une connexion ou une migration échouée,
  `2` un réglage refusé.
- Une migration **échouée à mi-chemin** : ne modifiez pas la table d'historique. Restaurez la sauvegarde faite avant la montée de version
  ([`BACKUP_AND_RESTORE_RUST.fr.md`](BACKUP_AND_RESTORE_RUST.fr.md)) et signalez le nom de la migration et le journal.
- La chaîne d'audit est dans la base ; une restauration ramène la base **avec les clés du jour de la sauvegarde** et **laisse le miroir
  d'audit vivant en place** (`VECTISPIRE_AUDIT_MIRROR`) : restaurés ensemble, le miroir et la table s'accordent par construction et ce que la
  restauration a perdu ne laisse aucune trace ([`BACKUP_AND_RESTORE_RUST.fr.md`](BACKUP_AND_RESTORE_RUST.fr.md#4-vérifier-une-restauration)).

### 4.4 Erreur MySQL 1615 sous un cache de définitions de tables trop petit

**Symptôme.** Une écriture échoue par un 500 que rien dans la requête n'explique. La cause est l'erreur **1615** de MySQL, « Prepared statement needs to be
re-prepared » : une définition de table a été évincée du cache du serveur entre la préparation d'une requête et son exécution ; MySQL prépare lui-même de nouveau trois
fois, puis renonce (`crates/vectispire-storage/src/eviction.rs`). Cela arrive quand le `table_definition_cache` du serveur est plus petit que son ensemble de
travail — un serveur partagé entre beaucoup de schémas, ou une écriture qui ouvre une table et toutes celles dont les clés étrangères la nomment (neuf nomment
`t_user`, une `t_api_key`).

**Ce que fait le code.** Toute écriture qui peut la rencontrer est rejouée, **six tentatives en tout**, en transaction entière, avec une pause qui double de 25 ms à 400 ms entre elles,
tirée au hasard entre la moitié et la totalité de son pas pour que des écritures qui ont rencontré la même rafale ne reviennent pas ensemble (`rerun_on_eviction`, `ATTEMPTS = 6`,
`FIRST_PAUSE` ; rien de la requête n'a tourné quand 1615 est levée). Rejouer n'aide pas une forme de requête, la
**suppression préparée dans une table que d'autres référencent** (un compte, une clé d'API, une équipe, un projet, un identifiant de dépôt, une cible) : dès que les
tables ouvertes remplissent à elles seules le cache de définitions — `table_open_cache` vaut 4000 par défaut, `table_definition_cache` 2000 —, elle échoue à chaque
tentative. Ces suppressions sont envoyées en texte plutôt que préparées, ce que MySQL ne refuse pas par 1615 ; un test de `eviction.rs` y veille. Un 1615 occasionnel est donc absorbé ; un 500 qui atteint l'utilisateur veut dire que les six tentatives, étalées sur presque une seconde, l'ont toutes rencontrée.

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
| **Le répertoire temporaire** (les clones, les répertoires de travail du SBOM et du recensement sont sous `std::env::temp_dir()` ; `TMPDIR` vaut `VECTISPIRE_WORK_DIR` dans la surcouche Compose, `/tmp` dans le chart) | les clones et analyses du worker intégré et de l'agent échouent | `crates/vectispire-scanning/src/clone.rs`, `dependencies.rs` |
| **Le volume des signatures de clamd** (`vectispire_clamav_db`) | freshclam ne peut plus mettre à jour : les signatures vieillissent sans bruit ([4.2](#42-clamav-absent-ou-signatures-périmées)) | `docker-compose.yml` |
| **Le disque du moteur de conteneurs** (images de scanners, 3 Go de base de vulnérabilités au premier usage) | les scans ne peuvent plus tirer ni lancer | `vectispire-rust/scripts/test-docker.sh` (commentaire) |

**Confirmer.**

```bash
df -h                                          # sur l'hôte, et sur le point de montage de chaque volume
docker system df                               # images, conteneurs, volumes
docker compose exec control-plane df -h /var/lib/vectispire/work   # le répertoire des clones (`VECTISPIRE_WORK_DIR`) ; avec Helm c'est `/tmp`, un volume de 1Gi (`tmpSize`)
docker compose logs control-plane | grep -E 'could not be mirrored|No space left'
```

**Remède.** Libérez d'abord de la place sur le volume (`docker image prune`, vieilles images, journaux tournés), puis redémarrez ce qui s'est arrêté. Les entrées
qui n'ont pas pu être miroitées pendant que le disque était plein **ne sont pas réécrites** (le code journalise et passe : je n'ai trouvé aucun rejeu), donc après
un tel incident conservez les lignes de journal avec leurs identifiants d'entrée et vérifiez ensuite la chaîne d'audit ; puis faites une sauvegarde neuve de la base et du
miroir ([`BACKUP_AND_RESTORE_RUST.fr.md`](BACKUP_AND_RESTORE_RUST.fr.md)). Sur le volume MySQL lui-même, ne supprimez pas de fichiers du répertoire de données à la main.

### 4.6 Un agent qui ne réclame plus rien

**Symptôme.** Des scans restent `pending` ; l'écran des agents le montre, ou ne le montre plus, comme vivant.

**Ce que fait le protocole** (`crates/vectispire-server/src/routes/platform/agent.rs`, `dispatch.rs`, `crates/vectispire-agent/src/`). L'agent interroge en attente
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
`Check VECTISPIRE_AGENT_TOKEN`), **ne sert pas son contrat**, ou le certificat du lien n'est pas de confiance (`VECTISPIRE_TLS_CA_BUNDLE`). Le contrat est une **plage** : le plan de contrôle sert
les agents de `OLDEST_SERVED` à `CURRENT` (`crates/vectispire-domain-platform/src/agent.rs` ; **de 1 à 1** dans cet arbre, donc un seul numéro, et un changement que l'agent précédent ne comprendrait pas se fait
en deux versions). Un agent hors de la plage reçoit **409** `conflict`, à deux endroits : au **hello** (`This agent speaks contract "…" and Vectispire serves contract …`) et, pour un agent
resté en marche à travers une mise à jour, à la **réclamation** (`This agent last announced contract "…" … so no work is handed to it` ; refusé avant que rien ne sorte de la file, donc aucun scan ne lui
est loué). Les deux terminent l'agent. La phrase nomme le remède : *Update the agent* s'il est plus ancien (ou ne s'est jamais annoncé), *Upgrade the control plane first, then its agents* s'il
est plus récent (`Refusal::remedy`). Les autres erreurs sont un tour perdu, journalisé `could not claim: …`, réessayé après `VECTISPIRE_AGENT_RETRY_DELAY`.

Un scan dont l'agent est mort retourne dans la file : la tâche `lease-reclaim` le remet ou le fait échouer une fois ses tentatives épuisées, et le battement de l'agent
renouvelle le bail (`POST /api/v1/agent/jobs/{id}/heartbeat`, 409 si le bail a été repris). Si cette tâche boucle en panne, **la disponibilité (`/actuator/health`) est `DOWN`**, et si elle est bloquée la vivacité aussi (section 2) : un scan coincé avec une sonde `DOWN` commence là.

**Confirmer.**

```bash
docker compose logs agent | grep -E 'could not claim|executor cannot|scan claimed|refused|contract'   # le côté de l'agent
docker compose logs control-plane | grep -E 'lease-reclaim|background jobs'                          # la tâche, dans le journal du plan de contrôle
curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $AGENT_TOKEN" \
  "https://vectispire.example.org/api/v1/agent/jobs?wait=0"                                           # 200 une tâche, 204 aucune, 401 clé refusée
```

Traitez `$AGENT_TOKEN` en secret : cette réclamation prend un scan s'il en attend un. Préférez lire l'écran des agents.

**Remède.** 401 → donnez à l'agent la clé que connaît le plan de contrôle (l'enregistrement, puis `VECTISPIRE_AGENT_TOKEN[_FILE]`). Contrat refusé (409) → faites ce que dit la phrase : mettez l'agent à jour, ou
montez d'abord le plan de contrôle. Exécuteur à l'arrêt → réparez l'exécuteur (le démon Docker, ou l'espace de noms de l'exécuteur Kubernetes) ; l'agent réclame de nouveau à la
prochaine interrogation de ses exécuteurs. Étiquettes ou concurrence → ajustez-les (la limite parvient à l'agent dans `x-vectispire-max-concurrent`). `lease-reclaim` en échec → cherchez
son erreur dans le journal du plan de contrôle, redémarrez-le si la tâche est bloquée. Après un arrêt, l'agent attend `VECTISPIRE_AGENT_DRAIN_TIMEOUT` ses scans en cours et déclare le reste
en échec transitoire : ils se remettent en file d'eux-mêmes.

## 5. Rotation des clés, et données personnelles

- **Faire tourner `ENCRYPTION_KEY`** : mettez la nouvelle clé dans `ENCRYPTION_KEY`, l'ancienne dans `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS`, comptez ce qui reste, lancez
  `vectispire reseal-secrets` (`--check` compte sans écrire ; il scelle sous la clé courante toute valeur qu'une clé précédente ouvre encore, et sous la garde de Vault
  déplace les valeurs locales dans Vault, en résolvant les points d'accès Vault Transit par nom DNS via `SystemResolver` + `outbound_settings` tout en continuant de
  refuser les points réservés de la base), puis retirez l'ancienne clé. Une valeur qu'aucune clé n'ouvre est dite et jamais touchée. La procédure complète est
  [`KEY_ROTATION_RUST.fr.md`](KEY_ROTATION_RUST.fr.md) ; `GET /actuator/encryption` (session d'administrateur) dit si elle est finie.
- **Le jeton Vault** : [fiche 4.1](#41-vault-injoignable-ou-jeton-refusé) et [`KEY_ROTATION_RUST.fr.md`](KEY_ROTATION_RUST.fr.md).
- **Données personnelles** — ce qui est gardé sur les personnes, combien de temps, et comment les données d'un compte sont effacées à sa suppression sans casser la chaîne d'audit :
  [`PERSONAL_DATA.fr.md`](PERSONAL_DATA.fr.md).

## Écarts connus entre la documentation et le code

Aucun connu à la rédaction. Les précédents — les sondes et la surcouche Compose, puis la clé et l'URL de base qui n'étaient pas exigées, la taille fixe du pool et l'absence de métriques —
ont été corrigés dans le code ; là où le code et cette page se contredisent, le code a raison : dites-le.
