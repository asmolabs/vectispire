# Installation

Vectispire, c'est deux processus et une base de données : un plan de contrôle Spring Boot qui
sert l'API et l'interface compilée, et — facultativement — un ou plusieurs agents distants. Une
installation sur une seule machine n'a besoin ni de l'agent ni d'aucune configuration d'agent.

## Prérequis

| Prérequis | Pourquoi |
|---|---|
| **Docker**, démarré et joignable | Chaque scanner s'exécute comme un conteneur éphémère que Vectispire demande à un démon Docker de démarrer — à travers un proxy de socket dans la composition, voir ci-dessous. Ce n'est pas facultatif : il y a un seul moteur de scan, et c'est Docker. |
| **MySQL 8.4 LTS ou 9.x** | Le moteur supporté, aux deux versions qu'exerce la campagne d'intégration — 8.4, la branche que livre la composition, et 9.x. Une autre version de MySQL peut démarrer ; rien ne la vérifie. Le moteur est lu depuis l'URL JDBC ; il n'y a pas de réglage de dialecte séparé. PostgreSQL démarre encore, mais n'est plus testé et ne fera pas partie de 1.0 ([décision 0043](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/fr/decisions/0043-what-1-0-promises.md) §3). |
| **Git** | Vectispire clone ce qu'il analyse. |
| **Rust / Docker** | Uniquement si vous construisez depuis les sources plutôt que d'exécuter les images publiées (`ghcr.io/asmolabs/vectispire:2.0.0-rc.1`). |

!!! warning "Accès à un démon Docker"
    Vectispire exécute ses scanners en conteneurs, il lui faut donc joindre un démon — mais
    **il ne monte pas le socket**. La composition place un `docker-socket-proxy` devant, sur un
    réseau interne, et pointe le plan de contrôle dessus via `DOCKER_HOST`. Rien à configurer
    de votre côté, aucun groupe `docker` à rejoindre.

    Hors compose, directement contre un démon ? Là, l'utilisateur doit bien avoir accès à
    `/var/run/docker.sock`, et sous Linux cela signifie généralement le groupe `docker`. Sans
    cela, chaque scan échoue au premier conteneur.

    Le démon désigné par `DOCKER_HOST` et chaque hôte de l'URL JDBC sont **réservés** : aucun
    webhook, serveur d'IA, collecteur SIEM ou connexion forge ne peut les viser, quelle que soit la
    politique. Dans un pod Kubernetes, le service d'API du cluster l'est aussi
    (`KUBERNETES_SERVICE_HOST` et `KUBERNETES_SERVICE_PORT`, donnés à chaque pod), ainsi que les
    ports 6443 et 10250 sur toute adresse — ceux du serveur d'API et des kubelets eux-mêmes, sur des
    adresses de nœuds qu'aucune variable ne nomme ([Kubernetes](#kubernetes) dit ce qui en revient
    à la NetworkPolicy). Le
    plan de contrôle **refuse donc de démarrer** s'il ne sait pas lire ces hôtes — un
    `DOCKER_HOST` qui n'est ni `unix://`, ni `npipe://`, ni `tcp://`, `http://` ou `https://`, ou
    une URL JDBC dont les hôtes ne figurent pas dans la chaîne (`jdbc:mysql+srv://`). Les URL à
    plusieurs hôtes ou de réplication, la forme MySQL `address=(host=…)` et les noms d'hôte avec
    un tiret bas sont lus ; pour MySQL, le port 33060 du protocole X est réservé à côté du port
    classique.

!!! danger "Un seul hôte, un seul rayon d'impact"
    Avec le worker intégré actif — le défaut — le processus qui peut créer des conteneurs est
    celui qui détient `ENCRYPTION_KEY`, et l'accès au démon vaut root sur cet hôte. Le proxy
    réduit ce que l'on peut demander au démon ; il ne sépare pas les deux. Au-delà d'une
    installation mono-équipe, faites tourner un **agent distant** et posez
    `VECTISPIRE_EMBEDDED_WORKER=false` sur le plan de contrôle. Voir la
    [décision 0018](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/fr/decisions/0018-the-docker-socket-is-never-mounted.md).

## Le chemin le plus court : Docker Compose

```bash
cp .env.example .env      # puis éditez-le — voir ci-dessous
docker compose up -d
```

`.env.example` laisse ses quatre secrets vides — `MYSQL_PASSWORD`, `MYSQL_ROOT_PASSWORD`,
`ENCRYPTION_KEY` et `VECTISPIRE_BOOTSTRAP_PASSWORD` — et `docker compose up` s'arrête tant que chacun
n'a pas de valeur. Générez-les plutôt que de les taper :

```bash
openssl rand -base64 32   # ENCRYPTION_KEY
openssl rand -base64 24   # chacun des trois mots de passe
```

Cela démarre MySQL et le plan de contrôle sur `http://localhost:3180`. Pour lancer aussi
un agent distant dédié :

```bash
docker compose --profile with-agent up -d
```

L'agent ne joint le plan de contrôle qu'en TLS, par un proxy du profil (`agent-tls`) dont le
certificat est émis par une AC privée créée au premier démarrage — voir
[Agents](../administration/agents.md#en-executer-un).

!!! info "Ce que la composition tient à part"
    - **Les secrets arrivent en fichiers.** `MYSQL_PASSWORD`, `MYSQL_ROOT_PASSWORD`,
      `ENCRYPTION_KEY`, `VECTISPIRE_BOOTSTRAP_PASSWORD`, `VECTISPIRE_SIGNING_KEY` et
      `VECTISPIRE_OIDC_CLIENT_SECRET` se lisent toujours dans `.env`, mais Compose les remet aux
      conteneurs en fichiers sous `/run/secrets/`, pas en environnement : l'environnement d'un
      conteneur est ce que `docker inspect` rend à quiconque parle au démon. Les deux derniers sont
      facultatifs et restent déclarés dans `.env` quand ils ne servent pas — vides, et aucun fichier
      n'est monté ; un `.env` qui ne les déclare pas arrête `docker compose up` avec un message qui
      nomme la variable. **À la mise à jour :** ajoutez les deux lignes, et sortez le secret du
      client OIDC de `.env.oidc`, dont les valeurs arrivent toujours dans l'environnement.
    - **La base ne répond qu'au plan de contrôle.** Elle vit sur un réseau interne avec le seul
      plan de contrôle et ne publie aucun port — un port lié à `127.0.0.1` reste joignable depuis
      tous les autres conteneurs de l'hôte. Pour une session SQL :
      `docker compose exec db mysql -u vectispire -p vectispire`.
    - **L'agent atteint l'API et son propre proxy du démon, rien d'autre** — ni la base, ni le
      proxy du plan de contrôle.
    - **Aucun réglage ne peut viser le proxy du démon ni la base.** Une URL d'Ollama, de webhook,
      de SIEM ou de tracker qui nomme l'un d'eux est refusée, quelle que soit la politique de
      destination.

!!! warning "Les analyses vivent dans un répertoire de l'hôte, au même chemin dans le conteneur"
    Chaque analyseur est un conteneur que lance le **démon**, et le démon résout les répertoires
    qu'il y monte **sur son propre hôte** — pas dans le conteneur du plan de contrôle. L'espace de
    travail d'une analyse (le clone, le SBOM, le rapport de secrets le temps qu'elle tourne) et la
    base de vulnérabilités sont donc créés dans `VECTISPIRE_WORK_DIR` — `/var/lib/vectispire/work`
    par défaut — que la composition monte dans le plan de contrôle **au même chemin absolu** et
    remet à l'utilisateur de l'image (1000:1000, mode 0700) par le service ponctuel `work-dir` avant
    que le plan de contrôle démarre. Le profil `with-agent` fait de même pour l'agent avec
    `VECTISPIRE_AGENT_WORK_DIR` (`/var/lib/vectispire/agent-work`).

    - Le disque qui le porte contient la base du rapprocheur, quelque 3 Go, et le clone de chaque
      analyse en cours.
    - Changez le chemin dans `.env` si vous le souhaitez, jamais à un seul des deux endroits : le
      montage est `chemin:chemin` à dessein.
    - **Hors de cette composition** — votre propre fichier Compose, Kubernetes, `docker run` —
      montez un répertoire de l'hôte au même chemin et faites-y pointer le répertoire temporaire de
      la JVM (`JDK_JAVA_OPTIONS=-Djava.io.tmpdir=<chemin>`). Laissé au `/tmp` du conteneur, chaque
      analyseur reçoit un répertoire vide et chaque analyse échoue.
    - **Le même répertoire porte le home du processus**, `home/` en dessous (`-Duser.home`). C'est
      là que les clés d'hôte des forges sont inscrites, `home/.ssh/known_hosts`, et conservées d'un
      redémarrage à l'autre ; l'agent a le sien sous `VECTISPIRE_AGENT_WORK_DIR`. Pour les épingler
      à l'avance, voir [En SSH : la clé d'hôte de la forge](../guide/repositories.md#ssh-host-keys).
      Les images tournent en 1000 sans compte de ce numéro et portent `HOME=/home/vectispire`, si
      bien qu'un simple `docker run` a lui aussi un home inscriptible — mais dans la couche propre
      du conteneur, perdue avec lui : un hôte qui y est inscrit est rencontré à nouveau comme
      nouveau après une recréation, et sous `--read-only` le home ne peut pas être écrit du tout.
      Hors de cette composition, ajoutez aussi `-Duser.home=<chemin>/home` à `JDK_JAVA_OPTIONS`,
      ou montez un volume sur `/home/vectispire` ; l'option l'emporte sur le `HOME` de l'image.
    - **Votre propre `~/.ssh` n'est pas monté**, et `VECTISPIRE_HOST_SSH` vaut `false` ici :
      attachez une clé de déploiement à chaque dépôt privé. La composition le montait en lecture
      seule, là où le processus ne le lisait jamais — et l'eût-il lu, il aurait remis toutes vos
      clés au processus qui détient `ENCRYPTION_KEY`.
    - Sous Docker Desktop, le chemin est dans sa machine virtuelle, pas sur votre Mac ou votre PC,
      et c'est ce qu'il faut : les deux côtés du montage s'y trouvent.

La composition tire deux images publiées : rien ici ne demande de JDK ni de cache Gradle.

```
ghcr.io/asmolabs/vectispire:1.0.0-rc.1
ghcr.io/asmolabs/vectispire-agent:1.0.0-rc.1
```

Elles sont publiques — ni identifiant, ni jeton. Pour en tirer une seule,
`docker pull ghcr.io/asmolabs/vectispire:1.0.0-rc.1` ; et lisez
[Vérifier une release](#verifier-une-release) avant de l'exécuter.

## Avant le premier démarrage

La plupart des réglages vivent dans la base de données et s'éditent depuis **Réglages** une
fois l'application lancée. Quatre choses doivent être justes *avant* le premier démarrage,
parce qu'elles sont nécessaires pour atteindre cet écran.

### La base de données

```bash
VECTISPIRE_DB_URL=jdbc:mysql://localhost:3306/vectispire
VECTISPIRE_DB_USER=vectispire
VECTISPIRE_DB_PASSWORD=…
```

Cette URL est aussi la valeur par défaut. PostgreSQL n'est plus testé ; une installation existante qui
l'utilise pointe la même variable dessus — `jdbc:postgresql://localhost:5432/vectispire` — et prévoit son
passage à MySQL avant 1.0. Un réglage du serveur MySQL compte si vous utilisez des [plugins de rapport](../administration/report-plugins.fr.md)
sur de grands projets : au `max_allowed_packet` par défaut (64 Mio), l'export d'un rapport est gardé jusqu'à
environ 32 Mio, et `--max-allowed-packet=160M` rétablit toute la borne de 64 Mio.

Le schéma appartient aux **migrations Flyway**, appliquées au démarrage. Il n'y a pas de
commande de migration séparée à lancer, et `ddl-auto` est à `validate` délibérément : un schéma
synthétisé depuis les entités n'est pas celui que la production reçoit, donc tester contre lui
laisserait passer une migration fautive.

### La clé de chiffrement

Vectispire chiffre les secrets qu'il détient — les clés de déploiement avant tout.
**L'enregistrement d'un secret est refusé tant qu'aucune clé n'est posée.**

```bash
ENCRYPTION_KEY_FILE=/run/secrets/vectispire-encryption-key
```

Préférez `ENCRYPTION_KEY_FILE` à `ENCRYPTION_KEY` en production : un fichier est ce qu'un
secret Docker ou Kubernetes monte, et il garde la valeur hors de `/proc/<pid>/environ`, de
`docker inspect` et des journaux de votre orchestrateur. Poser les deux est refusé. Un chemin
qui ne résout pas arrête l'application plutôt que de la démarrer sans clé.

**Une clé que n'importe qui pourrait calculer arrête le démarrage.** Générez-la avec
`openssl rand -base64 32`. Une phrase de passe est acceptée aussi, à partir de 20 caractères : elle
est étirée par scrypt sous un sel identique pour toutes les installations, si bien qu'une phrase courte
est à portée de devinette pour quiconque détient une copie de la base. Le paramètre fictif d'un modèle
(`CHANGE_ME`, `change-me`, `replace me`…, quelles que soient la casse et l'écriture) ou une phrase de
moins de 20 caractères est refusé, avec un message qui dit lequel et comment en sortir : une
installation qui a déjà scellé des secrets sous une telle valeur les garde lisibles en la posant dans
`VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS` à côté d'une nouvelle clé, puis en
[faisant tourner la clé](../administration/maintenance.fr.md#faire-tourner-la-cle-de-chiffrement).
Les clés précédentes ne sont pas contrôlées : ce sont elles qu'une rotation quitte.

Voir [Rotation et purge](../administration/maintenance.md) pour la changer plus tard.

### Le premier compte {#the-first-account}

Il n'y a pas de page d'inscription. Le premier compte vient de variables d'amorçage, et le
SUPERUSER est créé quand la table des utilisateurs est vide :

```bash
VECTISPIRE_BOOTSTRAP_USERNAME=admin
VECTISPIRE_BOOTSTRAP_PASSWORD=<au moins 12 caractères>
```

Dès qu'un compte existe, les deux variables sont ignorées. Changez ce mot de passe à la
première connexion.

## Où l'exécuter

**Vectispire est conçu pour un réseau interne, pas pour l'Internet public.** C'est une console
d'exploitation destinée à une équipe qui a déjà accès au code qu'elle analyse, et sa conception
suppose que quiconque peut atteindre la page de connexion est quelqu'un à qui vous auriez donné
un compte de toute façon.

Cette hypothèse est portante, donc autant l'énoncer clairement plutôt que de la laisser déduire
des valeurs par défaut :

- Le plan de contrôle publie le port `3180` sur la **boucle locale seulement** (`127.0.0.1`) de son
  hôte, depuis la 2.0.0-rc.1. Le port est en HTTP simple : publié sur toutes les interfaces, il
  portait en clair mots de passe, sessions et clés des agents à tout le réseau — et un agent sur un
  autre hôte refuse de toute façon le HTTP simple. Placez un proxy TLS sur l'hôte devant lui ;
  ne réglez `VECTISPIRE_PUBLISH_ADDRESS=0.0.0.0` que sur un réseau où le clair est acceptable, en
  sachant qu'un hôte doté d'une adresse publique sert alors Vectispire à Internet dès qu'il démarre.
  La base de données ne publie aucun port — pas même en loopback, que les autres conteneurs de
  l'hôte joindraient encore.
- Un utilisateur connecté capable d'enregistrer un dépôt peut faire cloner au plan de contrôle
  une URL qu'il a choisie. C'est le produit qui fonctionne comme prévu, et c'est aussi pourquoi
  *qui peut se connecter* est la frontière qui compte le plus.

Si l'hôte est joignable depuis l'extérieur de votre réseau, mettez-le derrière quelque chose —
un VPN, un proxy qui authentifie, ou une règle de pare-feu — avant toute autre chose. Si vous
terminez TLS devant lui, nommez le proxy dans `VECTISPIRE_TRUSTED_PROXIES` (`vectispire.security.trusted-proxies`) ; laissée
vide, la limitation de débit compte l'adresse du proxy plutôt que celle de l'appelant, et cesse
de protéger qui que ce soit.

### Deux réglages qui changent avec la taille de l'installation

| Réglage | Défaut | Le changer quand |
|---|---|---|
| `VECTISPIRE_HOST_SSH` | `true` | **Plus d'une équipe partage l'installation.** Avec le repli actif, un dépôt sans clé propre est cloné avec l'identité `~/.ssh` de l'hôte — donc ajouter une URL suffit à faire cloner Vectispire sous cette identité. Sur une installation mono-équipe, la clé de l'hôte atteint déjà toutes les cibles et le repli ne coûte rien ; sur une installation partagée, mettez-le à `false` et attachez une clé de déploiement par dépôt. Le `docker-compose.yml` livré le met à `false` et ne monte aucun `~/.ssh` : dans son conteneur, il n'y a pas de clé d'hôte sur laquelle se replier. |
| Secret du webhook entrant (`ticket_webhook_secret`) | vide | **Vous branchez un webhook de tracker.** Celui-ci n'est pas une variable d'environnement : c'est un réglage en base, posé dans **Paramètres → Tickets → Secret du webhook entrant** et stocké chiffré. Tant qu'il est vide, la route de webhook refuse chaque appel par un `403` qui dit que le webhook n'est pas configuré, ce que le tracker affiche dans son journal de livraison — la route ne peut pas porter de session, le secret est donc toute son authentification. Posez la même valeur dans le tracker. Une livraison n'est traitée qu'une fois sur trente jours, et la décision qu'elle porte est mise en file pour approbation au lieu d'être appliquée ; voir [Tickets](../integrations/ticketing.md#inbound-webhook). |

Les deux sont consignés avec leur raisonnement dans le modèle de menaces du projet.

### Une seule instance du plan de contrôle {#one-instance}

**Exécutez un seul plan de contrôle.** Une seconde instance sur la même base — un second réplica sur
Kubernetes, un second conteneur dans la même composition — n'est pas prise en charge en 1.0
([décision 0043](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/fr/decisions/0043-what-1-0-promises.md) §4).
Le code est écrit pour plusieurs, et trois mécanismes sont ce sur quoi deux instances s'appuieraient :

- **les tâches de maintenance**, que chaque instance exécute : chacune est écrite pour supporter de
  tourner deux fois, et celles qui ne doivent tourner qu'une fois — planifier les scans — élisent un
  meneur par un bail en base ;
- **le verrou de la chaîne d'audit** : chaque entrée est écrite sous un verrou sur la tête de la
  chaîne, pour que deux écrivains ne la fassent jamais bifurquer ;
- **l'outbox** : le relais réclame chaque notification avant de la livrer, pour que deux instances ne
  l'envoient pas deux fois.

Chacun est testé sur MySQL par deux sessions ou deux fils d'exécution ; **aucun par deux applications
en marche**. Une garantie qu'aucune vérification n'exécute n'est pas une garantie que nous promettons :
la haute disponibilité est un objectif de 1.x, avec sa propre décision une fois que deux instances
auront tourné ensemble dans un test. D'ici là, une seconde instance est à vos risques, et un défaut
qu'elle seule révèle n'est pas traité comme tel.

## Kubernetes {#kubernetes}

Une chart Helm est livrée dans [`deploy/helm/vectispire/`](https://github.com/asmolabs/vectispire/tree/main/deploy/helm/vectispire).
Elle suit la [décision 0038](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/fr/decisions/0038-deploying-on-kubernetes.md).
Elle déploie :

- le plan de contrôle, qui sert aussi l'interface ;
- son Ingress ;
- le volume du miroir d'audit.

Elle ne déploie **ni** la base **ni** les Secrets, qui sont les vôtres. Elle ne lance elle-même aucun
conteneur : **chaque scan tourne sur un agent**. Les agents tournent sur un hôte Docker hors du
cluster (recommandé), ou dans le cluster, en pods, sur option.

!!! warning "Les plugins de rapport ne sont pas encore disponibles sur Kubernetes"
    Un [plugin de rapport](../administration/report-plugins.fr.md) tourne sur le point d'accès Docker
    du plan de contrôle lui-même, et un pod n'en a pas. Les demandes répondent
    `409 report-executor-unavailable` jusqu'à ce qu'une version ultérieure sache joindre un démon
    distant. Les rapports et exports intégrés ne sont pas concernés : l'application les produit
    elle-même.

### Le serveur de base de données

MySQL 8.4 LTS ou 9.x, ou PostgreSQL 17 ou 19, installé et sauvegardé à part. La chart pointe vers lui :

- **Une URL JDBC, un seul hôte.** `jdbc:mysql://mysql.example.org:3306/vectispire` ou
  `jdbc:postgresql://…`. Une URL qui liste plusieurs hôtes, ou `mysql+srv`, est refusée au démarrage :
  Vectispire doit connaître l'adresse de la base pour empêcher les webhooks de l'atteindre. Les mots de
  passe des comptes viennent de Secrets, appliqués à une URL `jdbc:` seulement ; la chart refuse la forme
  propre à sqlx (`mysql://utilisateur:motdepasse@…`).
- **TLS.** Ajoutez `sslMode=VERIFY_IDENTITY` à l'URL. Si le certificat du serveur vient d'une autorité
  privée, rangez cette autorité en PEM dans un Secret nommé par `database.caCert`.
- **Deux comptes.** Le propriétaire du schéma, qui peut le modifier, et celui de l'application, qui ne
  fait que lire et écrire des lignes. Créez-les avec les instructions de
  [Comptes de base de données et leurs privilèges](https://github.com/asmolabs/vectispire/blob/main/docs/fr/SWITCH_TO_RUST.fr.md).
  Avant chaque démarrage, un conteneur d'initialisation met le schéma à jour sous le propriétaire, seul à
  recevoir son mot de passe ; le plan de contrôle sert ensuite sous le compte de l'application.
- **`max_allowed_packet` d'au moins `160M`** (MySQL). Les exports de rapport voyagent en hexadécimal, au
  double de leur taille.
- **UTC** : `default_time_zone = '+00:00'` (MySQL). Certaines colonnes ont `CURRENT_TIMESTAMP` pour défaut,
  que le serveur évalue dans le fuseau de la session. Ne fixez pas `TZ` sur le pod.
- **Sauvegardez avant chaque mise à jour.** Les migrations n'ont pas de retour arrière. Revenir en
  arrière, c'est restaurer la sauvegarde et l'empreinte de l'image précédente. Le passage depuis la
  version précédente est exécuté à chaque changement, sur une base qui contient des données et qui se
  relit ensuite à l'identique.

### Installer

```bash
kubectl create namespace vectispire
kubectl -n vectispire create secret generic vectispire-database \
  --from-literal=password='<le mot de passe du compte de l'application>'   # gitleaks:allow
kubectl -n vectispire create secret generic vectispire-database-owner \
  --from-literal=password='<le mot de passe du propriétaire du schéma>'   # gitleaks:allow
kubectl -n vectispire create secret generic vectispire-keys \
  --from-literal=encryption-key="$(openssl rand -base64 32)" \
  --from-literal=bootstrap-password="$(openssl rand -base64 24)"   # gitleaks:allow
kubectl -n vectispire create secret tls vectispire-tls --cert=tls.crt --key=tls.key

cp deploy/helm/vectispire/values.example.yaml mes-valeurs.yaml   # à adapter, avec les condensats d'images de la version
helm install vectispire deploy/helm/vectispire -n vectispire -f mes-valeurs.yaml
```

**Dans un namespace qui vous est attribué.** Quand vous ne pouvez écrire que dans un namespace, sautez
`kubectl create namespace` et installez-y avec `-n <votre namespace>` : la chart ne crée rien à
l'échelle du cluster et, sans agents, tout ce qu'elle produit y atterrit. Des agents dans le cluster
demandent deux valeurs de plus, voir plus bas.

**Sauvegardez la clé de chiffrement** hors du cluster. Elle déchiffre chaque clé de déploiement et
chaque jeton que Vectispire détient ; un cluster reconstruit sans elle détient des secrets que
personne ne peut lire.

Fixez aussi une **clé de signature** (`secrets.signingKey`, PEM PKCS#8 P-256) : en 0.10.0, une
installation qui n'en a pas répond 500 à son premier dossier de preuves (corrigé dans la
0.11.0). Gardez-la : pour la remplacer, suivez
[Faire tourner la clé de signature des documents](../administration/maintenance.fr.md#faire-tourner-la-cle-de-signature-des-documents),
qui garde vérifiables les documents signés avant.

La chart refuse de se rendre sans ses valeurs obligatoires, et dit laquelle manque. La liste complète
est dans le [README](https://github.com/asmolabs/vectispire/blob/main/deploy/helm/vectispire/README.md)
de la chart.

**Vos valeurs sont validées avant que quoi que ce soit soit déployé.** La chart livre un
`values.schema.json`, que `helm install`, `helm upgrade`, `helm lint` et `helm template` vérifient tous
en premier : une clé mal orthographiée, une valeur du mauvais type, une valeur obligatoire laissée vide
ou une image sans son empreinte `sha256:` arrête la commande, et rien n'atteint le cluster. Le refus
nomme la valeur par son chemin :

```text
Error: values don't meet the specifications of the schema(s) in the following chart(s):
vectispire:
- at '/auditMirror': additional properties 'storageClass' not allowed
```

Ici, `storageClass` voulait dire `storageClassName` ; sans la vérification, la clé aurait été ignorée et
la valeur par défaut gardée. `helm lint deploy/helm/vectispire -f mes-valeurs.yaml` vérifie un fichier
de valeurs à lui seul.

**E-mails et liens.** Renseignez `mail.host` et `mail.from` pour que les alertes, le rapport
hebdomadaire et les rappels de checklist partent tout court — avec `mail.username` et un Secret
`secrets.mailPassword` pour un relais qui authentifie. Sans hôte, rien n'est envoyé. Les liens des
messages et des documents utilisent `publicUrl`, ou `https://<ingress.host>` s'il est vide. Avant 0.11.1,
la chart ne transmettait ni l'un ni l'autre
([README de la chart](https://github.com/asmolabs/vectispire/blob/main/deploy/helm/vectispire/README.md#e-mail-and-the-public-address)).

**Forme du déploiement :**

- un réplica ;
- `strategy: Recreate`, pour qu'un ancien pod ne serve jamais un schéma migré ;
- l'image épinglée par empreinte ;
- le pod : uid 1000, système de fichiers racine en lecture seule, toutes capacités retirées, aucun
  jeton de compte de service ;
- des sondes sur `/actuator/health/liveness` et `/actuator/health/readiness` ; la disponibilité inclut
  la base.

**Tenez aussi le serveur d'API hors d'atteinte par son adresse.** Les réglages qui envoient des
requêtes — une connexion forge sur le réseau interne, un webhook, un serveur d'IA — se voient refuser le
service d'API du cluster et, sur toute adresse, les ports 6443 (le port habituel du serveur d'API) et
10250 (celui du kubelet). L'adresse du service n'est pas le seul chemin vers le serveur d'API :
kube-proxy la traduit vers ses points de terminaison réels, des adresses de nœuds ou du plan de contrôle
du cluster que l'application ne peut pas connaître sans l'accès à l'API qu'elle n'a pas. Un cluster
managé qui publie son serveur d'API sur 443 ne peut pas être refusé par le port sans refuser toute
destination HTTPS : celui-là revient à la NetworkPolicy. Avec `networkPolicy.restrictEgress`, la chart
laisse le plan de contrôle joindre le DNS et ce que liste `networkPolicy.egress` : gardez hors de cette
liste les adresses des points de terminaison du serveur d'API
(`kubectl get endpointslices -n default -l kubernetes.io/service-name=kubernetes`) et la plage des nœuds.
Sans elle, la sortie est ouverte, et seule l'absence de jeton de compte de service dans le pod garde une
telle requête anonyme.

### L'Ingress

Les annotations par défaut sont celles d'ingress-nginx. Avec un autre contrôleur, réglez les trois
mêmes choses dans ses propres termes :

| Réglage | Pourquoi |
|---|---|
| délai de lecture ≥ 60 s | le long polling d'un agent tient sa requête 30 s |
| taille de corps ≥ 256 Mo | le résultat d'un agent porte le SBOM |
| TLS | l'interface connecte des personnes |

Réglez `trustedProxies` sur la plage d'adresses du contrôleur d'Ingress. Laissé vide, chaque entrée
d'audit et chaque limite de débit nomme le contrôleur au lieu de l'appelant. Le TLS terminé à
l'Ingress se lirait aussi comme du HTTP en clair côté application.

**Et activez `networkPolicy`, que la chart exige alors.** Un pair de cette plage est cru sur l'adresse
du client. Les pods du contrôleur n'ont pas d'adresse fixe, la plage est donc souvent celle des pods :
sans politique qui réserve le port 3180 au contrôleur, n'importe quel pod pourrait l'appeler en direct
et annoncer n'importe quelle adresse — un nouveau compteur de débit à chaque requête, une entrée d'audit
au nom de quelqu'un d'autre. La politique ne tient qu'avec un CNI qui applique les NetworkPolicy.
`trustedProxiesWithoutNetworkPolicy` rend la chart malgré tout, pour une plage qui ne contient que le
contrôleur.

**Derrière un répartiteur de charge, gardez l'adresse du client jusqu'au contrôleur.** `trustedProxies`
fait croire à l'application ce que le contrôleur écrit dans `X-Forwarded-For`, c'est-à-dire seulement ce
que le contrôleur a vu : l'application retient l'adresse la plus à droite de cet en-tête que
`trustedProxies` ne nomme pas. Avec le Service du contrôleur en `externalTrafficPolicy: Cluster`, la
valeur par défaut, un nœud traduit la source à l'entrée (SNAT) et le contrôleur voit l'adresse d'un nœud.
Tous les clients qui passent par ce nœud partagent alors un seul compteur de débit, et chaque entrée
d'audit et chaque événement SIEM nomme le nœud — ou le contrôleur lui-même, quand `trustedProxies` couvre
aussi la plage des nœuds. Ce qui rend l'adresse du client dépend du répartiteur :

- un répartiteur qui laisse passer les paquets (répartiteur réseau) : `externalTrafficPolicy: Local` sur
  le Service du contrôleur ;
- un répartiteur qui ouvre sa propre connexion vers les nœuds : le protocole PROXY, activé ensemble sur
  le répartiteur et sur le contrôleur (`use-proxy-protocol` pour ingress-nginx) ;
- un répartiteur HTTP, qui écrit lui-même `X-Forwarded-For` : le contrôleur doit le transmettre
  (`use-forwarded-headers` pour ingress-nginx, avec `proxy-real-ip-cidr` réglé sur les adresses du
  répartiteur), et chaque proxy qui ajoute sa propre adresse à l'en-tête a sa place dans
  `trustedProxies`. Seulement si le répartiteur est le seul chemin vers le contrôleur : sinon un client
  écrit l'en-tête que le contrôleur transmet, et il est cru.

**Deux réplicas ne sont pas pris en charge en 1.0** — voir [Une seule instance du plan de contrôle](#one-instance).
Outre ce que nomme cette section, un second réplica demanderait :

- l'affinité par cookie (`ingress.stickySessions`) : l'authentification unique garde son état dans la
  session du pod qui a envoyé la personne vers le fournisseur ;
- un volume ReadWriteMany pour le miroir d'audit (`auditMirror.accessMode`) : chaque pod y écrit son
  propre fichier.

### Des agents sur un hôte Docker (recommandé)

Une VM Linux avec Docker, hors du cluster, qui joint l'Ingress en HTTPS. Créez l'agent sur l'écran
**Agents**, puis lancez-le comme le fait le profil `with-agent` de la composition :

- son propre proxy de socket ;
- son répertoire de travail monté **au même chemin** des deux côtés — le démon résout le bind d'un
  scanner sur son propre hôte.

```yaml
# docker-compose.yml sur l'hôte de l'agent
services:
  agent:
    image: ghcr.io/asmolabs/vectispire-agent:0.10.0@sha256:121ec47d0db949946b55ec034b72fdaff909470c92353efda434bbbbb428d72e
    environment:
      VECTISPIRE_URL: https://vectispire.example.org
      DOCKER_HOST: tcp://agent-docker-proxy:2375
      # La clé en fichier, lue par l'arbre de configuration, pas en variable.
      SPRING_CONFIG_IMPORT: optional:configtree:/run/secrets/
      JDK_JAVA_OPTIONS: >-
        -Djava.io.tmpdir=/var/lib/vectispire/agent-work
        -Duser.home=/var/lib/vectispire/agent-work/home
    secrets:
      - source: agent_token
        target: VECTISPIRE_AGENT_TOKEN
    volumes:
      - /var/lib/vectispire/agent-work:/var/lib/vectispire/agent-work
    depends_on: [agent-docker-proxy]
    restart: unless-stopped
    networks: [outside, docker]
  agent-docker-proxy:
    image: tecnativa/docker-socket-proxy:v0.5.0@sha256:1f5038b54f06c3e18422902cf00ba21803d1c97805aae032e5e6673d532d3459
    # Ce qu'appelle ContainerRunner, et rien d'autre ; toute autre section garde sa valeur par
    # défaut, 0, sauf EVENTS, que l'image ouvre et qui est fermée ici.
    # docker-compose.yml les liste toutes, chacune avec sa raison.
    environment: {PING: 1, VERSION: 1, INFO: 1, CONTAINERS: 1, IMAGES: 1, POST: 1, EXEC: 0, EVENTS: 0}
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
    restart: unless-stopped
    networks: [docker]
secrets:
  agent_token:
    file: ./agent-token   # la clé affichée une fois sur l'écran Agents, mode 0600
networks:
  outside: {}
  docker: {internal: true}
```

Avant le premier démarrage, donnez le répertoire de travail à l'utilisateur de l'agent :

```bash
sudo install -d -m 0700 -o 1000 -g 1000 /var/lib/vectispire/agent-work
```

**Confiance.** Si le certificat de l'Ingress vient d'une autorité privée, donnez un truststore à la JVM
de l'agent par `JDK_JAVA_OPTIONS` :

```
-Djavax.net.ssl.trustStore=… -Djavax.net.ssl.trustStoreType=PKCS12
```

Le truststore remplace celui de la JVM : incluez-y chaque autorité à laquelle l'agent doit se fier.

Voir [Agents](../administration/agents.fr.md) pour :

- les modes d'identifiants ;
- l'épinglage d'une clé de signature ;
- la concurrence.

### Des agents dans le cluster (sur option)

`agents.enabled: true` déploie un pod d'agent par release. Le pod a deux conteneurs :

- l'agent, en lecture seule, en uid 1000 ;
- un démon Docker à lui (`docker:dind`), sur un socket Unix partagé par un `emptyDir`. Il n'écoute
  jamais en TCP : le point d'entrée de l'image ouvrirait sinon le port 2375 à tout le cluster, sans
  authentification.

Le répertoire de travail est un second `emptyDir`, monté au même chemin dans les deux conteneurs.

Le démon est un **sidecar natif** (un conteneur d'initialisation avec `restartPolicy: Always`), ce qui
explique que la chart demande **Kubernetes 1.29 ou plus**. L'agent ne démarre qu'une fois que le démon
répond sur son socket, et à l'arrêt du pod le démon n'est arrêté qu'après la sortie de l'agent : les scans
que l'agent draine continuent jusqu'à ce qu'il les rende (`agents.shutdown`, [README de la chart](https://github.com/asmolabs/vectispire/blob/main/deploy/helm/vectispire/README.md#stopping-the-grace-periods)).

**Le démon tourne dans un conteneur privilégié, qui est root sur son nœud.** Un scanner qui s'échappe
de son propre conteneur atteint ce démon, et par lui le nœud. Donnez à ces pods :

- **leur propre namespace** : la chart crée `vectispire-agents` au niveau `privileged` de Pod
  Security Admission. Dans un seul namespace qui vous est attribué, posez `agents.namespace: ""` et
  `agents.createNamespace: false` : les agents vont à côté du control plane, et le pod n'est admis que
  si le propriétaire de ce namespace l'a mis au niveau `privileged` — pour tous les pods qu'il contient.
  `kubectl get namespace <votre namespace> --show-labels` vous le dit ; `restricted` ou `baseline`
  signifie un hôte Docker ;
- **leurs propres nœuds** : `agents.nodeSelector` (ou une affinité de nœud obligatoire), et
  `agents.tolerations` accordé à une taint qu'eux seuls tolèrent. La chart refuse de se rendre sans les
  deux (`agents.acknowledgeSharedNodes` passe outre). Quoi que vous posiez, elle tient le control plane à
  l'écart du nœud de **tout** agent — de n'importe quelle release, dans n'importe quel namespace — par une
  anti-affinité obligatoire : le control plane détient `ENCRYPTION_KEY`. Sur un seul nœud, il reste
  Pending plutôt que de le partager ;
- **la NetworkPolicy** : active par défaut. Elle refuse toute entrée. Listez dans
  `agents.networkPolicy.excludeCidrs` ce qu'un scanner échappé ne doit pas atteindre : les plages de
  pods, de services **et de nœuds** du cluster (les kubelets, et l'adresse réelle du serveur d'API), et
  le sous-réseau de la base s'il est en dehors, comme l'est d'ordinaire un MySQL managé. La sortie
  n'atteint alors que le monde extérieur. La chart refuse une liste vide, et une règle désactivée
  (`agents.networkPolicy.enabled: false`), sauf si `agents.networkPolicy.acknowledgeClusterReachable`
  est posé ; elle exclut `169.254.0.0/16` — le
  point de métadonnées du cloud — ainsi que les adresses de métadonnées hors de cette plage
  (`100.100.100.200`, `192.0.0.192`, `168.63.129.16`), quoi qu'elle contienne.
  **Rendez l'Ingress aux agents dans `agents.networkPolicy.allowTo`** : kube-proxy traduit l'adresse
  LoadBalancer de l'Ingress en celle d'un pod du contrôleur d'ingress, qui se trouve dans la plage de
  pods exclue. Une entrée réunit le `namespaceSelector` et le `podSelector` du contrôleur avec
  `ports: [{port: 443}]` ; un hôte Git ou un registre interne dans une plage exclue est un `ipBlock` avec
  443 ou 22. La chart refuse une entrée sans `ports`, qui ouvrirait tous les ports de ce qu'elle
  sélectionne ([README de la chart](https://github.com/asmolabs/vectispire/blob/main/deploy/helm/vectispire/README.md#scan-agents)).
  Le DNS va au port 53 de n'importe où, sauf si `agents.networkPolicy.dnsTo` nomme vos résolveurs ;
- **une clé de signature épinglée** (`agents.signingKey.secretName`), que la chart exige : sans elle le
  control plane accepte les résultats de l'agent sans attestation.

Là où le cluster interdit les pods privilégiés, utilisez un hôte Docker.

La **variante rootless** (`agents.dind.variant: rootless`, `docker:dind-rootless`) **ne scanne pas avec
l'agent de cette version** :

- sous l'espace de noms utilisateur du démon rootless, l'espace de travail que l'agent possède en
  uid 1000 apparaît au scanner comme appartenant à root ;
- le scanner, lancé lui aussi en uid 1000, ne peut pas le lire, et chaque scanner finit absent ;
- sur la plupart des clusters, elle demande en outre un conteneur privilégié malgré tout, ou seccomp
  et AppArmor non confinés.

La chart ne la rend qu'avec `agents.dind.rootless.acknowledgeUnreadableWorkspaces: true`.

Chaque redémarrage du pod télécharge de nouveau les images des scanners et la base de
vulnérabilités — environ 3 Go. `agents.dind.imageCache` garde les images sur un volume.

### Des agents dans le cluster sans Docker (aperçu) {#agents-without-docker}

`agents.executor: kubernetes` exécute chaque scanner **dans un pod à lui**, dans un espace de noms que
le Role de l'agent atteint, et rien d'autre (décision 0045). Ni démon Docker ni pod privilégié nulle
part, pour un cluster qui n'admet ni l'un ni l'autre. La chart rend :

- l'agent seul dans son pod, sous Pod Security `restricted`, avec un compte de service ;
- l'espace de noms des scans, `agents.kubernetes.scansNamespace` (`<release>-scans`, un par release), qui impose
  `restricted` : le serveur d'API refuse lui-même un pod privilégié, un `hostPath` ou un utilisateur root.
  Ce doit être un espace de noms à part : la chart refuse celui des agents et celui de la release, et un
  espace de noms qu'elle n'a pas créé sans `agents.kubernetes.acknowledgeExistingNamespace`. L'agent vérifie
  à chaque démarrage, par un essai à blanc, que l'espace de noms refuse un pod privilégié, et ne démarre pas
  sinon ;
- un **Role dans cet espace de noms seulement** : créer, lire, lister, surveiller et supprimer des pods,
  y faire `exec` (`create` et `get` sur `pods/exec`), lire leurs journaux. Rien à l'échelle du cluster,
  aucun secret ;
- une politique d'admission (Kubernetes 1.30 ou plus) : le serveur d'API refuse tout pod créé là qui ne porte
  pas le `nodeSelector` des agents, qui nomme son nœud ou qui monte un jeton de compte de service — même si
  l'agent le demande. La désactiver demande `agents.kubernetes.admissionPolicy.acknowledgeUnpinnedScanPods` ;
- deux NetworkPolicies : tout trafic refusé à chaque pod de scan, et les étapes qui ont besoin du réseau
  (`vectispire.dev/network: egress`) reçoivent les règles de sortie des agents — jamais le serveur d'API.

Chaque pod de scan reçoit l'espace de travail et rend le rapport par `exec`, tourne sous le propriétaire
de l'espace de travail avec une racine en lecture seule et aucune capacité, et est supprimé après son
exécution. Il va sur les nœuds des agents (`agents.nodeSelector`, `agents.tolerations`, requis comme avec
DinD), et le plan de contrôle est tenu à l'écart de ces nœuds.

**Requis : les adresses du serveur d'API** dans `agents.kubernetes.apiServer.cidrs` (`kubectl get
endpoints kubernetes -n default`). Elles tombent d'ordinaire dans une plage que couvre `excludeCidrs` ;
listées, l'agent les atteint et chaque pod de scan en est exclu.

**L'agent prouve l'isolation avant de scanner.** Au démarrage, il lance deux pods de sonde, hors ligne et
en ligne, qui tentent de joindre le serveur d'API ; si l'un y parvient — un CNI qui ignore les
NetworkPolicies, ou des politiques absentes —, l'agent ne démarre pas et dit pourquoi dans son journal.
Une sonde qui ne peut pas tourner arrête aussi le démarrage. Un CNI peut appliquer les politiques à un
nouveau pod un instant après son démarrage : chaque sonde essaie donc jusqu'au refus, 30 secondes au plus,
et **chaque pod d'analyse vérifie la même chose avant que son scanner démarre** ; un pod qui joint encore le
serveur d'API passé ce délai fait échouer son étape. Seulement là où `agents.networkPolicy.enabled`
vaut false, avec son acquittement, la chart dit à l'agent de ne pas vérifier.

La base de vulnérabilités, quelque 3 Go, est conservée pour les pods de scan sur une revendication de
l'espace de noms des scans, `agents.kubernetes.matcherCache` (10Gi, la classe de stockage par défaut du cluster
sauf si elle est nommée) : chaque version que l'agent télécharge y est copiée une fois et montée en lecture
seule par chaque pod de rapprochement, qui tourne sur le nœud de l'agent puisque le volume s'y attache. La
revendication est conservée quand la release est supprimée.

Le scanner de chaque pod de scan reçoit `agents.kubernetes.scanCpuMillis` (2000) et `scanMemoryMiB` (2048),
en demande comme en limite : dimensionnez le pool de nœuds des agents pour la concurrence de l'agent fois ces
valeurs.

!!! warning "Sur k3s, démarrez le serveur avec `--egress-selector-mode=disabled`"
    L'agent transmet son entrée à chaque pod de scan par un exec. À travers le tunnel d'agent que k3s utilise
    par défaut, un exec vers un pod d'un autre nœud que le serveur perd son entrée standard dès qu'un transfert
    dépasse une centaine de Mo, et ne signale jamais sa fin. La base de vulnérabilités (quelque 3 Go)
    n'atteint alors jamais le pod de rapprochement, et l'étape des dépendances de chaque scan échoue sur son
    délai. Avec l'option, le serveur d'API joint chaque kubelet directement, ce qui demande que le port 10250
    des nœuds soit joignable depuis le serveur.

`scripts/kubernetes-scan-check.sh` installe cette forme dans k3s — un serveur et un nœud d'agents — et y
fait passer un scan de bout en bout ; la CI de nuit l'exécute sur les images de chaque nuit.

!!! warning "Un aperçu : tous les scans ne tournent pas encore"
    - **Les cibles image** voient leur étape image échouer : l'étape de copie n'est pas construite.

## Exécuter depuis les sources

```bash
git clone https://github.com/asmolabs/vectispire.git
cd vectispire/vectispire-rust
cargo build --locked -p vectispire-server --bin vectispire
```

Le plan de contrôle Rust 2.0 et l'interface WASM Dioxus 0.7 vivent ensemble dans `vectispire-rust/`
et partagent les types de contrat via `vectispire-contracts`.

## Vérifier une release

Chaque release porte le jar, son SBOM, le [script de barrière CI](../integrations/ci-gate.md) et —
à partir de la 0.11.0 — la CLI `vectispire-cli.sh`, chacun avec un paquet Sigstore
vérifié comme le jar ci-dessous. Vérifiez avant d'exécuter quoi que ce soit — un outil de sécurité que vous avez pris sur
parole est une contradiction.

```bash
cosign verify-blob \
  --bundle vectispire-1.0.0-rc.1.jar.cosign.bundle \
  --certificate-identity "https://github.com/asmolabs/vectispire/.github/workflows/release.yml@refs/tags/v1.0.0-rc.1" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  vectispire-1.0.0-rc.1.jar
```

Chaque option épingle quelque chose, et en retirer une seule rend l'essentiel de ce pour quoi
la signature existait. `--certificate-identity` nomme le **fichier de workflow et le tag**, pas
le dépôt : ne faire correspondre que le dépôt accepterait une signature émise par n'importe
quel workflow que n'importe qui peut y ajouter, y compris un workflow ajouté dans une demande
de fusion. `--certificate-oidc-issuer` dit que l'identité vient du service de jetons de
GitHub — sans lui, une chaîne qui *ressemble* simplement à l'identité ci-dessus suffit.
Remplacez le tag aux deux endroits pour une autre version ; l'identité est par tag, par
conception.

### Vérifier une image

Les images sont signées de la même façon, **par empreinte plutôt que par tag** — un tag peut être
déplacé vers une autre image, pas une empreinte. Vérifiez donc l'empreinte, et déployez cette même
empreinte : vérifier le tag puis le tirer de nouveau vérifie une image que vous ne faites peut-être
pas tourner. Résolvez le tag une fois, avec la commande qu'utilise le workflow de release lui-même :

```bash
DIGEST="$(docker buildx imagetools inspect ghcr.io/asmolabs/vectispire:1.0.0-rc.1 --format '{{.Manifest.Digest}}')"
echo "$DIGEST"   # sha256:…

cosign verify \
  --certificate-identity "https://github.com/asmolabs/vectispire/.github/workflows/release.yml@refs/tags/v1.0.0-rc.1" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "ghcr.io/asmolabs/vectispire@${DIGEST}"
```

Désignez ensuite l'image par `ghcr.io/asmolabs/vectispire@sha256:<empreinte>` dans votre fichier
Compose ou votre chart plutôt que par son tag.

Chaque image porte aussi son SBOM en attestation plutôt qu'en fichier posé à côté, parce qu'un
fichier posé à côté d'une image est un fichier que n'importe qui peut remplacer :

```bash
cosign verify-attestation --type cyclonedx \
  --certificate-identity "https://github.com/asmolabs/vectispire/.github/workflows/release.yml@refs/tags/v1.0.0-rc.1" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "ghcr.io/asmolabs/vectispire@${DIGEST}"
```

Il n'y a pas de clé de signature. Sigstore *keyless* signe avec l'identité OIDC du workflow
lui-même, donc il n'y a rien sous la garde de quiconque à voler ou à faire tourner.

Lancez la même commande sur les noms de fichiers du SBOM. Cela vaut la peine : un SBOM est ce
que quelqu'un donne à manger à son propre scanner, et un SBOM non signé est une liste de
dépendances que n'importe qui peut réécrire avant que vous ne la lisiez.

### Vérifier la provenance de construction

Une signature dit *quel workflow* a produit un fichier. Chaque release postérieure à v0.9.0 porte
aussi une attestation de [provenance de construction SLSA](https://slsa.dev/spec/v1.0/provenance),
pour le jar et pour chaque image, qui dit *comment* : le dépôt, le **commit** vers lequel
pointait le tag au moment de la release, le workflow et l'exécuteur. Un tag peut être déplacé
après coup ; le commit consigné dans la provenance ne le peut pas, et c'est lui qu'il faut
extraire pour lire ou reconstruire le code qui a été livré.

La CLI de GitHub la vérifie, sans fichier à télécharger à côté de l'artefact :

```bash
gh attestation verify vectispire-<version>.jar \
  --repo asmolabs/vectispire \
  --signer-workflow asmolabs/vectispire/.github/workflows/release.yml \
  --source-ref refs/tags/v<version>

gh attestation verify oci://ghcr.io/asmolabs/vectispire@sha256:<empreinte> \
  --repo asmolabs/vectispire \
  --signer-workflow asmolabs/vectispire/.github/workflows/release.yml \
  --source-ref refs/tags/v<version>
```

L'image est désignée **par empreinte** — celle qu'indiquent les notes de release, ou celle que
renvoie `docker buildx imagetools inspect ghcr.io/asmolabs/vectispire:<version> --format '{{.Manifest.Digest}}'`
— pour la même raison que la signature. L'image de l'agent se vérifie de la même façon sous
`ghcr.io/asmolabs/vectispire-agent`. À partir de la 0.11.0, une troisième image
est publiée, `ghcr.io/asmolabs/vectispire-report-demo` — le [plugin de rapport](../administration/report-plugins.fr.md)
de démonstration, que la composition ne tire pas — et elle se vérifie de la même façon sous son propre nom.

`--repo` seul est la commande que GitHub documente, et elle ne suffit pas : elle accepte une
attestation produite par *n'importe quel* workflow du dépôt, sur n'importe quelle branche.
`--signer-workflow` la restreint au workflow de release et `--source-ref` au tag que vous
vouliez installer — les deux choses que `--certificate-identity` épingle dans les commandes
`cosign` ci-dessus. Ajoutez `--format json` pour lire la déclaration elle-même ; le commit se
trouve sous `buildDefinition.resolvedDependencies`.

La provenance s'ajoute à la signature et ne la remplace pas : v0.9.0 et les releases qui l'ont
précédée ont une signature et pas de provenance, et les commandes `cosign` ci-dessus restent le contrôle
que toutes les releases permettent.

## Suite

[Enregistrer un dépôt et lancer votre premier scan →](first-scan.md)
