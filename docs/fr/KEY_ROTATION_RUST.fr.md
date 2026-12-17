# Rotation de la clé de chiffrement et du jeton Vault — Vectispire 2

*English version: [`docs/en/KEY_ROTATION_RUST.md`](../en/KEY_ROTATION_RUST.md).*

Cette page est la procédure de Vectispire 2 (Rust). Celle du plan de contrôle Java est
[`KEY_ROTATION.fr.md`](KEY_ROTATION.fr.md) ; les deux diffèrent sur une étape qui compte : **Vectispire 2
rescelle lui-même chaque valeur** (`vectispire reseal-secrets`), là où Java demandait à un opérateur de
réenregistrer chaque magasin à la main. La clé de signature des documents a sa propre rotation, décrite dans
[`KEY_ROTATION.fr.md`](KEY_ROTATION.fr.md) ; ses lignes scellées font partie des valeurs que cette page déplace.

## Rotation de `ENCRYPTION_KEY`

`ENCRYPTION_KEY` scelle tous les magasins de secrets que Vectispire conserve (14 magasins dans le recensement de
chiffrement) : les clés SSH de déploiement et les jetons de clonage HTTPS, les jetons des connexions aux forges,
les seconds facteurs (secrets TOTP et codes de secours), les secrets du ticketing, des notifications et du SIEM,
la clé OpenAI, la clé de signature des documents et le registre de ses clés publiées, ainsi que les deux magasins
V13 des suggestions IA de checklist — extraits sources ASVS (`t_scan_asvs_excerpts.sealed`) et échanges avec le
modèle (`t_checklist_suggestion_exchange.sealed`). Chacun est scellé pour sa propre ligne : une valeur copiée
dans une autre ligne ne s'y ouvre pas.

Seule `ENCRYPTION_KEY` scelle. `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS` — séparées par des virgules — ne font
qu'ouvrir, tant qu'une valeur dépend encore d'elles.

### 1. Mettre la nouvelle clé, l'ancienne à côté

```bash
openssl rand -base64 32      # la nouvelle clé
```

Redémarrez **toutes les instances** avec :

| Variable (ou `<NOM>_FILE`, ou `/run/secrets/<NOM>`) | Valeur |
|---|---|
| `ENCRYPTION_KEY` | la nouvelle clé |
| `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS` | l'ancienne clé (après une plus ancienne encore listée) |

Dès lors, toute valeur enregistrée est scellée sous la nouvelle clé, et toute valeur sous l'ancienne s'ouvre
encore. Changez toutes les instances avant de continuer : une instance encore démarrée avec la seule ancienne clé
n'ouvre pas ce que les autres scellent désormais sous la nouvelle. Le démarrage nomme, magasin par magasin, ce qui
dépend encore d'une clé précédente.

### 2. Compter ce qui reste

```bash
vectispire reseal-secrets --check
```

Rien n'est écrit. Lancez-la avec l'environnement de l'instance — les réglages de la base et les deux clés —, par
exemple `docker exec <conteneur> vectispire reseal-secrets --check`, ou en tâche ponctuelle de la même image sous
Kubernetes. Les mêmes comptes sont servis par `GET /actuator/encryption` à une session d'administrateur.

### 3. Resceller

```bash
vectispire reseal-secrets
```

Chaque valeur qu'une clé précédente ouvre est scellée à nouveau sous `ENCRYPTION_KEY` et écrite **seulement si sa
colonne contient encore ce qui a été lu** : la commande tourne à côté des instances en service, et un secret
enregistré entre-temps n'est jamais écrasé par l'ancien rescellé. Une valeur déjà sous la nouvelle clé, vide ou
stockée avant le chiffrement est laissée telle quelle. Le passage est audité une fois (`SETTING_UPDATED`, ressource
`encryption`, sous l'utilisateur et l'hôte du système), reflété dans `VECTISPIRE_AUDIT_MIRROR` s'il est défini.

```text
2026-12-12T09:14:03Z reseal-secrets: TOTP secrets: 41 re-sealed, 0 saved again meanwhile and left as saved, 0 no configured key opens
2026-12-12T09:14:03Z reseal-secrets: SSH deploy keys: 12 re-sealed, 0 saved again meanwhile and left as saved, 0 no configured key opens
2026-12-12T09:14:03Z reseal-secrets: no value depends on a previous key any more: VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS can be removed
```

| Code de sortie | Sens | Que faire |
|---|---|---|
| `0` | plus aucune valeur ne dépend d'une clé précédente, et toutes s'ouvrent | étape 4 |
| `1` | des valeurs restent sous une clé précédente — enregistrées entre-temps, ou passage arrêté (base, Vault) — ou un échec, dit en dernière ligne | relancer ; garder l'ancienne clé |
| `2` | refus, rien n'est écrit : un argument, les réglages, ou pas d'`ENCRYPTION_KEY` sous laquelle sceller | corriger ce que la ligne nomme |
| `3` | plus aucune valeur ne dépend d'une clé précédente, mais certaines ne s'ouvrent avec aucune clé configurée | voir plus bas, puis étape 4 |

**Interrompue ?** Relancez-la. Chaque valeur est écrite seule : ce qui est fait le reste, et le passage suivant
reprend ce qui reste. La lancer deux fois est sans effet : la seconde ne trouve rien à déplacer et n'audite rien.

**Une valeur qu'aucune clé n'ouvre n'est jamais effacée.** Elle est nommée avec son magasin — la clé qui l'a
scellée manque aux deux variables, ou la valeur est abîmée. Retirer l'ancienne clé ne peut pas la perdre (aucune
clé configurée ne l'ouvre déjà). Cherchez la clé qui l'a scellée — une clé plus ancienne oubliée lors d'une
rotation précédente —, ajoutez-la à `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS` et relancez ; ou, une fois le secret
reconnu perdu, saisissez-le à nouveau dans son écran.

### 4. Retirer l'ancienne clé

Quand `--check` sort en `0` (ou `3`, compris), retirez l'ancienne clé de `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS` et
redémarrez les instances. Le démarrage ne nomme plus aucun magasin, et `/actuator/encryption` répond
`"rotationFinished": true`.

**Gardez l'ancienne clé avec les sauvegardes faites avant la rotation**, aussi longtemps qu'elles sont conservées :
une base restaurée depuis l'une d'elles contient des valeurs que seule l'ancienne clé ouvre. Restaurée, elle
demande l'ancienne clé dans `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS` et un nouveau `vectispire reseal-secrets`. Gardée
dans votre coffre à secrets, jamais dans la sauvegarde : [`BACKUP_AND_RESTORE_RUST.fr.md`](BACKUP_AND_RESTORE_RUST.fr.md)
dit quoi garder séparé, et ce que fait une restauration sans elle.

### Ce qu'elle ne touche pas

- **Les secrets hachés, non scellés** : mots de passe, jetons de session, clés d'API, jetons d'agent. Une rotation
  de clé ne change rien pour eux.
- **Les clés de scellement des agents** : la paire de clés propre à chaque agent, qui scelle les identifiants qui
  lui sont envoyés ; elle n'est pas scellée sous `ENCRYPTION_KEY`.
- **La clé de signature des documents elle-même** : le rescellement place sa ligne scellée sous la nouvelle clé et
  garde la même clé de signature. Changer la clé qui signe est sa propre rotation
  ([`KEY_ROTATION.fr.md`](KEY_ROTATION.fr.md)).

### Jetons HTTPS scellés avant que leur hôte soit lié

Un jeton HTTPS est scellé pour sa ligne **et l'hôte auquel il est présenté**. Un jeton d'une base convertie
depuis Vectispire 1 est scellé pour sa seule ligne : il est compté avec les valeurs qu'aucune clé n'ouvre, et
une passe de routine le laisse tel quel et dit quoi lancer. Après avoir vérifié l'hôte de chaque jeton sur
l'écran des jetons :

```bash
vectispire reseal-secrets --bind-git-token-hosts
```

Elle fait tout ce que fait une passe simple, et rescelle chacun de ces jetons pour sa ligne et son hôte. Une
fois : c'est une étape de [la bascule](SWITCH_TO_RUST.fr.md), pas d'une rotation. C'est une option, et non ce
qu'une passe fait d'elle-même, parce qu'elle scelle un jeton pour l'hôte que sa ligne nomme ce jour-là.

### Sous la garde de Vault

Avec `VECTISPIRE_ENCRYPTION_KMS_TYPE=vault`, Vault Transit scelle toute nouvelle valeur et les clés locales
n'ouvrent plus que les valeurs scellées avant que Vault en ait la garde. Celles-ci comptent comme *sous une clé
précédente*, et la même commande les fait entrer dans Vault : `vectispire reseal-secrets` avec les réglages Vault de
l'instance, jusqu'à ce qu'elle sorte en `0`. `vectispire reseal-secrets` prend en charge les URL Vault Transit par
nom d'hôte DNS via `SystemResolver` et `outbound_settings`, tout en continuant de refuser les points d'accès
réservés de la base (`VECTISPIRE_DB_URL`), de l'hôte Docker et du service Kubernetes. Gardez `ENCRYPTION_KEY`
tant que des sauvegardes d'avant ce passage sont conservées.

La rotation **de la clé Transit elle-même** appartient à Vault : `vault write -f transit/keys/<clé>/rotate`. Les
nouvelles valeurs sont scellées sous sa version la plus récente et les anciennes versions déchiffrent toujours :
rien n'est à resceller. Vectispire ne réemballe pas les valeurs vers la dernière version : ne relevez pas le
`min_decryption_version` de la clé au-dessus de la plus ancienne version encore stockée (une valeur
`vault:v<N>:` nomme sa version).

## Le jeton Vault

Le jeton que Vectispire présente à Vault (`VECTISPIRE_ENCRYPTION_VAULT_TOKEN`, ou le fichier que nomme
`VECTISPIRE_ENCRYPTION_VAULT_TOKEN_FILE`, ou `/run/secrets/VECTISPIRE_ENCRYPTION_VAULT_TOKEN`) est lu au démarrage,
puis **examiné chaque minute** par la tâche `vault-token` :

1. **Son fichier est relu** — quand le jeton en vient. Un jeton qui y diffère de celui en usage est adopté dès que
   Vault l'accepte (`auth/token/lookup-self` répond) ; un jeton que Vault n'accepte pas est refusé et celui en
   usage gardé. Un jeton donné dans la variable ne peut changer sans redémarrage.
2. **Il est renouvelé à la moitié de sa vie** (`auth/token/renew-self`), ou à trois minutes de sa fin, au premier
   des deux — un renouvellement qui échoue laisse ainsi autant de temps pour réessayer, et pour le dire. Un jeton
   sans expiration (TTL 0) est laissé tel quel.

Le jeton a besoin de la politique `default`, qui accorde `lookup-self` et `renew-self`, à côté de ses droits
Transit :

```hcl
path "transit/encrypt/vectispire" { capabilities = ["update"] }
path "transit/decrypt/vectispire" { capabilities = ["update"] }
path "transit/keys/vectispire"    { capabilities = ["read"] }
```

### Deux façons de le garder en vie

- **Un jeton périodique, renouvelé par Vectispire** :
  `vault token create -policy=vectispire -period=24h -orphan`. Il n'expire pas tant qu'il est renouvelé dans sa
  période, ce que Vectispire fait à la moitié. Préférez tout de même `_FILE`, pour pouvoir le remplacer sans
  redémarrage.
- **Vault Agent, qui écrit le fichier** : Vault Agent s'authentifie (AppRole, Kubernetes…), renouvelle et réémet
  le jeton et l'écrit dans son *sink* — faites pointer `VECTISPIRE_ENCRYPTION_VAULT_TOKEN_FILE` sur ce fichier.
  Vectispire prend chaque nouveau jeton dans la minute.

### Remplacer le jeton à la main

1. Créez le nouveau jeton avec les mêmes politiques.
2. Écrivez-le dans le fichier **en une fois** (à côté, puis `mv`) : un fichier à moitié écrit est un jeton que
   Vault refuse, écarté mais signalé en erreur.
3. Dans la minute, le journal dit
   `Vault token: the new token in its file is accepted by Vault and in use from now`.
4. Révoquez ensuite l'ancien : `vault token revoke <ancien jeton>`.

### Quand ça se passe mal

Chaque problème est dit tout de suite, puis toutes les quinze minutes tant qu'il dure. Le jeton n'apparaît jamais
dans une ligne de journal.

| Ce qui s'est passé | Dit | Santé (`/actuator/health`, `vectispire probe`) |
|---|---|---|
| Renouvelé | `Vault token renewed: valid for …` (info) | up |
| Renouvelé sans aller au-delà de ce qu'il avait — son TTL maximum | erreur, avec le temps restant : donner un nouveau jeton avant | up |
| Dû et non renouvelable | erreur, avec le temps restant | up |
| Renouvellement refusé, ou Vault injoignable pendant celui-ci | erreur, avec le temps restant et la raison de Vault | up |
| Ne peut pas se consulter lui-même (pas de politique `default`) | avertissement : son expiration n'est ni surveillée ni renouvelée | up |
| Fichier illisible ou vide, ou contenant un jeton que Vault refuse | avertissement / erreur ; le jeton en usage est gardé | up |
| Vault injoignable | avertissement ; réexaminé dans une minute | up — la panne de Vault est traitée par chaque scellement et ouverture |
| **Vault refuse le jeton** — sa consultation et la lecture de la clé Transit répondent toutes deux 403 : expiré ou révoqué | erreur | **down**, jusqu'à ce qu'un jeton valide soit dans le fichier |

Un jeton que Vault refuse signifie que plus rien ne peut être scellé ni ouvert — aucun second facteur vérifié,
aucune clé de déploiement remise à un scan — : la sonde répond `DOWN`, et l'orchestrateur cesse d'envoyer du
trafic à l'instance, ou la redémarre. Un redémarrage relit le jeton ; s'il trouve encore un jeton mort, il s'arrête
au démarrage avec une phrase qui nomme Vault. Rien n'échoue en silence.

## Comment c'est testé

- Tests unitaires de `vectispire-server` (sans base ni Vault) : le rescellement d'une valeur et son idempotence,
  le verdict et les codes de sortie (`reseal::tests`) ; le renouvellement du jeton, le TTL maximum, l'adoption et
  le refus du fichier, l'indicateur de la sonde et la répétition du journal contre un faux Vault en boucle locale
  (`kms::tests`) ; la règle de renouvellement (`vectispire_crypto::transit::tests`). Vérifiés par mutation.
- Contre un vrai MySQL ou PostgreSQL, le binaire lancé comme un opérateur le lance (`tests/key_rotation.rs`) :
  `VECTISPIRE_TEST_DB_URL=… cargo test -p vectispire-server --features db-tests --test key_rotation`.
