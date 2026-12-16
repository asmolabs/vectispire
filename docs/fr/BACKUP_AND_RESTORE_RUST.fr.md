# Sauvegarde et restauration — Vectispire 2

*English version: [`docs/en/BACKUP_AND_RESTORE_RUST.md`](../en/BACKUP_AND_RESTORE_RUST.md).*

Cette page est la procédure de Vectispire 2 (Rust). Celle du plan de contrôle Java est
[`BACKUP_AND_RESTORE.fr.md`](BACKUP_AND_RESTORE.fr.md). Une procédure de sauvegarde que personne n'a exécutée est une
croyance : celle-ci est exécutée par
[`vectispire-rust/scripts/restore-drill.sh`](../../vectispire-rust/scripts/restore-drill.sh) sur MySQL et sur PostgreSQL,
dans le job `restore` du workflow Rust — les chiffres du §4 et les cas du §5 sont ce que ce script observe et vérifie.

## 1. Quoi sauvegarder, et quoi garder séparé

| | Où cela vit | Perdu avec |
|---|---|---|
| **La base** | le serveur MySQL ou PostgreSQL (`vectispire_mysql_data` dans la composition) | cibles, constats, triage, comptes, clés d'API et d'agents (hachées), la table d'audit, **tous les secrets — scellés** |
| **`ENCRYPTION_KEY`** | votre coffre à secrets ; le secret `encryption_key` de la composition, `ENCRYPTION_KEY_FILE` | la capacité d'ouvrir le moindre secret de la base |
| **Les clés précédentes** — `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS` | au même endroit | les secrets encore scellés sous elles : une rotation inachevée, ou une sauvegarde antérieure à une rotation |
| **Le miroir d'audit** — `VECTISPIRE_AUDIT_MIRROR` | `vectispire_audit` dans la composition | la copie indépendante du journal d'audit, qui dit ce qu'une restauration a perdu (§5) |
| **Sous la garde de Vault : la clé Transit** | Vault | chaque secret scellé depuis que Vault en a la garde (`vault:v<N>:…`) |
| La clé de signature des documents, si elle est configurée — `VECTISPIRE_SIGNING_KEY` | votre coffre à secrets | la vérification des documents qu'elle a signés ; non configurée, la clé est générée, **scellée dans la base** et demande `ENCRYPTION_KEY` comme tout secret |

Les secrets que garde la base sont scellés sous `ENCRYPTION_KEY` dans 14 magasins du recensement de chiffrement,
chacun pour sa ligne : les clés SSH de déploiement et les jetons de clonage HTTPS, les jetons des connexions aux
forges, les seconds facteurs (secrets TOTP et codes de secours), les secrets du ticketing, des notifications et du
SIEM, la clé OpenAI, la clé de signature des documents et ses clés publiées, ainsi que les deux magasins V13 des
suggestions IA de checklist — extraits sources ASVS (`t_scan_asvs_excerpts.sealed`) et échanges avec le modèle
(`t_checklist_suggestion_exchange.sealed`) ([`KEY_ROTATION_RUST.fr.md`](KEY_ROTATION_RUST.fr.md)). Mots de passe,
sessions, clés d'API et jetons d'agents sont hachés, pas scellés : ils n'ont besoin d'aucune clé.

**Chaque compte administrateur porte un secret scellé** : Vectispire 2 oblige les administrateurs à enrôler un second
facteur, dont le secret est scellé comme les autres. Perdez la clé et plus aucun administrateur ne peut se connecter (§5).

**Jamais au même endroit :**

- **le dump et les clés.** Une sauvegarde qui contient les deux est le texte clair de chaque secret, à une étape près.
  Les clés vont dans votre coffre à secrets, avec sa traçabilité ; le dump dans votre stockage de sauvegardes. Qui vole
  l'un des deux n'obtient rien d'utilisable.
- **le dump et le miroir d'audit, restaurés ensemble.** Le miroir vaut parce qu'il n'est pas la table : restaurés avec
  la base du même instant, les deux s'accordent parce qu'ils ont été restaurés ensemble, et les entrées que la
  restauration a perdues ne laissent aucune trace (§5).

**Gardez chaque clé aussi longtemps qu'une sauvegarde en a besoin.** Une sauvegarde s'ouvre avec les clés du jour où
elle a été prise : après une rotation, gardez l'ancienne clé à côté des sauvegardes prises avant, tant qu'elles sont
conservées ([`KEY_ROTATION_RUST.fr.md`](KEY_ROTATION_RUST.fr.md)). Notez, en la prenant, quelles clés une sauvegarde
demande.

## 2. Sauvegarder

### La base : un dump cohérent, du serveur en marche

Un dump, pas une copie du répertoire de données : copier les fichiers sous un serveur en marche attrape des pages à
moitié écrites. Les deux commandes ci-dessous lisent l'instantané d'une seule transaction : le dump est cohérent pendant
que Vectispire continue d'écrire — rien à arrêter.

Lancez-les sous le compte **propriétaire du schéma** (`vectispire_owner` dans
[`SWITCH_TO_RUST.fr.md`](SWITCH_TO_RUST.fr.md)), ou un compte à part autorisé à lire le schéma. Le mot de passe est lu
dans le conteneur et remis au client dans un fichier que seul son propriétaire lit : sur une ligne de commande, `ps` le
montre à tous les utilisateurs de l'hôte.

**MySQL** (`vectispire-db` et `/run/secrets/mysql_password` sont ceux de la composition) :

```bash
docker exec vectispire-db sh -c '
  umask 077; cnf=$(mktemp); trap "rm -f $cnf" EXIT
  printf "[client]\nuser=vectispire\npassword=\"%s\"\n" "$(cat /run/secrets/mysql_password)" > "$cnf"
  mysqldump --defaults-extra-file="$cnf" --single-transaction --no-tablespaces --routines --triggers --hex-blob vectispire' \
  > vectispire-$(date +%F).sql
```

`--single-transaction` fait la cohérence (InnoDB, toutes les tables de Vectispire) ; `--no-tablespaces` épargne au
compte le privilège global `PROCESS` ; `--hex-blob` garde les colonnes binaires octet pour octet.

**PostgreSQL** :

```bash
docker exec vectispire-db pg_dump -U vectispire_owner -d vectispire --format=custom > vectispire-$(date +%F).dump
```

`pg_dump` lit toujours un seul instantané. Le format custom est compressé, et c'est ce que lit `pg_restore`.

**Vérifiez que le dump n'est pas vide** (`test -s`), et rangez-le là où le plan de contrôle ne peut pas écrire.

### Les clés : une fois, et à chaque changement — séparément

`ENCRYPTION_KEY`, `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS` et `VECTISPIRE_SIGNING_KEY` ne changent qu'à une rotation :
elles sont sauvegardées quand on les crée, dans votre coffre à secrets, pas avec chaque dump. Ce dont chaque sauvegarde
a besoin, ce sont les clés en usage ce jour-là — la courante et celles encore listées comme précédentes.

### Le miroir d'audit : séparément

Un fichier NDJSON en ajout seul ; une copie suffit :

```bash
docker run --rm -v vectispire_audit:/audit:ro -v "$PWD:/out" debian:trixie-slim \
  cp /audit/audit-mirror.ndjson /out/audit-mirror-$(date +%F).ndjson
```

Elle sert le jour où le volume du miroir lui-même est perdu — pas à être restaurée à côté de la base (§3).

### Ce qui vit dans Vault

Avec `VECTISPIRE_ENCRYPTION_KMS_TYPE=vault`, Vault Transit scelle chaque nouveau secret, et sa clé ne quitte jamais
Vault : **la sauvegarde de la base ne vaut que ce que vaut celle de Vault.** Sauvegardez Vault comme Vault le documente
(son stockage — pour le stockage intégré, `vault operator raft snapshot save`), et gardez ses clés de descellement ou de
récupération à part. Pour garder une copie de la clé Transit elle-même hors de Vault, la clé doit avoir été créée
exportable avec `allow_plaintext_backup` (`vault read transit/backup/<clé>`) ; sinon, la sauvegarde de Vault est la
seule. Ne montez jamais le `min_decryption_version` de la clé au-dessus de la plus ancienne version qu'une sauvegarde
contient encore.

`ENCRYPTION_KEY` reste nécessaire sous la garde de Vault pour les valeurs scellées avant que Vault la prenne — gardez-la
avec les sauvegardes tant que `vectispire reseal-secrets --check` en compte.

## 3. Restaurer

1. **Arrêtez le plan de contrôle** — toutes les instances — et les agents.
2. **Une base vide**, avec les comptes et les droits de [`SWITCH_TO_RUST.fr.md`](SWITCH_TO_RUST.fr.md). Jamais par-dessus
   un schéma existant : un dump chargé sur un autre état fusionne les deux en un état qui n'a jamais existé. Dans la
   composition :

   ```bash
   docker compose stop control-plane agent
   docker compose rm -sf db && docker volume rm vectispire_mysql_data
   docker compose up -d db          # recrée le volume, vide ; attendez qu'il réponde
   ```

3. **Chargez le dump**, en propriétaire du schéma, en une transaction :

   ```bash
   # MySQL
   docker exec -i vectispire-db sh -c '
     umask 077; cnf=$(mktemp); trap "rm -f $cnf" EXIT
     printf "[client]\nuser=vectispire\npassword=\"%s\"\n" "$(cat /run/secrets/mysql_password)" > "$cnf"
     mysql --defaults-extra-file="$cnf" vectispire' < vectispire-2026-12-12.sql

   # PostgreSQL
   docker exec -i vectispire-db pg_restore -U vectispire_owner -d vectispire --no-owner --exit-on-error --single-transaction \
     < vectispire-2026-12-12.dump
   ```

4. **Démarrez avec les clés du jour de la sauvegarde** : `ENCRYPTION_KEY` et, si une valeur était encore sous une
   clé plus ancienne, `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS` ; sous Vault, le même Vault et la même clé Transit. Même
   version d'image que la sauvegarde, ou plus récente : une plus récente applique ses migrations au démarrage.
5. **Laissez le miroir d'audit vivant en place.** Ne restaurez pas sa copie par-dessus.
6. **Vérifiez** (§4), avant de rouvrir aux utilisateurs.

Une clé courante au jour de la sauvegarde et tournée depuis revient comme *précédente* : `ENCRYPTION_KEY` la clé en usage
aujourd'hui, celle de la sauvegarde dans `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS`, puis `vectispire reseal-secrets`
déplace les valeurs restaurées sous la clé d'aujourd'hui ([`KEY_ROTATION_RUST.fr.md`](KEY_ROTATION_RUST.fr.md)).

## 4. Vérifier une restauration

| Vérification | Attendu | Sinon |
|---|---|---|
| Le journal du démarrage | aucune ligne `… value(s) cannot be decrypted by any configured key` | il manque une clé : §5 |
| `docker compose exec control-plane vectispire reseal-secrets --check; echo $?` — sans session | `0`, ou `1` tant que des valeurs restent sous une clé précédente (`vectispire reseal-secrets` les déplace alors sous la clé courante) | `3` : une valeur qu'aucune clé configurée n'ouvre — §5 |
| Un administrateur se connecte **avec son code** | une session | `503` « The verification code could not be checked… » : la clé qui a scellé son second facteur manque — §5 |
| `GET /actuator/encryption` (session de cet administrateur) | `unreadable: 0` dans chaque magasin | — |
| `GET /api/v1/audit-log/verify` | `broken: null` ; `missingFromTable` les actions auditées d'après le dump ; `intact: false` pour cette seule raison | `broken` nomme une entrée : le dump ou la restauration a modifié une ligne |
| Un scan d'un dépôt à clé de déploiement | il clone | — |

**Lire `missingFromTable`.** Après la restauration d'une base avec le miroir vivant gardé, la réponse honnête n'est
**pas** `intact: true`. Celle de l'exercice, trois actions auditées ayant eu lieu après le dump :

```json
{"intact":false,"broken":null,"total":29,"verified":29,"unverifiable":0,"erased":0,"mirrored":true,"missingFromMirror":0,"missingFromTable":3, …}
```

La chaîne tient, et le miroir a trois entrées que la table restaurée n'a pas : les actions auditées entre le dump et la
restauration — **le reçu de la restauration**, et exactement cela : ce qu'écrit l'instance restaurée va dans les deux.
À peu près ce qu'explique le temps écoulé ; beaucoup plus, et le dump est plus vieux que vous ne le pensiez. La même
restauration avec le miroir restauré à côté dit `intact: true` sur des entrées qui n'existent plus nulle part : c'est
pourquoi le miroir reste hors de la restauration. Un `missingFromMirror` non nul dans les heures qui suivent une
restauration veut dire que le miroir a été restauré aussi.

## 5. Une restauration sans la bonne clé

Chaque cas ci-dessous est exécuté par l'exercice, sur MySQL et PostgreSQL ; les phrases sont celles du plan de
contrôle.

**Avec la mauvaise clé** — la clé courante perdue. Le plan de contrôle **démarre et sert**, et c'est ce qui rend le cas
dangereux :

- son journal nomme chaque magasin qu'il ne peut lire, au niveau error, une ligne chacun —
  `SSH deploy keys: 1 value(s) cannot be decrypted by any configured key — the key that sealed them is missing from ENCRYPTION_KEY and VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS, or the value was damaged. Nothing deletes them; enter the secret again once it is known to be lost.`
  — et de même pour `HTTPS clone tokens`, `TOTP secrets`, `TOTP backup codes` et tout autre magasin qui contient une
  valeur ;
- `vectispire reseal-secrets --check` sort avec `3` ;
- **aucun administrateur ne peut se connecter.** Tout compte administrateur doit porter un second facteur, dont le
  secret est scellé : le mot de passe est accepté, le code reçoit un `503` — `The verification code could not be
  checked: the key custody (Vault, or the encryption key) did not open the second factor. Nothing was counted against
  the account.` `/actuator/encryption` et les écrans sont donc hors d'atteinte : le journal et
  `reseal-secrets --check` sont ce qu'a l'opérateur ;
- rien de scellé n'est utilisable : aucun clonage avec une clé de déploiement, aucun ticket, aucune signature de
  notification.

**Sans la clé précédente** — une rotation n'était pas finie quand la sauvegarde a été prise, et seule `ENCRYPTION_KEY`
a été gardée. Ce qui était encore sous l'ancienne clé ne s'ouvre pas ; le reste s'ouvre. Dans l'exercice : la clé SSH,
et le second facteur de l'administrateur qui ne s'était pas connecté depuis la rotation, sont nommés dans le journal et
`reseal-secrets --check` sort avec `3` ; l'administrateur qui s'était connecté depuis — **un second facteur est rescellé
sous la clé courante à chaque vérification réussie** — se connecte, et voit la clé `"encryptionState": "unreadable"`
sur sa ligne et dans le recensement.

**Rien n'est effacé.** Aucun démarrage, recensement ou usage en échec n'écrit sur une valeur qu'il ne peut ouvrir :
dans l'exercice, après la mauvaise clé et la clé précédente manquante, les colonnes scellées sont octet pour octet ce
que contenait la sauvegarde. **Redémarrez avec les bonnes clés et tout s'ouvre.** Donc, quand une clé se révèle
manquante :

1. Ne ressaisissez pas les secrets et ne réinitialisez pas encore les seconds facteurs. Retrouvez la clé — les clés
   courante et précédentes du jour de la sauvegarde, dans l'historique de votre coffre à secrets.
2. Ajoutez-la (`ENCRYPTION_KEY`, ou `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS` pour une plus ancienne) et redémarrez : le
   journal ne nomme plus rien, `reseal-secrets --check` sort avec `0` ou `1`, et `vectispire reseal-secrets` déplace
   les valeurs anciennes sous la clé courante ([`KEY_ROTATION_RUST.fr.md`](KEY_ROTATION_RUST.fr.md)).
3. Seulement une fois qu'elle est sûrement perdue : rendez l'accès à un administrateur avec
   `vectispire reset-second-factor <nom> --confirm <nom> --force` (audité ; le compte enrôle un nouveau facteur à sa
   connexion suivante), puis ressaisissez chaque secret sur son écran (clés de déploiement, jetons, intégrations),
   réinitialisez le second facteur des autres comptes depuis l'écran des utilisateurs, et configurez une nouvelle clé
   de signature des documents. Cette dernière étape ne fait pas partie de l'exercice.

**Sans aucune clé**, le démarrage est refusé par une phrase qui nomme `ENCRYPTION_KEY` et la commande qui en fabrique
une — `ENCRYPTION_KEY: is not set: generate one with openssl rand -base64 32 …` — journalisée sous `the configuration
stops the start`, le processus sortant avec `1` : Vectispire 2 ne sert pas sans rien sous quoi sceller.

## 6. L'exercice

```bash
docker build -f vectispire-rust/Dockerfile -t vectispire:2-drill .
vectispire-rust/scripts/restore-drill.sh vectispire:2-drill mysql
vectispire-rust/scripts/restore-drill.sh vectispire:2-drill postgres
```

Il écrit des données par l'API sous deux clés (une clé SSH scellée avant une rotation, un jeton après, deux
administrateurs à second facteur), prend le dump, fait des actions auditées après lui, restaure dans une base vide et
vérifie que les colonnes scellées sont revenues octet pour octet ; puis démarre l'image dessus avec la mauvaise clé,
sans la clé précédente, et avec les deux — en relisant tout champ par champ, en vérifiant la chaîne et le compte du
miroir, en se connectant avec des codes TOTP — et enfin sans aucune clé. Ses conteneurs s'appellent
`vectispire-rust-restore-drill-*` (`DRILL_PREFIX` le change) et sont supprimés à la fin ; il ne touche à rien d'autre.
Il tourne dans [`rust.yml`](../../.github/workflows/rust.yml) (`restore`) à chaque push, sur les deux moteurs : une
restauration vérifiée une fois l'est sur le code de ce jour-là.
