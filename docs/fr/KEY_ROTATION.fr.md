# Faire tourner `ENCRYPTION_KEY`

*English version: [`docs/en/KEY_ROTATION.md`](../en/KEY_ROTATION.md).*

*Ceci est la procédure du plan de contrôle Java. Vectispire 2 (Rust) rescelle lui-même chaque valeur : voir
[`KEY_ROTATION_RUST.fr.md`](KEY_ROTATION_RUST.fr.md).*

`ENCRYPTION_KEY` déchiffre tout ce que Vectispire garde scellé : les clés de déploiement attachées
aux dépôts, les identifiants de registres de conteneurs, les jetons de ticketing, les enveloppes
scellées qu'un agent ouvre. La faire tourner est donc une opération sur des données vivantes, et
cette page en est la procédure.

> **Pourquoi cette page est séparée.** La procédure vivait dans
> la note de travail d'une exposition d'identifiants précise, en août 2026, remplacée depuis par une
> [note d'incident](../analysis/fr/2026-08-06_incident_exposition_identifiants.fr.md). Quelqu'un cherchant « comment faire tourner la clé »
> ouvrait un rapport d'incident et lisait l'histoire d'une fuite. Le récit de l'incident est gardé à part, daté, et la
> partie réutilisable est ici.

## La rotation

Les deux clés sont vivantes en même temps : la nouvelle pour toute écriture, l'ancienne pour les
lectures qui n'ont pas encore migré.

```bash
ENCRYPTION_KEY="<nouvelle clé>" \
VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS="<ancienne clé>" \
cd vectispire-java && ./gradlew :vectispire-core:bootRun
```

L'ancienne clé sert **au déchiffrement uniquement** — toute écriture passe sous la nouvelle.
**L'ancienne clé sort de l'environnement quand plus aucun stockage scellé n'en dépend**, pas avant :
la retirer trop tôt laisse ces valeurs illisibles — seconds facteurs refusés à la connexion, plus
rien de signé, l'en-tête d'autorisation du SIEM abandonné — sans que rien ne le dise.

Plusieurs clés précédentes peuvent être listées, séparées par des virgules — c'est ce qu'exige une
rotation interrompue.

### Quand le démarrage refuse la clé courante

Le plan de contrôle ne démarre pas sur une `ENCRYPTION_KEY` que n'importe qui pourrait calculer : le
paramètre fictif d'un modèle (`CHANGE_ME` et ses écritures) ou une phrase de passe de moins de 20
caractères. Le sel scrypt sous lequel une phrase de passe est étirée est le même pour toutes les
installations : une telle clé ne protège rien contre quiconque détient une copie de la base. Une
installation qui a déjà démarré sur l'une d'elles y a scellé ses secrets ; cette valeur est
l'**ancienne clé** de la procédure ci-dessus, et les clés précédentes ne sont pas soumises à la règle,
justement pour que cette rotation puisse les lire :

```bash
ENCRYPTION_KEY="$(openssl rand -base64 32)" \
VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS="<la valeur refusée>" \
...
```

Suivez ensuite `/actuator/encryption` ci-dessous jusqu'au bout, puis retirez la valeur refusée.
Jusque-là, ce qu'elle a scellé reste lisible pour quiconque détient une copie de la base et la valeur :
ré-enregistrez les stockages que le rapport liste, et tenez pour exposés les clés de déploiement et
jetons scellés sous elle si une copie de la base a pu vous échapper.

### Où en est la rotation : `/actuator/encryption`

Un seul rapport, pour une session d'administrateur, liste chaque stockage que Vectispire garde
scellé et combien de ses valeurs sont sous la clé courante, sous une précédente, sous aucune
(`unreadable`), ou en clair parce qu'antérieures au chiffrement :

```bash
curl -s -H "Authorization: Bearer <session d'un administrateur>" https://vectispire.example.com/actuator/encryption
```

**La rotation est terminée quand il répond `"rotationFinished": true`** — aucun stockage n'a de
`previousKey` au-dessus de zéro. D'ici là, chaque démarrage journalise aussi un avertissement par
stockage qui dépend encore d'une clé précédente, en nommant ce qui le rescelle. Le rapport dit
combien de valeurs sont où, jamais ce qu'elles contiennent.

| Stockage | Ce qui rescelle une valeur encore sous une clé précédente |
|---|---|
| Clés de déploiement SSH | ajouter la clé à nouveau, y déplacer les dépôts, supprimer l'ancienne ligne (la page *Clés SSH* et `GET /api/v1/ssh-keys` montrent l'état de chaque ligne) |
| Jetons de clonage HTTPS ([0022](../architecture/fr/decisions/0022-https-clone-tokens-are-bound-to-a-host.md)) | ajouter le jeton à nouveau, y déplacer les dépôts, supprimer l'ancienne ligne (`GET /api/v1/git-tokens`) |
| Jetons des connexions de forge ([0037](../architecture/fr/decisions/0037-discovering-repositories-at-setup.md)) | enregistrer la connexion (`PATCH /api/v1/forge-connections/{id}` — un `{}` vide suffit) ou remplacer son jeton (`PUT …/token`) |
| Clé de signature des documents | le démarrage suivant, de lui-même |
| Secrets TOTP et codes de secours | la vérification suivante du second facteur du compte — une connexion, ou une désactivation —, d'elle-même ; ou un nouvel enrôlement |
| Jeton d'accès au tracker, secret du webhook entrant du tracker | le reposer dans les réglages de ticketing (et, pour le secret du webhook, dans le tracker) |
| Secret de signature du webhook de notification | le reposer dans les réglages de notification, et chez le destinataire |
| Clé d'API OpenAI | la reposer dans les réglages de la revue par modèle |
| En-tête d'autorisation SIEM | le reposer dans les réglages SIEM |

## En production, les deux moitiés appartiennent à des fichiers

```bash
ENCRYPTION_KEY_FILE=/run/secrets/vectispire-key
VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS_FILE=/run/secrets/vectispire-previous-keys
```

Un montage de secret Docker ou Kubernetes, et les clés restent hors de `/proc/<pid>/environ`, de
`docker inspect`, des journaux de l'orchestrateur et de l'historique de ce shell. La seconde
variable existe précisément pour ce moment : une rotation est le moment où deux clés sont vivantes
en même temps, et sans elle l'ancienne — qui déchiffre encore de vraies lignes — devrait retourner
dans l'environnement pour achever une rotation dont tout l'objet était d'en sortir la nouvelle.

Le fichier contient la même liste, séparée par des virgules ou des retours à la ligne ; une clé par
ligne est la forme lisible dès lors qu'elle n'est plus comprimée sur une ligne de shell.

**Définir une variable et sa forme `_FILE` ensemble est refusé au démarrage plutôt que départagé**,
de sorte que la migration de l'une vers l'autre est terminée quand vous le croyez. Et un chemin qui
ne résout pas arrête l'application au lieu de démarrer sans clé — ce qui compte ici plus
qu'ailleurs : un déploiement sans clé continue de tout lire et ne refuse que les nouvelles
écritures. En pleine rotation, cela ressemble exactement à un succès.

## Ce qu'une rotation ne couvre pas

- **La chaîne d'audit** est hachée, pas chiffrée. Faire tourner la clé ne la casse ni ne la
  rescelle.
- **Les clés d'agent** sont leurs propres identifiants : elles se révoquent et se réémettent depuis
  la page des agents.
- **Les mots de passe** sont des empreintes Argon2id et n'impliquent pas cette clé ; ils sont
  réécrits sous les paramètres courants à la connexion suivante du compte.
- **Une sauvegarde prise avant la rotation** a toujours besoin de la clé qui était courante au
  moment où elle a été prise. Un instantané et la clé qui l'ouvre sont deux artefacts : gardez-les
  séparés, et gardez l'ancienne clé aussi longtemps qu'une sauvegarde que vous restaureriez encore
  a été écrite sous elle. [Sauvegarde et restauration](BACKUP_AND_RESTORE.fr.md) dit comment les
  deux se prennent, se gardent et se restaurent ensemble.

# Faire tourner la clé de signature des documents

La **clé de signature des documents** est une autre clé, et faire tourner `ENCRYPTION_KEY` ne la
touche pas. Elle signe ce que Vectispire remet à des personnes extérieures — paquets de preuves,
exports VEX, CSAF et CycloneDX, approbations de checklist, exports de projet et provenance des
documents de rapport — et ces destinataires les vérifient contre la moitié publique que Vectispire
publie. La faire tourner change ce qu'ils doivent croire : la procédure les concerne surtout eux.

Elle vient de l'un de deux endroits : `vectispire.signing.key` (un PEM PKCS#8 P-256 :
`VECTISPIRE_SIGNING_KEY` dans le `.env` de la composition, `secrets.signingKey` dans le chart) ou,
quand il est vide, une clé que Vectispire a générée au premier usage et garde dans `t_setting`,
scellée sous `ENCRYPTION_KEY`.

## Ce que deviennent les documents signés avant

**Ils restent vérifiables.** Chaque clé publique avec laquelle ce déploiement a signé est
enregistrée — les moitiés publiques seulement, dans `t_setting`
(`internal.document_signing_keys.sealed`), **scellées sous `ENCRYPTION_KEY`** — et publiée :

| Route (sans compte) | Répond |
|---|---|
| `GET /api/v1/crypto/public-key.pub` | la clé **active**, comme avant |
| `GET /api/v1/crypto/public-keys` | toutes les clés : `keyId`, `status` (`ACTIVE`, `RETIRED`, `REVOKED`), `publicKey` (PEM), `activeFrom`, `retiredAt` |
| `GET /api/v1/crypto/public-keys/<keyId>.pub` | l'une d'elles, dans le PEM que lit `cosign verify-blob --key` |

L'identifiant d'une clé est le SHA-256 de son encodage DER, en hexadécimal. Un document nomme la clé
qui l'a signé : le `keyid` d'une enveloppe DSSE, la clé jointe à un paquet de preuves (par commodité
seulement — calculez son identifiant, puis demandez cet identifiant à l'instance), le
`signing_key_id` qu'enregistrent un document de checklist et une exécution de rapport.
`POST /api/v1/crypto/verify` essaie la clé active, puis les clés retirées, et dit laquelle
correspond (`keyId`, `keyStatus`).

**L'enregistrement commence au premier démarrage d'une version qui l'a (1.0.0).** Une clé remplacée
avant n'y figure pas. Démarrez une fois en 1.0.0 avec la clé que vous avez, vérifiez qu'elle est
listée `ACTIVE`, et seulement ensuite faites la rotation.

**Pourquoi une liste de clés publiques est scellée.** Elle ne contient rien de secret ; ce qu'elle
décide, c'est quelles clés sont celles de Vectispire — chaque clé qu'elle contient vérifie comme
celle de Vectispire, sur `/api/v1/crypto/verify` et pour quiconque lit la liste. La clé privée est
scellée pour que qui peut écrire dans la base ne puisse pas signer au nom de Vectispire ; une liste
que n'importe qui disposant de cet accès pourrait allonger rendrait ce pouvoir. L'enregistrement est
donc scellé pour sa ligne, et un enregistrement qui ne l'est pas — en clair, scellé pour une autre
ligne, ou sous une clé qui n'est plus configurée — est refusé en entier : rien de ce qu'il contient
n'est publié ni ne vérifie, seule la clé active l'est, et la ligne est laissée telle quelle pour qui
enquête. L'instance journalise le refus.

**Un build de `develop` antérieur à la 1.0.0-rc.1** gardait la liste en clair, dans
`internal.document_signing_keys`. Aucune release ne l'a fait. Cette ligne n'est jamais crue : chaque
démarrage journalise les identifiants de clé qu'elle liste et qui ne sont pas publiés. Si cette
installation a bien signé avec elles, nommez-les — elles seules — dans
`vectispire.signing.adopt-unsealed-keys` (`VECTISPIRE_SIGNING_ADOPT_UNSEALED_KEYS`, séparés par des
virgules) et redémarrez : elles sont scellées dans l'enregistrement à ce démarrage, publiées et
vérifient dès lors, et le réglage peut être retiré. Vérifiez chaque identifiant contre ce que vous
avez publié avant de le nommer : la ligne appartient à quiconque pouvait écrire dans la base. Elle
est lue, jamais réécrite.

## La rotation

Exécutée chaque nuit, telle qu'écrite ici, par `scripts/signing-key-rotation-drill.sh` contre l'image
livrée : un dossier de preuves signé avant la rotation est vérifié avec openssl contre la clé publiée
sous son identifiant, et un dossier signé après contre la clé active.

**1. Générez la nouvelle clé**, là où elle sera gardée :

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out vectispire-signing-key.pem
```

**2. Notez la clé en usage**, pour la reconnaître ensuite :

```bash
curl -s https://vectispire.example.com/api/v1/crypto/public-keys
```

**3. Configurez la nouvelle clé et redémarrez.** Avec la composition, mettez le PEM dans `.env` en
`VECTISPIRE_SIGNING_KEY` (il arrive dans le conteneur comme un fichier) ; avec le chart,
`secrets.signingKey` ; sinon `vectispire.signing.key`, ou un fichier de ce nom dans le répertoire
que lit `SPRING_CONFIG_IMPORT=configtree:`. Une clé configurée l'emporte toujours sur la clé
stockée. Avec plusieurs instances, redémarrez-les toutes : jusqu'à ce que la dernière ait
redémarré, les anciennes signent encore avec l'ancienne clé, et ces signatures se vérifient comme
celles d'une clé retirée.

**Pendant que les instances redémarrent l'une après l'autre**, toutes publient la même liste : les
statuts sont ceux de l'enregistrement, écrit par la première instance qui signe avec la nouvelle
clé. Dès lors `public-key.pub` sert la nouvelle clé depuis chaque instance, tandis qu'une instance
pas encore redémarrée continue de signer avec l'ancienne — un document signé dans cette fenêtre
nomme donc l'ancienne clé, se vérifie contre `public-keys/<keyId>.pub` comme celui d'une clé
retirée, et son `retiredAt` peut précéder sa signature. Une clé retirée n'est pas une clé révoquée :
ce qu'elle a signé reste authentique, quelle qu'en soit la date. Une instance pas encore redémarrée
ne reprend jamais l'enregistrement, même quand elle signe pour la première fois après la rotation.
Terminez les redémarrages avant de prévenir les destinataires (étape 5).

**4. Vérifiez.** La même requête liste maintenant la nouvelle clé `ACTIVE` et la précédente
`RETIRED`, avec la date de son remplacement. Quand la précédente était la clé générée, elle est
listée aussi : c'est celle qui a signé tous les documents jusqu'ici.

**5. Prévenez les destinataires.** Quiconque a épinglé `public-key.pub` doit la récupérer à
nouveau ; quiconque vérifie un document plus ancien récupère la clé qu'il nomme sur
`public-keys/<keyId>.pub`. La liste sert mieux les destinataires qu'une clé unique : c'est elle qui
leur permet de vérifier un document d'avant une rotation sans vous demander de quelle clé il
s'agissait.

**6. L'ancienne clé privée.** La vérification n'a besoin que de la moitié publique, que Vectispire
garde. Le fichier d'une clé configurée peut être détruit dès que vous ne reviendrez plus en
arrière ; retirer à nouveau `vectispire.signing.key` rend active la clé stockée — ou une clé
nouvellement générée s'il n'y en avait pas — et la clé qu'elle remplace est retirée à son tour. Une
clé générée reste scellée dans `t_setting` et continue d'apparaître dans `/actuator/encryption` ;
elle ne signe rien tant qu'une clé est configurée.

## Quand la clé est compromise

Faites la rotation comme ci-dessus, et listez l'identifiant de la clé compromise dans
`vectispire.signing.revoked-keys` (`VECTISPIRE_SIGNING_REVOKED_KEYS`, séparés par des virgules) sur
chaque instance :

- elle reste publiée, `status: REVOKED`, pour qu'un destinataire apprenne pourquoi un document ne se
  vérifie plus ;
- `POST /api/v1/crypto/verify` répond `valid: false` pour une signature qu'elle a faite, même si
  elle correspond : qui la détient peut tout signer ;
- une instance dont la clé de signature est révoquée refuse de démarrer, et dit pourquoi : une clé
  configurée, ou la clé générée quand aucune n'est configurée. Une clé générée illisible
  (`ENCRYPTION_KEY` perdue) ne signe rien de toute façon, et elle est refusée à la première
  signature, pour cette raison.

Réémettez ensuite les documents qui comptent encore — exportez-les à nouveau — et dites à leurs
destinataires lesquels remplacent lesquels. Une révocation ne vaut que par les destinataires qui
consultent la liste : raison de plus pour les y renvoyer plutôt qu'à un fichier unique.

## Avec `ENCRYPTION_KEY`

Les deux rotations sont indépendantes ; faites-les l'une après l'autre, pour que le rapport de
chacune dise de quoi il parle.

- **Faire tourner `ENCRYPTION_KEY`** rescelle la clé de signature générée au démarrage suivant, et
  `/actuator/encryption` la compte comme *Document signing key*. La clé de signature elle-même ne
  change pas, et aucun destinataire ne le remarque.
- **Faire tourner `ENCRYPTION_KEY`** rescelle aussi l'enregistrement des clés publiées au
  démarrage suivant, et `/actuator/encryption` le compte comme *Published document signing keys*.
- **Perdre `ENCRYPTION_KEY`** rend illisible une clé de signature générée : la signature est
  refusée plutôt qu'une nouvelle clé improvisée. Configurez une nouvelle clé de signature : c'est
  une rotation. **Cela rend aussi illisible l'enregistrement des clés publiées** : seule la clé
  active est publiée, et les documents signés avec une clé retirée cessent de vérifier ici — les
  copies des clés que vos destinataires ont récupérées les vérifient toujours. Restaurer la clé
  ramène l'enregistrement ; il n'est jamais écrasé entre-temps. Sauvegardez `ENCRYPTION_KEY`.
- **Sans `ENCRYPTION_KEY`, rien n'est enregistré** : une clé de signature configurée signe et est
  publiée comme clé active, seule, et ce qu'elle a signé cesse de vérifier dès qu'une autre clé la
  remplace. Posez `ENCRYPTION_KEY` avant la première rotation.
- **L'enregistrement est dans la base**, donc dans chaque sauvegarde : une restauration ramène les
  clés publiées au moment où elle a été prise, lisibles avec l'`ENCRYPTION_KEY` de ce moment.
