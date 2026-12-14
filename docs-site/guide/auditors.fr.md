# Guide de l'auditeur : vérifier hors ligne

Ce que Vectispire vous remet se vérifie sans Vectispire : sans compte, sans accès au serveur ni à sa base,
avec, de l'installation, sa seule clé publique. `vectispire-verify` est la commande qui le fait.

Elle vérifie quatre sortes de documents :

| Document | D'où il vient | Ce qui est vérifié |
|---|---|---|
| **Le paquet de preuves d'un scan** | **Télécharger les preuves** sur un scan, ou `GET /api/v1/scans/{id}/evidence` ([Exports](exports.fr.md#scan-evidence)) | la signature d'`evidence.json`, puis chaque fichier brut contre la taille et le SHA-256 qu'il en donne ; un fichier qu'il ne liste pas est un échec |
| **L'export d'un projet** | `GET /api/v1/projects/{id}/export` | la signature d'`export.json` |
| **Le paquet de preuves de conformité** | [Conformité](compliance.fr.md#le-paquet-de-preuves) | la signature du manifeste, chaque section contre sa taille et son SHA-256, les signatures détachées du VEX et du SBOM, puis le journal d'audit de la section 02 comme ci-dessous, contre les ancrages de la section 16 |
| **Un journal d'audit** | la section `02_immutable_audit_log.jsonl` du paquet de preuves | la chaîne de hachage de bout en bout, le premier maillon rompu nommé ; avec les ancrages, sa tête contre les jetons de l'autorité d'horodatage |

## Obtenir l'outil

Le binaire est joint à chaque version, `vectispire-verify-<version>-linux-<arch>`, avec un bundle Sigstore.
Vérifiez-le avant de l'exécuter — l'identité est le workflow de publication à ce tag :

```bash
cosign verify-blob --bundle vectispire-verify-2.0.0-linux-amd64.cosign.bundle \
  --certificate-identity https://github.com/asmolabs/vectispire/.github/workflows/release-rust.yml@refs/tags/v2.0.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  vectispire-verify-2.0.0-linux-amd64
```

Il ne lie aucun pilote de base de données, aucun client HTTP, aucun runtime réseau : il lit les fichiers
que vous nommez, et rien d'autre. La même commande est dans l'image du plan de contrôle, sous
`vectispire verify` et `/usr/local/bin/vectispire-verify`.

## Obtenir la clé, et l'épingler

Tout document signé se vérifie contre **la clé publique de l'installation, obtenue à part** — jamais une
clé remise avec le document : qui altère un document remplace aussi cette clé. Le
`00_vectispire_public_key.pub` du paquet de preuves et le `VERIFY.txt` sont là par commodité ; le vérificateur ne les
lit jamais.

1. Récupérez la clé **avant** qu'on vous remette quoi que ce soit, auprès de l'installation elle-même, en
   TLS : `GET /api/v1/crypto/public-key.pub` (sans compte).
2. Faites confirmer son empreinte par un second canal — l'administrateur vous la lit, ou elle figure dans
   la lettre de mission. `vectispire-verify` affiche l'identifiant de la clé avec laquelle il a vérifié ;
   tout manifeste signé indique celui de la clé qui l'a signé (`signing_key_id`).
3. Gardez ce fichier, et utilisez-le pour tous les documents de la mission.

**Après une rotation de clé**, les documents signés avant elle se vérifient toujours sous la clé qui les a
signés : `GET /api/v1/crypto/public-keys` liste toutes les clés que l'installation a utilisées, avec leur
statut, et `GET /api/v1/crypto/public-keys/<keyId>.pub` sert chacune. Quand le vérificateur répond qu'un
document a été signé par une autre clé, il en donne l'identifiant : récupérez celle-là et épinglez-la de
la même façon.

Pour les ancrages, épinglez de même **le certificat de l'autorité d'horodatage**, ou celui de son AC :
depuis la publication de l'autorité elle-même, pas depuis l'installation.

## L'exécuter

```bash
vectispire-verify evidence.zip --key vectispire.pub
vectispire-verify project-export.zip --key vectispire.pub
vectispire-verify evidence-bundle.zip --key vectispire.pub --tsa-cert tsa-ca.pem
vectispire-verify audit.jsonl --anchors anchors.json --tsa-cert tsa-ca.pem
```

| Option | |
|---|---|
| `--key FICHIER` | la clé publique épinglée (PEM) — obligatoire pour les trois documents signés |
| `--tsa-cert FICHIER` | le certificat de l'autorité d'horodatage ou de son AC (PEM) ; répétable, et un fichier peut en contenir plusieurs |
| `--anchors FICHIER` | le document des ancrages (`GET /api/v1/audit-log/anchors`) à côté d'un journal seul ; le paquet de preuves porte les siens en section 16 |
| `--kind SORTE` | `scan-evidence`, `project-export`, `evidence-bundle` ou `audit-log` : refuse tout le reste comme illisible |
| `--json` | le rapport en JSON, pour un pipeline ou un dossier de travail |

Chaque vérification est affichée avec son résultat, et la dernière ligne est le verdict.

| Code de sortie | Verdict |
|---|---|
| `0` | **VALID** — chaque signature, empreinte, maillon et ancrage tient |
| `1` | **INVALID** — quelque chose a été altéré : une signature, une empreinte, un maillon ou un ancrage ne tient pas, un fichier a été ajouté, ou l'archive est endommagée |
| `2` | **UNREADABLE** — l'entrée n'est pas l'un de ces documents, la clé est illisible, ou la clé nécessaire n'a pas été donnée |
| `64` | la ligne de commande ne s'analyse pas |

## Ce que prouve la chaîne d'audit, et ce qu'ajoutent les ancrages

Chaque entrée d'audit porte l'empreinte de la précédente ([Journal d'audit](../administration/audit-log.fr.md)).
Le vérificateur recalcule chaque empreinte, suit chaque lien et nomme le **premier maillon rompu** — sa
position dans le fichier et l'entrée : une entrée modifiée d'un octet, une entrée supprimée au milieu, une
entrée déplacée hors de sa place (l'export liste la chaîne dans l'ordre, ses horodatages strictement
croissants).

Une chaîne seule ne voit pas **ses entrées les plus récentes supprimées**, ni un journal **réécrit en
entier** par qui tient la base : ce qui reste est une chaîne valide. Les ancrages comblent ce manque.
Configurée avec une autorité d'horodatage (RFC 3161), l'installation lui envoie périodiquement la tête de
la chaîne et garde le jeton qu'elle répond : une signature par un tiers, datée par lui, sur un énoncé de la
tête et du nombre d'entrées chaînées jusqu'à elle. Pour chaque ancrage, le vérificateur contrôle :

- la signature du jeton, par un certificat qui remonte à celui que vous avez épinglé, valide à la date
  qu'il indique et autorisé à horodater ;
- que le jeton horodate exactement l'énoncé de cet ancrage, et à la date que l'ancrage indique ;
- que la tête horodatée est toujours dans le journal, et qu'exactement autant d'entrées y mènent.

Un ancrage qui ne tient pas rend le verdict **INVALID**, et dit lequel — *la tête horodatée n'est plus dans
le journal*, ce sont les entrées les plus récentes supprimées, ou la chaîne réécrite après lui. Sans
`--tsa-cert`, les ancrages sont confrontés au journal mais leurs jetons sont déclarés **non vérifiés**, et
ne font pas le verdict.

## Limites

- **Aucune vérification de révocation.** Un certificat épinglé est cru tel qu'épinglé ; le vérificateur ne
  fait aucun appel réseau et ne peut donc demander si un certificat a été révoqué depuis. Vérifiez-le à
  part si votre mission l'exige.
- **Un journal d'audit seul n'est pas signé.** Seul, il prouve sa cohérence, pas son origine : vérifiez-le
  dans le paquet de preuves signé, ou contre des ancrages.
- **Un ancrage date la tête, pas chaque entrée.** Les entrées écrites après le dernier ancrage ne sont
  protégées que par la chaîne jusqu'au suivant — l'intervalle est le choix de l'installation (une heure par
  défaut).
- **Une signature prouve la provenance, pas la vérité** : que cette installation a produit ces octets, pas
  que les scanners avaient raison.
