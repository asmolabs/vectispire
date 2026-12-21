# Guide de l'auditeur : vérifier hors ligne

Ce que Vectispire vous remet se vérifie sans Vectispire : sans compte, sans accès au serveur ni à sa base,
avec, de l'installation, sa seule clé publique. `vectispire-verify` est la commande qui le fait.

Elle vérifie six sortes de documents :

| Document | D'où il vient | Ce qui est vérifié |
|---|---|---|
| **Le paquet de preuves d'un scan** | **Télécharger les preuves** sur un scan, ou `GET /api/v1/scans/{id}/evidence` ([Exports](exports.fr.md#scan-evidence)) | la signature d'`evidence.json`, puis chaque fichier brut contre la taille et le SHA-256 qu'il en donne ; un fichier qu'il ne liste pas est un échec |
| **L'export d'un projet** | `GET /api/v1/projects/{id}/export` | la signature d'`export.json` |
| **Le paquet de preuves de conformité** | [Conformité](compliance.fr.md#le-paquet-de-preuves) | la signature du manifeste, chaque section contre sa taille et son SHA-256, les signatures détachées du VEX et du SBOM, puis le journal d'audit de la section 02 comme ci-dessous, contre les ancrages de la section 16 |
| **Le dossier d'audit d'une période** | **Dossier d'audit** sous le journal d'audit, ou `GET /api/v1/audit-log/dossier.zip` ([Journal d'audit](../administration/audit-log.fr.md#the-audit-dossier-of-a-period)) | la signature de `dossier.json`, puis chaque fichier contre la taille et le SHA-256 qu'il en donne ; un fichier qu'il ne liste pas est un échec. Le dossier ne contient que les entrées d'une période : la chaîne n'y est **pas** revérifiée, et le rapport répète ce que le manifeste signé en dit, comme la parole de l'installation — vérifiez le paquet de preuves pour la chaîne elle-même |
| **Le dossier de transparence** | `GET /api/v1/transparency/dossier.zip` — ce que l'installation exécute, et les SBOM des binaires de Vectispire | la signature de `dossier.json`, puis chaque fichier contre la taille et le SHA-256 qu'il en donne ; un fichier qu'il ne liste pas est un échec |
| **Un journal d'audit** | la section `02_immutable_audit_log.jsonl` du paquet de preuves | la chaîne de hachage de bout en bout, le premier maillon rompu nommé ; avec les ancrages, sa tête contre les jetons de l'autorité d'horodatage |

## Obtenir l'outil

Le binaire est joint à chaque version, `vectispire-verify-<version>-linux-x86_64`, avec un bundle Sigstore (la version n'est construite que pour x86-64).
Vérifiez-le avant de l'exécuter — l'identité est le workflow de publication à ce tag :

```bash
cosign verify-blob --bundle vectispire-verify-2.0.0-linux-x86_64.cosign.bundle \
  --certificate-identity https://github.com/asmolabs/vectispire/.github/workflows/release-rust.yml@refs/tags/v2.0.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  vectispire-verify-2.0.0-linux-x86_64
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
vectispire-verify vectispire-audit-dossier-2026-01-01-2026-12-31.zip --key vectispire.pub
vectispire-verify vectispire-transparency-2026-12-21.zip --key vectispire.pub
vectispire-verify audit.jsonl --anchors anchors.json --tsa-cert tsa-ca.pem
```

| Option | |
|---|---|
| `--key FICHIER` | la clé publique épinglée (PEM) — obligatoire pour tout document signé, c'est-à-dire tous sauf un journal d'audit seul |
| `--tsa-cert FICHIER` | le certificat de l'autorité d'horodatage ou de son AC (PEM) ; répétable, et un fichier peut en contenir plusieurs |
| `--anchors FICHIER` | le document des ancrages (`GET /api/v1/audit-log/anchors`) à côté d'un journal seul ; le paquet de preuves porte les siens en section 16 |
| `--kind SORTE` | `scan-evidence`, `project-export`, `evidence-bundle`, `audit-dossier`, `transparency-dossier` ou `audit-log` : refuse tout le reste comme illisible |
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

## Vérifier Vectispire lui-même {#verifying-vectispire-itself}

Les vérifications ci-dessus font confiance à la clé de l'installation. Que l'installation exécute bien le
logiciel publié — et de quoi ce logiciel est fait — se vérifie contre la version elle-même, signée par la
signature sans clé de GitHub (Sigstore) sous une seule identité : le workflow `release-rust.yml` au tag de
la version. Aucune clé durable à nous n'intervient : une signature sous cette identité veut dire que ce
fichier de workflow, exécuté dans ce dépôt pour ce tag, l'a produite. Qui peut pousser un tag et modifier
le workflow pourrait en produire une — c'est pourquoi la provenance (étape 4) nomme le commit construit,
à comparer avec celui du tag.

| | |
|---|---|
| **Émetteur** | `https://token.actions.githubusercontent.com` |
| **Identité, une version** | `https://github.com/asmolabs/vectispire/.github/workflows/release-rust.yml@refs/tags/v2.0.0` |
| **Identité, toute 2.x** | `--certificate-identity-regexp '^https://github\.com/asmolabs/vectispire/\.github/workflows/release-rust\.yml@refs/tags/v2\.'` |

Une signature du `release.yml` de Java (1.x) ne se vérifie pas contre elle, ni l'inverse.

### Ce que porte une version

| Artefact | Signé par | Attesté |
|---|---|---|
| `ghcr.io/asmolabs/vectispire`, le plan de contrôle et l'interface (linux/amd64) | `cosign sign` sur le **digest** | un SBOM CycloneDX (`cosign attest --type cyclonedx`, type de prédicat `https://cyclonedx.org/bom`) ; la provenance de build SLSA (type de prédicat `https://slsa.dev/provenance/v1`) |
| `ghcr.io/asmolabs/vectispire-agent`, l'agent (linux/amd64) | idem | idem |
| `vectispire-<version>-linux-x86_64`, `vectispire-agent-…`, `vectispire-verify-…` (joints à la version) | un bundle Sigstore chacun (`<fichier>.cosign.bundle`) | la provenance de build SLSA |
| `vectispire-image.cdx.json`, `vectispire-agent-image.cdx.json` — les SBOM des images, tels qu'attestés | un bundle Sigstore chacun | |
| `vectispire-rust-server.cdx.json`, `-agent`, `-verify`, `-ui` — les crates de chaque binaire, d'après `Cargo.lock` | un bundle Sigstore chacun | |

Les deux sortes de SBOM répondent à deux questions. Le **SBOM d'une image** (Syft sur l'image) liste les
paquets Debian et les fichiers de l'environnement d'exécution ; il ne liste pas les crates Rust compilées
dans les binaires, qui ne portent aucune métadonnée de paquet. Les **SBOM des binaires** (cargo-cyclonedx
sur `Cargo.lock`, dépendances de build écartées) listent ces crates, avec leurs versions, purls et licences.
Un inventaire de Vectispire, c'est les deux.

### 1. Prendre le digest de ce qui tourne

Vérifiez l'image que l'installation exécute réellement, pas un tag : un tag bouge, un digest nomme des
octets.

```bash
docker inspect --format '{{index .RepoDigests 0}}' <conteneur>          # Docker, Compose
kubectl get pod <pod> -o jsonpath='{.status.containerStatuses[*].imageID}'  # Kubernetes
```

Les notes de version donnent les deux digests. L'installation dit aussi de quel commit elle a été
construite — `GET /api/v1/build`, et le pied de chaque écran —, que la provenance nomme aussi (étape 4).

### 2. La signature de l'image

```bash
IMAGE=ghcr.io/asmolabs/vectispire@sha256:<digest>
cosign verify "$IMAGE" \
  --certificate-identity https://github.com/asmolabs/vectispire/.github/workflows/release-rust.yml@refs/tags/v2.0.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

De même pour `ghcr.io/asmolabs/vectispire-agent@sha256:<digest>`, l'image de chaque agent.

### 3. Le SBOM attesté

```bash
cosign verify-attestation --type cyclonedx "$IMAGE" \
  --certificate-identity https://github.com/asmolabs/vectispire/.github/workflows/release-rust.yml@refs/tags/v2.0.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  | jq -r '.payload' | base64 -d | jq '.predicate' > vectispire-image.cdx.json

jq '.components | length' vectispire-image.cdx.json                                  # combien de composants
jq -r '.components[] | "\(.type)\t\(.name)\t\(.version)"' vectispire-image.cdx.json  # lesquels
```

La commande n'affiche rien si la signature de l'attestation ne tient pas pour cette identité et ce digest ;
le SBOM décrit alors exactement l'image vérifiée. Le workflow de publication lance la même commande avant
de publier quoi que ce soit.

### 4. La provenance du build

La provenance dit quel workflow, à quel commit et sur quel runner, a construit l'image. C'est une
attestation d'artefact GitHub, vérifiée avec la CLI de GitHub :

```bash
gh attestation verify "oci://$IMAGE" --repo asmolabs/vectispire \
  --signer-workflow asmolabs/vectispire/.github/workflows/release-rust.yml \
  --source-ref refs/tags/v2.0.0 --deny-self-hosted-runners

gh attestation verify "oci://$IMAGE" --repo asmolabs/vectispire --format json \
  | jq '.[0].verificationResult.statement.predicate.buildDefinition.resolvedDependencies'
```

La seconde commande montre le commit extrait par le build ; ce doit être celui que dit
`GET /api/v1/build`. Pour les binaires, donnez le fichier au lieu de `oci://…`. Pour garder la preuve dans
vos papiers de travail et la revérifier plus tard sans le registre, `gh attestation download` enregistre le
bundle d'attestation et `gh attestation trusted-root` la racine de confiance, pour
`gh attestation verify --bundle … --custom-trusted-root …`.

### 5. Les binaires et les fichiers SBOM

Chaque fichier joint a son bundle à côté de lui sur la page de la version :

```bash
for file in vectispire-verify-2.0.0-linux-x86_64 vectispire-2.0.0-linux-x86_64 \
            vectispire-agent-2.0.0-linux-x86_64 vectispire-image.cdx.json vectispire-agent-image.cdx.json \
            vectispire-rust-server.cdx.json vectispire-rust-agent.cdx.json \
            vectispire-rust-verify.cdx.json vectispire-rust-ui.cdx.json; do
  cosign verify-blob --bundle "$file.cosign.bundle" \
    --certificate-identity https://github.com/asmolabs/vectispire/.github/workflows/release-rust.yml@refs/tags/v2.0.0 \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com "$file"
done
jq -r '.components[] | "\(.name)\t\(.version)\t\(.purl)"' vectispire-rust-server.cdx.json
```

`cosign` joint la racine de confiance publique de Sigstore à sa première exécution ; `vectispire-verify`
lui-même, une fois vérifié, ne fait aucun appel réseau.

### Ce que cela prouve, et ce que cela ne prouve pas

Que ces octets ont été construits et signés par le workflow de publication de Vectispire à ce tag, depuis
le commit que nomme la provenance, et que le SBOM décrit ces octets. Pas que le code est sans défaut — le
[registre ASVS niveau 2](../reference/asvs-register.fr.md) en est l'évaluation, la
[description du contrôle](control-description.fr.md) en dit les limites ; aucun test d'intrusion
indépendant de la 2.0.0 n'a encore été réalisé. Un scan dynamique automatisé (OWASP ZAP, connecté, chaque
nuit) vise le plan de contrôle ; ce n'est pas un test d'intrusion, et il n'est pas présenté comme tel. La version n'est construite que pour x86-64.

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
