# 0049 — Chaque scan garde une trace signée de la façon dont ses scanners ont tourné, avec leur sortie brute

**Date :** 2026-12-01 · **Statut :** acceptée · **S'appuie sur :** [0007](0007-none-is-not-an-empty-list.md), [0016](0016-no-spdx-document.md), [0027](0027-common-migrations-with-type-placeholders.md), [0035](0035-report-plugins.md) §1, [0043](0043-what-1-0-promises.md) §2, [0045](0045-on-a-cluster-without-docker-agents-run-each-scanner-as-a-pod.md) · **Décideur :** Laurent Boucher

> Le numéro 0048 est tenu par la décision sur la réécriture en Rust, non fusionnée (`docs/adr-0048-rust-2-0`) ; celle-ci prend le suivant.

## Contexte

Un auditeur a demandé la preuve que Syft, Grype, Semgrep et Gitleaks sont exécutés correctement, et si un
projet peut montrer les données brutes derrière ses constats. Aujourd'hui, il ne le peut pas :

- **Seule la sortie de Syft est gardée brute** — `t_scan.sbom`, servie octet pour octet par
  `GET /api/v1/scans/{id}/sbom` (0016). Grype, Semgrep et Gitleaks sont analysés en constats
  (`DependencyScanner.findings`, `SastScanner.findings`, `SecretsScanner.parse`) et leur JSON est jeté ; le
  rapport de Gitleaks est supprimé dès sa lecture, parce qu'il contient chaque secret en clair.
- **Rien n'enregistre comment un scan a été fait.** `ScannerImages.PINNED` nomme les empreintes dans le code,
  mais un opérateur peut remplacer n'importe quelle image par une étiquette (`withOverrides`), et le scan ne garde
  ni la référence utilisée ni l'empreinte résolue par le démon. La génération de la base de vulnérabilités de
  Grype, la version et le jeu de règles de Semgrep, la configuration de Gitleaks, le commit cloné
  (`GitClone.clone` ne renvoie rien) et le début et la fin de chaque outil sont inconnus après coup. `t_scan`
  n'en a aucun.
- **L'export de projet n'en porte délibérément aucun** (0035 §1) : aucune valeur de secret, aucun message de
  règle, aucune source. Il répond à « quel est l'état de ce projet », pas à « montrez-moi comment vous y êtes
  arrivés ».

La question d'un auditeur est la seconde. Y répondre par le code source (« l'empreinte est épinglée ici »)
prouve ce que Vectispire *exécuterait*, pas ce qu'il *a exécuté* un jour donné.

## Décision

### 1. Une provenance par scan, par outil

L'exécutant (le worker intégré ou un agent — tous deux exécutent `ScanRunner`) enregistre, pour chaque scanner
qu'il démarre :

| Champ | Source | Absent quand |
|---|---|---|
| outil | `syft`, `grype`, `gitleaks`, `semgrep`, `checkov` | — |
| référence d'image | ce que `ScannerImages` (avec remplacements) a nommé | — |
| empreinte d'image | résolue par le moteur d'exécution : les `RepoDigests` de l'image, issus de l'inspection que `ensureImagePresent` fait déjà ; sur Kubernetes (0045), le `containerStatuses[].imageID` du pod | le moteur ne l'a pas dit |
| version de l'outil | la sortie de l'outil lui-même — `descriptor.version` pour Syft et Grype, `version` pour Semgrep — sinon l'étiquette `org.opencontainers.image.version` de l'image | aucune ne le dit ; jamais devinée |
| début, fin, code de sortie | l'exécuteur, autour du conteneur | — |
| détails | Grype : `built`, `schemaVersion` et somme de contrôle de la base, tirés de son propre `descriptor.db`, plus le nom de la génération montée par `VulnerabilityDatabase`. Semgrep : le `rulesHash` du jeu de règles de la tâche et le sha256 de l'arbre de règles réellement posé. Gitleaks : le sha256 du `gitleaks.toml` passé par `--config` | l'outil ne l'a pas rapporté |

Et pour le scan lui-même : **le commit cloné** (`GitClone.clone` renvoie le `HEAD` qu'il a extrait), ou, pour un
scan d'image, l'empreinte résolue par le pull.

Checkov est inclus : il passe par le même exécuteur, et l'exclure demanderait plus de code que le garder.

### 2. Une sortie brute gardée par scan, compressée et bornée

- Grype, Semgrep, Gitleaks et Checkov gardent leur JSON, compressé en gzip, avec son sha256 et sa taille. Celui
  de Syft est déjà `t_scan.sbom` et n'est pas stocké deux fois.
- **Borné à 16 Mio compressés par outil.** Au-delà, la sortie **n'est pas stockée, jamais tronquée** —
  l'enregistrement garde son sha256 et sa taille et dit pourquoi. Un document JSON tronqué ne prouve rien.
- **Gitleaks est caviardé sur l'exécutant, avant que quoi que ce soit n'en sorte**, par liste blanche : seuls
  `RuleID`, `Description`, `File`, `SymlinkFile`, `StartLine`, `EndLine`, `StartColumn`, `EndColumn`, `Entropy`,
  `Tags`, `Fingerprint` survivent, et l'enregistrement liste les champs retirés. Une liste blanche plutôt que le
  retrait de `Secret` et `Match`, parce que Gitleaks a déjà ajouté un champ qui porte la valeur (`Line`), et
  qu'un nouveau champ doit être écarté par défaut. Aucune empreinte du secret n'est gardée : l'empreinte d'un
  identifiant court se renverse par recherche.
- **Semgrep est caviardé aussi** : `extra.lines`, `extra.dataflow_trace`, les correctifs (`fix`, `fixed_lines`,
  `rendered_fix`) et l'`abstract_content` de chaque métavariable sont du texte source, et les règles de Semgrep
  comprennent des détecteurs de secrets. Sans cela, la preuve porterait les secrets que le caviardage de Gitleaks
  vient de retirer, et la source que l'export promet de ne jamais porter. Les empreintes du code apparié
  (`fingerprint`, `match_based_id`, `syntactic_id`, le `md5sum` d'une métavariable) partent pour la raison qui fait
  qu'aucune empreinte de secret n'est gardée, et les messages d'erreur parce qu'une erreur de syntaxe cite le jeton
  rencontré. `extra.message` reste : c'est le texte même du constat, déjà montré à quiconque voit la cible. Le
  `code_block` de Checkov est retiré partout, bien que `--compact` n'en imprime aucun.
- **Une sortie caviardée est re-sérialisée**, et n'est donc plus octet pour octet ce que l'outil a imprimé ; son
  enregistrement liste les champs retirés. Celle de Grype, qui décrit des paquets et des avis et rien du texte de
  l'arbre, est gardée telle qu'imprimée. Une sortie que le caviardage ne sait pas lire n'est pas gardée du tout —
  ni ses octets ni son empreinte.
- **Le plan de contrôle vérifie avant de garder** : chaque sortie est décompressée (de façon bornée) et gardée
  seulement si elle correspond au sha256 et à la taille déclarés par l'exécutant ; une valeur hors bornes est
  écartée, jamais tronquée.
- Une étape en échec garde ce qu'elle a : un outil sorti en erreur garde sa provenance, son code de sortie et
  sa sortie brute s'il en a écrit une. Une étape qui n'a pas tourné n'a **aucun enregistrement — absent, pas
  vide** (0007).

### 3. Une table, à côté du scan

`t_scan_evidence` : une ligne par scan et par outil — `scan_id`, `tool`, `image_ref`, `image_digest`,
`tool_version`, `started_at`, `ended_at`, `exit_code`, `details` (texte JSON), `raw` (octets compressés,
nullable), `raw_sha256`, `raw_bytes`, `raw_absent_reason`. `t_scan` gagne `scanned_commit` et
`scanned_image_digest` — deux colonnes, pour qu'un commit et une empreinte d'image ne soient jamais lus l'un pour
l'autre — et `evidence_reported`, qui distingue « l'exécutant n'a rien envoyé » de « il a envoyé une preuve sans
outil ». V105 est écrite deux fois, sous `mysql/` et `postgresql/` (0027) : sa clé étrangère vers `t_scan`,
`on delete cascade`, est une structure que les marqueurs n'expriment pas.

À côté de `t_scan` plutôt que dedans : la liste des scans et chaque requête qui charge `ScanEntity` restent aussi
légères qu'aujourd'hui, et la purge (§5) vide une colonne d'une table.

### 4. Un paquet de preuves signé, par scan

`GET /api/v1/scans/{id}/evidence` renvoie un zip :

- `evidence.json` — le scan, sa cible, le commit, la provenance de chaque outil, et le sha256 de chaque fichier
  brut du zip ;
- `evidence.json.sig` — sa signature détachée par la clé de la plateforme, exactement comme l'export de projet
  est signé (`SigningKeyService`), vérifiée par `cosign verify-blob --key /api/v1/crypto/public-key.pub` ;
- `raw/syft.json`, `raw/grype.json`, `raw/semgrep.json`, `raw/gitleaks.redacted.json`, `raw/checkov.json` — ceux
  qui existent ;
- `VERIFY.txt` — les deux commandes : `cosign verify-blob`, puis `sha256sum` contre les empreintes du manifeste
  signé.

Signer le manifeste et y lister les empreintes des fichiers couvre chaque fichier d'une seule signature, comme on
signe le fichier de sommes de contrôle d'une version.

**Qui :** les rôles qui peuvent prendre un export de projet — comptes en écriture et auditeurs — sur un scan dont
ils voient la cible. La `Visibility` de la cible est résolue comme sur toute autre route de scan ; un scan hors
de celle-ci répond **404, jamais 403**. Le gouverneur de plateforme est refusé comme l'export le refuse. Une clé
d'intégration a besoin de la portée `export`. **Audité** `SCAN_EVIDENCE_EXPORTED` et **signalé** au SIEM sous
`VECTI-SEC-041`.

**La provenance seule** — sans sortie brute ni signature — est aussi servie en JSON par
`GET /api/v1/scans/{id}/provenance` à quiconque voit le scan (portée `read`), pour l'écran du scan. Elle porte des
empreintes, des versions et des heures, rien dont un lecteur des constats du scan ne dépende déjà ; la sortie
brute, qui nomme chaque fichier contenant un secret, reste réservée aux rôles de l'export.

Un agent antérieur à cette décision ne rapporte aucune preuve : le paquet se télécharge quand même, chaque
enregistrement d'outil absent et `evidence.json` disant que l'exécutant n'en a rapporté aucun. Pas un
enregistrement vide, qui dirait que l'outil a tourné sans version ni image.

### 5. La rétention suit les charges utiles

`RetentionService` retire déjà `sbom` et `cves` des scans purgeables. Il retire `t_scan_evidence.raw` des mêmes
scans dans la même passe, et met `raw_absent_reason` à « retiré par la rétention le … ». **La provenance est
gardée** : quelques centaines d'octets par outil, et c'est elle qui répond à « quelle version a tourné ce jour-là »
longtemps après la disparition des charges utiles. Supprimer un scan supprime ses lignes.

La fenêtre des charges utiles, pas celle des preuves (`evidence_retention_days`) : les sorties brutes sont la
partie volumineuse, de même nature que le SBOM à côté duquel elles se trouvent, et un paquet de preuves sans le
SBOM contre lequel la sortie de Grype a été rapprochée prouverait moins qu'il n'en a l'air. Un opérateur qui en a
besoin plus longtemps élargit la fenêtre des charges utiles.

### 6. Le contrat de l'agent

`ScanArtifacts` gagne un `Optional<ScanEvidence> evidence`. **Optionnel sur le fil** : un agent N-1 l'omet et
reste servi (0043 §2), et le test de compatibilité fait tourner l'agent précédent contre ce plan de contrôle. Les
sorties brutes voyagent en base64 dans le corps du résultat, dont la limite
(`vectispire.http.max-body.agent-result`, 256 Mo) les borne déjà, et le plafond de 16 Mio par outil du §2 les
garde bien en dessous.

## Conséquences

- Un auditeur obtient, par scan, ce qui a tourné (empreinte, version, base, règles, commit) et ce que cela a dit,
  et peut le vérifier hors ligne avec la même commande `cosign` que pour l'export de projet.
- Le stockage croît à peu près de la taille compressée de quatre documents JSON par scan — typiquement quelques
  dizaines à quelques centaines de Kio, borné à 16 Mio par outil — jusqu'à ce que la rétention le retire.
- Chaque scanner gagne une inspection qu'il fait déjà ; Gitleaks et Semgrep gagnent une passe de caviardage sur
  l'exécutant.
- **Le caviardage est une frontière de sécurité** et il est testé comme telle : un rapport Gitleaks portant une
  valeur dans chaque champ, connu ou inconnu, doit quitter l'exécutant sans cette valeur.
- La migration signifie que ceci sort dans une version mineure, pas corrective (0047).

## Rejeté

- **Garder le rapport de Gitleaks entier, chiffré par `ENCRYPTION_KEY`.** Cela mettrait chaque secret détecté
  dans la base, lisible par quiconque détient la clé — ce que `SecretFinding` existe pour éviter. Un secret se
  révoque, il ne s'archive pas.
- **Hacher le secret pour que l'auditeur puisse le rapprocher.** L'empreinte d'un identifiant court ou structuré
  se renverse par recherche ; l'empreinte Gitleaks identifie déjà le constat.
- **Tronquer une sortie trop grande au plafond.** La moitié d'un document JSON ne prouve rien et se lit comme si
  elle prouvait.
- **Ajouter les sorties brutes à l'export de projet.** L'export est un contrat lu par les plugins de rapport
  (0035) et promis sans secret ni source ; la preuve est par scan et pour un auditeur.
- **Enregistrer la provenance depuis `ScannerImages` sur le plan de contrôle.** Cela dit ce qui était configuré,
  pas ce que l'exécutant a résolu — la différence est exactement ce que produit un remplacement ou un miroir
  ré-étiqueté.
