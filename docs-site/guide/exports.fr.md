# Exports

Ce qui fait sortir un constat du tableau de bord pour le mettre sous les yeux de la personne
qui peut agir dessus.

## Télécharger depuis les écrans {#downloading-from-the-screens}

Chaque document ci-dessous est un bouton de l'écran auquel il appartient. **Le fichier est lu avec votre
session, puis proposé à l'enregistrement** — un lien *Enregistrer <nom du fichier>* apparaît sous les
boutons quand il est prêt. La session voyage dans un en-tête de la requête, jamais dans le lien : un lien
vers la route ne porterait aucune session, et un jeton écrit dans une adresse finit dans les journaux d'un
proxy et l'historique du navigateur. **Un refus est dit à l'endroit du bouton**, avec la raison du serveur
— un scan sans SBOM n'a pas d'attestation, une cible que vous ne voyez pas est introuvable — : un
téléchargement n'échoue jamais en silence.

**Un bouton n'apparaît que pour un rôle que la route sert :**

| Où | Documents | Proposés à |
|---|---|---|
| La page d'un scan, **Documents** | SBOM (quand le scan en a un), attestation in-toto, avis CSAF, VEX CycloneDX | tout compte sauf le lecteur d'audit |
| **Historique**, le dossier d'un dépôt | le dossier en PDF (à côté de son CSV), l'OpenVEX à côté de chaque scan terminé | tout compte sauf le lecteur d'audit |
| **Dépôts Git** et **Images**, **Exporter** sur une ligne | CSV et rapport complets, posture (PDF), OpenVEX, CSAF 2.0 | tout compte sauf le lecteur d'audit |
| **Dépôts Git** et **Images**, **SBOM** sur une ligne | le dernier SBOM et son VEX CycloneDX | tout compte sauf le lecteur d'audit |
| **Conformité**, *Exports et signatures* | le rapport d'audit (PDF), les avis OpenVEX, CSAF 2.0 et VEX CycloneDX, la clé de signature, la vérification de signature | tout compte sauf le lecteur d'audit |
| **Conformité**, *Exports et signatures* | le paquet de preuves (ZIP) | les lecteurs de la gouvernance : superutilisateur, administrateur, RSSI, auditeur |
| La page d'un scan, **Preuves** | les preuves signées du scan (ZIP) | tout compte qui agit, et l'auditeur |

Le lecteur d'audit n'atteint que la piste d'audit : aucun de ces documents ne lui est proposé.

## SARIF 2.1.0 {#sarif-210}

Pour GitHub code scanning, GitLab et Azure DevOps.

C'est l'export qui compte le plus en pratique, parce qu'il place le constat **sur la demande de
fusion qui l'a introduit** plutôt que sur un tableau de bord que quelqu'un consulte le jeudi.
Un constat annoté sur le différentiel se corrige ; le même constat dans une liste se trie.

## OpenVEX

Un document VEX construit depuis vos décisions de triage — ce que vous avez évalué comme non
affecté, et pourquoi.

Remettez-le à quiconque consomme votre SBOM. Sans lui, cette personne re-dérive votre backlog
entier depuis votre liste de dépendances et arrive à des conclusions que vous aviez déjà
instruites et écartées.

## Comment un triage se lit en VEX

OpenVEX, CSAF et CycloneDX VEX — par scan, par projet et pour tout le parc — lisent le triage d'une
issue par la même table, si bien que la même issue dit la même chose dans chaque document signé
([décision 0041](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/fr/decisions/0041-will-not-fix-is-not-not-affected.md)) :

| Triage | CycloneDX `analysis` | OpenVEX | CSAF `product_status` |
|---|---|---|---|
| en cours d'examen, en attente d'approbation | `in_triage` | `under_investigation` | `under_investigation` |
| affecté | `exploitable` | `affected` | `known_affected` |
| ne sera pas corrigé — risque accepté | `exploitable`, réponse `will_not_fix` | `affected`, action statement « Will not fix: … » | `known_affected`, remédiation `no_fix_planned` |
| non affecté, avec une justification | `not_affected` et sa justification CycloneDX | `not_affected` et la justification | `known_not_affected` et la justification comme flag |
| non affecté, sans justification | `in_triage` | `under_investigation` | `under_investigation` |
| corrigé, ou l'issue résolue | `resolved` | `fixed` | `fixed` |

- **Un risque accepté s'exporte comme une exposition.** Le client a droit à la réponse *affecté,
  aucune correction prévue* — pas à une levée que personne n'a argumentée.
- **Une justification n'est jamais inventée.** Un *non affecté* enregistré sans justification —
  lignes anciennes ou importées — part comme en cours d'investigation : personne n'a fait cette
  affirmation. CycloneDX reçoit son propre vocabulaire (`code_not_present`, `code_not_reachable`,
  `requires_environment`, `protected_by_mitigating_control`), que son schéma accepte là où il refuse
  les libellés d'OpenVEX.
- **Une demande en attente d'approbation est en cours d'investigation partout**, jusqu'à ce que
  quelqu'un l'accorde.

En SARIF, les trois statuts réglés — non affecté, ne sera pas corrigé, corrigé — sont marqués
supprimés, si bien qu'une vue de code scanning cesse de montrer ce qui a été décidé.

## Exports complets d'une cible {#complete-exports-of-a-target}

Pour une personne ou un auditeur : toutes les issues d'un dépôt ou d'une image avec **l'outil qui l'a
signalée, sa description, la remédiation proposée et tout son historique de triage**. **Exporter**, à côté du
nom de la cible sur les écrans des dépôts et des images, choisit la langue (anglais ou français) et les issues
(toutes, ouvertes ou résolues), puis enregistre :

- **CSV complet** — une ligne par issue : identifiant, gravité, CVSS et son vecteur, EPSS, KEV, catégorie
  OWASP, outil et sa version, composant, fichier et ligne, description, lien, état et dates, la remédiation
  (quoi faire, la version à atteindre, la commande), le triage (statut, justification, commentaire, qui,
  quand, jusqu'à quand) et chaque décision sur une ligne, séparées par ` | `. Les en-têtes sont ceux de
  l'API, les mêmes dans les deux langues ; les phrases sont dans la langue choisie. Une cellule qu'un tableur
  évaluerait est forcée en texte.
- **Rapport (PDF)** — une synthèse (issues par gravité, les outils, combien sont triées), puis **un bloc par
  issue**, des plus graves aux moins graves, regroupées par gravité : les faits, la description, la
  remédiation sur un encadré coloré, le triage et ses cinq dernières décisions. Un bloc qui ne tiendrait pas
  en bas de page commence sur la suivante. Au-delà de 1 000 issues, le document détaille les 1 000 plus graves
  et dit que le CSV les contient toutes.

**La remédiation est celle du produit, jamais celle d'un modèle** : un export ne sollicite pas un modèle
pour chaque issue, et un document remis à un auditeur ne dit que ce qui est enregistré — le composant et la
version corrigée pour une vulnérabilité, une fin de vie ou une licence ; révoquer et renouveler pour un
secret ; la règle ou le contrôle, et l'emplacement, pour le code et la configuration.

Dans l'API — une session ou une clé d'intégration portant le périmètre `export`, refusée comme les autres
exports (une cible que vous ne voyez pas est introuvable) :

```bash
curl -H "X-API-Key: $KEY" -o issues.csv \
  "https://vectispire.example.org/api/v1/targets/repository/42/issues-complete.csv?language=fr&state=open"
curl -H "X-API-Key: $KEY" -o issues.pdf \
  "https://vectispire.example.org/api/v1/targets/repository/42/issues-report.pdf"
```

`issues.csv` et `posture.pdf`, ci-dessous, sont inchangés : des pipelines les lisent.

Le même panneau propose, sous **Posture et VEX**, la **posture (PDF)** de la cible — des issues choisies
ci-dessus — et ses décisions de triage en **OpenVEX** et en **CSAF 2.0**. Les deux documents VEX disent
toutes les décisions, quelles que soient les issues choisies : un VEX filtré aux issues ouvertes ne dirait
rien de ce qu'il a laissé de côté. Ils s'enregistrent sous `vectispire-<kind>-<id>.posture.pdf`,
`.openvex.json` et `.csaf.json`, depuis `GET /api/v1/targets/{kind}/{id}/posture.pdf`, `…/vex` et
`…/issues.csaf.json`.

## CSV

Les issues en fichier plat, pour l'analyse que quelqu'un veut mener dans son propre outil.

## SBOM

Le SBOM exactement tel que le catalogueur l'a produit, non modifié.

Il vaut la peine de dire pourquoi il n'est pas remis en forme : un SBOM est une preuve, et une
preuve qui a subi une transformation est aussi une preuve sur la transformation.

La page d'un scan télécharge son SBOM. Pour le dernier SBOM d'un dépôt, **SBOM** sur la ligne du dépôt
dans **Dépôts Git** ouvre une fenêtre qui nomme d'abord le scan dont viennent les documents — le dernier
scan terminé qui porte un SBOM, la règle de `vectispire-cli.sh sbom --repo-id` — puis télécharge son
SBOM (`vectispire-scan-<id>.sbom.json`) ou son document CycloneDX avec VEX. Quand le dernier scan
terminé n'a pas de SBOM, la fenêtre dit que les documents viennent d'un scan plus ancien ; quand aucun
des scans terminés du dépôt parmi ses cinquante derniers n'en a, ou que le dépôt n'a aucun scan terminé,
elle le dit et ne propose rien. Dans Vectispire 2, la fenêtre interroge une seule route,
`GET /api/v1/repositories/{id}/sbom/latest`, qu'un pipeline peut aussi appeler ; l'écran de
Vectispire 1.0 lisait les scans un à un et s'arrêtait après cinq.

**SBOM** sur la ligne d'une image dans **Images** ouvre la même fenêtre, selon la même règle. Aucune route
ne nomme le dernier SBOM d'une image : l'écran lit les cinquante derniers scans de l'image, puis les scans
terminés un à un, du plus récent au plus ancien, jusqu'à en trouver un qui porte un SBOM — cinq au plus.
Au-delà de cinq sans SBOM, la fenêtre dit qu'aucun de ces cinq n'en porte, ce qui reste vrai.

La page d'un scan liste ses **Documents** : le SBOM quand le scan en a un (et le dit quand il n'en a pas),
l'attestation in-toto de ce qui a produit le résultat, les constats en avis CSAF, et les composants en
CycloneDX avec leur analyse VEX — enregistrés sous `vectispire-scan-<id>.sbom.json`, `.attestation.json`,
`.csaf.json` et `.cyclonedx-vex.json`. Un scan sans SBOM ne nomme aucun artefact à attester : son
attestation est refusée, et la page dit pourquoi.

## Preuves d'un scan {#scan-evidence}

Comment un scan a été fait, et ce que ses scanners ont réellement dit — pour un auditeur qui demande la
preuve que Syft, Grype, Semgrep et Gitleaks ont été exécutés correctement, plutôt qu'une description de
la façon dont ils le seraient ([décision 0049](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/fr/decisions/0049-each-scan-keeps-its-evidence.md)). **Télécharger les preuves** sur la page d'un
scan l'enregistre avec votre session ; un pipeline demande `GET /api/v1/scans/{id}/evidence` avec une
clé d'intégration portant la portée `export`.

```bash
curl -H "X-API-Key: $KEY" -o evidence.zip https://vectispire.example.org/api/v1/scans/42/evidence
unzip evidence.zip -d evidence && cd evidence
cosign verify-blob --key public-key.pub --signature evidence.json.sig evidence.json
```

`VERIFY.txt`, dans le zip, reprend ces commandes, et celle qui vérifie chaque fichier brut contre le
SHA-256 que le `evidence.json` signé liste pour lui : une seule signature les couvre tous.

**Ce qu'il contient** :

- `evidence.json` — le scan, sa cible, le commit cloné (ou l'empreinte d'image tirée), et pour chaque
  scanner qui a tourné : la référence d'image et l'empreinte résolue par le moteur d'exécution, la version
  de l'outil, son début, sa fin et son code de sortie, et ce qu'il a lu — la base de Grype (date de
  construction, schéma, somme de contrôle), le jeu de règles de Semgrep et l'empreinte des règles qu'il a
  reçues, l'empreinte de la configuration de Gitleaks. Un champ que l'outil ou le moteur n'a pas rapporté
  vaut `null`, jamais deviné. Un scanner qui n'a pas tourné n'a pas d'entrée ;
- `raw/syft.json`, `raw/grype.json`, `raw/semgrep.json`, `raw/gitleaks.redacted.json`, `raw/checkov.json`
  — le JSON de chaque scanner, pour ceux qui ont tourné : celui de Syft et de Grype tel qu'imprimé, les autres
  lus, caviardés (ci-dessous) et réécrits ;
- `evidence.json.sig` et `VERIFY.txt`.

**Ce qu'il ne contient jamais : la valeur d'un secret.** Le rapport de Gitleaks est réduit sur
l'exécutant, avant de quitter l'agent, aux champs qui situent un constat — règle, description, fichier,
lignes et colonnes, entropie, étiquettes, empreinte — et tout autre champ est retiré, y compris un champ
qu'une version ultérieure de Gitleaks ajouterait. Aucune empreinte de la valeur n'est gardée non plus.
La sortie de Semgrep perd les lignes de source qu'elle cite (`extra.lines` et l'`abstract_content` de
chaque métavariable, la trace de flot de données, les correctifs proposés, et les empreintes calculées sur le
code apparié), puisque ses règles comprennent des détecteurs de secrets ; celle de Checkov perd ses blocs de
code. `evidence.json` liste les champs retirés, et une sortie qui ne peut être lue pour être caviardée n'est
pas gardée du tout.

**Borné, jamais tronqué** : la sortie d'un scanner au-delà de 16 Mio compressés (`VECTISPIRE_EVIDENCE_RAW_MAX_BYTES`, voir [Configuration](../reference/configuration.fr.md#scanners)) n'est pas gardée ;
`evidence.json` garde son SHA-256 et sa taille et le dit. **La rétention** retire les fichiers bruts avec
le SBOM du scan ([Maintenance](../administration/maintenance.md)) ; la provenance reste, et
`evidence.json` dit quand les fichiers ont été retirés. Un scan fait par un agent antérieur à 1.0.0-rc.3
n'a pas de provenance, et le dit.

**Qui peut le prendre** : un compte qui peut agir (pas le gouverneur de plateforme) ou un auditeur, sur un
scan dont il voit la cible. Toute autre personne s'entend dire que le scan n'existe pas (404). Chaque
téléchargement est audité (`SCAN_EVIDENCE_EXPORTED`) et envoyé au SIEM comme `VECTI-SEC-041`. La
provenance seule — sans fichier brut — est montrée sur la page du scan à quiconque voit le scan, dans sa
carte **Provenance** ; **Télécharger les preuves** est dans une carte **Preuves** au-dessus des occurrences, et seulement pour les rôles ci-dessus. Un scan
dont l'exécutant n'a rien rapporté le dit là, au lieu de ne lister aucun scanner.

## Des documents écrits pour des gens

Deux rapports PDF, écrits pour être lus plutôt qu'analysés par une machine :

- la **posture** d'une cible — où elle en est aujourd'hui ;
- son **historique de détection et de triage** — ce qui a été trouvé, et ce qui en a été
  décidé.

Voir [Historique et preuves](history.md).

## Paquet de preuves de conformité

Un ZIP signé cryptographiquement, couvert sous [Conformité](compliance.md).

## Export de projet

Un projet entier en un document JSON signé — l'entrée que reçoit un [plugin de rapport](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/fr/decisions/0035-report-plugins.md),
et ce contre quoi une organisation écrit son propre plugin. **Télécharger l'export**, dans la section
**Rapports** de la page du projet ([plus bas](#rapports)), l'enregistre avec votre session ; un pipeline
interroge la route avec une clé d'intégration portant la portée `export`.

```bash
curl -H "X-API-Key: $KEY" -o export.zip https://vectispire.example.org/api/v1/projects/42/export
unzip export.zip                       # export.json et export.json.sig
cosign verify-blob --key public-key.pub --signature export.json.sig export.json
```

`public-key.pub` est `/api/v1/crypto/public-key.pub`, la clé qui signe chaque document de Vectispire.

**Ce qu'il contient**, chaque partie présente même vide — une liste vide veut dire « rien », `null` « non
enregistré », jamais zéro : le projet et les dépôts et images qui y sont rangés ; pour chaque cible,
l'analyse terminée la plus récente (ce qu'elle a examiné, ce qui a échoué, l'état de chaque plugin) et le
dernier verdict de la barrière ; chaque problème non résolu, avec sa décision de triage ; les décomptes
par type, sévérité, état et statut de triage, problèmes résolus compris ; les composants consolidés ;
l'état de conformité du projet ; et les énoncés de checklist — chacun de ceux qui ont été validés avec
l'empreinte de son paquet signé, et la révision ouverte marquée `draft`.

**Ce qu'il ne contient jamais** : du code source ou ce qui en est cité — le texte d'un problème n'est
repris que pour les vulnérabilités, les licences et les fins de vie, jamais le message d'un secret ou
d'une règle ; la valeur d'un secret ; un identifiant (un jeton dans l'URL d'un dépôt est masqué) ; les
octets d'un fichier de preuve (nommé par SHA-256) ; une adresse e-mail — les personnes apparaissent par
identifiant de compte et nom affiché, et un nom affiché qui est une adresse est omis.

**Qui peut en prendre un** : un compte qui peut agir (pas le gouverneur de la plateforme) ou un auditeur,
qui voit **tout** le projet, images comprises. Tout autre s'entend dire que le projet n'existe pas (404),
dans les mêmes mots que pour un projet qui n'existe pas. Une clé d'intégration restreinte à un dépôt ne
voit jamais un projet entier. Chaque téléchargement est audité (`PROJECT_EXPORTED`) et envoyé au SIEM
comme `VECTI-SEC-032`.

**Borné, jamais tronqué** : au-delà de 100 000 problèmes ou composants, ou de 64 Mio de JSON, l'export
est refusé (409 `project-export-too-large`, nommant la partie, le chiffre et la borne) plutôt que signé
incomplet.

**Son schéma** est `vectispire-project-export`, versionné `MAJEURE.MINEURE` et indiqué dans les deux
premiers champs de l'export. L'installation sert celui qu'elle produit à
`/api/v1/schemas/project-export/1` ; le fichier est
[`v1.schema.json`](https://github.com/asmolabs/vectispire/blob/main/vectispire-rust/crates/vectispire-domain-delivery/assets/schemas/project-export/v1.schema.json)
dans les sources. Une mineure ne fait qu'ajouter des champs optionnels : un plugin doit ignorer ce qu'il
ne connaît pas. Une majeure est un nouveau fichier, et les notes de version disent quand elle apparaît et
quand la précédente cesse d'être produite.

## Rapports

Un **rapport** est le document propre à votre organisation — une checklist dans la mise en page de tableur
de votre fonction sécurité, une synthèse trimestrielle dans le modèle de votre direction — rendu à partir de
l'export d'un projet par un [plugin de rapport](../administration/report-plugins.fr.md) que vos
administrateurs ont enregistré et approuvé. Vectispire donne l'export au plugin, vérifie le fichier qu'il
écrit et le signe avec la clé de la plateforme. Les rapports se trouvent sur la page du projet, dans la
section **Rapports**.

![La section Rapports d'un projet : l'export signé, le plugin de rapport activé, et deux exécutions — une produite, une en échec avec sa raison.](../assets/screens/fr/project-reports.png)

### Qui voit quoi

La section est montrée à quiconque voit le projet **entier**, images comprises : un rapport et l'export
décrivent tout le projet, ils ne sont donc construits pour personne qui n'en voit qu'une partie. Un lecteur
qui n'en voit qu'une partie en est averti, et rien ne lui est proposé.

| Vous êtes | Vous pouvez |
|---|---|
| Tout compte qui voit le projet entier | lire les plugins activés pour lui et chaque exécution, et télécharger un document produit |
| Un compte en écriture (développeur, champion sécurité, administrateur, RSSI) ou un auditeur | aussi **demander un rapport** et **télécharger l'export** |
| Un responsable sécurité (gouverneur de la plateforme, administrateur, RSSI) | aussi **activer ou désactiver** un plugin approuvé pour le projet |

Le gouverneur de la plateforme n'agit sur rien de ce que contient un projet : les deux boutons lui restent
visibles, désactivés, avec la raison. Chaque demande et chaque téléchargement de l'export sont inscrits au
journal d'audit, et un export qui quitte la plateforme est signalé au SIEM.

### Demander un rapport

Sous **Plugins de rapport activés**, appuyez sur **Demander un rapport** à côté du plugin. L'exécution
apparaît sous **Exécutions de rapport**, *En attente*, et la page la suit jusqu'à sa fin : elle interroge à
nouveau le serveur toutes les cinq secondes tant qu'une exécution attend ou tourne, et s'arrête dès qu'il
n'y en a plus. **Une exécution d'un plugin à la fois** : le bouton reste désactivé pendant qu'une est en
cours, et c'est celle-là qu'il faut attendre.

Une exécution se termine dans l'un de trois états :

| État | Ce qu'il signifie |
|---|---|
| **Produit** | Le plugin a écrit son document, le document est ce que déclare son manifeste, et son paquet signé est conservé. |
| **Échec** | Le travail a mal tourné : le plugin est sorti en erreur, a dépassé son délai, n'a rien écrit ou trop, ou aucun exécuteur n'a pris l'exécution. La raison est donnée en mots, avec le message du plugin lui-même quand il en a écrit un. Redemandez une fois la cause corrigée. |
| **Refusé** | L'image n'avait pas de signataire vérifié, ou le fichier qu'elle a écrit n'est pas ce que déclare son manifeste. **Refusé n'est pas un échec**, et s'affiche en rouge plutôt qu'en orange : c'est ainsi qu'un plugin altéré, ou dont personne ne répond, se trahit. Prévenez vos administrateurs. |

Quand la demande elle-même est refusée, la page dit pourquoi : le gouverneur de la plateforme a désactivé
le plugin, il n'a aucun manifeste approuvé, une exécution est déjà en attente ou en cours, ou cette
installation ne peut pas exécuter de plugins de rapport du tout — son worker intégré est désactivé, et cette
version ne les exécute pas sur les agents.

**Provenance**, sous chaque exécution, liste ce avec quoi elle a tourné : les empreintes du manifeste et de
l'image, le signataire, le SHA-256 et la version de schéma de l'export, les SHA-256 du document et du
paquet, et la clé de signature.

### Télécharger un document

**Télécharger** sur une exécution produite enregistre son **paquet**, un zip nommé par le serveur,
`report-<exécution>-<plugin>.zip`, de trois fichiers :

- le document, tel que le plugin l'a écrit, une fois vérifié par rapport au type que déclare son manifeste ;
- `<document>.sig`, sa signature détachée par la clé de la plateforme ;
- `provenance.json`, une déclaration signée de quel export de ce projet a été remis à quelle image,
  vérifiée comme construite par quel signataire, à la demande de qui, et le SHA-256 du document.

Un document est conservé pendant la fenêtre de conservation des preuves. Passé ce délai, la page dit que le
document n'est plus disponible ; l'exécution et ses empreintes restent.

### Vérifier un document

Vérifiez le paquet avec la clé publique de l'instance, obtenue séparément — jamais une clé remise avec le
document. Les commandes sont dans le guide d'administration,
[le document, et comment le vérifier](../administration/report-plugins.fr.md#le-document-et-comment-le-verifier),
et la section **Rapports** y renvoie.

**Ce que signifie la signature : la provenance, pas la vérité.** Elle dit quel export cette installation a
remis à quelle image, à la demande de qui, et que ce sont les octets que l'image a écrits. Elle ne dit pas
que le document rend fidèlement l'export : l'export est conservé avec l'exécution et l'image est épinglée,
quiconque doute d'un document peut donc rendre l'export à nouveau avec la même image et comparer.

**Un document retiré est marqué, et reste téléchargeable.** Quand le gouverneur de la plateforme retire le
manifeste d'un plugin, chaque document qu'il a produit est marqué **Retiré** sur son exécution, avec la date,
qui l'a retiré et la justification. Son téléchargement reste proposé — c'est la preuve de ce qui a été remis
— et, après lui, la page indique que la signature se vérifie toujours mais que l'installation ne se porte plus
garante du document. Quiconque en détient une copie peut demander si l'installation s'en porte toujours
garante ([comment](../administration/report-plugins.fr.md#linstallation-se-porte-t-elle-toujours-garante-dun-document)).

### Activer un plugin pour un projet

Les responsables sécurité voient un sélecteur **Activer** sous les plugins, qui propose les plugins
approuvés pas encore activés pour le projet. **Désactiver** à côté d'un plugin arrête les nouvelles
demandes ; ses exécutions et ses documents restent. Enregistrer, approuver et retirer des plugins se fait
sous **Administration → Plugins de rapport** ([comment](../administration/report-plugins.fr.md)).

## Personnalisation

Les exports et les rapports portent le nom de votre instance là où `VECTISPIRE_BRAND_NAME` est
posé — en-tête, PDF, sorties SARIF, VEX et CSAF. Voir
[Configuration](../reference/configuration.md).
