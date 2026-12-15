# Constats et triage

Une issue est un problème, suivi d'un scan à l'autre. C'est là que le travail se fait
réellement.

![La liste des constats : vulnérabilités ouvertes et secrets exposés avec gravité, badge KEV, composant, échéance de remédiation et état de triage.](../assets/screens/fr/issues.png)

![La liste des constats en thème sombre.](../assets/screens/fr/issues-dark.png)

## Ce qui identifie une issue

L'empreinte **ignore délibérément la version du paquet**. Une dépendance qui reste vulnérable
sur trois correctifs successifs est une issue avec un historique et une décision, pas trois
issues qu'il faut chacune décider à nouveau.

Chaque issue porte : sa première apparition, le nombre de fois qu'elle a été vue, l'existence
d'une version correctrice, le caractère direct ou transitif du paquet, son score EPSS, son
statut KEV, et son historique de triage.

## Les deux axes

| | Écrit par | Valeurs |
|---|---|---|
| **État** | le pipeline, depuis ce que les scanners ont observé | `open`, `resolved` |
| **Statut de triage** | une personne | `under review`, `affected`, `not affected`, `will not fix`, `fixed` — et `pending approval` tant qu'une décision attend une seconde personne |

Ils ne s'écrivent jamais l'un l'autre. Supprimer une issue ne la résout pas, et un scan qui
résout une issue n'efface pas ce que quelqu'un a décidé à son sujet.

## Trier

Ouvrez une issue et consignez une décision dans le vocabulaire VEX, avec une
**justification** et éventuellement un **commentaire**. La justification est la partie qui doit
vous survivre : « non atteignable dans notre configuration », « non livré en production »,
« code vendu que nous n'exécutons pas ».

`not affected`, `will not fix` et `fixed` **règlent** l'issue : elle cesse de faire échouer la
barrière et sort des chiffres du backlog. Sous la [double validation](../administration/four-eyes.md),
quelqu'un qui ne peut pas approuver ne fait que demander `fixed` — l'issue attend en `pending approval`,
toujours comptée, jusqu'à ce qu'un approbateur l'accorde. **`not affected` et `will not fix` attendent
toujours une seconde personne**, quel que soit le demandeur — administrateur compris — et quel que soit le
réglage (2.1) : la fenêtre dit *demander* plutôt qu'*enregistrer*, la page de l'issue montre qui a demandé
et, une fois approuvée, qui a approuvé, et la demande s'approuve depuis l'issue ou depuis
**Constats → Approbations en attente** ([Risques acceptés : toujours quatre yeux](../administration/four-eyes.fr.md#accepted-risks-always-four-eyes)). La ligne dit ce qui a été demandé, et un
approbateur qui l'ouvre trouve ce statut et la date de réexamen proposée déjà choisis : la demande est
accordée telle quelle ou refusée, jamais accordée comme autre chose.

![Détail d'une issue : description CVE, scores CVSS et EPSS, statut CISA KEV, ticket lié, occurrences par scan et historique des décisions.](../assets/screens/fr/issue-detail.png)

![Détail d'une issue en thème sombre.](../assets/screens/fr/issue-detail-dark.png)

![Approbations en attente : exceptions sur issues et règles de triage permanentes en attente d'une seconde personne.](../assets/screens/fr/approvals.png)

Une décision n'est jamais écrite par-dessus ce qui a changé depuis que vous avez ouvert l'issue. Si un
scan l'a reprise, ou si quelqu'un d'autre a décidé, entre votre lecture et votre enregistrement, la
décision est refusée avec *l'issue a changé entre-temps* et rien n'est consigné : rouvrez-la et décidez
sur ce qu'elle dit maintenant. Un scan qui écrit pendant que vous décidez ne défait pas non plus votre
décision — il relit l'issue et la garde.

### Accepter un risque {#accepting-a-risk}

**Ne sera pas corrigé — risque accepté** sert pour une vulnérabilité qui s'applique bel et bien et
que l'équipe a décidé de ne pas corriger. Ce n'est pas *non affecté* : chaque justification VEX dit
pourquoi un produit n'est **pas** exposé, et aucune n'est vraie ici. La décision ne porte donc
**aucune justification** — le serveur en refuse une — et **exige une date de réexamen** : une
acceptation sans date est celle que personne ne regarde plus. Les documents VEX exportés continuent de
dire que le produit est affecté, sans correction prévue ([décision 0041](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/fr/decisions/0041-will-not-fix-is-not-not-affected.md)), et l'acceptation figure
au [registre des exceptions](exceptions.md).

Avant la 0.11.0, une acceptation n'avait pas de statut à elle et s'enregistrait comme *non affecté*,
avec une justification choisie dans une liste où aucune ne s'appliquait ; le *Won't Fix* d'un
traqueur en devenait une aussi.

### Dates de réexamen {#review-dates}

Une suppression est une affirmation sur un contexte, et les contextes changent. Posez une
**date de réexamen** sur la décision : l'issue revient à *en cours d'examen* à cette date, avec
sa justification et son commentaire intacts.

C'est le mécanisme qui empêche un backlog de triage de se dégrader en silence permanent. « Non
atteignable dans notre configuration » était vrai quand la configuration était ce qu'elle était.

Les issues dont l'échéance est passée sont signalées comme telles dans la liste.

### Triage en masse

Une CVE présente dans quarante dépôts est **un jugement sur un contexte**, pas quarante — et la
décider quarante fois est la façon dont le triage cesse d'avoir lieu.

Restreignez la liste avec les filtres, sélectionnez, décidez une fois. La transaction est
tout-ou-rien, et chaque issue enregistre malgré tout sa propre transition dans son propre
historique : une décision en masse qui réécrirait silencieusement quarante lignes serait
indiscernable de quarante lignes éditées à la main, et le registre doit pouvoir faire la
différence.

### Règles de triage permanentes {#standing-triage-rules}

Le triage en masse règle les issues qui existent. Le scan suivant qui trouve la même chose ailleurs — une
autre fixture de test avec une clé factice, la même CVE dans une nouvelle image — ouvre une nouvelle issue,
et le jugement est à refaire. Une **règle de triage permanente** le fait une fois : *dans ce dépôt (ou ce
projet), les constats de ce type, de cet identifiant, sous ce chemin, sont décidés ainsi*, jusqu'à une date
de réexamen.

**Elle décide ; elle ne cache jamais.** Le scan enregistre toujours le constat et l'issue est toujours
créée. La règle la règle à sa création, et son historique le dit — *par la règle permanente n° N*, sans
personne pour auteur. Rien n'est filtré avant l'ingestion : une règle ne peut pas faire disparaître un
constat, et une issue qu'elle a réglée est comptée, exportée et rouverte comme les autres
([décision 0050](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/fr/decisions/0050-a-standing-triage-rule-decides-new-issues-it-never-hides-a-finding.md)).

**Ce que dit une règle** : une portée (un dépôt ou un projet), un type de constat, un identifiant (un id de
règle, une CVE…), un motif de chemin (`*` dans un répertoire, `**` au travers ; crochets et accolades
refusés), l'outil pour les constats de plugin et importés, et la décision elle-même — le statut, sa
justification et un commentaire — avec une **date de réexamen**, à un an au plus. Chaque issue qu'elle
règle prend cette date.

**Approuvée comme la décision qu'elle répète.** Une règle passe en approbation exactement là où la
décision y passerait — et une règle est une acceptation permanente : elle attend donc toujours une seconde
personne, quel que soit l'auteur et quel que soit le réglage (2.1) ; sous le
[principe des quatre yeux](../administration/four-eyes.md#standing-triage-rules) cette personne doit en
plus être indépendante de celle qui la propose. Proposer demande l'accès en écriture
et la vue sur chaque dépôt que couvre la portée ; une règle absente ou invisible répond comme introuvable.
Une clé d'API ne peut pas en proposer.

**Les secrets sont permis, étroitement.** Une règle sur des secrets nomme l'**id de règle exact**, un
chemin qui désigne un **répertoire** (`src/test/fixtures/**`, pas `**`), un réexamen **à 90 jours au plus**,
et **demande toujours deux personnes**, quel que soit le réglage des quatre yeux. Elle ne distingue pas une
valeur fictive d'une vraie clé — seul l'agent voit la valeur — : elle dit où l'équipe a décidé que les
secrets ne sont pas réels, et l'événement de fuite est toujours émis pour chacun.

**Sa vie.** *Règles de triage permanentes*, sous **Issues**, les liste par état :

![Règles de triage permanentes : règles actives, en attente d'approbation, expirées et retirées avec portée, motif et décision.](../assets/screens/fr/triage-rules.png)

| État | Sens |
|---|---|
| En attente d’approbation | proposée ; ne décide encore rien. Son auteur peut la retirer, un approbateur la refuser. |
| Active | décide les issues correspondantes que crée chaque scan. |
| Retirée | arrêtée ; les issues qu'elle a réglées le restent. |
| Révoquée | elle était fausse : chaque issue qu'elle a réglée revient *en cours d'examen*. |
| Échue | sa date de réexamen est passée ; ses issues échoient avec elle, comme toute décision. |
| Refusée | écartée avant d'avoir rien décidé. |

Une règle ne se modifie jamais : pour en changer, retirez-la et proposez-en une autre.

**Les issues qui existent déjà** ne sont pas touchées par une règle. Sa page liste les issues ouvertes en
revue qu'elle reconnaît — 500 au plus, la page dit quand il y en a davantage —, chacune liée à sa propre
page ; réglez-les par un [triage en masse](#triage-en-masse), en ne cochant que celles-là : le backlog ne
filtre pas par motif de chemin. Le formulaire de proposition est sur l'écran des règles, **Nouvelle règle**.

## Filtres à connaître

- **Outil** — l'outil qui a signalé l'issue : le nom qu'un plugin donne à son outil, sinon le scanner
  (`grype`, `semgrep`, `gitleaks`, `checkov`) ou la source de l'import. La liste ne propose que les outils
  des issues que vous voyez (`GET /api/v1/issues/tools`) ; dans l'API, `tool` sur `GET /api/v1/issues`,
  comparé exactement, sans tenir compte de la casse. Le tableau montre l'outil dans sa propre colonne.
- **Type** — comprend **Plugin (analysé par Vectispire)** et **Importé (déclaré par la CI)**, les deux
  sortes de constats produits par un autre outil (voir [Plugins et imports SARIF](../administration/plugins.md)).
  La ligne dit quel plugin ou quelle source, et la page de l'issue a une carte **Provenance**.
- **Corrigeables seulement** — masque tout ce dont aucune version correctrice n'est publiée.
- **Dépendances directes** — masque ce qu'une publication en amont, et non vous, doit corriger.
- **Activement exploitées (KEV)** — la liste la plus courte, et celle à lire en premier.
- **Triées / non triées** — ce qui a été décidé face à ce qui ne l'a pas été.
- **Échéance dépassée** — les constats ouverts qui ont dépassé le délai de correction de leur
  gravité, triage réglé exclu (voir [Délais de correction](remediation-delays.md)).
- **Projet ou solution** — `project_id` / `solution_id` sur `GET /api/v1/issues` : les problèmes des
  dépôts rangés dans ce projet (ou dans un projet quelconque de cette solution) au moment où vous
  demandez, si bien qu'un dépôt rangé ou déplacé depuis compte là où il est désormais. Les images ne
  sont dans aucun projet et ne correspondent jamais. Comme tout filtre, il est **restreint à ce que
  vous pouvez voir** : un projet que vous ne voyez qu'en partie montre les problèmes de cette partie —
  celle que l'arborescence des solutions vous montre — et un projet dont vous ne voyez rien montre une
  liste vide, exactement comme un projet qui n'existe pas. Les pastilles de l'arborescence comptent
  sans le triage réglé ; ajoutez `unsettled=true` pour que la liste s'accorde avec elles.

  À l'écran, la liste **Projet ou solution** propose les solutions et les projets de l'arborescence que
  vous voyez, et **Tous les projets** retire le périmètre en laissant les autres filtres tels quels. Un
  chiffre par sévérité sur une solution ou un projet dans **Solutions et projets**, et sur la page d'un
  projet, ouvre cette liste avec le périmètre, cette sévérité et **Masquer le triage réglé** déjà
  positionnés (voir [Solutions et projets](../administration/solutions-and-projects.md)) ; la page du
  projet mène aussi à toutes ses issues non réglées. Un projet que l'arborescence ne vous montre pas est
  nommé par le numéro du lien, au-dessus de la liste vide ordinaire.
- **Cible** — un dépôt ou une image (`repository_id` / `container_id`), proposés parmi les dépôts et
  les images que vous voyez ; un dépôt et une image à la fois ne correspondraient à rien, la liste en
  prend un. Le chiffre *n en cours* des écrans des dépôts et des images, une cible de l'arborescence des
  solutions et **Issues de cette cible** sur la page d'un projet ouvrent la liste restreinte à elle.
- **Catégorie OWASP** — `owasp_category` : les issues que la [grille OWASP](risk-analysis.md#surface-dattaque-et-owasp)
  place en `A01`…`A10`, ou dans l'une quelconque des dix. Le chiffre d'une catégorie sur la grille, dans
  une semaine de la vue hebdomadaire ou dans le rapport OWASP d'un dépôt ouvre cette liste avec la
  catégorie, le même périmètre et **Masquer le triage réglé**, de sorte que la liste et le chiffre
  s'accordent.
- **Dates de la vie d'une issue** — repliées sous les filtres : *ouverte au* jour donné, *apparue*,
  *résolue* ou *rouverte* entre deux jours (`open_at`, `first_seen_from`/`_to`, `resolved_from`/`_to`,
  `reopened_from`/`_to`), en UTC, bornes incluses. Avec une date et sans état choisi, tous les états sont
  listés : une issue ouverte un jour passé est souvent résolue depuis. Le chiffre d'une semaine dans la
  vue OWASP hebdomadaire ouvre la liste avec elles.
- **Recherche, et un identifiant** — le champ de recherche trouve une partie d'un identifiant, d'un
  paquet ou d'un chemin : `CVE-2021-4428` trouve aussi `CVE-2021-44228`. Il accepte jusqu'à 500
  caractères, la plus longue de ces colonnes, et le dit sous le champ une fois qu'il est plein. Un lien qui désigne un
  identifiant — une CVE du [plan de remédiation](remediation.md), un identifiant que plusieurs problèmes
  partagent dans un rapport OWASP — ouvre la liste avec `identifier` à la place, qui correspond
  **exactement** (sans tenir compte de la casse) : la liste tient cet identifiant et aucun voisin ; de
  même pour un identifiant du [rayon d'impact](risk-analysis.md#rayon-dimpact), sur la cible qui le porte.
  Il s'affiche dans le champ **Identifiant exact**, où il se tape ou s'efface ; le champ de recherche reste
  libre et garde, à côté, sa recherche par sous-chaîne. Comme tout filtre, il est restreint à ce que vous
  pouvez voir.
- **Masquer le triage réglé** — écarte ce qui a été jugé non affecté, accepté comme ne sera pas
  corrigé ou marqué corrigé. C'est la
  règle selon laquelle comptent les chiffres par gravité du tableau de bord, et les liens depuis ces
  chiffres l'activent.

## L'adresse est le filtre

Chaque filtre de la liste est gardé dans son adresse — `/issues?severity=high&unsettled=true` — : une
liste filtrée se met en favori ou s'envoie et se rouvre telle quelle, et une issue ouverte depuis elle y
revient. Changer un filtre réécrit l'adresse au lieu d'ajouter à l'historique du navigateur :
**Précédent** revient à la page d'où la liste a été ouverte, et non à travers chaque filtre essayé en
chemin. Les vues (**Ouvertes**, **Exploitées**…) gardent la cible, le projet ou la solution choisis.

Un lien que la liste ne comprend pas — une sévérité inconnue, un identifiant qui n'est pas un nombre, une
date qui n'est pas un jour, une plage dont la fin précède le début — voit cette partie écartée et le reste
appliqué, plutôt que d'échouer : l'écran ne montre jamais d'erreur pour un mauvais lien. Les chiffres du
tableau de bord — une sévérité, les issues critiques, les vulnérabilités exploitées, celles hors délai —
ouvrent chacun la liste qu'ils comptent.

## Un ordre qui fonctionne

1. Les entrées KEV, quel que soit leur CVSS.
2. EPSS élevé.
3. Directes et corrigeables.
4. Tout le reste, par gravité.

Un classement par gravité d'abord place une critique inexploitable dans une dépendance
transitive devant une élevée activement exploitée dans un paquet que vous avez déclaré. Ce
n'est pas le bon après-midi de travail.

## La page d'une issue {#an-issues-page}

Outre ce qu'est l'issue, où elle a été vue et ce qui a été décidé, la page dit **qui l'a détectée** —
l'outil, sa version quand l'outil la déclare, et les scans qui l'ont vue en premier et en dernier.

- **Remédiation proposée**, pour qui peut décider de l'issue : demandée quand vous appuyez sur le bouton,
  jamais à l'ouverture de la page. Revue par modèle active, l'avis du modèle, présenté comme tel ; sinon
  celui du produit — la version à atteindre, la commande de mise à jour quand l'écosystème du composant en a
  une sûre à coller, l'inscription au catalogue CISA KEV et la probabilité EPSS. **Reprendre cette
  suggestion dans le triage** remplit le formulaire de triage avec le statut VEX suggéré, sa
  justification quand le statut en prend une, et son énoncé marqué *[Suggestion IA]* ; rien n'est décidé
  avant l'envoi du formulaire. Une suggestion *under investigation*, qui n'est pas un statut de triage,
  devient *en examen*.
- **Toutes les données (JSON)**, repliées : tout ce que le serveur a répondu sur l'issue, en texte, avec
  **Copier le JSON** pour le placer dans le presse-papiers (refus ou restriction du navigateur signalés),
  pour qui en a besoin en entier — pour la citer dans un ticket ou la comparer au rapport du scanner.
- **Sortie brute du scanner**, quand l'issue vient d'un scanner intégré (`syft`, `grype`, `gitleaks`, `semgrep`,
  `checkov`) : la provenance consignée pour le dernier scan qui l'a vue et — pour les comptes en écriture et
  les auditeurs (ou tout lecteur pour le SBOM Syft) — **Afficher la sortie brute** (dans la page jusqu'à
  512 Kio) et **Télécharger la sortie brute** (`GET /api/v1/scans/{id}/evidence/{tool}`, caviardée sur
  l'exécutant pour Gitleaks, Semgrep et Checkov). Si l'exécutant n'a rien rapporté, si ce scanner n'a pas
  tourné dans ce scan ou si la rétention a retiré la sortie, la page en donne la raison plutôt que de montrer
  un bloc vide. Le gouverneur de plateforme ne lit que la provenance.

## Historique

Chaque transition est conservée : de quel statut vers quel statut, par qui, avec quelle
justification, contre quelle version du projet. Une issue que personne n'a triée est imprimée
dans l'historique exporté en le disant — sinon, le silence passerait pour une décision qui n'a
simplement jamais été écrite.
Une issue résolue qu'une analyse retrouve est rouverte, et c'est aussi une ligne de son
historique, avec le jour où sa résolution avait commencé ; personne n'est nommé, puisque
personne n'a décidé.

Voir [Historique et preuves](history.md).
