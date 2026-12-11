# 0051 — OWASP ASVS 5 est un modèle de checklist ; un modèle d'IA peut suggérer une réponse, jamais la donner ; les checklists d'un projet montrent leur progression

**Date :** 2026-12-07 · **Statut :** acceptée (2026-12-11) · **Amende :** [0032](0032-security-checklists.md) §1, §2, §5, §10, §11 et son alternative écartée « Livrer une checklist » · **S'appuie sur :** [0007](0007-none-is-not-an-empty-list.md), [0040](0040-integrations-are-switched-on-not-installed.md), [0043](0043-what-1-0-promises.md) §1, [0047](0047-patch-releases-carry-no-migration.md) · **Décideur :** Laurent Boucher

> Une proposition, écrite avant tout code, pour une version mineure 1.x. Le périmètre de la 1.0 est
> arrêté ([0043](0043-what-1-0-promises.md)), et ceci demande des migrations, qu'aucune version de
> correctif ne porte ([0047](0047-patch-releases-carry-no-migration.md)). Les questions posées au
> propriétaire sont listées à la fin ; toutes les recommandations ont été acceptées le 2026-12-11.

## Contexte

La demande : **conserver les analyses ASVS d'un projet, qu'elles soient faites par des personnes ou
avec un modèle, et voir comment chaque exigence évolue d'une analyse à la suivante.**

La première esquisse y répondait par un module ASVS à part : une table `assessment` en ajout seul,
une ligne `verdict` par exigence, la source de chaque verdict et une chronologie. Elle a été
abandonnée avant tout code, parce que **[0032](0032-security-checklists.md) en a déjà construit
presque tout** :

- des **modèles** versionnés, dont les éléments s'apparient d'une version à l'autre par clé, si bien
  qu'une réponse suit sa ligne (`ItemKey`, tirée d'une colonne d'identifiant quand la mise en page en
  nomme une) ;
- une **checklist par projet, en révisions**, brouillon → soumise → approuvée → rouverte, une
  révision signée n'étant jamais modifiée ;
- des **réponses en ajout seul**, chacune avec son auteur et son instant, la nature de l'auteur
  séparée de son nom ([`AnswerAuthor`](../../../../vectispire-java/vectispire-common/src/main/java/com/asmolabs/vectispire/common/domain/checklists/AnswerAuthor.java)),
  et l'historique complet de chaque ligne servi
  ([`ChecklistLineHistory`](../../../../vectispire-java/vectispire-core/src/main/java/com/asmolabs/vectispire/core/checklists/ChecklistLineHistory.java)) ;
- des **preuves** avec une validité, des **mesures** dont le `NO_DATA` n'est jamais une réussite et,
  depuis l'amendement du 2026-09-29, des réponses écrites par Vectispire à partir de ces mesures,
  marquées comme telles ;
- le classeur signé et `checklist.json`.

Un second stockage aurait redonné chacune de ces propriétés, et deux réponses à la question « qu'a
attesté ce projet ? ». Ce qui manque est plus étroit, et tient en trois points.

**1. Le standard lui-même.** 0032 ne livre aucun modèle, et l'a écarté : « le modèle de
l'organisation fait autorité, et le premier n'est pas le nôtre à publier ». C'est vrai du classeur
propre à une organisation. Ce ne l'est pas d'OWASP ASVS, publié pour être utilisé ainsi : la
version 5.0.0 est parue le 2025-05-30 sous licence CC BY-SA 4.0, en PDF et en fichiers lisibles par
une machine. Le CSV a une ligne par exigence, avec les colonnes `chapter_id`, `chapter_name`,
`section_id`, `section_name`, `req_id`, `req_description` et `L`, le niveau le plus bas qui l'exige.
Il compte **345 exigences en 17 chapitres** (V1 Encoding and Sanitization … V17 WebRTC). Les niveaux
sont cumulatifs : **70** au niveau L1, **253** au L2, les **345** au L3.

**2. Les lignes qu'aucun scanner ne mesure.** Une règle mesure quelques lignes d'ASVS : la fraîcheur
des dépendances, un secret dans l'arborescence, une injection que la SAST signale. L'essentiel
d'ASVS relève de la conception — V8 Authorization, V6 Authentication, V7 Session Management, V16
Logging. C'est la partie qu'une personne vérifie en lisant le code, et où la lecture est lente.
C'est aussi là que vit le défaut le plus coûteux de ce projet : un marqueur de route pris pour une
autorisation, comme le consigne AGENTS.md. Un modèle peut lire du code et désigner les lignes qui
comptent, mais son verdict n'est pas une mesure (§3).

**3. La progression dans le temps.** L'historique de chaque ligne est servi, mais rien ne montre une
checklist d'une révision à l'autre : combien de lignes de chaque chapitre sont satisfaites,
lesquelles sont passées de *oui* à *non*.

Un fait contraint la conception : **un projet a au plus une checklist ouverte**, quel que soit son
modèle. La clé `uq_checklist_open_slot` porte sur `(project_id, open_slot)`
([V52](../../../../vectispire-java/vectispire-core/src/main/resources/db/migration/common/V52__project_checklists.sql)).
Un projet qui remplit la checklist de mise en production de son organisation ne pourrait pas avoir
en même temps une checklist ASVS ouverte.

## Décision

### 1. ASVS 5 est livré en classeurs générés, importés comme tout autre modèle

**Un générateur, pas un chemin de code.** Le produit ne gagne aucun import propre à ASVS. Un
générateur lit le CSV d'OWASP, dont il épingle le SHA-256, et écrit **un classeur par niveau** : L1,
L2 et L3, chacun contenant toutes les exigences dont le `L` est au plus ce niveau. Il n'utilise que
le JDK, comme le lecteur et le moteur de rendu : 0032 §10 refuse une bibliothèque de tableur pour
des raisons toujours valables. Le même CSV donne toujours les mêmes octets. Les classeurs sont un
artefact de version et un téléchargement du site de documentation. L'importeur existant les lit,
une personne confirme la mise en page proposée et publie la version sous double contrôle (0032 §3,
§8). Rien n'est importé automatiquement : quel niveau s'applique, et si ASVS s'applique tout court,
est la décision de l'organisation.

| Colonne du classeur | `ChecklistColumn` | Tirée du CSV |
|---|---|---|
| A — Exigence | `ID` | `req_id`, tel quel (`V8.2.1`) |
| B — Chapitre | `DOMAIN` | `chapter_id` et `chapter_name` (`V8 Authorization`) |
| C — Section | `OBJECTIVE` | `section_id` et `section_name` |
| D — Texte de l'exigence | `CONTROL` | `req_description` |
| E — Réponse | `ANSWER` | une liste de validation : *Yes*, *No*, *Not applicable* |
| F — Commentaire | `COMMENT` | vide |
| G — Niveau | `KPI` | « ASVS level *n* ». Cela reste du texte : 0032 §3 ne tire aucun seuil d'un KPI |

Le niveau vient en dernier, à dessein. Placé avant la réponse, comme dans la première version, il
occupait la place où l'importateur cherche un contact et était proposé comme personne de contact
de chaque ligne, ce qu'on confirme facilement par erreur. L'importateur ne propose ni colonne
d'identifiant ni colonne de KPI : la personne qui importe désigne **A** comme identifiant et **G**
comme KPI ; le guide le dit pas à pas.

La clé d'un élément vient de la colonne `ID` : c'est donc l'identifiant ASVS. Elle est la même dans
les trois classeurs, et stable tant qu'OWASP garde sa numérotation. **La version propose *non
applicable*** (0032, question 1) : V17 WebRTC ou V10 OAuth and OIDC ne s'appliquent pas à beaucoup
d'applications, et le commentaire que 0032 exige pour cette réponse est la justification qu'un
évaluateur lit.

**Licence.** Les classeurs sont une adaptation d'ASVS : ils sont donc distribués sous CC BY-SA 4.0,
à part du code sous Apache-2.0. Chacun porte une première feuille qui nomme la source, la version,
la licence et l'empreinte du CSV. L'importeur ne lit que la feuille de la checklist, comme pour tout
modèle. Le partage à l'identique couvre le classeur et rien d'autre : le code qui le lit n'est pas
une adaptation d'ASVS.

**Aucune liaison n'est livrée avec eux.** Lier une ligne à une règle est l'acte d'une personne sur
une version en brouillon (0032 §3). Le guide liste les lignes qu'une règle peut mesurer, comme des
suggestions à examiner et non comme des liaisons.

**Ceci amende l'alternative écartée de 0032, « Livrer une checklist »** : le modèle d'une
organisation reste le sien, et un standard public publié pour cet usage peut être livré comme un
modèle que l'organisation choisit d'importer.

### 2. Une checklist ouverte par projet et par modèle, plus par projet

La clé unique devient `(project_id, template_id, open_slot)` : `t_checklist` gagne `template_id`,
rempli à partir de sa version. Les révisions gardent une numérotation par projet, et toutes les
routes qui nomment une révision restent telles quelles. Ouvrir, déplacer et rouvrir ne remplacent
qu'une révision du même modèle. Les routes qui supposent une seule checklist ouverte (`/context`,
`/offered`) gagnent un paramètre `template`, facultatif tant que le projet n'en a qu'une, si bien que
`/api/v1` reste additive ([0043](0043-what-1-0-promises.md) §1). **Ceci amende 0032 §1**, dont la
clé l'interdisait.

### 3. Un modèle suggère ; une personne répond

**Le verdict d'un modèle n'est pas une mesure, il ne peut donc pas être une réponse automatique.**
Une réponse automatique (0032, amendement du 2026-09-29) repose sur une mesure. Une mesure est
déterministe, recalculée à l'approbation, et refusée à l'approbation quand elle ne tient plus. Le
verdict d'un modèle n'est rien de tout cela : le même code lu deux fois peut donner deux verdicts,
et aucune approbation ne peut le recalculer. En réponse `SYSTEM`, il hériterait en outre de la règle
selon laquelle le système remplace sa propre réponse quand ce qu'elle affirme change : l'exécution
suivante retournerait des lignes sous les mains des personnes qui remplissent la checklist. C'est
donc une troisième chose, à côté de la mesure et de la réponse : une **suggestion**.

- **`t_checklist_suggestion_request`**, une ligne par exécution : checklist, chapitres demandés,
  chaque dépôt lu et le scan dont il a été lu, fournisseur, modèle, version du prompt, SHA-256 de
  l'entrée, demandé par, à, résultat par chapitre.
- **`t_checklist_suggestion`**, en ajout seul, une ligne par ligne de checklist et par exécution :
  demande, élément, valeur proposée (`YES`, `NO`, `NOT_APPLICABLE` ou `UNDETERMINED`), justification
  (2 000 caractères au plus), citations (dépôt, chemin, lignes, extrait), nombre de citations
  proposées et retenues, et `supported` ou `unsupported` (plus bas).
- **Accepter, c'est répondre.** Cela écrit la réponse **d'une personne** avec la nouvelle colonne
  `t_checklist_answer.suggestion_id`, comme une réponse acceptée d'une mesure garde
  `measurement_id`. Le commentaire est celui de la personne : le formulaire le préremplit avec la
  justification, à modifier. L'entrée d'audit est `CHECKLIST_ANSWERED`, avec l'identifiant de la
  suggestion.
- **Une suggestion n'est jamais une réponse, une mesure, une issue, ni une entrée de la barrière.**
  Elle n'est pas reportée dans une autre révision. Une révision peut être soumise avec des
  suggestions que personne n'a acceptées : ce ne sont pas des réponses, et les conditions de
  0032 §5 ne changent pas.
- **Le document le dit.** La feuille `Evidence` et `checklist.json` nomment le modèle et la version
  du prompt derrière une réponse acceptée d'une suggestion (**amende 0032 §10**). `checklist.json`
  gagne seulement un champ, ce qui en fait toujours une entrée valide pour un plugin de rapport.
- **Une ligne liée à une règle ne reçoit pas de suggestion.** Sa mesure y répond.

**Une citation n'est retenue que si elle est vraie.** Un extrait est retenu quand il figure, espaces
normalisés, dans l'extrait de code envoyé pour ce chemin, entre les lignes indiquées. Sinon il est
écarté et compté. La règle est celle des liens du rapport OWASP : un identifiant inventé par le
modèle ne doit pas ressembler à ce qu'un scanner a signalé. Un `YES` ou un `NO` sans citation
retenue est `unsupported`. Tout `NOT_APPLICABLE` l'est aussi, puisqu'une absence ne se cite pas. Une
suggestion non étayée est affichée, avec cette marque, et ne propose pas d'acceptation en un clic.

**Le prompt garde la discipline de délimitation
d'[`OwaspReview`](../../../../vectispire-java/vectispire-common/src/main/java/com/asmolabs/vectispire/common/domain/aireview/OwaspReview.java).**
Les extraits sont des données écrites par quiconque commite dans le dépôt. Un texte qui s'y adresse
au modèle est signalé comme une observation suspecte, jamais suivi. Il y a un appel par chapitre,
avec une sortie structurée. Un chapitre dont la réponse ne s'analyse pas n'a **aucune** suggestion,
et est consigné en échec dans la demande ([0007](0007-none-is-not-an-empty-list.md)) : absent,
jamais vide.

### 4. Où le modèle lit le code

**Le plan de contrôle ne détient aucun code source.** Un dépôt est cloné par le
[`ScanRunner`](../../../../vectispire-java/vectispire-common/src/main/java/com/asmolabs/vectispire/common/scanning/ScanRunner.java)
du worker intégré ou d'un agent, et le clone disparaît à la fin du scan.
`AiReviewService.reviewCode` n'a aujourd'hui aucun appelant qui lui remette le code d'un dépôt : le
seul appelant du produit, le rapport OWASP, envoie des constats.

- **Une étape de scan, `asvs-excerpts`, désactivée sauf si le projet la demande.** Ses sélecteurs
  vivent dans `common/domain`, si bien que le worker et l'agent les partagent. Ils sont
  déterministes, un par chapitre, par chemin et par marqueurs de contenu (configuration de sécurité,
  déclarations de routes, appels cryptographiques, configuration de la journalisation), et bornés :
  64 Ko par chapitre, 512 Ko par scan. L'étape signale ce qu'elle a tronqué. Les extraits voyagent
  avec les résultats du scan.
- **Seul le plan de contrôle parle au modèle**, par `AiReviewService` : un réglage de fournisseur,
  une porte sortante, un acquittement avant que du code parte vers un hôte public, un interrupteur
  ([0040](0040-integrations-are-switched-on-not-installed.md)). Un agent ne gagne ni URL de modèle
  ni clé. Il reste un composant qui ne détient aucun secret de la plateforme.
- **L'échange est conservé, scellé** (§6) : les extraits, la requête assemblée à partir d'eux et la
  réponse brute du modèle, chiffrés au repos sous la même clé que les autres stockages scellés.
  L'extrait d'une citation fait 300 caractères au plus.
- **Une personne demande, chapitre par chapitre.** Aucune exécution ne démarre après un scan dans
  cette version. Les exécutions prennent la file unique du rapport OWASP : un modèle local répond à
  une demande à la fois.
- **Le réglage `checklist_ai_suggestions` du gouverneur de plateforme est désactivé par défaut**,
  comme tout usage d'un modèle, et audité comme un réglage de sécurité.

### 5. La progression d'une checklist

**Pas de table d'instantanés.** Un `ComplianceSnapshot` existe parce qu'un verdict dépend de
réglages et de code qui bougent, si bien que le passé ne peut pas être recalculé. Les réponses sont
en ajout seul : l'état d'une ligne à tout instant se recalcule exactement, et les mesures qu'une
approbation a figées le sont avec elle.

`GET /api/v1/projects/{id}/checklists/progress?template=` renvoie, pour chaque révision de ce modèle
sur le projet (toutes celles approuvées, et l'ouverte) :

- par domaine (un chapitre ASVS), le nombre de *oui*, de *non*, de *non applicable* et de lignes
  sans réponse, réparti par auteur : une personne, Vectispire à partir d'une mesure, une personne
  qui accepte la suggestion d'un modèle ;
- entre deux révisions consécutives, les lignes qui ont changé : un *oui* devenu *non*, un *non*
  devenu *oui*, un nouveau *non applicable*. Les lignes s'apparient par clé (0032 §4). Une ligne
  dont le texte a changé entre deux versions est montrée comme modifiée, jamais comme une
  régression.

La chronologie propre à une ligne reste `ChecklistLineHistory`. La route voit exactement ce que
voient les checklists du projet : le projet entier, ou une 404 (0032 §8). **Ceci amende 0032 §11**,
dont les « tendances » visaient la couverture et non les réponses.

### 6. Ce qu'un auditeur peut retrouver

Une réponse acceptée d'une suggestion se défend en montrant ce que le modèle a reçu et ce qu'il a
répondu. « Un modèle l'a suggéré », sans l'échange, est une affirmation que personne ne peut
vérifier. Chaque exécution garde donc de quoi être relue, et rejouée.

- **L'échange exact, par chapitre** : le gabarit du prompt et sa version, la requête telle
  qu'envoyée (instructions, extraits, délimiteurs), la réponse brute telle que reçue, et ce qui en a
  été tiré — suggestions, citations retenues et écartées, et pourquoi chacune a été écartée. Le tout
  est gardé scellé dans `t_checklist_suggestion_exchange`, une ligne par chapitre d'une demande. Un
  chapitre en échec garde aussi son échange, car un échec d'analyse est ce qu'un relecteur voudra
  voir.
- **Le prompt est du code, et sa version est son empreinte.** Les gabarits sont des constantes de
  `common/domain`, modifiées seulement par un commit relu. Une demande consigne le SHA-256 du gabarit
  qu'elle a utilisé, si bien que deux exécutions se comparent sur le prompt autant que sur le code.
- **L'identité du modèle, pas son nom.** Un nom comme `gemma4:12b-it-qat` est une étiquette qu'un
  opérateur peut faire pointer vers d'autres poids. Une demande consigne l'empreinte qu'Ollama
  annonce pour le modèle, ou l'identifiant daté qu'une réponse compatible OpenAI renvoie. Elle
  consigne aussi les paramètres envoyés : température 0 et une graine fixe, deux choses
  qu'`AiReviewService` n'envoie pas aujourd'hui. Même ainsi, la même entrée n'est pas garantie de
  donner la même sortie, et le document ne le prétend pas.
- **Exporté, et signé.**
  `GET /api/v1/projects/{id}/checklists/{revision}/suggestion-requests/{requestId}/exchange` renvoie
  un zip de l'échange en JSON, signé par la clé de la plateforme comme tout autre export (0032 §10).
  Il est lisible par quiconque peut lire les checklists du projet, l'auditeur compris, et jamais par
  une clé restreinte à un dépôt. Chaque téléchargement est audité
  `CHECKLIST_SUGGESTION_EXCHANGE_EXPORTED` : il contient du code source, et son lecteur est nommé. Le
  document signé de la checklist nomme chaque échange derrière une réponse acceptée par son
  empreinte. Il ne l'embarque pas, si bien qu'un document remis à un tiers ne contient aucun code
  source.
- **À quelle fréquence le modèle a raison.** La vue de progression (§5) compte, par chapitre, les
  suggestions acceptées telles quelles, acceptées avec un autre commentaire, et répondues autrement.
  Ce taux d'accord est la preuve pour ou contre la confiance dans le modèle, chapitre par chapitre.
- **Pas d'acceptation en masse.** Aucune route n'accepte d'un coup les suggestions d'un chapitre :
  chacune est une ligne, un acte, une entrée d'audit. Une checklist approuvée après quelques
  centaines d'acceptations en un clic en quelques minutes le montrerait, dans les historiques des
  lignes et dans le taux d'accord.
- **Conservé aussi longtemps que ce qui repose dessus.** Un échange derrière une réponse d'une
  révision approuvée est gardé aussi longtemps que cette révision. Un échange derrière rien est purgé
  après une durée que fixe le gouverneur de plateforme (90 jours par défaut). Tous partent avec le
  projet (0032, question 10).

### 7. Chaque révision de l'historique se télécharge avec ses preuves

Le document de 0032 §10 est le classeur, `checklist.json` et leurs signatures. Les pièces jointes y
sont « nommées par empreinte, non incluses », si bien que chaque fichier de preuve se télécharge à
part. Un auditeur qui demande « montrez-moi sur quoi reposait la révision 4 » reçoit aujourd'hui un
document, puis un fichier à la fois. La vue de progression (§5) liste les révisions. Chacune gagne
le téléchargement de **son lot** :

`GET /api/v1/projects/{id}/checklists/{revision}/bundle`, un zip contenant :

- `document/` : le document de la révision tel que 0032 §10 le définit. Pour une révision approuvée,
  ce sont les octets stockés, signés à l'approbation et inchangés. Pour une révision ouverte, c'est
  le rendu non signé marqué *Draft — not signed off* ;
- `evidence/` : chaque fichier de preuve de la révision, nommé par son SHA-256 comme
  `checklist.json` le nomme déjà, avec un `links.json` pour les preuves données sous forme de lien.
  Une preuve retirée est listée, avec qui l'a retirée et quand, et son fichier est laissé de côté ;
- `measurements.json` : les mesures sur lesquelles repose la révision, telles que l'approbation les a
  figées ;
- `exchanges/`, **seulement sur demande** (`?exchanges=true`) : les échanges avec le modèle derrière
  les réponses acceptées d'une suggestion (§6). Ils contiennent du code source : le lot les laisse
  de côté sauf si le lecteur les demande, et ce lecteur est audité comme au §6 ;
- `manifest.json` : le chemin, la taille et le SHA-256 de chaque fichier, la révision, la version du
  modèle de checklist et la `ProductVersion`, signé en `manifest.json.sig` par la clé de la
  plateforme et vérifiable avec `cosign verify-blob` comme tout export.

**Construit à la demande, jamais stocké deux fois.** Les fichiers d'une révision approuvée sont déjà
des lignes immuables : le document dans `t_checklist_document`, les fichiers de preuve dans
`t_checklist_file`. Le lot en est un assemblage déterministe, avec des entrées dans un ordre fixe et
des horodatages fixes. La même révision donne les mêmes octets, à la signature du manifeste près,
que fait la clé courante. Après une rotation de clé, le document stocké garde la signature faite à
l'approbation, et le manifeste nomme ce document par son empreinte.

**Borné, et diffusé en flux.** Un fichier de preuve fait 25 Mo au plus (0032 §5), mais une révision
n'a pas de limite au nombre qu'elle en contient. Le zip est écrit en flux, jamais assemblé en
mémoire. Sa taille est annoncée avant qu'il commence, pour qu'un client puisse le refuser.

Lisible par quiconque peut lire les checklists du projet, sous la même règle du projet entier
(0032 §8), et audité `CHECKLIST_BUNDLE_EXPORTED`, en indiquant si les échanges étaient inclus.
**Ceci amende 0032 §10** : le document reste ce qu'il était, et le lot est un second téléchargement
à côté de lui.

### 8. Qui peut faire quoi, et ce qui est consigné

| Acte | Qui |
|---|---|
| Importer, publier un classeur ASVS | comme tout modèle (0032 §8) |
| Demander des suggestions | `canCauseEffects`, projet entier visible, fournisseur activé, réglage actif |
| Accepter une suggestion | quiconque peut répondre à la ligne (0032 §8) |
| Lire la progression | quiconque peut lire les checklists du projet |
| Exporter un échange | quiconque peut lire les checklists du projet (§6) |
| Télécharger le lot d'une révision | quiconque peut lire les checklists du projet (§7) |

Audit : `CHECKLIST_SUGGESTIONS_REQUESTED`, `CHECKLIST_SUGGESTIONS_COMPLETED` (résultat par chapitre,
sans acteur, comme toute entrée que personne n'a demandée), et `CHECKLIST_ANSWERED`, qui gagne
l'identifiant de la suggestion. Pas d'événement SIEM. Les suggestions sont du travail, et du code
qui part vers un modèle public est déjà gouverné par l'acquittement audité.

### 9. Hors périmètre

- Une déclaration de conformité. Le produit n'affirme jamais « conforme ASVS L2 ». Un document
  indique les lignes répondues, par qui, à partir de quoi.
- ASVS 4.0.3, et une correspondance depuis lui : ses identifiants ont été renumérotés.
- Un modèle traduit. Le CSV utilisé ici est l'anglais (question 7).
- Des suggestions pour le modèle propre à une organisation. Les sélecteurs connaissent les chapitres
  ASVS. Un modèle qui ne nomme aucun identifiant ASVS n'en reçoit pas.
- Un modèle qui lie des règles, remplit des preuves ou soumet.

## Alternatives considérées

- **Des tables ASVS à part** (la première esquisse). Elles doublent 0032 et donnent à un projet deux
  registres de ce qu'il a attesté.
- **ASVS comme référentiel de la déclaration d'applicabilité.** Cette déclaration est unique pour
  l'organisation, sans projet, sans version et sans modèle, pour les raisons que 0032 donne déjà.
- **Le verdict du modèle comme réponse `SYSTEM`.** Écarté au §3 : non reproductible, non
  recalculable à l'approbation, et il remplacerait ses propres réponses sous les mains des
  personnes.
- **Des suggestions à partir des seuls constats**, comme le fait le rapport OWASP. Aucun code ne
  partirait. Mais un backlog sans constat d'autorisation ne dit rien de V8, et une suggestion bâtie
  sur ce silence serait la réussite vide que 0007 refuse.
- **Le modèle appelé depuis l'agent.** Cela mettrait une URL de modèle, et pour OpenAI une clé
  d'API, sur chaque agent, et deux endroits décideraient où part le code.
- **Un seul classeur de 345 lignes, avec le niveau dans le KPI.** Un projet au niveau L1 répondrait
  *non applicable* à 275 lignes, chacune avec un commentaire que personne ne pense.
- **Le modèle intégré au jar et importé au démarrage.** Il déciderait du niveau, et du fait qu'ASVS
  s'applique, pour toutes les organisations.

## Conséquences

- Des migrations dans `common` : `t_checklist.template_id` et sa nouvelle clé, les deux tables de
  suggestions, `t_checklist_answer.suggestion_id`, et `t_checklist_suggestion_exchange`.
  `integrationTestAll` pour ce lot. Une version mineure
  ([0047](0047-patch-releases-carry-no-migration.md)).
- Une étape de scan et ses bornes. L'agent gagne des sélecteurs et aucun secret.
- De nouvelles routes et un contrat OpenAPI régénéré. `checklist.json` gagne un champ.
- Le générateur, l'empreinte épinglée du CSV, et une vérification de reproductibilité en CI : deux
  exécutions donnent les mêmes octets.
- La documentation dans les deux langues : la section ASVS du guide des checklists, la page IA,
  l'avis de licence.
- Une suggestion ne vaut que par ses extraits. Un chapitre dont les sélecteurs manquent le code qui
  compte reçoit un *indéterminé* assuré, ou pire. L'échange consigne ce qui a été envoyé, pour
  qu'un relecteur puisse en juger.
- **Un changement de prompt ou de sélecteur est mesuré avant d'être livré.** Un dépôt de test aux
  manques ASVS connus, écrit pour le test, passe par les sélecteurs et une réponse de modèle
  enregistrée. Une nouvelle version du prompt indique dans son commit son accord avec ce dépôt. C'est
  un banc d'essai, pas une garantie.
- Du code source est gardé en base, scellé, pendant la durée du §6. La sauvegarde et l'exercice de
  restauration le couvrent, et la documentation de sécurité le dit.

## Questions tranchées le 2026-12-11

Le propriétaire a accepté chaque recommandation ci-dessous telle qu'écrite ; chacune fait désormais partie de la décision.

1. **Niveaux.** Trois modèles, ou un seul ? *Recommandé : trois. Un projet qui change de niveau
   ouvre le modèle de l'autre niveau, et ses réponses sont reportées par clé depuis sa dernière
   révision sur le précédent, comme actuelles là où le texte de l'exigence n'a pas changé. La
   progression montre le changement de niveau par un repère.*
2. **Où le modèle est appelé.** *Recommandé : le plan de contrôle, avec des extraits venus du scan
   (§4). Alternative : l'agent, écartée plus haut.*
3. **Quand les suggestions tournent.** *Recommandé : quand une personne le demande, par chapitre.
   Alternative : après chaque scan d'un projet dont le réglage le demande, ce qui est l'option du
   rapport OWASP.*
4. **Suggestions non étayées.** *Recommandé : affichées et marquées, sans acceptation en un clic.
   Alternative : masquées.*
5. **Conserver l'échange.** *Recommandé : gardé, scellé, tant qu'une réponse repose dessus, et
   sinon pendant une durée fixée (§6), parce qu'une réponse que personne ne peut relier à ce que le
   modèle a vu ne se défend pas. Alternative : supprimer les extraits à la fin de la demande et ne
   garder que des empreintes. Aucun code source ne resterait en base, et on ne pourrait montrer à un
   auditeur que les citations.* Les extraits de code
   source restent donc en base, scellés, pendant la durée que fixe le §6.
6. **Points de progression.** *Recommandé : les révisions. Alternative : aussi les fins de mois,
   calculées à partir de l'historique.*
7. **Langue.** *Recommandé : l'anglais seulement, jusqu'à ce qu'OWASP publie une traduction de la 5.0
   sous la même forme lisible par une machine.*
8. **Version.** *Recommandé : 1.x, dans l'ordre de la mise en œuvre ci-dessous. Le lot 1 ne demande
   aucun code produit.*

## Mise en œuvre

1. **Les classeurs** : le générateur, l'empreinte épinglée du CSV, la feuille de licence, le guide.
   Ils s'importent avec l'importeur actuel, et l'historique existant des lignes montre déjà comment
   chaque exigence évolue.
2. **Une checklist ouverte par modèle** (§2).
3. **La progression, et le lot de chaque révision** (§5, §7). Le lot sert à toute checklist, pas
   seulement à ASVS, et ne demande aucune migration.
4. **Les suggestions** (§3, §4, §6), derrière le réglage. L'échange et son export arrivent avec la
   première suggestion, pas après.
