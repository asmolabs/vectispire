# Conformité

Vectispire rapporte ce que les analyses observent, et ce que la plateforme elle-même a activé, à
une poignée de contrôles techniques nommés d'après six référentiels, et emballe le résultat en
preuve signée.

## Ce que c'est, et ce que ce n'est pas

C'est une évaluation mécanique des contrôles que Vectispire peut observer : ce qui est analysé,
à quelle fréquence, ce qui a été trouvé, ce qui en a été décidé, par qui, et si le registre est
intact.

Chaque référentiel est représenté par **quatre** contrôles techniques — 24 en tout. Les référentiels
sont bien plus vastes : l'Annexe A de l'ISO/IEC 27001:2022 compte à elle seule quatre-vingt-treize contrôles, et
Vectispire en mesure quelques-uns parmi les contrôles technologiques. L'essentiel de ce que ces
référentiels exigent — gouvernance, personnel, sécurité physique, gestion des fournisseurs — échappe
à tout scanner.

Ce n'est **pas** un verdict de conformité pour votre organisation. Cela prépare une évaluation ; ce
n'en est pas une. Traitez l'export comme une preuve pour les contrôles techniques, classée à côté
de tout le reste.

| Référentiel | |
|---|---|
| **NIS 2** | Directive européenne sur la sécurité des réseaux et de l'information |
| **DORA** | Résilience opérationnelle numérique européenne, secteur financier |
| **ISO/IEC 27001:2022** | Management de la sécurité de l'information |
| **PCI-DSS v4.0** | Industrie des cartes de paiement |
| **Cyber Resilience Act (EU CRA)** | Obligations de sécurité des produits |
| **SOC 2** | Trust services criteria — un rapport SOC 2 est celui d'un auditeur ; Vectispire lui fournit des preuves |

![Conformité réglementaire et posture de sécurité : scores par référentiel, MTTR, constats en retard, taux de barrière et exports.](../assets/screens/fr/compliance.png)

![Couverture OWASP Top 10:2021 : grille par catégorie, carte hebdomadaire et rapport d'analyse IA par dépôt.](../assets/screens/fr/owasp-coverage.png)

![La progression de la conformité : une chute de dix-neuf points attribuée à un parc plus large plutôt qu'à une régression, et une série annoncée non comparable.](../assets/screens/fr/compliance-progress.png)

Chaque contrôle est noté par sa catégorie — vulnérabilités, chaîne d'approvisionnement (la part des
cibles dotées d'un SBOM), secrets, développement sécurisé, infrastructure as code, gouvernance de la
barrière, piste d'audit — si bien que son titre nomme l'exigence à laquelle il se rapporte, non tout
ce qu'elle demande. `CRA-ART14-NOTIF`, par exemple, note les vulnérabilités critiques ouvertes,
inscrites au catalogue CISA KEV ou en retard dont partirait une notification au titre de l'article
14 ; il ne fait ni ne suit la notification. Les codes CRA nomment les dispositions du règlement (UE) 2024/2847 tel qu'adopté, dont l'obligation de
signalement de l'article 14 s'applique depuis le 11 septembre 2026 ; jusqu'à la version qui suit
0.11.2, ils suivaient la numérotation de la proposition de 2022, et la mise à jour a réécrit les
déclarations enregistrées vers les nouveaux codes. Les formules sont dans la
[référence de conformité](https://github.com/asmolabs/vectispire/blob/main/docs/fr/COMPLIANCE_AND_REGULATORY.fr.md).
La même posture donne le même verdict : un résultat peut être reproduit.

## Des réglages de la plateforme plafonnent certains contrôles

Un contrôle qui repose sur une capacité de cette instance est plafonné — score abaissé, statut
*partiel* au mieux — tant que la capacité est désactivée, et le détail du contrôle nomme le réglage :

| Quand | Plafond | Contrôles |
|---|---|---|
| Aucune clé de chiffrement (`ENCRYPTION_KEY`) | 60 | les contrôles de secrets de chaque référentiel |
| Aucun miroir d'audit (`vectispire.audit.mirror-path`) | 70 | les contrôles d'audit : `DORA-ART16-INCIDENT`, `PCI-REQ-10.2`, `SOC2-CC7.2` |
| Aucun fournisseur d'identité (`VECTISPIRE_OIDC_ISSUER`) | 65 | les mêmes contrôles d'audit |
| Un fournisseur d'identité, avec la connexion par mot de passe local encore ouverte (`VECTISPIRE_PASSWORD_LOGIN`) | 85 | les mêmes contrôles d'audit |
| Approbation à quatre yeux désactivée (`triage_four_eyes_required`) | 75 | `NIS2-ART21-GOV` |

## Sans donnée n'est pas conforme

Un contrôle noté sur l'absence de constats ne dit rien d'une cible que personne n'a regardée. Tant
qu'aucune cible n'a été analysée avec succès, chaque contrôle qui lit le parc est **`NO_DATA`**, et
chaque référentiel aussi — le contrôle de la piste d'audit, qui lit la chaîne de cette instance, reste
mesuré et affiché. Le score d'un `NO_DATA` vaut zéro et n'est pas une mesure : les écrans affichent un
tiret, la matrice laisse vide la colonne du référentiel, le PDF indique *NO DATA*, et la progression
mensuelle n'enregistre aucun mois pour un référentiel sans rien de mesuré.

Dès qu'une partie du parc est observée, la couverture plafonne chaque contrôle noté sur l'absence de
constats — vulnérabilités, secrets, développement sécurisé et IaC (ISO 27001 A.8.8, A.5.15, A.8.28,
A.8.9, et leurs équivalents dans les autres référentiels) : une cible jamais analysée avec succès rend le contrôle
*non conforme*, une cible dont la dernière analyse réussie est hors de la fenêtre de fraîcheur le limite
à *partiel*, et le détail
dit combien de cibles l'évaluation couvre. Dix cibles dont une analysée sans constat ne font pas un parc
propre ; elles font une cible propre et neuf que personne n'a regardées. Une cible compte comme observée
à partir de sa **dernière analyse réussie dans la fenêtre de fraîcheur** — quelles que soient les étapes
qui y ont produit ; les checklists de sécurité sont le lieu où une étape se mesure pour elle-même. Une
analyse échouée ou pas encore terminée après cette réussite ne l'efface pas : la ligne reste mesurée, et
la matrice dit sur quelle analyse elle l'est et que la dernière tentative a échoué ou est encore en
cours. Sans analyse réussie dans la fenêtre, la cible n'est pas observée et sa ligne n'affiche aucune
donnée — une réussite de l'an dernier ne prouve rien du code tel qu'il est.

## Par projet et par solution

La même évaluation répond pour un projet ou une [solution](../administration/solutions-and-projects.fr.md) :

```
GET /api/v1/projects/{id}/compliance
GET /api/v1/solutions/{id}/compliance
```

C'est l'évaluation du parc exécutée sur les cibles rangées dans le projet (ou dans les projets de la
solution), et sur rien d'autre : mêmes contrôles, mêmes plafonds de couverture et de fraîcheur,
**`NO_DATA` quand aucune de ces cibles n'a été analysée** — quel que soit l'état du reste du parc — et
une matrice par cible qui ne contient qu'elles. Un projet propre dans un parc plein de critiques se lit
conforme ; le parc, non. La réponse porte la forme du résumé du parc sous `compliance` et, sous
`scorecard`, la fiche de score de la portée sur les mêmes cibles : notée par son maillon le plus
faible — le plus bas score de ces cibles, chacun tel que la fiche de la cible le calcule, nommée dans
`weakestTarget` — avec les points de risque de tout le backlog ouvert de la portée. La fiche suit la
même absence : note `NO_DATA` et score `null` quand aucune
des cibles n'a de scan terminé, score plafonné à la part analysée quand certaines seulement en ont un,
avec `totalTargets` et `observedTargets` à côté
([calcul de la fiche](repositories.fr.md#comment-la-note-du-scorecard-est-calculee)). Les contrôles
propres à la plateforme (chiffrement, miroir d'audit, quatre-yeux, politique de connexion) sont ceux du
déploiement et se lisent de même dans chaque périmètre.

**Un projet que vous ne voyez qu'en partie est évalué sur la partie que vous voyez**, et la réponse le
dit : `partial` vaut vrai et `targetCount` indique combien de cibles ont été comptées. Le verdict parle
pour ces cibles, jamais pour le projet entier. Un projet ou une solution dont vous ne voyez rien reçoit la
réponse d'un projet inexistant (`404`). Rien de tout cela n'est enregistré : c'est calculé pour la
lecture, comme le résumé du parc, et la progression mensuelle reste celle du parc.

**À l'écran**, la page d'un projet montre sa conformité et son score, et **Conformité et score** sur
chaque solution de l'arbre [Solutions et projets](../administration/solutions-and-projects.fr.md#la-page-du-projet)
ouvre ceux de la solution : la fiche de score, puis les chiffres, la matrice, les référentiels et les
contrôles de la page du parc, dessinés par le même composant, avec *Calculé sur N cible(s)* au-dessus et,
sur un périmètre partiel, un avertissement qu'ils ne couvrent que ce que vous voyez. Un périmètre dont
aucune cible n'a été analysée se lit *Aucune donnée* de bout en bout — les référentiels comme le score
affichent un tiret. Le tiret du score est le `NO_DATA` de la fiche elle-même : elle part de cent et
retranche ce qu'elle trouve, et répondait 100, A+, pour un périmètre que personne n'avait regardé, jusqu'à
ce qu'elle sache dire qu'elle n'avait rien à noter.

## Exports et signatures

La carte **Exports et signatures** de l'écran de conformité rassemble ce qu'un évaluateur emporte :

- **Exporter le rapport d'audit (PDF)** — le rapport de synthèse affiché : le parc entier, ou la cible choisie
  dans le sélecteur de périmètre au-dessus (`vectispire-compliance-report.pdf`, ou
  `vectispire-compliance-repo-12.pdf`).
- **Avis OpenVEX**, **CSAF 2.0**, **VEX CycloneDX** — les issues CVE du parc que vous voyez, avec leur triage,
  dans chaque format (`vectispire-aggregate-openvex.json`, `-csaf.json`, `-cyclonedx-vex.json`).
- **Télécharger le paquet de preuves (ZIP)** — ci-dessous ; proposé aux seuls lecteurs de la gouvernance.
- **Clé Cosign (.pub)** — la clé publique active de la plateforme, `/api/v1/crypto/public-key.pub`. Chacun peut
  la lire, connecté ou non : c'est un simple lien.
- **Vérifier la signature** — une fenêtre : collez ou lisez depuis des fichiers le document signé et sa
  signature Base64, et facultativement une clé publique PEM. Le serveur vérifie
  (`POST /api/v1/crypto/verify`) et répond de **trois** façons : *valide — signé par la clé de cette
  plateforme* ; *valide pour la clé que vous avez fournie*, ce qui prouve que le document correspond à cette
  clé et **non** que cette plateforme l'a signé ; ou *non valide*. La fenêtre montre aussi la commande `cosign`
  équivalente, pour vérifier la même signature sans Vectispire.

Cette carte est proposée à tout compte sauf le lecteur d'audit. Un téléchargement est lu avec votre session puis
proposé à l'enregistrement ; un refus est dit sur place ([Exports](exports.fr.md#downloading-from-the-screens)).

## Le paquet de preuves

Un clic exporte un **paquet de preuves signé** :

```
GET /api/v1/compliance/evidence-bundle.zip
```

Une clé d'intégration restreinte à certaines cibles reçoit le paquet de ces cibles : la piste d'audit
et la progression mois par mois décrivent tout le parc, elles sont donc omises, et la liste
`withheld` du manifeste le dit.

La signature est ce qui rend le paquet plus utile qu'une capture d'écran. Elle atteste que ce
paquet est bien celui que Vectispire a produit, non modifié — ce qui est la question que se
pose réellement quiconque examine des preuves après coup.

**Vérifiez-le avec une clé obtenue à part**, jamais avec le `00_vectispire_public_key.pub` que le
paquet transporte : qui modifie un paquet remplace aussi ce fichier. Récupérez la clé sur
`/api/v1/crypto/public-key.pub` ou gardez-en une copie épinglée d'avant. L'attestation qu'il contient
est une enveloppe DSSE signée sur l'encodage de pré-authentification de la spécification :
`cosign verify-attestation` et les vérificateurs in-toto la contrôlent comme n'importe quelle autre.

**Tout le paquet se vérifie d'une commande, hors ligne** : `vectispire-verify` contrôle la signature du
manifeste, chaque section, les signatures détachées, puis la chaîne du journal d'audit (section 02) contre
ses ancrages chez une autorité d'horodatage (section 16, `16_audit_chain_anchors.json`) —
[Guide de l'auditeur](auditors.fr.md).

**Épinglez le type de prédicat, et lisez les comptes en constats.** La déclaration d'un scan — dans
`04_attestations/` du paquet, ou depuis `GET /api/v1/attestations/scans/{scanId}` — porte le type de
prédicat `https://vectispire.dev/attestation/v2`. Son `findings` compte des **constats**, un par
endroit qu'un outil a signalé : `critical` à `low` par sévérité, `kev` et `secrets` par nature,
`total` chaque constat du scan, si bien que `total` n'est jamais inférieur à aucun des autres. Le
prédicat `v1`, servi jusqu'à la 0.11, comptait `total` en problèmes — un par empreinte — à côté de
sévérités comptées en constats, et pouvait afficher un total inférieur à la somme de ses propres
sévérités. La v1 n'est plus servie à côté de la v2 : un vérificateur qui épingle `…/attestation/v1`
refuse les nouvelles déclarations, et c'est voulu — changez le type qu'il épingle et lisez `total`
en constats.

## Registres à l'appui

Trois autres exports pèsent dans la même conversation, tous couverts sous
[Exports](exports.md) :

- le document **OpenVEX**, construit depuis vos décisions de triage ;
- le rapport de **posture** par cible, écrit pour une personne ;
- l'**historique de détection et de triage**, qui est le document répondant à « qui savait
  quoi, et quand ».

## Garder le registre intact

Une preuve de conformité ne vaut que ce que vaut le journal qui la porte. Voir
[Journal d'audit](../administration/audit-log.md) pour la chaîne d'empreintes, et pour le
miroir qui place une seconde copie hors de la base de données qu'il surveille.

## OWASP Top 10, édition 2021 {#owasp-edition}

La page de couverture OWASP — la grille par règle, les semaines et le rapport du modèle, sous
[Analyse de risque](risk-analysis.md#surface-dattaque-et-owasp) — répond à l'**OWASP Top 10, édition
2021** : `A01` à `A10` avec les intitulés de 2021, dans l'interface, l'API et l'enregistrement
hebdomadaire. La 1.0 garde cette édition ([décision 0046](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/fr/decisions/0046-compliance-codes-for-1-0.md) §2) :
les jeux de règles en usage sont étiquetés avec elle, et les questionnaires d'audit auxquels la page
répond la demandent encore. L'édition 2025 renumérote et remanie la liste, si bien qu'une catégorie de
2021 ne correspond pas une à une à une catégorie de 2025 ; elle viendra dans une version 1.x ultérieure
**à côté** de la vue 2021, jamais à sa place, et un pipeline ou un rapport qui s'appuie sur une
catégorie de 2021 continue de fonctionner.

D'ici là, une règle étiquetée avec la seule édition 2025 ne place aucun constat, et n'est pas écartée en
silence : l'écran des jeux de règles la compte parmi les règles non étiquetées, avec cette raison
([Jeux de règles Semgrep](../administration/rule-sets.md#owasp-categories)).

## OWASP ASVS 5.0 (sans IA, par projet) {#owasp-asvs-5}

Sous **Conformité → OWASP ASVS 5.0** (`/asvs` et `/projects/:id/asvs`), Vectispire embarque le catalogue
officiel **OWASP ASVS 5.0.0** en français et en anglais (345 exigences : 70 en L1, 253 en L2, 345 en L3),
distinct de **Modèles de checklists** (`/checklist-templates`, réservé aux guidelines internes de votre
organisation).

Pour chaque projet visible en entier (tout autre répond `404`), l'évaluation combine en direct :

- **Constats ouverts (hors triage réglé)** : correspondances explicites `asvs` (règles Semgrep / SARIF) et
  table curatée **CWE → ASVS 5.0** + secrets (`V13.3.1`) et CVE critiques/élevées (`V15.2.1`) → statut mesuré
  *Non atteint* et suggestion *Non conforme* étayée, avec lien vers chaque constat.
- **Suites de tests JUnit importées** : une suite portant un identifiant ASVS (`V8.2.2` ou `V8_2_2`) passe
  l'exigence en *Vérifié par tests* (0 échec et ≥ 1 test exécuté) ou *Tests en échec*.
- **Applicabilité multi-dépôts** : uniquement lorsque tous les dépôts du projet disposent d'un SBOM et d'un
  recensement des langages, les blocs technologiques absents (V17 WebRTC, V10 OAuth/OIDC, V4.3 GraphQL,
  V4.4 WebSocket, V3 frontend web) proposent *Non applicable* (**jamais en un clic** — une justification
  humaine reste obligatoire).
- **Pointeurs de code** : les extraits collectés par chapitre (`asvs_excerpts`) et les endpoints non
  authentifiés découverts (`api_discovery`) sont consultables directement sous chaque chapitre pour accélérer
  la revue humaine.
- **Divergences et exports** : une exigence déclarée *Conforme* malgré un constat ouvert ou un test en échec
  est signalée **Contredite**. Le rapport du projet s'exporte en **CSV** (protégé contre l'injection de
  formules) et en **JSON** (`/api/v1/projects/{id}/asvs/export.csv` et `.json`).
