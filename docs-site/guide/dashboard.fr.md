# Tableau de bord

Le tableau de bord est la première entrée de la navigation, qui est groupée selon ce qu'on vient y
faire :

- **Tableau de bord** — cette page.
- **Configuration** — les dépôts, les solutions et projets, et les images de conteneur.
- **Sécurité** — la vue d'ensemble de la posture de sécurité, les vulnérabilités, le plan de
  remédiation et ses délais, l'historique, l'inventaire et les vues qui classent ou cartographient
  le backlog (EPSS, rayon d'impact, licences, surface et chemins d'attaque, OWASP Top 10:2021).
- **Conformité & preuves** — la matrice de conformité, le registre des exceptions et, pour les rôles
  qui lisent la gouvernance, ce que demande un évaluateur : la déclaration d'applicabilité, le
  périmètre certifié, le registre des verdicts, l'attestation.
- **Opérations** — les notifications, et pour les administrateurs les clés SSH et les jetons HTTPS.
- **Administration** — ce que le rôle permet : politiques, règles, plugins, journal d'audit, clés,
  agents, comptes, paramètres.

Ce qu'un menu montre dépend du rôle ; une page qu'il n'offre pas à un compte est une page que le
serveur lui refuserait.

## Vue simplifiée ou normale

La barre du haut porte un sélecteur à deux positions, **Simplifiée** et **Normale** ; sur un téléphone, il est au pied du menu.

- **Simplifiée** garde les quelques écrans qu'une personne ouvre pour faire sa part : *Mon travail* — ou,
  pour qui voit tous les dépôts et images, *État de la sécurité* — à la place du tableau de bord, le glossaire et *À qui demander*, les issues, les dépôts, les solutions et leurs projets ; pour un développeur, aussi le plan de
  remédiation et les scans ; pour qui agit ou approuve, les approbations — ses propres demandes et
  celles à décider ; pour les rôles qui lisent la
  gouvernance, la matrice de conformité et les verdicts du gate ; pour un administrateur, les comptes.
  Le menu indique qu'il a été raccourci.
- **Normale** montre tous les écrans proposés au rôle.

Un compte de rôle `USER` ou `DEVELOPER` s'ouvre sur la vue simplifiée, tout autre rôle sur la vue
normale. Le choix appartient à chacun : il est conservé avec le compte, donc identique à la prochaine
connexion et depuis un autre navigateur.

**La vue change ce qui est listé, jamais ce qui est permis.** Le menu simplifié ne fait que retirer
des écrans du menu du rôle, une page retirée s'ouvre toujours par son adresse ou par un lien, et le
serveur répond à chaque requête exactement comme en vue normale. Le compte qui ne lit que le journal
d'audit a deux écrans et pas de sélecteur.

### État de la sécurité {#state-of-security}

Pour un administrateur, un CISO ou un auditeur — qui voit tous les dépôts et toutes les images —, la page
d'accueil de la vue simplifiée est **État de la sécurité** :

- **Une phrase de verdict**, le plus grave d'abord : des failles activement exploitées ouvertes, puis des dépôts et
  images qui ne peuvent pas être livrés, puis des constats en retard sur leur échéance ; sinon « sous contrôle ».
- **Cinq chiffres**, chacun un lien vers son détail : combien peuvent être livrés, activement exploitées, en retard
  sur leur échéance, constats critiques ouverts, et dépôts et images jamais analysés ou dont la dernière analyse a
  échoué. Ce sont les mêmes chiffres que sur les écrans détaillés.
- **Ce qui s'est dégradé en 30 jours** : les constats ouverts qui ont augmenté, le temps de correction qui a
  grandi d'au moins un jour, plus de constats trouvés que corrigés. C'est mesuré sur tout ce que vous voyez, pas
  dépôt par dépôt — Vectispire ne garde pas d'historique par dépôt à comparer.
- Pour qui approuve, le nombre de demandes qui attendent sa décision, avec un lien pour les décider.

La vue normale garde le tableau de bord complet.

### Une décision à la fois {#one-decision-at-a-time}

Pour un security champion, un CISO ou un administrateur, les approbations en vue simplifiée deviennent **Une
décision à la fois** : les demandes d'exception faites par d'autres, la plus ancienne d'abord, une carte chacune —
qui demande, quel statut, la raison donnée, le constat avec un lien vers lui, et la durée de l'exception.

- **Approuver** (ou **Viser**, quand l'approbation d'un champion ne fait que viser) et **Refuser**, par les mêmes
  routes que la file complète. Refuser demande une raison : la personne qui a demandé la lit.
- Une demande réservée à un CISO ou à un administrateur le dit et n'offre pas d'approbation ; elle peut toujours
  être refusée.
- **Plus tard** laisse une demande pour plus tard ; après la dernière carte, celles laissées sont comptées.
- Vos propres demandes et les règles permanentes restent dans la file complète, avec un lien depuis la page.

### Est-ce utilisé ? {#is-this-being-used}

Pour les rôles qui lisent la gouvernance (administrateur, CISO, auditeur, superuser), **Est-ce utilisé ?** — dans le
groupe Conformité du menu normal, et en lien depuis *État de la sécurité* — dit si les gens viennent :

- pour chaque rôle, les comptes actifs, ceux qui se sont connectés ces 30 derniers jours, ceux en vue simplifiée
  et ceux qui ont choisi la vue que leur rôle n'ouvre pas ;
- qui les checklists attendent : combien de personnes ont des questions en attente, combien d'entre elles ne se
  sont pas connectées depuis 30 jours, et les profils qu'aucun rappel n'atteint.

**Compté, jamais nommé.** Les connexions sont lues dans la piste d'audit, qui reste le seul endroit où une
connexion se lit avec un nom. Les écrans que les gens ouvrent ne sont pas enregistrés : la page ne les montre donc
pas.

### Mon travail

En vue simplifiée, la page d'accueil des autres rôles est **Mon travail** : seulement ce qui vous attend.

- **Ce qui bloque une livraison** — les dépôts et images que vous voyez dont le gate échoue, chacun avec
  la première raison donnée par le gate ; ceux qui ne sont pas listés sont comptés, avec un lien vers
  l'écran sécurité.
- **Questions qui vous sont posées** — pour chaque projet dont la checklist interroge l'un de vos
  profils, le nombre de questions encore sans réponse ou à confirmer (le compte du rappel
  hebdomadaire), avec un lien qui les pose [une à la fois](security-checklists.md#one-question-at-a-time). Montré aux rôles qui remplissent les checklists.
- **En attente de quelqu'un d'autre** — vos propres demandes d'exception et règles proposées qui
  attendent une seconde personne, avec un lien vers les approbations. Montré aux rôles qui agissent ;
  la file d'un approbateur n'est pas comptée ici, seulement ce que vous avez demandé.

Une partie vide le dit en une phrase ; une partie dont votre rôle n'a pas l'usage est omise plutôt
qu'affichée à zéro.

### Glossaire et À qui demander

Le groupe **Aide** du menu, proposé à tout compte sauf le lecteur d'audit, contient deux pages :

- **Glossaire** — les mots de la sécurité qu'emploient les écrans (gate, constat, sévérité, activement exploitée,
  triage, risque accepté, seconde personne, champion sécurité, RSSI, checklist, scan, SBOM), chacun en
  une phrase. Sur *Mon travail* et *À qui demander*, un mot souligné en pointillé ouvre sa définition
  sur place.
- **À qui demander** — les champions sécurité de vos équipes, les RSSI, et les personnes désignées sur
  vos checklists pour les profils qui ne sont pas les vôtres. **Des noms seulement, jamais une
  adresse** : un compte sans nom d'affichage est listé comme tel. Rien ici ne va au-delà de vos propres
  équipes et des projets que vous pouvez remplir.

### Puis-je livrer ?

Chaque dépôt et chaque image propose **Puis-je livrer ?** dans le menu de sa ligne, et *Mon travail* y
renvoie chaque cible bloquée. La page a trois parties :

- **Le verdict, d'abord** — *Oui*, *Pas encore* avec le nombre de choses à corriger, ou *Inconnu* pour une
  cible jamais analysée. Chaque chose à corriger dit pourquoi en mots simples et comment : la version vers
  laquelle mettre à jour une bibliothèque quand elle existe, et un lien vers le constat. Une analyse qui a
  échoué retient la livraison et le dit, sans jamais apparaître comme une faille de votre code.
- **Ce qui bloque une livraison ici** — les règles du gate pour cette cible, en phrases (la gravité qui
  bloque, si une faille activement exploitée bloque toujours, si un constat accepté par un approbateur
  compte encore…), et à qui elles appartiennent : fixées pour cette cible, pour toutes, ou celles de
  l'application par défaut. Seules les règles sont montrées : ni la note laissée avec elles, ni qui les a
  fixées. Une cible que vous ne voyez pas répond comme une cible qui n'existe pas.
- **Mon analyse a-t-elle marché ?** — la dernière analyse, vérification par vérification : votre code,
  les bibliothèques, les secrets et les fichiers d'infrastructure. **Une vérification qui n'a pas tourné se
  lit « non vérifié : son résultat est inconnu », jamais « rien trouvé »** — une analyse qui n'a pas pu lire
  les bibliothèques n'a trouvé aucune bibliothèque vulnérable parce qu'elle n'en a regardé aucune. Un
  administrateur peut relancer l'analyse d'ici ; les autres sont renvoyés vers *À qui demander*.

Consulter cette page n'enregistre aucun verdict du gate : le registre garde ce qui a été répondu aux
pipelines.

### Mes constats

Pour qui corrige (pas un compte simple, ni le menu court d'un administrateur), **Mes constats** montre ce
que vous voyez en trois groupes, sans filtre à apprendre :

- **Bloque une livraison** — chaque dépôt ou image en échec avec ses raisons, qui ouvre *Puis-je livrer ?* ;
- **À corriger** — les constats ouverts sur lesquels personne n'a encore tranché, les plus graves d'abord ;
- **En attente de quelqu'un** — les constats dont la demande d'écartement attend une seconde personne.

Chaque groupe montre ses dix premiers et renvoie à la liste complète avec le même filtre : le compte et la
liste ne se contredisent jamais.

Le backlog de qualité du code n'a pas d'entrée de menu : il s'ouvre depuis cette page, par le compte
**Qualité** à côté du backlog par gravité, marqué *ne bloque jamais*. Il classe les constats de
qualité par règle, par fichier et par dépôt, et rien de tout cela ne peut faire échouer une
construction — voir [Qualité du code](quality.md).

![Le tableau de bord : problèmes ouverts et critiques KEV, cibles en échec de politique, échéances dépassées, répartition par sévérité et évolution ouvert vs résolu dans le temps.](../assets/screens/fr/dashboard.png)

![Le tableau de bord en thème sombre.](../assets/screens/fr/dashboard-dark.png)

## Langue de l'interface

Le bouton **FR** / **EN** de la barre du haut change la langue de l'interface. Le choix est conservé avec
le compte, donc identique à la prochaine connexion et depuis un autre navigateur ; le navigateur le garde
aussi, pour la page de connexion.

Tant qu'une personne n'a jamais choisi, l'interface s'ouvre dans la **langue par défaut** de
l'installation : un administrateur la règle dans **Paramètres › Interface** (anglais par défaut). La page
de connexion s'ouvre dans la dernière langue choisie dans ce navigateur, sinon dans cette langue par
défaut. Changer la langue par défaut ne remplace pas le choix d'une personne. Les rapports et exports
gardent la langue demandée au moment de les produire.

## La vue d'ensemble Sécurité

Par cible : le verdict de barrière, le backlog courant par gravité, et la date du dernier scan.
Les chiffres par gravité écartent les constats triés non affecté, ne sera pas corrigé ou corrigé, comme tout chiffre de
risque ; chacun ouvre la liste des constats avec le même filtre, pour que le compte et la liste
concordent.
Le verdict est calculé depuis que les politiques de barrière existent ; cet écran est l'endroit
où il est enfin montré.

Deux états sont nommés ici et nulle part ailleurs : une cible **jamais analysée**, et une cible
dont le **dernier scan a échoué**. Toutes deux portent un backlog vide ou périmé, qui satisferait
toutes les politiques ; elles échouent donc à leur verdict avec une violation `observation` — celle que
répond `POST /api/v1/gate` — et le badge à côté dit laquelle.

La raison d'une violation est écrite dans la langue de l'interface à partir de sa `rule` et de ses
valeurs — la sévérité, l'examen qui manque. Le `reason` de l'API est la phrase anglaise que cite le
journal d'un pipeline ; il nomme aussi le seuil de la politique et les écosystèmes non couverts, et les
écrans l'affichent au survol de la ligne.

![La vue d'ensemble Sécurité : un verdict par cible, et le bandeau qui nomme les cibles qu'aucun scan n'a encore observées.](../assets/screens/fr/security-overview.png)

## Backlog dans le temps

Les chiffres ci-dessus sont des instantanés. Ils répondent à « combien » et jamais à « mieux ou
moins bien que le mois dernier ». La série, elle, y répond : backlog courant jour par jour, ce
qui est apparu face à ce qui a été résolu, et le délai moyen de résolution.

Le MTTR est affiché **absent** plutôt que zéro pour une période où rien n'a été résolu. Zéro se
lirait comme « corrigé le jour de son apparition », soit l'inverse de ce qui s'est passé.

**Une ligne datée marque le jour où la formule du scorecard a changé** sur cette installation — le jour
de sa mise à jour en 0.11.0, quand elle avait déjà un scan terminé — et une note sous les graphiques le
dit. Les courbes sont celles du backlog, que la formule ne déplace pas ; la ligne sert à qui met une
note en regard, puisque la plupart des notes se lisent plus bas à partir de ce jour sans que rien n'ait
changé dans les dépôts. Une installation neuve n'a pas de note sous l'ancienne formule, et pas de ligne.

La série est restreinte par votre visibilité, comme toutes les autres vues — voir
[Utilisateurs et équipes](../administration/users-and-teams.md).

![Posture dans le temps : taux de résolution net et classement de maturité des dépôts et images.](../assets/screens/fr/posture.png)

## Note de posture de sécurité

**Le portefeuille n'a pas de note unique.** Le panneau au-dessus du classement montre, sur les cibles
que vous voyez, **combien lisent chaque note** — de A+ à F, et *Aucune donnée* pour celles jamais
scannées —, **la cible la plus faible** par son nom avec son score et sa note, et **les points de
risque de tout ce qui est ouvert**, chaque problème et chaque licence interdite une fois. Une note pour
tout un parc serait soit écrasée par sa taille, en additionnant le backlog de chaque cible, soit la
note de la pire cible sous un autre nom ; combien de cibles sont en F, si ce nombre baisse, et laquelle
ouvrir d'abord, c'est sur cela que vous agissez
([décision 0036](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/fr/decisions/0036-the-posture-score-formula.md)).

![Le panneau du portefeuille : combien de cibles lisent chaque note, la plus faible, les points de risque de tout ce qui est ouvert — au-dessus du classement et des cibles en échec avec leurs violations.](../assets/screens/fr/dashboard-portfolio.png)

![Scorecards : répartition des notes des cibles, cible la plus faible, total des points de risque et simulation de pondérations.](../assets/screens/fr/scorecards.png)

Le classement de maturité donne à chaque dépôt et conteneur **la note de son scorecard**, de A+ à F,
à côté de son niveau de criticité métier. Le niveau est ce que vous posez à l'enregistrement du
dépôt ; la note est calculée depuis le backlog. Un service de niveau 1 avec une mauvaise note est la
première ligne à lire sur cette page.

**Une cible, une note.** Le score et la note d'une ligne sont ceux de la fiche scorecard de la cible et
de sa pastille README, calculés par la même règle — vulnérabilités exploitées, critiques, hautes,
moyennes et basses, et licences non autorisées, chacune pesée en points de risque — décrite dans
[Comment la note du scorecard est calculée](repositories.md#comment-la-note-du-scorecard-est-calculee).
Les problèmes triés **non affecté**, **ne sera pas corrigé** ou **corrigé** sont écartés, comme sur le scorecard et à la
barrière ; un problème dont l'exclusion est en attente d'approbation compte toujours.

**Les ex æquo sont départagés par les points de risque.** Chaque ligne les montre à côté du score ; de
deux cibles au même score — toutes deux maintenues à 1 loin dans F, ou à 54 par un problème exploité —
celle qui a le moins de points de risque est classée devant.

**Quelles cibles sont listées.** Toute cible que vous voyez qui porte un problème ouvert ou un scan
terminé, et celles dont tous les problèmes sont clos. Une cible scannée sans constat est listée à 100,
A+. Une cible sans scan terminé — ses constats viennent d'un seul import SARIF — est classée en dernier
comme *Aucune donnée*, sans score ; ses comptes restent. Une cible enregistrée et jamais scannée, sans
aucun problème, n'est pas listée.
