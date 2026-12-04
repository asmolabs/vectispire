# 0050 — Une règle de triage permanente décide des nouvelles issues qu'elle reconnaît ; elle ne cache jamais un constat

**Date :** 2026-12-02 · **Statut :** acceptée (2026-12-04) · **S'appuie sur :** [0007](0007-none-is-not-an-empty-list.md), [0025](0025-siem-events-leave-through-the-outbox.md), [0027](0027-common-migrations-with-type-placeholders.md), [0033](0033-internal-reactions-leave-through-the-outbox.md), [0041](0041-will-not-fix-is-not-not-affected.md), [0043](0043-what-1-0-promises.md) §1–§2, [0047](0047-patch-releases-carry-no-migration.md) · **Décideur :** Laurent Boucher

> Une proposition, écrite avant tout code, pour 1.0.0-rc.4. Le numéro 0048 est tenu par la décision Rust non
> fusionnée (`docs/adr-0048-rust-2-0`) et 0049 est la preuve par scan ; celle-ci prend 0050. Les questions que
> le propriétaire doit trancher sont listées à la fin, avec la réponse recommandée pour chacune.

## Contexte

Un opérateur reçoit de nombreux constats `secret` de gitleaks dans des fichiers de test : fixtures,
`src/test/…`, `__tests__/…`. La plupart sont des valeurs factices écrites pour le test
(`password = "changeme"`, un JWT d'exemple, une fausse clé AWS copiée de la documentation d'AWS).

**Le triage en masse règle ce qui existe, et seulement cela.** `POST /api/v1/issues/triage`
(`IssueDecisionService.triageMany` → `IssueTriageService.triageVisible`) applique une décision à 500 issues
visibles au plus, tout ou rien, chaque issue enregistrant sa propre transition, avec une entrée d'audit pour
l'action. Le scan suivant qui rencontre une nouvelle fixture crée une nouvelle issue, `under_review`, et
l'opérateur la trie de nouveau. Un jugement comme « les faux identifiants des fixtures de test de ce dépôt
sont factices » est porté une fois et doit être retapé après chaque scan.

Ce que le code tient déjà, et que toute réponse doit laisser tel quel :

- **L'empreinte est un contrat de données** (AGENTS.md). L'identité d'un secret est
  `IssueFingerprint.of(cible, type, id de règle, …, chemin)` ; tout ce qui change ses entrées résout chaque
  issue et la recrée, en perdant son triage.
- **Absent n'est pas vide** (0007). `IssueSyncService.resolveDisappeared` résout les issues des types qu'un
  scan a *regardés* et n'a pas revues. Un constat qui n'atteint jamais la synchronisation est, pour cette
  méthode, un constat disparu.
- **La cible ne configure pas son propre audit.** `ScannerConfigurationFiles` supprime `.gitleaksignore`,
  `.semgrepignore` et `.checkov.y*ml` du clone avant qu'un scanner tourne, et `SecretsScanner` impose
  `--config` vers le `gitleaks.toml` de Vectispire. La raison y est écrite : chaque fichier a été mesuré
  faisant taire ce que la fixture avait planté ; un scanner réduit au silence sort en 0 avec un rapport vide ;
  un rapport vide résout le backlog de la cible et passe la barrière. Le dépôt audité fermait ses propres
  constats.
- **Le double contrôle tient chaque statut qui règle** (`queueIfNotApprover` demande
  `TriageStatus.isSettled()`). Le réglage `triage_four_eyes_required` est actif sauf changement. Le demandeur
  ne peut pas approuver, ni un compte que le demandeur a administré récemment (`ApproverIndependence`). Le
  gouverneur de la plateforme (`SUPERUSER`) ne peut ni trier ni approuver ; `VexIngestorService` le refuse
  pour cette raison.
- **Le plan de contrôle ne voit jamais la valeur d'un secret.** `SecretFinding` est
  `(rule, description, file, line, fingerprint)` ; 0049 caviarde le rapport de gitleaks sur l'exécuteur par
  liste blanche. Rien sur le plan de contrôle ne peut distinguer une valeur factice d'un identifiant réel.
- **Chaque décision qui règle atteint le SOC** (`TriageSignals` → `VECTI-SEC-005`, `016`, `017`), et
  **chaque nouveau secret est annoncé une fois**, à sa création (`IssueSignals.secretLeak` → `VECTI-SEC-029`).
- **Les exports lisent le triage, ils n'en inventent pas** (0041 §3, `VexDisposition.of`) ; SARIF écrit une
  issue réglée comme une suppression dont la justification nomme le statut, la justification VEX, le
  commentaire, `decided by` et la date de revue (`SarifExport.suppressionJustification`).

## Décision

### 1. Où elle s'applique : dans la synchronisation, à la création d'une issue — jamais avant l'ingestion

Une **règle de triage permanente** est une décision de triage écrite d'avance pour les issues qui n'existent
pas encore. `IssueSyncService.fold` l'applique aux issues **qu'il crée**, après que `saveAll` leur a donné un
identifiant, dans la transaction du scan, pour un scan comme pour un import SARIF (`syncImport`).

- **Les issues créées seulement.** Une issue qui existe déjà a un historique que quelqu'un a pu lire. Une issue
  résolue qui revient est rouverte comme aujourd'hui : un triage `fixed` effacé par la régression repasse en
  `under_review` *et y reste* — le retour d'une issue corrigée est le signal qu'une personne doit voir.
- **Jamais par-dessus une décision.** La règle n'écrit que sur une issue dont le triage est le
  `under_review` que la synchronisation vient de lui donner.
- **Pas consultée par `resolveDisappeared`.** La règle change le triage, pas l'état : une issue réglée par
  règle est ouverte, comptée comme vue, rafraîchie par le scan suivant, et résolue quand gitleaks cesse de la
  voir — exactement comme une issue réglée à la main. La décision 0007 tient parce que la règle ne touche
  jamais l'ensemble des constats.
- **L'empreinte est intacte.** La règle lit le constat ; elle n'ajoute rien à ce qui est haché.
- **La correspondance lit les valeurs du scanner** — type, identifiant, outil, chemin entier — celles dont
  l'empreinte est calculée, avant que `fitToColumns` les tronque pour l'affichage.

**Rejeté : la suppression avant l'ingestion** (une liste blanche gitleaks, un `.gitleaksignore` généré par
cible, un filtre de chemin dans `SecretsScanner`). Un constat filtré sur l'exécuteur n'est pas un constat :
pas d'issue, pas d'historique, pas d'entrée d'audit, pas d'événement SIEM, rien au registre des exceptions,
rien dans SARIF. Ce serait le `.gitleaksignore` que `ScannerConfigurationFiles` supprime, réécrit par la
plateforme — les constats de la cible fermés par une configuration, invisiblement, et au scan suivant une issue
qui existait se lirait comme *disparue* et serait résolue (0007). La règle doit laisser une trace sur chaque
issue qu'elle décide ; seule la synchronisation le peut.

### 2. Ce que dit une règle

**Une décision** — les champs que `Triage.decide` valide, sous les mêmes règles : un statut qui règle
(`not_affected` avec sa justification VEX, ou `will_not_fix` sans justification, 0041 §1), un commentaire,
**obligatoire**, qui dit pourquoi la classe de constats est sans danger, et une **date de revue,
obligatoire** — absolue, à 365 jours au plus, à **90** au plus pour une règle `secret`. `fixed` est refusé :
une règle ne peut pas savoir qu'un constat pas encore vu a été réparé. Les statuts qui ne règlent rien sont
refusés aussi : une règle qui ne fait que marquer `affected` n'épargne aucune décision.

**Une correspondance**, chaque critère obligatoire sauf mention contraire :

| Critère | Sens |
|---|---|
| `type` | un type de constat (`secret`, `sast`, `iac`, …) |
| `identifier` | l'id de règle du scanner, exactement (`generic-api-key`) — facultatif sauf pour `secret` (§5) |
| `path` | un glob sur le chemin relatif au dépôt : `**`, `*`, `?` et segments littéraux, pas d'expression régulière |
| `tool` | pour un type lié à un outil (`plugin`, `imported`), la clé d'outil — obligatoire là, comme l'empreinte l'exige |

Un glob, pas une expression régulière : évaluée en Java sur des valeurs écrites par un scanner, une expression
régulière est un déni de service qui attend son entrée, et personne n'en a besoin pour dire `**/src/test/**`.

**Une portée** : un dépôt, un projet ou une solution — jamais tout le parc dans rc.4. La portée est lue quand
la règle s'applique : un dépôt ajouté plus tard au projet est couvert, un dépôt sorti ne l'est plus.

**Une règle n'est jamais modifiée.** Changer sa correspondance, sa portée ou sa décision, c'est la retirer et
en proposer une autre. Une entrée d'historique qui nomme la règle 42 veut alors toujours dire ce que la règle
42 disait, ce qui est la seule façon pour l'historique de rester une preuve.

Quand plusieurs règles actives reconnaissent un constat, la plus ancienne s'applique et l'historique la nomme.
Pas de fusion.

### 3. Qui peut en créer une, et qui doit l'approuver

Une règle est une décision qui règle chaque constat futur qu'elle reconnaît ; elle est approuvée **comme la
décision qu'elle répète**, une fois, avant de s'appliquer à quoi que ce soit.

- **Proposer** : un compte qui peut écrire (`RequiresWriteAccount`), **pas le gouverneur de la plateforme** —
  refusé avec la phrase de `VexIngestorService`, puisqu'une règle règle du triage et que le gouverneur n'en
  prend aucun. Pas une clé d'API d'intégration : une règle est le jugement d'une personne, et les routes des
  règles n'acceptent aucune clé.
- **La portée est autorisée, pas le rôle.** Le service résout
  `VisibilityService.of(user, credentialRestriction)` et refuse une portée hors de celle-ci par
  `Visibilities.requireVisible(...)` — **404, jamais 403**. De même à chaque lecture, approbation, retrait et
  aperçu : une règle dont l'appelant ne voit pas la portée n'existe pas pour lui. Les routes sont ajoutées à
  `AuthorizationCoverageTest` et `RouteAuthorizationTest` comme toute route qui nomme une cible.
- **L'approbation** reprend exactement la règle du triage. Sous double contrôle, une règle proposée par un
  compte qui ne peut pas approuver (`Role.canApproveTriage`) est créée `pending_approval` et ne s'applique à
  rien ; un approbateur qui voit la portée l'active, jamais le proposant, jamais un compte que le proposant a
  administré dans la fenêtre d'indépendance (`ApproverIndependence.require`). Double contrôle désactivé, un
  auteur qui peut approuver active directement, comme un triage manuel règle directement.
- **Une règle `secret` demande toujours deux personnes**, quel que soit le réglage (§5).
- Une approbation accorde la règle **telle que proposée ou la refuse** (l'amendement de 0041) : un
  approbateur qui veut une autre correspondance propose la sienne.

### 4. Ce que chaque issue décidée enregistre, et qui l'apprend

- **Sa propre transition.** `t_issue_triage_event` gagne un `rule_id` nullable ; `TriageOrigin` gagne `RULE`
  (`"rule"`). L'entrée porte le statut, la justification, le commentaire et la date de revue de la règle, le
  scan qui a créé l'issue, et **aucun acteur** — personne n'a regardé cette issue, et y écrire l'auteur ou
  l'approbateur de la règle attribuerait une décision à une personne qui ne l'a jamais vue, la raison pour
  laquelle les entrées d'expiration et de réouverture n'en portent pas. L'issue gagne un `triage_rule_id`
  nullable ; `triaged_by` reste nul et `triaged_at` est l'instant de l'application.
- **Le journal d'audit** : une entrée par geste sur une règle — proposée, approuvée, refusée, retirée,
  révoquée, revue (opérations `TRIAGE_RULE_*`) — et **une entrée par scan qui a appliqué une règle**, nommant
  la règle et le compte, comme l'entrée unique du triage en masse. Le journal d'audit n'est jamais purgé ; une
  entrée par issue l'enterrerait.
- **Le SIEM** : une règle activée, retirée ou révoquée est signalée — de nouveaux événements à partir de
  `VECTI-SEC-042`, le prochain identifiant libre quand le code sera écrit — parce qu'une activation règle des
  constats que personne n'a encore vus. Chaque application est **un** événement `TRIAGE_SETTLED` par (scan,
  règle) avec le compte, mis en file dans la transaction du scan (0033). **Un nouveau secret reste annoncé** :
  `IssueSignals.secretLeak` part pour chaque secret créé comme aujourd'hui, et son message ajoute « réglé par
  la règle permanente 42 ». Le SOC apprend chaque fuite, réglée par règle ou non.
- **Les exports la lisent comme toute issue réglée.** La règle fournit un statut et une justification qu'une
  personne a écrits et qu'un approbateur a accordés ; `VexDisposition.of` les lit sans changement, donc un
  `not_affected` venu d'une règle porte la justification de la règle et jamais une inventée (0041 §3). La
  justification de suppression SARIF écrit « settled by standing rule 42, approved by *nom* on *date* » là où
  elle écrit « decided by » aujourd'hui. Le rapport d'historique de triage et son CSV montrent l'origine `rule`
  et le numéro de la règle.
- **Le registre des exceptions liste la règle** comme une exception, avec son nombre d'issues, sa date de revue
  et ses revues ; chaque issue reste visible comme réglée par elle.

### 5. Les secrets : permis, étroitement, et la limite dite clairement

De vrais identifiants se trouvent bien dans des fichiers de test : un test d'intégration pointé vers un compte
de préproduction, une clé collée « juste pour l'instant ». Une règle ne peut pas les distinguer des valeurs
factices, et rien sur le plan de contrôle ne le peut, puisqu'il n'a jamais la valeur. Interdire les règles
`secret` laisserait le cas qui motive cette décision là où il est ; les permettre comme tout autre type
laisserait un glob régler chaque fuite sous `test/`. Le défaut sûr :

1. **L'id de règle est obligatoire et exact.** Une règle `secret` nomme une règle gitleaks
   (`generic-api-key`, `jwt`), jamais toutes. Une règle de clé privée ou de fournisseur cloud qui correspond
   sous un répertoire de test reste la décision d'une personne.
2. **Le chemin doit nommer un répertoire.** Un motif sans segment littéral (`**`, `*`, `**/*.json`) est
   refusé pour `secret`.
3. **`not_affected` ou `will_not_fix` avec une date de revue à 90 jours au plus.** Une classe de valeurs
   factices est réexaminée chaque trimestre, et un identifiant passé au travers revient vers quelqu'un.
4. **Deux personnes, toujours**, indépendamment de `triage_four_eyes_required`.
5. **L'événement de fuite part toujours** pour chaque nouveau secret, en nommant la règle (§4).

**Rejeté pour rc.4 : exiger que la valeur soit une valeur factice connue.** La vérification a besoin de la
valeur, qui n'existe que sur l'exécuteur. Elle suppose une classification sur l'exécuteur (une liste de
valeurs factices connues, un seuil d'entropie) et l'envoi d'un indicateur facultatif `placeholder` dans
`ScanArtifacts` — un changement du contrat d'agent, toléré pour les agents N-1 par 0043 §2 mais une
fonctionnalité à part entière, avec ses propres faux négatifs. Elle reste candidate pour une mineure
ultérieure ; la règle gagnerait alors un critère facultatif « valeurs factices seulement ».

### 6. Cycle de vie

| État | S'applique aux nouvelles issues | Ses issues |
|---|---|---|
| `pending_approval` | non | — |
| `active` | oui | réglées, avec la date de revue de la règle |
| `retired` (une personne l'arrête) | non | gardent leur décision jusqu'à leur propre date de revue |
| `revoked` (une personne la retire) | non | **de retour en `under_review` maintenant**, chacune avec une entrée `review` nommant la règle |
| `lapsed` (sa date de revue est passée) | non | de retour en `under_review` par `expireStale`, dans l'heure |
| `refused` (l'approbateur l'a refusée) | non | — |

- **Chaque issue décidée prend la date de revue de la règle** comme `triage_expires_at`. La tâche horaire
  existante `TriageExpiryTask` → `IssueTriageService.expireStale` les ramène alors sans nouveau code
  d'expiration ; une `TriageRuleExpiryTask` à côté marque la règle `lapsed`, et `MaintenanceJobsTest` vérifie
  que les deux sont composées — la classe de défaut qu'a connue `expireStale`.
- **Une revue** de règle (confirmer, prolonger, révoquer) suit `IssueTriageService.review` : confirmer écrit
  une ligne sur la règle ; prolonger déplace la date de la règle et celle de chaque issue qui porte encore sa
  décision, chaque issue enregistrant une entrée `review` ; révoquer est la ligne `revoked` ci-dessus.
- **L'application rétroactive est un triage en masse par une personne, pas par la règle.** À l'activation,
  l'écran montre les issues ouvertes, `under_review`, que la règle aurait reconnues (`GET …/matches`, borné à
  500) et propose de les régler par le `POST /api/v1/issues/triage` existant, avec la décision de la règle
  préremplie et son numéro dans le commentaire. Ces issues existent ; quelqu'un lit la liste avant de décider,
  sous son propre nom, avec le double contrôle tel qu'il est. L'origine `rule` ne veut dire qu'une chose :
  *l'issue est apparue après la règle et personne ne l'a regardée*.

### 7. Contrat et schéma

- **Migration V106**, écrite **deux fois**, sous `db/migration/mysql/` et `db/migration/postgresql/` : ses
  clés étrangères (`t_issue_triage_event.rule_id`, `t_issue.triage_rule_id` → `t_triage_rule`) sont de la
  structure que les marqueurs de type ne savent pas écrire (0027, 0034). `t_triage_rule` : id, état, la
  décision (statut, justification, commentaire, `expires_at`), la correspondance (`finding_type`,
  `identifier`, `path_glob`, `tool`), la portée (exactement un de `repository_id`, `project_id`,
  `solution_id`), `proposed_by/at`, `approved_by/at`, `ended_by/at/reason`, une révision pour le verrouillage
  optimiste ; `t_triage_rule_review` pour ses revues. Les règles ne sont jamais supprimées. Une migration
  veut une mineure, pas un correctif (0047) — une rc convient.
- **Des routes, en ajout seulement** (0043 §1) : `GET/POST /api/v1/triage-rules`, `GET /{id}`,
  `POST /{id}/approve`, `/{id}/refuse`, `/{id}/retire`, `/{id}/revoke`, `/{id}/review`, `GET /{id}/matches`.
  Nouveaux membres de réponse : `triageRuleId` sur chaque forme d'issue, `ruleId` sur les entrées
  d'historique, la valeur `rule` pour une origine. Rien de retiré ni de renommé ; `openapi.json` régénéré.
- **Le contrat d'agent est intact.** Tout se passe sur le plan de contrôle, à l'ingestion.
- **Frontières de modules** : les règles vivent dans `core/issues/` (domaine, `internal`, `persistence`,
  `web`), qui dépend déjà de `access` et `targets` ; aucune nouvelle ligne `allowedDependencies`.

## Conséquences

- Une classe de fixtures de test est jugée une fois par trimestre au lieu d'après chaque scan, et chaque issue
  qu'elle règle dit encore, dans son propre historique, qu'une règle l'a réglée, laquelle, et quand.
- La barrière cesse d'échouer sur les issues réglées par règle dès leur création, comme sur une issue réglée
  à la main. Une règle erronée cache donc des constats à la barrière jusqu'à sa révocation ou son expiration ;
  la date de revue, les deux personnes pour les secrets et les événements SIEM sont ce qui borne cela.
- Un identifiant réellement présent dans un fichier de test et reconnu par une règle est réglé sans qu'une
  personne le regarde. L'événement de fuite atteint quand même le SOC et l'issue revient à la date de revue ;
  rien de mieux n'est possible sans la valeur.
- Le registre des exceptions gagne un genre d'entrée : une règle, avec de nombreuses issues sous elle.

## Rejeté

- **La suppression avant l'ingestion** (§1) : aucune trace, et une issue qui existait serait résolue comme
  disparue.
- **Accepter de nouveau le `.gitleaksignore` du dépôt** pour les chemins de test : la cible configurant son
  propre audit, le défaut que `ScannerConfigurationFiles` existe pour empêcher.
- **Appliquer automatiquement une règle aux issues existantes à l'activation** : règle des issues que
  quelqu'un a pu lire et laisser ouvertes exprès, sous une origine qui dit que personne n'a regardé. Un aperçu
  et un triage en masse par une personne à la place.
- **Une règle comme filtre enregistré avec un triage en masse planifié** : chaque exécution serait une décision
  de la personne qui l'a planifiée, sur des issues qu'elle n'a jamais vues, sous l'origine `manual` —
  l'historique mentirait sur qui a regardé.
- **L'auteur de la règle comme acteur de chaque application** : le même mensonge, nominatif.
- **Des règles sur tout le parc dans rc.4** : une seule règle sur chaque cible est une décision pour les rôles
  de gouvernance que le gouverneur ne peut pas prendre ; reportée jusqu'à ce qu'il y ait un cas, avec son
  autorisation argumentée alors.
- **Des expressions régulières dans la correspondance** : un coût non borné sur une entrée écrite par un
  scanner pour aucun cas qu'un glob manque.
- **Interdire les règles `secret`** : laisse sans solution le cas qui motive cette décision.

## Coût

Une personne, en jours ouvrés, depuis le code tel qu'il est sur `develop` à `ee5b0915e` :

| Partie | Jours |
|---|---|
| Domaine : la règle, le glob, la validation (étroitesse des secrets, dates, statuts) | 1,5 |
| Persistance : V106 deux fois, entités, dépôt, `SchemaParityIntegrationTest` | 1 |
| Service : proposer, approuver, refuser, retirer, révoquer, revoir ; visibilité ; double contrôle et indépendance | 2,5 |
| Synchronisation : application à la création, lignes d'historique, colonnes de l'issue, libellé de l'événement de fuite, audit et SIEM | 1,5 |
| Cycle de vie : tâche d'expiration, héritage de la date, propagation de la prolongation et de la révocation, test de composition | 1 |
| Exports et rapports : libellé SARIF, rapport d'historique et CSV, registre des exceptions | 1 |
| Routes, `openapi.json`, tests d'autorisation, suite HTTP sur MySQL, contrôle par mutation | 2,5 |
| **Backend** | **11** |
| Interface : écran des règles (liste, proposer depuis les filtres du backlog, approuver/refuser/retirer/révoquer/revoir), aperçu → triage en masse, règle affichée sur l'issue, l'historique et le registre ; i18n en/fr ; specs ; un parcours Playwright | 5,5 |
| Documentation en/fr : guide (issues, exceptions, double contrôle), référence des événements SIEM, API, architecture 02 et 03, notes de version | 2 |
| **Total** | **≈ 18,5** |

**Périmètre recommandé pour rc.4** (≈ 13 jours) : §1–§5 entiers ; le cycle de vie avec `active`, `retired`,
`revoked`, `lapsed`, `refused`, sans revues (une prolongation est un retrait et une nouvelle règle) ; l'aperçu
sans son triage en masse prérempli (l'écran mène au backlog filtré de même) ; portées dépôt et projet, pas
solution. Reportés à une mineure : les revues de règle et la propagation des prolongations, la portée
solution, le critère « valeurs factices ». Si rc.4 ne doit porter que des corrections, la décision entière
tient dans 1.1.0 sans changement — elle est additive.

## Tranché (2026-12-04)

1. **Les secrets** (§5) : tel qu'écrit — id de règle exact, un répertoire dans le chemin, une revue à
   90 jours au plus, toujours deux personnes.
2. **La révocation renvoie les issues en revue** (§6), le retrait non : les deux verbes.
3. **L'application rétroactive** reste un triage en masse par une personne (§6).
4. **Dans la 1.0.0-rc.4, avec le sous-ensemble recommandé** (Coût) : §1–§5 en entier ; cycle de vie
   `active`, `retired`, `revoked`, `lapsed`, `refused`, sans revues ; l'aperçu sans son triage en masse
   prérempli ; portées dépôt et projet. Les revues de règle, la propagation des prolongations, la portée
   solution et le critère des valeurs fictives sont laissés à une mineure.
