# Ce que `develop` a ajouté depuis rc.2 — à porter en Rust

Relevé le 11/12/2026 : `origin/develop` (`8ad8ab975`) contre le point de départ de `rust-2` (`c99a3ccb5`,
rc.2 du 12/11/2026). 53 commits, dont 12 fonctionnalités ou corrections visibles ; le reste est CI, dépendances
et notes de version Java, sans objet ici.

**La règle qui ordonne tout** : une installation Java est migrée vers Rust, ses données converties, jamais
perdues (décision du 06/12/2026). **La version Java de `develop` est la dernière** (11/12/2026) : son schéma,
**V106**, est celui de « Java 1.0 finale », et la copie figée de Rust s'arrête là.

**Ordre** : A (fait) → H (fait) → **R (en cours, décidé le 12/12/2026)** → B → C → D → E → F → G. Proposés, à
placer : le lot I (adoption par les auditeurs) et le lot qualité.

## Lot A — le schéma Java jusqu'à V106 — fait (`9769ee643`)

- [x] `java-flyway` : V103–V106 copiés octet pour octet depuis `develop` (`d0d24f642`), `CHECKSUMS` épinglé,
      README daté.
- [x] `BASELINE_JAVA_VERSION` = 106 et base V1 de Rust **régénérée** depuis les migrations Java (MySQL 9.4,
      PostgreSQL 19) : une base Java à V106 est convertie **entière** par l'import générique (les colonnes et
      tables de V103–V106 existent déjà côté Rust, vides tant que les lots C, F et G ne les utilisent pas).
      Plus besoin de refuser une base V103+.
- [x] Tests qui figeaient « V102 » ou « 100 migrations » dérivés de la version embarquée.
- [x] `ARCHITECTURE.md` et le guide de bascule (fr, en) à V106.
- [x] « Java 1.0 finale » dans le README de la copie et le guide de bascule.
- [x] Test `an_exhausted_pool_is_busy` rendu robuste sous charge (ouverture du pool à 200 ms dépassée sur
      PostgreSQL 17 pendant la campagne).
- [x] Campagne verte sur les quatre serveurs (785 tests chacun) et `cross`.

## Lot B — identité du build et petites corrections d'écran

- [x] `GET /api/v1/build` (`e6d42fb30`, `bc0a7e3a7`) : version et commit de construction (`GITHUB_SHA` en CI,
      sinon `git`), anonyme ou non comme Java ; pied de page sur chaque écran, au contraste du jeton atténué
      (`098d82db9`). Tout compte connecté (`AnyAccount`, le lecteur d'audit exclu comme ailleurs), jamais
      l'anonyme ; `build.rs` du serveur fige `GITHUB_SHA`, sinon `git rev-parse HEAD`, sinon `unknown` (→ `null`) ;
      l'image le reçoit par `--build-arg GITHUB_SHA` (`rust.yml`, `release-rust.yml`) ; test
      `any_account_reads_the_build_and_the_anonymous_nothing` (`tests/http.rs`, mutation vérifiée).
- [x] Le nom de l'instance affiché avec sa propre casse dans l'en-tête (`ada2a6d3b`). Le défaut Rust était
      autre : l'en-tête écrivait « Vectispire » en dur et `GET /auth/methods` renvoyait `brandName: null`.
      Le serveur renvoie le nom configuré, l'en-tête l'affiche tel quel (`BrandName`, `page::brand_name`) ;
      `tests/brand.rs` (rendu et aucune `text-transform` dans les règles de l'en-tête), un test serveur
      (`password_policy.rs`) et `e2e/tests/header-and-grants.spec.ts` (instance `CloudSecElection`).
- [x] Les listes déroulantes des dialogues (projets autorisés d'un utilisateur) sélectionnables
      (`5b085ff99`) : vérifier l'équivalent Dioxus. Pas de défaut de rognage : aucun dialogue Dioxus ne
      contient de liste déroulante, et la visibilité d'un compte ou d'une équipe est un panneau en flux
      (`GrantsPanel`) à cases à cocher. Mais un projet ne s'y ajoutait que par son identifiant : il est
      désormais offert par son nom (« Solution / Projet », `GET /api/v1/projects`), comme en Java. Test de
      rendu (`the_grant_editor_offers_every_project_by_name`) et cas Playwright (cocher, enregistrer, relire).
- [x] Une réponse automatique de checklist échue ne se lit plus comme déclarée (`f7e9b9dc4`) : le défaut
      existait (« Déclaré, non mesuré » à côté de « Automatique — mesuré par Vectispire ») ; la règle est
      `Reconciliation::lapsed` (domaine), l'écran date le badge et lit « Mesuré auparavant, sans données
      aujourd’hui ». Réponse de l'API inchangée, pas de régénération du contrat.

## Lot C — forges : branches et planification de l'import

- [x] V103/V104 (`6fcd8a114`, `498cd83a0`) : la découverte lit `main`/`master`/`develop`
      (`tracked_branches`, `branches_asked`, `branches_read_activity_at`) ; l'import fait **une cible par branche**
      (la clé unique de `t_forge_import_link` levée) ; l'écran de sélection montre et filtre les branches.
      Fait sur `claude/c-branches-70a1ee` : **pas de V8**, la base V1 de Rust porte déjà les trois colonnes et la
      clé levée (V106). Réglage `VECTISPIRE_FORGES_DISCOVERY_TRACKED_BRANCHES` ; `branches` répété ou séparé par
      des virgules sur la sélection ; une ligne `change_review` sans branche lit la branche de sa cible.
- [x] L'import donne aux nouvelles cibles un rythme quotidien / hebdomadaire / mensuel (`8f97819e5`) :
      `schedule` dans la requête, `scheduleIntervalMinutes` dans l'aperçu, et chaque cible a son propre instant
      de référence (premier scan, sinon un créneau réparti sur l'intervalle). Fait : `ImportSchedule`
      (domaine), `last_scheduled_scan_at` estampillé par cible à l'import — aucune migration, le planificateur
      compte déjà depuis cette colonne —, le choix et le résumé à l'écran, docs fr/en.
- [x] Conversion Java des trois colonnes et des liens par branche ; docs fr/en (`docs-site/…/forges`).
      L'import générique les portait déjà ; le test de bascule le prouve (deux cibles `main`/`develop` d'un dépôt,
      leurs liens et les branches lues).

## Lot D — checklists

- [x] Filtrer les lignes d'une checklist par profil interrogé (`cb3bfdea6`) : `profiles` sur chaque ligne (le
      découpage des rappels, `contacts::keys_of`), `mine` sur chaque contact, et à l'écran « Demandé à », « Mes
      lignes », « À remplir seulement ». Sans migration ; à l'écran, des cases à cocher plutôt qu'une liste à
      choix multiples.
- [x] OWASP ASVS 5.0.0 en trois classeurs de checklist générés (`3f2fe4639`, `db3f47341`, ADR 0051 §1) :
      vérifier que l'import Rust des classeurs les accepte tels quels, et les joindre à la release Rust.
      Les trois classeurs copiés octet pour octet de `develop` dans `docs-site/assets/asvs/` (générés par
      `AsvsWorkbooks` côté Java ; pas de générateur Rust). **Acceptés tels quels**, aucun correctif d'import :
      `vectispire-domain/tests/asvs_workbooks.rs` (proposition B–F et Yes/No/Not applicable, puis A en
      identifiant et G en KPI : 70, 253 et 345 items, chaque ligne — identifiant, chapitre, section, texte,
      niveau — comparée à l'export d'OWASP `security/asvs/asvs-5.0.0.en.json`) et
      `vectispire-server/tests/asvs_workbooks.rs` (import, aperçu, disposition, publication par une autre
      personne, qui rend le classeur ; MySQL 9.4), mutations vérifiées. `release-rust.yml` les joint signés
      avec leur bundle, chacun comparé au blob que le commit suit ; `rust.yml` se déclenche aussi sur
      `docs-site/assets/asvs/**`. Guide fr/en (`security-checklists*.md#owasp-asvs`), `NOTICE`.
- [x] Le reste de l'ADR 0051 (14/12/2026, schéma V13), **codé en Rust seul** — accepté mais pas codé en Java :
      une révision ouverte par projet **et par modèle** (`carryFrom` pour la première révision d'un modèle) ;
      extraits ASVS lus par l'agent sur demande du projet (champ de tâche optionnel, scellés, jamais un échec
      de scan) ; suggestions d'un modèle par chapitre, seulement par la porte épinglée, à part des réponses,
      citations vérifiées, échange scellé et exportable signé ; une réponse écrite depuis une suggestion la
      nomme, la personne en est l'autrice, le document signé nomme modèle, consigne et empreinte ; modèle en
      échec ou illisible = chapitre en échec, aucune suggestion (0007) ; écartement, progression par chapitre,
      paquet de preuves signé en flux. Écran (fr/en), guide fr/en, ARCHITECTURE.md (« Differences with Java »,
      choix laissés ouverts par l'ADR). Tests : `vectispire-server/tests/checklist_suggestions.rs` (faux Ollama
      local), `vectispire-ui/tests/render_suggestions.rs`. Contacts et rappels par modèle : fait (schéma V14, `(project_id, template_id)`).

## Lot E — le SBOM le plus récent depuis la carte d'un dépôt

- [x] Bouton SBOM sur la carte (`1c0e6eddd`) : le scan terminé le plus récent qui a un SBOM (la règle du CLI),
      le dialogue nomme ce scan et prévient quand il est plus ancien que le dernier ; Syft et CycloneDX+VEX.
      Décidé : `GET /api/v1/repositories/{id}/sbom/latest` (une lecture au lieu de six, toute la fenêtre de
      cinquante scans), consigné dans les Différences ; l'écran télécharge par les routes du scan.
- [x] Le SBOM le plus récent d'une image (14/12/2026) : `GET /api/v1/containers/{id}/sbom/latest`, la règle des
      dépôts sur la fenêtre de cinquante scans de l'image ; image masquée, absente ou sans SBOM : 404. Le dialogue
      de l'image ne sonde plus cinq scans côté client. — `routes::scans::container_latest_sbom`,
      `tests/ci_api.rs` (mutations : contrôle de visibilité, ordre « le plus récent »).
- [x] Les exécutions de rapport d'un projet se relisent seules (14/12/2026) : toutes les 5 s tant qu'une est en
      attente ou en cours, plus du tout ensuite, en pause onglet masqué (`document.visibilityState`) ; chaque
      changement d'état annoncé dans une région `aria-live="polite"`. — `pages::project_reports` (`under_way`,
      `run_changes`, `RunsFollow`), `timer.rs`, `tests/render_projects.rs`, `e2e/tests/project-reports.spec.ts`.

## Lot F — le paquet de preuves signé d'un scan (gros) — fait

- [x] V105 (`20078b66b`) : `t_scan_evidence` (outil, image et son digest, version, début/fin, code de sortie,
      détails, sortie brute ou raison de son absence) ; `t_scan.scanned_commit`, `scanned_image_digest`,
      `evidence_reported`. Fait sur `claude/f-preuves-c70298` : **pas de V10**, la base V1 de Rust porte déjà la
      table, sa clé étrangère en cascade et les trois colonnes (V106). Écrites dans la transaction du résultat
      (`storage::scan_evidence::record_in`) ; un résultat écrit de nouveau remplace les preuves du premier.
- [x] L'agent rapporte comment chaque scanner a tourné et sa sortie brute (`scanning::evidence::Recorder`,
      Docker et Kubernetes : digest résolu, version, heures, code de sortie, détails, sortie expurgée et
      compressée ; le commit du clone). **Contrat agent** : le membre `evidence` facultatif, forme de Java ; un
      agent qui n'en envoie pas reste servi (`evidence_reported` faux), le numéro de contrat ne bouge pas.
      Documenté dans `docs-site/administration/agents{,.fr}.md#scan-evidence`.
- [x] `GET /api/v1/scans/{id}/provenance` et `GET /api/v1/scans/{id}/evidence` (zip signé comme l'export de
      projet) ; visibilité 404, puis gouverneur 403 ; audité `SCAN_EVIDENCE_EXPORTED` (`VECTI-SEC-041` de Java —
      `MALWARE_UPLOAD_REFUSED` passe à `044`).
- [x] Taille des sorties brutes bornée (`VECTISPIRE_EVIDENCE_RAW_MAX_BYTES`, 16 Mio, appliquée aussi par le plan
      de contrôle) ; rétention (sorties retirées avec le SBOM, la raison datée, la provenance gardée) ; conversion
      Java des preuves existantes (prouvée par le test de bascule ; les pages de documents écrites en plusieurs
      requêtes sous 8 Mio) ; docs fr/en (guide, référence REST, configuration, agents, SIEM, ADR 0049) ; ASVS.
- [x] L'écran, sur la page d'un scan (`vectispire-ui::pages::scan_evidence`) : la carte **Provenance** à
      quiconque voit le scan (commit ou empreinte d'image ; par scanner l'image, son empreinte, la version, le
      début, la fin, le code de sortie, la sortie gardée ou pourquoi non ; `reported` faux dit que l'exécutant
      n'a rien rapporté, jamais qu'aucun scanner n'a tourné) et **Télécharger les preuves**, offert par la règle
      du serveur (`project_export::may_export` : pas au gouverneur), l'erreur du serveur montrée. Nom du zip
      partagé avec la route (`scan_evidence_bundle::file_name`). Tests `render_scan_evidence.rs` et unitaire
      des rôles, vérifiés par mutation.

## Lot G — règles de triage permanentes (ADR 0050, gros) — fait

- [x] V106 (`d0d24f642`) : `t_triage_rule` (portée dépôt **ou** projet, type, identifiant, glob de chemin, outil,
      statut et justification, échéance) ; `t_issue.triage_rule_id`, `t_issue_triage_event.rule_id`. **Aucune
      migration** : la base V1 de Rust (copie figée de Java V106) porte déjà la table, les deux colonnes, leurs clés
      étrangères et leurs index, sur MySQL comme sur PostgreSQL.
- [x] Une règle active décide des **nouvelles** issues qu'elle couvre (dans le pli du backlog : scans et imports) ;
      quatre yeux pour l'activer (proposer, approuver, refuser, retirer, révoquer) ; `/api/v1/triage-rules` (liste,
      détail, correspondances, POST, approve, refuse, retire, revoke) ; portée invisible → 404 ; échéance horaire
      (`lapsed`) avant l'expiration du triage.
- [x] Les sept opérations d'audit (`b11722da3`) et leur catalogue SIEM (`c57e15c68`) — mêmes noms que Java ;
      `VECTI-SEC-042`/`043` ; l'application passe par l'outbox (`triage_rule_audit`), une entrée par scan et règle.
- [x] Écrans : proposer, approuver, terminer (`62eb1481f`) ; la règle nommée sur l'issue, son historique et le
      registre des exceptions (`c9de2d3be`) ; SARIF « settled by standing rule N, approved by X on D », CSV
      d'historique `decision_rule_id`, PDF d'historique « by standing rule #N ».
- [x] Conversion Java (copie générique, essai dans `tests/switch`) ; docs fr/en (issues, quatre yeux, référence
      REST, SIEM) ; ASVS (V2.1.2, V16.3.3, annexes).

## Lot H — les issues : l'outil, un détail complet, des exports complets — fait (`306b27b98`)

Demande du 11/12/2026, pas dans `develop`. Campagne verte sur les quatre serveurs (788 tests chacun) et `cross`.

- [x] **Liste** : colonne « Outil » (`IssueView::detected_by` : le nom de l'outil d'un plugin, sinon l'outil,
      sinon la source) et filtre `tool` en SQL avant la pagination (additif sur `GET /api/v1/issues`), ses choix
      par `GET /api/v1/issues/tools`.
- [x] **Détail** : « Détecté par » (outil, version, scans de première et dernière détection) ; remédiation
      proposée à la demande (le conseiller, celui du modèle quand la revue est active, jamais à l'ouverture) ;
      toutes les données en JSON replié.
- [x] **Exports complets** à côté de `issues.csv` et `posture.pdf` (inchangés) :
      `…/issues-complete.csv` et `…/issues-report.pdf`, `?language=en|fr&state=` ; remédiation du produit par
      type d'issue, en deux langues ; PDF en blocs (synthèse, un bloc par issue par gravité, saut de page
      propre, 1 000 blocs au plus) ; formules neutralisées ; 404 pour une cible masquée ; bouton « Exporter »
      sur les écrans des dépôts et des images.
- [x] Tests (HTTP sur les quatre serveurs, rendu, domaine), mutations vérifiées, docs fr et en,
      `ARCHITECTURE.md`.
- [x] **Sortie brute du scanner et essai navigateur de la page d'issue** (15/12/2026) :
      `GET /api/v1/scans/{id}/evidence/{tool}` (visibilité 404 avant 403 gouverneur, portée `export`, SHA-256
      vérifié avant envoi, audité `SCAN_EVIDENCE_EXPORTED`) et carte **Sortie brute du scanner**
      (`IssueRawOutputCard` sur `pages::issues`, vue en ligne jusqu'à 512 Kio et téléchargement pour le dernier
      scan qui a vu l'issue, étape absente ou non gardée dite telle quelle selon 0007). Garde sur
      `navigator.clipboard` absent hors contexte sûr, `pre` focalisables au clavier (`tabindex="0"`), annonce
      répétée de `JsonCopy` et essai complet dans Chromium (fr/en, clair/sombre)
      (`e2e/tests/issue-evidence.spec.ts`).
- [x] **Bouton « Copier le JSON »** sur la page d'une issue (13/12/2026) : le presse-papiers du navigateur, comme
      les URL de webhook ; l'issue (copié ou refus) annoncée dans une région `aria-live` présente avant la copie.

## À décider

- [x] **Exports complets : nouvelles routes** (décidé le 11/12/2026) : `issues.csv` et `posture.pdf`, contrats CI,
      restent tels quels ; `…/issues-complete.csv` et `…/issues-report.pdf` sont ajoutés, proposés depuis l'écran.
- [x] **Catalogue de règles sans les règles « audit » et de faible confiance** (`e1df7550e`) — décidé le
      13/12/2026 : **filtrer**, à l'import du catalogue amont comme Java et aussi aux jeux **téléversés**, avec
      `includeAuditRules` / `includeLowConfidenceRules` pour tout garder. Fait : Rust télécharge maintenant le
      catalogue (plus de 503, voir le lot I point 1 et ARCHITECTURE.md).

## Semgrep toujours actif — fait (13/12/2026)

Décision : « semgrep doit toujours être actif, pas de bouton pour l'empêcher ».

- [x] Chaque tâche de dépôt demande `SAST`, par un agent comme par le worker intégré, quel que soit
      `t_setting` (`dispatch::task`) ; le contrat de l'agent ne change pas : `SAST` en a toujours été une
      étape, l'agent précédent l'exécute comme quand le réglage valait `true`.
- [x] `sast_enabled` retiré du catalogue (54 réglages) et de l'écran Réglages, section « Analyse du code
      source » comprise ; un `PUT` qui le nomme est refusé en 400 (« Semgrep runs on every scan; it cannot be
      switched off. »), rien d'écrit. **Tout refus d'enregistrement des réglages est désormais audité**
      (`SETTING_REFUSED`, les clés et la phrase, jamais la valeur) : ni Java ni Rust n'en auditaient aucun.
- [x] V8 (`schema/common`) retire la ligne : `vectispire migrate` la copie telle que Java la tenait, puis
      applique les migrations Rust. Ligne ajoutée à `upgrade/accepted-rewrites.txt` pour l'exercice de
      montée de version (le réglage disparaît de `GET /api/v1/settings`) ; elle nomme le commit de départ,
      à corriger si la branche est réécrite avant d'être poussée.
- [x] Historique de conformité et grille OWASP : l'analyse de code est toujours active, elle porte aussi
      loin que les règles installées.
- [x] Tests (unitaires, HTTP, stockage), mutations vérifiées ; docs (ARCHITECTURE « Differences with
      Java », guide utilisateur fr/en : réglages, configuration, analyses, qualité, accueil), contrat OpenAPI.

## Une seule orthographe des sévérités — fait (13/12/2026)

- [x] Une issue enregistrée `High` (base Java convertie, ligne écrite à la main) disparaissait des chiffres du
      tableau de bord alors que la liste la montrait sous MySQL, et sortait de tous les filtres sous PostgreSQL.
      Migration V9 (commune) : `t_issue.severity` ramené en minuscules et sans espaces autour, après la copie de
      `vectispire migrate` ; une valeur illisible reste telle quelle, comme Java la lisait (inconnue, comptée nulle
      part). Le compte groupé du tableau de bord replie aussi ce qu'il lit. Test sur les bases, trois mutations
      tuées ; ligne dans « Differences with Java ».

## Proposés, à décider

- [ ] **Qualité** (revue d'architecture du 11/12/2026) :
  - [x] Tests unitaires directs, cas limites compris, chacun vérifié par mutation : `outbound::reserved` (ports
        de 1 à 65535 et au-delà, ports par défaut de chaque moteur, crochets IPv6, listes d'hôtes, refus qui ne
        répètent pas l'URL de la base), les plages de `net::is_global` de leur première à leur dernière adresse
        avec leurs voisines publiques (directes, mappées en IPv6, par NAT64), `siem::cef` (chaque caractère
        spécial en en-tête et en extension, chaque borne des plages de contrôle, troncature à 1 024 unités
        UTF-16), `siem::event_type` (identifiants figés dans leur ordre, gravité et issue de chaque type, noms de
        fil), `scim` (filtres, refus, pagination à ses bornes, comptes administratifs). Défaut trouvé et
        corrigé à part : `is_global` refusait les `/16` autour des `/24` réservés de 192.0, 198.51 et 203.0
        (ARCHITECTURE, « Differences with Java »).
  - [x] Tests HTTP des 4 routes jamais appelées (`…/versions/{ordinal}/pairs`, `…/checklists/context`,
        `…/checklists/offered`, `…/{revision}/reopen`) : cas nominal, refus d'accès et entrées invalides, sur
        les quatre bases (`tests/checklists.rs`). `context` et `offered` étaient en fait appelées une fois chacune, au
        cas nominal seulement, par un chemin construit avec `format!` que la revue n'a pas vu ; `pairs` et `reopen`
        ne l'étaient jamais.
  - [x] Couverture mesurée en CI : job `coverage` de `rust.yml` (`cargo-llvm-cov` épinglé dans
        `security/tools.txt`), tests sans base et suites sur MySQL 9.4, rapport en artefact, tableau par crate
        dans le résumé du job (`scripts/coverage-summary.py`). `docs/{en,fr}/CI_RUST*`.
  - [x] **Un plancher de couverture par crate, qui ne fait que monter** (14/12/2026) :
        `vectispire-rust/coverage-floors.txt`, le job `coverage` échoue sous un plancher, pour un crate mesuré sans
        plancher ou un plancher sans crate ; avant la mesure, le fichier est comparé à la base du changement — un
        plancher baissé sans `# lowered: <pourquoi>` nouveau sur sa ligne, ou disparu sans `# retired:`, fait
        échouer le job (`scripts/coverage_floors.py`, 24 tests, 16 mutants tués). Planchers fixés environ un point
        sous la mesure locale complète du 14/12/2026 (cargo test + campagne MySQL 9, lignes 83,5 % au total) :
        crypto 97,0, kernel 96,9, domain 93,9, storage 91,2, server 88,6, agent 88,4, verify 86,5, scanning 48,8
        (suites Docker et k8s non comptées), ui 43,0.
  - [x] **Tests de rendu des écrans principaux** (14/12/2026, `vectispire-ui/tests/screens/`, 45 tests) : chaque
        écran rendu entier (routeur, requêtes, état final) contre un faux serveur HTTP local — tableau de bord,
        backlog et page d'issue, dépôts, images, projet, historique et détail d'analyse, journal d'audit,
        politiques de gate, couverture des analyses, comptes et rôles, réglages ; données réalistes, états vides,
        refus 403 et 404, les deux langues, ce que chaque rôle voit et peut faire ; 12 mutants tués. Couverture de
        lignes de l'UI 36,6 % → 43,0 %. Défauts trouvés et corrigés : la courbe de tendance vide (axe sans point)
        et ses graduations répétées, le sous-titre d'une analyse sans durée ni branche, l'état d'une analyse en
        attente de nouvel essai, la colonne « corrigeable seulement » des surcharges de gate, le bouton
        Enregistrer du catalogue offert à qui ne peut pas écrire, les boutons Enregistrer des identifiants sans nom
        accessible distinct, la dernière analyse d'une cible sans lien vers elle, le bouton OWASP sans nom
        accessible, l'UUID d'un identifiant inconnu affiché à la place de son type.
  - [ ] Une image Rust (Dockerfile) démarrée contre une vraie MySQL en CI. `vectispire-domain` est découpé
        (15/12/2026) : les types échangés avec l'interface dans `vectispire-contracts`, le domaine en quatre
        crates par couche (ARCHITECTURE.md, « The split of the domain and its wire types »). `vectispire-server` :
        services extraits des routes (`forges`, `mfa`, `accounts`, `scim`, `imports`, `checklists`).

## Lot I — faciliter l'adoption par les auditeurs (suite de l'audit PwC du 11/12/2026, proposé)

Un auditeur ne fait pas confiance à un outil, il fait confiance à des preuves qu'il peut vérifier sans nous.
Quatre questions qu'il se pose, puis la confiance dans l'outil lui-même. **À préciser avec les constats
exacts de PwC**, qui disent par où commencer.

**1. Les résultats sont-ils justes ?** (les faux positifs sont la première cause de défiance)
- [x] Les règles « audit » et de faible confiance d'opengrep exclues par défaut, aussi des jeux téléversés,
      avec une option pour tout garder (`e1df7550e`, après qu'un auditeur a trouvé la plupart des résultats
      Semgrep faux). Fait : le catalogue amont téléchargé par la porte sortante épinglée (l'archive de la tête
      de `main`, le commit lu dans l'archive, l'empreinte de la licence liée à l'acceptation, 502 avec la raison
      quand l'amont ne répond pas) ; le filtre règle par règle (`rule_catalogue::rules`) à l'import et au
      téléversement, `includeAuditRules` / `includeLowConfidenceRules`, `auditRulesLeftOut` /
      `lowConfidenceRulesLeftOut` dans la réponse ; l'écran des jeux de règles (lecture du catalogue, choix des
      langages, acceptation, case « tout garder » au téléversement) ; tests HTTP sur un faux amont local.
- [x] La précision **mesurée**, pas affirmée : à chaque release, l'outil passé sur des projets aux failles
      connues (OWASP Benchmark, Juice Shop, WebGoat) ; détectés, manqués et faux positifs publiés par scanner,
      versions exactes des scanners comprises. Fait le 14/12/2026 : `vectispire-precision` (binaire de
      `vectispire-scanning`, `precision/`) fait tourner l'exécuteur Docker livré sur les trois projets à des
      commits épinglés et vérifiés, la SAST en trois configurations (règles fournies, catalogue filtré, catalogue
      complet), notée contre `expectedresults-1.2.csv` du Benchmark et deux listes relues (`precision/truth/`) ;
      JSON et Markdown ; workflow `precision.yml` (hebdomadaire, push, PR, à la main) et job `precision` de
      `release-rust.yml` (rapport signé joint à la release) ; jamais de saut silencieux. Première mesure :
      Benchmark +26,8 (catalogue filtré, précision 65,5 %, rappel 68,6 %) et +44,0 (complet) ; Juice Shop SAST
      4/13, secrets 3/4, dépendances 3/3 ; WebGoat SAST 7/15 (8/15), secrets 1/1, dépendances 1/1 ; règles
      fournies seules : SAST non exécutée (aucun fichier examiné). `docs-site/guide/measured-precision{,.fr}.md`.
- [x] L'outil de chaque issue visible et filtrable (lot H) : un auditeur ne juge pas Trivy comme Semgrep.

**2. Le périmètre est-il complet ?** (un « vert » qui cache un scan non fait est le risque majeur)
- [x] Rapport de couverture : pour chaque dépôt et chaque image, le dernier scan réussi **par scanner** ; ce qui
      n'a jamais été scanné, ou a échoué depuis plus de N jours, mis en avant. La distinction absent / vide
      existe dans le code : la montrer. Fait (14/12/2026, 2.1) : `GET /api/v1/scan-coverage` (+ `.csv`,
      `/targets/{kind}/{id}/scan-coverage`), chaque scanner intégré `current` / `stale` / `failing` / `never_run`
      selon `staleAfterDays` (30 par défaut), lu dans `examined_types`, les échecs d'étape et le SBOM de chaque
      scan terminé — sans migration ; un échec jamais lu comme un succès vide ; visibilité dans la requête, 404
      pour une cible cachée, le lecteur d'audit sur toutes les cibles ; l'écran « Couverture des scans ».
- [x] L'inventaire comparé au parc déclaré (forges importées) : un dépôt de la forge jamais importé est
      signalé. Fait (14/12/2026, 2.1) : `GET /api/v1/scan-coverage/forges` (+ `.csv`) lit la dernière liste
      (découverte) de chaque connexion, faite par la porte sortante épinglée ; une forge qui n'a pas répondu ou
      jamais listée est `unknown`, sans liste — jamais « rien ne manque » ; testé sur une fausse forge GitLab.

**3. Les preuves sont-elles intègres et rejouables ?**
- [x] Le paquet de preuves signé de chaque scan (lot F) : commit et digest d'image scannés, version de chaque
      scanner, sa sortie brute.
- [x] Un **vérificateur hors ligne** remis à l'auditeur (binaire `vectispire-verify` ou commande du CLI) : il
      vérifie la signature d'un paquet de preuves, d'un export, et la chaîne du journal d'audit, sans accès au
      serveur. Fait le 14/12/2026 : les deux — la crate `vectispire-verify` (binaire autonome sans pilote de base
      ni réseau, joint à la version) et `vectispire verify` ; codes de sortie 0/1/2, `--json`, premier maillon
      rompu nommé (ARCHITECTURE.md « The offline verifier », `docs-site/guide/auditors.md`).
- [x] Ancrage externe de la chaîne d'audit (horodatage RFC 3161, ou envoi au SIEM déjà en place) : même un
      administrateur de la base ne peut la réécrire sans que cela se voie. Fait le 14/12/2026 : RFC 3161
      (`VECTISPIRE_AUDIT_TSA_URL`), jeton vérifié avant d'être gardé (V11, `t_audit_anchor`), servi par
      `GET /api/v1/audit-log/anchors` et en section 16 du paquet de conformité, vérifié hors ligne ; le SIEM
      écarté comme preuve (ARCHITECTURE.md « Anchoring the audit chain »).

**4. Les exceptions sont-elles maîtrisées ?** (le cœur d'un audit de contrôles)
- [x] Chaque risque accepté avec justification, auteur, approbateur (quatre yeux), date et échéance — les règles
      permanentes du lot G entrent dans ce cadre. Fait le 14/12/2026 : `not_affected` / `will_not_fix` toujours
      demandés (quel que soit le rôle et le réglage, qui ne gouverne plus que `fixed`), approuvés par un autre
      compte d'un rôle qui approuve le triage ; demandeur, approbateur, leurs dates et `four_eyes` / `legacy` sur
      l'issue (V12) ; même règle pour les règles permanentes, les prolongations et l'import VEX ; l'attente ne
      masque rien ; l'expiration (tâche de maintenance, testée en composition) auditée `ISSUE_TRIAGE_EXPIRED` ;
      les acceptations d'avant 2.1 marquées `legacy`, jamais quatre yeux ; écran « Approbations en attente ».
- [x] Les exports complets du lot H avec tout l'historique de triage : l'échantillon que l'auditeur testera
      (`306b27b98` : la colonne `triage_history` lit tout l'historique de chaque issue, sans limite ; le
      14/12/2026, le CSV complet nomme aussi demandeur, approbateur et type d'approbation).
- [x] Un accès direct et limité de l'auditeur : le rôle `AUDIT_READER` (fait, `432dd48ab`), plutôt que des
      captures d'écran.
- [x] Un « dossier d'audit » exportable en une fois pour une période : exceptions, décisions, journal
      d'audit et sa vérification, couverture, versions des scanners. Fait le 14/12/2026 :
      `GET /api/v1/audit-log/dossier.zip?from=&to=`, une archive au manifeste signé comme les exports
      (`VERIFY.txt`), lecteurs de gouvernance et `AUDIT_READER`, tout le parc ; la couverture lit le dernier scan
      de chaque cible en attendant le rapport du §2 (point d'accroche `COVERAGE_LAST_SCAN`).

**5. La confiance dans l'outil lui-même**
- [ ] Un test d'intrusion indépendant de Vectispire. **Reste ouvert** : il demande un cabinet extérieur ; la fiche
      de contrôle et le guide de l'auditeur disent qu'il n'a pas encore été réalisé.
- [x] Un scan dynamique automatisé (OWASP ZAP) du plan de contrôle Rust, planifié. Fait le 14/12/2026 :
      `scripts/zap-scan.sh` (passif sur tout le contrat et l'interface, actif sur `/api/v1`, connecté, sept rôles,
      contrôle entre comptes), `zap/` (pilote, porte, alertes acceptées), `.github/workflows/zap-rust.yml` (nuit et
      manuel depuis la branche par défaut, push sur `rust-2` quand le scan, le contrat, les en-têtes ou le Dockerfile
      bougent), joint signé à la release ; `docs/{en,fr}/CI_RUST*` « DAST ». **N'est pas le test d'intrusion** de la
      ligne précédente, qui reste ouvert.
- [x] Le registre ASVS niveau 2 publié (déjà tenu : mécanisme et test pour chaque exigence). — Fait le 14/12/2026 :
      `docs-site/reference/asvs-register{,.fr}.md` (nav *Référence*), le registre généré tel quel sous un en-tête
      (version de l'ASVS et du produit, date du registre publié, lecture d'une ligne) ;
      `scripts/check-asvs-published.py` échoue quand la copie et la source diffèrent (prouvé sur une différence
      voulue de chaque côté), lancé par `docs-consistency` (`ci.yml`) et `checks` (`rust.yml`) ; `--write` republie.
- [x] Le SBOM de Vectispire et ses images signées (cosign), vérifiables par l'auditeur. — Fait le 14/12/2026 :
      section « Vérifier Vectispire lui-même » du guide de l'auditeur (fr, en) — identité et émetteur, digest pris
      de ce qui tourne, `cosign verify`, `cosign verify-attestation --type cyclonedx` et lecture du SBOM,
      `gh attestation verify` de la provenance SLSA, `cosign verify-blob` des binaires et des SBOM. Trois écarts de
      `release-rust.yml` corrigés : le SBOM syft d'une image ne liste pas les crates Rust (pas de cargo-auditable),
      donc les SBOM cargo-cyclonedx des quatre binaires sont maintenant joints et signés ; l'attestation SBOM est
      relue par `cosign verify-attestation` avant publication ; la provenance de `vectispire-verify` est vérifiée
      comme les deux autres binaires. Le guide nommait le binaire `linux-amd64` : c'est `linux-x86_64`
      (`uname -m`). **Jamais exécuté** (rien n'est poussé).
- [x] Une fiche « description du contrôle » (fr, en) : ce que l'outil garantit, ses limites connues, sa
      correspondance avec ISO 27001 (A.8.8, A.8.28), NIS2 et DORA. — Fait le 14/12/2026 :
      `docs-site/guide/control-description{,.fr}.md` (nav *Guide*) — périmètre, barrière verte, absent / vide,
      quatre yeux et règles permanentes, chaîne d'audit et ancrage, preuves et vérificateur hors ligne, limites
      connues (angles morts des scanners, précision non mesurée, pas de révocation, ce qui dépend de la
      configuration, compteurs par processus), correspondance ISO 27001 (A.8.8, A.8.28, A.8.29, A.8.25, A.8.9,
      A.5.21, A.5.17, A.8.15), NIS2 art. 21 §2 d, e, f, DORA art. 8, 9, 24–25, 28 et RTS 2024/1774 art. 10.

**Ordre recommandé** : 1 et 2 d'abord (ils répondent directement à la défiance), puis H, F et G qui portent
3 et 4, enfin le vérificateur hors ligne et la fiche de contrôle.

## Lot R — ce qu'il faut pour livrer une 2.0.0 (relevé du 11/12/2026, en cours depuis le 12/12/2026)

**Livrer**
- [x] Une image du plan de contrôle (interface comprise) et une de l'agent : `vectispire-rust/Dockerfile` et
      `Dockerfile.agent`, construites depuis la racine (liste d'exclusion à côté de chaque Dockerfile), images de
      base par digest, `debian:trixie-slim` avec `git` et `ssh`, 1000:1000, `HEALTHCHECK` par `vectispire probe`.
      `scripts/test-image.sh` les démarre contre MySQL 9.4 (santé, interface servie, connexion, agent refusé) ;
      job `image` de `rust.yml`. Vérifié en local (arm64) ; **le job n'a pas encore tourné en CI** (rien n'est
      poussé).
- [x] Un pipeline de release Rust (`c9aca3944`) : `release-rust.yml` sur `v2.*` (`release.yml` garde `v0.*` et
      `v1.*`), tag = version du workspace, pas de migration dans un correctif, images démarrées avant d'être
      poussées, signées par digest, SBOM et provenance attestés, binaires joints, notes 2.0.0 fr et en. **Jamais
      exécuté** (rien n'est poussé) ; noms d'images gardés (`vectispire`, `vectispire-agent`) ; **`latest` reste sur la 1.0** (décidé le 12/12/2026),
      la 2 publiée sous `2.Y.Z`, `2.Y` et `2`, chacune déplacée seulement vers la plus haute release de sa ligne.
- [x] Le compose et le chart Helm sur les images Rust (12/12/2026). Compose : surcouche
      `vectispire-rust/docker-compose.rust.yml` sur le compose racine (images, `TMPDIR`/`HOME`, `vectispire probe`,
      plus d'arbre de configuration), à replier dans le compose racine le jour où l'arbre Java part. Analyse réelle
      à travers le compose (`OVERLAY=… scripts/composition-scan-check.sh`, dialecte `rust`), **verte en mode intégré
      et en mode agent** : chaque scanner lit l'arbre, clone SSH à clé gérée, clé d'hôte changée refusée, dépôt
      absent en échec immédiat, hôte injoignable relancé une minute après. Elle a trouvé trois défauts, corrigés :
      le répertoire du miroir d'audit absent de l'image (chaque entrée refusée par le miroir), les corps
      d'administration des agents qui ignoraient un champ inconnu (`credentials_mode` déclarait un agent `local`,
      `public_key` retirait la clé de signature) et le balayage des restes du worker intégré abandonné sur le 403 de
      `/volumes` du proxy. Chart : les deux lignes d'images selon les valeurs, `database.caCert` et
      `agents.caBundle` en PEM, `_FILE`, `TMPDIR`/`HOME` pour l'agent Rust ; rendu et lint verts sur toutes les
      formes de la CI. **Pas encore installé dans un vrai cluster** avec les images Rust.
- [x] Un 500 intermittent de `POST /api/v1/auth/change-password` sous charge (12/12/2026) : l'erreur MySQL 1615
      sur `users::change_own_password`, dont les trois essais tombaient dans la même rafale d'évictions, à 6 ms
      d'écart. `rerun_on_eviction` fait maintenant six essais, espacés de 25 à 400 ms avec un aléa ; douze
      passages de la suite `http` sur MySQL 9.4 sans échec, contre un sur trois ou quatre avant.
- [x] L'échec intermittent de `the_audit_chain_holds_under_concurrent_writers` (14/12/2026) : **pas le chaînage**
      — 300 écritures par 4 écrivains sur 16 connexions gardent une seule chaîne sur PostgreSQL 17 et MySQL 9.4 —
      mais le plafond du serveur de test partagé : `max_connections` à 100 sur PostgreSQL, dépassé par plusieurs
      campagnes à la fois ; le refus (`too many clients`, 53300) est réessayé en silence par sqlx jusqu'au délai
      d'acquisition, puis rapporté `Busy::PoolExhausted`. Reproduit sur un serveur à soi (96 connexions tenues :
      échec en 10 s ; à `max_connections=500`, vert). `scripts/test-databases.sh` porte le plafond à 500 (PostgreSQL
      et MySQL), persisté sur un serveur déjà démarré et dit tant qu'il n'a pas redémarré ; 30 passages verts sur
      `postgres17` et `mysql`.
- [x] Un réglage `VECTISPIRE_FORGES_DISCOVERY_TRACKED_BRANCHES` défini et vide ne suit **aucune** branche (pas la
      liste par défaut), comme Java : écrit dans `ARCHITECTURE.md` (« Differences with Java ») et le guide fr/en ;
      le refus d'un nom dit « none » au lieu d'une liste vide.
- [ ] **Une première exécution de la CI** : `rust.yml` n'a jamais tourné (rien n'est poussé) ; ses jobs requis
      à réinscrire dans la règle de la branche.

**Ne pas casser les clients après la 2.0.0**
- [x] Un contrat OpenAPI de l'API Rust, généré depuis le code et publié, et un job `api-compat` contre le
      dernier tag `v2.*` (Java avait les deux ; Rust a ses propres contrats et aucun garde-fou). — Fait le
      12/12/2026 : `contracts/openapi.json` généré depuis les signatures des handlers (`server::openapi`), servi à
      `/v3/api-docs`, tenu par `tests/openapi.rs` ; job `api-compat` de `rust.yml` (`scripts/api-compat.sh`,
      exceptions dans `contracts/accepted-breaks.txt`). Reste : typer les 35 réponses `x-vectispire-untyped`, et
      les paramètres de chemin lus en `String`.
- [x] Le contrat de l'agent en plage (le plus ancien servi, le courant), et un job `previous-agent` : l'agent
      de la release précédente contre le plan de contrôle du commit. *(12/12 : `agent::served` → `Contract` ou
      `Refusal`, vérifié au hello et à la réclamation ; `scripts/previous-agent.sh`, qui passe explicitement tant
      qu'aucune `v2.*` n'est publiée — ARCHITECTURE.md, « The agent's contract is a range ».)*
- [x] Un exercice de montée de version Rust → Rust (12/12/2026) : `scripts/upgrade-drill.sh`, job `upgrade-drill` de
      `rust.yml` (MySQL et PostgreSQL, sur les poussées qui touchent le schéma, le crate de stockage ou l'exercice). La
      version précédente écrit par l'API — comptes et seconds facteurs, solution et projet, dépôt et image, secrets
      scellés, clés, source et import SARIF (ses issues), scan en file, triage, déclaration CRA, journal d'audit —,
      l'image du commit démarre sur la même base (migrations puis santé) et relit chaque champ
      (`scripts/upgrade_drill_compare.py`, ses tests) ; une différence non déclarée dans
      `upgrade/accepted-rewrites.txt` échoue. Part de la dernière `v2.*` par digest vérifiée par cosign ; sans release,
      d'un repli dit à voix haute : le parent du dernier commit qui a changé le schéma. Lancé le 12/12 de 4c192d585
      (V5) à eaed91ded (V6 `audit_erasure` appliquée sur des lignes) : 1 403 valeurs identiques, sur MySQL 9.4 et
      PostgreSQL 17 ; une valeur altérée en base entre les deux images est bien rattrapée.

**La bascule réelle**
- [ ] Une répétition de `vectispire migrate` sur une **copie d'une vraie base Java** de production : durée,
      volumes, contrôle des empreintes, et procédure de retour arrière écrite et essayée.
- [ ] Les vérifications jamais faites : l'agent dans un vrai pod et le chart complet, les clones SSH et HTTPS
      contre une vraie forge, l'agent Rust contre un plan de contrôle Java démarré.

**Exploitation**
- [x] Des métriques (12/12/2026) : `GET /actuator/prometheus` (`server::metrics`), lu par le seul jeton
      `VECTISPIRE_METRICS_SCRAPE_TOKEN[_FILE]` (noms de Java et montage du chart), jamais délesté ; requêtes par
      gabarit de route, méthode et statut, histogramme des latences, requêtes en vol, pool SQL, `vectispire_scans_queued`
      / `_running`, agents connus / activés / en ligne — absents, jamais zéro, si la base ne répond pas en 2 s.
      Pourquoi un jeton et pas un port séparé : `ARCHITECTURE.md`, « Metrics ».
- [x] Des sondes séparées vivant / prêt pour Kubernetes (12/12/2026) : `/actuator/health/liveness` (une tâche
      bloquée seulement) et `/readiness` (la base, une tâche en échec ou bloquée), jamais délestées.
- [x] Sauvegarde et restauration : procédure documentée et exercice en CI (restaurer, démarrer, relire),
      y compris la clé de chiffrement — sans elle une sauvegarde est illisible (12/12/2026).
      `docs/{en,fr}/BACKUP_AND_RESTORE_RUST*` (quoi sauvegarder, quoi garder séparé, la restauration, Vault, ce que
      donne une restauration sans la bonne clé) ; `scripts/restore-drill.sh` sur MySQL et PostgreSQL, job `restore`
      de `rust.yml` : données par l'API sous deux clés, dump, base neuve, relecture champ par champ, chaîne et miroir
      vérifiés, connexion TOTP ; puis mauvaise clé (dit, rien d'effacé, aucun administrateur ne peut se connecter),
      sans clé précédente, sans clé (refusé).
- [x] Rotation de la clé de chiffrement et du jeton Vault : procédure écrite et testée —
      `vectispire reseal-secrets [--check]` (idempotent, reprenable, audité, codes de sortie), la tâche
      `vault-token` (fichier relu, `renew-self` à mi-vie, jeton refusé ⇒ santé `DOWN`),
      `docs/{en,fr}/KEY_ROTATION_RUST*`. Testé sur base : `tests/key_rotation.rs` couvre les 14 dépôts du recensement.
- [x] Un runbook d'exploitation (fr, en) : démarrage, pannes connues (Vault, ClamAV, base), 503 et délestage.
      `docs/en/RUNBOOK_RUST.md`, `docs/fr/RUNBOOK_RUST.fr.md` — et les écarts doc/code qu'il relève (sondes du chart,
      pas de compose Rust).

**Qualité perçue**
- [x] Un test de charge : backlog de 100 000 issues (liste, filtres, exports à `MAX_EXPORTED`), 50 agents en
      attente longue, temps de réponse cibles écrits. — harnais `vectispire-rust/load/` (SQL + k6, rejouable,
      hors CI) ; cibles et mesures `docs/{en,fr}/LOAD_TEST_RUST*` ; corrigés : tri du backlog indexé (V7
      `severity_rank`), rescorage EPSS par page, violations du tableau de bord bornées ; restent : total des
      listes filtrées, postures recalculées à chaque accueil.
- [x] Délestage trop tardif et attente d'agent comptée (13/12/2026) : la borne suit le pool (4 requêtes par
      connexion, 64 par défaut au lieu de 1 024), la connexion a sa borne propre (un huitième, au moins 4), l'attente
      longue de l'agent aussi, tenue seulement pendant qu'elle regarde la file : aucun jeton pendant l'attente, un
      regard refusé est sauté (pas de 503), 1 024 attentes au plus ;
      `vectispire_http_requests_shed_total{class}`, `vectispire_agent_polls_waiting`,
      `vectispire_agent_poll_checks_skipped_total`. — `pipeline::admission_of`, `pipeline::Hold` ; tests unitaires,
      `tests/http.rs` (saturation : 503 `Retry-After`, connexion et sonde servies, agents en attente non comptés,
      retour à la normale) ; mesures avant/après `docs/{en,fr}/LOAD_TEST_RUST*` §3.4.
- [x] Accessibilité au-delà des contrastes : navigation au clavier et lecteur d'écran vérifiés (axe-core
      dans le job navigateur), objectif WCAG 2.1 AA. — `scripts/test-browser.sh` dans le job `browser` : axe-core
      (WCAG 2.0/2.1 A et AA) sur quinze écrans, la seconde étape de connexion et un dialogue, clair et sombre,
      exceptions motivées dans `e2e/axe-exceptions.txt` (vide) ; parcours clavier (ordre, lien d'évitement,
      changement d'écran titré, focalisé et annoncé, dialogue, menu du téléphone). Corrigés : `lang`, titres,
      annonce et focus au changement d'écran, noms accessibles (2.5.3), libellés des secrets, focus du second
      facteur, Échap et `inert` du menu. `docs/{en,fr}/ACCESSIBILITY_RUST*`. **Reste** : le passage au lecteur
      d'écran par une personne (VoiceOver, NVDA), axe sur les ~30 autres écrans, zoom à 400 %.
- [x] Données personnelles : ce que l'outil garde sur les personnes (noms, adresses, journal d'audit), combien
      de temps, et comment l'effacer ou l'anonymiser à la suppression d'un compte (RGPD). — registre
      `docs/{en,fr}/PERSONAL_DATA*` ; effacement en transaction à la suppression (journal pseudonymisé, chaîne
      vérifiable par `erased_by`, V6) ; demandes de compte décidées purgées ; ARCHITECTURE « Personal data ».

**Restes connus** (tableau de bord) : AppRole et espaces de noms Vault ; le profil `with-agent` du compose en
`http://` ; ~170 champs `String` à typer ; `unreachable_pub` activé sur `kernel`, `crypto`, `server` et `ui` (reste sur les autres crates).

## Sans objet pour Rust

Montées de version Java/npm/images, corrections de CI Gradle et Maven Central, exceptions Grype, notes de
version rc.3/rc.4, stubs Playwright.
