# Ce que `develop` a ajouté depuis rc.2 — à porter en Rust

Relevé le 11/12/2026 : `origin/develop` (`8ad8ab975`) contre le point de départ de `rust-2` (`c99a3ccb5`,
rc.2 du 12/11/2026). 53 commits, dont 12 fonctionnalités ou corrections visibles ; le reste est CI, dépendances
et notes de version Java, sans objet ici.

**La règle qui ordonne tout** : une installation Java 1.0 finale est migrée vers Rust, ses données converties,
jamais perdues (décision du 06/12/2026). `develop` porte le schéma Java à **V106** ; `storage/java-flyway` s'arrête à
**V102**. Une base Java à V103+ n'est donc pas encore lisible par `vectispire migrate`. Chaque lot qui suit
apporte la table Rust **et** sa conversion dans `java_import`.

## Lot A — le schéma Java jusqu'à V106 (préalable)

- [ ] `java-flyway` : V103–V106 copiés (common / mysql / postgresql), `CHECKSUMS` régénéré, `java_schema`
      jusqu'à V106 ; le template Java des tests suit.
- [ ] `java_import` : refuser explicitement une base au-delà de la dernière version convertie, tant que les
      lots B–F ne sont pas faits (jamais une conversion qui laisse tomber une colonne en silence).
- [ ] Test : une base Java à V106 est soit convertie entière, soit refusée en nommant la version.

## Lot B — identité du build et petites corrections d'écran

- [ ] `GET /api/v1/build` (`e6d42fb30`, `bc0a7e3a7`) : version et commit de construction (`GITHUB_SHA` en CI,
      sinon `git`), anonyme ou non comme Java ; pied de page sur chaque écran, au contraste du jeton atténué
      (`098d82db9`).
- [ ] Le nom de l'instance affiché avec sa propre casse dans l'en-tête (`ada2a6d3b`).
- [ ] Les listes déroulantes des dialogues (projets autorisés d'un utilisateur) sélectionnables
      (`5b085ff99`) : vérifier l'équivalent Dioxus.
- [ ] Une réponse automatique de checklist échue ne se lit plus comme déclarée (`f7e9b9dc4`) : vérifier
      `pages/project_checklist.rs`.

## Lot C — forges : branches et planification de l'import

- [ ] V103/V104 (`6fcd8a114`, `498cd83a0`) : la découverte lit `main`/`master`/`develop`
      (`tracked_branches`, `branches_asked`, `branches_read_activity_at`) ; l'import fait **une cible par branche**
      (la clé unique de `t_forge_import_link` levée) ; l'écran de sélection montre et filtre les branches.
- [ ] L'import donne aux nouvelles cibles un rythme quotidien / hebdomadaire / mensuel (`8f97819e5`) :
      `schedule` dans la requête, `scheduleIntervalMinutes` dans l'aperçu, et chaque cible a son propre instant
      de référence (premier scan, sinon un créneau réparti sur l'intervalle).
- [ ] Conversion Java des trois colonnes et des liens par branche ; docs fr/en (`docs-site/…/forges`).

## Lot D — checklists

- [ ] Filtrer les lignes d'une checklist par profil interrogé (`cb3bfdea6`) : `profiles` sur chaque ligne (le
      découpage des rappels, `ContactProfiles`), `mine` sur chaque contact, et à l'écran « Demandé à », « Mes
      lignes », « Seulement à remplir ».
- [ ] OWASP ASVS 5.0.0 en trois classeurs de checklist générés (`3f2fe4639`, `db3f47341`, ADR 0051 §1) :
      vérifier que l'import Rust des classeurs les accepte tels quels, et les joindre à la release Rust.
- [ ] Le reste de l'ADR 0051 (suggestions d'un modèle qu'une personne accepte, progression et paquet de
      preuves par révision) est **accepté mais pas encore codé en Java** : à suivre, rien à porter aujourd'hui.

## Lot E — le SBOM le plus récent depuis la carte d'un dépôt

- [ ] Bouton SBOM sur la carte (`1c0e6eddd`) : le scan terminé le plus récent qui a un SBOM (la règle du CLI),
      le dialogue nomme ce scan et prévient quand il est plus ancien que le dernier ; Syft et CycloneDX+VEX.
      Les routes existent déjà en Rust ; c'est l'écran. Une route `…/sbom/latest` côté serveur serait plus simple
      que cinq lectures successives : à décider (différence avec Java à consigner).

## Lot F — le paquet de preuves signé d'un scan (gros)

- [ ] V105 (`20078b66b`) : `t_scan_evidence` (outil, image et son digest, version, début/fin, code de sortie,
      détails, sortie brute ou raison de son absence) ; `t_scan.scanned_commit`, `scanned_image_digest`,
      `evidence_reported`.
- [ ] L'agent rapporte comment chaque scanner a tourné et sa sortie brute ; **contrat agent** : l'agent Rust est
      le nôtre (2.0.0), mais la forme du rapport reste à fixer avec `previous-agent` en tête.
- [ ] `GET /api/v1/scans/{id}/provenance` et `GET /api/v1/scans/{id}/evidence` (zip signé) ; visibilité 404.
- [ ] Taille des sorties brutes bornée ; conversion Java des preuves existantes ; docs fr/en ; ASVS.

## Lot G — règles de triage permanentes (ADR 0050, gros)

- [ ] V106 (`d0d24f642`) : `t_triage_rule` (portée dépôt **ou** projet, type, identifiant, glob de chemin, outil,
      statut et justification, échéance) ; `t_issue.triage_rule_id`, `t_issue_triage_event.rule_id`.
- [ ] Une règle active décide des **nouvelles** issues qu'elle couvre ; quatre yeux pour l'activer (proposer,
      approuver, refuser, retirer) ; `/api/v1/triage-rules` (liste, détail, correspondances, POST, approve,
      refuse, retire).
- [ ] Les sept opérations d'audit (`b11722da3`) et leur catalogue SIEM (`c57e15c68`) — l'audit est une donnée :
      mêmes noms que Java.
- [ ] Écrans : proposer, approuver, terminer (`62eb1481f`) ; la règle nommée sur l'issue, son historique et le
      registre des exceptions (`c9de2d3be`).
- [ ] Conversion Java ; docs fr/en (issues, quatre yeux, référence REST, SIEM) ; ASVS.

## Lot H — les issues : l'outil, un détail complet, des exports complets (demande du 11/12/2026, pas dans `develop`)

Ce qui existe : chaque issue porte déjà `tool`, `toolName` et `toolVersion` (`issue_view::IssueView`), mais
**aucun écran ne les montre**. Le détail affiche la description en texte brut, le correctif et l'emplacement. Le
conseiller déterministe (`advisor::Advice`, `GET /api/v1/ai-advisor/explain/issue/{id}`) existe mais n'est pas
appelé par l'écran des issues. Le CSV (`issues.csv`, 25 colonnes) n'a ni l'outil, ni la description, ni le
commentaire de triage, ni la remédiation. Le PDF (`posture.pdf`) est un tableau à 4 colonnes (sévérité,
identifiant, composant, correctif).

- [ ] **Liste** : une colonne « Outil » (`toolName`, sinon `tool`, sinon la source) et un filtre par outil ;
      le filtre côté serveur (`tool` dans les paramètres du backlog), appliqué avant la pagination.
- [ ] **Détail** : un bloc « Détecté par » (outil, version, source, scan qui l'a vu en premier et en
      dernier, avec leurs liens).
- [ ] **Détail plus complet** :
  - [ ] la remédiation : le conseil déterministe du conseiller (composant, version corrigée, commande de mise
        à jour quand l'écosystème est sûr, KEV, EPSS), et celui du modèle quand la revue par modèle est active ;
  - [ ] toutes les données de l'issue lisibles d'un coup : CVSS et son vecteur, EPSS, KEV, catégorie OWASP,
        atteignabilité, fichier et ligne, purl, dépendance directe ou non. Un bloc JSON mis en forme, repliable
        et copiable, pour qui veut tout ;
  - [ ] la sortie brute du scanner pour cette issue : **n'est stockée nulle part aujourd'hui**. Elle viendra
        avec le lot F (sortie brute par exécution de scanner) ; extraire l'enregistrement d'une issue de cette
        sortie est à concevoir ensuite.
- [ ] **Exports complets d'un dépôt**, CSV et PDF : outil, description, remédiation (le conseil
      déterministe, jamais un appel au modèle pendant un export), triage complet (statut, justification,
      commentaire, auteur, date, échéance et historique résumé), emplacement.
  - [ ] **PDF multi-blocs** : une page de synthèse, puis un bloc par issue (en-tête sévérité et identifiant,
        puis outil, emplacement, description, remédiation, triage), groupé par sévérité, avec sauts de page
        propres. Le texte venu des scanners est rendu comme texte, jamais interprété.
  - [ ] CSV : les mêmes champs, protégé contre l'injection de formules comme aujourd'hui
        (`exports::csv`), UTF-8.
- [ ] Tests : vues et filtres (HTTP, visibilité 404), rendu SSR du détail, PDF et CSV sur des issues réelles en
      base ; textes fr et en ; docs fr et en ; ASVS (sortie encodée, injection CSV).

## À décider

- [ ] **Exports complets : nouvelles routes ou routes actuelles enrichies ?** `issues.csv` et `posture.pdf` sont
      des contrats CI (`contracts/external-routes.txt`, mots de Java). Recommandé : les garder tels quels et
      ajouter `…/issues-full.csv` et `…/report.pdf`, proposés depuis l'écran. Autre choix : ajouter les colonnes en fin
      de `issues.csv` (additif, mais un outil CI qui lit les colonnes par position peut casser) et remplacer
      le PDF.

- [ ] **Catalogue de règles sans les règles « audit » et de faible confiance** (`e1df7550e`) : Java filtre à
      l'import du catalogue amont (opengrep-rules) ; Rust ne clone pas ce catalogue (503, voir ARCHITECTURE.md). Appliquer
      le même filtre aux jeux de règles **téléversés** (par défaut, avec une option pour tout garder), ou ne rien
      faire ?

## Sans objet pour Rust

Montées de version Java/npm/images, corrections de CI Gradle et Maven Central, exceptions Grype, notes de
version rc.3/rc.4, stubs Playwright.
