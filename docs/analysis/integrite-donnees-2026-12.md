# Intégrité des données — revue de décembre 2026

Revue en lecture seule des trois endroits de `vectispire-rust/` où une erreur perd des données sans
rien signaler : la conversion `vectispire migrate` d'une base Java 1.0 (V106), l'empreinte des issues
(`Issue::fingerprint`), et la parité des migrations natives `V1`–`V15` entre MySQL et PostgreSQL.

- **Branche revue** : `rust-2` à `a94c2bf1f`. Java de référence : `d0d24f642` (dernier commit portant
  `vectispire-java/`, celui dont `java-flyway/` a été copié).
- **Aucun code modifié.** Chaque risque porte un correctif *proposé* ; rien n'est implémenté sans accord.
- Chemins relatifs à `vectispire-rust/` sauf mention contraire.

## Résumé

| Id | Gravité | Zone | Ce qui serait perdu ou altéré, en une ligne |
|---|---|---|---|
| E-1 | élevée, **tenu depuis** | empreinte | Quatre images de scanner re-épinglées le 17/12 sans test de ce qu'elles émettent. Mesuré : aucun écart sur un dépôt et une image témoins ; un test le tient désormais |
| E-4 | moyenne, **signalé** | empreinte | Le purl d'un paquet d'image porte l'architecture de l'agent : deux agents d'architectures différentes donnent deux empreintes (voir E-1, « relevé en passant ») |
| M-1 | moyenne, **corrigé** | migrate | Liens profil → compte des checklists rattachés au mauvais modèle : en base, mais plus lus |
| M-2 | moyenne, **corrigé** | migrate | Toutes les dates décalées si le conteneur Java n'était pas en UTC ; la conversion réussit |
| M-3 | moyenne à faible, **corrigé** | migrate | Dernière modification faite côté Java pendant la copie |
| M-4 | moyenne (croisée), **annoncé, décidé** | migrate | MySQL → PostgreSQL : connexion et rattachements par nom sensibles à la casse |
| S-1 | moyenne, **corrigé** | schéma | Mode strict MySQL non imposé (Java l'imposait) : troncature silencieuse, secrets scellés illisibles |
| S-2 | moyenne, **corrigé** (seize colonnes sur 21) | schéma | 21 colonnes `text` à 64 Kio sur MySQL, illimitées sur PostgreSQL ; cinq sans borne vérifiée |
| S-3 | moyenne à faible, **corrigé** | schéma | Cinq tables Rust héritent du jeu de caractères de la base MySQL |
| S-4 | moyenne à faible, **corrigé** | schéma | Unicité et égalité insensibles à la casse et aux accents sur MySQL seulement |
| E-2 | moyenne, **tenu** | empreinte | Dix entrées de l'empreinte identiques à Java aujourd'hui mais tenues par aucune valeur produite par Java |
| M-5 | moyenne, **corrigé** | migrate | Le contrôle des valeurs scellées peut être sauté sans le dire |
| M-6 | faible, **corrigé** | migrate | Politique de barrière active choisie en silence ; doublon de version bloquant après la copie |
| M-7 | faible, **couvert** | migrate | Transformations voulues (V5, V8, V9, V12, V13) jamais jouées sur un jeu Java |
| S-5 | faible, **corrigé** | schéma | Cinq horodatages à la seconde sur MySQL, `on update` sur un seul moteur |
| S-6 | faible, **fait** | schéma | Aucun test ne compare les deux moteurs après `V2`–`V15` |
| E-3 | faible, **corrigé** | empreinte | Deux cas limites non ASCII (chiffres de version, échappement `%` SARIF) |

Gravité : **élevée** = perte silencieuse probable sur une installation réelle ; **moyenne** = perte
silencieuse sous une condition plausible ; **faible** = condition rare, ou échec bruyant plutôt que
perte.

**Ce qui tient, vérifié à la lecture** — pour que la liste ci-dessous ne soit pas lue comme un
jugement d'ensemble : la conversion refuse avant d'écrire (historique Flyway lu strictement, cible
vide), marque la cible « inachevée » jusqu'au dernier contrôle, refuse un type de colonne inconnu au
lieu de le deviner (`java_import.rs:53-78`), refuse une table sans clé primaire, compare les
catalogues, relit chaque table jusqu'à son condensé, recompte la source, replace les compteurs
d'identité (y compris la séquence `t_issue_ticket_id_seq`, qui est bien `owned by`,
`schema/postgresql/V1__baseline.sql:745`), et rejoue les clés étrangères différées. La formule de
l'empreinte est celle de Java, octet pour octet. Les deux baselines ont les mêmes 84 tables, les
mêmes colonnes, la même nullabilité, les mêmes 40 clés étrangères avec les mêmes règles `on delete`,
les mêmes contraintes `check` et les mêmes colonnes générées (comparaison scriptée, § 3).

## Ce qui a été exécuté

| Quoi | Résultat |
|---|---|
| `cargo test --locked -p vectispire-kernel -p vectispire-domain-findings -p vectispire-storage -p vectispire-domain` (unitaires et références `golden`, dont l'empreinte et les sommes de contrôle Flyway) | 612 tests réussis, 0 échec |
| `scripts/test-databases.sh mysql --test database --test java_migration` (MySQL 9.4, conteneur propre au script) | `java_migration` 6/6 ; `database` 40/40 |
| Comparaison scriptée des deux baselines `V1` (hors dépôt) | résultats au § 3 |

**Non exécuté** : MySQL 8.4, PostgreSQL 17 et 19, la conversion croisée (`cross`), le reste de la
campagne MySQL (les suites du serveur hors `java_migration`), et tout scan réel — une démo k3d
occupait la machine, et la consigne était un moteur à la fois. Les constats S-1 à S-5 et E-1 sont
donc établis **à la lecture**, pas par un test rouge. Seul le test d'E-1 a été écrit, puis exécuté
(voir E-1).

---

## 1. `vectispire migrate` — « converti, jamais perdu »

Le modèle : la cible reçoit le schéma Java à la version de la source (la baseline à V106), les
lignes sont copiées table par table et condensées, puis les migrations Rust `V2`–`V15` s'appliquent
**sur les lignes copiées**. Le condensé prouve que *ce qui a été écrit se relit* ; il ne dit rien de
ce que les migrations Rust font ensuite aux lignes, ni de ce que la source contenait vraiment si la
lecture elle-même interprète mal une valeur. Les risques sont là.

### M-1 — Les contacts de checklist rattachés au mauvais modèle (moyenne → **corrigé**)

- **Où** : `crates/vectispire-storage/schema/mysql/V14__gate_policy_and_checklist_contacts.sql:20-27`,
  `schema/postgresql/V14__…sql:18-24` ; lecteur `crates/vectispire-storage/src/delivery/checklists/contacts.rs:13-16`.
- **Mécanisme** : V14 ajoute `t_checklist_contact.template_id` et le remplit avec
  `max(template_id)` des checklists du projet. Java, lui, rattachait les contacts à la checklist de
  **révision la plus haute** du projet (`ChecklistContactService.contacts`,
  `findFirstByProjectIdOrderByRevisionDesc`, à `d0d24f642`). Le plus grand identifiant de modèle
  n'est pas le modèle de la dernière révision dès qu'un projet est passé d'un modèle à un autre
  d'identifiant plus petit. Par ailleurs un contact dont le projet n'a plus aucune checklist garde
  `template_id` nul, et la clé unique `(project_id, template_id, profile)` ne le contraint plus.
- **Donnée perdue** : les liens profil → compte du projet. Ils restent en base mais ne sont plus
  lus : `contacts()` filtre `template_id = ?`, une ligne rattachée à un autre modèle (ou nulle)
  n'apparaît sur aucun écran, et les rappels aux contacts ne partent plus. Aucune erreur.
- **Test proposé** : dans `server/tests/switch/mod.rs`, ajouter au jeu Java un projet avec deux
  révisions de checklist — la première sur un modèle d'id plus grand que la seconde — et un contact ;
  après conversion, `GET` des contacts de la checklist courante doit rendre le lien. Un second cas :
  un contact sans checklist doit être soit conservé visible, soit signalé dans le journal de
  conversion.
- **Corrigé (avec accord, 17/12)** : `java_import::carry_checklist_contacts`
  (`crates/vectispire-storage/src/migration/java_import.rs`), appelé par la conversion juste après
  les migrations Rust (`crates/vectispire-server/src/cli/migration.rs`). Chaque contact prend le
  modèle de la dernière révision de son projet — la règle de Java. **Dans la conversion seulement,
  pas dans une migration** : `V14` reste tel quel (aucune somme de contrôle ne bouge, aucune base de
  développement n'est refusée), et sur une base Rust native le modèle d'un contact est ce qu'une
  personne a choisi, qu'une migration n'a pas à réécrire. Un contact dont le projet n'a aucune
  checklist est conservé et nommé dans le journal. Le jeu Java de `server/tests/switch/mod.rs` porte
  désormais un projet passé d'un modèle à un autre d'identifiant plus petit, et un contact sans
  checklist ; guides `SWITCH_TO_RUST` (en, fr) et `ARCHITECTURE.md` mis à jour.

### M-2 — Les dates lues comme UTC sans que rien ne le vérifie (moyenne → **corrigé**)

- **Où** : `crates/vectispire-storage/src/lib.rs:427-447` (session `+00:00`, « the Java side writes
  UTC ») ; `crates/vectispire-server/src/cli/migration.rs:449-473` (chaîne d'audit).
- **Mécanisme** : `datetime(6)` ne porte pas de fuseau. Java n'a jamais fixé
  `hibernate.jdbc.time_zone` ; ses dates sont en UTC parce que l'image ne définit pas `TZ`
  (`docs/architecture/en/decisions/0038-deploying-on-kubernetes.md:155` : « the chart must not set
  `TZ` ») — une convention de déploiement, pas une garantie. Une installation Compose dont le
  conteneur Java avait `TZ=Europe/…` a écrit des heures locales. La conversion les copie telles
  quelles et Rust les lit en UTC : chaque instant est décalé d'une ou deux heures, et sur une cible
  PostgreSQL le décalage est gravé dans un `timestamptz`.
- **Donnée altérée** : toutes les dates — premières et dernières observations, échéances de triage
  et de revue, dates d'acceptation, journal d'audit. Le seul symptôme est une ligne de journal :
  la chaîne d'audit, dont le hachage couvre l'horodatage, se lit « broken on the source already, and
  carried as it was » (`migration.rs:469-471`) — la source et la cible étant lues de la même façon,
  les deux verdicts sont égaux et la conversion **réussit**.
- **Test proposé** : un test de conversion dont la base Java est remplie avec des instants écrits
  dans un fuseau non UTC (les `datetime(6)` décalés, la chaîne calculée sur les vrais instants) ;
  attendu : refus nommant le fuseau, pas un succès.
- **Corrigé (avec accord, 17/12)** : `migration::source_chain`
  (`crates/vectispire-server/src/cli/migration.rs`), parmi les refus, avant toute écriture.
  (a) Une chaîne d'audit rompue sur la source est un **refus** (code 2), levé par
  `--accept-broken-audit-chain`. (b) Quand des entrées vérifient une fois déplacées d'un décalage
  entier (chaque quart d'heure de UTC−12:00 à UTC+14:00, les deux décalages d'un fuseau à heure d'été
  compris), le refus nomme le décalage et **aucune option ne le lève**. (c) Les guides
  `SWITCH_TO_RUST` (en, fr) disent quoi vérifier avant la bascule. Tests :
  `dates_written_in_local_time_are_refused_and_nothing_written` et
  `a_broken_audit_chain_is_refused_until_accepted` (`server/tests/java_migration.rs`), plus un test
  unitaire de la sonde ; sans le contrôle, les deux premiers échouent.
- **Ce qui reste** : (1) une base écrite en heure locale est refusée, **pas convertie** — décaler
  ses dates à la conversion (avec les heures ambiguës du passage à l'heure d'hiver) est un chantier à
  part, à n'ouvrir que si une telle installation existe ; (2) une source sans aucune entrée chaînée,
  ou d'une version Java dont la table d'audit ne se lit pas, n'offre aucun témoin : la conversion le
  dit dans son journal et lit les dates en UTC.

### M-3 — Une modification pendant la copie n'est pas vue (moyenne à faible → **corrigé**)

- **Où** : `crates/vectispire-server/src/cli/migration.rs:258` (deux connexions, aucune transaction),
  `:386-405` (contrôle) ; `crates/vectispire-storage/src/migration/java_import.rs:869-904`.
- **Mécanisme** : chaque page est une requête autonome ; la source n'est lue ni sous un instantané
  ni deux fois. Le contrôle final compare le **nombre** de lignes de la source et relit la **cible**
  jusqu'au condensé de ce qui a été écrit. Une ligne ajoutée ou supprimée pendant la copie est vue ;
  une ligne **modifiée** après sa lecture ne l'est pas, pas plus qu'une suppression compensée par un
  ajout.
- **Donnée perdue** : la dernière modification — un triage posé, un mot de passe changé, un rôle
  retiré — faite sur un plan de contrôle Java resté démarré (ou un second réplica oublié) pendant la
  conversion. La cible est cohérente table par table mais pas entre tables.
- **Test proposé** : `storage/tests/database.rs` — copier une table pendant qu'une tâche modifie une
  ligne déjà lue ; attendu : échec de la vérification.
- **Corrigé (avec accord, 17/12)** : `java_import::source_digest` relit la source après la copie de
  toutes les tables et la condense comme la copie l'a fait ; la conversion exige l'égalité avec le
  condensé écrit (`migration.rs`, étape 4) et échoue sinon (code 1, cible marquée inachevée). Tests :
  `storage/tests/database.rs` (ligne modifiée, suppression compensée par un ajout) et
  `a_source_changed_while_it_is_copied_fails_the_conversion` (un écrivain concurrent pendant toute
  la conversion). **Coût accepté** : la source est lue deux fois, la durée de la copie double à peu
  près. **Limite** : une modification faite puis annulée entre les deux lectures, ou faite après la
  seconde, n'est pas vue — la lecture sous un instantané unique reste l'autre voie, non retenue ici.

### M-4 — Passage MySQL → PostgreSQL : l'égalité devient exacte (moyenne, conversion croisée seulement → **annoncé ; décidé le 18/12 : la règle reste**)

- **Où** : `crates/vectispire-storage/src/platform/sign_on.rs:180`, `platform/users.rs:93`,
  `platform/accounts.rs:159` (`username = ?`) ; `assessment/triage.rs:394` (jointure par nom).
- **Mécanisme** : toutes les colonnes texte MySQL sont en `utf8mb4_0900_ai_ci` (insensible à la
  casse **et** aux accents) ; PostgreSQL compare exactement. Java avait le même code
  (`findByUsername`), donc rien ne change à moteur constant. Mais Java 1.0 ne promet que MySQL : une
  installation qui choisit PostgreSQL à la bascule change de sémantique sur des données inchangées.
- **Donnée perdue** : pas des lignes, des **accès et des rattachements**. Le compte `alice` qui se
  connectait en tapant `Alice` est refusé (« chaque compte garde son accès ») ; toute valeur
  enregistrée par nom avec une autre casse que `t_user.username` (`triaged_by`, auteurs
  d'historique, `requested_by`) ne se joint plus à son compte — l'indépendance des approbateurs et
  les filtres « mes décisions » la manquent.
- **Test proposé** : dans `server/tests/java_migration_cross.rs`, un compte `Alice` et un triage
  signé `alice` côté MySQL ; après conversion vers PostgreSQL, la connexion sous les deux casses et
  la lecture du triage doivent donner le même résultat qu'avant.
- **Fait (avec accord, 17/12) — la variante « à défaut »** : la règle n'est pas rouverte. Le code
  l'a déjà tranchée (`users::find_by_username` : la connexion compare « comme la colonne », et plier
  la casse sur PostgreSQL ferait correspondre deux comptes à un nom). `java_import::review_case` lit
  donc la source MySQL avant la copie, et la conversion vers PostgreSQL **nomme** dans son journal
  les comptes dont le nom contient une majuscule et chaque nom enregistré (colonnes `…_by`,
  `author`, `actor`, `owner`, `user_id`) qui ne correspondait à son compte que par la collation.
  Rien n'est réécrit. Test : `what_postgresql_compares_differently_is_named`
  (`server/tests/java_migration_cross.rs`) ; guides `SWITCH_TO_RUST` (en, fr) mis à jour.
- **Ce qui reste ouvert** : l'accès n'est pas *conservé*, il est *annoncé*. Le conserver demande une
  décision de produit — identifiant plié en minuscules à l'entrée et index unique `lower(username)`
  sur PostgreSQL — qui change la sémantique de toute installation PostgreSQL, pas seulement de
  celles qui basculent. La liste des colonnes relues est une heuristique sur les noms de colonnes.

- **Décidé (18/12/2026)** : on en reste là. PostgreSQL garde sa comparaison exacte, le nom de
  connexion n'est pas plié, aucun index `lower(username)` n'est ajouté ; la conversion annonce, et
  les comptes qu'elle nomme se traitent à la main. Raisons : Java 1.0 ne promet que MySQL et aucune
  installation ne prévoit de passer à PostgreSQL ; plier la casse changerait toute installation
  PostgreSQL, ferait échouer la migration là où deux comptes ne diffèrent que par la casse, et ne
  réglerait pas les accents. À rouvrir le jour où une bascule vers PostgreSQL est réellement
  prévue, avec la liste que le journal de conversion donne.

### M-5 — Le recensement des valeurs scellées ne comparait rien (faible → moyenne, **corrigé**)

- **Où** : `crates/vectispire-server/src/cli/migration.rs:477-484`.
- **Mécanisme** : `let theirs = census(source, …).await; if let Ok(theirs) = theirs && theirs != ours`.
  Si le recensement de la source échoue, la comparaison est sautée **sans ligne de journal**. Et
  sans `ENCRYPTION_KEY`, les deux recensements comptent tout « illisible » : égaux, donc acceptés,
  avec une simple remarque.
- **Donnée perdue** : aucune directement — mais c'est le contrôle qui prouve que les jetons Git, clés
  SSH, facteurs MFA et réglages scellés s'ouvrent après la bascule, et il peut passer à vide.
- **Test proposé** : conversion avec une source dont le recensement échoue → le journal doit le
  dire ; conversion sans clé alors que la source contient des valeurs scellées → refus, ou
  avertissement explicite repris dans le résumé final.
- **Constat aggravé à la correction (17/12)** : ce n'était pas un cas rare. Le recensement lit deux
  tables créées par `V13` (extraits ASVS, échanges de suggestions) qu'aucune base Java ne possède :
  depuis `V13`, le recensement de la source échouait **à chaque conversion** et la comparaison
  n'avait plus lieu, sans une ligne. La gravité réelle était moyenne, pas faible.
- **Corrigé (avec accord, 17/12)** : `migration::source_sealed`
  (`crates/vectispire-server/src/cli/migration.rs`) compte la source **avant toute écriture** avec
  `encryption_census::java_census` (les magasins que Java avait). Une source à V106 qui ne se compte
  pas arrête la conversion ; une source plus ancienne le dit dans le journal, deux fois (« NOT
  compared »). Des valeurs qu'aucune clé configurée n'ouvre — pas de clé, ou pas la bonne — sont un
  refus (code 2) nommant les magasins, levé par `--accept-unreadable-sealed-values`. Un écart
  source/cible nomme désormais les magasins et leurs comptes. Tests :
  `sealed_values_no_key_opens_are_refused_until_accepted`, et le test de conversion principal exige
  qu'aucune ligne ne dise « NOT compared ».

- **À la fusion de `rust-2` (18/12)** : `rust-2` a lié chaque jeton HTTPS à son hôte (décision 0022) ;
  un jeton scellé par Java, pour sa ligne seule, est depuis compté avec ce qu'aucune clé n'ouvre.
  Combiné à cette correction, cela donnait deux défauts qu'aucun test ne voyait, le jeu de données
  Java n'ayant pas de jeton :
  - le refus « valeurs scellées qu'aucune clé n'ouvre » aurait arrêté la conversion de **toute**
    base Java qui clone en HTTPS. `source_sealed` retire maintenant du compte les jetons qui
    s'ouvrent pour la place que Java leur donnait (`java_unbound_git_tokens`) ;
  - la comparaison source/cible de ces jetons lisait la source par l'énumération de Rust, qui échoue
    sur une base Java, et l'échec était avalé (`if let Ok`) : elle ne s'exécutait jamais — le même
    défaut que M-5. Elle passe par `java_values` et son échec arrête la conversion.
  Le jeu de données Java porte désormais un jeton scellé à la manière de Java
  (`server/tests/switch/mod.rs`) ; la suite de conversion échoue si le premier correctif est retiré.
  Le second n'a pas de test rouge propre : source et cible comptent le même nombre.

### M-6 — `V14` sur les politiques de barrière : un choix muet et un arrêt après la copie (faible → **corrigé**)

- **Où** : `schema/mysql/V14__…sql:3-18`, `schema/postgresql/V14__…sql:3-15`.
- **Mécanisme** : (a) quand une portée a plusieurs politiques actives, toutes sauf celle de plus
  grand `id` sont désactivées, sans trace ; (b) la clé unique `(target_kind, target_id, version)`
  échoue si la base Java contient deux versions de même numéro — après la copie, cible laissée
  inachevée, et sur MySQL le DDL déjà passé n'est pas annulé.
- **Donnée altérée** : (a) la politique en vigueur sur une cible peut changer à la bascule — cohérent
  avec la lecture Rust actuelle (`findings/gate.rs:87`, la dernière par `id` l'emporte), mais non
  comparé à ce que Java appliquait ; (b) rien de perdu, bascule bloquée.
- **Test proposé** : jeu Java avec deux politiques actives et deux versions homonymes sur une même
  portée ; attendu : la conversion nomme chaque politique désactivée, et refuse *avant d'écrire* les
  doublons de version.
- **Vérifié à la correction** : Java ne portait aucune clé unique sur ces politiques, et lisait les
  politiques actives dans une table de hachage où la dernière lue l'emporte
  (`ActiveGatePolicies.byScope`) — de fait celle de plus grand `id`. Le choix de `V14` est donc celui
  que Java appliquait ; il manquait seulement de le dire.
- **Corrigé (avec accord, 17/12)** : `java_import::review_gate_policies` lit la source avant toute
  écriture ; `migration::source_gate_policies` refuse (code 2) deux politiques de même version dans
  une portée, en les nommant, et nomme dans le journal chaque politique active que la conversion
  désactive. Test : `javas_gate_policies_are_named_or_refused_before_anything_is_written`. Guides
  `SWITCH_TO_RUST` (en, fr) et `ARCHITECTURE.md` mis à jour.

### M-7 — Transformations délibérées, mais qu'aucun test ne joue sur des données Java (faible → **couvert**)

Ces changements sont voulus et commentés ; ils sont listés parce que la promesse est « rien de
perdu » et que le jeu de données des tests de conversion (`server/tests/switch/mod.rs`) n'en exerce
aucun — pas de contact de checklist, pas de politique de barrière, pas de sévérité mal orthographiée,
pas de réglage `sast_enabled` :

| Migration | Effet sur une ligne Java | Référence |
|---|---|---|
| `V8` | le réglage `sast_enabled` est **supprimé** (Semgrep toujours actif) | `schema/common/V8__semgrep_always_on.sql:11` |
| `V9` | `t_issue.severity` repliée (`lower(trim())`) ; `t_finding.severity` non touchée | `schema/common/V9__issue_severity_spelling.sql:15` |
| `V5` | chaque session ouverte reçoit `second_factor = false` : un administrateur se reconnecte | `schema/mysql/V5__…sql:14-16` |
| `V12` | les exceptions en place deviennent `legacy` ; comparaison de `triage_status` exacte sur PostgreSQL | `schema/common/V12__four_eyes_acceptance.sql:24-34` |
| `V13` | `t_checklist.template_id` déduit de la version ; échec (bruyant) si une version manque | `schema/mysql/V13__…sql:18-21` |
| copie | PostgreSQL → MySQL : les microsecondes des cinq colonnes `timestamp` MySQL sont tronquées avant le condensé | `java_import.rs:654-664` |
| copie | `tinyint(1)` lu comme booléen : une valeur autre que 0/1 devient 1 | `java_import.rs:786` |

- **Fait (avec accord, 17/12)** : le jeu Java de `server/tests/switch/mod.rs` porte une ligne par
  migration Rust qui réécrit des données Java, et `assert_rewritten` affirme l'état après
  conversion : `V9` (sévérités `High` et ` critical` repliées, octets comparés, rang `V7` juste),
  `V8` (`sast_enabled` supprimé), `V12` (exception en attente : demandeur repris de `triaged_by`,
  aucun approbateur ; règle activée par Java : `legacy`), `V13` (chaque révision sur le modèle de sa
  version). `V5`, l'exception réglée de `V12` et `V14` l'étaient déjà (ou le sont depuis M-1 et
  M-6). La règle est inscrite dans le skill `rust-implement-module` (§5).
- **Non couvert** : les deux lignes « copie » du tableau (microsecondes tronquées de PostgreSQL vers
  MySQL, `tinyint(1)` hors 0/1) — comportements de la copie, pas des migrations, sans test dédié.

---

## 2. `Issue::fingerprint`

**Formule : identique.** Java `IssueFingerprint.of` (à `d0d24f642`) et
`FindingIdentity::fingerprint` (`crates/vectispire-domain-findings/src/issue.rs:102-113`) calculent
`SHA-256(cible NUL type NUL identifiant NUL (purl non vide, sinon nom) NUL chemin)` ; clé de cible
`repo:<id>` / `container:<id>` (`crates/vectispire-contracts/src/target.rs:98-103`) ; nul et chaîne
vide confondus des deux côtés ; valeurs **entières** hachées avant la coupe aux colonnes
(`domain-findings/src/ingest.rs:380` puis `:501-535`, comme `IssueSyncService.java:174` puis `:202`).
`V9` (sévérité) et `V15` (`cwes`, `asvs_refs`) n'entrent pas dans l'empreinte.

**Entrées : identiques à la lecture, type par type.** Comparaison des deux côtés, du JSON du scanner
jusqu'au hachage :

| Type | Identifiant | Paquet | Chemin | Java | Rust |
|---|---|---|---|---|---|
| vulnerability (grype) | `vulnerability.id` tel quel | purl entier, sinon nom | aucun | `DependencyScanner.java:257-287` | `vectispire-scanning/src/dependencies.rs:245-275` |
| secret (gitleaks) | `RuleID` | aucun | `File` moins `/repo/source` | `SecretsScanner.java:237-241` | `secrets.rs:206-212` |
| iac (checkov) | `check_id` | aucun | `file_path` relatif au sous-chemin | `IacScanner.java:115-120` | `iac.rs:113-125` |
| sast / quality (semgrep) | `check_id`, `--no-rewrite-rule-ids` | aucun | `path` relatif au sous-chemin | `SastScanner.java:98,234-241` | `sast.rs:73,351-359` |
| plugin (SARIF) | `ruleId` → `rule.id` → règle indexée | `plugin:<id>` | normalisation SARIF, racine `/repo/source` | `SarifReport.java:206-211`, `SarifPaths.java:58-98` | `domain-findings/src/imports/sarif.rs:212-220`, `sarif_paths.rs:23-75` |
| imported (SARIF) | idem | `import:<source>/<outil en minuscules>` | idem, sans racine | `SarifImportService.java:154-282` | `sarif_import.rs:102-157` |
| license | texte de licence du SBOM, casse gardée | purl / nom du SBOM | aucun | `LicenseService.java:48`, `Sbom.java:62-112` | `licenses.rs:74-93`, `catalogue.rs:64-116` |
| eol | `EOL-<produit>-<cycle>` | purl de l'artefact / libellé | aucun | `EndOfLifeService.java:149-223` | `end_of_life.rs:127-166,269-457` |
| ai_review | aucun producteur d'un côté comme de l'autre | | | | |

Trois ajouts côté Rust (`--ignore-gitleaks-allow`, `--disable-nosem`, lecture de `skipped_checks`
de checkov) créent des constats que Java ne voyait pas ; ils ne changent aucune empreinte existante.

### E-1 — Les images de scanner ont changé, et rien ne testait ce qu'elles émettent (élevée → **mesuré et tenu**, 17/12)

- **Où** : `crates/vectispire-scanning/src/images.rs` ; commit `4d15ba0b7` (17/12/2026).
- **Mécanisme** : syft, grype, checkov et semgrep ont reçu un nouveau condensé (gitleaks seul est
  celui de Java). Or l'identifiant de grype et le **purl entier** — version et qualificatifs
  (`?arch=…&distro=…`) compris — sont hachés tels que l'outil les écrit, pour les types
  vulnerability, license et eol ; `check_id` et `file_path` de checkov, `check_id` et `path` de
  semgrep le sont pour iac et sast. Le code Rust lit ces valeurs exactement comme Java ; c'est
  l'outil qui a changé. Les fixtures (`tests/fixtures/scanners.golden.txt`) sont des sorties
  **statiques des versions Java**, et le test de `images.rs` ne vérifie que la syntaxe du condensé.
- **Donnée qui aurait été perdue** : le triage de chaque issue dont l'outil épelle désormais une
  entrée autrement. Au premier scan après la bascule : anciennes issues « résolues », nouvelles
  créées, tableau de bord plus sain, aucune erreur.
- **Fait (avec accord)** : `the_pinned_scanners_fingerprint_as_java_s_did`
  (`crates/vectispire-scanning/tests/docker.rs`, lancé par `scripts/test-docker.sh scanning`, donc
  par le job `docker` de `rust.yml`). Un dépôt témoin figé (pypi, npm dont un nom à portée
  `@babel/…`, maven, go, gem ; un secret, un `eval` et des défauts de configuration à la racine et
  en sous-répertoire) et une image témoin (alpine 3.18.0, purls à qualificatifs) sont scannés avec
  les images de Java 1.0 final puis avec les images épinglées :
  - les paquets tels que syft les épelle et toutes les empreintes hors vulnérabilités sont comparés
    à `tests/fixtures/fingerprints.java-images.txt`, **écrit depuis les images de Java** ;
  - les vulnérabilités, qui dépendent de la base du jour, sont appariées deux fois contre la même
    base et doivent donner les mêmes empreintes.
- **Résultat mesuré** : **aucun écart** — 27 paquets, 35 empreintes iac/sast/secret et toutes les
  vulnérabilités du jour sont identiques sous les deux jeux d'images. Les nouveaux condensés ne
  détachent aucun triage *sur ces témoins*. Limites : un témoin n'est pas un parc ; les écosystèmes
  absents (nuget, cargo, deb, rpm) ne sont pas couverts ; un scan dure environ quatre minutes de plus
  et tire les quatre images de Java.
- **Relevé en passant** : le purl d'un paquet d'image porte `arch=` de la **machine qui scanne**
  (`pkg:apk/alpine/musl@…?arch=aarch64&distro=…`). La même image scannée par un agent amd64 puis par
  un agent arm64 donne deux empreintes par vulnérabilité : le triage ne suit pas. Java se comportait
  ainsi ; ce n'est pas une régression, mais un parc d'agents mixte (un agent sur Mac, le reste sur
  VM) y est exposé. À décider à part — toute correction change les empreintes stockées.
- **Rectification** : `docs-site/guide/measured-precision.md` cite les condensés de Java parce que
  la mesure du 14/12 a été faite avec eux ; c'est exact, rien à corriger.

### E-2 — Dix entrées égales à Java aujourd'hui, tenues par aucune valeur Java (moyenne → **tenu**)

- **Où** : `crates/vectispire-domain/tests/golden/fingerprints.jsonl` — **deux** cas (une
  vulnérabilité avec purl, un secret à chemin non ASCII), joués par `tests/regression.rs:55-85`.
- **Constat** : la formule est tenue. Ne le sont que par des tests dont l'attendu a été écrit côté
  Rust : le repli sur le nom quand le purl est vide ; les empreintes des huit autres types ; le
  format des clés `plugin:` / `import:` (rognage, minuscules) ; les règles de chemin SARIF
  (décodage `%`, antislash, `file://`, racine, `.`/`..`, blanc → nul) ; la préséance des
  identifiants de règle SARIF ; le sous-chemin gardé dans le chemin gitleaks ; le dédoublonnage des
  secrets (première règle par fichier et ligne) ; `category` → sast ou quality ; la casse de
  l'identifiant de licence ; le format `EOL-…` et le candidat dont le purl l'emporte ; le hachage
  avant la coupe à 255/500 caractères. Aucun test ne va du JSON brut d'un scanner à l'empreinte.
  Les pilotes `parity/*.java` ayant été retirés (`b751b96e3`), ces références ne peuvent plus être
  régénérées — `golden/mod.rs:1-10` et `scanners_regression.rs:6-9` y renvoient encore.
- **Donnée perdue** : aucune aujourd'hui. Mais un remaniement qui change l'une de ces règles
  passerait tous les tests et détacherait le triage du type concerné.
- **Fait (avec accord, 17/12), pour les règles du domaine** : `tests/golden/fingerprint_rules.jsonl`,
  **55 cas calculés par les classes Java 1.0 elles-mêmes** (`IssueFingerprint`, `ToolKeys`,
  `SarifPaths`, extraites de l'historique à `d0d24f642` et compilées avec le JDK 25 — pas une
  relecture de la formule). Le pilote est versionné, avec sa commande
  (`tests/golden/drivers/FingerprintRules.java`) : la référence se régénère. Il reproduit au passage
  la valeur déjà épinglée de `fingerprints.jsonl`. Couvert : repli sur le nom (purl vide, absent,
  blanc), les dix types, les clés `plugin:` / `import:` (rognage, minuscules, non-ASCII), chaque
  étape de la normalisation SARIF dont sept refus, le hachage avant toute coupe. Joué par
  `fingerprint_rules_match_the_jvm` (`tests/regression.rs`), nombre de cas épinglé ; **Rust concorde
  sur les 55**, et une règle modifiée fait échouer le test.
- **Rectification (18/12)** : le constat ci-dessus disait qu'aucun test n'allait du JSON d'un scanner
  à l'empreinte, et que les analyseurs de scanner restaient à tenir. C'était à moitié faux. La
  lecture des sorties de syft, grype, gitleaks, checkov et semgrep par l'agent **était déjà tenue**
  par 68 cas calculés par les classes Java (`vectispire-scanning/tests/fixtures/scanners.golden.txt`,
  joués par `scanners_regression.rs`). Ce qui ne l'était pas est l'étape suivante, côté plan de
  contrôle : ce que l'ingestion fait de ce corps — quel constat, de quel type, sous quel
  identifiant — et la lecture d'un journal SARIF.
- **Fait (18/12), pour l'ingestion et SARIF** : deux références de plus, calculées par **Java 1.0
  lui-même, construit par son propre Gradle** depuis l'historique (`d0d24f642`) — `ScanIngestor.ingest`,
  `LicenseService`, `EndOfLifeService` (les réponses du catalogue fournies au lieu d'être
  demandées), `IssueSyncService.fingerprintOf`, `SarifReport.read`. Seuls la base et le réseau sont
  remplacés. Pilote et script d'initialisation versionnés, avec leur commande
  (`tests/golden/drivers/IngestRules.java`, `ingest-rules.init.gradle`).
  - `ingest_rules.jsonl`, **28 cas** (`ingest_rules_match_the_jvm`) : pour chaque constat, type,
    source, identifiant, sévérité, paquet, version, purl, chemin, ligne, clé d'outil **et
    empreinte**, plus les types et outils déclarés examinés. Douze cas prennent leur corps dans
    `scanners.golden.txt` — le test vérifie que c'est bien le même texte — : de la sortie réelle
    d'un scanner à l'empreinte, les deux étapes sont celles de Java. Les autres tiennent une règle
    chacun : repli sur le nom, un secret par emplacement (première règle), `category` exactement
    `security`, clé d'outil d'un greffon et périmètre, licence sous l'orthographe du SBOM et liste
    séparée par des virgules seulement, `EOL-<produit>-<cycle>` un par cycle, valeurs plus longues
    que leurs colonnes.
  - `sarif_reports.jsonl`, **22 cas** (`sarif_reports_match_the_jvm`) : préséance des identifiants
    de règle (le résultat, puis sa référence, puis la règle d'index), ce qui n'est pas un constat
    (`pass`, suppression acceptée), l'emplacement, la sévérité, l'exécution sans résultats ; les
    refus sont comparés par leur phrase.
  - **Rust concorde sur les 50.** Cinq règles modifiées exprès font échouer les tests : catégorie
    comparée sans la casse, `EOL-` par version, chiffres ASCII seulement, référence de règle avant
    l'identifiant du résultat, licence comparée telle qu'écrite.
  - Au passage, le pipeline Java confirme E-3 de bout en bout : pour `php ٨.٠.٣٠`, Java ouvre
    `EOL-php-8.0`.
- **Ce qui n'est pas fait** : le pilote de `scanners.golden.txt` (`parity/Scanners.java`) n'est pas
  restauré — il reste dans l'historique (parent de `b751b96e3`) avec sa commande, et les deux
  commentaires qui y renvoyaient le disent maintenant. Les imports de couverture, de rapports de
  test et de SBOM de build n'entrent dans aucune empreinte et n'ont pas été regardés.

### E-3 — Deux cas limites non ASCII (faible → **corrigé** pour la version, **tenu par un test** pour SARIF)

- Chiffres non ASCII dans une version : Java les lit (`Version.java:21`), Rust non
  (`domain-findings/src/end_of_life.rs:134`) — le constat EOL disparaît et son issue se résout. Déjà
  consigné (`vectispire-domain/tests/regression.rs:1048-1051`).
- Chiffres hexadécimaux non ASCII dans un échappement `%` SARIF : Java décode
  (`SarifPaths.java:151-152`), Rust refuse le document (`imports/sarif_paths.rs:118-125`) — un refus
  ne résout rien.

- **Fait (18/12)** :
  - *Version* : `Version::parse` lit les chiffres que Java lit (`end_of_life::java_digit`, les 37
    séries de dix chiffres du plan multilingue de base, relevées sur la JVM 25 elle-même). `٣.٩`
    retrouve son cycle ; la liste d'exceptions `ASCII_DIGITS_ONLY` du test de référence est retirée,
    `versions.jsonl` (28 cas calculés par la JVM) passe sans elle. `ARCHITECTURE.md` disait de cet
    écart qu'il ne résolvait « jamais » rien : c'était inexact, l'analyse réussissait sans le
    constat et l'issue ouverte par Java se résolvait. Test unitaire
    `a_version_in_another_scripts_digits_finds_its_cycle`.
  - *SARIF* : l'écart reste, parce qu'il est bruyant — l'import est refusé (400), rien n'est créé ni
    résolu. Il est maintenant tenu par `an_escape_in_another_scripts_digits_is_refused_not_decoded`
    et inscrit aux différences avec Java.
  - Les autres « chiffres ASCII seulement » du code (identifiants, ports, cron) sont des refus et
    n'ont pas été touchés ; le réglage `eol_warn_days` retombe sur sa valeur par défaut.

### E-4 — Le purl d'un paquet d'image porte l'architecture de la variante analysée (moyenne → **signalé**, empreinte non touchée)

- **Où** : `Issue::fingerprint` hache le purl entier ; l'agent tire la variante que désigne
  `VECTISPIRE_IMAGE_SCAN_PLATFORM` (`crates/vectispire-server/src/config.rs:262`,
  `state.rs:272`), et, quand ce réglage est vide, celle de sa propre machine.
- **Mesuré (18/12)**, syft épinglé, la même image analysée pour `linux/amd64` puis `linux/arm64` :

  | Image | Paquets | Purls identiques | Identiques une fois `arch=` retiré |
  |---|---|---|---|
  | `alpine:3.18.0` | 15 | 0 | 15 |
  | `debian:12.5-slim` | 88 | 10 (`arch=all`) | 88 |

  L'architecture est donc la **seule** différence : `arch=x86_64` contre `aarch64` (apk), `amd64`
  contre `arm64` (deb). Les paquets de langage d'une image (`pkg:npm`, `pkg:pypi`…) n'ont pas ce
  qualificatif et ne sont pas touchés.
- **Java** : même règle d'empreinte (purl entier, tenu par E-2) et même réglage, vide par défaut
  (`application.yaml:88` à `d0d24f642`). Ce n'est pas une régression, et la bascule ne détache rien.
- **Qui est exposé** : une installation dont le réglage est vide **et** dont les agents n'ont pas
  tous la même architecture, pour les images multi-architectures seulement. Le triage des
  vulnérabilités, licences et fins de vie des paquets système se dédouble alors selon l'agent qui
  prend le scan. Avec le réglage posé, tous les agents analysent la même variante : rien ne bouge.
  Poser le réglage sur une installation existante à agents arm64 change en revanche les empreintes
  des images déjà analysées par eux.
- **Choix** :
  1. *Sans toucher aux empreintes (recommandé)* : le plan de contrôle connaît la plateforme de
     chaque agent (`t_agent.platform`) ; signaler — état de santé et écran des agents — un parc
     d'architectures mixtes quand le réglage est vide, et le dire dans le guide de bascule. Test :
     deux agents de plateformes différentes, réglage vide → l'avertissement ; réglage posé → aucun.
  2. *Retirer `arch=` de l'empreinte* : supprime le problème, mais c'est un changement du contrat de
     données — il faut recalculer l'empreinte de chaque issue d'image par une migration et fusionner
     celles qui deviennent égales, et deux variantes d'une image partageraient alors leur triage
     alors qu'une vulnérabilité peut n'en toucher qu'une.

- **Fait (avec accord, 18/12)** : le choix 1. L'agent n'annonçait que son système (`linux`) : il
  annonce maintenant `linux/arm64` (`vectispire-agent/src/main.rs`, champ libre du protocole, sans
  changement de version). `agent_admin::unpinned_architectures` nomme un parc d'agents activés de
  plusieurs architectures quand le réglage est vide ; chaque agent concerné porte
  `scansAnotherVariant` dans `GET /api/v1/admin/agents`, l'écran des agents affiche un bandeau, et
  le plan de contrôle l'écrit au journal quand l'agent s'annonce. Test
  `agents_of_two_architectures_are_named_until_the_image_platform_is_set` (MySQL et PostgreSQL) :
  il échoue si la route ignore le réglage. **Limites** : un agent de la version précédente ne dit
  pas son architecture et compte pour inconnu ; l'état de santé n'est pas touché ; l'empreinte reste
  celle de Java, donc un parc déjà mixte garde ses doublons.

---

## 3. Parité de schéma `V1`–`V15`, MySQL 8.4/9.x et PostgreSQL 17/19

**Méthode.** Les deux baselines ont été comparées par script (tables, colonnes, types ramenés à un
vocabulaire commun, nullabilité, défauts, identités, clés primaires, uniques, index, clés
étrangères, `check`, colonnes générées), puis `V2`–`V15` lues une à une. Ce que le dépôt prouve
aujourd'hui est autre chose : `the_baseline_is_the_schema_java_builds`
(`crates/vectispire-storage/tests/database.rs:221`) prouve **chaque moteur contre son propre oracle
Flyway**, pas un moteur contre l'autre ; `java_import::compare` ne compare que nom, genre et
caractère généré, et seulement à V106. **Rien ne compare les deux moteurs après `V2`–`V15`.**

Identiques des deux côtés : 84 tables, colonnes et ordre, `not null`, clés primaires, clés uniques,
40 clés étrangères et leurs règles, 2 contraintes `check`, 2 colonnes générées, identités (à
`t_issue_ticket.id` près : séquence nommée sur PostgreSQL). Les écarts :

### S-1 — Le mode strict de MySQL n'est plus imposé par la connexion (moyenne → **corrigé**)

- **Où** : `crates/vectispire-storage/src/lib.rs:441-447`.
- **Mécanisme** : sqlx ajoute `PIPES_AS_CONCAT` et `NO_ENGINE_SUBSTITUTION` au `sql_mode` du serveur
  et garde le reste (`sqlx-mysql-0.9.0/src/options/connect.rs:52-64`). Connector/J, lui, ajoutait
  `STRICT_TRANS_TABLES` à chaque session (`jdbcCompliantTruncation`, vrai par défaut) : sous Java une
  valeur trop longue était **toujours** une erreur, quel que soit le serveur. Sous Rust, sur un
  serveur dont le `sql_mode` global a été vidé (réglage hérité fréquent), elle est tronquée avec un
  simple avertissement que personne ne lit. Aucun contrôle de `@@sql_mode` n'existe dans l'arbre.
- **Donnée perdue** : la fin de toute valeur dépassant sa colonne — `varchar` comme `text` — et, pour
  une valeur scellée (`t_git_token.token`, `t_setting.value`, `t_ssh_key.private_key`,
  `t_user.totp_secret`), la valeur entière : un chiffré tronqué ne s'ouvre plus. PostgreSQL refuse
  toujours ; les deux moteurs divergent donc en silence.
- **Test proposé** : `storage/tests/database.rs`, MySQL — ouvrir une base dont le `sql_mode` de
  session par défaut est vide (`set global` sur une base jetable, ou `init_connect`), écrire 300
  caractères dans un `varchar(255)` par une fonction de stockage ; attendu : erreur.
- **Corrigé (avec accord, 17/12)** : chaque session MySQL ajoute `STRICT_TRANS_TABLES` à son
  `sql_mode` (`MYSQL_STRICT_SESSION`, `crates/vectispire-storage/src/lib.rs`), sans toucher au reste
  du mode du serveur. Le test `a_value_longer_than_its_column_is_refused_on_a_server_that_would_cut_it`
  (`crates/vectispire-storage/tests/database.rs`) vide le mode global du serveur de test le temps
  d'une connexion et exige le refus ; sans le correctif il échoue. Non fait : la ligne de journal au
  démarrage — l'imposition la rend inutile.

### S-2 — `text` de MySQL (64 Kio) contre `text` illimité de PostgreSQL (moyenne → **corrigé**, sauf `t_issue` et `t_finding`)

- **Où** : `schema/mysql/V1__baseline.sql` — 21 colonnes en `text` simple, là où PostgreSQL n'a pas
  de borne : `t_issue.description`, `.triage_comment` (`:755`), `.reachable_symbols` ;
  `t_finding.description`, `.reachable_symbols` ; `t_ai_review_result.prompt`, `.response` ;
  `t_control_declaration.justification`, `.external_evidence` ; `t_gate_policy.note` ;
  `t_git_token.token` ; `t_license_policy.allowed_licenses`, `.disallowed_licenses` ;
  `t_outbox_message.last_error` ; `t_scan.error` ; `t_semgrep_rule_set.activation_note` ;
  `t_setting.value` ; `t_ssh_key.private_key`, `.public_key` ; `t_user.totp_secret`,
  `.mfa_backup_codes`.
- **Mécanisme** : 65 535 **octets**, soit 16 383 caractères hors BMP. Les chemins vérifiés bornent
  avant d'écrire : description à 16 000 unités UTF-16 (`domain-findings/src/backlog.rs:19-21`,
  `ingest.rs:104-105`), commentaire de triage (`domain-assessment/src/triage.rs:88`,
  `exceptions.rs:107`). **Non vérifiés dans cette revue** : `t_ai_review_result.prompt`/`.response`
  (`storage/src/assessment/owasp.rs:579-588`, la valeur est liée telle quelle), `t_scan.error`,
  `t_outbox_message.last_error`, `t_setting.value`, `t_gate_policy.note`.
- **Donnée perdue** : en mode strict, l'écriture échoue sur MySQL seulement (une revue IA non
  enregistrée, un message d'erreur de scan perdu avec la ligne) ; hors mode strict (S-1), troncature
  silencieuse — ce second cas n'existe plus depuis la correction de S-1. Dans le sens
  PostgreSQL → MySQL, la conversion échoue bruyamment.
- **Test proposé** : un test paramétré par colonne `text` de la baseline MySQL (liste tirée du
  catalogue, donc exhaustive par construction) : écrire 70 000 octets par la fonction de stockage qui
  alimente la colonne ; attendu, sur les **deux** moteurs : soit la valeur bornée par le domaine,
  soit un refus typé — jamais une erreur SQL ni une troncature. Une colonne sans chemin d'écriture
  recensé fait échouer le test.
- **Correctif proposé** : borner dans le domaine les cinq colonnes non vérifiées, ou les passer en
  `longtext` par une migration MySQL (`V16`), au choix colonne par colonne.
- **Fait (18/12)** : `schema/mysql/V16__one_schema_on_both_engines.sql` passe seize colonnes en
  `longtext`, dont les cinq non vérifiées. Restent en `text` les cinq colonnes de `t_issue` et
  `t_finding` : le domaine borne description et commentaire de triage à 16 000 unités
  (`TEXT_MAX`), plus rien n'écrit `reachable_symbols`, et changer le type copie la table — les deux
  plus grosses d'une installation. Elles restent cinq lignes nommées de
  `catalogue/admitted-differences.txt`. **Non fait** : le test paramétré par colonne (écrire
  70 000 octets par chaque fonction de stockage) ; la parité des types est tenue par `engine_parity`,
  pas le comportement de chaque écriture.

### S-3 — Tables créées par les migrations communes : jeu de caractères et collation hérités (moyenne à faible → **corrigé**)

- **Où** : `schema/common/V2__schema_milestones.sql:7`, `V4__administrator_removals.sql:13`,
  `V11__audit_anchors.sql:9`, `V15__asvs_assessment_and_issue_refs.sql:13,21` ; substitutions
  `crates/vectispire-storage/src/migration/script.rs:18-26`.
- **Mécanisme** : la baseline MySQL et `mysql/V13` écrivent
  `default charset=utf8mb4 collate=utf8mb4_0900_ai_ci` sur chaque table. Les `create table` des
  fichiers communs n'écrivent rien : la table prend le défaut **de la base**. Sur une base créée en
  `latin1`, `utf8mb3` ou avec une autre collation (`utf8mb4_bin`, `general_ci`), cinq tables
  diffèrent des 84 autres.
- **Donnée perdue** : `t_project_asvs_entry.comment`, `.decided_by`, `.evidence_url` et
  `t_project_asvs_config.updated_by` sous `latin1` — un caractère hors jeu est refusé (strict) ou
  remplacé par `?` (S-1). Sous une autre collation : erreur « Illegal mix of collations » à la
  première jointure par nom, et unicité de `req_id` sensible ou non à la casse selon l'installation.
- **Test proposé** : `storage/tests/database.rs`, MySQL — migrer dans une base créée
  `character set latin1`, puis affirmer que toute table et toute colonne texte de
  `information_schema` est en `utf8mb4_0900_ai_ci`.
- **Correctif proposé** : faire ajouter le suffixe par le migrateur à tout `create table` commun sur
  MySQL (un placeholder `${table_options}` ou un contrôle qui refuse un `create table` commun sans
  lui) ; pour les cinq tables existantes, une `V16` MySQL `convert to character set`.
- **Fait (18/12)** : le migrateur ajoute `default charset=utf8mb4 collate=utf8mb4_0900_ai_ci` à tout
  `create table` de Rust qui n'en écrit pas (`script::with_table_options`, table d'historique
  comprise) — sans toucher au texte des fichiers, donc sans changer leur somme de contrôle — et `V16`
  convertit les cinq tables déjà créées. Deux tests sur serveur :
  `a_table_is_in_our_character_set_whatever_the_database_was_created_with` (migration dans une base
  `latin1`, puis un commentaire en japonais relu) et
  `v16_converts_the_tables_an_earlier_migrator_left_in_the_databases_character_set` (tables remises
  en `latin1`, une ligne accentuée, `V16` rejouée, la ligne relue). Les deux échouent quand on retire
  le correctif. **Reste** : la table `vectispire_schema_history` d'une installation existante n'est
  pas convertie (elle ne porte que de l'ASCII, et la convertir pendant que le migrateur y écrit n'en
  vaut pas le risque).

### S-4 — Casse et accents : unicité et égalité ne veulent pas dire la même chose (moyenne à faible → **corrigé** pour la branche ; les noms étaient déjà repliés)

- **Où** : toutes les tables MySQL (`collate=utf8mb4_0900_ai_ci`), aucune colonne n'a de collation
  propre. Clés uniques où les moteurs sont en désaccord : `t_forge_review_reading
  (repository_id, wanted_branch)` (`schema/mysql/V1__baseline.sql:661`) — les branches Git sont
  sensibles à la casse ; `t_setting.key` ; `t_project (solution_id, name)` ; `t_solution.name` ;
  `t_team.name` ; `t_user.username`, `.email`, `.github_id`, `.keycloak_id` ;
  `t_checklist_item (version_id, item_key)` ; `t_checklist_template.slug` ; `t_sarif_source.slug` ;
  `t_forge_connection.name`.
- **Mécanisme** : `Feature/x` et `feature/x`, `Réseau` et `Reseau` sont une seule valeur sur MySQL,
  deux sur PostgreSQL. Sur MySQL la seconde ligne est refusée ou, par un *upsert*, **écrase** la
  première ; les filtres et regroupements SQL sur du texte (`where … = ?`, `group by`) fusionnent
  sur MySQL ce que PostgreSQL sépare. `V9` existe parce que ce cas s'est déjà produit sur
  `severity`.
- **Donnée perdue** : sur MySQL, la lecture de revue d'une branche écrasée par celle d'une branche
  homonyme à la casse près ; sur PostgreSQL, des doublons que MySQL n'aurait pas admis (deux projets
  « identiques »). PostgreSQL → MySQL : la conversion échoue sur la clé unique.
- **Test proposé** : une suite « paires de casse » lancée sur les deux moteurs : pour chaque clé
  unique textuelle (liste tirée du catalogue), insérer deux valeurs ne différant que par la casse,
  puis que par un accent, par la fonction de stockage ; le résultat attendu est **écrit dans le
  test** colonne par colonne et doit être le même sur les deux moteurs.
- **Correctif proposé** : décider par colonne ; pour celles qui portent une identité externe
  sensible à la casse (branche, clé de réglage, identifiants de forge), une collation `utf8mb4_bin`
  côté MySQL ; pour les noms saisis par des personnes, un index unique `lower(...)` côté PostgreSQL.

- **Recensé (18/12)** : les 58 clés primaires ou uniques qui contiennent une colonne texte
  (`catalogue/mysql.txt`), en trois familles.
  1. *Valeurs que le code produit sous une seule forme* — identifiants (`char(36)`), condensés,
     jetons, vocabulaires fixes (`target_kind`, `framework`, clés de réglage et d'intégration), slugs
     que le domaine n'accepte qu'en minuscules (`checklists/template.rs:475`,
     `sarif_sources.rs:29`), CVE lues par `lower()`. Les deux moteurs y répondent pareil : rien à faire.
  2. *Identité externe sensible à la casse, comparée en SQL* — une seule :
     `t_forge_review_reading (repository_id, wanted_branch)`. `forge_reviews::row` cherche la ligne
     par égalité : sur MySQL, la lecture de `Release` était trouvée pour `release`, et une checklist
     prenait les revues d'une branche pour preuve d'une autre. L'identité d'un dépôt, elle, passe par
     un condensé calculé en Rust (`identity_guard`) et n'est pas touchée.
  3. *Noms saisis par des personnes* — le stockage replie déjà la casse avant d'écrire, sur les deux
     moteurs : `t_team.name` (`teams.rs:81`), `t_user.email` (`accounts.rs:176`), `t_solution.name`
     et `t_project (solution_id, name)` à la création, au renommage et au déplacement
     (`solutions.rs:320`, `:373`, `:469`, `:550`), `t_forge_connection.name` (`connections.rs:100`).
     Des tests le tiennent (`server/tests/solutions.rs`, `forges.rs:314`). **Rectification** : une
     première version de ce point disait ces trois derniers « comparés tels quels » ; la recherche
     n'avait regardé que `lower(`, et ils utilisent `upper(`. Seul `t_user.username` est comparé tel
     quel — `Alice` ouvre la session d'`alice` sur MySQL seulement : c'est M-4.
- **Fait (18/12)** : famille 2. `V16` MySQL passe `wanted_branch` en `utf8mb4_bin` ; aucune ligne ne
  peut entrer en collision, une comparaison plus fine ne rend jamais deux valeurs égales. Test
  `two_branches_that_differ_by_case_or_accent_have_each_their_reading` sur les deux moteurs (cinq
  branches, cinq lectures) ; il échoue sans la ligne de `V16`. `engine_parity` tient `utf8mb4_bin`
  pour égal à PostgreSQL et refuse toute autre collation.
- **Décidé (18/12)** : un nom est unique sans égard à la casse sur les deux moteurs — c'est déjà ce
  que fait le stockage, il n'y avait rien à écrire. **Ce qui reste, nommé** :
  - les accents : `Réseau` et `Reseau` sont un nom sur MySQL, deux sur PostgreSQL (la ligne
    « comparison » de `catalogue/admitted-differences.txt`) ;
  - sur PostgreSQL, deux créations simultanées de `Api` et `api` peuvent passer toutes les deux : la
    vérification précède l'écriture, et la clé unique, exacte, ne rattrape que les noms identiques.
    Un index unique sur `upper(name)` le fermerait, mais il échoue sur une base qui a déjà deux
    homonymes ;
  - le nom de connexion des comptes, avec M-4.

### S-5 — Horodatages : cinq colonnes à la seconde sur MySQL (faible → **corrigé**)

- **Où** : `schema/mysql/V1__baseline.sql:840` (`t_license_policy.updated_at`), `:1230-1231`
  (`t_siem_config.created_at`, `.updated_at`), `:1330` (`t_threat_intel_feed.updated_at`, et
  `.date_added`), `t_threat_intel_sync.last_synced_at`.
- **Mécanisme** : `timestamp` MySQL — secondes entières, borne 2038-01-19 — contre `timestamptz`
  microsecondes sur PostgreSQL (`timestamp` sans fuseau pour `t_siem_config`).
  `t_siem_config.updated_at` porte `on update current_timestamp` sur MySQL seulement : MySQL la
  réécrit à chaque `update`, PostgreSQL jamais. Défaut `current_timestamp` sur MySQL seulement pour
  `t_license_policy.updated_at` et `t_threat_intel_feed.updated_at`.
- **Donnée altérée** : les fractions de seconde ; une comparaison « modifié depuis » entre une
  valeur en mémoire et sa relecture diffère selon le moteur.
- **Test proposé** : écrire un instant à microsecondes dans chacune, relire, comparer sur les deux
  moteurs ; le test fixe l'écart admis (ou échoue).
- **Correctif proposé** : `V16` MySQL passant ces colonnes en `datetime(6)` et retirant
  `on update` ; à défaut, l'écart consigné dans `ARCHITECTURE.md` « Two engines ».
- **Fait (18/12)** : `V16` MySQL passe les six colonnes en `datetime(6)`, retire `on update` et les
  deux valeurs par défaut que PostgreSQL n'a pas (le stockage écrit chacune de ces colonnes lui-même,
  sur les deux moteurs). Reste nommé : `t_siem_config.created_at` et `.updated_at` sont sans fuseau
  sur PostgreSQL ; le stockage les lit et les écrit en UTC, et leur donner un fuseau changerait ce
  que lit une instance de la version précédente pendant une mise à niveau. **Non fait** : le test
  d'aller-retour à la microseconde, colonne par colonne.

### S-6 — Aucun test ne tient les deux moteurs égaux après `V2`–`V15` (faible, mais c'est le filet → **fait**)

- **Où** : `crates/vectispire-storage/tests/database.rs:221-260` ; `schema/{mysql,postgresql}/V13`,
  `V14`, `V5` écrits deux fois à la main.
- **Constat** : à la lecture, `V5`, `V13` et `V14` sont équivalents (mêmes colonnes, types,
  nullabilité, index, clés uniques ; `V14` garde la politique de plus grand `id` des deux côtés ;
  `V5` tire 128 bits aléatoires sur MySQL, 122 sur PostgreSQL). Mais c'est une lecture : la prochaine
  migration écrite deux fois peut diverger sans qu'aucun test ne rougisse.
- **Fait (avec accord, 18/12)** : `crates/vectispire-storage/catalogue/mysql.txt` et `postgresql.txt` — le catalogue que
  chaque moteur construit après toutes les migrations, un fait par ligne, dans les mots du moteur
  (`schema_dump::catalogue`). `the_catalogue_is_the_one_the_repository_holds`
  (`storage/tests/database.rs`) tient chaque fichier égal à un vrai serveur ;
  `tests/engine_parity.rs` compare les deux **sans serveur**, à travers un vocabulaire commun de types
  et de valeurs par défaut, et échoue sur tout écart qui n'est pas une ligne de
  `catalogue/admitted-differences.txt` — et sur toute ligne de cette liste qui n'est plus un
  écart. Une seule règle générale : l'index qu'InnoDB crée sous chaque clé étrangère.
- **Ce que la comparaison a trouvé** : 31 écarts (8 depuis `V16` : voir S-2, S-3 et S-5), **exactement ceux de cette revue, aucun autre** —
  la collation (une ligne pour tout le schéma, S-4), 21 colonnes `text` (S-2), six horodatages à la
  seconde et trois valeurs écrites par le serveur MySQL seul (S-5). `V5`, `V13` et `V14`, écrits deux
  fois à la main, concordent : la lecture est maintenant un test. Chaque écart est consigné avec sa
  raison ; S-2, S-4 et S-5 restent à décider, la liste en est le registre.
- **Non comparé**, parce que chaque moteur l'écrit dans ses mots : l'expression d'une colonne générée
  et d'une contrainte `check` (leur présence l'est), les noms d'index et de clés étrangères. S-3
  (base MySQL créée dans un autre jeu de caractères) n'est pas couvert : l'instantané vient d'une base
  créée par défaut.

### Hors périmètre, relevé en passant

- `t_project_asvs_config` et `t_project_asvs_entry` (`V15`) n'ont pas de clé étrangère et ne sont pas
  dans la liste de suppression d'un projet (`crates/vectispire-storage/src/findings/solutions.rs:618-630`) :
  les décisions ASVS d'un projet supprimé restent orphelines. L'inverse d'une perte, mais une
  incohérence à traiter avec la rétention.

---

## Correctifs proposés, par ordre

1. ~~**E-1**~~ fait le 17/12 : la référence est écrite depuis les images de Java et un test la tient.
2. ~~**M-1**~~ et ~~**M-2**~~ corrigés le 17/12.
3. ~~**S-1**~~ corrigé le 17/12.
4. ~~**M-7**~~ fait le 17/12 ; ~~**E-2**~~ fait pour les règles du domaine, reste les analyseurs de scanner.
5. ~~**M-3**~~, ~~**M-5**~~ et ~~**M-6**~~ (corrigés le 17/12) : durcir la conversion (second condensé de la source, refus au lieu de
   journal).
6. ~~**S-6**~~, ~~**S-2**~~, ~~**S-3**~~ et ~~**S-5**~~ faits le 18/12 (`V16`) : il reste 8 écarts admis entre
   les moteurs au lieu de 31. ~~**S-4**~~ : la branche est corrigée, les noms saisis étaient déjà repliés par le stockage ; restent les accents et M-4.

Plus rien n'est à l'état de proposition, et M-4 est décidé : la règle reste, la conversion annonce.

**À la fusion de la PR — à lire avant de fusionner.** `V16` a été écrite en deux commits de cette
branche (`925b74bd0`, puis `d00c49cd7` qui y ajoute la colonne `wanted_branch`). Fusionnée par
*rebase*, la branche pose les deux commits sur `rust-2`, et l'exercice de montée de version part du
parent du dernier commit qui touche `schema/` : une base où `V16` est enregistrée sous son premier
texte. Le migrateur refuse alors de démarrer (« changed after it was applied ») et l'exercice est
rouge sur `rust-2`, alors qu'il est vert dans la PR (qui part de la tête de `rust-2`). Aucune
installation n'est concernée — seul l'exercice l'est. Deux sorties : fusionner cette PR **en un seul
commit** (*squash*), ou accepter l'exercice rouge jusqu'à la prochaine migration. La règle est
ajoutée à l'agent `rust-rewriter`.
