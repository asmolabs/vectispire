# 02 — Modèle de données

## La distinction fondamentale : Finding vs Issue

C'est le concept essentiel à comprendre avant de manipuler ce schéma :

- Un **`Finding`** (Constat) est ce qu'un analyseur a renvoyé au cours d'**un seul scan**. Il est
  immuable et jetable. Exécuter un nouveau scan produit un nouveau constat.
- Une **`Issue`** (Problème) est le même problème **suivi d'un scan à l'autre**. Elle possède une
  date de première détection, un compteur d'occurrences, un état, une décision de triage (avec
  demandeur et approbateur sous contrôle à quatre yeux) et son historique.

```mermaid
erDiagram
    REPOSITORY ||--o{ SCAN : "est analysé par"
    CONTAINER  ||--o{ SCAN : "est analysé par"
    SCAN       ||--o{ FINDING : "produit"
    SCAN       ||--o{ ISSUE : "ouvre (first_seen)"
    ISSUE      }o--|| REPOSITORY : "concerne"
    ISSUE      }o--|| CONTAINER : "concerne"
    REPOSITORY ||--o| SSH_KEY : "clone avec"
    REPOSITORY ||--o| GATE_POLICY : "évalué par"
    CONTAINER  ||--o| GATE_POLICY : "évalué par"
    SCAN       }o--o| AGENT : "pris en charge par"
    SCAN       ||--o{ AI_REVIEW_RESULT : "transporte"
```

**Le diagramme est un sous-ensemble délibéré du schéma.** Il montre le chemin d'une analyse, parce
que c'est la partie dont il faut comprendre la forme avant de toucher au schéma. Le reste — la
billetterie, l'inventaire d'API, le renseignement sur les menaces, la configuration SIEM, les
checklists et suggestions, les ancres d'audit, les sessions, les paramètres, le journal d'audit — s'y
raccroche sans le modifier.

## Solutions, projets, et ce qu'une attribution nomme

```mermaid
erDiagram
    SOLUTION   ||--o{ PROJECT : "contient"
    PROJECT    |o--o{ REPOSITORY : "référence (project_id, nullable)"
    USER_TARGET }o--o| PROJECT : "peut nommer (kind = project)"
    TEAM_TARGET }o--o| PROJECT : "peut nommer (kind = project)"
```

Un dépôt appartient à **un projet au plus**, par une colonne `t_repository.project_id` nullable
plutôt qu'une table de liaison, pour qu'un chiffre s'additionne à un seul projet sans double
comptage ([0023](decisions/0023-solutions-projects-and-repositories.md)) ; une image de conteneur
aussi, par `t_container.project_id`. Les cibles existantes démarrent sans projet ; rien n'est
déduit. Supprimer un projet ramène ses dépôts et ses images à « sans projet », révoque ses
attributions et supprime ses activations de plugins, sources SARIF, checklists, évaluations ASVS
et plugins de rapport en une transaction (`storage::solutions::delete_project`) ; une solution n'est
supprimée que lorsqu'elle ne contient plus aucun projet.

Les attributions vivent dans `t_user_target` et `t_team_target` sous la forme
`(target_kind, target_id)`, et le type peut être `repository`, `container` ou `project` — jamais une
solution. Une attribution de projet n'est pas recopiée en attributions de dépôts :
`storage::visibility` la résout en dépôts et images du projet **à chaque requête**, si bien que la
`Visibility` reçue par chaque requête reste un ensemble de cibles.

## L'empreinte (Fingerprint)

L'identité d'une issue entre plusieurs scans est calculée dans `vectispire-domain-findings` par
`FindingIdentity::fingerprint` (et `tool_fingerprint` pour les imports rattachés à un outil) :

```
sha256( target NUL type NUL identifier NUL purl-or-package-name NUL file-path )
```

Les dispenses en source (`suppressed_in_source`, ajoutées dans la V3 Rust) et les métadonnées
`cwes` / `asvs_refs` (ajoutées dans la V15 Rust) sont exclues de l'empreinte afin qu'une dispense
ou une mise à jour de marquage ASVS ne ferme jamais une issue existante pour en rouvrir une nouvelle
— le triage reste attaché.

## Cycle de vie d'une Issue

```mermaid
stateDiagram-v2
    [*] --> open : première détection
    open --> open : détecté à nouveau (times_seen++)
    open --> resolved : absent d'un scan ayant vérifié ce type
    resolved --> open : réapparaît
    open --> under_review : qualification (triage)
    under_review --> pending_approval : exception demandée (not_affected / will_not_fix)
    pending_approval --> not_affected : approbation par une seconde paire d'yeux
    pending_approval --> will_not_fix : approbation par une seconde paire d'yeux
    pending_approval --> under_review : refusée ou retirée
    not_affected --> under_review : expiration de la révision
    will_not_fix --> under_review : expiration de la révision
```

Depuis la migration **V12**, les risques acceptés (`not_affected` et `will_not_fix`) passent
toujours par `pending_approval` et ne deviennent effectifs que lorsqu'un **second** compte habilité
à approuver le triage les valide, en enregistrant `triage_requested_by`, `triage_requested_at`,
`triage_approved_by`, `triage_approved_at` et `triage_approval = 'four_eyes'` (les acceptations
préexistantes portent `'legacy'`).

## Schéma Rust (V1–V19) et SQL multi-moteur

Vectispire 2.0.0 possède son propre schéma SQL natif écrit à la main sous
`vectispire-rust/crates/vectispire-storage/schema/`, suivi dans `vectispire_schema_history` par
empreintes SHA-256 sur lignes normalisées (`storage::migrate`). Il cible **deux familles de bases de
données (MySQL 8.4 LTS / 9.x et PostgreSQL 17 / 19)** depuis une seule couche de requêtes Rust :

- **`common/`** contient les migrations qui ne diffèrent que par les types de colonnes, via les
  substitutions de `MigrationDialect` (`${ts}`, `${id}`, `${bool}`, `${text}`, `${bytes}`, `${now}`).
- **`mysql/`** et **`postgresql/`** contiennent les migrations dont le DDL ou les contraintes
  divergent structurellement.

| Version | Emplacement | Ce qu'elle établit |
|---|---|---|
| `V1__baseline.sql` | `mysql/`, `postgresql/` | Socle identique à la V106 Java figée (`flyway_oracle`), vérifié sur les deux familles de bases de données |
| `V2__schema_milestones.sql` | `common/` | `t_schema_milestone` (porte la date de réouverture V68 issue de Java) |
| `V3__suppressed_in_source.sql` | `common/` | `suppressed_in_source` sur `t_finding` et `t_issue` pour les dispenses en source |
| `V4__administrator_removals.sql` | `common/` | `t_administrator_removal` afin que l'indépendance quatre-yeux survive à la suppression d'un administrateur |
| `V5__session_ids_and_assurance.sql` | `mysql/`, `postgresql/` | `t_session.public_id` (identifiant 128 bits) et indicateur d'assurance MFA `second_factor` |
| `V6__audit_erasure.sql` | `common/` | `t_audit_log.erased_by` reliant les entrées pseudonymisées RGPD Art. 17 à `USER_DELETED` |
| `V7__issue_severity_rank.sql` | `common/` | Colonne indexée `t_issue.severity_rank` pour le tri rapide du backlog |
| `V8__semgrep_always_on.sql` | `common/` | Retire le paramètre `sast_enabled` pour exécuter Semgrep sur chaque scan de dépôt |
| `V9__issue_severity_spelling.sql` | `common/` | Normalise `t_issue.severity` en minuscules selon l'écriture du contrat |
| `V11__audit_anchors.sql` | `common/` | `t_audit_anchor` stockant les jetons et empreintes d'horodatage RFC 3161 |
| `V12__four_eyes_acceptance.sql` | `common/` | Colonnes demandeur/approbateur quatre-yeux sur `t_issue` et `t_triage_rule.approval` |
| `V13__checklist_suggestions_and_progress.sql` | `mysql/`, `postgresql/` | Checklists ouvertes par modèle (`template_id` dans `uq_checklist_open_slot`), `t_project.asvs_excerpts`, `t_scan_asvs_excerpts`, tables `t_checklist_suggestion*` et `t_checklist_answer.suggestion_id` |
| `V14__gate_policy_and_checklist_contacts.sql` | `mysql/`, `postgresql/` | Unicité d'une politique de gate active par périmètre via `NULL` lorsqu'inactive (`uq_gate_policy_active`, `uq_gate_policy_version`) et `t_checklist_contact` par modèle |
| `V15__asvs_assessment_and_issue_refs.sql` | `common/` | Colonnes `cwes` et `asvs_refs` sur `t_finding` et `t_issue`, plus `t_project_asvs_config` et `t_project_asvs_entry` pour l'évaluation OWASP ASVS 5.0 déterministe par projet sans IA |
| `V16__one_schema_on_both_engines.sql` | `mysql/`, `postgresql/` | MySQL seulement : les cinq tables créées par les migrations communes sont converties en `utf8mb4` / `utf8mb4_0900_ai_ci`, seize colonnes `text` deviennent `longtext`, six colonnes `timestamp` deviennent `datetime(6)` sans les valeurs par défaut ni le `on update` que PostgreSQL n'a jamais eus, et la branche d'une lecture de revue est comparée octet pour octet. Rien à changer sur PostgreSQL. |
| `V17__account_view.sql` | `common/` | `t_user.view_mode` : la vue simplifiée ou complète qu'un compte a choisie en dernier |
| `V18__account_language.sql` | `common/` | `t_user.interface_language` : la langue d'interface qu'un compte a choisie en dernier, nulle tant qu'il n'a pas choisi |
| `V19__audit_held.sql` | `common/` | `t_audit_held` : l'entrée d'audit d'un geste de gouvernance écrite dans la transaction même du geste, puis déplacée dans `t_audit_log` juste après le commit (ou dans la minute par la tâche `audit-held`), pour qu'une approbation ne soit jamais validée sans son entrée |

### Règles multi-moteurs dans `vectispire-storage`

- **Une requête réécrite à l'exécution** : les requêtes SQL sont écrites une fois avec `?` et des
  guillemets inversés, puis traduites pour PostgreSQL par `Engine::sql` (`$1…` et `"…"`), réparties
  via `on!(db, |pool, engine| …)`.
- **Vocabulaires stricts avec préservation tolérante (`Lenient<T>`)** : les vocabulaires stockés
  sont décodés en `Lenient<T>`, associant les écritures canoniques exactes (`Known`) tout en
  préservant octet pour octet toute valeur historique ou saisie à la main (`Unknown`).
- **Remplissage `char(n)` sur PostgreSQL** : les UUID `char(36)` et empreintes `char(64)` sont
  complétés d'espaces à droite par PostgreSQL ; ils sont systématiquement nettoyés à la lecture
  (`.trim()` / `.trim_end()`) avant comparaison ou ré-injection.
- **Erreur MySQL 1615 (`rerun_on_eviction`)** : lorsque MySQL évince une définition de table de son
  cache entre la préparation et l'exécution (erreur 1615, *« Prepared statement needs to be
  re-prepared »*), `storage::eviction::rerun_on_eviction` annule et rejoue toute la transaction
  jusqu'à 6 fois avec pause exponentielle.

## Migration hors ligne depuis Java 1.0 et mises à jour à moindre privilège

Une base Java 1.0 n'est **jamais** ouverte sur place par `vectispire-server` : le démarrage la
refuse en nommant `vectispire migrate`. Deux sous-commandes dédiées gèrent les transitions de schéma :

1. **`vectispire migrate --from <java> --to <vide>`** : contrôle strictement l'historique Flyway
   source (jusqu'à la V106), ouvre une ligne d'import non terminée sur la cible vide, rejoue les
   migrations Java embarquées (`java-flyway/`) si la source est antérieure à V106, copie chaque
   table dans l'ordre des clés étrangères (en gérant les cycles), vérifie les comptages et les
   empreintes par table, recale les séquences/auto-incréments, applique les migrations Rust V2–V19,
   contrôle la chaîne d'audit et les secrets scellés, puis marque l'import terminé. Supporte la
   conversion croisée (MySQL ↔ PostgreSQL).
2. **`vectispire upgrade-schema`** : applique les migrations Rust en attente sous un compte
   propriétaire du schéma sans démarrer le serveur HTTP ni détenir `ENCRYPTION_KEY`, afin que le
   compte applicatif n'ait aucun privilège DDL (ASVS V13.2.2).
