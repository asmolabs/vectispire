# Architecture de Vectispire (Français)

Ce dossier est rédigé pour **quiconque reprend le code** — pas pour un réviseur, pas pour un comité.
Il répond à trois questions, dans cet ordre : comment il est construit, pourquoi il est construit
ainsi, et ce qui casse si vous le modifiez sans le savoir.

> Ces documents décrivent **Vectispire 2.0.0**, implémenté sous forme d'un workspace **Rust +
> Dioxus 0.7** autonome dans [`vectispire-rust/`](../../../vectispire-rust/ARCHITECTURE.md) : un
> plan de contrôle Axum (`vectispire-server`), un stockage `sqlx` 0.9 (`vectispire-storage`), une
> interface WebAssembly Dioxus 0.7 (`vectispire-ui`), un agent distant autonome
> (`vectispire-agent`), une bibliothèque d'exécution des scans partagée (`vectispire-scanning`) et
> un vérificateur hors ligne pour auditeur (`vectispire-verify`). Les bases héritées Vectispire
> 1.0 (Java) sont migrées en une passe hors ligne vers une base 2.0.0 via `vectispire migrate`, à
> l'aide de la copie figée du schéma Flyway embarquée dans
> `vectispire-rust/crates/vectispire-storage/java-flyway/`.

| Document | La question à laquelle il répond |
|---|---|
| [01 — Vue d'ensemble](01-overview.md) | Que fait Vectispire 2.0.0, quels sont ses 14 crates, et quel chemin emprunte un scan ? |
| [02 — Modèle de données](02-data-model.md) | Qu'est-ce qui est stocké, pourquoi une *finding* n'est-elle pas une *issue*, et comment fonctionnent les migrations V1–V14 ? |
| [03 — Sécurité](03-security.md) | Quelles sont les frontières de confiance, comment le compilateur et le runtime les protègent, et que reste-t-il ouvert ? |
| [04 — Exécution et déploiement](04-runtime-and-deployment.md) | Binaire unique, agents distants, délestage de charge, 21 tâches supervisées et arrêt gracieux. |
| [05 — Modularité et graphe des 14 crates](05-modularity.md) | Comment le DAG des 14 crates, `deny.toml`, `area_graph`, `module_graph` et les tests d'empreinte garantissent la modularité à la compilation. |
| [Registre des décisions d'architecture (ADR)](decisions/README.md) | Une page par décision structurelle, avec l'alternative rejetée. |

Quatre autres corpus vivent à côté de ces chapitres, et se rejoignent depuis cette page plutôt que
depuis le seul répertoire parent — un lecteur qui entre ici ne devrait pas avoir à deviner qu'ils
existent.

| Où | Ce que c'est |
|---|---|
| [`vectispire-rust/ARCHITECTURE.md`](../../../vectispire-rust/ARCHITECTURE.md) | Le carnet d'implémentation de la 2.0.0 : chaque crate, chaque écart délibéré avec Java 1.0, et les contrôles OWASP ASVS. |
| [Modèle de menaces STRIDE](../security/fr/STRIDE_THREAT_MODEL.fr.md) | L'analyse formelle derrière le [03](03-security.md) : une passe par catégorie STRIDE, avec le contrôle qui y répond. |
| [Registre OWASP ASVS 5.0 (Rust)](../security/fr/ASVS_RUST.fr.md) | Le registre exigence par exigence ASVS niveau 2, nommant le mécanisme et le test de chaque contrôle. |
| [Modèle C4](../c4/README.md) | L'architecture Rust 2.0.0 dans [`workspace-rust.dsl`](../c4/workspace-rust.dsl) et ses diagrammes Mermaid C4 intégrés, à côté du [`workspace.dsl`](../c4/workspace.dsl) Java 1.0 figé. |
| [Dossier d'architecture](../bflorat/fr/README.md) | Les cinq vues du modèle Bertrand Florat — applicative, sécurité, dimensionnement, infrastructure, développement. |

## Ailleurs dans la documentation

- [`docs/fr/SWITCH_TO_RUST.fr.md`](../../fr/SWITCH_TO_RUST.fr.md) — conversion hors ligne depuis une
  base Java 1.0 (`vectispire migrate`), mises à jour de schéma à moindre privilège
  (`vectispire upgrade-schema`) et retour arrière par sauvegarde.
- [`docs/fr/RUNBOOK_RUST.fr.md`](../../fr/RUNBOOK_RUST.fr.md) — exploitation du plan de contrôle
  Rust, des agents, sondes de santé, métriques Prometheus et diagnostic.
- [`docs/fr/KEY_ROTATION_RUST.fr.md`](../../fr/KEY_ROTATION_RUST.fr.md) — rotation de
  `ENCRYPTION_KEY` (`vectispire reseal-secrets`) et des jetons HashiCorp Vault Transit en
  production.
- [`docs/fr/BACKUP_AND_RESTORE_RUST.fr.md`](../../fr/BACKUP_AND_RESTORE_RUST.fr.md) — sauvegarde de
  la base, du miroir d'audit et des clés, et vérification des restaurations.
- [`docs/fr/LOAD_TEST_RUST.fr.md`](../../fr/LOAD_TEST_RUST.fr.md) — objectifs de charge k6,
  délestage indexé sur le pool et latences mesurées sur un passif de 100 000 issues.
- [`docs/fr/ACCESSIBILITY_RUST.fr.md`](../../fr/ACCESSIBILITY_RUST.fr.md) — garanties WCAG 2.1 AA,
  contrôles axe-core, navigation au clavier et vérification des contrastes dans `vectispire-ui`.
- [`docs/fr/CI_RUST.fr.md`](../../fr/CI_RUST.fr.md) — pipeline CI/CD Rust (`rust.yml`,
  `zap-rust.yml`, `precision.yml`, `release-rust.yml`), exercice de mise à jour, test de l'agent
  précédent et planchers de couverture.
- [`docs/fr/PERSONAL_DATA.fr.md`](../../fr/PERSONAL_DATA.fr.md) — registre des données personnelles
  RGPD, durées de conservation et pseudonymisation en place des comptes supprimés dans la chaîne
  d'audit.
- [`docs/fr/GETTING_STARTED.fr.md`](../../fr/GETTING_STARTED.fr.md) — installation et exécution.
- [`docs/fr/TECHNICAL_DOCUMENTATION.fr.md`](../../fr/TECHNICAL_DOCUMENTATION.fr.md) — référence
  des modules et paramètres.
- [`docs/fr/DEPENDENCY_UPDATES.fr.md`](../../fr/DEPENDENCY_UPDATES.fr.md) — délais d'action sur
  les avis de sécurité et politique de chaîne logistique `cargo deny`.
- [`docs/analysis/fr/2026-08-06_incident_exposition_identifiants.fr.md`](../../analysis/fr/2026-08-06_incident_exposition_identifiants.fr.md) — la note sur l'exposition d'identifiants d'août 2026. Un récit, pas une procédure.
- [`docs/fr/api/rest_api_reference.md`](../../fr/api/rest_api_reference.md) — référence complète
  des endpoints REST (complétée par `GET /v3/api-docs` et `contracts/openapi.json`).
- [`docs/fr/CI_CD_INTEGRATION.fr.md`](../../fr/CI_CD_INTEGRATION.fr.md) — guide d'intégration
  CI/CD et outil CLI (vectispire-cli).
- [`docs/fr/TICKETING_INTEGRATION.fr.md`](../../fr/TICKETING_INTEGRATION.fr.md) — synchronisation
  bidirectionnelle du ticketing (Jira, GitLab, GitHub, ServiceNow).
- [`docs/fr/NOTIFICATIONS_INTEGRATION.fr.md`](../../fr/NOTIFICATIONS_INTEGRATION.fr.md) —
  intégration des alertes et webhooks (Discord, Slack, Microsoft Teams, Mail).
- [`docs/fr/ATTACK_PATH_VISUALIZER.fr.md`](../../fr/ATTACK_PATH_VISUALIZER.fr.md) — heuristiques
  de chemins d'attaque et vues d'exposition.
