# 05 — Modularité et graphe des 14 crates

Vectispire 2.0.0 ne vérifie pas les frontières entre modules par des analyseurs de classpath à
l'exécution ou des règles ArchUnit : **Cargo, `deny.toml`, la visibilité Rust et des tests sur le
graphe de compilation imposent l'architecture à la compilation et lors de `cargo test`**. Une
dépendance interdite ne passe pas la compilation au lieu d'échouer en revue.

## Le DAG du workspace des 14 crates

```
vectispire-kernel       (vocabulaire socle, Secret, Instant, Lenient ; liste blanche ; wasm32)
   ▲           ▲
   │           └── vectispire-crypto (AEAD, Vault, Argon2id, Ed25519, X25519, P-256, RS256, RFC 3161)
   │
vectispire-contracts    (DTO de contrat & validateurs purs ; 0 crate ajouté au kernel ; wasm32)
   ▲           ▲
   │           └── vectispire-ui (Dioxus 0.7 wasm32 — JAMAIS domain ni sqlx)
   │
vectispire-domain-platform ──▶ vectispire-domain-findings ──▶ vectispire-domain-assessment ──▶ vectispire-domain-delivery
                                                                                                       │
                                    vectispire-domain (façade réexportant les 4 bandes) ◄──────────────┘
                                       ▲         ▲         ▲
                                       │         │         └── vectispire-verify (sans stockage, sans runtime, sans réseau)
                                       │         │
vectispire-storage (SEUL crate sqlx) ──┼───────┐ └── vectispire-scanning (exécuteurs, analyseurs — JAMAIS storage)
                                       │       │               ▲
                                       │       └── vectispire-server (plan de contrôle Axum & CLI)
                                       │                       ▲ (dev-dep uniquement)
                                       └─────── X ──── vectispire-agent (JAMAIS storage)
```

Chaque frontière de crate porte une garantie concrète de sécurité, de portabilité ou de compilation :

- **`vectispire-kernel`** ne contient que des types légers et compatibles `wasm32` (`wire_enum!`,
  `Lenient<T>`, `Secret`, `Instant`, `digest`, `text`, `jackson_json`).
- **`vectispire-contracts`** porte les vues et requêtes HTTP/UI ainsi que les validateurs purs
  partagés (analyseur de règles de checklist, grammaire d'URL de dépôt, règles sortantes), gardant
  `vectispire-ui` hors de portée des parseurs XML, zip, regex et X.509.
- **`vectispire-domain-{platform,findings,assessment,delivery}`** découpent le domaine métier pur
  en quatre bandes strictement ordonnées, réexportées de façon transparente sous
  **`vectispire-domain`**.
- **`vectispire-crypto`** repose uniquement sur `vectispire-kernel`, indépendant du domaine comme du
  stockage.
- **`vectispire-storage`** est le **seul** crate autorisé à dépendre de `sqlx`.
- **`vectispire-scanning`** et **`vectispire-agent`** lient `vectispire-domain` et
  `vectispire-crypto` (pour l'agent) sans **jamais** atteindre `vectispire-storage` ni aucun pilote
  SQL ([0003](decisions/0003-long-polling-for-agents.md)).
- **`vectispire-verify`** ne lie que `vectispire-domain`, `vectispire-crypto` et
  `vectispire-kernel` — ni SQL, ni runtime Tokio, ni pile HTTP, ni TLS.

## Mécanismes de garantie

### 1. Chaîne logistique et interdictions de dépendances (`vectispire-rust/deny.toml`)

`cargo deny check` s'exécute en CI (`.github/workflows/rust.yml`) et impose :

- **SQL confiné au stockage** : `sqlx`, `sqlx-core`, `sqlx-mysql` et `sqlx-postgres` sont restreints
  via `wrappers` à `vectispire-storage` (`diesel`, `sqlx-sqlite`, `tokio-postgres` et `mysql_async`
  sont bannis).
- **Stockage confiné au serveur** : `vectispire-storage` n'autorise que `vectispire-server` comme
  appelant.
- **Isolement du domaine et des bandes** : `vectispire-domain` n'est autorisé qu'à `storage`,
  `server`, `scanning`, `agent`, `ui` (dépendance de dev pour les tests hôte) et `verify`. Chaque
  crate de bande n'autorise que `vectispire-domain` et les bandes situées au-dessus.
- **Unicité de version et avis de sécurité** : `multiple-versions = "deny"` (avec justifications
  explicites dans `skip` pour les macros/transitives), `wildcards = "deny"`, `yanked = "deny"`,
  `unmaintained = "all"` et `sources` restreint à crates.io.

### 2. Graphes des bandes et des modules du domaine (`area_graph.rs` & `module_graph.rs`)

Dans `vectispire-domain/tests/` :

- **`area_graph.rs`** exécute `cargo metadata` (dépendances de développement incluses) et prouve :
  1. `each_area_depends_only_on_the_areas_below_it` : `platform` → `findings` → `assessment` →
     `delivery` est strictement unidirectionnel.
  2. `only_the_domain_takes_an_area_directly` : aucun crate du workspace hors des quatre bandes et
     de la façade `vectispire-domain` ne peut dépendre directement d'une bande, afin qu'un module
     puisse changer de bande sans casser les importations.
- **`module_graph.rs`** analyse chaque chemin `crate::` et `super::` à travers l'ensemble des **133
  modules de premier niveau du domaine** (57 dans `platform`, 42 dans `findings`, 20 dans
  `assessment`, 14 dans `delivery`) et applique l'algorithme des composantes fortement connexes de
  Tarjan. Sa liste d'exceptions `ALLOWED` est **vide** (**0 cycle**). Les vocabulaires partagés
  vivent dans des modules feuilles (`brand`, `day`, `notification_channel`, `ticket_provider`,
  `owasp_tag`, `target_view`) et les agrégateurs au-dessus (`evidence_bundle`, `scope_compliance`).

### 3. Tests d'empreinte et d'isolement du graphe

Chaque frontière critique pour la sécurité ou la taille du bundle WebAssembly dispose d'un test
automatisé par `cargo tree` toutes fonctionnalités activées :

| Fichier de test | Cible / Périmètre | Ce qu'il rejette |
|---|---|---|
| `vectispire-kernel/tests/light.rs` | `vectispire-kernel` & `vectispire-crypto` (`--all-features --target all`) | Tout crate hors de la liste blanche `KERNEL_GRAPH` (48 crates) ; tout crate domaine, stockage, runtime, regex ou réseau dans `crypto` |
| `vectispire-contracts/tests/footprint.rs` | `vectispire-contracts` (`--all-features --target all`) | Toute dépendance absente du graphe de `vectispire-kernel` (`x509-cert`, `quick-xml`, `miniz_oxide`, `regex`, `tokio`, `sqlx`, …) |
| `vectispire-ui/tests/footprint.rs` | `vectispire-ui` (`--target wasm32-unknown-unknown --edges normal,build --features web`) | Tout crate `vectispire-domain*`, `vectispire-storage` ou `sqlx` atteignant le graphe WASM du navigateur |
| `vectispire-verify/tests/footprint.rs` | `vectispire-verify` (`--all-features --target all`) | Tout pilote SQL, stockage, `tokio`, `hyper`, `reqwest`, `axum`, `rustls` ou `dioxus` |
| `vectispire-agent/tests/isolation.rs` | `vectispire-agent` & `vectispire-scanning` (`--all-features --target all`) | Tout chemin transitif vers `vectispire-storage`, `sqlx`, les pilotes MySQL/PostgreSQL/SQLite ou un ORM |

### 4. Discipline de visibilité et architecture en couches de `vectispire-server` (*extract → service → map*)

Les **14 crates** (bibliothèques comme binaires) activent `#![warn(unreachable_pub)]` en plus des
interdictions Clippy du workspace (`panic`, `unwrap_used`, `expect_used`). Ils activent aussi
les lints de conversion numérique et `allow_attributes` : une exception est un `#[expect]`, qui échoue
dès qu'elle n'excuse plus rien. Dans `vectispire-server`, `pub` est ce que nomment `main.rs` et les
suites d'intégration ; le reste est `pub(crate)`. Chaque route y suit un découpage strict en trois
temps, et `tests/layering.rs` refuse `vectispire_storage` dans tout fichier de `src/routes/`, sans
liste d'exceptions :

```
routes/* (extrait Caller<R, A> ou Scoped<R, A>, Path, Params, Body)
   └──► modules de service (services/*, forges/service, checklists/service/*)
           ├──► vectispire-domain (décisions et validations pures)
           └──► vectispire-storage (requêtes typées et transactions ; le texte SQL est un `SqlText`, construit de constantes)
   ◄── convertit Outcome / Failure en ApiResult<_> RFC 9457
```

Les opérations concurrentes par élément dans les services (vérifications KMS ou résumés de modèles)
passent par `crate::join_bounded` pour borner la concurrence tout en préservant l'ordre. La
couverture des routes est vérifiée mécaniquement par `tests/openapi.rs` (comparaison du routeur
`routes::api` avec `contracts/openapi.json`) et `tests/http.rs`
(`the_anonymous_operations_are_the_anonymous_routes` et `every_target_route_resolves_visibility`).
