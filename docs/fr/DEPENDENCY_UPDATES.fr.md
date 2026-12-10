# En combien de temps une dépendance vulnérable est remplacée — l'implémentation Rust

*English version: [`docs/en/DEPENDENCY_UPDATES.md`](../en/DEPENDENCY_UPDATES.md).*

L'implémentation Rust de [`vectispire-rust/`](../../vectispire-rust/) est faite de deux binaires — le plan
de contrôle et l'agent — et de l'interface compilée en WebAssembly. Chacun embarque quelque trois cents
crates écrites par d'autres. Cette page dit comment une faiblesse dans l'une d'elles est trouvée, et
**combien de temps elle peut rester livrée une fois connue** : les délais qu'OWASP ASVS 5.0 demande à un
projet d'écrire (V15.1.1) et de tenir (V15.2.1).

## Ce qui est vérifié, et où

| Quoi | Lu dans | Vérifié par |
|---|---|---|
| Chaque crate que l'espace de travail résout, à sa version exacte | `vectispire-rust/Cargo.lock`, commité | chaque build (`--locked`) : une résolution qui a bougé échoue |
| Les avis publiés (RustSec), les crates retirées (*yanked*) et non maintenues, les licences, les sources, les crates interdites dans une couche (`sqlx` hors du stockage) | `Cargo.lock` face à la base RustSec du jour | `cargo deny check` (`vectispire-rust/deny.toml`), job `checks` de `.github/workflows/rust.yml`, à chaque push et à chaque pull request |
| L'inventaire de ce qui est livré (V15.1.2) | le plan de contrôle et l'agent pour `x86_64-unknown-linux-gnu`, l'interface pour `wasm32-unknown-unknown`, dépendances de build exclues | `cargo cyclonedx` à la version qu'épingle `vectispire-rust/security/tools.txt`, même job : trois SBOM CycloneDX 1.5 conservés 30 jours comme artefact `rust-sbom` ; un SBOM sans composant fait échouer le job |
| Les vulnérabilités corrigeables de ce qui est livré, d'après les avis de GitHub et la NVD autant que RustSec | les trois SBOM | Grype, épinglé par empreinte sur celui dont l'agent audite les cibles (`vectispire_agent::scanning::images::GRYPE`), job `vulnerabilities` du même workflow : tout le tableau affiché, le job en échec sur un avis élevé ou critique corrigeable |

`cargo deny` fait échouer le job sur tout avis non accepté dans `deny.toml` : un avis publié contre une
crate déjà livrée rend rouge l'exécution suivante, où qu'elle tourne. Il n'existe aucun état où un avis
connu est vert sans décision écrite. Grype n'échoue que sur un avis élevé ou critique corrigeable ; un avis
moyen ou faible qu'il est seul à signaler figure dans son tableau, pour qui le lit. Le côté Java est tenu par
Grype sur ses propres SBOM ([`ci.yml`](../../.github/workflows/ci.yml), job `vulnerabilities`) et n'est pas
l'objet de cette page.

## Délais

Le délai court à partir de la **publication** de l'avis — le jour où `cargo deny` le signale pour la
première fois — et non du jour où quelqu'un lit l'exécution rouge. La sévérité est le score CVSS de l'avis
quand il en a un, sinon la catégorie RustSec lue avec les mêmes mots.

| Avis | Une version corrigée existe | Remplacée sur la branche livrée sous | Sinon |
|---|---|---|---|
| Critique (CVSS ≥ 9,0), ou exploité activement | oui | **7 jours** | une version est publiée pour elle, sans attendre la suivante |
| Élevé (7,0 – 8,9) | oui | **30 jours** | |
| Moyen (4,0 – 6,9) | oui | **90 jours** | |
| Faible (< 4,0), informatif | oui | la prochaine mise à jour des dépendances, au plus **180 jours** | |
| quelconque | non | — | une entrée dans `ignore` de `deny.toml`, avec la raison pour laquelle la faiblesse n'atteint pas Vectispire **et** la date de sa relecture — au plus 90 jours plus tard ; sans raison, pas d'entrée |
| Non maintenue (RustSec `unmaintained`) | — | remplacée sous **180 jours** | la même entrée écrite, relue tous les 90 jours |
| Version retirée (*yanked*) | — | quittée au prochain build qui touche `Cargo.lock`, au plus **30 jours** | |

Un avis accepté est une décision consignée à côté du code, jamais une vérification réduite au silence.
`deny.toml` n'en ignore aucun aujourd'hui : le dernier, `RUSTSEC-2023-0071` (`rsa`, via `sqlx-mysql`), vu
pour la première fois le 2026-12-05, a été clos le 2026-12-10 par le passage à sqlx 0.9, dont le pilote
MySQL utilise rsa 0.10, la version corrigée.

**Les versions en double sont refusées aussi** (`multiple-versions = "deny"`) : une deuxième version d'une
crate, c'est un deuxième code à auditer. Une exception est une entrée `skip` de `deny.toml` qui nomme la
version et la dépendance qui l'y retient, retirée dès que cette dépendance bouge.

**Hors avis**, les dépendances bougent au moins **une fois par trimestre** (`cargo update` dans les
intervalles semver que déclare `Cargo.toml`, toute la suite et les quatre serveurs de base de données verts
avant fusion), et une version majeure est adoptée quand sa précédente ne reçoit plus de correctifs de
sécurité. Une crate n'est ajoutée qu'avec la raison de son besoin, sa licence et sa maintenance écrites à
côté d'elle dans `Cargo.toml` (`vectispire-rust/ARCHITECTURE.md`, « OWASP, as a design constraint »).

## Pas encore couvert

- **Dependabot ne surveille pas l'arbre Rust** : `.github/dependabot.yml` est lu sur la branche par défaut,
  et l'implémentation Rust vit sur sa propre branche. Jusqu'à la fusion, c'est `cargo deny` dans `rust.yml`,
  exécuté à chaque push et à chaque pull request, qui trouve un avis ; une entrée `cargo` rejoint
  `dependabot.yml` avec la fusion.
- **Pas d'exécution planifiée** : une branche calme n'est vérifiée que lorsqu'on y pousse. Le nightly qui
  lance `cargo deny` sur un `Cargo.lock` inchangé arrive lui aussi avec la fusion.
- **Jamais exécuté encore** : rien de la branche Rust n'a été poussé, `rust.yml` n'a donc pas tourné ;
  `cargo deny` et Grype sur les trois SBOM ont été lancés à la main.
- **Rien ne compte les jours d'un avis moyen ou faible que seul Grype signale**, ni ne vérifie que la mise à
  jour trimestrielle a eu lieu.
