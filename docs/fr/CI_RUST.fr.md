# Le pipeline de l'implémentation Rust

*English version: [`docs/en/CI_RUST.md`](../en/CI_RUST.md).*

L'implémentation Rust de [`vectispire-rust/`](../../vectispire-rust/) est vérifiée par son propre workflow,
[`.github/workflows/rust.yml`](../../.github/workflows/rust.yml), à chaque push sur `rust-2` et à chaque pull
request qui touche l'arbre Rust. Chaque `uses:` est épinglé sur un commit, chaque image sur une empreinte, et
chaque outil cargo sur la version que nomme [`security/tools.txt`](../../vectispire-rust/security/tools.txt).
Chaque job tourne sans `vectispire-java/` : l'arbre Rust se suffit. Les raisons de chaque job sont dans le
commentaire qui le précède, dans le workflow.

## Les jobs

| Job | Ce qu'il exécute |
|---|---|
| `secrets` | gitleaks sur l'historique poussé, avec le `.gitleaks.toml` du dépôt |
| `api-compat` | le `contracts/openapi.json` commité contre le dernier tag `v2.*`, qui refuse un changement cassant pour un client sauf si `contracts/accepted-breaks.txt` en donne la raison |
| `checks` | le formatage, clippy avec chaque avertissement en erreur, la compilation de toutes les cibles, les tests sans base de données, `cargo deny` et les trois SBOM CycloneDX |
| `vulnerabilities` | Grype sur ces SBOM, le même Grype que celui avec lequel l'agent audite les cibles |
| `browser` | l'interface construite pour le navigateur avec dx et précompressée (`.br`, `.gz` à côté de chaque fichier, que le plan de contrôle sert au navigateur qui les accepte), le module tenu à deux budgets de taille — brut et brotli, ce que télécharge un visiteur —, puis la suite navigateur (axe-core compris) |
| `databases` | les suites de stockage et HTTP sur MySQL 9.4 et 8.4, PostgreSQL 17 et 19, et une base Java convertie d'un moteur à l'autre (`scripts/test-databases.sh`) |
| `coverage` | la couverture des tests sans base et des suites sur MySQL 9.4, par crate — ci-dessous |
| `kubernetes`, `docker` | les exécuteurs de l'agent contre k3s et contre un vrai démon Docker |
| `vault`, `clamav` | la garde des clés contre un vrai Vault, l'antivirus contre un vrai clamd |
| `image` | les deux images construites et démarrées contre une vraie MySQL |
| `restore`, `upgrade-drill` | une sauvegarde restaurée avec ses clés ; les données de la version précédente relues par ce commit |
| `previous-agent` | l'agent de la version précédente contre le plan de contrôle de ce commit |

**La précision mesurée** a son propre workflow, [`.github/workflows/precision.yml`](../../.github/workflows/precision.yml) :
les scanners, lancés par l'exécuteur livré, sur OWASP Benchmark, Juice Shop et WebGoat à des commits épinglés, notés
contre leur vérité terrain ([`vectispire-rust/precision/`](../../vectispire-rust/precision/README.md)). Chaque semaine
depuis la branche par défaut, sur les push et pull requests qui touchent le crate de scan, les règles ou la vérité
terrain, et à la main ; `release-rust.yml` le lance aussi et joint le rapport signé à la release. Un benchmark
impossible à récupérer le fait échouer.

## Couverture

Le job `coverage` instrumente une seule compilation avec
[cargo-llvm-cov](https://github.com/taiki-e/cargo-llvm-cov) (version de `tools.txt`, sur le composant
`llvm-tools` de la chaîne d'outils), lance `cargo test --workspace`, puis `scripts/test-databases.sh mysql`, et
rapporte ce qu'ils ont exécuté :

- le rapport HTML et le résumé JSON, dans l'artefact `rust-coverage`, gardé 30 jours ;
- un tableau par crate (lignes, lignes couvertes, pourcentage de lignes et de fonctions) dans le résumé du
  job, écrit par [`scripts/coverage-summary.py`](../../vectispire-rust/scripts/coverage-summary.py).

Les sources de test (`tests/`, `tests.rs`) sont exclues des chiffres. Un test qui échoue fait échouer le job.

### Des planchers qui ne font que monter

[`coverage-floors.txt`](../../vectispire-rust/coverage-floors.txt) porte un plancher par crate, la
couverture de lignes sous laquelle ce crate ne peut pas descendre — `vectispire-ui 42.0`, une ligne
chacun. Le job échoue quand :

- la couverture de lignes mesurée d'un crate est sous son plancher ;
- un crate mesuré n'a pas de plancher (un nouveau crate apporte le sien dans le commit qui l'ajoute) ;
- un plancher nomme un crate qui n'a pas été mesuré (un crate renommé ou supprimé emporte son plancher).

Le code hors des crates (`other`) n'a pas de plancher. Les planchers ont été fixés le 14/12/2026 à partir
d'une mesure locale complète, chacun environ un point sous le chiffre mesuré, pour que le bruit d'une
exécution ne fasse pas échouer une pull request.

**Un plancher ne fait que monter.** En relever un est un commit d'une ligne : le nouveau chiffre, rien
d'autre. Avant la mesure, le job compare le fichier à la base de la pull request (ou au commit d'avant le
push) avec `coverage-summary.py --previous`, et échoue quand :

- un plancher a baissé sans commentaire `# lowered: <pourquoi>` sur sa ligne — une raison recopiée de la
  version précédente ne compte pas, chaque baisse dit la sienne ;
- le plancher d'un crate a disparu sans ligne `# retired: <crate> <pourquoi>`.

La même étape lance les tests du script lui-même (`scripts/test_coverage_floors.py`). Un commit de base
que le checkout ne trouve pas fait échouer l'étape plutôt que de sauter la comparaison.

La même mesure sur une machine, depuis `vectispire-rust/` :

```bash
security/install-tools.sh cargo-llvm-cov && export PATH="$(security/install-tools.sh --bin):$PATH"
rustup component add llvm-tools-preview
eval "$(cargo llvm-cov show-env --sh)"
cargo llvm-cov clean --workspace
cargo test --workspace
scripts/test-databases.sh mysql
cargo llvm-cov report --ignore-filename-regex '/(tests|benches|examples)/|/tests\.rs$' --json --summary-only --output-path coverage/summary.json
python3 scripts/coverage-summary.py coverage/summary.json --floors coverage-floors.txt
# coverage-floors.txt n'a-t-il fait que monter depuis rust-2 ?
git show rust-2:vectispire-rust/coverage-floors.txt > /tmp/floors-before.txt
python3 scripts/coverage-summary.py --floors coverage-floors.txt --previous /tmp/floors-before.txt
```

La compilation instrumentée occupe son propre répertoire de cibles, en plus de l'habituel. Vérifiez l'espace
disque libre avant de la lancer.
