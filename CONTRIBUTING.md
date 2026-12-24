# Contributing to Vectispire

Vectispire watches other people's software supply chain, so a defect in it is a defect in what it
was trusted to see. This page says what a contribution has to carry to be merged — and why each
rule exists, since most of them were written after the mistake they prevent.

*Une version française suit.*

---

## Before you start

- **A vulnerability is not an issue.** Report it privately as [SECURITY.md](SECURITY.md) describes;
  a public issue is a disclosure before anyone could fix it.
- **Open an issue before a large change.** A new scanner, a new module, a schema change or a new
  route deserves a few lines of discussion first: the [decision register](docs/architecture/en/decisions/)
  may already record why it was rejected, and a pull request that reverses a decision has to
  argue with that decision, not ignore it.
- **Read [`AGENTS.md`](AGENTS.md) and [`vectispire-rust/ARCHITECTURE.md`](vectispire-rust/ARCHITECTURE.md).**
  They are written for anyone changing the code, human or not, and they list the traps that have
  already cost this project data.

Small fixes — a typo, a broken link, a test that pins an existing behaviour — need none of this.
Send them.

## Building it

| | |
|---|---|
| Rust | toolchain pinned by `vectispire-rust/rust-toolchain.toml` (`1.99.1`), plus `wasm32-unknown-unknown` and `dx` for the UI |
| Docker | required: the integration suites run on real MySQL and PostgreSQL containers, and every scanner runs in one |

```bash
cd vectispire-rust
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
scripts/test-databases.sh mysql      # mysql | mysql84 | postgres17 | postgres19 | cross
```

A suite that cannot reach its database **fails**; it does not skip. That is deliberate — a suite
that skips itself reports green without having checked anything — so a red build without Docker
is not a flake.

## What a pull request carries

**Target `develop`.** `main` only moves by fast-forward to a commit whose pipeline is green, and
its history is linear: a pull request is rebased, not merged.

**One logical change per commit**, in the repository's style:

```
fix(area): what is now true, in one line

What was wrong, what changed, and how it was verified — the command that
was run and what it said.
```

`feat`, `fix`, `docs`, `test`, `refactor`, `chore` — `git log` shows the register.

**Tests that fail without your change.** Before sending a test, remove the guard it pins or flip
the condition, and check that the test goes red. A test that stays green without the code it is
about pins nothing, and this project has shipped several.

**Documentation in both languages.** A change of behaviour updates `docs-site/` and `docs/` in
English **and** French in the same pull request. If you do not write one of the two, say so in the
pull request and somebody will — but do not leave it silently out of step.

```bash
python3 scripts/check-doc-links.py && python3 scripts/check-doc-facts.py
```

**Comments that say why.** A comment restating the line below it is noise; one naming the defect a
guard prevents, or the alternative that failed, is what stops the next person from removing it.

## Rules the build enforces

These fail the pipeline, so knowing them saves a round trip:

- **Crate graph and module boundaries** — enforced by `cargo-deny` (`vectispire-rust/deny.toml`),
  `area_graph.rs` and `module_graph.rs`. `vectispire-storage` is the only crate allowed to depend on
  `sqlx`, `vectispire-ui` depends only on `vectispire-contracts` + `vectispire-kernel`, and
  `vectispire-agent` cannot depend on storage at compile time.
- **Authorization coverage** — `every_target_route_resolves_visibility`. Every route naming a target
  resolves its caller's `Visibility` and refuses with **404, never 403**: a refusal
  must look like an absence. A new route takes its caller as `Scoped<R>`, which resolves it as the request
  is admitted; the test reads that from the router's types. Being signed in is not the same as being allowed to see *this* repository.
- **Migrations** — the native SQL schema (`V1`–`V14`) lives in `vectispire-rust/crates/vectispire-storage/schema/`,
  run by `vectispire upgrade-schema` and checked across both MySQL and PostgreSQL.
- **The API contract** — `contracts/openapi.json` (kept aligned by `crates/vectispire-server/tests/openapi.rs`
  and `vectispire-rust/scripts/api-compat.sh`):

  ```bash
  cd vectispire-rust && VECTISPIRE_REGENERATE_CONTRACT=1 cargo test -p vectispire-server --test openapi --locked
  ```

- **Dependency verification** — `cargo deny check` against `vectispire-rust/deny.toml` and `Cargo.lock`.
- **Secrets** — Gitleaks scans the full history. A test fixture shaped like a secret carries a
  trailing `# gitleaks:allow` / `// gitleaks:allow` and a comment saying the value is invented.

## Two things that look harmless and are not

- **An issue's fingerprint is a data contract.** Changing a rule id, a finding type or the way a
  path is normalized resolves every existing issue and recreates it, losing all triage on every
  installation — silently. Such a change needs a migration of the fingerprints, and a sentence in
  the pull request saying so.
- **A scanner that fails returns absent, never empty.** An empty list means "ran and found
  nothing", which closes the backlog
  ([decision 0007](docs/architecture/en/decisions/0007-none-is-not-an-empty-list.md)).

## The repository is public

No customer, employer or real project names in fixtures, comments or examples — use
`org.example` and invented names. A commit fixing a vulnerability says what is fixed, not how to
exploit the version before it.

## AI assistance

The maintainer uses **Claude** (Anthropic) and **Gemini** (Google) for implementation,
documentation, reviews and security audits. If you use an AI assistant for a contribution, disclose
it in the pull request: everything entering the repository remains its author's responsibility and
must pass the same checks and review as hand-written code.

## Licence

Vectispire is licensed under the [Apache License 2.0](LICENSE). By submitting a contribution you
agree that it is licensed under the same terms, as section 5 of the licence provides. There is no
separate contributor agreement to sign.

## Cutting a release

The project has one maintainer, so the procedure is written here and implemented by `.github/workflows/release-rust.yml`:

1. The `rust` and `zap-rust` / `precision` checks are green.
2. The release notes (`vectispire-rust/release-notes/<version>.{en,fr}.md` and `docs-site/reference/release-notes{,.fr}.md`)
   have the version's section in both languages.
3. Tag the verified commit `v2.Y.Z` and push the tag (`release-rust.yml` builds cold, signs with Sigstore keyless,
   verifies its own signature and publishes; a patch tag changing SQL migrations is refused per ADR 0047).
4. Check the published images with `cosign verify` and update `SECURITY.md`'s supported-versions table.

## Conduct

Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

---
---

# Contribuer à Vectispire

Vectispire surveille la chaîne d'approvisionnement logicielle des autres : un défaut chez lui est un
défaut dans ce qu'on lui a confié de voir. Cette page dit ce qu'une contribution doit apporter pour
être intégrée — et pourquoi chaque règle existe, puisque la plupart ont été écrites après l'erreur
qu'elles empêchent.

## Avant de commencer

- **Une vulnérabilité n'est pas un ticket.** Signalez-la en privé comme le décrit
  [SECURITY.md](SECURITY.md) ; un ticket public est une divulgation avant que quiconque ait pu
  corriger.
- **Ouvrez un ticket avant un changement important.** Un nouveau scanner, un nouveau module, un
  changement de schéma ou une nouvelle route méritent quelques lignes de discussion d'abord : le
  [registre des décisions](docs/architecture/fr/decisions/) dit peut-être déjà pourquoi l'idée a été
  écartée, et une pull request qui revient sur une décision doit argumenter contre elle, pas
  l'ignorer.
- **Lisez [`AGENTS.md`](AGENTS.md) et [`vectispire-rust/ARCHITECTURE.md`](vectispire-rust/ARCHITECTURE.md).**
  Ils sont écrits pour quiconque modifie le code, humain ou non, et recensent les pièges qui ont
  déjà coûté des données à ce projet.

Les petites corrections — une coquille, un lien cassé, un test qui fige un comportement existant —
n'ont besoin de rien de tout cela. Envoyez-les.

## Construire

| | |
|---|---|
| Rust | chaîne épinglée par `vectispire-rust/rust-toolchain.toml` (`1.99.1`), plus `wasm32-unknown-unknown` et `dx` |
| Docker | nécessaire : les suites d'intégration tournent sur de vrais serveurs MySQL et PostgreSQL, et chaque scanner tourne dans un conteneur |

```bash
cd vectispire-rust
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
scripts/test-databases.sh mysql      # mysql | mysql84 | postgres17 | postgres19 | cross
```

Une suite qui ne joint pas sa base **échoue** ; elle ne se saute pas. C'est délibéré — une suite qui
se saute elle-même affiche vert sans rien avoir vérifié — donc un build rouge sans Docker n'est pas
un aléa.

## Ce qu'une pull request apporte

**Ciblez `develop`.** `main` n'avance que par avance rapide vers un commit dont le pipeline est
vert, et son historique est linéaire : une pull request est rebasée, pas fusionnée.

**Un changement logique par commit**, dans le style du dépôt :

```
fix(zone): ce qui est vrai désormais, en une ligne

Ce qui n'allait pas, ce qui a changé, et comment c'est vérifié — la
commande lancée et ce qu'elle a répondu.
```

`feat`, `fix`, `docs`, `test`, `refactor`, `chore` — `git log` montre le registre.

**Des tests qui échouent sans votre changement.** Avant d'envoyer un test, retirez la garde qu'il
fige ou inversez la condition, et vérifiez qu'il passe au rouge. Un test qui reste vert sans le code
qu'il concerne ne fige rien, et ce projet en a livré plusieurs.

**La documentation dans les deux langues.** Un changement de comportement met à jour `docs-site/`
et `docs/` en anglais **et** en français dans la même pull request. Si vous n'écrivez pas l'une des
deux, dites-le dans la pull request et quelqu'un s'en chargera — mais ne la laissez pas désynchronisée
en silence.

```bash
python3 scripts/check-doc-links.py && python3 scripts/check-doc-facts.py
```

**Des commentaires qui disent pourquoi.** Un commentaire qui répète la ligne suivante est du bruit ;
celui qui nomme le défaut qu'une garde empêche, ou l'alternative qui a échoué, est ce qui empêche la
personne suivante de la retirer.

## Les règles que le build applique

Elles font échouer le pipeline ; les connaître évite un aller-retour :

- **Graphe des crates et frontières de modules** — appliqués par `cargo-deny` (`vectispire-rust/deny.toml`),
  `area_graph.rs` et `module_graph.rs`. `vectispire-storage` est la seule crate autorisée à dépendre de
  `sqlx`, `vectispire-ui` ne dépend que de `vectispire-contracts` + `vectispire-kernel`, et
  `vectispire-agent` ne peut pas dépendre du stockage à la compilation.
- **Couverture de l'autorisation** — `every_target_route_resolves_visibility`. Une route qui nomme une cible
  résout la `Visibility` de son appelant et refuse par **404, jamais 403** : un refus doit ressembler à une absence.
  Une nouvelle route prend son appelant comme `Scoped<R>`, qui la résout à l'admission de la requête ; le test le lit
  dans les types du routeur.
  Être connecté n'est pas être autorisé à voir *ce* dépôt.
- **Migrations** — le schéma SQL natif (`V1`–`V14`) vit dans `vectispire-rust/crates/vectispire-storage/schema/`,
  appliqué par `vectispire upgrade-schema` et vérifié sur MySQL comme sur PostgreSQL.
- **Le contrat d'API** — `contracts/openapi.json` (maintenu par `crates/vectispire-server/tests/openapi.rs`
  et `vectispire-rust/scripts/api-compat.sh`) :

  ```bash
  cd vectispire-rust && VECTISPIRE_REGENERATE_CONTRACT=1 cargo test -p vectispire-server --test openapi --locked
  ```

- **Vérification des dépendances** — `cargo deny check` contre `vectispire-rust/deny.toml` et `Cargo.lock`.
- **Secrets** — Gitleaks parcourt tout l'historique. Une donnée de test qui a la forme d'un secret
  porte un `// gitleaks:allow` / `# gitleaks:allow` et un commentaire disant que la valeur est inventée.

## Deux choses qui ont l'air anodines et ne le sont pas

- **L'empreinte d'une issue est un contrat de données.** Changer un identifiant de règle, un type
  de constat ou la normalisation d'un chemin résout toutes les issues existantes et les recrée, en
  perdant tout le triage sur chaque installation — en silence. Un tel changement demande une
  migration des empreintes, et une phrase dans la pull request qui le dit.
- **Un scanner qui échoue renvoie absent, jamais vide.** Une liste vide veut dire « a tourné et n'a
  rien trouvé », ce qui ferme le backlog
  ([décision 0007](docs/architecture/fr/decisions/0007-none-is-not-an-empty-list.md)).

## Le dépôt est public

Aucun nom de client, d'employeur ou de projet réel dans les données de test, les commentaires ou les
exemples — utilisez `org.example` et des noms inventés. Un commit qui corrige une vulnérabilité dit
ce qui est corrigé, pas comment exploiter la version d'avant.

## Assistance par IA

Le mainteneur utilise **Claude** (Anthropic) et **Gemini** (Google) pour l'implémentation, la
documentation, les revues et les audits de sécurité. Si vous utilisez un assistant IA dans une
contribution, signalez-le dans la pull request : ce qui entre dans le dépôt reste sous la
responsabilité de son auteur et doit passer les mêmes contrôles et revues qu'un code écrit à la main.

## Licence

Vectispire est distribué sous [licence Apache 2.0](LICENSE). En soumettant une contribution, vous
acceptez qu'elle soit placée sous les mêmes conditions, comme le prévoit la section 5 de la licence.
Il n'y a pas d'accord de contribution séparé à signer.

## Publier une version

Le projet a un seul mainteneur : la procédure est portée par `.github/workflows/release-rust.yml` :

1. Les contrôles `rust` (`zap-rust` et `precision` inclus) sont verts.
2. Les notes de version (`vectispire-rust/release-notes/<version>.{en,fr}.md` et `docs-site/reference/release-notes{,.fr}.md`)
   ont la section de la version dans les deux langues.
3. Taguer le commit vérifié `v2.Y.Z` et pousser le tag (`release-rust.yml` construit à froid, signe avec Sigstore sans
   clé, vérifie sa propre signature et publie ; un tag correctif qui change les migrations SQL est refusé per ADR 0047).
4. Vérifier les images publiées avec `cosign verify` et mettre à jour `SECURITY.md`.

## Conduite

Toute personne qui participe suit le [Code de conduite](CODE_OF_CONDUCT.md).
