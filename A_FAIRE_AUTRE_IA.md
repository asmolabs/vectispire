# Vectispire 2.0.0 (Rust) : travail à confier à une autre IA

État au 15/12/2026. La branche est `rust-2`, à jour sur GitHub au commit `f1eff2216`. Le dépôt de travail est
`/Users/asmolabs/orca/workspaces/vectispire/rust-2`.

Deux tâches sont prêtes à être confiées : **A. les captures d'écran** et **B. le lot H**. Elles ne se touchent
pas et peuvent tourner en parallèle. Chacune se fait dans **son propre worktree**, sur une branche partie de
`rust-2`, et chacune remet une branche à fusionner, sans push.

Les autres points restants ne sont pas pour une IA. Ils sont à la fin.

---

## Règles communes (à copier en tête de chaque brief)

**Lire d'abord** :
- `AGENTS.md` à la racine ;
- `vectispire-rust/README.md` ;
- l'agent `.claude/agents/rust-rewriter.md`.

**Outillage** : toutes les commandes cargo demandent `export PATH=/opt/homebrew/opt/rustup/bin:$PATH`.

**Docker** :
- Ne toucher qu'aux conteneurs `vectispire-rust-test-*` et `vectispire-rust-agent-test-*`.
- Ne jamais toucher `vectispire-db`, ni aucun `vcjemeppe-*`, ni aucun volume Docker.
- Pas de `pkill` par motif : arrêter uniquement ses propres processus, par leur identifiant.
- Ne pas redémarrer OrbStack pendant qu'une autre campagne tourne. Une campagne quatre bases tourne en ce moment sur
  `rust-2` : ne pas toucher au checkout `rust-2`.

**Répertoire de build** : le placer sur le SSD externe pour ménager le disque du Mac :

```bash
mkdir -p "/Volumes/Mac Os External/vectispire-targets/<nom-de-la-tâche>"
ln -s "/Volumes/Mac Os External/vectispire-targets/<nom-de-la-tâche>" vectispire-rust/target
```

**Interdits** :
- Ne jamais mentionner Civadis. L'accent bleu s'appelle « Azur ».
- Pas de push, pas de tag.

**Commits** : messages en anglais neutre, terminés par la ligne
`Co-Authored-By: <le modèle utilisé> <noreply@anthropic.com>`.

**Documentation** : `docs/fr/` et `docs/en/` (et `docs-site/`) évoluent ensemble, toujours dans les deux langues.

**Contrôles avant de rendre la main** (depuis `vectispire-rust/`) :

```bash
cargo fmt --all -- --check
cargo clippy -p vectispire-ui --target wasm32-unknown-unknown -- -D warnings
cargo clippy --workspace --all-targets --features vectispire-server/db-tests,vectispire-server/vault-tests,vectispire-server/clamav-tests,vectispire-server/agent-docker-tests,vectispire-scanning/docker-tests,vectispire-scanning/k8s-tests -- -D warnings
cargo test --workspace --no-fail-fast
python3 scripts/check-doc-links.py        # depuis la racine du dépôt
```

Si le serveur ou le stockage change, la campagne sur les quatre bases est aussi requise. Lancer les bases l'une après
l'autre, chacune avec son propre `VECTISPIRE_TEST_RUN` :

```bash
VECTISPIRE_TEST_RUN=$(printf '%08x%06x' $(date +%s) $RANDOM) ./scripts/test-databases.sh mysql --no-fail-fast
```

Faire de même avec `mysql84`, `postgres17` et `postgres19`.

---

## A. Captures de tous les écrans de l'interface Rust

**But.** Le guide utilisateur (`docs-site/`) montre encore les captures de l'ancienne interface Angular. Il y en a 47
dans `docs-site/assets/screens/en/` et autant dans `fr/`, citées environ 94 fois dans `docs-site/**.md`. Il faut les
remplacer par des captures de l'interface Rust (Dioxus) et ajouter les écrans qui manquent.

**Périmètre.**
- **Les 45 écrans du menu**, dont la liste fait foi dans `crates/vectispire-ui/tests/menu.rs`, plus les pages de
  détail importantes : une issue, un scan, un dépôt, une image, un projet, une checklist.
- **En français et en anglais.**
- **En thème sombre pour les écrans principaux** : tableau de bord, issues, détail d'une issue, détail d'un scan.
  Ces captures sont nommées `*-dark.png`.
- Les noms de fichiers existants sont gardés quand l'écran existe toujours, pour ne casser aucun lien.

**Données de démonstration.**
- Des données réalistes, jamais d'écrans vides : plusieurs dépôts et images, des issues de chaque sévérité, des
  scans terminés, des verdicts de la barrière, des projets avec checklists, des comptes de plusieurs rôles.
- `scripts/test-browser.sh` montre déjà comment démarrer le plan de contrôle sur MySQL avec l'interface servie
  (`VECTISPIRE_UI_DIR`) et comment amorcer des données. S'en inspirer et l'étendre dans un script dédié, par exemple
  `scripts/screenshots.sh` avec Playwright, réutilisable à chaque version. Ne pas faire les captures à la main.
- Le nom de l'installation est neutre (par exemple « Démo »). Aucun nom de client ou d'organisation réelle.

**Captures.**
- Largeur fixe (1440 × 900 par exemple), même zoom partout, sans curseur ni bulle de survol.
- Images optimisées (PNG compressé), une taille totale raisonnable.

**Doc.**
- Mettre à jour les pages de `docs-site/` qui citent les anciennes captures, en fr et en en.
- Ajouter les écrans nouveaux là où ils sont décrits.
- `python3 scripts/check-doc-links.py` doit passer, avec 0 lien cassé.

**Fini quand :**
- toutes les captures Angular sont remplacées ;
- le script les régénère d'une commande ;
- les liens passent ;
- une branche est prête avec un commit propre.

---

## B. Lot H : deux derniers points sur l'écran d'une issue

**Contexte.** Le lot H est fait (`306b27b98`) : l'outil de chaque issue, la page complète d'une issue, les exports
complets. Il reste deux points.

1. **La sortie brute du scanner depuis une issue.**
   - Chaque scan garde la sortie brute de ses scanners, signée et compressée (décision
     `docs/architecture/fr/decisions/0049-each-scan-keeps-its-evidence.md`).
   - La page d'une issue (`crates/vectispire-ui/src/pages/issues.rs`) doit proposer de voir ou télécharger la sortie
     brute du scanner qui l'a détectée, pour le scan le plus récent où elle apparaît.
   - **Avant d'écrire, vérifier** ce qui existe déjà :
     - les routes de preuve d'un scan côté serveur ;
     - leur visibilité : une issue d'un autre compte doit répondre **404, jamais 403**, via `Visibility` ;
     - les tests `render_scan_evidence.rs`.
   - Réutiliser la route existante si elle suffit. Sinon, ajouter une route avec son contrôle de visibilité et le test
     de couverture d'autorisation.
   - Une étape absente doit apparaître comme absente, jamais comme une sortie vide (décision 0007).
2. **Le bouton « copier le JSON »**, puis un **essai à la main de l'écran**.
   - Le composant `JsonCopy` existe déjà dans le bloc « toutes les données » de la page d'une issue.
   - Vérifier qu'il marche dans un vrai navigateur : copie réussie, refus du presse-papiers signalé, clavier et lecteur
     d'écran.
   - Corriger ce qui ne va pas, et ajouter un test dans `crates/vectispire-ui/tests/` si un comportement manque.
   - L'essai à la main consiste à démarrer l'application, ouvrir une issue réelle et parcourir la page en fr et en en,
     en clair et en sombre. Noter ce qui a été vu dans le rapport final.

Si l'API change, régénérer `contracts/openapi.json`, et lancer le job `api-compat` en local
(`scripts/api-compat.sh`).

**Fini quand :**
- les deux points sont faits et testés ;
- les contrôles communs et la campagne quatre bases sont verts ;
- la doc fr/en est à jour ;
- une branche est prête.

---

## Ce qui reste et n'est pas pour une IA

| Point | Qui |
|---|---|
| Accord pour pousser le tag `v2.0.0-rc.1` (après CI, ZAP et campagne verts) | toi |
| Déplacer la VM OrbStack sur le SSD (réglages d'OrbStack, quand plus rien ne tourne) | toi |
| Répétition de `vectispire migrate` sur une vraie base Java 1.0 | toi |
| Chart Helm installé dans un vrai cluster | toi |
| Passage au lecteur d'écran (VoiceOver ou NVDA) par une personne | toi |
| Test d'intrusion indépendant | prestataire externe |

En cours de mon côté, sans action de ta part :
- le scan ZAP sur GitHub (correctif `f1eff2216`) ;
- la CI de `rust-2` ;
- la campagne quatre bases.
