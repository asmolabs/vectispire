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
| `checks` | le formatage, clippy avec chaque avertissement en erreur, la compilation de toutes les cibles, les tests sans base de données, `cargo deny`, la vérification du registre ASVS (`python3 vectispire-rust/security/asvs/register.py --check` et `python3 scripts/check-asvs-published.py`) et les trois SBOM CycloneDX |
| `vulnerabilities` | Grype sur ces SBOM, le même Grype que celui avec lequel l'agent audite les cibles |
| `browser` | clippy wasm32 pour le navigateur (`cargo clippy -p vectispire-ui --target wasm32-unknown-unknown --features web --locked -- -D warnings`), l'interface construite pour le navigateur avec dx et précompressée (`.br`, `.gz` à côté de chaque fichier, que le plan de contrôle sert au navigateur qui les accepte), le module tenu à deux budgets de taille — brut et brotli, ce que télécharge un visiteur —, puis la suite navigateur (axe-core compris) |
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

**Le tag d'une release est la version de son workspace, suffixe compris.** `release-rust.yml` refuse `v2.0.0-rc.1`
sur un arbre dont le `Cargo.toml` dit `2.0.0`, et l'inverse : une candidate qui annoncerait la version finale ne
pourrait pas en être distinguée dans un journal, un événement SIEM, l'annonce d'un agent ou un dossier de
transparence. Entre deux candidates, `rust-2` porte la version de la suivante (`2.0.0-rc.1`, puis `2.0.0-rc.2`…),
et la release finale fixe `2.0.0`.

## DAST (OWASP ZAP)

**Un scan dynamique automatisé du plan de contrôle en fonctionnement**, dans son propre workflow,
[`.github/workflows/zap-rust.yml`](../../.github/workflows/zap-rust.yml), qui lance
[`vectispire-rust/scripts/zap-scan.sh`](../../vectispire-rust/scripts/zap-scan.sh) — le `zap` nocturne de Java
(`scripts/zap-baseline.sh`) repris, et complété de la moitié active que Java laisse de côté :

1. l'image de ce commit sur une MySQL 9.4 neuve, sur un réseau Docker `--internal` : rien de ce que le scan injecte
   ne peut faire sortir le serveur de ce réseau ;
2. des comptes de sept rôles (superutilisateur, administrateur, RSSI, référent sécurité, deux comptes ordinaires,
   auditeur, lecteur du journal d'audit), connectés comme le font les personnes — le mot de passe reçu changé, un
   second facteur enrôlé quand le rôle l'exige —, deux parcs accordés chacun à un seul compte ordinaire,
   `target_visibility` à `assigned`, des issues importées sur les deux par une clé d'intégration
   ([`zap/provision.py`](../../vectispire-rust/zap/provision.py)) ;
3. **le contrôle entre comptes** : chaque route GET du contrat qui nomme un dépôt, une image, une issue ou un scan
   est demandée par le propriétaire (elle doit répondre 2xx : la route est réelle), par l'autre compte sur la cible
   du propriétaire, et par l'autre compte sur un identifiant qui n'existe nulle part. Les deux dernières réponses
   doivent avoir le même statut, et aucune n'est un 2xx — une cible accordée à quelqu'un d'autre ne se distingue
   pas d'une cible absente. Le module de contrôle d'accès de ZAP demanderait une seconde copie, écrite à la main,
   du modèle d'autorisation ; ce contrôle interroge celui du serveur ;
4. ZAP, piloté par son API ([`zap/scan.py`](../../vectispire-rust/zap/scan.py)) avec la session de
   l'administrateur : **passif** sur chaque opération du contrat (toutes les méthodes, valeurs générées) et sur
   l'interface, parcourue par un navigateur sans tête puisque ses écrans n'existent qu'une fois le WebAssembly
   lancé ; puis **actif** sur `/api/v1` — traversée de chemin, inclusion de fichier, injection SQL (générique,
   MySQL et PostgreSQL à temps), XSS réfléchi et stocké, CRLF, inclusion côté serveur, injection de code, de
   commande système (et à temps), XPath, XXE, injection de gabarit, redirection externe, dépassement de tampon,
   chaîne de format, altération de paramètres, fichiers `.env` et cachés, métadonnées cloud, actuator Spring —
   injectés dans la requête, le corps (JSON compris) et les segments du chemin, là où sont les identifiants de
   cette API ;
5. la session interrogée pour savoir si elle a survécu ; puis le verdict
   ([`zap/gate.py`](../../vectispire-rust/zap/gate.py), ses propres tests dans `zap/test_gate.py`).

**Ce qui le fait échouer** : une alerte moyenne ou haute absente de
[`zap/accepted-alerts.txt`](../../vectispire-rust/zap/accepted-alerts.txt) avec sa raison pour ce chemin — une
acceptation nomme les chemins que couvre sa raison, et la même alerte ailleurs est nouvelle — ; une exécution qui a
trop peu vu (moins d'URL de l'interface, d'URL de l'API, de réponses 2xx ou d'attaques que les planchers de
`gate.py`) : une session refusée par le serveur donne un rapport avec moins d'alertes, qui se lit comme meilleur ;
un scan actif qui a atteint son budget ; une session de scan qui n'a pas survécu ; un compte qui lit la cible d'un
autre, ou qui la distingue d'une cible absente. Une règle que ZAP a interrompue à sa propre limite de temps est un
avertissement qui la nomme.

**Lire ses alertes faibles.** Elles sont affichées et publiées, jamais bloquantes. Le rapport d'une version porte
d'ordinaire « Cross Site Scripting Weakness (Persistent in JSON Response) » sur quelques lectures — `/projects`,
`/audit-log`, `/asvs` : ZAP a enregistré `<script>alert(1);</script>` comme nom et l'a relu tel quel. C'est la réponse
voulue. L'API rend ce qui a été saisi, en JSON, avec `nosniff` et une `Content-Security-Policy` qui n'exécute aucun
script en ligne ; l'échappement revient à qui l'affiche. L'interface le place comme du texte et n'utilise
`dangerous_inner_html` nulle part, ce que tient `tests/render_integrations.rs` de `vectispire-ui`. La même alerte en
moyen ou élevé voudrait dire une réponse HTML, et ferait échouer l'exécution.

**Laissé de côté, exprès, et ce qui le tient à la place.** Les opérations qui mettraient fin à la session du scan
— déconnexion, changement de mot de passe, enrôlement du second facteur, révocation des sessions, réinitialisation
du second facteur d'un compte — sont retirées du contrat avant l'import (l'import de ZAP ne respecte pas ses
propres exclusions) ; la suite Rust les tient (`tests/sessions.rs`, `tests/access.rs`). Le protocole de l'agent,
SCIM et la collecte des métriques lisent un autre identifiant : ils sont envoyés sans la session, puisqu'une session
y est un identifiant refusé et que le plafond des jetons refusés bloque alors le client. Le plafond du limiteur de
connexion est relevé pour l'exécution, afin que les injections dans `/auth/login` atteignent le code derrière lui ;
le limiteur lui-même est tenu par la suite. Le principe des quatre yeux est coupé le temps de créer les comptes,
puis rétabli avant que rien ne soit scanné. Le XSS DOM, Log4Shell et les règles hors bande ne sont pas lancés : le
premier pilote un navigateur par paramètre contre une interface qui ne rend aucun HTML côté serveur, les autres
demandent un serveur de rappel que le réseau du scan ne peut joindre. **La traversée de chemin tourne au seuil
d'alerte HIGH**, les autres règles à MEDIUM : ce seuil coupe un seul de ses contrôles — le contrôle 5, qui place
le dernier segment de l'URL dans un paramètre et signale, à faible confiance et sans preuve, toute réponse 200 dont
le corps ne dit pas « error ». Cette API renvoie en écho les identifiants qu'on lui donne : ce contrôle s'est
déclenché sur quatre routes d'écriture en deux exécutions, en se déplaçant avec les identifiants du jeu de
données. Les contrôles 1 à 4, qui cherchent le contenu d'un fichier dans la réponse (`root:.:0:0`, `[drivers]`,
une liste de répertoire, le `</web-app>` de Tomcat), continuent de tourner. Ce qui n'est plus vu : une traversée
qui ne se montrerait que par une réponse sans contenu de fichier — que ce contrôle ne pouvait de toute façon pas
distinguer d'un écho.

**Budget** : le scan actif est plafonné à 120 minutes (`ZAP_ACTIVE_MINUTES`), chaque règle à 20
(`ZAP_RULE_MINUTES`) ; le job à 150. Mesuré le 14/12/2026 sur un portable (Docker sur Apple
silicon) : environ 480 000 attaques en 15 minutes, chaque règle terminée, 18 à 19 minutes pour tout le script une fois
l'image construite ; le budget laisse à un runner plus lent huit fois cela.

**Ce n'est pas un test d'intrusion.** Il trouve ce que ses règles cherchent, ne connaît aucune règle métier de
Vectispire — triage, quatre yeux, porte de qualité, chaîne d'audit —, n'enchaîne rien et ne devine rien. Le test
indépendant par des personnes reste ouvert ([description du contrôle](../../docs-site/guide/control-description.fr.md)).

**Quand il tourne.** Chaque nuit à 01:43 UTC et à la main — **depuis la branche par défaut seulement**, la règle
de GitHub pour `schedule` et `workflow_dispatch` : tant que l'arbre Rust et ce fichier ne sont pas sur `main`, ni
l'un ni l'autre ne se déclenche. D'ici là, c'est le déclencheur sur push qui tourne : un push sur `rust-2` qui
change le scan lui-même, le contrat, les en-têtes de réponse ou le Dockerfile. Les rapports (HTML, JSON, les
alertes, ce que le scan a vu, le journal du contrôle entre comptes) sont l'artefact du job, gardé 30 jours.
`release-rust.yml` lance le même scan sur l'arbre du tag et joint le rapport signé à la release.

```bash
docker build -f vectispire-rust/Dockerfile -t vectispire-rust:zap .
REPORT_DIR=./zap-report vectispire-rust/scripts/zap-scan.sh vectispire-rust:zap
```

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
