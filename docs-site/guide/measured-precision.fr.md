# Précision mesurée

Les résultats de Vectispire sont-ils justes ? Pas une affirmation : une mesure que chacun peut refaire. À
chaque release, les scanners que livre Vectispire passent, par l'exécuteur même d'un agent, sur trois projets
dont les failles sont connues, et ce qu'ils trouvent est noté contre la vérité terrain de ces projets. Le
rapport est joint à la release, signé ; cette page présente le premier, mesuré le 14 décembre 2026, et ce
qu'il dit.

## Ce qui a tourné

| Outil | Version | Image (par digest) |
|---|---|---|
| semgrep | 1.171.0 | `semgrep/semgrep@sha256:bdf7013b2c36…` |
| gitleaks | v8.30.1 | `zricethezav/gitleaks@sha256:c00b6bd0aeb3…` |
| syft | 1.50.0 | `anchore/syft@sha256:1288ea4c8b38…` |
| grype | 0.116.1 | `anchore/grype@sha256:1e71065c0a4c…` |

Les digests complets, tous les comptes et chaque faille détectée ou manquée sont dans le
[rapport en JSON](../assets/precision/precision-report-2026-12-14.json). Les projets, chacun récupéré à un
commit épinglé et vérifié comme tel :

- **OWASP Benchmark pour Java 1.2** (`1357c9b0250a`) — 2 740 cas de test synthétiques : 1 415 vraies
  vulnérabilités et 1 325 construits pour leur ressembler. **La seule vérité terrain ici qui a des négatifs**,
  donc le seul endroit où les faux positifs sont comptés.
- **OWASP Juice Shop v20.5.0** (`ab1f9935be5a`) — une liste de 13 failles dans le code, 4 secrets et 3 paquets
  vulnérables, chacune citant le challenge dont elle vient.
- **OWASP WebGoat v2026.5** (`7e198f39189f`) — 15 failles dans le code, 1 secret et 1 bibliothèque vulnérable,
  chacune citant sa leçon.

L'analyse du code est mesurée dans trois configurations de règles : les règles **fournies** seules (une
installation neuve), le **catalogue** — opengrep-rules à `f1d2b562b414`, importé pour les langages du projet
avec les filtres par défaut qui écartent les règles `audit` et de faible confiance — et **catalogue-all**, le
même import qui les garde.

## Les résultats

### OWASP Benchmark — analyse du code

| Règles | VP | FN | FP | VN | Précision | Rappel | Taux de faux positifs | Score Benchmark |
|---|---|---|---|---|---|---|---|---|
| catalogue (71 règles) | 970 | 445 | 512 | 813 | 65,5 % | 68,6 % | 38,6 % | **+26,8** |
| catalogue-all (128 règles) | 1 248 | 167 | 552 | 773 | 69,3 % | 88,2 % | 41,7 % | **+44,0** |

Le score du Benchmark est la moyenne, sur ses onze catégories, du taux de vrais positifs moins le taux de faux
positifs : 0 pour un outil qui devine, 100 pour un outil parfait.

| Catégorie | catalogue | catalogue-all |
|---|---|---|
| cryptographie faible (CWE-327) | +100,0 | +100,0 |
| hachage faible (CWE-328) | +69,0 | +69,0 |
| cross-site scripting (CWE-79) | +30,4 | +30,4 |
| injection XPath (CWE-643) | +28,3 | +28,3 |
| injection SQL (CWE-89) | +24,4 | +19,7 |
| injection de commande (CWE-78) | +12,1 | +5,7 |
| traversée de chemin (CWE-22) | +11,7 | +11,7 |
| frontière de confiance (CWE-501) | +9,9 | +9,9 |
| injection LDAP (CWE-90) | +8,8 | +8,8 |
| cookie sécurisé (CWE-614) | 0,0 | +100,0 |
| aléa faible (CWE-330) | 0,0 | +100,0 |

### Juice Shop et WebGoat

| Projet | Étape | Règles | Connues | Détectées | Manquées | Constats hors liste |
|---|---|---|---|---|---|---|
| Juice Shop | analyse du code | catalogue (97 règles) | 13 | 4 | 9 | 82 |
| Juice Shop | analyse du code | catalogue-all (213 règles) | 13 | 4 | 9 | 129 |
| Juice Shop | secrets | — | 4 | 3 | 1 | 72 |
| Juice Shop | dépendances | — | 3 | 3 | 0 | 114 |
| WebGoat | analyse du code | catalogue (71 règles) | 15 | 7 | 8 | 10 |
| WebGoat | analyse du code | catalogue-all (128 règles) | 15 | 8 | 7 | 43 |
| WebGoat | secrets | — | 1 | 1 | 0 | 22 |
| WebGoat | dépendances | — | 1 | 1 | 0 | 0 |

**Un constat hors liste n'est pas un faux positif.** Les deux projets contiennent bien plus de failles que leurs
listes n'en nomment ; ces constats ne sont pas classés, et sont comptés pour que personne ne prenne la liste
pour le tout.

Avec les **règles fournies seules**, l'analyse du code **n'a pas tourné** sur les trois projets : Vectispire
livre une seule règle à lui, pour Python, et semgrep n'a examiné aucun fichier de ces arbres Java et TypeScript.
Le scan le dit — l'étape est *absente*, jamais « rien trouvé ».

## Ce que disent les chiffres

- **Les dépendances et les secrets sont la partie solide.** Chaque paquet volontairement vulnérable a été
  reconnu à sa version exacte (sanitize-html 1.4.2, express-jwt 0.1.3, jsonwebtoken 0.4.0, xstream 1.4.5), et
  quatre secrets sur cinq ont été trouvés. Celui qui manque est la clé HMAC de Juice Shop, une simple chaîne
  passée à `createHmac` qu'aucune règle de gitleaks ne reconnaît comme un secret.
- **L'analyse du code trouve les injections classiques et manque la plupart du reste.** Sur le Benchmark, elle
  signale environ sept vraies vulnérabilités sur dix et signale à tort environ quatre fausses sur dix ; ses faux
  positifs viennent des catégories d'injection, parce que les faux cas du Benchmark sont construits pour mettre
  en défaut exactement les motifs que ces règles reconnaissent. Sur Juice Shop et WebGoat, elle attrape les
  injections SQL, l'eval, les redirections ouvertes, MD5 et une SSRF, et manque l'injection NoSQL, l'injection de
  commande, XXE, la désérialisation par XStream, la traversée de chemin et les contournements du sanitizer
  d'Angular — ces règles attendent des sources (requêtes de servlet, paramètres typés) que ces projets
  n'utilisent pas, ou le catalogue n'a pas de règle pour la construction.
- **Les filtres par défaut échangent du rappel contre du calme, et l'échange dépend du code.** Sur le
  Benchmark, garder les règles `audit` et de faible confiance fait passer le score de +26,8 à +44,0 : les cas
  d'aléa faible et de cookie non sécurisé du Benchmark sont exactement ce que ces règles reconnaissent, et ils
  n'y coûtent presque aucun faux positif. Sur les vraies applications, les mêmes règles ajoutent 51 constats à
  Juice Shop sans aucune faille trouvée en plus, et 37 à WebGoat pour une de plus (la désérialisation Java). Les
  filtres restent actifs par défaut ; un opérateur qui préfère en lire davantage peut garder ces règles à
  l'import.
- **Ce qui n'est pas mesuré** : l'étape IaC (checkov) — aucun de ces projets n'a de vérité terrain pour elle — et
  tout ce que les listes laissent de côté, ce que chaque liste dit. Les cas du Benchmark sont petits et
  synthétiques ; son score dit peu de chose d'un framework que les règles ne modélisent pas.

## Comment la note est calculée

- **Un cas du Benchmark est signalé** quand un constat se trouve dans le fichier même du cas et que sa règle
  déclare la CWE du cas, ou l'une des quelques équivalences écrites (CWE-23 pour CWE-22, CWE-916 pour
  CWE-328…). Une règle qui déclare CWE-327 ne signale pas un hachage faible (CWE-328), comme sur le scorecard du
  Benchmark lui-même.
- **Une faille de la liste est détectée** quand un constat se trouve dans son fichier à trois lignes au plus de
  l'endroit listé et, pour l'analyse du code, déclare sa faiblesse. Un paquet est détecté quand grype le signale
  à exactement la version épinglée.
- **Rien n'est sauté** : un projet impossible à récupérer, un commit autre que celui épinglé, une vérité terrain
  dont l'empreinte a changé, une étape revenue absente — la mesure échoue, et la release avec elle.

L'outil, les projets épinglés et les deux listes sont dans
[`vectispire-rust/precision/`](https://github.com/asmolabs/vectispire/blob/main/vectispire-rust/precision/README.md).
Pour la refaire, avec un démon Docker :

```sh
cd vectispire-rust
cargo run --release -p vectispire-scanning --bin vectispire-precision -- --out precision/out
```

Les chiffres des dépendances bougent un peu d'une exécution à l'autre : la base de vulnérabilités de grype
change chaque jour. Ceux de l'analyse du code et des secrets ne bougent qu'avec les scanners et les règles.
