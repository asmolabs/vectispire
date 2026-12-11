# Les licences de ce que Vectispire distribue

*English version: [`docs/en/LICENSES.md`](../en/LICENSES.md).*

Vectispire est distribué sous Apache-2.0 sous forme de deux jars, trois images de conteneur et
l'interface compilée dans le jar du plan de contrôle. Chacun embarque du code d'autrui, et cette page
dit comment on vérifie que leurs licences le permettent. [`NOTICE`](../../NOTICE) liste les composants.

## Ce qui est vérifié, et où

| Ce qui est livré | Lu depuis | Vérifié par |
|---|---|---|
| Les jars d'exécution dans `vectispire-core.jar` et `vectispire-agent.jar` | les SBOM que le job `sbom` produit avec Syft | `licences` (ci.yml) |
| Les paquets npm à partir desquels l'interface est construite | `package-lock.json`, dépendances de développement exclues | `licences` |
| Les paquets système des trois images | les SBOM des images qu'`images` vient de construire | `images` |
| `NOTICE` | chaque jar sous une autre licence qu'Apache-2.0 doit y être nommé | `licences` |

Les trois exécutent [`ci/licences/check.py`](../../ci/licences/check.py) contre
[`ci/licences/allowed.txt`](../../ci/licences/allowed.txt), qui contient deux sortes de lignes :

- les **licences** permises, chacune avec la raison pour laquelle elle peut être livrée dans une
  distribution Apache-2.0, et une portée : GPL et LGPL sont permises pour les paquets d'une image —
  des programmes distincts agrégés à côté du jar — et pour aucun jar ni aucun paquet npm ;
- les **composants** examinés un par un : métadonnées absentes (docker-java, JGit), ambiguës
  (double licence comme EPL-2.0 ou LGPL-2.1 pour Logback, enregistrée comme celle retenue) ou
  nommant une licence hors de la liste. Une telle ligne se porte garante des identifiants de licence
  que les métadonnées déclaraient quand elle a été lue, et de rien d'autre : une nouvelle version qui
  en déclare une autre échoue jusqu'à être relue.

Un composant sous une licence que personne n'a examinée échoue, et un composant sans licence aussi.
La réponse est une décision consignée dans ce fichier avec sa raison, ou une autre dépendance ; une
licence qui ne permet pas la distribution sous Apache-2.0 — GPL ou AGPL dans un jar ou l'interface,
SSPL, Commons Clause — n'y est jamais ajoutée. Une exécution qui n'a lu aucun composant échoue aussi.

## L'état en 1.0.0 (audit du 2026-10-30)

- **Jars** : 156 composants dans le plan de contrôle, 51 dans l'agent. Apache-2.0 pour la grande
  majorité ; MIT, BSD-2-Clause, BSD-3-Clause (EDL-1.0 compris), CC0 et EPL-2.0 pour le reste. EPL-2.0
  est un copyleft au niveau du fichier, dont les fichiers sont livrés sans modification, leur source
  chez leurs auteurs.
- **L'interface** : 74 paquets dans l'arbre de dépendances, MIT, ISC, Apache-2.0, BSD et 0BSD, et
  MPL-2.0 pour `lightningcss`, un outil de construction de Tailwind qui n'atteint pas le bundle. Les
  notices du bundle lui-même sont `static/licenses/3rdpartylicenses.txt`, écrit par `ng build`.
- **Images** : 44 paquets Alpine dans les images du plan de contrôle et de l'agent, 25 paquets Debian
  dans l'image distroless du plugin de rapport, dont des paquets GPL-2.0, GPL-3.0 et LGPL et le JRE
  (GPL-2.0 avec la Classpath Exception).

### Tranché par le mainteneur (2026-10-30)

Rien de ce qui a été trouvé n'est incompatible avec une distribution sous Apache-2.0. Deux points
étaient des décisions plutôt que des constats ; le mainteneur les a prises :

1. **MySQL Connector/J est livré tel que raisonné.** Il est sous GPL-2.0 avec l'Universal FOSS Exception
   d'Oracle, la seule licence copyleft dans le jar. `NOTICE` consigne pourquoi c'est compatible —
   `runtimeOnly`, atteint par JDBC, non modifié, l'exception listant Apache-2.0 — et la liste ne permet
   cette licence que pour ce jar, si bien qu'un second jar sous elle fait échouer le contrôle. Le
   pilote PostgreSQL (BSD-2-Clause) supprimerait la question, mais la 1.0 ne prend en charge que MySQL.
2. **Les images renvoient aux sources de leurs distributions ; aucune archive de sources n'est
   publiée.** Distribuer une image distribue busybox, coreutils et le JRE sous forme binaire, et la
   GPL demande au distributeur de fournir leur source correspondante. `NOTICE` renvoie aux archives de
   source des distributions (aports d'Alpine, Debian, Adoptium) aux versions que portent les images.
   Une archive de sources à côté des images pourra s'ajouter si un distributeur en a besoin.

Le job `licences` fait partie des contrôles qu'exige le jeu de règles de `develop`.

## Un contenu sous une autre licence : les classeurs OWASP ASVS

Les trois classeurs de checklist ASVS 5.0.0 (`asvs-5.0.0-L1.xlsx`, `-L2`, `-L3` ; décision
[0051](../architecture/en/decisions/0051-asvs-is-a-checklist-template-a-model-suggests-a-person-answers.md)
§1) sont joints à chaque version publiée et servis par le site de documentation. Ce n'est ni du code
ni de l'Apache-2.0 : ils adaptent l'**OWASP Application Security Verification Standard 5.0.0**, © OWASP
Foundation, et sont distribués sous sa licence, **CC BY-SA 4.0**. Chaque classeur nomme, sur sa
première feuille, **About**, la source, la version, la licence, ce qui a été modifié et l'empreinte du
CSV dont il est tiré. Le partage à l'identique couvre les classeurs et rien d'autre : le générateur
qui les écrit et l'import qui les lit ne sont pas des adaptations de l'ASVS.

Le CSV dont ils sont tirés est conservé sans modification dans
`vectispire-java/vectispire-common/src/test/resources/asvs/`, à côté d'un `NOTICE.md` qui porte son
attribution. Aucun des deux n'est livré dans un jar ou une image. Aucun job ne vérifie cette licence
comme `licences` vérifie les composants : `AsvsWorkbooksTest` échoue si un classeur perd sa feuille
d'attribution.
