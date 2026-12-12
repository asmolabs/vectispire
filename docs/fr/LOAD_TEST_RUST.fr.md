# Test de charge de Vectispire 2 : un backlog de 100 000 issues et 50 agents en attente

Ce que le plan de contrôle Rust promet sous charge — **des temps de réponse cibles par route** —, ce qu'il a
été mesuré faire sur MySQL 9.4 le 12/12/2026, et ce que la mesure a trouvé : un index manquant, une écriture
faite ligne par ligne, une page non bornée, et un délestage qui arrive trop tard. Le harnais qui la rejoue est
[`vectispire-rust/load/`](../../vectispire-rust/load/README.md).

> **Les chiffres viennent d'une machine partagée.** Un Apple M4 (10 cœurs) sous OrbStack, avec d'autres
> travaux — constructions et conteneurs de bases d'autres sessions — à côté du test. Ils donnent des ordres
> de grandeur et l'effet d'un changement mesuré à quelques minutes d'écart sur la même machine ; ce n'est pas
> un dimensionnement. Rejouez le harnais sur le matériel que vous dimensionnez avant de citer un chiffre.

## 1. Ce qui a été mesuré

**Le parc** (`load/seed.py`, en SQL, cinq secondes) : 300 cibles — 240 dépôts, 60 images —, 3 analyses
chacune, **100 000 issues** (80 259 ouvertes), un constat par issue, 34 038 événements de tri, 160 Mo. Un
dépôt, `monorepo`, porte 52 000 issues, au-delà de `MAX_EXPORTED` (50 000) : chaque export par cible est
mesuré à son plafond. 50 agents déclarés, un lecteur `USER` dont l'équipe voit un dixième des cibles.

**La charge** (`load/scenario.js`, k6 1.3.0), trois minutes, tout à la fois :

| Scénario | Qui | Quoi |
|---|---|---|
| `agents` | 50 agents | `GET /api/v1/agent/jobs?wait=30` en boucle — la file est vide : chaque attente dure 30 s et interroge la file une fois par seconde |
| `people` | 8 administrateurs, 1 s entre deux clics | la première page du backlog ; filtrée par sévérité, critiques ouvertes, type et statut de tri, KEV, une cible, une recherche, une catégorie OWASP, hors délai ; une page lointaine (décalage de 1 000 à 90 000) ; une issue ; le tableau de bord et ses tendances |
| `readers` | 4 lecteurs restreints | le backlog et un backlog filtré à travers la `Visibility` de leur équipe ; le tableau de bord |
| `exports` | 2 utilisateurs | le monorepo en CSV, CSV complet et SARIF — 50 000 issues chacun, l'un après l'autre |

Le serveur est la construction release, avec ses défauts : un pool de 16 connexions, au plus 1 024 requêtes
en vol.

## 2. Cibles et chiffres

Millisecondes, mesurées par le client. **Avant** : le code de la 2.0.0 (`eaed91ded`). **Après** : avec les
trois corrections du §3. Une cible est tenue quand son p50 et son p95 le sont.

| Route | Cible p50 / p95 | Avant p50 / p95 | Après p50 / p95 | |
|---|---|---|---|---|
| `GET /issues` — première page | 50 / 300 | 319 / 682 | **36 / 252** | tenue |
| `GET /issues` — un filtre (sévérité, type et tri, KEV, OWASP, hors délai, recherche) | 150 / 500 | 352–446 / 637–872 | **122–195 / 318–590** | p50 tenu ; p95 non pour la sévérité (590) — §4.1 |
| `GET /issues?repository_id=` | 50 / 300 | 41 / 257 | **15 / 194** | tenue |
| `GET /issues` — page lointaine (décalage ≤ 90 000) | 200 / 500 | 339 / 488 | **135 / 364** | tenue |
| `GET /issues` — lecteur restreint | 100 / 400 | 101 / 419 | **48 / 256** | tenue |
| `GET /issues/{id}` | 50 / 300 | 17 / 191 | **11 / 187** | tenue |
| `GET /dashboard` | 150 / 500 | 274 / 992 (2,6 Mo) | **213 / 892** (490 Ko) | non tenue — §4.2 |
| `GET /dashboard/trends` | 150 / 400 | 153 / 348 | **130 / 264** | tenue |
| `issues.csv` à 50 000 | 500 / 1 000 | 255 / 491 | **226 / 468** | tenue |
| `issues.sarif` à 50 000 | 500 / 1 000 | 260 / 489 | **222 / 390** | tenue |
| `issues-complete.csv` à 50 000 | 1 000 / 2 000 | 821 / 1 195 | **647 / 935** | tenue |
| `GET /agent/jobs?wait=30`, 50 à la fois | réponse avant 31,5 s, aucune erreur | 30 833 / 31 371 | **30 534 / 31 065**, 0 erreur | tenue |
| toute route à charge nominale | aucun 503 | aucun | aucun | tenue |

Les cibles sont écrites pour ce parc et cette charge — le backlog d'une grande installation, une équipe au
travail — sur un matériel dédié à l'instance. Les exports ont un délai long (`VECTISPIRE_LONG_REQUEST_TIMEOUT`,
600 s) ; leurs cibles disent ce qu'une personne attend, pas cette borne.

## 3. Trouvé et corrigé

### 3.1 Chaque page du backlog triait tout le backlog — il manquait un index (V7)

La liste se lit de la plus sévère à la moins sévère, puis de la plus récemment vue, puis par id. La sévérité
est du texte : l'ordre était `order by (case i.severity when 'critical' then 0 … end)`, une expression
qu'aucun index ne porte. Le plan de la première page :

```
-> Limit: 50 row(s)  (actual time=101..101 rows=50)
    -> Sort: (case i.severity when 'critical' then 0 … end), i.last_seen_at DESC, i.id DESC, limit input to 50 row(s) per chunk
        -> Index lookup on i using idx_issue_state_repo (state = 'open')  (actual time=0.0184..82.3 rows=80259)
```

80 259 lignes entières lues et triées pour en garder 50, à chaque clic, filtré ou non (un filtre de sévérité
lisait les mêmes 80 259 lignes pour en trouver 3 217). **Correction** : la migration `V7__issue_severity_rank`
stocke le rang dans une colonne générée, `t_issue.severity_rank`, indexée avec
`(state, severity_rank, last_seen_at desc, id desc)` ; la liste et les exports complets trient sur elle. La
même page ensuite :

```
-> Limit: 50 row(s)  (actual time=0.0167..0.0864 rows=50)
    -> Index lookup on i using idx_issue_state_rank_seen (state = 'open')  (actual time=0.0164..0.0848 rows=50)
```

De 101 ms à 0,09 ms à vide ; un filtre parcourt désormais l'index dans l'ordre et s'arrête à sa
cinquantième correspondance. La colonne est générée : aucun chemin d'écriture ne la renseigne — l'ingestion,
un tri, une base Java convertie. V7 s'est appliquée aux 100 000 issues en 2,7 s. Tenue par
`issues::tests::v7_ranks_severities_in_their_order` : l'expression de la migration doit être celle construite
depuis `Severity::ALL`, pour qu'une sévérité ajoutée au domaine ne se trie pas au mauvais endroit.

### 3.2 Le fichier EPSS re-notait le backlog une ligne, un commit à la fois

À son premier démarrage, le serveur a lu le fichier EPSS du jour et re-noté le backlog ouvert : **20 030
instructions `update t_issue set epss_score = ? where id = ?`**, chacune son commit — une cinquantaine de
secondes d'écritures sur les lignes que les gens lisaient, chaque jour où le fichier change. **Correction** :
une instruction par page de 500 (`update … set epss_score = case id when … end where id in (…)`,
`threat_feeds::rescore_page`). Les mêmes 20 000 lignes en 40 instructions : 0,8 s. Tenue par
`tests/backlog.rs`, `the_epss_file_rescores_the_open_backlog_a_page_at_a_time` (1 203 issues sur trois
pages : un score connu remplace, un score inchangé n'est ni écrit ni compté, une CVE inconnue garde son
chiffre, une issue résolue n'est pas touchée).

### 3.3 Le tableau de bord portait toutes les violations de toutes les cibles en échec

`GET /api/v1/dashboard` — le premier écran de chaque compte — listait chaque cible en échec avec toutes les
violations que nomme la barrière : 18 000 pour le monorepo, **2,6 Mo** par appel, et l'écran dessinait un
élément de liste par violation. **Correction** : les dix premières, dans l'ordre de la barrière
(`DASHBOARD_VIOLATIONS`), et `violationCount`, le total ; l'écran dit « … et N autres, sur l'écran
sécurité ». La réponse passe de 2,6 Mo à 490 Ko — le reste, ce sont 299 cibles en échec de dix violations
chacune (§4.2). Le contrat gagne `violationCount` (un membre ajouté, pas une rupture pour un client). Tenue
par `posture::dashboard::tests` et `tests/render_posture.rs`.

## 4. Ce qui reste — listé, non corrigé

### 4.1 Le total d'une liste filtrée lit tout le backlog ouvert

La liste répond une page et le nombre d'issues que ses filtres retiennent. La page est désormais une lecture
d'index ; le total non : `select count(i.id) from t_issue i where i.state = ? and i.severity = ?` examine
80 259 lignes (98 ms en moyenne sous charge), comme tout filtre sur une colonne hors de `(state, …)` — type,
statut de tri, KEV, OWASP, recherche. C'est l'essentiel de ce que coûte encore une page filtrée. Les sorties possibles,
chacune une décision : un index par filtre fréquent (`(state, severity)` couvre le filtre de sévérité et le
backlog par sévérité du tableau de bord, 114 ms), un total borné à 10 000 et dit « 10 000 ou plus » (un
changement de contrat), ou le total demandé seulement quand l'écran l'affiche.

### 4.2 Le tableau de bord évalue la barrière sur tout le backlog ouvert à chaque appel

`select … from t_issue where state = 'open' order by id` lit chaque issue ouverte (151 ms en moyenne,
160 518 lignes examinées) pour juger la politique de chaque cible, puis le backlog par sévérité (114 ms) et le
nombre hors délai (45 ms) le relisent. 213 ms en médiane, 892 ms au p95, pour une page dont les chiffres ne
changent qu'avec une analyse ou un tri. Un verdict conservé par cible et recalculé quand son backlog bouge
ferait de la page une poignée de lectures indexées. Les cibles en échec ne sont pas bornées non plus : 299
ici, 490 Ko avec dix violations chacune — l'accueil pourrait porter les pires et compter le reste, comme il
le fait maintenant pour les violations.

### 4.3 Le délestage arrive trop tard — et compte un agent inactif comme de la charge

La borne est de 1 024 requêtes en vol ; le pool a 16 connexions. En saturation (300 utilisateurs sans
pause, 50 agents, 6 exports, 60 s) : **356 requêtes en vol, aucune connexion libre, chaque liste entre 10 et
17 s, le CSV complet 55 s, et pas un seul 503**. La borne n'est jamais atteinte ; les requêtes attendent une
connexion au lieu d'être refusées tout de suite, ce pour quoi le délestage existe.

Abaissée à 64 (`VECTISPIRE_MAX_CONCURRENT_REQUESTS=64`), la même saturation est délestée comme prévu —
124 019 réponses 503 en une centaine de millisecondes, les requêtes servies restent rapides — **mais 49 % des
attentes des agents sont refusées aussi** : une attente longue garde son jeton pendant ses 30 secondes, si
bien que 50 agents inactifs occupent 50 jetons sur 64 et sont délestés avec les personnes. Deux changements, à
décider ensemble : l'attente de l'agent ne devrait pas tenir de jeton de charge (seules ses interrogations de
la file le devraient), et la borne par défaut devrait suivre le pool (quelques fois
`VECTISPIRE_DB_POOL_SIZE`) plutôt qu'être une constante soixante fois plus grande. D'ici là, un exploitant qui
dimensionne une instance pour beaucoup d'agents doit agrandir le pool avant d'abaisser la borne.

### 4.4 Plus petit

- **Un filtre rare parcourt un long morceau de l'index.** KEV (1,5 % des vulnérabilités) lit 43 749 entrées
  pour en trouver 50 (38 ms à vide) ; une page au décalage 45 000 en lit 45 050 (36 ms). Acceptable ici ; une
  pagination par clé supprimerait le second.
- **`backlogUpdatedCount` du statut EPSS vaut 0** après une synchronisation planifiée qui a re-noté 20 030
  issues : le nombre est porté par la réponse d'une synchronisation demandée à la main, il n'est pas stocké.
- **La liste filtrée du lecteur restreint** nomme ses cibles dans une liste `in (…)` des droits de l'équipe ;
  pour une équipe à quelques centaines de cibles, l'instruction grandit d'autant. Non mesuré au-delà de 30.

## 5. Le rejouer

[`vectispire-rust/load/README.md`](../../vectispire-rust/load/README.md) : `env.sh up`, `app`, `seed`,
`run.sh`, `down`. Un quart d'heure environ avec la construction release ; le peuplement prend quelques
secondes. **Ce n'est pas un job de CI** : ses chiffres demandent une machine à lui seul, et son verdict est une
lecture au regard des cibles ci-dessus, pas une réussite ou un échec. Ce qu'il a trouvé est tenu par des tests
ordinaires, que la CI exécute. À lancer avant une version, et après tout changement de ce que lisent le
backlog, le tableau de bord ou un export.
