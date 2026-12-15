# Couverture des scans

Le périmètre est-il complet ? Pour chaque dépôt et chaque image que vous voyez, quand chaque scanner a
produit un résultat pour la dernière fois — et, pour chaque forge importée, les dépôts qu'aucune cible ne
suit. *(Vectispire 2.1.)*

![Couverture des scans : seuils de fraîcheur, état par scanner et par cible, exports CSV et dépôts de forge non importés.](../assets/screens/fr/scan-coverage.png)

## Pourquoi cet écran

**Un verdict vert peut cacher un scan qui n'a jamais tourné.** Le verdict d'une cible lit ses issues
ouvertes. Une cible dont le détecteur de secrets échoue depuis trois mois n'a aucun secret ouvert, et
passe. Cet écran dit, scanner par scanner, quand chacun a réussi pour la dernière fois, pour que
l'absence se voie.

Il se trouve sous *Conformité et preuves* dans la navigation, **Couverture des scans**. Chaque compte le
lit, sur les cibles qu'il voit ; le lecteur d'audit le lit sur toutes les cibles, puisque la complétude du
périmètre est la question qu'un auditeur pose. Il porte des dates et des noms, jamais un constat.

## Trois états par scanner, jamais deux

Chaque dépôt est jugé sur les cinq scanners intégrés — Syft (l'inventaire), Grype (les vulnérabilités),
Gitleaks (les secrets), Semgrep (le code) et Checkov (l'infrastructure en code) ; une image sur Syft et
Grype seulement, les autres étant marqués *sans objet*. Pour chacun, les scans terminés disent l'une de
trois choses :

- **il a tourné** — son résultat a été enregistré. Un scanner qui a tourné sans rien trouver *a réussi* :
  un résultat vide est un résultat ;
- **il a échoué** — son étape a échoué, ou le scan entier a échoué. Un échec est absent, pas vide, et
  n'est jamais compté comme un succès ;
- **il n'a jamais tourné** — aucun scan terminé ne le porte : pas demandé, ou rien à lire.

Selon la fenêtre choisie (*Périmé après*, 30 jours par défaut), chaque scanner est alors :

| État | Sens |
|---|---|
| à jour | un succès dans la fenêtre |
| périmé | son dernier succès est plus ancien, et sa dernière tentative n'a pas échoué |
| en échec | aucun succès dans la fenêtre, et sa dernière tentative a échoué |
| jamais lancé | ni succès ni échec |

Une cellule le dit en mots, avec la date du dernier succès ; quand la dernière tentative a échoué, elle dit
quand — même pour un scanner encore *à jour* grâce à un succès antérieur.

## Les signalements et les filtres

Une cible est signalée **jamais scannée** (aucun scan terminé), **un scanner n'a jamais tourné**, **en
échec** ou **périmée** ; une cible sans signalement est **couverte**. Les chiffres du haut comptent toutes
les cibles que vous voyez ; les filtres (état, type) choisissent les lignes du tableau, cent à la fois.

**Exporter la couverture (CSV)** télécharge toutes les cibles admises par les filtres, une ligne par cible
et par scanner, pour qu'un tableur filtre sur l'un ou l'autre.

## Forges : dépôts jamais importés

Affiché au superutilisateur, aux administrateurs, au RSSI, aux auditeurs et au lecteur d'audit. Pour
chaque connexion à une forge, sa dernière liste — celle que la connexion a faite depuis
[Connexions aux forges](../administration/forge-connections.md) — est comparée aux cibles : un dépôt de
la forge qu'aucune cible ne suit (ni importé depuis cette connexion, ni ajouté à la même adresse de
clone) est nommé.

- **complète** — la liste a lu chaque espace de noms : ce qu'elle nomme est tout ce qui manque ;
- **incomplète** — la liste s'est arrêtée en chemin, ou n'a pas pu lire certains espaces de noms : ce
  qu'elle nomme manque, et il peut en manquer d'autres ;
- **inconnue** — la forge n'a pas répondu à sa dernière liste, ou n'a jamais été listée. On ne sait rien
  de ce qui manque, et l'écran ne dessine aucune liste : *inconnue* n'est pas *rien ne manque*.

La date de la liste est affichée, et signalée quand elle est plus ancienne que la fenêtre. L'écran
n'appelle jamais une forge lui-même : demandez une nouvelle liste depuis l'écran des connexions aux
forges. **Exporter l'inventaire (CSV)** la télécharge, une ligne par dépôt manquant et une par forge sans
manquant ou inconnue.

## Limites connues

- Syft et Grype enregistrent un échec sous une même étape (`dependencies`) : une étape en échec sans
  SBOM conservé compte contre les deux.
- Un scan antérieur à l'enregistrement des types examinés (un ancien scan de Vectispire 1) ne prouve que
  son SBOM.

## Voir aussi

- [Périmètre certifié](certified-scope.md) — ce que la certification couvre, contre le nombre déclaré.
- [Scans](scans.md) — les preuves d'un scan, scanner par scanner.
