# Politiques de barrière

**Administration → Politiques de barrière.** Une politique globale, redéfinie par cible là où
c'est nécessaire.

!!! info "Qui lit, qui modifie"
    Lire une politique est ouvert aux administrateurs, au CISO et au rôle **Auditeur**. En changer
    une — la politique globale, une redéfinition par cible, une suppression — demande un
    administrateur ou le CISO. Un auditeur voit exactement ce que la barrière impose, et ne peut
    pas l'adoucir.

## Stockée et versionnée

Une politique est stockée et porte une version, avec un **« pourquoi » conservé avec la
version**.

Le champ de justification n'est pas décoratif. Six mois plus tard, « seuil : élevé » est un
nombre que personne ne peut défendre ; « seuil : élevé, parce que les critiques dans les
dépendances transitives faisaient échouer toutes les constructions et que les équipes avaient
commencé à contourner la barrière » est une décision que quelqu'un peut réexaminer.

Les règles arrivaient autrefois dans le corps de la requête CI, ce qui signifiait que chaque
projet posait sa propre barre et que rien n'était comparable. Désormais, une requête ne peut
que **durcir** la politique stockée, jamais l'assouplir.

## Le défaut intégré

Là où rien n'est stocké, un défaut intégré s'applique. L'écran le montre **à côté** de ce que
vous avez stocké, pour que « non posé » et « posé à la même valeur » ne se ressemblent pas :
ils se comportent identiquement aujourd'hui et divergent à l'instant où le défaut change.

![La politique stockée et le défaut intégré à côté d'elle, avec une cible tenue au-dessus de la barre du parc.](../assets/screens/fr/gate-policies.png)

## Ce qu'une politique règle

| | |
|---|---|
| **Faire échouer la construction à** | le seuil de gravité |
| **Corrigeables seulement** | ignorer les constats sans correctif publié |
| **Activement exploitées** | comment les entrées KEV sont traitées |
| **Constats triés** | si une issue triée compte encore |
| **Violations de licence** | échouer sur une licence bloquée |
| **Revue par modèle** | si un verdict de revue IA participe |
| **Plugins** (`include_plugins`) | si les constats des [plugins et imports SARIF](plugins.md) participent — désactivé par défaut |

## Redéfinitions

Par cible. Servez-vous-en pour les cas que la politique globale ne peut réellement pas
exprimer — un service de niveau 1 tenu à une barre plus stricte, une cible héritée qu'on
remonte sur un trimestre.

Gardez-les peu nombreuses. Un parc où chaque cible a sa propre politique n'a pas de politique,
et la comparaison pour laquelle la barre globale existait redevient impossible.

## Modifier une politique à l'écran

**Modifier la politique globale** ouvre le formulaire sur ce qui s'applique — la politique stockée, ou
le défaut intégré dont elle s'écarterait — pour qu'on n'ait jamais à retaper un réglage qu'on garde.
**Ajouter une dérogation** propose les dépôts et conteneurs qui n'en ont pas encore ; le crayon d'une
dérogation la modifie, sa croix la retire après confirmation, et la cible revient à la politique
globale. Chaque enregistrement stocke une nouvelle version, et l'écran relit la liste plutôt que de
deviner le numéro.

*Aucune règle de sévérité* n'est pas un seuil bas : rien n'échoue sur la sévérité, et seuls les
interrupteurs peuvent faire échouer une construction. Le formulaire envoie chaque interrupteur, car un
absent se lit comme désactivé ; il refuse une cible manquante ou une note de plus de 16 000 caractères
avant de demander au serveur, qui refuse la même chose et dont le refus s'affiche dans le formulaire.

!!! note "Vectispire 2.0 (Rust)"
    L'écran est sous **Conformité → Politiques de barrière**. Un lecteur sans droit de modification —
    l'Auditeur — voit les mêmes cartes et le même tableau sans les boutons, et les routes
    (`PUT /api/v1/gate/policies/global`, `PUT` et `DELETE /api/v1/gate/policies/{kind}/{id}`) le
    refusent quoi que la page affiche.

## « Corrigeables seulement », en pratique

L'activer est généralement juste au début. Faire échouer des constructions sur des constats
sans correctif publié demande aux équipes quelque chose que personne ne peut faire, et une
barrière qu'on ne peut pas satisfaire est une barrière qu'on contourne.

Désactivez-le une fois le backlog corrigeable maîtrisé — à ce moment-là, des critiques
incorrigeables deviennent une vraie décision sur l'opportunité de livrer, plutôt que du bruit.

## Voir aussi

[Barrière CI](../integrations/ci-gate.md) · [Tickets](../integrations/ticketing.md) — qui
utilise la même politique, délibérément.
