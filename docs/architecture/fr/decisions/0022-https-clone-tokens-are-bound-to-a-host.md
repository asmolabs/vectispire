# 0022 — Le clonage HTTPS utilise un jeton géré, lié à un hôte

**Date :** 2026-09-25 · **Statut :** acceptée · **Décideur :** Laurent Boucher

## Contexte

Vectispire clone en SSH avec des clés de déploiement gérées, et en HTTPS sans identifiant. Un dépôt
privé joignable seulement en HTTPS — le cas courant derrière un proxy d'entreprise, ou sur une forge
qui délivre des jetons d'accès personnels ou de projet plutôt que des clés — n'avait qu'une entrée :
le jeton écrit dans l'URL, `https://user:jeton@hôte/projet.git`.

Cela fonctionne, et c'est le mauvais endroit pour un secret. L'URL est conservée **en clair** dans
`t_repository.url`, à côté de lignes dont les autres secrets sont chiffrés ; elle doit être masquée
sur chaque écran, message et ligne d'audit (`RepositoryUrl.redact` n'existe que pour cela) ; et elle
part vers l'agent qui réclame l'analyse, quoi que promette son mode d'identifiants.

## Décision

**Un jeton HTTPS est un identifiant géré, comme une clé de déploiement, et il est lié à un hôte.**

- Un nouveau stockage, `t_git_token` : un nom, l'**hôte** pour lequel il est émis, un nom
  d'utilisateur facultatif, et le jeton chiffré avec la ligne pour contexte (`SecretCipher`), si bien
  qu'un chiffré recopié dans une autre ligne ne se déchiffre pas. Aucune route ne renvoie le jeton.
- Un dépôt référence soit une clé SSH, soit un jeton HTTPS, jamais les deux, et la référence doit
  correspondre à l'URL : un jeton seulement pour une URL `https://` **sur l'hôte du jeton**, une clé
  seulement pour SSH.
- **Le jeton n'est présenté qu'à son hôte.** Le clonage le fournit par un fournisseur d'identifiants
  qui ne répond que pour cet hôte : une redirection vers un autre hôte — ou une URL de dépôt que
  quelqu'un fait pointer ailleurs — ne reçoit aucun identifiant. Sans ce lien, rattacher un jeton de
  forge à un dépôt dont l'URL nomme un autre serveur y enverrait le jeton.
- Il rejoint l'analyse comme une clé de déploiement : déchiffré par le plan de contrôle, remis
  seulement à un exécutant en mode `delegated`, scellé pour la clé annoncée par l'agent, et refusé
  par un agent qui a annoncé une clé de scellement s'il arrive en clair. Un agent `local` ne reçoit
  aucun jeton, comme il ne reçoit aucune clé.
- **Les nouveaux identifiants dans une URL sont refusés** à la saisie, avec un message qui renvoie à
  l'écran des jetons. Les URL existantes continuent de fonctionner — les refuser à la mise à jour
  arrêterait ces analyses sans un mot — et restent masquées comme avant.

## Conséquences

- Un stockage chiffré de plus, un écran de plus, un champ de plus sur le formulaire du dépôt.
- Le protocole de l'agent gagne un champ facultatif sur la cible dépôt. Un agent antérieur l'ignore
  et clone sans identifiant, ce qui échoue avec « requires authentication » — visible, et corrigé en
  mettant l'agent à jour.
- Un agent `local` ne peut pas cloner un dépôt privé en HTTPS : JGit ne lit pas les assistants
  d'identifiants de git, et la configuration de l'hôte n'est que SSH aujourd'hui. C'est la promesse
  que le mode fait déjà pour les clés, et elle est dite plutôt que contournée.
- Faire tourner un jeton, c'est le remplacer : l'ancienne ligne est supprimée une fois qu'aucun dépôt
  ne l'utilise, comme une clé.
- **Le chiffré est lié à l'identifiant de la ligne, non à son hôte** (revu avant la 1.0). L'hôte est
  écrit une fois, à l'ajout du jeton — aucune route ne le modifie, et déplacer un jeton vers un autre
  hôte, c'est en ajouter un nouveau ; `GitTokenHostTest` échoue sur un second écrivain. Lier l'hôte au
  contexte n'arrêterait qu'une main sur la base de données, qui peut aussi bien créer un administrateur
  ou réécrire l'URL d'un dépôt, et coûterait un rechiffrement de chaque jeton stocké. Une route qui
  modifie l'hôte d'un jeton rouvre la question : l'hôte entre d'abord dans le contexte.

## Amendement — le chiffré est lié à l'hôte aussi (17/12/2026, Vectispire 2)

**La dernière conséquence ci-dessus est renversée : un jeton est scellé pour sa ligne *et* son hôte**
(`git_token:<id>:<hôte>:token`). La revue de la 1.0 jugeait qu'une main sur la base de données pouvait
de toute façon faire pire. Elle ne peut pas lire un secret : elle n'a pas la clé. Renommer l'hôte d'un
jeton et y pointer un dépôt était son seul moyen de se faire *envoyer* un jeton en clair — toutes les
autres règles de cette décision ne présentent le jeton qu'à son hôte, et l'hôte était la seule chose à
laquelle ces règles se fiaient sans la vérifier. Avec l'hôte dans la donnée associée, une ligne dont
l'hôte a été réécrit n'ouvre rien.

- **Les jetons scellés pour leur seule ligne ne sont pas utilisés tels quels** : ceux d'une base
  convertie depuis Vectispire 1, dont les octets sont ceux de la JVM. Un contexte accepté là où un jeton
  est utilisé laisserait l'hôte aussi libre qu'avant. Le démarrage dit combien il y en a ; un scan qui en
  a besoin échoue en disant que le jeton ne peut pas être déchiffré.
- **Ils sont repris par une passe demandée par son nom**, `vectispire reseal-secrets
  --bind-git-token-hosts`, une fois, après avoir regardé les hôtes sur l'écran des jetons : elle scelle
  chacun pour l'hôte que sa ligne nomme ce jour-là. Un rescellement de routine ne le fait pas, et dit
  quoi lancer. Sinon, un chiffré gardé d'avant pourrait être remis à côté d'un hôte choisi et y être lié
  par la rotation de clé suivante. Rien de ce qui est stocké en base ne peut tenir lieu de la parole de
  l'opérateur : c'est donc une option de ligne de commande.
- Le coût que la revue nommait est payé une fois : une commande à la bascule, exécutée par le drill de
  mise à niveau.
