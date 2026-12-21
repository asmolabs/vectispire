# Votre compte et le second facteur

Chaque compte peut ajouter un second facteur temporel (TOTP) à sa propre connexion, depuis
**Compte** dans la barre supérieure — et **un administrateur le doit** (voir plus bas). La même page
liste vos sessions.

C'est distinct du MFA qu'impose votre fournisseur d'identité. Si vous vous connectez par
[authentification unique](sso.fr.md), le second facteur est l'affaire du realm et ne se configure
pas ici ; le facteur de cette page protège les comptes qui entrent par mot de passe.

![Mon compte : identité, rôle, enrôlement et remplacement du second facteur TOTP.](../assets/screens/fr/account.png)

## L'enrôlement se fait en deux temps, et c'est ce qui le rend sûr

Le serveur propose un secret, et **rien n'est activé tant qu'un premier code n'a pas été vérifié**.

Sans cette confirmation, une horloge décalée ou un secret mal recopié ne se verrait qu'à la
déconnexion suivante — c'est-à-dire au pire moment, par quelqu'un qui ne peut plus entrer pour le
corriger.

Un code refusé garde l'enrôlement ouvert. Six chiffres et trente secondes de vie : se tromper est
ordinaire, et redistribuer un secret neuf pour une faute de frappe obligerait à tout recopier.

**La confirmation demande aussi votre mot de passe actuel.** Avec une session seule, quiconque en
tenait une — volée, ou laissée ouverte sur un bureau — pouvait mettre votre second facteur sur son
propre téléphone, et vous n'auriez eu aucun code pour le retirer. Un mot de passe faux compte contre le
compte comme une connexion fausse, et passé le même plafond la confirmation répond `429`. Un compte qui
ne se connecte que par le fournisseur n'a pas de mot de passe qu'il connaisse, ni l'usage de ce facteur.

## Tout rôle autre que simple utilisateur se connecte avec un second facteur

Le mot de passe seul d'un compte qui porte un rôle n'ouvre rien (ASVS V6.3.3). **Tous les rôles sont
concernés sauf User** : les administrateurs, mais aussi le gouverneur de la plateforme, le CISO,
l'auditeur, le lecteur d'audit, le champion sécurité et, depuis la 2.0.0-rc.1, le développeur — chacun
détient ce qu'un mot de passe volé ne doit pas ouvrir : la politique de gate et toutes les cibles, la trace
des actions de chacun, des approbations qui tranchent, des demandes de triage, des tickets et des dépôts
enregistrés à son nom. Un tel compte qui n'a pas encore de second facteur — le premier compte créé par
l'installation, un compte qui vient de recevoir un rôle, un compte dont un administrateur a réinitialisé
le facteur — est conduit de la connexion directement à
l'enrôlement : le secret, le mot de passe et un premier code, les codes de secours. D'ici là, cette
session ne permet rien d'autre ; le serveur lui refuse toute autre route avec `403` et le code
`second-factor-required`, quoi que montre l'écran.

**Une fois le facteur activé, vous vous reconnectez**, avec son code. La session ouverte par le mot de
passe est terminée par l'enrôlement plutôt que promue : elle a prouvé un mot de passe, et un facteur
enrôlé depuis elle prouve seulement que celui qui la tenait en a choisi un — la connexion suivante
prouve les deux, et reçoit son propre jeton.

- Donner un rôle à un compte ferme ses sessions (tout changement de rôle le fait) : sa connexion
  suivante demande le facteur.
- Ces comptes ne retirent pas leur propre facteur : l'écran ne le propose pas, et le serveur le
  refuse. Pour changer de téléphone, on le **remplace** (voir ci-dessous) — sans administrateur. Si
  le téléphone et les codes de secours sont perdus, un administrateur le réinitialise (voir
  ci-dessous) et vous en enrôlez un nouveau à votre prochaine connexion. **Gardez deux administrateurs** :
  un administrateur seul qui a tout perdu n'a personne pour réinitialiser son facteur.
- Un tel compte qui se connecte par le fournisseur est tenu au second facteur du fournisseur (voir
  [authentification unique](sso.fr.md#le-second-facteur-releve-du-fournisseur)).
- Les clés d'API ne sont pas des sessions et ne sont pas concernées : aucune route d'administration
  n'accepte de clé.

## Privé de votre propre facteur

**Si le téléphone est perdu mais qu'il vous reste un code de secours**, vous n'avez besoin de personne :
connectez-vous avec le mot de passe et un code de secours, puis
[remplacez le facteur](#changer-de-telephone-remplace-le-facteur), en prouvant l'actuel par un second code de
secours. C'est ainsi qu'un administrateur seul retrouve l'accès.

Si le téléphone est perdu et les codes de secours avec lui, ou si un facteur que vous n'avez pas enrôlé
est sur le compte, un administrateur le réinitialise depuis l'écran des utilisateurs : le facteur est
retiré et vos sessions se ferment, et vous vous connectez avec votre seul mot de passe jusqu'à un nouvel
enrôlement — un administrateur enrôle à nouveau aussitôt. Si quelqu'un d'autre a pu utiliser le compte, demandez aussi une réinitialisation du mot de
passe — c'est elle qui révoque les clés d'API.

**Gardez deux administrateurs**, et conservez les codes de secours de chacun ailleurs que sur le
téléphone : un administrateur qui perd le téléphone et tous ses codes est alors réinitialisé par l'autre,
depuis l'écran des utilisateurs. Les variables d'amorçage (`VECTISPIRE_BOOTSTRAP_USERNAME`, `_PASSWORD`) ne
sont lues que tant qu'aucun compte n'existe, et aucun paramètre ni aucune route ne retire un facteur sans
administrateur.

**Quand aucun autre administrateur ne le peut** — un administrateur seul qui a tout perdu —, l'exploitant
du serveur lance, là où tourne Vectispire et avec ses réglages de base de données (Vectispire 2) :

```bash
vectispire reset-second-factor l-administrateur --confirm l-administrateur
```

Elle fait ce que fait la réinitialisation de l'écran — le facteur retiré, les sessions fermées — et l'inscrit
au journal d'audit, à son miroir et au SIEM sous le nom de l'utilisateur du système et de la machine. Le nom
est demandé deux fois. Elle refuse un compte inconnu ou désactivé, et refuse tant qu'un autre administrateur
actif a un facteur, puisque la réinitialisation lui revient alors depuis l'écran ; `--force` ne lève que ce
dernier refus. La connexion suivante avec le mot de passe conduit directement à l'enrôlement. Promouvez
ensuite un second administrateur.

## Les codes de secours ne sont montrés qu'une fois

Le serveur les chiffre et ne les rendra plus. L'écran le dit **avant** de les afficher, parce que
l'autre issue est quelqu'un qui ferme l'onglet en pensant les retrouver plus tard.

Conservez-les comme n'importe quel autre accès de secours. C'est le seul chemin de retour quand le
téléphone a disparu.

## Il n'y a pas d'image QR, et c'est dit plutôt que caché

La dessiner demande une dépendance de plus, ce qui n'est pas une décision qu'on prend en passant
dans un produit qui épingle chaque image par empreinte. Le secret est affiché en groupes de quatre
— la saisie manuelle que toute application d'authentification accepte — et l'URI `otpauth://` reste
copiable.

## Retirer le facteur exige un code

Courant ou de secours, et c'est le serveur qui l'exige — et jamais celui d'un administrateur. Sans cela, un poste laissé déverrouillé une
minute suffirait à désarmer le facteur qui protège le compte, ce qui viderait la protection de son
sens.

## Changer de téléphone remplace le facteur

Un nouvel enrôlement est refusé tant qu'un facteur est actif : le remplacer sans preuve de l'ancien
permettrait à quiconque devant un poste déverrouillé de déplacer le second facteur du compte sur son
propre téléphone. À la place, **Compte → Remplacer mon second facteur** — ouvert à tout compte, et le
moyen pour un compte qui ne peut retirer le sien de changer de téléphone :

1. L'écran affiche un nouveau secret ; ajoutez-le dans la nouvelle application. Rien ne change encore : le
   facteur actuel reste valable.
2. Saisissez le code qu'affiche la nouvelle application, **un code de l'application actuelle ou un code de
   secours**, et votre mot de passe. Les trois sont vérifiés ; le nouveau code d'abord, pour qu'une faute
   de frappe ne consomme pas un code de secours.
3. Le nouveau secret remplace l'ancien d'un seul coup, et **de nouveaux codes de secours sont affichés, une
   fois** — les anciens, utilisés ou non, ne fonctionnent plus.

Le remplacement se demande depuis une session qui a prouvé le facteur — ouverte avec son code ou un code
de secours. Une session que le mot de passe seul a ouverte (avant que le facteur n'existe, par exemple) est
refusée avec `403 second-factor-required` : reconnectez-vous d'abord avec le code.

**Toutes les autres sessions du compte sont fermées**, et avec elles toute connexion qui attendait un code
de l'ancien facteur : un téléphone qui change de mains peut être la raison du changement, et une session
ouverte avec lui ne doit pas lui survivre. La session depuis laquelle vous l'avez remplacé reste — elle
vient de prouver les deux facteurs. Les clés d'API ne sont pas touchées : elles n'ont jamais été ouvertes
avec le facteur ; c'est un changement de mot de passe qui les révoque.

Un code actuel erroné compte contre le budget de codes erronés du compte, comme à la connexion (voir
ci-dessous), et un mot de passe erroné contre celui du mot de passe. Le remplacement figure au
[journal d'audit](audit-log.fr.md) comme `USER_UPDATED` (« second factor replaced »), signalé au SIEM comme
un changement de compte (`VECTI-SEC-010`) ; un code de secours consommé pour le prouver est
`VECTI-SEC-006`, comme à la connexion.

## Un code n'ouvre qu'une fois

Un code accepté à la connexion, ou pour confirmer l'enrôlement, est refusé s'il est présenté de
nouveau, même dans ses trente secondes. Un code de secours est consommé dès qu'il est accepté, y
compris par deux connexions qui le présentent au même instant : une seule entre. Si un code que
vous venez de saisir est refusé, attendez le suivant.

## Les codes faux comptent contre le compte

Un défi de connexion meurt après trois codes faux, et le compte absorbe **cinq codes faux par
quart d'heure, tous défis confondus**. Au-delà, la connexion répond `429` avec `Retry-After`
même avec le bon mot de passe, et le bon code remet le compteur à zéro. Seul quelqu'un qui connaît
le mot de passe peut l'épuiser — si cela vous arrive sans que ce soit vous, changez de mot de passe.

Les codes faux sont aussi comptés **sur vingt-quatre heures : vingt au plus**. Un bon code ne remet
pas ce compteur à zéro — il se vide à mesure que ses codes faux vieillissent. Cinq par quart d'heure,
jour après jour, laisseraient sinon à qui détient votre mot de passe une vraie chance de deviner un
code en un mois. Au-delà de vingt, `Retry-After` dit quand le plus ancien sort de la journée ; un
administrateur qui [réinitialise votre second facteur](users-and-teams.fr.md) vide le compteur avec lui.

Les échecs de mot de passe sont comptés par compte, quelle que soit l'orthographe du nom qui l'a
ouvert, et par adresse de l'appelant telle que le serveur la résout à travers les
proxys de confiance (`VECTISPIRE_TRUSTED_PROXIES`, voir l'[installation](../getting-started/installation.fr.md)) ; un `client_id` envoyé par le client n'est
plus lu. Un appelant IPv6 compte pour son /64 : un hôte y choisit ses adresses à volonté. Le nom est
replié comme la base le compare — casse, accents, et les lettres que MySQL tient pour d'autres (`ß` et
`ss`, `æ` et `ae`…) — si bien qu'aucune orthographe d'un compte n'a son propre compteur. Un nom
qu'aucun compte ne peut porter — autre chose que des lettres, des chiffres, `.`, `_` et `-` — n'ouvre
aucun compte, même là où la base aurait lu par-dessus un trait d'union conditionnel ou un caractère
invisible : il est refusé comme un nom inconnu, si bien qu'on se connecte avec le nom du compte tel
qu'il a été créé. Une connexion
réussie remet à zéro le compteur du compte et celui du nom, pas celui de
l'adresse : se connecter à son propre compte n'efface pas les échecs que la même adresse a accumulés
contre d'autres.

## Échecs venus de nombreux endroits

Trois budgets comptent les échecs de mot de passe sur un quart d'heure glissant : **cinq** par compte
(et par nom saisi) depuis une adresse, **vingt** par adresse tous comptes confondus, et **cinquante**
par compte depuis toutes les adresses ensemble. Chacun est un [réglage](../reference/configuration.fr.md#authentification).

Les deux premiers refusent avec `429` et le code `rate-limited`. Le troisième est celui que rencontre
une tentative répartie sur de nombreuses adresses, et il **ne vous enferme pas dehors** : quiconque
connaît votre nom d'utilisateur pourrait sinon vous tenir dehors en échouant cinquante fois depuis dix
machines. Au-delà, une connexion est refusée avec `429`, le code `account-throttled` et `Retry-After`
seulement si elle vient d'une adresse qui ne s'est pas connectée au compte dans les trente derniers
jours (`VECTISPIRE_SIGN_IN_KNOWN_CLIENT_RETENTION`). Depuis votre endroit habituel, vous vous connectez
comme d'habitude, tenu aux cinq échecs de cette adresse. Depuis un nouvel endroit :

- **avec un second facteur**, saisissez votre code sous le mot de passe — l'écran de connexion affiche
  le champ dès qu'il a été refusé ainsi. Le mot de passe et le code sont vérifiés ensemble, et la
  réponse est une session ou le même refus, quel que soit celui des deux qui était faux ;
- **sans second facteur**, attendez le délai indiqué, ou connectez-vous depuis un appareil déjà utilisé.

Le refus vient avant la vérification du mot de passe, et ne dit rien de l'existence du compte : un nom
inconnu au-delà de son budget est refusé de la même façon. Chaque refus figure au
[journal d'audit](audit-log.fr.md) comme `LOGIN_BLOCKED` (signalé `VECTI-SEC-007`), et le serveur
journalise un avertissement par compte et par quart d'heure tant que son budget est épuisé. Si vous le
voyez sur votre compte, quelqu'un devine votre mot de passe : prenez-en un long, et enrôlez un second
facteur.

« Adresse » est l'adresse que le serveur résout à travers les proxys de confiance, son /64 en IPv6 —
quelqu'un derrière la même sortie réseau que vous, au bureau, partage donc votre exemption, et
rencontre à la place les plafonds propres à cette adresse. Un compte qui ne s'est jamais connecté — ou
pas depuis trente jours, ou dont l'adresse du titulaire a changé — n'a pas d'endroit habituel, et sans
second facteur attend comme tout le monde tant que le budget est épuisé. Une adresse connue le reste
après un changement ou une réinitialisation du mot de passe jusqu'au terme de ses trente jours ; elle
reste tenue à ses propres cinq échecs.

## Vos sessions

![Mes sessions : sessions actives avec date d'ouverture, dernière activité, expiration, adresse client et révocation.](../assets/screens/fr/sessions.png)

**Compte → Mes sessions** liste les endroits où votre compte est connecté en ce moment (ASVS V7.5.2) :
quand chaque session a commencé et a servi pour la dernière fois, quand elle prend fin au plus tard,
l'adresse et le navigateur d'où elle a été ouverte, et laquelle est celle-ci. Une session y est nommée
par un identifiant propre — jamais par son jeton, ni par l'empreinte que le serveur en garde.

- **Terminer** celle que vous ne reconnaissez pas : son jeton cesse de fonctionner aussitôt.
- **Terminer toutes les autres sessions** ne garde que celle-ci — à faire après un ordinateur partagé, ou
  quand une session inconnue apparaît.
- Terminer celle-ci, c'est se déconnecter.

Terminer une autre session demande une connexion récente : si celle-ci a commencé il y a plus de cinq
minutes, le serveur répond `403` avec `reauthentication-required`, et l'écran propose de se reconnecter
— un jeton volé dans ce navigateur ne peut pas exclure son titulaire des autres. Chaque fin de session
est dans le [journal d'audit](audit-log.fr.md) sous `SESSION_ENDED`, et signalée au SIEM comme un
changement de compte.

## À lire aussi

- [Authentification unique](sso.fr.md) — déléguer l'authentification, et le second facteur, à un fournisseur.
- [Utilisateurs et équipes](users-and-teams.fr.md) — les rôles, et ce que chacun peut faire.
