# Réglages

L'essentiel de la configuration d'exécution vit **dans la base de données** et s'édite ici une
fois l'application lancée — enrichissement, fin de support, rétention, notifications, licences,
tracker, revue par modèle.

Un réglage n'apparaît sur cette page qu'à partir du moment où un service le lit réellement.
Cette règle empêche l'écran de devenir un musée d'options qui ne font rien.

Seul ce qui est nécessaire pour atteindre cet écran est une variable d'environnement. Voir
[Configuration](../reference/configuration.md).

![Réglages : catalogue d'exécution par section couvrant accès, triage, enrichissement, rétention, notifications, licences, tracker et revue par modèle.](../assets/screens/fr/settings.png)

## Qui peut changer quoi

Un CISO écrit l'essentiel de cette page, mais **pas la destination d'un identifiant**. Le jeton du
tracker et la clé OpenAI ne sont réglés que par un administrateur ; les réglages qui décident où
ils partent — l'URL du tracker, son projet, son compte Jira et sa CA épinglée, *Autoriser une URL de tracker privée*,
l'URL OpenAI et l'acceptation qui laisse partir le code vers un point d'accès distant — sont donc
aussi ceux d'un administrateur, et s'affichent en lecture seule pour les autres. Sans cela, un rôle
qui ne peut pas lire un identifiant pourrait le recueillir en le dirigeant vers son propre hôte, ou le
faire écrire dans un projet de son choix sur l'hôte du tracker. Envoyé par un autre rôle, un tel
réglage est refusé quelle que soit sa valeur quand l'écran le masque (l'URL du tracker, sa CA), et
accepté s'il revient inchangé dans les autres cas.
*Autoriser une destination SIEM privée* et *Autoriser une URL de webhook privée* reviennent à un
administrateur pour une raison voisine : l'export SIEM et les canaux de notification sont configurés
et testés par un CISO, et l'interrupteur qui décide s'ils peuvent joindre le réseau interne n'est pas
laissé au même rôle. Le bouton de test des canaux répond délivré ou non délivré ; la raison d'un échec
est écrite dans le journal du serveur, pas renvoyée.
L'URL d'Ollama revient aussi à un administrateur, bien qu'aucun identifiant n'y parte : elle reçoit
les constats ouverts de chaque dépôt dont le rapport est écrit et peut viser l'intérieur de votre
réseau, si bien que la choisir revient à choisir un hôte interne que le serveur appelle. Un CISO choisit
toujours le fournisseur et le modèle, et le test de connexion n'appelle que l'URL posée par un
administrateur. Les deux URL de modèle sont des racines d'API : celle qui porte une requête ou un
fragment (`?`, `#`) est refusée, puisque chaque appel y ajoute son chemin.

Quatre paramètres décident des règles plutôt que des réglages et reviennent au seul **gouverneur de
plateforme** — qui voit quelles cibles, si un triage demande [deux personnes](four-eyes.fr.md), si
Vectispire répond aux lignes mesurées d'une checklist (ci-dessous), et combien de temps les preuves
qu'un contrôle a tourné sont gardées (*Rétention*, ci-dessous) : qui agit sous une règle ne la lève
pas.

Le formulaire SIEM fonctionne à l'inverse, parce que le même rôle y règle le point d'arrivée et
l'en-tête : changer le point d'arrivée **efface l'en-tête enregistré**, sauf si un nouveau est saisi
avec lui. Un en-tête est émis pour un collecteur. Il n'est envoyé qu'avec le webhook, et refusé avec
un protocole syslog — voir l'[export SIEM](../integrations/siem.md) pour les protocoles, le point
d'arrivée que chacun lit et les événements envoyés.

## Longueur d'une valeur

Un réglage texte contient jusqu'à 16 000 caractères, et un identifiant — le jeton du tracker, les
secrets de webhook, la clé OpenAI — jusqu'à 8 192. Au-delà, le formulaire refuse avec un message.
Les vrais jetons sont bien plus courts : avant cette limite, un identifiant de plus de 160 caractères
environ ne pouvait pas être enregistré du tout.

## Analyse du code source {#source-code-analysis}

**Vectispire 2.0 n'a aucun réglage pour elle : Semgrep tourne à chaque analyse de dépôt.** En 1.x,
*Activer l'analyse statique du code (Semgrep)* (`sast_enabled`) était désactivé par défaut : la plupart
des installations ne lisaient jamais le code propre de leurs dépôts, et une ligne de checklist sur
l'analyse de code pouvait passer sur ce silence. En 2.0, la clé n'est pas servie, et un enregistrement
qui la nomme — pour l'activer ou la désactiver — est refusé en `400` *Semgrep runs on every scan; it
cannot be switched off.*, sans rien écrire de l'enregistrement ; le refus figure au journal d'audit sous
`SETTING_REFUSED`, comme tout enregistrement refusé. Une valeur reprise de la 1.x par
`vectispire migrate` est retirée par la migration V8 du schéma. Ce que Semgrep lit relève du jeu de
règles : voir [Jeux de règles Semgrep](rule-sets.md).

## Intervalle de réanalyse par défaut {#default-rescan-interval}

Sur l'onglet **Scanners**, sous *Planification des analyses* : la fréquence de réanalyse d'un dépôt ou
d'une image qui n'a ni intervalle ni expression cron — c'est-à-dire toute cible ajoutée sans toucher
à sa planification. **Sept jours** sauf changement (0.11.0). L'intervalle ou l'expression d'une cible
l'emporte toujours, et une cible en *manuel uniquement* n'est jamais réanalysée.

Chaque cible a son propre moment dans l'intervalle, dérivé de son identifiant : un parc de mille
cibles est étalé sur la semaine — quelques-unes par heure — au lieu d'être mis en file en une minute,
et chacune garde son moment d'un passage à l'autre. Un passage est sauté quand un scan de la cible
attend déjà ou est en cours.

**Zéro : pas de défaut** — une cible sans planification propre n'est alors plus réanalysée, comme
dans toutes les versions avant la 0.11.0. Changer la valeur déplace les moments ; l'activer après une
période à zéro rend dues d'un coup toutes les cibles jamais planifiées : attendez-vous à une heure
chargée.

## Enrichissement

Scores EPSS et statut CISA KEV, tous deux lus dans des copies que le plan de contrôle synchronise —
le catalogue de la CISA toutes les six heures, le fichier EPSS quotidien du FIRST une fois par jour,
ou les miroirs que désignent `VECTISPIRE_KEV_URL` et `VECTISPIRE_EPSS_URL`
([Configuration](../reference/configuration.md#threat-intelligence)) — chacun affiché avec sa date
dans l'onglet **Threat Intelligence**. Un scan n'interroge ni l'un ni l'autre : la liste des CVE
d'un dépôt ne quitte jamais le plan de contrôle.

Un déploiement isolé du réseau garde l'enrichissement actif et pointe les deux variables vers des
miroirs internes au parc. Le désactiver vous coûte la capacité de classer par exploitabilité, qui
est le classement qui fonctionne — voir [Lire les résultats](../getting-started/reading-results.md).

## Fin de support

Le catalogue endoflife.date, qui transporte des noms de produits et des versions. La couverture
est délibérément limitée aux produits — langages, exécutions, cadriciels, distributions —
plutôt qu'à chaque bibliothèque.

## Licences

La liste de blocage évaluée contre les données du SBOM. Ce qui doit y figurer est la décision
de votre organisation : l'AGPL est fatale pour un produit propriétaire distribué et sans objet
pour un service interne jamais livré.

## Checklists de sécurité

**Répondre automatiquement aux lignes mesurées des checklists** (`checklist_auto_answer`, **activé par
défaut**) décide si Vectispire répond aux lignes d'une [checklist de sécurité](../guide/security-checklists.fr.md#reponses-automatiques)
en brouillon qu'une règle mesure — *oui* quand la mesure est atteinte, *non* avec la mesure pour
commentaire quand elle ne l'est pas, rien sans données — quand une analyse ou un import se termine sur
l'un des dépôts du projet, et quand une checklist est ouverte ou passée à une autre version. Ses
réponses sont marquées comme étant de Vectispire, ne remplacent jamais celle d'une personne, et la
soumission comme l'approbation restent des actes de personnes.

Il décide qui peut écrire une réponse dans un document que des personnes signent : c'est une règle et
non un paramètre, **seul un gouverneur de plateforme le change**, et un changement est audité et
signalé au SIEM comme paramètre de sécurité. Désactivé, plus rien n'est répondu automatiquement ; les
réponses déjà écrites restent jusqu'à ce que quelqu'un y réponde par-dessus, et la réponse « comme
mesuré » en un clic demeure.

**Laisser un modèle suggérer des réponses aux checklists** (`checklist_ai_suggestions`, **désactivé
par défaut**) permet à une personne de demander au [modèle](#revue-par-ia) configuré de
suggérer des réponses à une checklist ASVS, chapitre par chapitre, à partir d'extraits du code source
du projet. Il envoie du code source au fournisseur configuré plus bas — lisez ce que cette section dit
d'OpenAI avant de l'activer. Une suggestion n'est jamais une réponse : voir
[Les suggestions d'un modèle](../guide/security-checklists.fr.md#les-suggestions-dun-modele).
L'intégration du fournisseur doit aussi être activée ; désactivé, aucune demande n'est envoyée et les
suggestions déjà faites restent lisibles. **Garder un échange avec le modèle sur lequel aucune réponse
ne repose (jours)** (`checklist_suggestion_retention_days`, 90) est la durée pendant laquelle le code
envoyé et la réponse brute du modèle sont gardés quand aucune réponse d'une révision approuvée n'en a
été écrite ; zéro les garde. Ce sont deux paramètres de sécurité : seul un gouverneur de plateforme
les change.

## Rétention

Combien de temps les scans et leurs artefacts bruts sont conservés, et — à part — combien de
temps les preuves le sont : *Evidence kept for (days)* (`evidence_retention_days`), que seul un
gouverneur de plateforme change — les rôles dont ces preuves attestent les contrôles ne décident pas
de leur durée de vie. Voir [Rotation et purge](maintenance.md).

## Notifications

Destinations webhook, Teams et courriel, leurs secrets, et le rapport de posture hebdomadaire.
Couvert sous [Notifications](../integrations/notifications.md). Chaque canal est une intégration que le
gouverneur de la plateforme peut désactiver une fois que rien n'est configuré pour lui ; donner une URL,
des destinataires ou son interrupteur à un canal désactivé est refusé avec un 409 `integration-disabled`,
et rien de cet enregistrement n'est écrit ([chaque canal est une intégration](../integrations/notifications.md#channel-integrations)).

**Rappeler chaque semaine les contacts des checklists** (`checklist_reminders_enabled`, **désactivé par
défaut**) envoie, une fois par semaine, à chaque compte qu'un projet a lié à un profil de la colonne de
contact de sa checklist les lignes de ce profil encore à remplir, et aux CISO les profils que personne ne
rappelle ([checklists de sécurité](../guide/security-checklists.fr.md#contacts-et-rappels-hebdomadaires)).
Il nécessite le relais de messagerie (`VECTISPIRE_MAIL_HOST`) et écrit aux adresses des comptes
eux-mêmes, pas aux destinataires des e-mails ci-dessus. Désactivé par défaut, comme le rapport de posture :
un déploiement mis à jour ne se met pas à écrire à ses utilisateurs.

## Tracker

GitLab, GitHub, Jira ou ServiceNow : URL, projet, jeton, et la CA contre laquelle un tracker sur votre
propre PKI est vérifié (`ticket_ca_pem`, PEM, à la place du magasin de confiance de l'environnement),
et la date d'expiration du jeton pour un tracker qui ne la donne pas (`ticket_token_expires_on`, réservée à
un administrateur).
Couvert sous [Tickets](../integrations/ticketing.md) et [un tracker derrière une CA
interne](../integrations/ticketing.md#internal-ca) ; l'expiration et le refus du jeton sont affichés
sur la carte du tracker ([quand le jeton expire](../integrations/ticketing.md#token-expiry)). Le
fournisseur se choisit dans une liste — *Aucun* et les trackers dont l'intégration est activée dans
[*Administration → Intégrations*](integrations.fr.md) ; celui qui est configuré y reste, marqué
*suspendu*, tant que son intégration est désactivée. La liste des fournisseurs d'IA et les adresses des
canaux de notification suivent la même règle. Choisir un
tracker (`ticket_provider`) dont le gouverneur de la plateforme a désactivé l'intégration est refusé 409
`integration-disabled`, et rien de cet enregistrement n'est écrit ; `none` s'enregistre toujours, de même
que le tracker déjà configuré, renvoyé inchangé pendant qu'il est
[suspendu](../integrations/ticketing.md#tracker-suspended).

## Revue par IA

Désactivée par défaut. **Aujourd'hui, l'interrupteur active une seule chose : le [rapport OWASP
rédigé par un modèle](../guide/risk-analysis.md#le-rapport-owasp-redige-par-un-modele)**, demandé depuis
la page OWASP ou, avec `ai_review_owasp_after_scan`, après chaque scan de dépôt. Le modèle reçoit les
constats ouverts du dépôt — identifiants, composants, chemins, descriptions — et non le code source du
dépôt, même si une description peut en citer une ligne.

**Aucun scan ne fait relire le code par un modèle.** L'invite d'« architecte sécurité », la lecture de
sa réponse en constats et le type de constat qui les porterait existent, mais aucune étape de scan ne
les appelle : un scan avec cet interrupteur examine exactement ce qu'il examine sans, et aucun constat
ne vient d'un modèle. Ce paragraphe disait le contraire jusqu'à la 0.11.0. Quand cette revue sera
branchée, ses constats seront marqués comme venant d'un modèle et exclus de la barrière par défaut — le
code qu'elle lit est écrit par qui est audité, et peut chercher à l'orienter.

Ce que les avertissements sur le fournisseur disent du code vaut pour ce qui est envoyé aujourd'hui, les
constats, et pour le code source le jour où la revue de code existera.

**Le fournisseur décide où va le code** (`ai_review_provider`) :

- **`ollama`** (le défaut) — un modèle sur une machine que vous exploitez.
- **`openai`** — tout point d'accès parlant le protocole chat-completions d'OpenAI, à
  `ai_review_openai_url` (par défaut `https://api.openai.com/v1`), avec `ai_review_openai_key`
  (conservée chiffrée, jamais renvoyée) et `ai_review_model`. Laissé à l'adresse d'OpenAI, **le code
  source de chaque dépôt analysé — privés compris, et tout secret encore commité dedans — est envoyé
  à OpenAI**, un tiers qui y applique sa propre conservation et sa propre juridiction. Vérifiez ce que
  dit votre contrat avec le fournisseur sur la conservation et l'entraînement, et si le code que vous
  analysez est à vous d'envoyer. Pointé vers vLLM, LM Studio, llama.cpp ou une passerelle interne, le
  code reste sur votre réseau.

**Chaque fournisseur est une intégration** — `ai.ollama`, `ai.openai` — que le gouverneur de la
plateforme peut désactiver par `PUT /api/v1/integrations/{key}/enabled`, celui qui est configuré compris :
rien d'enregistré n'est perdu. Désactivé, chaque fonction qui le lit — le rapport OWASP depuis le bouton
ou après un scan, l'explication du conseiller, le test du point d'accès — répond 409
`integration-disabled`, *AI unavailable — provider disabled*, et **l'autre fournisseur ne répond jamais à
sa place** : une revue passée sans un mot de l'Ollama que vous exploitez à l'API hébergée d'OpenAI
enverrait les constats à un tiers que personne n'a choisi. Le statut du conseiller indique
`providerEnabled: false` et liste des suggestions sans l'interroger. Choisir un fournisseur désactivé
(`ai_review_provider`), ou activer `ai_review_enabled` sur l'un d'eux, est refusé avec un 409
`integration-disabled`, et rien de cet enregistrement n'est écrit.

**Un point d'accès public est refusé tant qu'il n'est pas reconnu.** Les deux URL passent par la garde
sortante ; une destination hors de votre réseau — l'API d'OpenAI, ou un Ollama public — exige
le réglage **Allow a public model endpoint** (`ai_review_allow_remote_url`, désactivé par défaut).
L'activer enregistre, côté serveur, le compte qui a accepté le risque et la date
(`ai_review_risk_acknowledged_by` / `_at`, et le journal d'audit) ; le désactiver les efface.
`ai_review_timeout_seconds` (300 par défaut) borne l'attente.

**Le rapport OWASP après chaque scan** (`ai_review_owasp_after_scan`, désactivé par défaut, sans effet
tant que la revue par modèle l'est). Activé, un scan de dépôt qui se termine demande au modèle le
[rapport OWASP](../guide/risk-analysis.md#le-rapport-owasp-redige-par-un-modele) de ce dépôt — ses
constats ouverts, jamais son code source — un rapport à la fois, à côté des scans et sans jamais en
retenir un. Comptez un appel au modèle de quelques minutes par dépôt analysé : c'est pourquoi il est
désactivé.

### Avec Ollama

Posez l'URL d'Ollama (`ai_review_ollama_url`, par défaut `http://localhost:11434`) et choisissez un modèle. La liste
est lue en direct depuis le `/api/tags` d'Ollama, si bien que ce que vous avez réellement
téléchargé s'y trouve. Si Ollama est injoignable, la liste déroulante retombe sur deux
suggestions plutôt que d'être vide — ce qui est aussi le symptôme à reconnaître.

Il n'y a délibérément aucun réglage pour dire *où* Ollama tourne. En natif ou en conteneur,
Vectispire lui parle en HTTP simple dans les deux cas, et le choix concerne l'accès au GPU sur
votre hôte plutôt que quoi que ce soit que Vectispire fasse.

```bash
ollama pull gemma4:12b-it-qat   # ~7,2 Go, ~9–10 Go de RAM/VRAM — recommandé
ollama pull gemma4:e4b-it-qat   # ~6,1 Go, plus léger et plus rapide, revue de moindre qualité
```

!!! note "Apple Silicon"
    Docker Desktop n'a ni passage GPU ni Metal sur Apple Silicon : un Ollama en conteneur y
    tourne uniquement sur processeur et l'inférence est nettement plus lente. Installez-le en
    natif sur ces machines.

## Interface

*Langue par défaut de l'interface* (`default_language`, `en` ou `fr`, anglais par défaut) est la langue
dans laquelle s'ouvrent la page de connexion et l'interface de tout compte qui n'en a jamais choisi.
Elle revient à un administrateur : tous ces comptes la lisent. Une personne qui choisit **FR** ou **EN**
dans la barre du haut garde ce choix avec son compte, depuis n'importe quel navigateur ; changer la
langue par défaut ne le remplace pas. Les rapports et exports gardent la langue demandée au moment de
les produire.

## Personnalisation

`VECTISPIRE_BRAND_NAME` pose le nom d'instance affiché dans l'en-tête, dans les rapports PDF et
dans les exports SARIF, VEX et CSAF.
