# Données personnelles dans Vectispire 2 (RGPD)

Ce que Vectispire 2 — le plan de contrôle en Rust — garde sur les personnes, pourquoi, combien de temps, et
comment les données d'une personne sont effacées ou lui sont communiquées. Écrit pour l'exploitant et pour le
délégué à la protection des données (DPO) qui tient le registre des traitements (article 30 du RGPD). Il
décrit le code tel qu'il est ; la conception est dans
[`vectispire-rust/ARCHITECTURE.md`](../../vectispire-rust/ARCHITECTURE.md) (« Personal data: erasure and
retention »).

Vectispire est un plan de contrôle de sécurité : il analyse des dépôts et des images et suit ce qu'il y
trouve. **Les personnes qu'il connaît sont ses propres utilisateurs** — les comptes des équipes sécurité,
développement et audit. Il ne collecte rien sur les clients des applications analysées et ne lit pas les
auteurs des commits : les secrets sont cherchés avec `gitleaks --no-git`, dans les fichiers, pas dans
l'historique.

L'exploitant qui installe Vectispire est le responsable de traitement. Vectispire range tout dans sa propre
base (MySQL ou PostgreSQL) et dans deux copies facultatives que l'exploitant configure : le miroir du
journal d'audit (`VECTISPIRE_AUDIT_MIRROR`) et le SIEM.

## 1. Registre des traitements

| Traitement | Finalité | Base légale (à confirmer par le responsable) | Personnes concernées |
|---|---|---|---|
| Comptes et connexion | permettre aux équipes de se connecter, par mot de passe, authentification unique (OIDC) ou annuaire SCIM ; second facteur | contrat / intérêt légitime (accès à un outil interne) | utilisateurs |
| Protection de la connexion | freiner les essais de mots de passe, reconnaître un client connu, clore les sessions | intérêt légitime (sécurité du service, art. 32) | utilisateurs, et quiconque tente de se connecter |
| Journal d'audit | prouver qui a fait quoi — tri, approbations, administration — dans une chaîne dont l'altération se voit | obligation légale ou intérêt légitime (redevabilité : preuves NIS 2, DORA, ISO 27001, CRA) | utilisateurs, et quiconque tente de se connecter |
| Attribution des décisions | qui a trié une issue, approuvé une règle, signé une checklist, importé un rapport | intérêt légitime (quatre yeux, preuve) | utilisateurs |
| Demandes de compte (quatre yeux) | un second administrateur décide d'une création ou d'un changement de rôle | intérêt légitime (séparation des tâches) | utilisateurs, et personnes proposées comme utilisateurs |
| Notifications et tickets | envoyer les constats par courriel, webhooks, outils de suivi | intérêt légitime | utilisateurs désignés comme contacts |

Aucun traitement n'est un profilage ni une décision automatisée sur une personne.

## 2. Ce qui est gardé, où, et combien de temps

Les tables sont celles de la base (`vectispire-rust/crates/vectispire-storage/schema/`). La « purge
horaire » est la tâche de maintenance que chaque instance exécute toutes les heures (`housekeeping::turn`) —
démarrée avec le plan de contrôle, et dont le démarrage est vérifié par le test
`the_maintenance_the_binary_starts_does_the_housekeeping`.

| Donnée | Où | Gardée | Supprimée par |
|---|---|---|---|
| Nom d'utilisateur, adresse électronique, nom affiché, empreinte du mot de passe, secret et codes de secours du second facteur, sujet chez le fournisseur d'identité, URL d'avatar | `t_user` | tant que le compte existe | la suppression du compte (§3) |
| Sessions : empreinte du jeton, adresse IP, agent utilisateur, horodatages | `t_session` | jusqu'à la fin de la session ; au plus sa durée absolue (12 h par défaut) | la déconnexion ; la purge horaire après expiration ; la suppression du compte |
| Défis du second facteur : adresse IP, agent utilisateur | `t_mfa_challenge` | 5 minutes | la purge horaire ; la suppression |
| Compteurs d'échecs de connexion (clés hachées, ou portant le nom saisi, une tranche d'adresses) | `t_login_attempt`, `t_rate_window` | 30 minutes (deux fois la fenêtre de 15 minutes) ; une fenêtre de débit jusqu'à sa fermeture | une connexion réussie vide ses compteurs ; la purge horaire |
| Clients connus : un SHA-256 du compte et de la tranche d'adresses du client | `t_sign_in_client` | 30 jours après la dernière connexion depuis ce client (`VECTISPIRE_SIGN_IN_KNOWN_CLIENT_RETENTION`) | la purge horaire ; la suppression |
| Journal d'audit : auteur (nom d'utilisateur), ressource, description (peut nommer des personnes), adresse IP, agent utilisateur | `t_audit_log` | **la vie de l'installation** — voir §2.1 | pseudonymisé à la suppression du compte |
| Attributions : le nom d'utilisateur de qui a trié, approuvé, signé, importé, créé, demandé | une cinquantaine de colonnes `*_by` (liste : `erasure::ATTRIBUTIONS`) | tant que l'enregistrement dont elles font partie | pseudonymisées à la suppression du compte |
| Demandes de compte : nom d'utilisateur, adresse, nom affiché proposés ; l'empreinte du mot de passe proposé jusqu'à la décision | `t_account_request` | en attente : jusqu'à la décision ; décidées : la fenêtre de preuve (`evidence_retention_days`, 400 jours par défaut ; 0 les garde) | la décision efface l'empreinte ; la purge horaire **(nouveau en 2.0)** ; la suppression |
| Verdicts de la barrière : adresse IP du pipeline appelant, qui a demandé | `t_gate_verdict` | la fenêtre de preuve | la purge horaire |
| Droits, appartenances aux équipes, clés d'API du compte | `t_user_target`, `t_team_member`, `t_api_key` | tant que le compte | la suppression |
| Contacts de checklist (un compte désigné comme contact d'un projet et d'un modèle, `(project_id, template_id, profile)` depuis la V14) | `t_checklist_contact` | tant que le compte | la suppression **(nouveau en 2.0 : Java les laissait)** |
| Messages à envoyer (adresses des destinataires, contenus des webhooks) | `t_outbox_message` | livrés : 7 jours | la purge horaire du relais |
| Texte libre saisi par des personnes : commentaires et justifications de tri, réponses aux checklists, responsables de contrôles | plusieurs tables | tant que l'enregistrement | non parcouru automatiquement — voir §3.3 |
| Documents signés : déclarations et classeurs de checklists, paquets de rapports, exports | `t_checklist_document`, `t_report_document`, `t_report_export` | tant que le projet | non réécrits — voir §3.3 |

Hors de la base :

- **le miroir d'audit** (`VECTISPIRE_AUDIT_MIRROR`), une ligne JSON par entrée, avec les mêmes champs
  personnels. Sa conservation est celle du collecteur de journaux qui l'emporte.
- **le SIEM**, qui reçoit les événements de sécurité (connexions, refus) avec l'auteur et l'adresse. Sa
  conservation est celle du SIEM.
- **les sauvegardes** ([`BACKUP_AND_RESTORE_RUST.fr.md`](BACKUP_AND_RESTORE_RUST.fr.md)), qui contiennent tout ce qui
  précède jusqu'à leur expiration.
- **les journaux du processus** (sortie standard) : ils nomment des comptes sur certaines erreurs ; jamais un
  mot de passe ni un jeton.

### 2.1 Pourquoi le journal d'audit n'est pas purgé par ancienneté

Chaque entrée porte l'empreinte de la précédente ; supprimer les plus anciennes ferait pointer la suivante
vers une entrée disparue, ce que la vérification signale comme une suppression — l'altération même que la
chaîne doit révéler. Et ce journal est la preuve que les référentiels de conformité demandent. Il est donc
gardé pour la vie de l'installation, et **c'est la personne qu'on en efface, pas l'entrée**, quand son
compte est supprimé (§3). Un exploitant qui doit faire vieillir le journal garde le miroir le temps qu'il
décide et repart d'une installation neuve — une décision hors de l'outil.

## 3. Effacement : supprimer un compte

Supprimer un compte — par un administrateur (`DELETE /api/v1/users/{id}`) ou par l'annuaire SCIM
(`DELETE /scim/v2/Users/{id}`) — efface la personne **en une seule transaction** : tout ce qui suit a lieu,
ou rien.

### 3.1 Supprimé

La ligne du compte (noms, adresse, empreinte du mot de passe, second facteur), ses sessions, défis du second
facteur, droits, appartenances aux équipes, clés d'API, les demandes de compte qui le concernent ou qu'il a
déposées, les gestes d'administration qui le nomment, les clients depuis lesquels il s'est connecté, et les
contacts de checklist qu'il était.

### 3.2 Pseudonymisé

Ce qui consigne un acte reste, parce que c'est une preuve pour d'autres — l'approbateur d'une règle que la
personne a proposée, l'auditeur d'une checklist qu'elle a signée. Les noms de la personne y sont remplacés par
**`erased:<identifiant du compte>`** :

- **chaque entrée d'audit qui la nomme**, par nom d'utilisateur, adresse électronique ou nom affiché, comme
  auteur, comme ressource ou dans la description. Là où la personne était l'auteur, l'adresse IP et l'agent
  utilisateur de l'entrée sont retirés ; là où un administrateur agissait sur elle, ceux de l'administrateur
  sont gardés.
- **chaque attribution** (colonnes `*_by`) : le nom d'utilisateur, ou l'attribution d'une de ses clés d'API
  (`alice (API key ci)`).
- **deux colonnes de texte libre** connues pour contenir des noms : le responsable d'un contrôle et les
  auteurs d'un brouillon de modèle de checklist.

Le pseudonyme est le même pour toutes les traces de la personne : l'enregistrement montre encore qu'une
personne a proposé et une autre approuvé. Rien dans la base ne le relie à un nom une fois la ligne du compte
supprimée. Aucun nouveau compte ne peut le prendre — `:` est interdit dans un nom d'utilisateur — si bien
qu'une personne recevant plus tard le même nom d'utilisateur n'hérite pas des décisions de la personne
supprimée.

La suppression écrit une entrée d'audit, `USER_DELETED`, qui ne nomme le compte que par son identifiant et
son pseudonyme, et compte ce qui a été effacé : `Account deleted: erased:42 — personal data erased: 118 audit
entries and 6 attributions pseudonymised — seal sha256:…`.

**La chaîne d'audit se vérifie toujours.** Une entrée effacée garde son empreinte et son lien : l'entrée
suivante pointe toujours vers elle, et une suppression à côté est toujours détectée. Son contenu n'est plus
comparé à son empreinte — il a été réécrit après avoir été haché — et elle consigne quelle entrée
`USER_DELETED` l'a effacée. La vérification (`GET /api/v1/audit-log/verify`) n'accepte une entrée effacée que
si cette entrée existe dans la chaîne et a été écrite après elle, et compte les entrées effacées à part
(`erased`, à côté de `verified` et `unverifiable`).

L'entrée de la suppression **scelle** aussi ce qui a été effacé : sa description se termine par
` — seal sha256:…`, l'empreinte de toutes les entrées effacées telles qu'elles sont après l'effacement, que
l'empreinte de l'entrée elle-même couvre. La vérification compare les entrées effacées au sceau le plus
récent. Une entrée modifiée à la main et marquée « effacée » casse la chaîne, qu'elle nomme ou non un
effacement réel, et une entrée effacée puis modifiée la casse aussi.

### 3.3 Non atteint — à traiter par l'exploitant

- **Le texte libre écrit par des personnes** — un commentaire de tri disant « demandé à Alice », une réponse
  de checklist — n'est pas parcouru : réécrire ce que des personnes ont écrit altérerait leur preuve.
  Cherchez-le à la demande (§4) et corrigez-le par les écrans s'il doit disparaître.
- **Les documents signés** — déclarations et classeurs de checklists, paquets de rapports — sont gardés tels
  que produits : un document signé que l'on réécrit ne se vérifie plus. Ils partent avec leur projet.
- **Les copies hors de la base** : le miroir d'audit, le SIEM, les sauvegardes, les journaux collectés sur la
  sortie standard. La demande d'effacement doit être transmise à qui les exploite. La comparaison du miroir se
  fait par empreinte, et l'effacement garde l'empreinte : une entrée effacée correspond toujours à sa ligne du
  miroir.
- **Un compte que le fournisseur d'identité ou l'annuaire recrée** : le supprimer dans Vectispire ne le
  supprime pas là-bas. Retirez d'abord la personne de l'annuaire.

### 3.4 Procédure pour une demande d'effacement (article 17)

1. Vérifier si une obligation légale ou un contentieux impose de garder l'identité de la personne dans le
   journal d'audit (art. 17(3)(b) et (e)). Si oui, ne pas encore supprimer le compte : le désactiver
   (`PATCH /api/v1/users/{id}` avec `{"active": false}`), ce qui clôt ses sessions et garde l'enregistrement.
2. Retirer la personne du fournisseur d'identité ou de l'annuaire SCIM, si elle en vient.
3. Supprimer le compte — l'écran des comptes, ou `DELETE /api/v1/users/{id}`. Noter l'identifiant : le
   pseudonyme est `erased:<id>`.
4. Vérifier la chaîne d'audit : `GET /api/v1/audit-log/verify` répond `intact: true`, et `erased` a augmenté.
5. Chercher les noms de la personne dans le texte libre (§4, étape 4) et corriger ce qui doit disparaître.
6. Transmettre la demande aux responsables du miroir, du SIEM et des sauvegardes.

## 4. Droit d'accès (article 15)

Un administrateur rassemble ce que Vectispire détient sur une personne :

1. **Le compte** : `GET /api/v1/users` (sa ligne : nom d'utilisateur, adresse, nom affiché, rôle, état,
   second facteur, sessions ouvertes) et `GET /api/v1/users/{id}/targets` (ses droits).
2. **Ses sessions** — la personne elle-même : `GET /api/v1/me/sessions` (clients et adresses).
3. **Le journal d'audit** : `GET /api/v1/audit-log?user_id=<nom d'utilisateur>` pour ce qu'elle a fait, et
   `GET /api/v1/audit-log?search=<nom d'utilisateur>` (puis l'adresse, puis le nom affiché) pour ce qui la
   nomme, une page à la fois (`limit` jusqu'à 500, `offset`).
4. **Attributions et texte libre** : l'exploitant de la base cherche le nom d'utilisateur dans les colonnes
   `*_by` listées par `erasure::ATTRIBUTIONS`, et les noms dans les colonnes de commentaires.
5. Les copies hors de la base (§2), auprès de qui les exploite.

Gardez la réponse comme un export pour la personne ; Vectispire ne la conserve pas.

## 5. Réglages qui changent une durée de conservation

| Réglage | Défaut | Régit |
|---|---|---|
| `VECTISPIRE_SIGN_IN_KNOWN_CLIENT_RETENTION` (environnement, durée ISO-8601) | `P30D` | clients connus |
| `evidence_retention_days` (écran des réglages) | 400 | verdicts de la barrière, SBOM de build, captures de conformité, demandes de compte décidées ; 0 les garde pour toujours |
| `retention_max_age_days`, `retention_keep_per_target` (écran des réglages) | 90, 10 | charges brutes des analyses (aucune donnée personnelle) |
| Durée des sessions (absolue, inactivité) | 12 h, 60 min | sessions |
