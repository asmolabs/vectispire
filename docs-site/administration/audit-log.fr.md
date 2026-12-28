# Journal d'audit

Un registre chaîné par empreintes, où toute altération se voit, de ce qui a été fait et par qui : chaque entrée porte l'empreinte de la précédente, si bien qu'une modification ou une suppression sélective est détectée — pas empêchée.

!!! info "Qui peut le lire"
    Les administrateurs, le CISO, et le rôle **Auditeur** — qui lit cette page et ne change rien,
    nulle part. Avant que ce rôle existe, ouvrir le journal d'audit à quelqu'un revenait à lui
    donner aussi le droit de réécrire la politique qu'il venait vérifier. Le rôle **Lecteur du
    journal d'audit** lit cette page et rien d'autre : pas même le parc que voit l'auditeur
    ([Rôles](users-and-teams.fr.md#roles)).

![Le journal d'audit : la chaîne vérifiée intacte, les entrées antérieures au chaînage comptées à part, au-dessus de trois entrées.](../assets/screens/fr/audit-log.png)

## Pourquoi une chaîne

Chaque entrée est chaînée à la précédente, si bien qu'une entrée ne peut être modifiée ou
retirée sans rompre la chaîne à partir de ce point.

Une simple table d'audit enregistre ce qui s'est passé, à condition que personne disposant d'un
accès à la base n'ait voulu lui faire dire autre chose. Une chaîne rend l'altération
**manifeste**, ce qui est une affirmation matériellement différente — et c'est celle sur
laquelle un auditeur, un assureur ou l'équipe sécurité d'un client s'interroge réellement.

L'écran de vérification contrôle la chaîne et vous dit où elle rompt.

## Le miroir

```bash
VECTISPIRE_AUDIT_MIRROR=/var/log/vectispire/audit.jsonl
```

Chaque entrée est ajoutée comme une ligne JSON, **hors de la base de données qu'elle surveille**.

C'est ce qui referme l'écart restant. Une chaîne à l'intérieur de la base détecte l'altération
par quiconque ne peut pas réécrire la chaîne entière ; une seconde copie à l'extérieur détecte
l'altération par quelqu'un qui le peut. Pointez-la vers un chemin expédié vers un magasin de
journaux où vous pouvez ajouter sans pouvoir éditer.

Désactivé signifie que le journal n'a qu'une copie — et l'écran de vérification le dit, plutôt
que de laisser entendre une garantie qu'il ne peut pas donner.

## Ancrer la chaîne auprès d'une autorité d'horodatage {#anchoring}

```bash
VECTISPIRE_AUDIT_TSA_URL=https://tsa.example.org/tsr
VECTISPIRE_AUDIT_TSA_CERT_FILE=/etc/vectispire/tsa-ca.pem
```

Une chaîne montre une modification au milieu ; elle ne peut pas montrer **ses entrées les plus récentes
supprimées**, ni le journal réécrit en entier par qui tient la base — ce qui reste est toujours une chaîne
valide. Avec une autorité d'horodatage (RFC 3161) configurée, le plan de contrôle lui envoie la tête de la
chaîne toutes les heures (`VECTISPIRE_AUDIT_ANCHOR_INTERVAL`), seulement quand la tête a bougé, et garde
le jeton qu'elle répond : la signature d'un tiers, datée par lui, sur la tête et le nombre d'entrées
chaînées jusqu'à elle.

Un jeton n'est gardé qu'une fois vérifié contre le certificat épinglé dans `VECTISPIRE_AUDIT_TSA_CERT_FILE`
et porteur du nonce envoyé ; la requête sort par la même porte que toutes les autres, refusée vers une
adresse privée sauf `VECTISPIRE_AUDIT_TSA_ALLOW_PRIVATE=true`. Aucun ancrage n'écrit d'entrée d'audit :
elle déplacerait la tête qu'il vient d'horodater.

Les ancrages sont servis aux lecteurs du journal par `GET /api/v1/audit-log/anchors`, et le paquet de
preuves les porte en `16_audit_chain_anchors.json`. Un auditeur y confronte le journal exporté hors ligne,
avec, de l'installation, rien d'autre que le certificat de l'autorité
([Guide de l'auditeur](../guide/auditors.fr.md)).

**Pourquoi une autorité d'horodatage, et pas le SIEM.** Le [SIEM](../integrations/siem.fr.md) reçoit déjà
chaque événement de sécurité, et reste l'alarme quand la chaîne se rompt. Mais ce qu'il contient ne peut
pas être montré à un auditeur comme une preuve : son contenu appartient à l'exploitant du SIEM, illisible
par un vérificateur, et sa date est celle du collecteur. Un jeton d'horodatage est une petite signature
autonome que chacun peut vérifier hors ligne.

## Lire une entrée

Le journal montre 25 entrées par page tant qu'une autre taille n'est pas choisie, sa pagination au-dessus et
au-dessous. L'opération de chaque entrée est dans la langue du lecteur, et sa description aussi : le serveur
l'enregistre en anglais, telle que la chaîne de hachage la signe, et l'écran traduit les mots du serveur
autour des données — un nom, un chemin, un nombre restent exactement tels qu'enregistrés. Une phrase que
l'interface ne connaît pas est montrée telle qu'enregistrée. La recherche ci-dessous lit le texte
enregistré : elle se fait donc en anglais.

## Filtrer

Trois filtres restreignent la liste, et seulement la liste :

- **Opération** — l'une des opérations que le journal contient (`GET /api/v1/audit-log/operation-types`) ;
- **Utilisateur** — le nom du compte, à l'identique ;
- **Recherche** — des mots trouvés dans la description ou la ressource, sans tenir compte de la casse,
  200 caractères au plus.

La vérification de la chaîne au-dessus **n'est jamais filtrée** : elle porte sur tout le journal, pour
que trois entrées restées à l'écran ne se lisent jamais comme trois entrées vérifiées. Si la liste des
opérations ne peut pas être lue, l'écran le dit à côté du filtre, et l'utilisateur et la recherche
filtrent toujours.

## Le dossier d'audit d'une période {#the-audit-dossier-of-a-period}

Ce qu'un auditeur qui teste le contrôle des exceptions demande, en une archive : sous le journal,
**Dossier d'audit** prend deux dates, incluses, à cinq ans d'écart au plus, et télécharge
`vectispire-audit-dossier-{from}-{to}.zip` (`GET /api/v1/audit-log/dossier.zip?from=AAAA-MM-JJ&to=AAAA-MM-JJ`).
Il contient, un fichier chacun :

- `exceptions.json` — les exceptions en vigueur au moment où il est pris, chacune avec son demandeur, son
  approbateur et les deux dates — ou marquée `legacy`, approuvée avant la 2.1 sans seconde personne
  enregistrée —, sa justification et sa date de réexamen ;
- `triage_rules.json` — les règles de triage permanentes vivantes pendant la période, avec leur auteur et
  leur approbateur ;
- `triage_decisions.json` — chaque décision de triage de la période, tirée de l'historique de chaque issue ;
- `audit_log.json` et `audit_verification.json` — les entrées de la période, chacune avec son empreinte et
  celle de la précédente, et la vérification de **toute** la chaîne au moment où le dossier est pris (les
  entrées d'une période ne se vérifient pas sans celles d'avant), comparée au miroir s'il est configuré ;
- `coverage.json` — le dernier scan et le dernier scan terminé de chaque cible, les cibles jamais examinées
  comptées ;
- `scanner_versions.json` — les scanners et versions que les scans de la période ont exécutés.

`dossier.json` liste chaque fichier avec son SHA-256 et est signé avec la clé documentaire de la
plateforme, comme les exports et les preuves d'un scan : `vectispire-verify` vérifie la signature et chaque
fichier en une commande ([Guide de l'auditeur](../guide/auditors.fr.md)), et `VERIFY.txt` détaille les deux
qui le font sans lui (`cosign verify-blob`, puis `sha256sum --check`). Le dossier couvre **tout le parc**,
comme le journal lui-même, et est servi aux mêmes lecteurs : les rôles de gouvernance et le lecteur
d'audit. Chaque dossier pris est enregistré comme `AUDIT_DOSSIER_EXPORTED`, avec l'empreinte du manifeste.

## Quoi vérifier, et quand

- Après tout changement de privilège inattendu.
- Avant d'exporter des [preuves de conformité](../guide/compliance.md).
- Périodiquement, pour que la réponse ne soit pas cherchée pour la première fois le jour où
  elle compte.

## Voir aussi

[Utilisateurs et équipes](users-and-teams.md) ·
[Historique et preuves](../guide/history.md) — le registre de triage, qui est un autre document
pour une autre question.
