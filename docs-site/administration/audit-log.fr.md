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

## Quoi vérifier, et quand

- Après tout changement de privilège inattendu.
- Avant d'exporter des [preuves de conformité](../guide/compliance.md).
- Périodiquement, pour que la réponse ne soit pas cherchée pour la première fois le jour où
  elle compte.

## Voir aussi

[Utilisateurs et équipes](users-and-teams.md) ·
[Historique et preuves](../guide/history.md) — le registre de triage, qui est un autre document
pour une autre question.
