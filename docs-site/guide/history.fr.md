# Historique et preuves

L'historique est le registre de ce qui a été détecté et de ce qui a été décidé, par cible,
conservé pour le lecteur qu'il faudra convaincre après coup et qui n'était pas là.

## Ce qu'il contient

Par dépôt, chaque scan, avec :

- la **version du projet** que ce scan a lue ;
- les issues que ce scan a observées ;
- chaque **décision de triage** prise à leur sujet — de quel statut vers quel statut, par qui,
  avec quelle justification, et contre quelle version.

![L'historique d'un dépôt : chaque scan avec ses issues, ses nouvelles et ses résolues, et les décisions de triage sur chaque issue.](../assets/screens/fr/history.png)

![L'historique de triage sur l'ensemble du parc : journal chronologique des décisions sur chaque dépôt et image visible.](../assets/screens/fr/triage-history.png)

## Les réouvertures

Quand une analyse (ou un import) retrouve une issue résolue, l'issue est rouverte, et
l'historique le dit sur une ligne à part : *rouvert — retrouvé par une analyse ou un import,
résolu depuis le* jour où sa résolution avait commencé. Une décision `fixed` que ce retour
contredit apparaît comme quittée pour *en revue* ; un jugement qui y survit — *non affecté* —
apparaît comme maintenu. Personne n'est nommé, parce que personne n'a décidé : la ligne est un
fait sur l'issue, pas une décision, et le compte des décisions de la cible ne l'inclut pas. Le
CSV la porte dans `decision_origin` (`reopen`) et dans sa dernière colonne,
`decision_previous_resolved_at`.

Une réouverture antérieure à cette version n'a laissé aucune ligne, et la résolution qu'elle a
close n'est pas connue.

## Les issues que personne n'a triées

Une issue non triée est imprimée comme non triée, explicitement.

C'est un choix délibéré sur ce que signifie le silence. Un historique qui les omettrait
simplement laisserait « personne n'a regardé ceci » passer pour « quelqu'un a décidé que
c'était acceptable sans l'écrire ». Ce sont deux faits différents, et un auditeur est fondé à
les distinguer.

## Exporter

En **PDF** et en **CSV**.

Le PDF est écrit pour une personne : un auditeur, l'équipe sécurité d'un client, un assureur.
Le CSV est destiné à l'analyse que quelqu'un veut mener lui-même.

Le dossier d'un dépôt propose les deux au-dessus de ses scans ; le PDF n'est dessiné par le serveur que
lorsqu'on le demande. À côté de chaque scan **terminé**, **OpenVEX** enregistre ce que disent en VEX les
constats de ce scan (`scan-<id>-openvex.json`) — un scan en attente ou en échec n'a rien à affirmer.

## Les demandes en attente d'approbation

Une décision de clôture prise par quelqu'un qui ne peut pas l'approuver est mise en attente
d'approbation, et l'historique dit ce qu'elle demandait — *asking for will_not_fix* — parce que
l'approbation accorde ce statut ou est refusée : sans lui, la trace montrerait une demande et une
approbation sans dire si l'approbateur a accordé ce qui était demandé. Le JSON le porte dans
`requestedStatus`, le CSV dans sa dernière colonne, `decision_requested_status`, vide sur toute
autre ligne. Une demande mise en attente avant que 0.11.0 ne l'enregistre apparaît sans.

## Voir aussi

- [Constats et triage](issues.md) — comment les décisions sont consignées en premier lieu.
- [Journal d'audit](../administration/audit-log.md) — la chaîne à altération détectable en dessous.
- [Conformité](compliance.md) — l'évaluation par référentiel que ce registre soutient.
