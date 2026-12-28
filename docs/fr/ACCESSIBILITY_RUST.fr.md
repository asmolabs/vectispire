# Accessibilité de l'interface — Vectispire 2

*English version: [`docs/en/ACCESSIBILITY_RUST.md`](../en/ACCESSIBILITY_RUST.md).*

L'objectif est le **niveau AA des WCAG 2.1** pour l'interface Rust (`vectispire-rust/crates/vectispire-ui`,
Dioxus 0.7, servie par le plan de contrôle). Cette page dit ce qu'une machine vérifie à chaque push, ce qui a été
vérifié à la main et comment, et ce qui ne l'a pas encore été. C'est la référence que lit un auditeur ou le
référent accessibilité d'un client ; elle n'affirme rien de plus que ce que montrent les vérifications ci-dessous.

## Vérifié automatiquement, à chaque push

Le job `browser` de `.github/workflows/rust.yml` construit l'interface pour le navigateur, puis lance
`vectispire-rust/scripts/test-browser.sh` — le même script qu'un développeur lance. Il démarre MySQL 9.4 et le
plan de contrôle qui sert cette construction (la page que sert une installation, pas un serveur de
développement), y dépose un dépôt et une vulnérabilité ouverte, et lance la suite Playwright de
`vectispire-rust/e2e/` dans l'image de Playwright, épinglée par empreinte, avec Chromium.

**axe-core** (`e2e/tests/accessibility.spec.ts`) : les règles qu'axe rattache à un critère de succès des WCAG 2.0
ou 2.1 de niveau A ou AA (`wcag2a`, `wcag2aa`, `wcag21a`, `wcag21aa`), dans le **thème clair et le thème
sombre**, sur :

| Écran | Chemin |
|---|---|
| Connexion, et sa seconde étape (le code d'authentification) | `/` déconnecté (`/login`, `/login (second factor)`) |
| Vue d'ensemble et posture | `/`, `/remediation` |
| Constats et exploration | `/issues`, `/issues/{id}`, `/approvals`, `/attack-surface`, `/attack-paths` |
| Cibles, projets et analyses | `/repositories`, `/containers`, `/solutions`, `/projects/{id}`, `/scans`, `/scans/{id}` |
| Conformité et preuves | `/compliance`, `/certified-scope`, `/gate-verdicts`, `/owasp`, `/scan-coverage` |
| Gouvernance et configuration | `/gate-policies`, `/siem`, `/integrations`, `/licenses`, `/plugins`, `/settings` |
| Administration | `/users`, `/teams`, `/api-keys`, `/agents`, `/credentials`, `/audit-log` |
| Son propre compte | `/account` |
| Panneaux d'outils des dépôts | `/repositories` (intégration CI/CD, imports, badge de sécurité) |
| Dialogues ouverts sur un écran | `/gate-policies` (édition de la politique globale), `/repositories` (confirmation de suppression), `/compliance` (vérification de signature) |

Toute violation fait échouer le job, sauf si `vectispire-rust/e2e/axe-exceptions.txt` la liste — règle, écran,
et la raison pour laquelle elle est acceptée. Une exception qui ne correspond à rien dans l'exécution le fait
échouer aussi : la liste ne peut que rétrécir. **Elle est vide.**

**Le clavier** (`e2e/tests/keyboard.spec.ts`) — ce qu'axe ne voit pas, chaque pas au clavier seul :

- l'ordre de tabulation de la connexion (les trois boutons du thème — Système, Clair, Sombre —, l'accent, la
  langue, nom d'utilisateur, mot de passe, le bouton), le formulaire envoyé par Entrée ; le champ de la seconde
  étape prend le focus quand le formulaire du mot de passe lui cède la place ;
- le thème choisi au clavier se dit enfoncé (`aria-pressed`) et fixe la page (`data-theme`) ; la liste des
  accents s'ouvre par Entrée, un choix l'applique (`data-accent`) et rend le focus à son bouton, et Échap ferme la
  liste en laissant le focus sur ce bouton ;
- `<html lang>` et le titre du document, à la connexion et après ; le titre suit la langue ;
- la première tabulation propose le lien « aller au contenu », visible ; Entrée met le focus sur le contenu ;
- un écran choisi dans le menu : le titre le nomme, le focus va au nouveau contenu, une région live polie
  l'annonce, le menu le marque `aria-current="page"` ;
- « Rechercher ou aller à… » : ce qui est tapé réduit le menu aux entrées qui correspondent, Entrée ouvre la
  première, et le focus va au nouveau contenu comme pour tout changement d'écran ;
- un dialogue de confirmation ouvert par Entrée : le focus est dedans, Tab et Maj+Tab tournent à l'intérieur sans
  jamais atteindre la page derrière, Échap le ferme et rend le focus au bouton qui l'a ouvert ;
- à la largeur d'un téléphone, le menu s'ouvre par son bouton, le contenu qu'il recouvre est hors de portée de
  Tab tant qu'il est ouvert (`inert`), et Échap le ferme et rend le focus au bouton.

Sans ces corrections la suite échoue : lancée sur l'interface telle qu'elle était avant (12/12/2026), axe signalait
l'absence de `lang` sur chaque écran, et les tests clavier échouaient sur ce `lang` manquant et sur Tab
atteignant le contenu caché sous le menu du téléphone.

**Le contraste** est mesuré à part, sans navigateur : `crates/vectispire-ui/tests/contrast.rs` calcule le rapport
WCAG de chaque paire de couleurs que la feuille de style associe, dans les deux thèmes **et pour chacun des cinq
accents** (4,5:1 pour le texte, 3:1 pour les bordures, l'anneau de focus, les marques des graphiques et les
pastilles du sélecteur d'accent). Les accents forment une liste fermée pour cette raison : une couleur n'est
proposée qu'une fois toutes ses paires passées. Le mouvement — la cascade d'un écran, le relief d'une carte, un
graphique tracé une fois, un dialogue qui entre — s'arrête sous `prefers-reduced-motion`, que l'exécution d'axe
émule, et ne porte aucune information à lui seul. Les titres de page sont tenus par `tests/page.rs`, la
décision de focus du dialogue par `tests/dialog.rs`.

## Ce que les vérifications ont trouvé, et ce qui a été corrigé (12/12/2026)

| Constat | Critère | Correction |
|---|---|---|
| `<html>` n'avait pas de `lang` | 3.1.1 (A) | posé selon la langue du lecteur, et changé avec elle |
| Chaque écran s'intitulait « Vectispire » | 2.4.2 (A) | « *écran* — Vectispire », le mot du menu pour cet écran ; l'écran d'un élément ajoute son identifiant (« Constat 42 ») ; un écran qui lit ce qu'il montre dit, une fois lu, le nom que montre son titre (« Checkout — Vectispire » pour un projet, « Checklist de sécurité — Checkout — Vectispire » pour sa checklist ; `page::use_subject`) |
| Un changement d'écran était muet, le focus laissé sur le lien du menu | 2.4.3 (A), 4.1.3 (AA) | le focus va au nouveau contenu ; une région live polie nomme l'écran |
| Le lien du compte et le bouton de langue étaient nommés par des mots qui n'y sont pas écrits | 2.5.3 (A) | le texte visible d'abord, la fonction ensuite (« admin — Mon compte », « EN — Langue ») |
| Les boutons « Ranger dans un projet » et « Déplacer vers… » des solutions, de même | 2.5.3 (A) | leur nom commence par les mots visibles |
| Les quatre champs de secrets des paramètres n'avaient pas de libellé | 1.3.1, 4.1.2 (A) | nommés par le secret qu'ils remplacent |
| Le champ du second facteur ne prenait pas le focus ; il tombait sur `<body>` | 2.4.3 (A) | le champ prend le focus quand l'étape apparaît |
| Le menu du téléphone : Échap ne le fermait pas ; Tab parcourait le contenu caché dessous | 2.1.1 (A), 2.4.3 (A) | Échap le ferme et rend le focus ; le contenu est `inert` tant qu'il est ouvert |

Déjà en place avant ce travail, et désormais tenu par la suite : le lien d'évitement, l'anneau de focus visible
(`:focus-visible`, mesuré à 3:1), le dialogue WAI-ARIA avec son piège de focus et Échap, les champs de
formulaire étiquetés, `role="alert"` sur les erreurs, la gravité dite par un mot et une forme, jamais par la seule
couleur.

## Vérifié à la main

- **Le clavier** : dans Chromium seulement, par la suite ci-dessus et les sessions antérieures consignées dans
  `vectispire-rust/ARCHITECTURE.md` (« Checked in a browser », « The dialog's keyboard »). Firefox et Safari
  n'ont pas été essayés.
- **Un lecteur d'écran : pas encore.** Aucun passage avec VoiceOver, NVDA ou JAWS n'a été fait sur Vectispire 2.
  Les noms accessibles, les rôles et les régions live sont ce qu'affirment axe et la suite clavier, ce qui est
  nécessaire mais n'équivaut pas à une personne qui écoute les écrans. C'est le premier point ci-dessous.

## Pas encore vérifié

- **Un passage au lecteur d'écran** par une personne : VoiceOver avec Safari et NVDA avec Firefox, sur les
  écrans du tableau ci-dessus — l'annonce d'un changement d'écran, le dialogue lu comme une question, les
  en-têtes d'un tableau, les erreurs d'un formulaire.
- **Les autres écrans.** Les 18 écrans restants du menu de 45 entrées (Sécurité, Qualité, Analytique de posture, Cartes de score, Exceptions, Règles de triage, Historique de triage, Renseignement sur les menaces, Rayon d'impact, Centre de notifications, Inventaire des composants, File d'analyses, Déclaration d'applicabilité, Historique de conformité, Modèles de checklist, Jeux de règles, Sources SARIF, Connexions aux forges) ainsi que les vues de détail restantes (comme la checklist d'un projet ou un jeu de règles) ont leur titre et utilisent les mêmes composants, mais axe ne les ouvre pas encore ; chacun ajouté à `SCREENS` dans `accessibility.spec.ts` (actuellement 31 chemins plus 3 panneaux sur `/repositories` et 3 dialogues) est examiné dans les deux thèmes à partir de là.
- **Les états que le jeu de données ne produit pas** : l'envoi refusé d'un formulaire, un long backlog avec sa
  pagination, la checklist d'un projet, les graphiques du tableau de bord et de la posture avec des données
  (leurs alternatives textuelles).
- **La redistribution et l'agrandissement** (1.4.10, 1.4.4, 1.4.12) : la largeur d'un téléphone est mise en page
  (une colonne, les tableaux défilant latéralement) et a été regardée dans Chromium à 390 px, mais aucun test ne
  zoome à 400 % ni ne force l'espacement du texte.
- **Avant que le module démarre**, la page que dx écrit n'a pas de `lang` : l'interface le pose une fois chargée.
  Jusque-là la page n'affiche que le fond de la feuille de style.
- **La fin de session** (2.2.1, réglage du délai) : une session inactive se termine sans avertissement préalable ;
  la connexion dit alors « Votre session a expiré » et ramène au même écran. La limite est une mesure de sécurité,
  ce que 2.2.1 admet ; un avertissement avant serait mieux.
- **Les WCAG 2.2** (focus non masqué, taille des cibles, glisser) ne sont pas l'objectif et ne sont pas vérifiées.
