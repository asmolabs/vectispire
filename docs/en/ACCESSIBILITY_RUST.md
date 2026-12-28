# Accessibility of the interface — Vectispire 2

*Version française : [`docs/fr/ACCESSIBILITY_RUST.fr.md`](../fr/ACCESSIBILITY_RUST.fr.md).*

The target is **WCAG 2.1 level AA** for the Rust interface (`vectispire-rust/crates/vectispire-ui`, Dioxus 0.7,
served by the control plane). This page says what is checked by a machine on every push, what was checked by
hand and how, and what has not been checked yet. It is the reference an auditor or a customer's accessibility
officer reads; it does not claim more than the checks below show.

## Checked automatically, on every push

The `browser` job of `.github/workflows/rust.yml` builds the interface for the browser, then runs
`vectispire-rust/scripts/test-browser.sh` — the same script a developer runs. It starts MySQL 9.4 and the
control plane serving the build (the page an installation serves, not a development server), seeds one
repository and one open issue, and runs the Playwright suite of `vectispire-rust/e2e/` in Playwright's own
image, pinned by digest, with Chromium.

**axe-core** (`e2e/tests/accessibility.spec.ts`), the rules axe tags with a WCAG 2.0 or 2.1 success criterion
of level A or AA (`wcag2a`, `wcag2aa`, `wcag21a`, `wcag21aa`), in the **light and the dark theme**, on:

| Screen | Path |
|---|---|
| Sign-in, and its second step (the authentication code) | `/` signed out (`/login`, `/login (second factor)`) |
| Overview & posture | `/`, `/remediation` |
| Findings & exploration | `/issues`, `/issues/{id}`, `/approvals`, `/attack-surface`, `/attack-paths` |
| Targets, projects & scans | `/repositories`, `/containers`, `/solutions`, `/projects/{id}`, `/scans`, `/scans/{id}` |
| Compliance & evidence | `/compliance`, `/certified-scope`, `/gate-verdicts`, `/owasp`, `/scan-coverage` |
| Governance & configuration | `/gate-policies`, `/siem`, `/integrations`, `/licenses`, `/plugins`, `/settings` |
| Administration | `/users`, `/teams`, `/api-keys`, `/agents`, `/credentials`, `/audit-log` |
| One's own account | `/account` |
| Repository tool panels | `/repositories` (CI/CD integration, Imports, Security badge) |
| Dialogs open over a screen | `/gate-policies` (Edit the global policy), `/repositories` (Delete confirmation), `/compliance` (Verify the signature) |

Any violation fails the job unless `vectispire-rust/e2e/axe-exceptions.txt` lists it — rule, screen, and the
reason it is accepted. An exception that matches nothing in the run fails the job as well, so the list can only
shrink. **It is empty.**

**The keyboard** (`e2e/tests/keyboard.spec.ts`) — what axe cannot see, every step by the keyboard alone:

- the sign-in's Tab order (the theme's three buttons — System, Light, Dark —, the accent, the language, user name,
  password, the button), the form sent with Enter; the second step's field takes the focus when the password form
  gives way to it;
- the theme chosen by the keyboard says it is pressed (`aria-pressed`) and pins the page (`data-theme`); the
  accent's list opens with Enter, a choice applies it (`data-accent`) and gives the focus back to its button, and
  Escape closes the list with the focus on that button;
- `<html lang>` and the document's title, on the sign-in and after it; the title follows the language;
- the first Tab offers the "skip to content" link, visible; Enter puts the focus on the content;
- a screen chosen in the menu: the title names it, the focus moves to the new content, a polite live region
  announces it, the menu marks it `aria-current="page"`;
- "Search or go to…": what is typed narrows the menu to the matching entries, Enter opens the first one, and the
  focus goes to the new content as for any screen change;
- a confirmation dialog opened with Enter: the focus is inside, Tab and Shift+Tab go round inside it and never
  onto the page behind, Escape closes it and gives the focus back to the button that opened it;
- at a phone's width, the menu opens from its button, the content under it is out of Tab's reach while it is
  open (`inert`), and Escape closes it and gives the focus back to the button.

Without these the suite fails: run against the interface as it was before (12/12/2026), axe reported a missing
`lang` on every screen and the keyboard tests failed on the missing `lang` and on Tab reaching the content
hidden under the phone's menu.

**Contrast** is measured separately, without a browser: `crates/vectispire-ui/tests/contrast.rs` computes the
WCAG ratio of every colour pair the stylesheet puts together, in both themes **and for each of the five accents**
(4.5:1 for text, 3:1 for boundaries, the focus ring, a chart's marks and the accent picker's swatches). The accents
are a closed list for that reason: a colour is offered only once all its pairs pass. Motion — a screen's cascade,
a card's lift, a chart drawn once, a dialog coming in — stops under `prefers-reduced-motion`, which the axe run
emulates, and carries no information of its own. The page titles are held by `tests/page.rs`, the dialog's focus decision
by `tests/dialog.rs`.

## What the checks found, and what was fixed (12/12/2026)

| Finding | Criterion | Fix |
|---|---|---|
| `<html>` had no `lang` | 3.1.1 (A) | set from the reader's language, and changed with it |
| Every screen was titled "Vectispire" | 2.4.2 (A) | "*screen* — Vectispire", the menu's own word for the screen; an item's screen adds its id ("Issue 42"); a screen that reads what it shows says the name its heading shows once read ("Checkout — Vectispire" for a project, "Security checklist — Checkout — Vectispire" for its checklist; `page::use_subject`) |
| A screen change was silent, the focus left on the menu link | 2.4.3 (A), 4.1.3 (AA) | the focus goes to the new content; a polite live region names the screen |
| The account link and the language button were named by words that are not written on them | 2.5.3 (A) | the visible text first, the purpose after it ("admin — My account", "FR — Language") |
| The solutions' "File into project" and "Move to…" buttons, likewise | 2.5.3 (A) | their names start with the visible words |
| The four credential fields of the settings had no label | 1.3.1, 4.1.2 (A) | named by the credential they replace |
| The second factor's field did not take the focus; it fell to `<body>` | 2.4.3 (A) | the field takes the focus as the step appears |
| The phone's menu: Escape did not close it; Tab walked onto the content hidden under it | 2.1.1 (A), 2.4.3 (A) | Escape closes it and gives the focus back; the content is `inert` while it is open |

Already in place before this work, and now held by the suite: the skip link, the visible focus ring
(`:focus-visible`, measured at 3:1), the WAI-ARIA dialog with its focus trap and Escape, labelled form fields,
`role="alert"` on errors, severity shown by a word and a shape and never by colour alone.

## Checked by hand

- **The keyboard**: in Chromium only, through the suite above and the earlier sessions recorded in
  `vectispire-rust/ARCHITECTURE.md` ("Checked in a browser", "The dialog's keyboard"). Firefox and Safari have
  not been tried.
- **A screen reader: not yet.** No pass with VoiceOver, NVDA or JAWS has been made on Vectispire 2. The
  accessible names, roles and live regions are what axe and the keyboard suite assert, which is necessary but
  not the same as a person listening to the screens. This is the first item below.

## Not checked yet

- **A screen-reader pass** by a person: VoiceOver with Safari and NVDA with Firefox, on the screens of the table
  above — the announcement of a screen change, the dialog read as a question, a table's headers, a form's errors.
- **The other screens.** The remaining 18 screens of the 45-entry menu (Security, Quality, Posture analytics, Scorecards, Exceptions, Triage rules, Triage history, Threat intel, Blast radius, Notification center, Component inventory, Scan queue, Statement of applicability, Compliance history, Checklist templates, Rule sets, SARIF sources, Forge connections) and remaining detail views (such as a project's checklist or a rule set) are titled and use the same components, but axe does not open them yet; each added to `SCREENS` in `accessibility.spec.ts` (currently 31 paths plus 3 `/repositories` panels and 3 dialogs) is examined in both themes from then on.
- **States the seed does not produce**: a form's refused submission, a long backlog with its pager, a project's
  checklist, the charts of the dashboard and the posture screens with data (their text alternatives).
- **Reflow and resizing** (1.4.10, 1.4.4, 1.4.12): the phone width is laid out (one column, tables scrolling
  sideways) and was looked at in Chromium at 390px, but no test zooms to 400 % or overrides text spacing.
- **Before the module starts**, the page dx writes has no `lang`: it is set by the interface once loaded. The
  page shows nothing but the stylesheet's background until then.
- **The session's end** (2.2.1, timing adjustable): an idle session ends without a warning beforehand; the
  sign-in then says "Your session has expired" and comes back to the same screen. The limit is a security
  control, which 2.2.1 allows; a warning before it would be better.
- **WCAG 2.2** (focus not obscured, target size, dragging) is not the target and is not checked.
