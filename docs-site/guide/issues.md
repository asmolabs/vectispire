# Issues and triage

An issue is one problem, tracked across scans. It is where the work actually happens.

![The findings list: open vulnerabilities and exposed secrets with severity, KEV badge, component, remediation deadline and triage state.](../assets/screens/en/issues.png)

![The findings list in dark mode.](../assets/screens/en/issues-dark.png)

## What identifies an issue

The fingerprint deliberately **ignores the package version**. A dependency that stays
vulnerable through three patch releases is one issue with one history and one decision,
not three issues that each need deciding again.

Each issue carries: when it was first seen, how many times it has been seen, whether a fix
version exists, whether the package is direct or transitive, its EPSS score, its KEV
status, and its triage history.

## The two axes

| | Written by | Values |
|---|---|---|
| **State** | the pipeline, from what scanners observed | `open`, `resolved` |
| **Triage status** | a person | `under review`, `affected`, `not affected`, `will not fix`, `fixed` — and `pending approval` while a decision waits for a second person |

They never write to each other. Suppressing an issue does not resolve it, and a scan
resolving an issue does not erase what somebody decided about it.

## Triaging

Open an issue and record a decision in the VEX vocabulary, with a **justification** and
optionally a **comment**. The justification is the part that has to survive you: "not
reachable in our configuration", "not shipped in production", "vendored code we do not
execute".

`not affected`, `will not fix` and `fixed` **settle** the issue: it stops failing the gate and leaves
the backlog's figures. Under [four-eyes](../administration/four-eyes.md), somebody who may not approve
only requests `fixed` — the issue waits in `pending approval`, still counted, until an approver grants it.
**`not affected` and `will not fix` always wait for a second person**, whoever asks — an administrator
too — and whatever the setting (2.1): the dialog says *request* rather than *save*, the issue page shows
who asked and, once approved, who approved, and the request is approved from the issue or from
**Findings → Pending approvals** ([Accepted risks: always four eyes](../administration/four-eyes.md#accepted-risks-always-four-eyes)).
The row says what was asked for, and an approver opening it finds that status and the proposed review
date already chosen: the request is granted as asked or turned down, never granted as something else.

![Issue detail: CVE description, CVSS and EPSS scores, CISA KEV status, linked ticket, occurrences across scans and decision history.](../assets/screens/en/issue-detail.png)

![Issue detail in dark mode.](../assets/screens/en/issue-detail-dark.png)

![Pending approvals: issue exceptions and standing triage rules awaiting a second person to approve or turn down.](../assets/screens/en/approvals.png)

A decision is never written over what changed since you opened the issue. If a scan folded the issue, or
somebody else decided, between your reading and your saving, the decision is refused with *the issue
changed meanwhile* and nothing is recorded: open it again and decide on what it says now. A scan
writing while you decide does not undo your decision either — it reads the issue again and keeps it.

### Accepting a risk

**Will not fix — risk accepted** is for a vulnerability that does apply and that the team has decided
not to fix. It is not *not affected*: every VEX justification says why a product is **not** exposed,
and none of them is true here. So the decision carries **no justification** — the server refuses one —
and **requires a review date**: an acceptance without a date is the one nobody looks at again. The
exported VEX documents keep saying the product is affected, with no fix planned
([decision 0041](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/en/decisions/0041-will-not-fix-is-not-not-affected.md)), and the acceptance appears in the [exceptions register](exceptions.md).

Before 0.11.0 an acceptance had no status of its own and was recorded as *not affected* with a
justification picked from a list in which none applied; a tracker's *Won't Fix* became one too.

### Review dates

A suppression is a statement about a context, and contexts change. Set a **review date**
on the decision and the issue returns to *under review* at that date, with its
justification and comment intact.

This is the mechanism that stops a triage backlog from decaying into permanent silence.
"Not reachable in our configuration" was true when the configuration was what it was.

Issues past their deadline are flagged as such in the list.

### Bulk triage

One CVE across forty repositories is **one judgement about one context**, not forty — and
deciding it forty times is how triage stops happening.

Narrow the list with the filters, select, decide once. The transaction is all-or-nothing,
and each issue still records its own transition in its own history: a bulk decision that
silently rewrote forty rows would be indistinguishable from forty rows edited by hand, and
the record has to be able to tell the difference.

### Standing triage rules {#standing-triage-rules}

Bulk triage settles the issues that exist. The next scan that finds the same thing elsewhere — another
test fixture holding a dummy key, the same CVE in a new image — opens a new issue, and the judgement has
to be made again. A **standing triage rule** makes it once: *in this repository (or project), findings of
this type, this identifier, under this path, are decided so*, until a review date.

**It decides; it never hides.** The scan still records the finding and the issue is still created. The
rule settles it as it is created, and its history says so — *by standing rule #N*, with no person as
author. Nothing is filtered before ingestion, so a rule cannot make a finding disappear, and an issue it
settled is counted, exported and reopened like any other ([decision 0050](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/en/decisions/0050-a-standing-triage-rule-decides-new-issues-it-never-hides-a-finding.md)).

**What a rule says**: a scope (one repository or one project), a finding type, an identifier (a rule id,
a CVE…), a path pattern (`*` within a directory, `**` across them; brackets and braces are refused), the
tool for plugin and imported findings, and the decision itself — the status, its justification and a
comment — with a **review date**, at most a year away. Each issue it settles takes that date.

**Approved like the decision it repeats.** A rule is a standing acceptance, so it always waits for a
second person, whoever proposes it and whatever the four-eyes setting (2.1); under
[four-eyes](../administration/four-eyes.md#standing-triage-rules) that person must also be independent of
the proposer. Proposing needs write access and sight of every repository the
scope covers; an absent or invisible rule answers as not found. An API key cannot propose one.

**Secrets are allowed, narrowly.** A rule about secrets names the **exact rule id**, a path that names a
**directory** (`src/test/fixtures/**`, not `**`), a review **within 90 days**, and **always takes two
people**, whatever the four-eyes setting. It cannot tell a placeholder from a real key — only the agent
sees the value — so it states where the team decided secrets are not real, and the leak event is still
raised for every one.

**Its life.** *Standing triage rules*, under **Issues**, lists them by state:

![Standing triage rules: active, awaiting approval, lapsed and retired rules with scope, pattern and decision.](../assets/screens/en/triage-rules.png)

| State | Meaning |
|---|---|
| Waiting for approval | proposed; decides nothing yet. Its proposer may withdraw it, an approver may refuse it. |
| Active | decides the matching issues each scan creates. |
| Retired | stopped; the issues it settled stay settled. |
| Revoked | it was wrong: every issue it settled returns to *under review*. |
| Lapsed | its review date passed; its issues lapse with it, as any decision does. |
| Refused | turned down before it decided anything. |

A rule is never edited: to change one, retire it and propose another.

**Issues that already exist** are not touched by a rule. Its page lists the open issues under review it
matches — at most 500, and the page says when there are more —, each linked to its own page; settle them
with a [bulk triage](#bulk-triage), ticking only those: the backlog cannot filter by path pattern. The
proposal form is on the rules screen, **New rule**.

## Filters worth knowing

- **Tool** — the tool that reported the issue: a plugin's own name for its tool, else the scanner
  (`grype`, `semgrep`, `gitleaks`, `checkov`) or the import's source. The list offers only the tools of
  the issues you may see (`GET /api/v1/issues/tools`); on the API, `tool` on `GET /api/v1/issues`, compared
  exactly, case aside. The table shows the tool in its own column.
- **Type** — includes **Plugin (analysed by Vectispire)** and **Imported (declared by CI)**, the two
  kinds of finding another tool produced (see [Plugins and SARIF imports](../administration/plugins.md)).
  The row says which plugin or which source, and the issue's page has a **Provenance** card.
- **Fixable only** — hides everything with no published fix version.
- **Direct dependencies** — hides what an upstream release, not you, has to fix.
- **Actively exploited (KEV)** — the shortest list, and the one to read first.
- **Triaged / untriaged** — what has been decided against what has not.
- **Past its deadline** — open findings past the remediation window their severity carries,
  settled triage excluded (see [Remediation times](remediation-delays.md)).
- **Project or solution** — `project_id` / `solution_id` on `GET /api/v1/issues`: the issues of the
  repositories filed in that project (or in any project of that solution) at the moment you ask, so a
  repository filed or moved since is counted where it now is. Images are in no project and never
  match. Like every filter it is **narrowed to what you may see**: a project you see only part of shows
  the issues of that part — the part the solutions tree shows you — and a project you see nothing of
  shows an empty list, exactly as a project that does not exist does. The tree's badges count with
  settled triage left out; add `unsettled=true` for the list to agree with them.

  On screen, the **Project or solution** list offers the solutions and projects of the tree you see, and
  **Every project** takes the scope off while leaving the other filters as they are. A severity figure on
  a solution or a project in **Solutions & projects**, and on a project's page, opens this list with the
  scope, that severity and **Hide settled triage** already set (see
  [Solutions and projects](../administration/solutions-and-projects.md)); the project's page also links
  to all its unsettled issues. A project the tree does not show you is named by the number in the link,
  over the ordinary empty list.
- **Target** — one repository or one image (`repository_id` / `container_id`), offered from the
  repositories and images you see; a repository and an image at once would match nothing, so the list
  takes one. The figure *n outstanding* on the repositories and images screens, a target in the solutions
  tree and **Issues of this target** on a project's page open the list narrowed to it.
- **OWASP category** — `owasp_category`: the issues the [OWASP grid](risk-analysis.md#attack-surface-and-owasp) places in `A01`…`A10`,
  or in any of the ten. A category's figure on the grid, in a week of the weekly view or in a
  repository's OWASP report opens this list with the category, the same scope and **Hide settled
  triage**, so the list and the figure agree.
- **Dates of an issue's life** — folded under the filters: *open on* a day, *first seen*, *resolved* or
  *reopened* between two days (`open_at`, `first_seen_from`/`_to`, `resolved_from`/`_to`,
  `reopened_from`/`_to`), in UTC, both ends included. With a date and no state chosen, every state is
  listed: an issue open on a past day is often resolved since. A week's figure in the weekly OWASP view
  opens the list with them.
- **Search, and one identifier** — the search box matches part of an identifier, a package or a path:
  `CVE-2021-4428` also finds `CVE-2021-44228`. It takes up to 500 characters, the longest of those
  columns, and says so under the box once it is full. A link that means one identifier — a CVE in the
  [remediation plan](remediation.md), an identifier several issues share in an OWASP report — opens the
  list with `identifier` instead, which matches **exactly** (case aside), so the list holds that
  identifier and no neighbour; so does an identifier in a [blast radius](risk-analysis.md#blast-radius), on the target
  that carries it. It shows in the **Exact identifier** field, where it can be typed or emptied; the search
  box stays free and still matches substrings beside it. Like every filter it is narrowed to what you may
  see.
- **Hide settled triage** — leaves out what was argued not affected, accepted as will not fix or
  marked fixed. It is the
  clause the dashboard's per-severity figures count by, and the links from those figures set it.

## The address is the filter

Every filter of the list is kept in its address — `/issues?severity=high&unsettled=true` —, so a filtered
list can be bookmarked or sent and opens again as it was, and an issue opened from it comes back to it.
Changing a filter rewrites the address rather than adding to the browser's history: **Back** returns to
the page the list was opened from, not through every filter tried on the way. The views (**Open**,
**Exploited**…) keep the target, project or solution chosen.

A link the list does not understand — an unknown severity, an id that is no number, a date that is no
day, a range whose end comes before its start — has that part dropped and the rest applied, rather than
failing: the screen never shows an error for what is a bad link. The dashboard's figures — a severity, the
critical issues, the actively exploited ones, those past their deadline — each open the list they count.

## Ordering that works

1. KEV entries, whatever their CVSS.
2. High EPSS.
3. Direct and fixable.
4. Everything else, by severity.

Severity-first ordering puts an unexploitable critical in a transitive dependency ahead of
an actively exploited high in a package you declared. That is the wrong afternoon's work.

## An issue's page

Besides what the issue is, where it was seen and what was decided, the page says **who detected it** — the
tool, its version when the tool declares one, and the scans that saw it first and last.

- **Proposed remediation**, for whoever may decide on the issue: asked when you press the button, never on
  opening the page. With model review on, the model's advice, said to be one; otherwise this product's own —
  the version to reach, the upgrade command when the component's ecosystem has one safe to paste, the CISA
  KEV listing and the EPSS probability. **Carry this suggestion into the triage** fills the triage form
  with the suggested VEX status, its justification where the status takes one, and its statement marked
  *[AI suggestion]*; nothing is decided until you submit the form. A suggestion of *under investigation*,
  which is no triage status, becomes *under review*.
- **All the data (JSON)**, folded: everything the server answered about the issue, as text, with **Copy the
  JSON** to put it on the clipboard (refusal or browser restriction reported), for whoever needs it whole — to
  quote it in a ticket or compare it with the scanner's own report.
- **Raw scanner output**, when the issue comes from a built-in scanner (`syft`, `grype`, `gitleaks`, `semgrep`,
  `checkov`): the provenance recorded on the most recent scan that observed it, and — for write accounts and
  auditors (or any reader for Syft's SBOM) — **View raw output** (inline up to 512 KiB) and **Download raw
  output** (`GET /api/v1/scans/{id}/evidence/{tool}`, redacted for Gitleaks, Semgrep and Checkov on the
  executor). If the executor reported no evidence, that scanner did not run in the scan, or retention removed
  the output, the page says why rather than showing an empty block. The platform governor reads the provenance
  only.

## History

Every transition is kept: from which status to which, by whom, with which justification,
against which project version. An issue nobody triaged is printed in the exported history
saying so — silence would otherwise pass for a decision that was merely never written down.
A resolved issue that a scan finds again is reopened, and that too is a line of its history,
with the date its resolution began; nobody is named, since nobody decided.

See [History and evidence](history.md).
