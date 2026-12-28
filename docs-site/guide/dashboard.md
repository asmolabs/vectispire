# Dashboard

The dashboard is the first entry of the navigation, which is grouped by what a reader comes to do:

- **Dashboard** — this page.
- **Configuration** — the repositories, solutions and projects, and the container images.
- **Security** — the security posture overview, the issues, the remediation plan and its delays,
  the history, the inventory and the views that rank or map the backlog (EPSS, blast radius,
  licences, attack surface and paths, OWASP Top 10:2021).
- **Compliance & evidence** — the compliance matrix, the exceptions register and, for the roles that
  read governance, what an assessor asks for: the statement of applicability, the certified scope,
  the gate verdicts, the attestation.
- **Operations** — notifications, and for administrators the SSH keys and HTTPS tokens.
- **Administration** — what the role allows: policies, rule sets, plugins, the audit log, keys,
  agents, accounts, settings.

What a menu shows depends on the role; a page it does not offer to an account is a page the server
would refuse it.

## Simplified or normal view

The top bar carries a switch with two sides, **Simplified** and **Normal**; on a phone it is at the foot of the menu.

- **Simplified** keeps the few screens a person opens to do their own part: *My work* — or, for whoever
  sees every repository and image, *State of security* — in place of the dashboard, the glossary and *Who to ask*, the issues,
  the repositories, the solutions and their projects; for a developer also the remediation plan and
  the scans; for whoever acts or approves the approvals — one's own requests and those to decide; for the roles that read governance the compliance matrix
  and the gate verdicts; for an administrator the accounts. The menu says that it has been shortened.
- **Normal** shows every screen the role is offered.

An account with the `USER` or `DEVELOPER` role opens on the simplified view, every other role on the
normal one. The choice is each person's own: it is kept with the account, so it is the same at the
next sign-in and from another browser.

**The view changes what is listed, never what is allowed.** The simplified menu only takes screens
out of the role's own menu, a page left out still opens from its address or a link, and the server
answers every request exactly as it does in the normal view. The account that only reads the audit
log has two screens and no switch.

### State of security {#state-of-security}

For an administrator, a CISO or an auditor — whoever sees every repository and image — the simplified view's
home page is **State of security**:

- **One sentence of verdict**, the worst thing first: actively exploited flaws open, then repositories and
  images that cannot be released, then findings past their deadline; otherwise "under control".
- **Five figures**, each a link to its detail: how many can be released, actively exploited, past their
  deadline, critical findings open, and repositories and images never scanned or whose last scan failed. They are
  the same numbers as on the detailed screens.
- **What got worse in 30 days**: the open findings that rose, the time to fix that grew by a whole day or more,
  more found than fixed. These are measured over the whole estate you see, not repository by repository —
  Vectispire keeps no history per repository to compare.
- For an approver, how many requests wait for their decision, with a link to decide them.

The normal view keeps the full dashboard.

### One decision at a time {#one-decision-at-a-time}

For a security champion, a CISO or an administrator, the approvals in the simplified view are **One decision at
a time**: the exception requests others made, oldest first, one card each — who asks, for which status, the
reason they gave, the finding with a link to it, and how long the exception would last.

- **Approve** (or **Endorse**, where a champion's approval only endorses) and **Turn down**, through the same
  routes as the full queue. Turning down needs a reason: the person who asked reads it.
- A request reserved to a CISO or an administrator says so and offers no approval; it can still be turned down.
- **Later** leaves a request for later; past the last card, the ones left are counted.
- Your own requests and the standing rules stay in the full queue, linked from the page.

### Is this being used? {#is-this-being-used}

For the roles that read governance (administrator, CISO, auditor, superuser), **Is this being used?** — in the
Compliance group of the normal menu, and linked from *State of security* — says whether people come:

- for each role, the active accounts, those that signed in during the last 30 days, those on the simplified view
  and those that chose the view their role does not open on;
- whom the checklists wait on: how many people have questions waiting, how many of them have not signed in for
  30 days, and the profiles no reminder reaches.

**Counted, never named.** The sign-ins are read from the audit trail, which stays the one place a sign-in is read
by name. Which screens people open is not recorded, so the page does not show it.

### My work

In the simplified view the home page of the other roles is **My work**: only what waits for you.

- **What blocks a release** — the repositories and images you can see whose gate fails, each with the
  first reason the gate gives; those not listed are counted, with a link to the security screen.
- **Questions asked of you** — for each project whose checklist asks one of your profiles, how many
  questions are still unanswered or waiting to be confirmed (the count of the weekly reminder), with a
  link that asks them [one at a time](security-checklists.md#one-question-at-a-time). Shown to the roles that fill checklists.
- **Waiting on somebody else** — your own exception requests and proposed rules that wait for a second
  person, with a link to the approvals. Shown to the roles that act; an approver's queue is not counted
  here, only what you asked.

A part with nothing in it says so in a sentence; a part your role has no use for is left out rather than
shown as zero.

### Glossary and Who to ask

The **Help** group of the menu, offered to every account but the audit reader, holds two pages:

- **Glossary** — the words of security the screens use (gate, finding, severity, actively exploited, triage,
  accepted risk, second person, security champion, CISO, checklist, scan, SBOM), each in one sentence.
  On *My work* and *Who to ask*, a dotted word opens its definition in place.
- **Who to ask** — the security champions of your teams, the CISOs, and the people named on your
  checklists for the profiles that are not yours. **Names only, never an address**: an account with no
  display name is listed as such. Nothing here reaches beyond your own teams and the projects you may fill.

### Can I release?

Every repository and image offers **Can I release?** in its row's menu, and *My work* links each blocked
one to it. The page has three parts:

- **The verdict, first** — *Yes*, *Not yet* with how many things to fix, or *Not known* for a target never
  scanned. Each thing to fix says why in plain words and how: the version to update a library to when there
  is one, and a link to the finding. A scan that failed holds the release and is said as such, never listed
  as a flaw in your code.
- **What blocks a release here** — the gate's rules for this target as sentences (the severity that blocks,
  whether an actively exploited flaw always does, whether a finding an approver accepted still counts…),
  and whose rules they are: set for this target, for every target, or the application's default. Only the
  rules are shown: not the note left with them, not who set them. A target you cannot see answers as one
  that does not exist.
- **Did my scan work?** — the last scan check by check: your code, libraries, secrets and infrastructure
  files. **A check that did not run reads "not checked: its result is unknown", never "nothing found"** —
  a scan that could not read the libraries found no flawed library because it looked at none. An
  administrator can scan again from here; anyone else is pointed to *Who to ask*.

Looking at this page records no gate verdict: the register keeps what pipelines were answered.

### My findings

For whoever fixes (not a plain account, and not an administrator's short menu), **My findings** shows what
you can see in three groups, with no filter to learn:

- **Blocks a release** — each failing repository or image with its reasons, opening *Can I release?*;
- **To fix** — the open findings nobody has settled yet, most severe first;
- **Waiting on someone** — the findings whose request to be set aside waits for a second person.

Each group shows its first ten and links to the full list with the same filter, so the count and the list
never disagree.

The code-quality backlog has no menu entry: it is opened from this page, by the **Quality** count
beside the backlog by severity, marked *never blocks*. It ranks quality findings by rule, file and
repository, and none of it can fail a build — see [Code quality](quality.md).

![The dashboard: open and critical KEV counts, targets failing policy, past-deadline issues, severity breakdown and open vs resolved backlog over time.](../assets/screens/en/dashboard.png)

![The dashboard in dark mode.](../assets/screens/en/dashboard-dark.png)

## Interface language

The **FR** / **EN** button on the top bar changes the interface's language. The choice is kept with the
account, so it is the same at the next sign-in and from another browser; the browser keeps it too, for
the sign-in page.

While a person never chose, the interface opens in the installation's **default language**: an
administrator sets it in **Settings › Interface** (English by default). The sign-in page opens in the
language last chosen in this browser, otherwise in that default. Changing the default does not override
a person's choice. Reports and exports keep the language asked for when they are produced.

## The security overview

Per target: the gate verdict, the standing backlog by severity, and when it was last
scanned. The per-severity figures leave out findings triaged not affected, will not fix or fixed, as every
figure of risk does; each opens the findings list with the same filter, so the count and the list
agree. The verdict has been computed since gate policies existed; this screen is where it
is finally shown.

Two states are named here that appear nowhere else: a target **never scanned**, and one
whose **last scan failed**. Both carry an empty or stale backlog, which would pass every policy, so
both fail their verdict with an `observation` violation — the one `POST /api/v1/gate` answers — and
the badge beside it says which.

A violation's reason is written in the interface's language from its `rule` and its values — the
severity, which examination is missing. The API's `reason` is the English sentence a pipeline log
quotes; it names the policy's threshold and the uncovered ecosystems as well, and the screens show it
when you hover the line.

![The security overview: a verdict per target, and the banner naming the targets no scan has yet observed.](../assets/screens/en/security-overview.png)

## Backlog over time

The figures above are snapshots. They answer "how much" and never "better or worse than
last month". The series answers that: standing backlog day by day, what appeared against
what was resolved, and the mean time to resolve.

MTTR is shown **absent** rather than zero for a period in which nothing was resolved. Zero
would read as "fixed the day it appeared", which is the opposite of what happened.

**A dated line marks the day the scorecard formula changed** on this installation — the day it was
upgraded to 0.11.0, when it already held a completed scan — and a note under the charts says so. The
curves are the backlog's, which the formula does not move; the line is there for whoever sets a grade
beside them, since most grades read lower from that day with nothing in the repositories changed. A
fresh installation has no grade under the old formula, and no line.

The series is narrowed by your visibility like every other view — see
[Users and teams](../administration/users-and-teams.md).

![Posture over time: net resolution rate and maturity ranking across repositories and container images.](../assets/screens/en/posture.png)

## Security posture grade

**The portfolio has no single grade.** The panel above the ranking shows, over the targets you see,
**how many read each grade** — A+ to F, and *No data* for those never scanned —, **the weakest
target** by name with its score and grade, and **the risk points of everything open**, each issue and
each disallowed licence once. A grade for a whole estate would be either crushed by its size, adding
every target's backlog up, or the worst target's grade under another name; how many targets are in
F, whether that number falls, and which one to open first are what you act on
([decision 0036](https://github.com/asmolabs/vectispire/blob/main/docs/architecture/en/decisions/0036-the-posture-score-formula.md)).

![The portfolio panel: how many targets read each grade, the weakest one, the risk points of everything open — above the ranking and the failing targets with their violations.](../assets/screens/en/dashboard-portfolio.png)

![Scorecards: target grade distribution, weakest target, total risk points and experimental weight simulation.](../assets/screens/en/scorecards.png)

The maturity ranking gives each repository and container **its scorecard's grade**, from A+ to F,
alongside its business criticality tier. The tier is what you set when registering the repository;
the grade is computed from the backlog. A Tier 1 service at a poor grade is the first line to read on
this page.

**One target, one grade.** The score and the grade of a row are those of the target's scorecard and of
its README badge, computed by the same rule — exploited vulnerabilities, criticals, highs, mediums and
lows, and disallowed licences, each weighed in risk points — described in
[How the scorecard grade is computed](repositories.md#how-the-scorecard-grade-is-computed). Issues
triaged **not affected**, **will not fix** or **fixed** are left out, as on the scorecard and at the gate; one whose
dismissal is awaiting approval still counts.

**Ties are broken by the risk points.** Each row shows them beside the score; of two targets at the
same score — both held at 1 deep in F, or at 54 by an exploited issue — the one with fewer risk points
ranks first.

**Which targets are listed.** Every target you see that holds an open issue or a completed scan, and
those whose issues are all closed. A target scanned clean is listed at 100, A+. A target holding no
completed scan — its findings came from a SARIF import alone — ranks last as *No data*, with no score;
its counts stay. A target registered and never scanned, carrying no issue, is not listed.
