# 0050 — A standing triage rule decides the new issues it matches; it never hides a finding

**Date:** 2026-12-02 · **Status:** accepted (2026-12-04) · **Builds on:** [0007](0007-none-is-not-an-empty-list.md), [0025](0025-siem-events-leave-through-the-outbox.md), [0027](0027-common-migrations-with-type-placeholders.md), [0033](0033-internal-reactions-leave-through-the-outbox.md), [0041](0041-will-not-fix-is-not-not-affected.md), [0043](0043-what-1-0-promises.md) §1–§2, [0047](0047-patch-releases-carry-no-migration.md) · **Decider:** Laurent Boucher

> A proposal, written before any code, for 1.0.0-rc.4. Number 0048 is held by the unmerged Rust record
> (`docs/adr-0048-rust-2-0`) and 0049 is per-scan evidence; this one takes 0050. The questions the owner
> has to settle are listed at the end, with the recommended answer to each.

## Context

An operator gets many `secret` findings from gitleaks in test files: fixtures, `src/test/…`,
`__tests__/…`. Most are placeholders written for the test (`password = "changeme"`, a sample JWT, a
fake AWS key copied from the AWS documentation).

**Bulk triage settles what exists, and only that.** `POST /api/v1/issues/triage`
(`IssueDecisionService.triageMany` → `IssueTriageService.triageVisible`) applies one decision to up to
500 visible issues, all or nothing, each issue recording its own transition, with one audit entry for the
action. The next scan that meets a new fixture creates a new issue, `under_review`, and the operator triages
it again. A judgement such as "fake credentials in this repository's test fixtures are placeholders" is made
once and has to be typed again after every scan.

What the code already holds, and what any answer must leave as it is:

- **The fingerprint is a data contract** (AGENTS.md). A secret's identity is
  `IssueFingerprint.of(target, type, rule id, …, path)`; anything that changes its inputs resolves every
  issue and recreates it, losing its triage.
- **Absent is not empty** (0007). `IssueSyncService.resolveDisappeared` resolves the issues of the types a
  scan *looked at* and did not see again. A finding that never reaches the sync is, for that method, a
  finding that disappeared.
- **The target does not configure its own audit.** `ScannerConfigurationFiles` deletes `.gitleaksignore`,
  `.semgrepignore` and `.checkov.y*ml` from the clone before any scanner runs, and `SecretsScanner` forces
  `--config` to Vectispire's own `gitleaks.toml`. The reason is written there: each file was measured
  silencing what the fixture planted; a silenced scanner exits 0 with an empty report; an empty report
  resolves the target's backlog and passes the gate. The repository under audit closed its own findings.
- **Four-eyes holds every settling status** (`queueIfNotApprover` asks `TriageStatus.isSettled()`). The
  setting `triage_four_eyes_required` is on unless changed. The requester cannot approve, nor can an account
  the requester administered recently (`ApproverIndependence`). The platform governor (`SUPERUSER`) can
  neither triage nor approve; `VexIngestorService` refuses it for that reason.
- **The control plane never sees a secret's value.** `SecretFinding` is
  `(rule, description, file, line, fingerprint)`; 0049 redacts gitleaks' report on the executor by an
  allowlist. Nothing on the control plane can tell a placeholder from a live credential.
- **Each settling decision reaches the SOC** (`TriageSignals` → `VECTI-SEC-005`, `016`, `017`), and **each new
  secret is announced once**, at its creation (`IssueSignals.secretLeak` → `VECTI-SEC-029`).
- **Exports read the triage, they do not invent one** (0041 §3, `VexDisposition.of`); SARIF writes a settled
  issue as a suppression whose justification names status, VEX justification, comment, `decided by` and the
  review date (`SarifExport.suppressionJustification`).

## Decision

### 1. Where it applies: in the sync, when an issue is created — never before ingestion

A **standing triage rule** is a triage decision written in advance for the issues that do not exist yet.
`IssueSyncService.fold` applies it to the issues **it creates**, after `saveAll` gave them their ids, in the
scan's transaction, both for a scan and for a SARIF import (`syncImport`).

- **Created issues only.** An issue that already exists has a history somebody may have read. A resolved
  issue that comes back is reopened as today: a `fixed` triage cleared by the regression goes back to
  `under_review` *and stays there* — the return of a fixed issue is the signal a person has to see.
- **Never over a decision.** The rule writes only onto an issue whose triage is the `under_review` the sync
  just gave it.
- **Not consulted by `resolveDisappeared`.** The rule changes the triage, not the state: a ruled issue is
  open, counted as seen, refreshed by the next scan, and resolved when gitleaks stops seeing it — exactly as
  an issue settled by hand. Decision 0007 holds because the rule never touches the set of findings.
- **The fingerprint is untouched.** The rule reads the finding; it adds nothing to what is hashed.
- **The match reads the scanner's own values** — type, identifier, tool, the whole path — the values the
  fingerprint is computed from, before `fitToColumns` clips them for display.

**Rejected: suppression before ingestion** (a gitleaks allowlist, a `.gitleaksignore` generated per target, a
path filter in `SecretsScanner`). A finding filtered on the executor is not a finding: no issue, no history,
no audit entry, no SIEM event, nothing in the exceptions register, nothing in SARIF. It would be the
`.gitleaksignore` that `ScannerConfigurationFiles` removes, rewritten by the platform — the target's
findings closed by a configuration, invisibly, and on the next scan an issue that existed would read as
*disappeared* and resolve (0007). The rule must leave a trace on each issue it decides; only the sync can.

### 2. What a rule says

**A decision** — the fields `Triage.decide` validates, under the same rules: a settling status
(`not_affected` with its VEX justification, or `will_not_fix` with no justification, 0041 §1), a comment,
**required**, saying why the class of findings is harmless, and a **review date, required** — absolute,
at most 365 days away, at most **90** for a `secret` rule. `fixed` is refused: a rule cannot know that a
finding not yet seen has been repaired. Non-settling statuses are refused too: a rule that only marks
`affected` saves nobody a decision.

**A match**, every criterion required unless marked optional:

| Criterion | Meaning |
|---|---|
| `type` | one finding type (`secret`, `sast`, `iac`, …) |
| `identifier` | the scanner's rule id, exactly (`generic-api-key`) — optional except for `secret` (§5) |
| `path` | a glob over the repository-relative path: `**`, `*`, `?` and literal segments, no regular expression |
| `tool` | for a tool-scoped type (`plugin`, `imported`), the tool key — required there, as the fingerprint requires it |

A glob, not a regular expression: matched in Java against values a scanner wrote, a regular expression is a
denial of service waiting for its input, and nobody needs one to say `**/src/test/**`.

**A scope**: one repository, one project or one solution — never the whole estate in rc.4. The scope is read
when the rule is applied, so a repository added to the project later is covered and a repository moved out is
not.

**A rule is never edited.** Changing its match, scope or decision is retiring it and proposing another. A
history entry naming rule 42 then always means what rule 42 said, which is the only way the history stays
evidence.

When several active rules match one finding, the oldest applies and the history names it. No merging.

### 3. Who may create one, and who must approve it

A rule is a settling decision about every future finding it matches; it is approved **like the decision it
repeats**, once, before it applies to anything.

- **Proposing**: an account that may write (`RequiresWriteAccount`), **not the platform governor** — refused
  with the sentence `VexIngestorService` gives, since a rule settles triage and the governor takes none. Not
  an integration API key: a rule is a person's judgement, and the rule routes accept no key.
- **The scope is authorized, not the role.** The service resolves
  `VisibilityService.of(user, credentialRestriction)` and refuses a scope outside it through
  `Visibilities.requireVisible(...)` — **404, never 403**. The same on every read, approval, retirement and
  preview: a rule whose scope the caller does not see does not exist for them. The routes are added to
  `AuthorizationCoverageTest` and `RouteAuthorizationTest` like any route naming a target.
- **Approval** reuses the triage rule exactly. Under four-eyes, a rule proposed by an account that cannot
  approve (`Role.canApproveTriage`) is created `pending_approval` and applies to nothing; an approver who sees
  the scope activates it, never the proposer, never an account the proposer administered within the
  independence window (`ApproverIndependence.require`). With four-eyes off, an author who may approve
  activates directly, as a manual triage would settle directly.
- **A `secret` rule always takes two people**, whatever the setting (§5).
- An approval grants the rule **as proposed or turns it down** (the 0041 amendment): an approver who wants a
  different match proposes their own.

### 4. What each decided issue records, and who hears of it

- **Its own transition.** `t_issue_triage_event` gains a nullable `rule_id`; `TriageOrigin` gains `RULE`
  (`"rule"`). The entry carries the rule's status, justification, comment and review date, the scan that
  created the issue, and **no actor** — nobody looked at this issue, and writing the rule's author or approver
  there would attribute a decision to a person who never saw it, the reason expiry and reopening entries carry
  none. The issue gains a nullable `triage_rule_id`; `triaged_by` stays null and `triaged_at` is the moment of
  application.
- **The audit log**: one entry per rule gesture — proposed, approved, refused, retired, revoked, reviewed
  (`TRIAGE_RULE_*` operations) — and **one entry per scan that applied a rule**, naming the rule and the
  count, like the bulk triage's single entry. The audit log is never purged; one entry per issue would bury it.
- **The SIEM**: a rule activated, retired or revoked is signalled — new events from `VECTI-SEC-042`, the next
  free identifier when the code is written — because an activation settles findings nobody has seen yet. Each
  application is **one** `TRIAGE_SETTLED` event per (scan, rule) with the count, queued in the scan's
  transaction (0033). **A new secret is still announced**: `IssueSignals.secretLeak` fires for every created
  secret as today, and its message adds "settled by standing rule 42". The SOC hears of every leak, ruled or
  not.
- **Exports read it as any settled issue.** The rule supplies a status and a justification that a person
  wrote and an approver granted; `VexDisposition.of` reads them unchanged, so a `not_affected` from a rule
  carries the justification of the rule and never one invented (0041 §3). SARIF's suppression justification
  writes "settled by standing rule 42, approved by *name* on *date*" where it writes "decided by" today. The
  triage history report and its CSV show the origin `rule` and the rule's number.
- **The exceptions register lists the rule** as one exception, with its count of issues, its review date and
  its reviews; each issue stays visible as settled by it.

### 5. Secrets: allowed, narrowly, and the limit said plainly

Real credentials do sit in test files: an integration test pointed at a staging account, a key pasted "just
for now". A rule cannot tell them from placeholders, and nothing on the control plane can, since it never has
the value. Forbidding `secret` rules would leave the motivating case where it is; allowing them like any type
would let one glob settle every leak under `test/`. The safe default:

1. **The rule id is required and exact.** A `secret` rule names one gitleaks rule (`generic-api-key`,
   `jwt`), never all of them. A private-key or cloud-provider rule matching under a test directory is still a
   person's decision.
2. **The path must name a directory.** A pattern without a literal segment (`**`, `*`, `**/*.json`) is
   refused for `secret`.
3. **`not_affected` or `will_not_fix` with a review date at most 90 days away.** A placeholder class is
   re-examined each quarter, and a credential that slipped through comes back to someone.
4. **Two people, always**, independent of `triage_four_eyes_required`.
5. **The leak event still fires** for every new secret, naming the rule (§4).

**Rejected for rc.4: requiring the value to be a known placeholder.** The check needs the value, which exists
only on the executor. It means classifying on the executor (a list of known placeholders, an entropy floor) and
sending an optional `placeholder` flag in `ScanArtifacts` — an agent-contract change, tolerated for N-1 agents
by 0043 §2 but a feature of its own, with its own false-negatives. It stays a candidate for a later minor; the
rule would then gain an optional `placeholders only` criterion.

### 6. Lifecycle

| State | Applies to new issues | Its issues |
|---|---|---|
| `pending_approval` | no | — |
| `active` | yes | settled, with the rule's review date |
| `retired` (a person stops it) | no | keep their decision until their own review date |
| `revoked` (a person withdraws it) | no | **back to `under_review` now**, each with a `review` entry naming the rule |
| `lapsed` (its review date passed) | no | back to `under_review` through `expireStale`, the same hour |
| `refused` (the approver turned it down) | no | — |

- **Each decided issue takes the rule's review date** as its `triage_expires_at`. The existing hourly
  `TriageExpiryTask` → `IssueTriageService.expireStale` then brings them back with no new expiry code; a
  `TriageRuleExpiryTask` beside it marks the rule `lapsed`, and `MaintenanceJobsTest` asserts both are
  composed — the class of defect `expireStale` once had.
- **A review** of a rule (confirm, extend, revoke) follows `IssueTriageService.review`: confirming writes a
  row on the rule; extending moves the rule's date and the date of each issue still carrying its decision,
  each issue recording a `review` entry; revoking is the `revoked` row above.
- **Retroactive application is a person's bulk triage, not the rule's.** On activation the screen shows the
  open, `under_review` issues the rule would have matched (`GET …/matches`, bounded at 500) and offers to
  settle them through the existing `POST /api/v1/issues/triage`, with the rule's decision prefilled and its
  number in the comment. Those issues exist; somebody reads the list before deciding, under their own name,
  with the four-eyes rule as it is. The origin `rule` means only one thing: *the issue appeared after the
  rule and nobody looked at it*.

### 7. Contract and schema

- **Migration V106**, written **twice**, under `db/migration/mysql/` and `db/migration/postgresql/`: its
  foreign keys (`t_issue_triage_event.rule_id`, `t_issue.triage_rule_id` → `t_triage_rule`) are structure the
  placeholders do not spell (0027, 0034). `t_triage_rule`: id, state, the decision (status, justification,
  comment, `expires_at`), the match (`finding_type`, `identifier`, `path_glob`, `tool`), the scope (exactly
  one of `repository_id`, `project_id`, `solution_id`), `proposed_by/at`, `approved_by/at`,
  `ended_by/at/reason`, a revision for optimistic locking; `t_triage_rule_review` for its reviews. Rules are
  never deleted. A migration means a minor, not a patch (0047) — an rc is fine.
- **Routes, additive only** (0043 §1): `GET/POST /api/v1/triage-rules`, `GET /{id}`, `POST /{id}/approve`,
  `/{id}/refuse`, `/{id}/retire`, `/{id}/revoke`, `/{id}/review`, `GET /{id}/matches`. New response members:
  `triageRuleId` on every issue shape, `ruleId` on history entries, the value `rule` for an origin. Nothing
  removed or renamed; `openapi.json` regenerated.
- **The agent contract is untouched.** Everything happens on the control plane, at ingestion.
- **Module boundaries**: the rules live in `core/issues/` (domain, `internal`, `persistence`, `web`), which
  already depends on `access` and `targets`; no new `allowedDependencies` line.

## Consequences

- A test-fixture class is judged once per quarter instead of after every scan, and each issue it settles still
  says, in its own history, that a rule settled it, which rule, and when.
- The gate stops failing on ruled issues the moment they are created, as on an issue settled by hand. A wrong
  rule therefore hides findings from the gate until it is revoked or lapses; the review date, the two-people
  rule for secrets and the SIEM events are what bound that.
- A credential that really sits in a test file and matches a rule is settled without a person looking at it.
  The leak event still reaches the SOC and the issue comes back at the review date; nothing better is possible
  without the value.
- The exceptions register grows a kind of entry: a rule, with many issues under it.

## Rejected

- **Suppression before ingestion** (§1): no trace, and an issue that existed would resolve as disappeared.
- **Accepting the repository's own `.gitleaksignore`** again for test paths: the target configuring its own
  audit, the defect `ScannerConfigurationFiles` exists to prevent.
- **Applying a rule to existing issues automatically on activation**: settles issues somebody may have read and
  left open on purpose, under an origin that says nobody looked. A preview and a person's bulk triage instead.
- **A rule as a saved filter with a scheduled bulk triage**: each run would be a decision by the person who
  scheduled it, on issues they never saw, under the origin `manual` — the history would lie about who looked.
- **The rule's author as the actor of each application**: the same lie, by name.
- **Estate-wide rules in rc.4**: a single rule over every target is a decision for the governance roles that
  the governor cannot take; deferred until there is a case, with its authorization argued then.
- **Regular expressions in the match**: unbounded cost on scanner-written input for no case a glob misses.
- **Forbidding `secret` rules**: leaves the case that motivates this decision unsolved.

## Cost

One person, working days, from the code as it is on `develop` at `ee5b0915e`:

| Part | Days |
|---|---|
| Domain: the rule, glob matcher, validation (secret narrowness, dates, statuses) | 1.5 |
| Persistence: V106 twice, entities, repository, `SchemaParityIntegrationTest` | 1 |
| Service: propose, approve, refuse, retire, revoke, review; visibility; four-eyes and independence | 2.5 |
| Sync: application at creation, history rows, issue columns, leak-event wording, audit and SIEM | 1.5 |
| Lifecycle: lapse task, expiry inheritance, extension and revocation propagation, composition test | 1 |
| Exports and reports: SARIF wording, history report and CSV, exceptions register | 1 |
| Routes, `openapi.json`, authorization tests, HTTP suite on MySQL, mutation check | 2.5 |
| **Backend** | **11** |
| Front end: rules screen (list, propose from the backlog's filters, approve/refuse/retire/revoke/review), preview → bulk triage, rule shown on the issue, history and register; i18n en/fr; specs; one Playwright flow | 5.5 |
| Docs en/fr: guide (issues, exceptions, four-eyes), SIEM event reference, API, architecture 02 and 03, release notes | 2 |
| **Total** | **≈ 18.5** |

**Recommended scope for rc.4** (≈ 13 days): §1–§5 whole; lifecycle with `active`, `retired`, `revoked`,
`lapsed`, `refused`, without reviews (an extension is a retirement and a new rule); the preview without its
prefilled bulk triage (the screen links to the backlog filtered alike); repository and project scopes, not
solution. Deferred to a minor: rule reviews and extension propagation, solution scope, the placeholder
criterion. If rc.4 is meant to carry fixes only, the whole decision fits 1.1.0 unchanged — it is additive.

## Settled (2026-12-04)

1. **Secrets** (§5): as written — exact rule id, a directory in the path, a review at most 90 days
   away, two people always.
2. **Revocation returns the issues to review** (§6), retirement does not: both verbs.
3. **Retroactive application** stays a person's bulk triage (§6).
4. **In 1.0.0-rc.4, with the recommended subset** (Cost): §1–§5 whole; lifecycle `active`, `retired`,
   `revoked`, `lapsed`, `refused`, without reviews; the preview without its prefilled bulk triage;
   repository and project scopes. Rule reviews, extension propagation, the solution scope and the
   placeholder criterion are left to a minor.
