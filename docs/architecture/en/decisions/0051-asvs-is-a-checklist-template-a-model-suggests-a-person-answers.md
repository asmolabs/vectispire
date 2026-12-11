# 0051 — OWASP ASVS 5 is a checklist template; a model may suggest an answer and never gives one; a project's checklists show their progress

**Date:** 2026-12-07 · **Status:** accepted (2026-12-11) · **Amends:** [0032](0032-security-checklists.md) §1, §2, §5, §10, §11 and its rejected alternative "Shipping a checklist" · **Builds on:** [0007](0007-none-is-not-an-empty-list.md), [0040](0040-integrations-are-switched-on-not-installed.md), [0043](0043-what-1-0-promises.md) §1, [0047](0047-patch-releases-carry-no-migration.md) · **Decider:** Laurent Boucher

> A proposal, written before any code, for a 1.x minor release. 1.0's scope is fixed
> ([0043](0043-what-1-0-promises.md)), and this needs migrations, which no patch release carries
> ([0047](0047-patch-releases-carry-no-migration.md)). The questions it put to the owner are listed at
> the end; every recommendation was accepted on 2026-12-11.

## Context

The request: **record ASVS analyses of a project, whether done by people or with a model, and see
how each requirement changes from one analysis to the next.**

The first sketch answered it with an ASVS module of its own: an append-only `assessment` table, a
`verdict` row per requirement, the source of each verdict, and a timeline. It was dropped before any
code was written, because **[0032](0032-security-checklists.md) already built almost all of it**:

- versioned **templates**, whose items pair across versions by key, so an answer follows its line
  (`ItemKey`, from an id column when the layout names one);
- a **checklist per project, in revisions**, draft → submitted → signed off → reopened, a signed
  revision never modified;
- **append-only answers**, each with its author and instant, the author's kind kept apart from its
  name ([`AnswerAuthor`](../../../../vectispire-java/vectispire-common/src/main/java/com/asmolabs/vectispire/common/domain/checklists/AnswerAuthor.java)),
  and each line's whole history served
  ([`ChecklistLineHistory`](../../../../vectispire-java/vectispire-core/src/main/java/com/asmolabs/vectispire/core/checklists/ChecklistLineHistory.java));
- **evidence** with a validity, **measurements** with a `NO_DATA` that is never a pass, and, since
  the 2026-09-29 amendment, answers written by Vectispire from those measurements, marked as such;
- the signed workbook and `checklist.json`.

A second store would have given every one of those properties again, and two answers to the
question "what did this project attest?". What is missing is narrower, and it is three things.

**1. The standard itself.** 0032 ships no template, and rejected doing so: "the organisation's
template is the authority, and the first one is not ours to publish." That holds for an
organisation's own workbook. It does not hold for OWASP ASVS, which is published to be used this
way: version 5.0.0 was released on 2025-05-30 under CC BY-SA 4.0, as a PDF and as machine-readable
files. The CSV has one row per requirement, with columns `chapter_id`, `chapter_name`,
`section_id`, `section_name`, `req_id`, `req_description` and `L`, the lowest level that requires
it. It has **345 requirements in 17 chapters** (V1 Encoding and Sanitization … V17 WebRTC). The
levels are cumulative: **70** at L1, **253** at L2, all **345** at L3.

**2. The lines no scanner measures.** A rule measures a few ASVS lines: dependency freshness, a
secret in the tree, an injection that SAST reports. Most of ASVS is design — V8 Authorization, V6
Authentication, V7 Session Management, V16 Logging. That is the part a person checks by reading
code, and where reading is slow. It is also the part where this project's own costliest defect
lives: a route marker taken for authorization, as AGENTS.md records. A model can read code and
point at the lines that matter, but its verdict is not a measurement (§2).

**3. Progress over time.** Each line's history is served, but nothing shows a checklist across its
revisions: how many lines of each chapter are met, which ones went from *yes* to *no*.

One fact constrains the design: **a project holds at most one open checklist**, whatever its
template. The key `uq_checklist_open_slot` is `(project_id, open_slot)`
([V52](../../../../vectispire-java/vectispire-core/src/main/resources/db/migration/common/V52__project_checklists.sql)).
A project that fills its organisation's release checklist could not also have an ASVS checklist open.

## Decision

### 1. ASVS 5 ships as generated workbooks, imported like any other template

**A generator, not a code path.** The product gains no ASVS-specific import. A generator reads
OWASP's CSV, whose SHA-256 it pins, and writes **one workbook per level**: L1, L2 and L3, each
holding every requirement whose `L` is at most that level. It is JDK only, like the reader and the
renderer: 0032 §10 refuses a spreadsheet library for reasons that still hold. The same CSV always
produces the same bytes. The workbooks are a release asset and a download on the documentation site.
The existing importer reads them, a person confirms the proposed layout and publishes the version
under four-eyes (0032 §3, §8). Nothing is imported automatically: which level applies, and whether
ASVS applies at all, is the organisation's decision.

| Workbook column | `ChecklistColumn` | From the CSV |
|---|---|---|
| A — Requirement | `ID` | `req_id`, as written (`V8.2.1`) |
| B — Chapter | `DOMAIN` | `chapter_id` and `chapter_name` (`V8 Authorization`) |
| C — Section | `OBJECTIVE` | `section_id` and `section_name` |
| D — Requirement text | `CONTROL` | `req_description` |
| E — Answer | `ANSWER` | a data-validation list: *Yes*, *No*, *Not applicable* |
| F — Comment | `COMMENT` | empty |
| G — Level | `KPI` | "ASVS level *n*". It stays text: 0032 §3 parses no threshold out of a KPI |

The level comes last on purpose. Placed before the answer, as first drafted, it sat where the
importer looks for a contact and was proposed as each line's contact person, which is easy to
confirm by mistake. The importer proposes neither an identifier nor a KPI column, so the person
importing names **A** as the identifier and **G** as the KPI; the guide says so step by step.

The item key comes from the `ID` column, so it is the ASVS identifier. It is the same in all three
workbooks and stable for as long as OWASP keeps its numbering. **The version offers *not
applicable*** (0032 open question 1): V17 WebRTC or V10 OAuth and OIDC do not apply to many
applications, and the comment 0032 requires for that answer is the justification an assessor reads.

**Licence.** The workbooks are an adaptation of ASVS, so they are distributed under CC BY-SA 4.0,
apart from the Apache-2.0 code. Each carries a first sheet naming the source, the version, the
licence and the CSV's digest. The importer reads only the checklist sheet, as with any template.
ShareAlike covers the workbook and nothing else: the code that reads it is not an adaptation of
ASVS.

**No binding ships with them.** Binding a line to a rule is a person's act on a draft version
(0032 §3). The guide lists the lines a rule can measure as suggestions to review, not as bindings.

**This amends 0032's rejected alternative "Shipping a checklist"**: an organisation's template stays
its own, and a public standard published for this use may ship as a template the organisation
chooses to import.

### 2. One open checklist per project and template, not per project

The unique key becomes `(project_id, template_id, open_slot)`: `t_checklist` gains `template_id`,
backfilled from its version. Revisions keep one numbering per project, and every route that names a
revision stays as it is. Opening, moving and reopening supersede only a revision of the same
template. The routes that assume a single open checklist (`/context`, `/offered`) gain a `template`
parameter, which may be omitted while the project has only one, so `/api/v1` stays additive
([0043](0043-what-1-0-promises.md) §1). **This amends 0032 §1**, whose key forbade it.

### 3. A model suggests; a person answers

**A model's verdict is not a measurement, so it cannot be an automatic answer.** An automatic
answer (0032, amendment of 2026-09-29) rests on a measurement. A measurement is deterministic,
recomputed at sign-off, and refused at sign-off when it no longer holds. A model's verdict is none
of these: the same code read twice can give two verdicts, and no sign-off can recompute it. As a
`SYSTEM` answer it would also inherit the rule that the system replaces its own answer when what it
states changes, so the next run would flip lines under the people filling the checklist. It is
therefore a third thing, beside the measurement and the answer: a **suggestion**.

- **`t_checklist_suggestion_request`**, one row per run: checklist, chapters asked, each repository
  read and the scan it was read from, provider, model, prompt version, the SHA-256 of the input,
  requested by, at, outcome per chapter.
- **`t_checklist_suggestion`**, append-only, one row per line per run: request, item, proposed value
  (`YES`, `NO`, `NOT_APPLICABLE`, or `UNDETERMINED`), rationale (2,000 characters at most),
  citations (repository, path, lines, quote), the number of citations offered and kept, and
  `supported` or `unsupported` (below).
- **Accepting is answering.** It writes a **person's** answer with the new
  `t_checklist_answer.suggestion_id`, the same way an answer accepted from a measurement keeps
  `measurement_id`. The comment is the person's: the form prefills it with the rationale, to be
  edited. The audit entry is `CHECKLIST_ANSWERED`, carrying the suggestion's id.
- **A suggestion is never an answer, a measurement, an issue, nor an input to the gate.** It is not
  carried into another revision. A revision can be submitted with suggestions nobody accepted: they
  are not answers, and 0032 §5's conditions are unchanged.
- **The document says it.** The `Evidence` sheet and `checklist.json` name the model and prompt
  version behind an answer accepted from a suggestion (**amends 0032 §10**). `checklist.json` only
  gains a field, which keeps it a valid input for a report plugin.
- **A line bound to a rule is not suggested.** Its measurement answers it.

**A citation is kept only if it is true.** A quote is kept when it appears, whitespace normalised,
in the excerpt sent for that path, within the lines stated. Otherwise it is dropped and counted.
The rule is the same as the OWASP report's links: an identifier the model invents must not look like
something a scanner reported. A `YES` or `NO` with no citation kept is `unsupported`. So is any
`NOT_APPLICABLE`, since an absence cannot be quoted. An unsupported suggestion is shown, with that
mark, and offers no one-click acceptance.

**The prompt keeps the delimiter discipline of
[`OwaspReview`](../../../../vectispire-java/vectispire-common/src/main/java/com/asmolabs/vectispire/common/domain/aireview/OwaspReview.java).**
The excerpts are data written by whoever commits to the repository. Text in them addressed to the
model is reported as a suspicious observation, never obeyed. There is one call per chapter, with
structured output. A chapter whose answer does not parse has **no** suggestions, recorded as failed
in the request ([0007](0007-none-is-not-an-empty-list.md)): absent, never empty.

### 4. Where the model reads the code

**The control plane holds no source.** A repository is cloned by the
[`ScanRunner`](../../../../vectispire-java/vectispire-common/src/main/java/com/asmolabs/vectispire/common/scanning/ScanRunner.java)
of the built-in worker or of an agent, and the clone is gone when the scan ends.
`AiReviewService.reviewCode` has no caller that hands it a repository's code today: the only caller
in the product, the OWASP report, sends findings.

- **A scan step, `asvs-excerpts`, off unless the project asks for it.** Its selectors live in
  `common/domain`, so the worker and the agent share them. They are deterministic, one per chapter,
  by path and content markers (security configuration, route declarations, cryptographic calls, the
  logging setup), and bounded: 64 KB per chapter, 512 KB per scan. The step reports what it truncated.
  The excerpts travel with the scan's results.
- **Only the control plane speaks to the model**, through `AiReviewService`: one provider setting,
  one outbound door, one acknowledgement before code leaves for a public host, one switch
  ([0040](0040-integrations-are-switched-on-not-installed.md)). An agent gains no model URL and no
  key. It stays a component that holds no secret of the platform.
- **The exchange is kept, sealed** (§6): the excerpts, the request assembled from them and the
  model's raw answer, encrypted at rest under the same key as the other sealed stores. A citation's
  quote is 300 characters at most.
- **A person asks, chapter by chapter.** No run starts after a scan in this version. Runs take the
  single lane of the OWASP report: a local model answers one request at a time.
- **The platform governor's setting `checklist_ai_suggestions` is off by default**, like every use
  of a model, and audited as a security setting.

### 5. A checklist's progress

**No snapshot table.** A `ComplianceSnapshot` exists because a verdict depends on settings and code
that move, so the past cannot be recomputed. Answers are append-only, so a line's state at any
instant can be recomputed exactly, and the measurements a sign-off froze are frozen with it.

`GET /api/v1/projects/{id}/checklists/progress?template=` returns, for each revision of that template
on the project (every signed-off one, and the open one):

- per domain (an ASVS chapter), the count of *yes*, *no*, *not applicable* and unanswered, split by
  author: a person, Vectispire from a measurement, a person accepting a model's suggestion;
- between two consecutive revisions, the lines that changed: a *yes* becoming a *no*, a *no*
  becoming a *yes*, newly *not applicable*. Lines pair by key (0032 §4). A line whose text changed
  between versions is shown as changed, never as a regression.

A line's own timeline remains `ChecklistLineHistory`. The route sees exactly what the project's
checklists see: the whole project, or a 404 (0032 §8). **This amends 0032 §11**, whose "trends"
named coverage and not answers.

### 6. What an auditor can retrieve

An answer accepted from a suggestion is defended by showing what the model was given and what it
said. "A model suggested it" without the exchange is an assertion nobody can check. So every run
keeps enough to be read again, and to be run again.

- **The exact exchange, per chapter**: the prompt template and its version, the request as sent
  (instructions, the excerpts, the delimiters), the raw response as received, and what was parsed
  from it — suggestions, citations kept and dropped, and why each was dropped. These are kept sealed
  in `t_checklist_suggestion_exchange`, one row per chapter of a request. A chapter that failed
  keeps its exchange too, since a parse failure is something a reviewer will want to see.
- **The prompt is code, and its version is its digest.** The templates are constants in
  `common/domain`, changed only through a reviewed commit. A request records the SHA-256 of the
  template it used, so two runs can be compared on the prompt as well as on the code.
- **The model's identity, not its name.** A name such as `gemma4:12b-it-qat` is a tag that an
  operator can point at other weights. A request records the digest Ollama reports for the model,
  or the dated model identifier an OpenAI-compatible response returns. It also records the
  parameters sent: temperature 0 and a fixed seed, which `AiReviewService` sends neither of today.
  Even so, the same input is not guaranteed to give the same output, and the document does not
  claim it.
- **Exported, and signed.**
  `GET /api/v1/projects/{id}/checklists/{revision}/suggestion-requests/{requestId}/exchange` returns
  a zip of the exchange in JSON, signed by the platform's key like every other export (0032 §10).
  It is readable by whoever may read the project's checklists, the auditor included, and never by a
  key restricted to one repository. Each download is audited `CHECKLIST_SUGGESTION_EXCHANGE_EXPORTED`.
  It carries source code, and its reader is named. The signed checklist document names each
  exchange behind an accepted answer by its digest. It does not embed it, so a document handed to a
  third party carries no source code.
- **How often the model is right.** The progress view (§5) counts, per chapter, the suggestions
  accepted unchanged, accepted with a different comment, and answered otherwise. That agreement rate
  is the evidence for or against trusting the model, chapter by chapter.
- **No bulk acceptance.** There is no route to accept a chapter's suggestions at once: each is one
  line, one act, one audit entry. A checklist signed after a few hundred one-click acceptances in a
  few minutes would show it, in the line histories and in the agreement rate.
- **Kept for as long as what rests on it.** An exchange behind an answer in a signed-off revision is
  kept as long as that revision. One behind nothing is purged after a retention the platform
  governor sets (90 days by default). All of them go with the project (0032, open question 10).

### 7. Each revision of the history downloads with its evidence

0032 §10's document is the workbook, `checklist.json` and their signatures. Attachments are "named
by digest, not included", so each evidence file is downloaded on its own. An auditor who asks "show
me what revision 4 rested on" today gets one document and then a file at a time. The progress view
(§5) lists the revisions. Each one gains a download of **its bundle**:

`GET /api/v1/projects/{id}/checklists/{revision}/bundle`, a zip holding:

- `document/`: the revision's document as 0032 §10 has it. For a signed-off revision these are the
  stored bytes, signed at sign-off and unchanged. For an open one, it is the unsigned rendering
  marked *Draft — not signed off*;
- `evidence/`: every evidence file of the revision, named by its SHA-256 as `checklist.json`
  already names it, with a `links.json` for the evidence given as links. A withdrawn item is
  listed, with who withdrew it and when, and its file is left out;
- `measurements.json`: the measurements the revision rests on, as the sign-off froze them;
- `exchanges/`, **only on request** (`?exchanges=true`): the model exchanges behind the answers
  accepted from a suggestion (§6). They carry source code, so the bundle leaves them out unless the
  reader asks, and that reader is audited as in §6;
- `manifest.json`: each file's path, size and SHA-256, the revision, the template version and the
  `ProductVersion`, signed as `manifest.json.sig` by the platform's key and verifiable with
  `cosign verify-blob` like every export.

**Built on request, never stored twice.** A signed-off revision's files are already immutable rows:
the document in `t_checklist_document`, evidence files in `t_checklist_file`. The bundle is a
deterministic assembly of them, with entries in a fixed order and fixed timestamps. The same
revision gives the same bytes, apart from the manifest's signature, which the current key makes.
After a key rotation, the stored document keeps the signature made at sign-off, and the manifest
names that document by its digest.

**Bounded, and streamed.** An evidence file is 25 MB at most (0032 §5), but a revision has no limit
on how many it holds. The zip is written as a stream, never assembled in memory. Its size is stated
before it starts, so a client can refuse it.

Readable by whoever may read the project's checklists, under the same whole-project rule (0032 §8),
and audited `CHECKLIST_BUNDLE_EXPORTED`, naming whether the exchanges were included. **This amends
0032 §10**: the document stays what it was, and the bundle is a second download beside it.

### 8. Who may do what, and what is recorded

| Act | Who |
|---|---|
| Import, publish an ASVS workbook | as any template (0032 §8) |
| Ask for suggestions | `canCauseEffects`, whole project visible, provider enabled, setting on |
| Accept a suggestion | whoever may answer the line (0032 §8) |
| Read progress | whoever may read the project's checklists |
| Export an exchange | whoever may read the project's checklists (§6) |
| Download a revision's bundle | whoever may read the project's checklists (§7) |

Audit: `CHECKLIST_SUGGESTIONS_REQUESTED`, `CHECKLIST_SUGGESTIONS_COMPLETED` (outcome per chapter,
with no actor, as every entry nobody asked for), and `CHECKLIST_ANSWERED`, which gains the
suggestion's id. There is no SIEM event. Suggestions are work, and code leaving for a public model is
already governed by the audited acknowledgement.

### 9. Out of scope

- A claim of conformance. The product never states "ASVS L2 compliant". A document states lines
  answered, by whom, from what.
- ASVS 4.0.3, and a mapping from it: its identifiers were renumbered.
- A translated template. The CSV used here is the English one (open question 7).
- Suggestions for an organisation's own template. The selectors know ASVS chapters. A template that
  names no ASVS identifier gets none.
- A model binding rules, filling evidence, or submitting.

## Alternatives considered

- **ASVS tables of its own** (the first sketch). It duplicates 0032 and gives a project two records
  of what it attested.
- **ASVS as a framework of the statement of applicability.** That declaration is one for the
  organisation, with no project, no version and no template, for the reasons 0032 already gives.
- **The model's verdict as a `SYSTEM` answer.** Rejected in §3: not reproducible, not recomputable
  at sign-off, and it would replace its own answers under people.
- **Suggestions from findings only**, as the OWASP report does. No code would leave. But a backlog
  with no authorization finding says nothing about V8, and a suggestion built on that silence would
  be the vacuous pass 0007 refuses.
- **The model called from the agent.** It would put a model URL, and for OpenAI an API key, on every
  agent, and two places would decide where code goes.
- **One workbook of 345 lines, with the level in the KPI.** A project at L1 would answer 275 lines
  *not applicable*, each with a comment nobody means.
- **The template built into the jar and imported at start-up.** It would decide the level, and that
  ASVS applies, for every organisation.

## Consequences

- Migrations in `common`: `t_checklist.template_id` and its new key, the two suggestion tables,
  `t_checklist_answer.suggestion_id`, and `t_checklist_suggestion_exchange`.
  `integrationTestAll` for that lot. A minor release ([0047](0047-patch-releases-carry-no-migration.md)).
- A scan step and its bounds. The agent gains selectors and no secret.
- New routes and a regenerated OpenAPI contract. `checklist.json` gains a field.
- The generator, the CSV's pinned digest, and a reproducibility check in CI: two runs give the same
  bytes.
- Documentation in both languages: the checklist guide's ASVS section, the AI page, the licence
  notice.
- A suggestion is only as good as its excerpts. A chapter whose selectors miss the code that
  matters gets a confident *undetermined*, or worse. The exchange records what was sent, so that a
  reviewer can tell.
- **A prompt or selector change is measured before it ships.** A fixture repository with known ASVS
  gaps, written for the test, is run through the selectors and a recorded model answer. A new prompt
  version states its agreement with that fixture in its commit. This is a benchmark, not a guarantee.
- Source code is kept in the database, sealed, for the retention of §6. The restore drill and the
  backup cover it, and the security documentation says so.

## Questions settled on 2026-12-11

The owner accepted every recommendation below as written; each is now part of the decision.

1. **Levels.** Three templates, or one? *Recommended: three. A project that changes level opens the
   other level's template, and its answers are carried by key from its latest revision on the
   previous one, as current where the requirement's text is unchanged. Progress shows the change of
   level as a marker.*
2. **Where the model is called.** *Recommended: the control plane, with excerpts from the scan (§4).
   Alternative: the agent, rejected above.*
3. **When suggestions run.** *Recommended: when a person asks, by chapter. Alternative: after every
   scan of a project whose setting asks for it, which is the OWASP report's option.*
4. **Unsupported suggestions.** *Recommended: shown and marked, with no one-click acceptance.
   Alternative: hidden.*
5. **Keeping the exchange.** *Recommended: kept, sealed, as long as an answer rests on it, and
   otherwise for a set retention (§6), because an answer nobody can trace back to what the model saw
   cannot be defended. Alternative: delete the excerpts when the request completes and keep only
   digests. No source code would stay in the database, and nothing could be shown to an auditor but
   the citations.* Source-code excerpts
   therefore stay in the database, sealed, for the retention §6 sets.
6. **Points of progress.** *Recommended: revisions. Alternative: also month ends, computed from the
   history.*
7. **Language.** *Recommended: English only, until OWASP publishes a translation of 5.0 in the same
   machine-readable form.*
8. **Release.** *Recommended: 1.x, in the order of the implementation below. Lot 1 needs no product
   code.*

## Implementation

1. **The workbooks**: the generator, the pinned CSV digest, the licence sheet, the guide. They
   import with today's importer, and the existing line history already shows how each requirement
   changes.
2. **One open checklist per template** (§2).
3. **Progress, and each revision's bundle** (§5, §7). The bundle is useful to every checklist, not
   only ASVS, and needs no migration.
4. **Suggestions** (§3, §4, §6), behind the setting. The exchange and its export land with the first
   suggestion, not after it.
