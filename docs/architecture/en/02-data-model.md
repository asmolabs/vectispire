# 02 — Data model

## The distinction everything rests on: finding and issue

This is the one thing to understand before touching this schema.

- A **`Finding`** is what an analyzer said, during **one** scan. It is immutable and disposable.
  Re-running the scan produces a new one.
- An **`Issue`** is the same problem **tracked across scans**. It has a first detection, a
  times-seen counter, a state, a triage decision (with requester and approver under four-eyes), and
  its history.

```mermaid
erDiagram
    REPOSITORY ||--o{ SCAN : "is scanned by"
    CONTAINER  ||--o{ SCAN : "is scanned by"
    SCAN       ||--o{ FINDING : "produces"
    SCAN       ||--o{ ISSUE : "opens (first_seen)"
    ISSUE      }o--|| REPOSITORY : "concerns"
    ISSUE      }o--|| CONTAINER : "concerns"
    REPOSITORY ||--o| SSH_KEY : "clones with"
    REPOSITORY ||--o| GATE_POLICY : "evaluated by"
    CONTAINER  ||--o| GATE_POLICY : "evaluated by"
    SCAN       }o--o| AGENT : "claimed by"
    SCAN       ||--o{ AI_REVIEW_RESULT : "carries"
```

**The diagram is a deliberate subset of the schema.** It shows the scan path, because that is the
part whose shape has to be understood before the schema can be touched. The rest — ticketing, the
API inventory, threat intelligence, SIEM configuration, checklists and suggestions, audit anchors,
sessions, settings, the audit log — hangs off it without changing it.

## Solutions, projects, and what a grant names

```mermaid
erDiagram
    SOLUTION   ||--o{ PROJECT : "holds"
    PROJECT    |o--o{ REPOSITORY : "references (project_id, nullable)"
    USER_TARGET }o--o| PROJECT : "may name (kind = project)"
    TEAM_TARGET }o--o| PROJECT : "may name (kind = project)"
```

A repository belongs to **at most one** project, through a nullable `t_repository.project_id`
rather than a link table, so that a figure adds up to one project without double counting
([0023](decisions/0023-solutions-projects-and-repositories.md)); so does a container image, through
`t_container.project_id`. Existing targets start with no project; nothing is inferred. Deleting a
project sets its repositories and images back to no project, revokes its grants, and deletes its
plugin activations, SARIF sources, checklists, ASVS assessments, and report plugins in one transaction
(`storage::solutions::delete_project`); a solution is deleted only when it holds no project.

Grants live in `t_user_target` and `t_team_target` as `(target_kind, target_id)`, and the kind may
be `repository`, `container` or `project` — never a solution. A project grant is not copied into
repository grants: `storage::visibility` resolves it into the project's repositories and images **at
each request**, so the `Visibility` every query receives is still a set of targets.

## The fingerprint

An issue's identity across scans, computed in `vectispire-domain-findings` by
`FindingIdentity::fingerprint` (and `tool_fingerprint` for tool-scoped imports):

```
sha256( target NUL type NUL identifier NUL purl-or-package-name NUL file-path )
```

Inline suppressions (`suppressed_in_source`, added in Rust V3) and `cwes` / `asvs_refs` metadata
(added in Rust V15) are excluded from the fingerprint so that an inline waiver or ASVS tagging update
never closes an existing issue and opens a new one — triage stays attached.

## An issue's life cycle

```mermaid
stateDiagram-v2
    [*] --> open : first detection
    open --> open : seen again (times_seen++)
    open --> resolved : absent from a scan that looked for this type
    resolved --> open : reappears
    open --> under_review : triage
    under_review --> pending_approval : exception requested (not_affected / will_not_fix)
    pending_approval --> not_affected : second-pair approval (four-eyes)
    pending_approval --> will_not_fix : second-pair approval (four-eyes)
    pending_approval --> under_review : refused or withdrawn
    not_affected --> under_review : triage expiry
    will_not_fix --> under_review : triage expiry
```

From schema **V12**, accepted risks (`not_affected` and `will_not_fix`) always enter
`pending_approval` and settle only when a **second** account with triage approval authority
approves them, recording `triage_requested_by`, `triage_requested_at`, `triage_approved_by`,
`triage_approved_at`, and `triage_approval = 'four_eyes'` (pre-existing acceptances carry
`'legacy'`).

## Rust schema (V1–V19) and cross-engine SQL

Vectispire 2.0.0 owns its own hand-written native SQL schema under
`vectispire-rust/crates/vectispire-storage/schema/`, tracked in `vectispire_schema_history` by
SHA-256 checksums over normalised lines (`storage::migrate`). It targets **two database engines
(MySQL — 8.4 LTS and 9.x — and PostgreSQL — 17 and 19)** from one Rust query layer:

- **`common/`** holds migrations that differ only by column types, using `MigrationDialect`
  placeholders (`${ts}`, `${id}`, `${bool}`, `${text}`, `${bytes}`, `${now}`).
- **`mysql/`** and **`postgresql/`** hold migrations whose DDL or constraint syntax diverges.

| Version | Location | What it establishes |
|---|---|---|
| `V1__baseline.sql` | `mysql/`, `postgresql/` | Baseline equal to frozen Java V106 (`flyway_oracle`), verified on both database engines |
| `V2__schema_milestones.sql` | `common/` | `t_schema_milestone` (carries Java V68's reopening baseline date) |
| `V3__suppressed_in_source.sql` | `common/` | `suppressed_in_source` on `t_finding` and `t_issue` for inline scanner waivers |
| `V4__administrator_removals.sql` | `common/` | `t_administrator_removal` so four-eyes independence outlives deleted admin accounts |
| `V5__session_ids_and_assurance.sql` | `mysql/`, `postgresql/` | `t_session.public_id` (128-bit ID) and `second_factor` MFA assurance flag |
| `V6__audit_erasure.sql` | `common/` | `t_audit_log.erased_by` linking GDPR Art. 17 pseudonymised entries to `USER_DELETED` |
| `V7__issue_severity_rank.sql` | `common/` | Indexed `t_issue.severity_rank` for fast backlog sorting |
| `V8__semgrep_always_on.sql` | `common/` | Retires `sast_enabled` so Semgrep runs on every repository scan |
| `V9__issue_severity_spelling.sql` | `common/` | Normalises `t_issue.severity` to lowercase wire spellings |
| `V11__audit_anchors.sql` | `common/` | `t_audit_anchor` storing RFC 3161 time-stamping authority tokens and imprints |
| `V12__four_eyes_acceptance.sql` | `common/` | Four-eyes requester/approver columns on `t_issue` and `t_triage_rule.approval` |
| `V13__checklist_suggestions_and_progress.sql` | `mysql/`, `postgresql/` | Per-template open checklists (`template_id` in `uq_checklist_open_slot`), `t_project.asvs_excerpts`, `t_scan_asvs_excerpts`, `t_checklist_suggestion*` tables, and `t_checklist_answer.suggestion_id` |
| `V14__gate_policy_and_checklist_contacts.sql` | `mysql/`, `postgresql/` | `t_gate_policy` active-row uniqueness per scope via `NULL` when inactive (`uq_gate_policy_active`, `uq_gate_policy_version`) and per-template `t_checklist_contact` |
| `V15__asvs_assessment_and_issue_refs.sql` | `common/` | `cwes` and `asvs_refs` columns on `t_finding` and `t_issue`, plus `t_project_asvs_config` and `t_project_asvs_entry` for deterministic OWASP ASVS 5.0 project assessments without AI |
| `V16__one_schema_on_both_engines.sql` | `mysql/`, `postgresql/` | MySQL only: the five tables the common migrations created are converted to `utf8mb4` / `utf8mb4_0900_ai_ci`, sixteen `text` columns become `longtext`, six `timestamp` columns become `datetime(6)` without the defaults and `on update` PostgreSQL never had, and a change-review reading's branch is compared by its bytes. Nothing to change on PostgreSQL. |
| `V17__account_view.sql` | `common/` | `t_user.view_mode`: the simplified or full view an account last chose |
| `V18__account_language.sql` | `common/` | `t_user.interface_language`: the interface language an account last chose, null until it chooses |
| `V19__audit_held.sql` | `common/` | `t_audit_held`: a governance action's audit entry written in the action's own transaction, then moved into `t_audit_log` right after the commit (or within a minute by the `audit-held` job), so that an approval never commits without its entry |

### Cross-engine rules in `vectispire-storage`

- **One query, rewritten at runtime**: SQL queries are written once with `?` and backticks and
  translated for PostgreSQL by `Engine::sql` (`$1…` and `"…"`), dispatched via `on!(db, |pool, engine| …)`.
- **Strict vocabularies with lenient preservation (`Lenient<T>`)**: stored wire vocabularies are
  decoded into `Lenient<T>`, matching exact canonical variants (`Known`) while preserving any
  historical or hand-edited text byte for byte (`Unknown`).
- **PostgreSQL `char(n)` padding**: `char(36)` UUIDs and `char(64)` hashes come back blank-padded
  on PostgreSQL and are explicitly trimmed on read (`trim()` / `trim_end()`) before binding or
  comparison.
- **MySQL error 1615 (`rerun_on_eviction`)**: when MySQL evicts a table definition from its cache
  between prepare and execute (raising error 1615, *"Prepared statement needs to be re-prepared"*),
  `storage::eviction::rerun_on_eviction` rolls back and retries the whole transaction up to 6 times
  with exponential backoff.

## Offline migration from Java 1.0 and least-privilege upgrades

A Java 1.0 database is **never** opened in place by `vectispire-server`: startup refuses it and
points to `vectispire migrate`. Instead, two dedicated subcommands manage schema transitions:

1. **`vectispire migrate --from <java> --to <empty>`**: verifies the source's frozen Flyway
   history (up to V106), opens an unfinished import record on the empty target, replays Java's
   embedded migrations (`java-flyway/`) if the source predates V106, copies every table in
   foreign-key order (handling cycles), verifies row counts and per-table digests, resets identity
   sequences, applies Rust migrations V2–V19, verifies the audit chain and encrypted stores, and only
   then marks the import finished. Supports cross-engine migration (MySQL ↔ PostgreSQL).
2. **`vectispire upgrade-schema`**: applies pending Rust migrations under a dedicated schema-owner
   account without starting the HTTP listener or holding `ENCRYPTION_KEY`, so the serving account
   needs no DDL privileges (ASVS V13.2.2).
