-- Standing triage rules: a triage decision written in advance for the issues that do not exist yet
-- (decision 0050).
--
-- **`t_triage_rule`: one row per rule, never deleted and never edited.** A rule is a match — one finding
-- type, the scanner's rule id exactly, a glob over the repository-relative path, the tool key of a plugin's or
-- an import's finding — a decision — a settling status, its VEX justification, a comment and an absolute review
-- date — and a scope: one repository or one project, never both and never the estate (the check below). Its
-- lifecycle is `state`: pending_approval, active, retired, revoked, lapsed or refused. Changing what a rule says
-- is retiring it and proposing another, so that a history entry naming rule 42 always means what rule 42 said;
-- `revision` refuses the second of two gestures on one rule rather than letting it win.
--
-- **The scope names no foreign key, and neither does the proposer.** A repository or a project deleted, an
-- account deleted: the rule stays as the evidence of what its issues' history entries say, and simply matches
-- nothing any more. A key would either block the deletion or cascade into the evidence.
--
-- **`t_issue.triage_rule_id`**: the rule whose decision the issue carries now — set when a scan or an import
-- created the issue and the rule settled it, cleared by any later decision. **`t_issue_triage_event.rule_id`**:
-- the rule an entry of the history speaks for — its application (origin `rule`), and the revocation or the
-- expiry that took its decision away. Both are keys onto the rule, without a cascade: rules are never deleted.
--
-- Written twice, with the PostgreSQL file beside this one, since a foreign key is the engines' own (decision 0027):
-- named and separate, as MySQL 8 ignores a column-level REFERENCES (see V19, V65). Each key's index is declared
-- before it, so that MySQL adopts it rather than creating one of its own.

create table t_triage_rule (
    id ${id},
    state varchar(20) not null,
    finding_type varchar(50) not null,
    identifier varchar(255),
    path_glob varchar(500) not null,
    tool varchar(200),
    repository_id bigint,
    project_id bigint,
    status varchar(30) not null,
    justification varchar(64),
    comment ${text} not null,
    expires_at ${ts} not null,
    proposed_by varchar(255) not null,
    proposed_by_id bigint,
    proposed_at ${ts} not null,
    approved_by varchar(255),
    approved_at ${ts},
    ended_by varchar(255),
    ended_at ${ts},
    ended_reason ${text},
    revision bigint not null default 0
);
alter table t_triage_rule add constraint ck_triage_rule_one_scope
    check ((repository_id is not null and project_id is null) or (repository_id is null and project_id is not null));
-- The sync asks for a target's active rules on every scan that creates an issue; the lapse asks by state and date.
create index idx_triage_rule_repository on t_triage_rule (repository_id, state);
create index idx_triage_rule_project on t_triage_rule (project_id, state);
create index idx_triage_rule_state on t_triage_rule (state, expires_at);

alter table t_issue add triage_rule_id bigint;
create index idx_issue_triage_rule on t_issue (triage_rule_id);
alter table t_issue add constraint fk_issue_triage_rule
    foreign key (triage_rule_id) references t_triage_rule(id);

alter table t_issue_triage_event add rule_id bigint;
create index idx_triage_event_rule on t_issue_triage_event (rule_id);
alter table t_issue_triage_event add constraint fk_triage_event_rule
    foreign key (rule_id) references t_triage_rule(id);
