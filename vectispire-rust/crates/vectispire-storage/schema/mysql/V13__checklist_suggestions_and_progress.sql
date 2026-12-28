-- Decision 0051 §2–§6, beyond the ASVS workbooks of §1: one open checklist per project *and template*, a
-- model's suggestions stored apart from the answers, the exchange behind them kept sealed, and the excerpts a
-- scan read for them.
--
-- §2. `t_checklist.template_id`, backfilled from the revision's version, joins the open-slot key: a project
-- filling its organisation's release checklist may have an ASVS checklist open beside it. Revisions keep one
-- numbering per project (`uq_checklist_revision` unchanged).
--
-- §3. A suggestion is not an answer: its own tables, append-only but for the dismissal, and an answer a person
-- wrote from one names it (`t_checklist_answer.suggestion_id`, as `measurement_id` names a measurement).
--
-- §4, §6. Source code leaves the scan only as excerpts, sealed at rest under the key custody of every other
-- sealed store (`t_scan_asvs_excerpts.sealed`, `t_checklist_suggestion_exchange.sealed`); the project asks for
-- them (`t_project.asvs_excerpts`, off).
--
-- Written per engine: the open-slot key is dropped and recreated, and the backfill is a join.
alter table t_checklist add column template_id bigint;
update t_checklist c join t_checklist_template_version v on v.id = c.template_version_id
   set c.template_id = v.template_id;
alter table t_checklist modify template_id bigint not null;
alter table t_checklist drop index uq_checklist_open_slot;
alter table t_checklist add unique key uq_checklist_open_slot (project_id, template_id, open_slot);

alter table t_checklist_answer add column suggestion_id bigint;

alter table t_project add column asvs_excerpts boolean not null default false;

create table t_scan_asvs_excerpts (
  scan_id bigint not null,
  repository_id bigint not null,
  chapters varchar(255) not null,
  size_bytes bigint not null,
  truncated boolean not null,
  sha256 varchar(64) not null,
  sealed longtext not null,
  created_at datetime(6) not null,
  primary key (scan_id),
  key idx_scan_asvs_excerpts_repository (repository_id, scan_id)
) engine=InnoDB default charset=utf8mb4 collate=utf8mb4_0900_ai_ci;

create table t_checklist_suggestion_request (
  id bigint not null auto_increment,
  checklist_id bigint not null,
  project_id bigint not null,
  chapters varchar(255) not null,
  sources longtext not null,
  provider varchar(20) not null,
  model varchar(255) not null,
  model_identity varchar(255) default null,
  prompt_version varchar(64) not null,
  parameters varchar(255) not null,
  input_sha256 varchar(64) default null,
  status varchar(20) not null,
  outcomes longtext,
  requested_by varchar(255) not null,
  requested_by_id bigint not null,
  requested_at datetime(6) not null,
  completed_at datetime(6) default null,
  primary key (id),
  key idx_suggestion_request_checklist (checklist_id, id),
  key idx_suggestion_request_project (project_id)
) engine=InnoDB default charset=utf8mb4 collate=utf8mb4_0900_ai_ci;

create table t_checklist_suggestion (
  id bigint not null auto_increment,
  request_id bigint not null,
  checklist_id bigint not null,
  item_id bigint not null,
  chapter varchar(10) not null,
  proposed_value varchar(20) not null,
  rationale varchar(2000) not null,
  citations longtext not null,
  citations_offered int not null,
  citations_kept int not null,
  support varchar(12) not null,
  created_at datetime(6) not null,
  dismissed_by varchar(255) default null,
  dismissed_by_id bigint default null,
  dismissed_at datetime(6) default null,
  primary key (id),
  key idx_checklist_suggestion_line (checklist_id, item_id),
  key idx_checklist_suggestion_request (request_id)
) engine=InnoDB default charset=utf8mb4 collate=utf8mb4_0900_ai_ci;

create table t_checklist_suggestion_exchange (
  id bigint not null auto_increment,
  request_id bigint not null,
  chapter varchar(10) not null,
  sha256 varchar(64) not null,
  sealed longtext not null,
  created_at datetime(6) not null,
  primary key (id),
  unique key uq_checklist_suggestion_exchange (request_id, chapter)
) engine=InnoDB default charset=utf8mb4 collate=utf8mb4_0900_ai_ci;
