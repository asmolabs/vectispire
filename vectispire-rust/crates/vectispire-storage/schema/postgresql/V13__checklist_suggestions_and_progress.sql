-- Decision 0051 §2–§6, beyond the ASVS workbooks of §1: one open checklist per project *and template*, a
-- model's suggestions stored apart from the answers, the exchange behind them kept sealed, and the excerpts a
-- scan read for them. The MySQL twin explains each part; this one spells it for PostgreSQL.
alter table t_checklist add column template_id bigint;
update t_checklist c set template_id = v.template_id
  from t_checklist_template_version v where v.id = c.template_version_id;
alter table t_checklist alter column template_id set not null;
alter table t_checklist drop constraint uq_checklist_open_slot;
alter table t_checklist add constraint uq_checklist_open_slot unique (project_id, template_id, open_slot);

alter table t_checklist_answer add column suggestion_id bigint;

alter table t_project add column asvs_excerpts boolean not null default false;

create table t_scan_asvs_excerpts (
  scan_id bigint not null primary key,
  repository_id bigint not null,
  chapters varchar(255) not null,
  size_bytes bigint not null,
  truncated boolean not null,
  sha256 varchar(64) not null,
  sealed text not null,
  created_at timestamp with time zone not null
);
create index idx_scan_asvs_excerpts_repository on t_scan_asvs_excerpts (repository_id, scan_id);

create table t_checklist_suggestion_request (
  id bigint generated always as identity primary key,
  checklist_id bigint not null,
  project_id bigint not null,
  chapters varchar(255) not null,
  sources text not null,
  provider varchar(20) not null,
  model varchar(255) not null,
  model_identity varchar(255),
  prompt_version varchar(64) not null,
  parameters varchar(255) not null,
  input_sha256 varchar(64),
  status varchar(20) not null,
  outcomes text,
  requested_by varchar(255) not null,
  requested_by_id bigint not null,
  requested_at timestamp with time zone not null,
  completed_at timestamp with time zone
);
create index idx_suggestion_request_checklist on t_checklist_suggestion_request (checklist_id, id);
create index idx_suggestion_request_project on t_checklist_suggestion_request (project_id);

create table t_checklist_suggestion (
  id bigint generated always as identity primary key,
  request_id bigint not null,
  checklist_id bigint not null,
  item_id bigint not null,
  chapter varchar(10) not null,
  proposed_value varchar(20) not null,
  rationale varchar(2000) not null,
  citations text not null,
  citations_offered integer not null,
  citations_kept integer not null,
  support varchar(12) not null,
  created_at timestamp with time zone not null,
  dismissed_by varchar(255),
  dismissed_by_id bigint,
  dismissed_at timestamp with time zone
);
create index idx_checklist_suggestion_line on t_checklist_suggestion (checklist_id, item_id);
create index idx_checklist_suggestion_request on t_checklist_suggestion (request_id);

create table t_checklist_suggestion_exchange (
  id bigint generated always as identity primary key,
  request_id bigint not null,
  chapter varchar(10) not null,
  sha256 varchar(64) not null,
  sealed text not null,
  created_at timestamp with time zone not null,
  constraint uq_checklist_suggestion_exchange unique (request_id, chapter)
);
