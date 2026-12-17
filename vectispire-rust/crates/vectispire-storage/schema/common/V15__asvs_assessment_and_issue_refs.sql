-- Dedicated OWASP ASVS 5.0 project assessment (distinct from company checklist templates) and the
-- CWE / ASVS reference metadata kept on findings and issues so deterministic tools feed ASVS
-- assessments without AI.
--
-- Null on historical rows: never enters `Issue::fingerprint`, so re-scanning populates `cwes` and
-- `asvs_refs` in place without recreating issues or losing triage.
alter table t_finding add column cwes varchar(255);
alter table t_finding add column asvs_refs varchar(255);
alter table t_issue add column cwes varchar(255);
alter table t_issue add column asvs_refs varchar(255);

-- One ASVS target level (1, 2 or 3) per project; absent means level 1 by default.
create table t_project_asvs_config (
    project_id bigint not null primary key,
    target_level integer not null default 1,
    updated_by varchar(255) not null,
    updated_at ${ts} not null
);

-- One human decision per project and ASVS 5.0 requirement (`V1.2.4`, etc.).
create table t_project_asvs_entry (
    project_id bigint not null,
    req_id varchar(20) not null,
    status varchar(32) not null,
    comment ${text},
    evidence_url varchar(2000),
    decided_by varchar(255) not null,
    decided_at ${ts} not null,
    primary key (project_id, req_id)
);
create index idx_project_asvs_entry_project on t_project_asvs_entry (project_id);
