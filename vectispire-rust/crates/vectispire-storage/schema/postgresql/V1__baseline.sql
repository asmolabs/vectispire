-- Rust's baseline: the schema Java's migrations build at V106 on postgresql, generated from a database
-- they built (vectispire-storage/src/schema_dump.rs, VECTISPIRE_WRITE_BASELINE=1 in tests/database.rs)
-- and proven equal to the one the real Flyway builds. Never edited by hand: regenerated.

create table "t_account_administration" (
    "id" bigint generated always as identity constraint "t_account_administration_id_not_null" not null,
    "account_id" bigint constraint "t_account_administration_account_id_not_null" not null,
    "administrator_id" bigint constraint "t_account_administration_administrator_id_not_null" not null,
    "gesture" character varying(32) constraint "t_account_administration_gesture_not_null" not null,
    "held_role" character varying(32),
    "occurred_at" timestamp with time zone constraint "t_account_administration_occurred_at_not_null" not null
);
alter table "t_account_administration" add constraint "t_account_administration_pkey" PRIMARY KEY (id);

create table "t_account_request" (
    "id" bigint generated always as identity constraint "t_account_request_id_not_null" not null,
    "kind" character varying(16) constraint "t_account_request_kind_not_null" not null,
    "status" character varying(16) constraint "t_account_request_status_not_null" not null,
    "account_id" bigint,
    "username" character varying(255) constraint "t_account_request_username_not_null" not null,
    "email" character varying(255),
    "display_name" character varying(255),
    "held_role" character varying(32),
    "requested_role" character varying(32),
    "password_hash" character varying(255),
    "requested_by_id" bigint constraint "t_account_request_requested_by_id_not_null" not null,
    "requested_by" character varying(255) constraint "t_account_request_requested_by_not_null" not null,
    "requested_at" timestamp with time zone constraint "t_account_request_requested_at_not_null" not null,
    "decided_by" character varying(255),
    "decided_at" timestamp with time zone
);
alter table "t_account_request" add constraint "t_account_request_pkey" PRIMARY KEY (id);

create table "t_agent" (
    "id" character(36) constraint "t_agent_id_not_null" not null,
    "name" character varying(255) constraint "t_agent_name_not_null" not null,
    "description" character varying(500),
    "kind" character varying(20) constraint "t_agent_kind_not_null" not null,
    "labels" character varying(255),
    "credentials_mode" character varying(20) constraint "t_agent_credentials_mode_not_null" not null,
    "enabled" boolean constraint "t_agent_enabled_not_null" not null,
    "max_concurrent" integer,
    "api_key_id" character(36),
    "hostname" character varying(255),
    "platform" character varying(255),
    "version" character varying(50),
    "scanner_engine" character varying(50),
    "capabilities" text,
    "contract_version" character varying(20),
    "sealing_public_key" character varying(255),
    "last_seen_at" timestamp with time zone,
    "created_at" timestamp with time zone constraint "t_agent_created_at_not_null" not null,
    "signing_public_key" character varying(255),
    "sealing_key_generation" bigint,
    "executors" text,
    "executors_reported_at" timestamp with time zone
);
alter table "t_agent" add constraint "t_agent_pkey" PRIMARY KEY (id);

create table "t_ai_review_result" (
    "id" bigint generated always as identity constraint "t_ai_review_result_id_not_null" not null,
    "scan_id" bigint constraint "t_ai_review_result_scan_id_not_null" not null,
    "model" character varying(255) constraint "t_ai_review_result_model_not_null" not null,
    "prompt" text constraint "t_ai_review_result_prompt_not_null" not null,
    "response" text,
    "status" character varying(50) constraint "t_ai_review_result_status_not_null" not null,
    "error" character varying(500),
    "created_at" timestamp with time zone constraint "t_ai_review_result_created_at_not_null" not null,
    "inputs" text,
    "deadline_at" timestamp with time zone,
    "repo_id" bigint,
    "evidence_identifiers" text
);
alter table "t_ai_review_result" add constraint "t_ai_review_result_pkey" PRIMARY KEY (id);

create table "t_api_contract" (
    "id" bigint generated always as identity constraint "t_api_contract_id_not_null" not null,
    "repository_id" bigint constraint "t_api_contract_repository_id_not_null" not null,
    "scan_id" bigint,
    "contract_path" character varying(1000) constraint "t_api_contract_contract_path_not_null" not null,
    "format" character varying(50),
    "title" character varying(255),
    "version" character varying(50),
    "endpoints_count" integer default 0 constraint "t_api_contract_endpoints_count_not_null" not null,
    "created_at" timestamp with time zone constraint "t_api_contract_created_at_not_null" not null
);
alter table "t_api_contract" add constraint "t_api_contract_pkey" PRIMARY KEY (id);

create table "t_api_endpoint" (
    "id" bigint generated always as identity constraint "t_api_endpoint_id_not_null" not null,
    "scan_id" bigint constraint "t_api_endpoint_scan_id_not_null" not null,
    "repository_id" bigint,
    "http_method" character varying(20) constraint "t_api_endpoint_http_method_not_null" not null,
    "path" character varying(1000) constraint "t_api_endpoint_path_not_null" not null,
    "auth_required" boolean default false constraint "t_api_endpoint_auth_required_not_null" not null,
    "auth_type" character varying(50),
    "visibility" character varying(20) default 'UNKNOWN'::character varying constraint "t_api_endpoint_visibility_not_null" not null,
    "file_path" character varying(1000),
    "line_number" integer,
    "framework" character varying(50),
    "operation_id" character varying(255),
    "summary" character varying(500),
    "tags" character varying(255),
    "created_at" timestamp with time zone constraint "t_api_endpoint_created_at_not_null" not null
);
alter table "t_api_endpoint" add constraint "t_api_endpoint_pkey" PRIMARY KEY (id);

create table "t_api_key" (
    "id" character(36) constraint "t_api_key_id_not_null" not null,
    "name" character varying(255) constraint "t_api_key_name_not_null" not null,
    "key_hash" character varying(255) constraint "t_api_key_key_hash_not_null" not null,
    "prefix" character varying(16),
    "created_at" timestamp with time zone constraint "t_api_key_created_at_not_null" not null,
    "last_used_at" timestamp with time zone,
    "scopes" character varying(255) default 'read,scan,export'::character varying constraint "t_api_key_scopes_not_null" not null,
    "target_kind" character varying(20),
    "target_id" bigint,
    "expires_at" timestamp with time zone,
    "owner_user_id" bigint
);
alter table "t_api_key" add constraint "t_api_key_pkey" PRIMARY KEY (id);

create table "t_audit_chain_head" (
    "id" integer constraint "t_audit_chain_head_id_not_null" not null
);
alter table "t_audit_chain_head" add constraint "t_audit_chain_head_pkey" PRIMARY KEY (id);

create table "t_audit_log" (
    "id" character(36) constraint "t_audit_log_id_not_null" not null,
    "description" character varying(255) constraint "t_audit_log_description_not_null" not null,
    "operation_type" character varying(255) constraint "t_audit_log_operation_type_not_null" not null,
    "resource_id" character varying(255) constraint "t_audit_log_resource_id_not_null" not null,
    "timestamp" timestamp with time zone constraint "t_audit_log_timestamp_not_null" not null,
    "user_id" character varying(255),
    "ip_address" character varying(64),
    "user_agent" character varying(255),
    "previous_hash" character varying(64),
    "entry_hash" character varying(64)
);
alter table "t_audit_log" add constraint "t_audit_log_pkey" PRIMARY KEY (id);

create table "t_build_sbom" (
    "id" bigint generated always as identity constraint "t_build_sbom_id_not_null" not null,
    "source_id" bigint constraint "t_build_sbom_source_id_not_null" not null,
    "source_slug" character varying(40) constraint "t_build_sbom_source_slug_not_null" not null,
    "repo_id" bigint constraint "t_build_sbom_repo_id_not_null" not null,
    "spec_version" character varying(10) constraint "t_build_sbom_spec_version_not_null" not null,
    "tool" character varying(200),
    "components_count" integer constraint "t_build_sbom_components_count_not_null" not null,
    "commit_sha" character varying(64),
    "branch_name" character varying(255),
    "document_sha256" character varying(64) constraint "t_build_sbom_document_sha256_not_null" not null,
    "imported_at" timestamp with time zone constraint "t_build_sbom_imported_at_not_null" not null,
    "imported_by" character varying(255) constraint "t_build_sbom_imported_by_not_null" not null,
    "api_key_id" character(36) constraint "t_build_sbom_api_key_id_not_null" not null
);
alter table "t_build_sbom" add constraint "t_build_sbom_pkey" PRIMARY KEY (id);

create table "t_build_sbom_component" (
    "id" bigint generated always as identity constraint "t_build_sbom_component_id_not_null" not null,
    "import_id" bigint constraint "t_build_sbom_component_import_id_not_null" not null,
    "name" character varying(255) constraint "t_build_sbom_component_name_not_null" not null,
    "version" character varying(255),
    "purl" character varying(500),
    "type" character varying(50),
    "license" character varying(255)
);
alter table "t_build_sbom_component" add constraint "t_build_sbom_component_pkey" PRIMARY KEY (id);

create table "t_checklist" (
    "id" bigint generated always as identity constraint "t_checklist_id_not_null" not null,
    "project_id" bigint constraint "t_checklist_project_id_not_null" not null,
    "template_version_id" bigint constraint "t_checklist_template_version_id_not_null1" not null,
    "revision" integer constraint "t_checklist_revision_not_null" not null,
    "status" character varying(20) constraint "t_checklist_status_not_null" not null,
    "edition" integer constraint "t_checklist_edition_not_null" not null,
    "open_slot" integer,
    "author_id" bigint constraint "t_checklist_author_id_not_null" not null,
    "author" character varying(255) constraint "t_checklist_author_not_null" not null,
    "opened_at" timestamp with time zone constraint "t_checklist_opened_at_not_null" not null,
    "opened_by" character varying(255) constraint "t_checklist_opened_by_not_null" not null,
    "supersedes_id" bigint,
    "submitted_at" timestamp with time zone,
    "submitted_by" character varying(255),
    "submitted_by_id" bigint,
    "returned_at" timestamp with time zone,
    "returned_by" character varying(255),
    "return_reason" text,
    "signed_off_at" timestamp with time zone,
    "signed_off_by" character varying(255),
    "signed_off_by_id" bigint,
    "sign_off_four_eyes" boolean,
    "superseded_at" timestamp with time zone,
    "superseded_by" character varying(255)
);
alter table "t_checklist" add constraint "t_checklist_pkey" PRIMARY KEY (id);
alter table "t_checklist" add constraint "uq_checklist_open_slot" UNIQUE (project_id, open_slot);
alter table "t_checklist" add constraint "uq_checklist_revision" UNIQUE (project_id, revision);

create table "t_checklist_answer" (
    "id" bigint generated always as identity constraint "t_checklist_answer_id_not_null" not null,
    "checklist_id" bigint constraint "t_checklist_answer_checklist_id_not_null" not null,
    "item_id" bigint constraint "t_checklist_answer_item_id_not_null" not null,
    "answer_value" character varying(20) constraint "t_checklist_answer_answer_value_not_null" not null,
    "answer_comment" text,
    "answered_by" character varying(255) constraint "t_checklist_answer_answered_by_not_null" not null,
    "answered_by_id" bigint,
    "answered_at" timestamp with time zone constraint "t_checklist_answer_answered_at_not_null" not null,
    "measurement_id" bigint,
    "carried_from_id" bigint,
    "carried_by" character varying(255),
    "carried_by_id" bigint,
    "carried_at" timestamp with time zone,
    "needs_confirmation" boolean default false constraint "t_checklist_answer_needs_confirmation_not_null" not null,
    "edition" integer constraint "t_checklist_answer_edition_not_null" not null,
    "answered_by_kind" character varying(10) default 'person'::character varying constraint "t_checklist_answer_answered_by_kind_not_null" not null,
    "withdrawn" boolean default false constraint "t_checklist_answer_withdrawn_not_null" not null
);
alter table "t_checklist_answer" add constraint "t_checklist_answer_pkey" PRIMARY KEY (id);
alter table "t_checklist_answer" add constraint "ck_checklist_answer_author" CHECK (((((answered_by_kind)::text = 'person'::text) AND (answered_by_id IS NOT NULL) AND (withdrawn = false)) OR (((answered_by_kind)::text = 'system'::text) AND (answered_by_id IS NULL))));

create table "t_checklist_contact" (
    "id" bigint generated always as identity constraint "t_checklist_contact_id_not_null" not null,
    "project_id" bigint constraint "t_checklist_contact_project_id_not_null" not null,
    "profile" character varying(255) constraint "t_checklist_contact_profile_not_null" not null,
    "account_id" bigint constraint "t_checklist_contact_account_id_not_null" not null,
    "linked_by" character varying(255) constraint "t_checklist_contact_linked_by_not_null" not null,
    "linked_at" timestamp with time zone constraint "t_checklist_contact_linked_at_not_null" not null
);
alter table "t_checklist_contact" add constraint "t_checklist_contact_pkey" PRIMARY KEY (id);
alter table "t_checklist_contact" add constraint "uq_checklist_contact" UNIQUE (project_id, profile);

create table "t_checklist_document" (
    "id" bigint generated always as identity constraint "t_checklist_document_id_not_null" not null,
    "checklist_id" bigint constraint "t_checklist_document_checklist_id_not_null" not null,
    "project_id" bigint constraint "t_checklist_document_project_id_not_null" not null,
    "content" bytea constraint "t_checklist_document_content_not_null" not null,
    "size_bytes" bigint constraint "t_checklist_document_size_bytes_not_null" not null,
    "sha256" character varying(64) constraint "t_checklist_document_sha256_not_null" not null,
    "workbook_sha256" character varying(64) constraint "t_checklist_document_workbook_sha256_not_null" not null,
    "workbook_signature" character varying(255) constraint "t_checklist_document_workbook_signature_not_null" not null,
    "statement_sha256" character varying(64) constraint "t_checklist_document_statement_sha256_not_null" not null,
    "statement_signature" character varying(255) constraint "t_checklist_document_statement_signature_not_null" not null,
    "signing_key_id" character varying(128) constraint "t_checklist_document_signing_key_id_not_null" not null,
    "product_version" character varying(100),
    "produced_at" timestamp with time zone constraint "t_checklist_document_produced_at_not_null" not null
);
alter table "t_checklist_document" add constraint "t_checklist_document_pkey" PRIMARY KEY (id);
alter table "t_checklist_document" add constraint "uq_checklist_document" UNIQUE (checklist_id);

create table "t_checklist_evidence" (
    "id" bigint generated always as identity constraint "t_checklist_evidence_id_not_null" not null,
    "checklist_id" bigint constraint "t_checklist_evidence_checklist_id_not_null" not null,
    "item_id" bigint constraint "t_checklist_evidence_item_id_not_null" not null,
    "kind" character varying(10) constraint "t_checklist_evidence_kind_not_null" not null,
    "link" character varying(2000),
    "file_id" bigint,
    "file_name" character varying(255),
    "media_type" character varying(255),
    "file_size" bigint,
    "file_sha256" character varying(64),
    "performed_on" timestamp with time zone constraint "t_checklist_evidence_performed_on_not_null" not null,
    "valid_until" timestamp with time zone,
    "added_by" character varying(255) constraint "t_checklist_evidence_added_by_not_null" not null,
    "added_by_id" bigint constraint "t_checklist_evidence_added_by_id_not_null" not null,
    "added_at" timestamp with time zone constraint "t_checklist_evidence_added_at_not_null" not null,
    "carried_from_id" bigint,
    "carried_by_id" bigint,
    "edition" integer constraint "t_checklist_evidence_edition_not_null" not null,
    "withdrawn_by" character varying(255),
    "withdrawn_by_id" bigint,
    "withdrawn_at" timestamp with time zone,
    "withdrawn_edition" integer
);
alter table "t_checklist_evidence" add constraint "t_checklist_evidence_pkey" PRIMARY KEY (id);

create table "t_checklist_file" (
    "id" bigint generated always as identity constraint "t_checklist_file_id_not_null" not null,
    "project_id" bigint constraint "t_checklist_file_project_id_not_null" not null,
    "sha256" character varying(64) constraint "t_checklist_file_sha256_not_null" not null,
    "size_bytes" bigint constraint "t_checklist_file_size_bytes_not_null" not null,
    "content" bytea constraint "t_checklist_file_content_not_null" not null
);
alter table "t_checklist_file" add constraint "t_checklist_file_pkey" PRIMARY KEY (id);

create table "t_checklist_item" (
    "id" bigint generated always as identity constraint "t_checklist_item_id_not_null" not null,
    "version_id" bigint constraint "t_checklist_item_version_id_not_null" not null,
    "item_key" character varying(255) constraint "t_checklist_item_item_key_not_null" not null,
    "item_position" integer constraint "t_checklist_item_item_position_not_null" not null,
    "domain" character varying(1000) constraint "t_checklist_item_domain_not_null" not null,
    "objective" character varying(1000) constraint "t_checklist_item_objective_not_null" not null,
    "control" text constraint "t_checklist_item_control_not_null" not null,
    "contact" character varying(255) constraint "t_checklist_item_contact_not_null" not null,
    "kpi" text constraint "t_checklist_item_kpi_not_null" not null,
    "content_digest" character varying(64) constraint "t_checklist_item_content_digest_not_null" not null,
    "sheet_row" integer constraint "t_checklist_item_sheet_row_not_null" not null,
    "evidence_kind" character varying(20) constraint "t_checklist_item_evidence_kind_not_null" not null,
    "evidence_validity_months" integer,
    "bound_rule" text
);
alter table "t_checklist_item" add constraint "t_checklist_item_pkey" PRIMARY KEY (id);
alter table "t_checklist_item" add constraint "uq_checklist_item_key" UNIQUE (version_id, item_key);

create table "t_checklist_measurement" (
    "id" bigint generated always as identity constraint "t_checklist_measurement_id_not_null" not null,
    "checklist_id" bigint constraint "t_checklist_measurement_checklist_id_not_null" not null,
    "item_id" bigint constraint "t_checklist_measurement_item_id_not_null" not null,
    "purpose" character varying(20) constraint "t_checklist_measurement_purpose_not_null" not null,
    "rule_kind" character varying(40) constraint "t_checklist_measurement_rule_kind_not_null" not null,
    "rule_digest" character varying(64) constraint "t_checklist_measurement_rule_digest_not_null" not null,
    "bound_rule" text constraint "t_checklist_measurement_bound_rule_not_null" not null,
    "outcome" character varying(10) constraint "t_checklist_measurement_outcome_not_null" not null,
    "reason" character varying(40),
    "as_of" timestamp with time zone,
    "computed_at" timestamp with time zone constraint "t_checklist_measurement_computed_at_not_null" not null,
    "computed_by" character varying(255) constraint "t_checklist_measurement_computed_by_not_null" not null,
    "answer_id" bigint,
    "answer_value" character varying(20),
    "reconciliation" character varying(30),
    "evidence_digest" character varying(64) constraint "t_checklist_measurement_evidence_digest_not_null" not null,
    "evidence" text constraint "t_checklist_measurement_evidence_not_null" not null
);
alter table "t_checklist_measurement" add constraint "t_checklist_measurement_pkey" PRIMARY KEY (id);

create table "t_checklist_template" (
    "id" bigint generated always as identity constraint "t_checklist_template_id_not_null" not null,
    "slug" character varying(64) constraint "t_checklist_template_slug_not_null" not null,
    "name" character varying(200) constraint "t_checklist_template_name_not_null" not null,
    "created_at" timestamp with time zone constraint "t_checklist_template_created_at_not_null" not null,
    "created_by" character varying(255) constraint "t_checklist_template_created_by_not_null" not null
);
alter table "t_checklist_template" add constraint "t_checklist_template_pkey" PRIMARY KEY (id);
alter table "t_checklist_template" add constraint "uq_checklist_template_slug" UNIQUE (slug);

create table "t_checklist_template_version" (
    "id" bigint generated always as identity constraint "t_checklist_template_version_id_not_null" not null,
    "template_id" bigint constraint "t_checklist_template_version_template_id_not_null" not null,
    "ordinal" integer constraint "t_checklist_template_version_ordinal_not_null" not null,
    "label" character varying(200),
    "status" character varying(20) constraint "t_checklist_template_version_status_not_null" not null,
    "revision" integer constraint "t_checklist_template_version_revision_not_null" not null,
    "source_sha256" character varying(64) constraint "t_checklist_template_version_source_sha256_not_null" not null,
    "source_size" bigint constraint "t_checklist_template_version_source_size_not_null" not null,
    "source_bytes" bytea constraint "t_checklist_template_version_source_bytes_not_null" not null,
    "layout" text,
    "offers_not_applicable" boolean default false constraint "t_checklist_template_version_offers_not_applicable_not_null" not null,
    "item_pairs" text,
    "previous_version_id" bigint,
    "derived_from_version_id" bigint,
    "draft_authors" text constraint "t_checklist_template_version_draft_authors_not_null" not null,
    "imported_at" timestamp with time zone constraint "t_checklist_template_version_imported_at_not_null" not null,
    "imported_by" character varying(255) constraint "t_checklist_template_version_imported_by_not_null" not null,
    "published_at" timestamp with time zone,
    "published_by" character varying(255),
    "retired_at" timestamp with time zone,
    "retired_by" character varying(255)
);
alter table "t_checklist_template_version" add constraint "t_checklist_template_version_pkey" PRIMARY KEY (id);
alter table "t_checklist_template_version" add constraint "uq_checklist_template_version_ordinal" UNIQUE (template_id, ordinal);

create table "t_compliance_snapshot" (
    "id" character(36) constraint "t_compliance_snapshot_id_not_null" not null,
    "period" character varying(7) constraint "t_compliance_snapshot_period_not_null" not null,
    "framework" character varying(32) constraint "t_compliance_snapshot_framework_not_null" not null,
    "score" integer constraint "t_compliance_snapshot_score_not_null" not null,
    "status" character varying(16) constraint "t_compliance_snapshot_status_not_null" not null,
    "targets" integer constraint "t_compliance_snapshot_targets_not_null" not null,
    "observed_targets" integer constraint "t_compliance_snapshot_observed_targets_not_null" not null,
    "fresh_targets" integer constraint "t_compliance_snapshot_fresh_targets_not_null" not null,
    "freshness_days" integer constraint "t_compliance_snapshot_freshness_days_not_null" not null,
    "eol_enabled" boolean default false constraint "t_compliance_snapshot_eol_enabled_not_null" not null,
    "code_analysis_reaches" boolean default false constraint "t_compliance_snapshot_code_analysis_reaches_not_null" not null,
    "controls_total" integer default 0 constraint "t_compliance_snapshot_controls_total_not_null" not null,
    "controls_declared" integer default 0 constraint "t_compliance_snapshot_controls_declared_not_null" not null,
    "soa_findings" integer default 0 constraint "t_compliance_snapshot_soa_findings_not_null" not null,
    "captured_at" timestamp with time zone constraint "t_compliance_snapshot_captured_at_not_null" not null
);
alter table "t_compliance_snapshot" add constraint "t_compliance_snapshot_pkey" PRIMARY KEY (id);

create table "t_component" (
    "id" bigint generated always as identity constraint "t_component_id_not_null" not null,
    "scan_id" bigint constraint "t_component_scan_id_not_null" not null,
    "name" character varying(255) constraint "t_component_name_not_null" not null,
    "version" character varying(255),
    "purl" character varying(500),
    "type" character varying(50),
    "is_direct" boolean,
    "repo_id" bigint,
    "container_id" bigint,
    "scan_created_at" timestamp with time zone,
    "origin" character varying(10),
    "build_sbom_id" bigint,
    "scanned_version" character varying(255),
    "scanned_purl" character varying(500),
    "declared_license" character varying(255),
    "purl_type" character varying(500) generated always as (SUBSTRING(purl FROM 1 FOR POSITION(('/'::text) IN (purl)))) stored
);
alter table "t_component" add constraint "t_component_pkey" PRIMARY KEY (id);

create table "t_container" (
    "id" bigint generated always as identity constraint "t_container_id_not_null" not null,
    "registry" character varying(255),
    "image_name" character varying(255) constraint "t_container_image_name_not_null" not null,
    "tag" character varying(255) constraint "t_container_tag_not_null" not null,
    "scan_interval_minutes" integer,
    "scan_cron" character varying(255),
    "required_agent_label" character varying(255),
    "last_scheduled_scan_at" timestamp with time zone,
    "tier" character varying(32) default 'TIER_2_BUSINESS_OPERATIONAL'::character varying constraint "t_container_tier_not_null" not null,
    "in_certified_scope" boolean default false constraint "t_container_in_certified_scope_not_null" not null,
    "project_id" bigint,
    "scan_manual_only" boolean default false constraint "t_container_scan_manual_only_not_null" not null
);
alter table "t_container" add constraint "t_container_pkey" PRIMARY KEY (id);

create table "t_control_declaration" (
    "id" character(36) constraint "t_control_declaration_id_not_null" not null,
    "framework" character varying(32) constraint "t_control_declaration_framework_not_null" not null,
    "control_id" character varying(64) constraint "t_control_declaration_control_id_not_null" not null,
    "applicability" character varying(16) constraint "t_control_declaration_applicability_not_null" not null,
    "justification" text,
    "implementation" character varying(32),
    "evidence_source" character varying(16) constraint "t_control_declaration_evidence_source_not_null" not null,
    "external_evidence" text,
    "control_owner" character varying(255),
    "decided_by" character varying(255),
    "decided_at" timestamp with time zone constraint "t_control_declaration_decided_at_not_null" not null,
    "reviewed_at" timestamp with time zone,
    "review_due_at" timestamp with time zone
);
alter table "t_control_declaration" add constraint "t_control_declaration_pkey" PRIMARY KEY (id);

create table "t_coverage_import" (
    "id" bigint generated always as identity constraint "t_coverage_import_id_not_null" not null,
    "source_id" bigint constraint "t_coverage_import_source_id_not_null" not null,
    "source_slug" character varying(40) constraint "t_coverage_import_source_slug_not_null" not null,
    "repo_id" bigint constraint "t_coverage_import_repo_id_not_null" not null,
    "format" character varying(20) constraint "t_coverage_import_format_not_null" not null,
    "tool_version" character varying(100),
    "lines_covered" bigint constraint "t_coverage_import_lines_covered_not_null" not null,
    "lines_total" bigint constraint "t_coverage_import_lines_total_not_null" not null,
    "branches_covered" bigint,
    "branches_total" bigint,
    "commit_sha" character varying(64),
    "branch_name" character varying(255),
    "document_sha256" character varying(64) constraint "t_coverage_import_document_sha256_not_null" not null,
    "imported_at" timestamp with time zone constraint "t_coverage_import_imported_at_not_null" not null,
    "imported_by" character varying(255) constraint "t_coverage_import_imported_by_not_null" not null,
    "api_key_id" character(36) constraint "t_coverage_import_api_key_id_not_null" not null,
    "packages_state" character varying(20)
);
alter table "t_coverage_import" add constraint "t_coverage_import_pkey" PRIMARY KEY (id);

create table "t_coverage_package" (
    "id" bigint generated always as identity constraint "t_coverage_package_id_not_null" not null,
    "import_id" bigint constraint "t_coverage_package_import_id_not_null" not null,
    "path" character varying(1000) constraint "t_coverage_package_path_not_null" not null,
    "lines_covered" bigint constraint "t_coverage_package_lines_covered_not_null" not null,
    "lines_total" bigint constraint "t_coverage_package_lines_total_not_null" not null,
    "branches_covered" bigint,
    "branches_total" bigint
);
alter table "t_coverage_package" add constraint "t_coverage_package_pkey" PRIMARY KEY (id);

create table "t_epss_score" (
    "generation" bigint constraint "t_epss_score_generation_not_null" not null,
    "cve_id" character varying(32) constraint "t_epss_score_cve_id_not_null" not null,
    "score" double precision constraint "t_epss_score_score_not_null" not null,
    "percentile" double precision constraint "t_epss_score_percentile_not_null" not null
);
alter table "t_epss_score" add constraint "t_epss_score_pkey" PRIMARY KEY (generation, cve_id);

create table "t_finding" (
    "id" bigint generated always as identity constraint "t_finding_id_not_null" not null,
    "scan_id" bigint constraint "t_finding_scan_id_not_null" not null,
    "type" character varying(50) constraint "t_finding_type_not_null" not null,
    "severity" character varying(50),
    "identifier" character varying(255),
    "package_name" character varying(255),
    "package_version" character varying(255),
    "purl" character varying(255),
    "file_path" character varying(500),
    "source" character varying(50) constraint "t_finding_source_not_null" not null,
    "epss_score" double precision,
    "is_kev" boolean constraint "t_finding_is_kev_not_null" not null,
    "created_at" timestamp with time zone constraint "t_finding_created_at_not_null" not null,
    "cvss_score" double precision,
    "cvss_vector" character varying(255),
    "fix_state" character varying(50),
    "fix_versions" character varying(255),
    "link" character varying(500),
    "issue_id" bigint,
    "is_direct_dependency" boolean,
    "line" integer,
    "description" text,
    "reachability" character varying(16) default 'UNKNOWN'::character varying constraint "t_finding_reachability_not_null" not null,
    "reachable_symbols" text,
    "owasp_category" character varying(3),
    "tool" character varying(200),
    "tool_name" character varying(100),
    "tool_version" character varying(100)
);
alter table "t_finding" add constraint "t_finding_pkey" PRIMARY KEY (id);

create table "t_forge_connection" (
    "id" character(36) constraint "t_forge_connection_id_not_null" not null,
    "name" character varying(255) constraint "t_forge_connection_name_not_null" not null,
    "kind" character varying(20) constraint "t_forge_connection_kind_not_null" not null,
    "edition" character varying(40) constraint "t_forge_connection_edition_not_null" not null,
    "base_url" character varying(512) constraint "t_forge_connection_base_url_not_null" not null,
    "owner" character varying(100),
    "internal_network" boolean constraint "t_forge_connection_internal_network_not_null" not null,
    "ca_pem" text,
    "token" character varying(2048) constraint "t_forge_connection_token_not_null" not null,
    "credential_kind" character varying(40) constraint "t_forge_connection_credential_kind_not_null" not null,
    "scopes" character varying(1000),
    "can_write" boolean,
    "token_expires_at" timestamp with time zone,
    "forge_version" character varying(64),
    "probed_at" timestamp with time zone constraint "t_forge_connection_probed_at_not_null" not null,
    "created_at" timestamp with time zone constraint "t_forge_connection_created_at_not_null" not null,
    "created_by" character varying(255) constraint "t_forge_connection_created_by_not_null" not null,
    "updated_at" timestamp with time zone constraint "t_forge_connection_updated_at_not_null" not null,
    "updated_by" character varying(255) constraint "t_forge_connection_updated_by_not_null" not null
);
alter table "t_forge_connection" add constraint "t_forge_connection_pkey" PRIMARY KEY (id);
alter table "t_forge_connection" add constraint "uq_forge_connection_name" UNIQUE (name);

create table "t_forge_discovery" (
    "id" bigint generated always as identity constraint "t_forge_discovery_id_not_null" not null,
    "connection_id" character(36) constraint "t_forge_discovery_connection_id_not_null" not null,
    "state" character varying(20) constraint "t_forge_discovery_state_not_null" not null,
    "reason" character varying(40),
    "detail" character varying(2000),
    "active_key" character varying(36),
    "requested_at" timestamp with time zone constraint "t_forge_discovery_requested_at_not_null" not null,
    "requested_by" character varying(255) constraint "t_forge_discovery_requested_by_not_null" not null,
    "claimed_by" character varying(100),
    "lease_expires_at" timestamp with time zone,
    "attempts" integer constraint "t_forge_discovery_attempts_not_null" not null,
    "started_at" timestamp with time zone,
    "finished_at" timestamp with time zone,
    "namespaces_seen" integer constraint "t_forge_discovery_namespaces_seen_not_null" not null,
    "repositories_seen" integer constraint "t_forge_discovery_repositories_seen_not_null" not null,
    "repositories_skipped" integer constraint "t_forge_discovery_repositories_skipped_not_null" not null,
    "requests_made" integer constraint "t_forge_discovery_requests_made_not_null" not null,
    "rate_limit_wait_seconds" bigint constraint "t_forge_discovery_rate_limit_wait_seconds_not_null" not null,
    "rate_limit_reset_at" timestamp with time zone,
    "new_count" integer,
    "changed_count" integer,
    "gone_count" integer,
    "unreadable_namespaces" text
);
alter table "t_forge_discovery" add constraint "t_forge_discovery_pkey" PRIMARY KEY (id);
alter table "t_forge_discovery" add constraint "uq_forge_discovery_active" UNIQUE (active_key);

create table "t_forge_import_link" (
    "id" bigint generated always as identity constraint "t_forge_import_link_id_not_null" not null,
    "repository_id" bigint constraint "t_forge_import_link_repository_id_not_null" not null,
    "connection_id" character(36) constraint "t_forge_import_link_connection_id_not_null" not null,
    "forge_id" character varying(64) constraint "t_forge_import_link_forge_id_not_null" not null,
    "discovery_id" bigint constraint "t_forge_import_link_discovery_id_not_null" not null,
    "imported_at" timestamp with time zone constraint "t_forge_import_link_imported_at_not_null" not null,
    "imported_by" character varying(255) constraint "t_forge_import_link_imported_by_not_null" not null
);
alter table "t_forge_import_link" add constraint "t_forge_import_link_pkey" PRIMARY KEY (id);
alter table "t_forge_import_link" add constraint "uq_forge_import_link_repository" UNIQUE (repository_id);

create table "t_forge_repository" (
    "id" bigint generated always as identity constraint "t_forge_repository_id_not_null" not null,
    "connection_id" character(36) constraint "t_forge_repository_connection_id_not_null" not null,
    "forge_id" character varying(64) constraint "t_forge_repository_forge_id_not_null" not null,
    "full_path" character varying(1000) constraint "t_forge_repository_full_path_not_null" not null,
    "namespace_path" character varying(1000) constraint "t_forge_repository_namespace_path_not_null" not null,
    "personal" boolean constraint "t_forge_repository_personal_not_null" not null,
    "name" character varying(255) constraint "t_forge_repository_name_not_null" not null,
    "default_branch" character varying(255),
    "archived" boolean,
    "fork" boolean,
    "visibility" character varying(20),
    "last_activity_at" timestamp with time zone,
    "language" character varying(100),
    "size_bytes" bigint,
    "http_url" character varying(1024),
    "ssh_url" character varying(1024),
    "web_url" character varying(1024),
    "first_seen_by" bigint constraint "t_forge_repository_first_seen_by_not_null" not null,
    "first_seen_at" timestamp with time zone constraint "t_forge_repository_first_seen_at_not_null" not null,
    "last_seen_by" bigint constraint "t_forge_repository_last_seen_by_not_null" not null,
    "last_seen_at" timestamp with time zone constraint "t_forge_repository_last_seen_at_not_null" not null,
    "changed_by" bigint,
    "change_summary" character varying(1500),
    "gone_by" bigint,
    "gone_at" timestamp with time zone,
    "tracked_branches" character varying(2600),
    "branches_asked" character varying(2600),
    "branches_read_activity_at" timestamp with time zone
);
alter table "t_forge_repository" add constraint "t_forge_repository_pkey" PRIMARY KEY (id);
alter table "t_forge_repository" add constraint "uq_forge_repository" UNIQUE (connection_id, forge_id);

create table "t_forge_review_reading" (
    "id" bigint generated always as identity constraint "t_forge_review_reading_id_not_null" not null,
    "repository_id" bigint constraint "t_forge_review_reading_repository_id_not_null" not null,
    "wanted_branch" character varying(255) constraint "t_forge_review_reading_wanted_branch_not_null" not null,
    "state" character varying(20) constraint "t_forge_review_reading_state_not_null" not null,
    "connection_id" character(36),
    "forge_id" character varying(64),
    "window_days" integer constraint "t_forge_review_reading_window_days_not_null" not null,
    "read_at" timestamp with time zone,
    "reason" character varying(1000),
    "evidence" text,
    "evidence_sha256" character varying(64),
    "claimed_until" timestamp with time zone
);
alter table "t_forge_review_reading" add constraint "t_forge_review_reading_pkey" PRIMARY KEY (id);
alter table "t_forge_review_reading" add constraint "uq_forge_review_reading" UNIQUE (repository_id, wanted_branch);

create table "t_gate_policy" (
    "id" bigint generated always as identity constraint "t_gate_policy_id_not_null" not null,
    "target_kind" character varying(20) constraint "t_gate_policy_target_kind_not_null" not null,
    "target_id" bigint constraint "t_gate_policy_target_id_not_null" not null,
    "version" integer constraint "t_gate_policy_version_not_null" not null,
    "is_active" boolean,
    "fail_on_severity" character varying(20),
    "fail_on_kev" boolean constraint "t_gate_policy_fail_on_kev_not_null" not null,
    "fixable_only" boolean constraint "t_gate_policy_fixable_only_not_null" not null,
    "include_triaged" boolean constraint "t_gate_policy_include_triaged_not_null" not null,
    "include_ai_review" boolean constraint "t_gate_policy_include_ai_review_not_null" not null,
    "note" text,
    "created_by" character varying(255),
    "created_at" timestamp with time zone constraint "t_gate_policy_created_at_not_null" not null,
    "fail_on_uncovered_languages" boolean default false constraint "t_gate_policy_fail_on_uncovered_languages_not_null" not null,
    "include_plugins" boolean default false constraint "t_gate_policy_include_plugins_not_null" not null
);
alter table "t_gate_policy" add constraint "t_gate_policy_pkey" PRIMARY KEY (id);

create table "t_gate_verdict" (
    "id" character(36) constraint "t_gate_verdict_id_not_null" not null,
    "repo_id" bigint,
    "container_id" bigint,
    "passed" boolean constraint "t_gate_verdict_passed_not_null" not null,
    "evaluated" integer constraint "t_gate_verdict_evaluated_not_null" not null,
    "violations" integer constraint "t_gate_verdict_violations_not_null" not null,
    "critical_count" bigint default 0 constraint "t_gate_verdict_critical_count_not_null" not null,
    "high_count" bigint default 0 constraint "t_gate_verdict_high_count_not_null" not null,
    "medium_count" bigint default 0 constraint "t_gate_verdict_medium_count_not_null" not null,
    "low_count" bigint default 0 constraint "t_gate_verdict_low_count_not_null" not null,
    "fail_on_severity" character varying(20),
    "policy_source" character varying(32) constraint "t_gate_verdict_policy_source_not_null" not null,
    "policy_version" bigint,
    "relaxations_ignored" boolean default false constraint "t_gate_verdict_relaxations_ignored_not_null" not null,
    "decided_at" timestamp with time zone constraint "t_gate_verdict_decided_at_not_null" not null,
    "decided_by" character varying(255),
    "ip_address" character varying(64)
);
alter table "t_gate_verdict" add constraint "t_gate_verdict_pkey" PRIMARY KEY (id);

create table "t_git_token" (
    "id" character(36) constraint "t_git_token_id_not_null" not null,
    "name" character varying(255) constraint "t_git_token_name_not_null" not null,
    "host" character varying(255) constraint "t_git_token_host_not_null" not null,
    "username" character varying(255),
    "token" text constraint "t_git_token_token_not_null" not null,
    "created_at" timestamp with time zone constraint "t_git_token_created_at_not_null" not null
);
alter table "t_git_token" add constraint "t_git_token_pkey" PRIMARY KEY (id);

create table "t_integration" (
    "integration_key" character varying(64) constraint "t_integration_integration_key_not_null" not null,
    "enabled" boolean constraint "t_integration_enabled_not_null" not null,
    "updated_at" timestamp with time zone,
    "updated_by" character varying(255)
);
alter table "t_integration" add constraint "t_integration_pkey" PRIMARY KEY (integration_key);

create table "t_issue" (
    "id" bigint generated always as identity constraint "t_issue_id_not_null" not null,
    "repo_id" bigint,
    "container_id" bigint,
    "fingerprint" character varying(64) constraint "t_issue_fingerprint_not_null" not null,
    "type" character varying(50) constraint "t_issue_type_not_null" not null,
    "identifier" character varying(255),
    "package_name" character varying(255),
    "package_version" character varying(255),
    "purl" character varying(255),
    "file_path" character varying(500),
    "source" character varying(50),
    "severity" character varying(50),
    "epss_score" double precision,
    "is_kev" boolean default false constraint "t_issue_is_kev_not_null" not null,
    "cvss_score" double precision,
    "cvss_vector" character varying(255),
    "fix_state" character varying(50),
    "fix_versions" character varying(255),
    "link" character varying(500),
    "description" text,
    "state" character varying(20) default 'open'::character varying constraint "t_issue_state_not_null" not null,
    "first_seen_at" timestamp with time zone constraint "t_issue_first_seen_at_not_null" not null,
    "last_seen_at" timestamp with time zone constraint "t_issue_last_seen_at_not_null" not null,
    "resolved_at" timestamp with time zone,
    "first_seen_scan_id" bigint,
    "last_seen_scan_id" bigint,
    "times_seen" integer default 1 constraint "t_issue_times_seen_not_null" not null,
    "triage_status" character varying(30) default 'under_review'::character varying constraint "t_issue_triage_status_not_null" not null,
    "triage_justification" character varying(64),
    "triage_comment" text,
    "triaged_by" character varying(255),
    "triaged_at" timestamp with time zone,
    "triage_expires_at" timestamp with time zone,
    "is_direct_dependency" boolean,
    "line" integer,
    "ticket_ref" character varying(64),
    "ticket_url" character varying(500),
    "reachability" character varying(16) default 'UNKNOWN'::character varying constraint "t_issue_reachability_not_null" not null,
    "reachable_symbols" text,
    "resolution_seconds" bigint,
    "owasp_category" character varying(3),
    "ticket_attached_by" character varying(255),
    "tool" character varying(200),
    "tool_name" character varying(100),
    "tool_version" character varying(100),
    "import_source" character varying(40),
    "sla_breach_signalled_at" timestamp with time zone,
    "triage_requested_status" character varying(30),
    "revision" bigint default 0 constraint "t_issue_revision_not_null" not null,
    "ticket_claimed_by" character varying(64),
    "ticket_claim_until" timestamp with time zone,
    "triage_rule_id" bigint
);
alter table "t_issue" add constraint "t_issue_pkey" PRIMARY KEY (id);

create sequence "t_issue_ticket_id_seq" as bigint;
create table "t_issue_ticket" (
    "id" bigint default nextval('t_issue_ticket_id_seq'::regclass) constraint "t_issue_ticket_id_not_null" not null,
    "issue_id" bigint constraint "t_issue_ticket_issue_id_not_null" not null,
    "provider" character varying(32) constraint "t_issue_ticket_provider_not_null" not null,
    "ticket_key" character varying(128) constraint "t_issue_ticket_ticket_key_not_null" not null,
    "ticket_url" character varying(512) constraint "t_issue_ticket_ticket_url_not_null" not null,
    "status" character varying(64) constraint "t_issue_ticket_status_not_null" not null,
    "created_at" timestamp with time zone constraint "t_issue_ticket_created_at_not_null" not null,
    "updated_at" timestamp with time zone constraint "t_issue_ticket_updated_at_not_null" not null
);
alter sequence "t_issue_ticket_id_seq" owned by "t_issue_ticket"."id";
alter table "t_issue_ticket" add constraint "t_issue_ticket_pkey" PRIMARY KEY (id);

create table "t_issue_triage_event" (
    "id" bigint generated always as identity constraint "t_issue_triage_event_id_not_null" not null,
    "issue_id" bigint constraint "t_issue_triage_event_issue_id_not_null" not null,
    "from_status" character varying(30) constraint "t_issue_triage_event_from_status_not_null" not null,
    "to_status" character varying(30) constraint "t_issue_triage_event_to_status_not_null" not null,
    "justification" character varying(64),
    "comment" text,
    "actor" character varying(255),
    "origin" character varying(20) constraint "t_issue_triage_event_origin_not_null" not null,
    "occurred_at" timestamp with time zone constraint "t_issue_triage_event_occurred_at_not_null" not null,
    "expires_at" timestamp with time zone,
    "scan_id" bigint,
    "previous_resolved_at" timestamp with time zone,
    "requested_status" character varying(30),
    "rule_id" bigint
);
alter table "t_issue_triage_event" add constraint "t_issue_triage_event_pkey" PRIMARY KEY (id);

create table "t_leader_lease" (
    "name" character varying(64) constraint "t_leader_lease_name_not_null" not null,
    "holder" character varying(64),
    "acquired_at" timestamp with time zone,
    "expires_at" timestamp with time zone,
    "updated_at" timestamp with time zone constraint "t_leader_lease_updated_at_not_null" not null
);
alter table "t_leader_lease" add constraint "t_leader_lease_pkey" PRIMARY KEY (name);

create table "t_license_policy" (
    "id" bigint constraint "t_license_policy_id_not_null" not null,
    "disallowed_categories" character varying(255) default 'STRONG_COPYLEFT,FORBIDDEN'::character varying constraint "t_license_policy_disallowed_categories_not_null" not null,
    "allowed_licenses" text,
    "disallowed_licenses" text,
    "updated_at" timestamp with time zone constraint "t_license_policy_updated_at_not_null" not null
);
alter table "t_license_policy" add constraint "t_license_policy_pkey" PRIMARY KEY (id);

create table "t_login_attempt" (
    "id" character(36) constraint "t_login_attempt_id_not_null" not null,
    "counter_key" character varying(255) constraint "t_login_attempt_counter_key_not_null" not null,
    "occurred_at" timestamp with time zone constraint "t_login_attempt_occurred_at_not_null" not null
);
alter table "t_login_attempt" add constraint "t_login_attempt_pkey" PRIMARY KEY (id);

create table "t_mfa_challenge" (
    "token_hash" character varying(64) constraint "t_mfa_challenge_token_hash_not_null" not null,
    "user_id" bigint constraint "t_mfa_challenge_user_id_not_null" not null,
    "expires_at" timestamp with time zone constraint "t_mfa_challenge_expires_at_not_null" not null,
    "attempts" integer default 0 constraint "t_mfa_challenge_attempts_not_null" not null,
    "user_agent" character varying(255),
    "ip_address" character varying(64)
);
alter table "t_mfa_challenge" add constraint "t_mfa_challenge_pkey" PRIMARY KEY (token_hash);

create table "t_one_shot_job" (
    "name" character varying(64) constraint "t_one_shot_job_name_not_null" not null,
    "ran_at" timestamp with time zone constraint "t_one_shot_job_ran_at_not_null" not null
);
alter table "t_one_shot_job" add constraint "t_one_shot_job_pkey" PRIMARY KEY (name);

create table "t_outbox_message" (
    "id" character(36) constraint "t_outbox_message_id_not_null" not null,
    "message_type" character varying(50) constraint "t_outbox_message_message_type_not_null" not null,
    "payload" text constraint "t_outbox_message_payload_not_null" not null,
    "status" character varying(20) constraint "t_outbox_message_status_not_null" not null,
    "attempts" integer constraint "t_outbox_message_attempts_not_null" not null,
    "next_attempt_at" timestamp with time zone,
    "last_error" text,
    "created_at" timestamp with time zone constraint "t_outbox_message_created_at_not_null" not null,
    "sent_at" timestamp with time zone,
    "team_id" bigint
);
alter table "t_outbox_message" add constraint "t_outbox_message_pkey" PRIMARY KEY (id);

create table "t_owasp_weekly_coverage" (
    "id" bigint generated always as identity constraint "t_owasp_weekly_coverage_id_not_null" not null,
    "week_start" timestamp with time zone constraint "t_owasp_weekly_coverage_week_start_not_null" not null,
    "target_kind" character varying(16) constraint "t_owasp_weekly_coverage_target_kind_not_null" not null,
    "target_id" bigint constraint "t_owasp_weekly_coverage_target_id_not_null" not null,
    "category" character varying(3) constraint "t_owasp_weekly_coverage_category_not_null" not null,
    "state" character varying(16) constraint "t_owasp_weekly_coverage_state_not_null" not null,
    "open_count" bigint constraint "t_owasp_weekly_coverage_open_count_not_null" not null,
    "settled_count" bigint constraint "t_owasp_weekly_coverage_settled_count_not_null" not null,
    "captured_at" timestamp with time zone constraint "t_owasp_weekly_coverage_captured_at_not_null" not null
);
alter table "t_owasp_weekly_coverage" add constraint "t_owasp_weekly_coverage_pkey" PRIMARY KEY (id);
alter table "t_owasp_weekly_coverage" add constraint "uq_owasp_weekly_coverage" UNIQUE (week_start, target_kind, target_id, category);

create table "t_plugin" (
    "id" character varying(40) constraint "t_plugin_id_not_null" not null,
    "name" character varying(100) constraint "t_plugin_name_not_null" not null,
    "manifest_digest" character varying(64) constraint "t_plugin_manifest_digest_not_null" not null,
    "enabled" boolean constraint "t_plugin_enabled_not_null" not null,
    "created_at" timestamp with time zone constraint "t_plugin_created_at_not_null" not null,
    "created_by" character varying(255) constraint "t_plugin_created_by_not_null" not null,
    "updated_at" timestamp with time zone constraint "t_plugin_updated_at_not_null" not null,
    "updated_by" character varying(255) constraint "t_plugin_updated_by_not_null" not null,
    "unsigned_waiver" character varying(500),
    "unsigned_waived_by" character varying(255),
    "unsigned_waived_at" timestamp with time zone
);
alter table "t_plugin" add constraint "t_plugin_pkey" PRIMARY KEY (id);

create table "t_plugin_activation" (
    "id" bigint generated always as identity constraint "t_plugin_activation_id_not_null" not null,
    "plugin_id" character varying(40) constraint "t_plugin_activation_plugin_id_not_null" not null,
    "project_id" bigint constraint "t_plugin_activation_project_id_not_null" not null,
    "activated_at" timestamp with time zone constraint "t_plugin_activation_activated_at_not_null" not null,
    "activated_by" character varying(255) constraint "t_plugin_activation_activated_by_not_null" not null
);
alter table "t_plugin_activation" add constraint "t_plugin_activation_pkey" PRIMARY KEY (id);
alter table "t_plugin_activation" add constraint "uq_plugin_activation" UNIQUE (plugin_id, project_id);

create table "t_plugin_manifest" (
    "digest" character varying(64) constraint "t_plugin_manifest_digest_not_null1" not null,
    "plugin_id" character varying(40) constraint "t_plugin_manifest_plugin_id_not_null" not null,
    "manifest" text constraint "t_plugin_manifest_manifest_not_null" not null,
    "created_at" timestamp with time zone constraint "t_plugin_manifest_created_at_not_null" not null
);
alter table "t_plugin_manifest" add constraint "t_plugin_manifest_pkey" PRIMARY KEY (digest);

create table "t_processed_message" (
    "id" bigint generated always as identity constraint "t_processed_message_id_not_null" not null,
    "message_id" character varying(64) constraint "t_processed_message_message_id_not_null" not null,
    "message_type" character varying(50) constraint "t_processed_message_message_type_not_null" not null,
    "agent_id" character(36),
    "processed_at" timestamp with time zone constraint "t_processed_message_processed_at_not_null" not null
);
alter table "t_processed_message" add constraint "t_processed_message_pkey" PRIMARY KEY (id);

create table "t_project" (
    "id" bigint generated always as identity constraint "t_project_id_not_null" not null,
    "solution_id" bigint constraint "t_project_solution_id_not_null" not null,
    "name" character varying(100) constraint "t_project_name_not_null" not null,
    "description" character varying(255),
    "created_at" timestamp with time zone constraint "t_project_created_at_not_null" not null
);
alter table "t_project" add constraint "t_project_pkey" PRIMARY KEY (id);
alter table "t_project" add constraint "uq_project_solution_name" UNIQUE (solution_id, name);

create table "t_rate_window" (
    "window_key" character varying(120) constraint "t_rate_window_window_key_not_null" not null,
    "hits" integer constraint "t_rate_window_hits_not_null" not null,
    "expires_at" timestamp with time zone constraint "t_rate_window_expires_at_not_null" not null
);
alter table "t_rate_window" add constraint "t_rate_window_pkey" PRIMARY KEY (window_key);

create table "t_report_document" (
    "run_id" bigint constraint "t_report_document_run_id_not_null" not null,
    "content" bytea constraint "t_report_document_content_not_null" not null,
    "sha256" character varying(64) constraint "t_report_document_sha256_not_null" not null,
    "size_bytes" bigint constraint "t_report_document_size_bytes_not_null" not null,
    "created_at" timestamp with time zone constraint "t_report_document_created_at_not_null" not null
);
alter table "t_report_document" add constraint "t_report_document_pkey" PRIMARY KEY (run_id);

create table "t_report_export" (
    "run_id" bigint constraint "t_report_export_run_id_not_null" not null,
    "content" bytea constraint "t_report_export_content_not_null" not null,
    "sha256" character varying(64) constraint "t_report_export_sha256_not_null" not null,
    "size_bytes" bigint constraint "t_report_export_size_bytes_not_null" not null,
    "created_at" timestamp with time zone constraint "t_report_export_created_at_not_null" not null
);
alter table "t_report_export" add constraint "t_report_export_pkey" PRIMARY KEY (run_id);

create table "t_report_plugin" (
    "id" character varying(40) constraint "t_report_plugin_id_not_null" not null,
    "name" character varying(100) constraint "t_report_plugin_name_not_null" not null,
    "approved_digest" character varying(64),
    "pending_digest" character varying(64),
    "enabled" boolean constraint "t_report_plugin_enabled_not_null" not null,
    "revision" bigint constraint "t_report_plugin_revision_not_null" not null,
    "created_at" timestamp with time zone constraint "t_report_plugin_created_at_not_null" not null,
    "created_by" character varying(255) constraint "t_report_plugin_created_by_not_null" not null,
    "updated_at" timestamp with time zone constraint "t_report_plugin_updated_at_not_null" not null,
    "updated_by" character varying(255) constraint "t_report_plugin_updated_by_not_null" not null
);
alter table "t_report_plugin" add constraint "t_report_plugin_pkey" PRIMARY KEY (id);

create table "t_report_plugin_activation" (
    "id" bigint generated always as identity constraint "t_report_plugin_activation_id_not_null" not null,
    "plugin_id" character varying(40) constraint "t_report_plugin_activation_plugin_id_not_null" not null,
    "project_id" bigint constraint "t_report_plugin_activation_project_id_not_null" not null,
    "activated_at" timestamp with time zone constraint "t_report_plugin_activation_activated_at_not_null" not null,
    "activated_by" character varying(255) constraint "t_report_plugin_activation_activated_by_not_null" not null
);
alter table "t_report_plugin_activation" add constraint "t_report_plugin_activation_pkey" PRIMARY KEY (id);
alter table "t_report_plugin_activation" add constraint "uq_report_plugin_activation" UNIQUE (plugin_id, project_id);

create table "t_report_plugin_manifest" (
    "digest" character varying(64) constraint "t_report_plugin_manifest_digest_not_null" not null,
    "plugin_id" character varying(40) constraint "t_report_plugin_manifest_plugin_id_not_null" not null,
    "manifest" text constraint "t_report_plugin_manifest_manifest_not_null" not null,
    "status" character varying(20) constraint "t_report_plugin_manifest_status_not_null" not null,
    "registered_at" timestamp with time zone constraint "t_report_plugin_manifest_registered_at_not_null" not null,
    "registered_by" character varying(255) constraint "t_report_plugin_manifest_registered_by_not_null" not null,
    "registered_by_id" bigint constraint "t_report_plugin_manifest_registered_by_id_not_null" not null,
    "approved_at" timestamp with time zone,
    "approved_by" character varying(255),
    "approved_by_id" bigint,
    "approval_four_eyes" boolean,
    "withdrawn_at" timestamp with time zone,
    "withdrawn_by" character varying(255),
    "withdrawal_justification" character varying(500)
);
alter table "t_report_plugin_manifest" add constraint "t_report_plugin_manifest_pkey" PRIMARY KEY (digest);

create table "t_report_run" (
    "id" bigint generated always as identity constraint "t_report_run_id_not_null" not null,
    "project_id" bigint constraint "t_report_run_project_id_not_null" not null,
    "project_name" character varying(255),
    "plugin_id" character varying(40) constraint "t_report_run_plugin_id_not_null" not null,
    "state" character varying(20) constraint "t_report_run_state_not_null" not null,
    "reason" character varying(40),
    "detail" character varying(2000),
    "active_key" character varying(80),
    "requested_at" timestamp with time zone constraint "t_report_run_requested_at_not_null" not null,
    "requested_by" character varying(255) constraint "t_report_run_requested_by_not_null" not null,
    "requested_by_id" bigint constraint "t_report_run_requested_by_id_not_null" not null,
    "requester_locale" character varying(35),
    "claimed_by" character varying(100),
    "lease_expires_at" timestamp with time zone,
    "started_at" timestamp with time zone,
    "exported_at" timestamp with time zone,
    "finished_at" timestamp with time zone,
    "manifest_digest" character varying(64),
    "image_digest" character varying(71),
    "signer_identity" character varying(500),
    "signer_issuer" character varying(500),
    "signer_key_sha256" character varying(64),
    "export_schema_version" character varying(10),
    "export_sha256" character varying(64),
    "export_size" bigint,
    "exit_code" integer,
    "output_size" bigint,
    "output_sha256" character varying(64),
    "product_version" character varying(100),
    "output_media_type" character varying(120),
    "signing_key_id" character varying(64),
    "package_sha256" character varying(64),
    "export_targets" text
);
alter table "t_report_run" add constraint "t_report_run_pkey" PRIMARY KEY (id);
alter table "t_report_run" add constraint "uq_report_run_active" UNIQUE (active_key);

create table "t_repository" (
    "id" bigint generated always as identity constraint "t_repository_id_not_null" not null,
    "url" character varying(255) constraint "t_repository_url_not_null" not null,
    "branch" character varying(255) constraint "t_repository_branch_not_null" not null,
    "sub_path" character varying(255),
    "name" character varying(255),
    "scan_interval_minutes" integer,
    "scan_cron" character varying(255),
    "required_agent_label" character varying(255),
    "last_scheduled_scan_at" timestamp with time zone,
    "ssh_key_id" character(36),
    "tier" character varying(32) default 'TIER_2_BUSINESS_OPERATIONAL'::character varying constraint "t_repository_tier_not_null" not null,
    "badge_token" character varying(64),
    "in_certified_scope" boolean default false constraint "t_repository_in_certified_scope_not_null" not null,
    "https_token_id" character(36),
    "project_id" bigint,
    "scan_manual_only" boolean default false constraint "t_repository_scan_manual_only_not_null" not null,
    "url_identity" character varying(255),
    "identity_guard" character varying(64)
);
alter table "t_repository" add constraint "t_repository_pkey" PRIMARY KEY (id);

create table "t_sarif_import" (
    "id" bigint generated always as identity constraint "t_sarif_import_id_not_null" not null,
    "source_id" bigint constraint "t_sarif_import_source_id_not_null" not null,
    "source_slug" character varying(40) constraint "t_sarif_import_source_slug_not_null" not null,
    "repo_id" bigint constraint "t_sarif_import_repo_id_not_null" not null,
    "tools" character varying(1000) constraint "t_sarif_import_tools_not_null" not null,
    "document_sha256" character varying(64) constraint "t_sarif_import_document_sha256_not_null" not null,
    "results_count" integer constraint "t_sarif_import_results_count_not_null" not null,
    "created_count" integer constraint "t_sarif_import_created_count_not_null" not null,
    "resolved_count" integer constraint "t_sarif_import_resolved_count_not_null" not null,
    "reopened_count" integer constraint "t_sarif_import_reopened_count_not_null" not null,
    "imported_at" timestamp with time zone constraint "t_sarif_import_imported_at_not_null" not null,
    "imported_by" character varying(255) constraint "t_sarif_import_imported_by_not_null" not null,
    "api_key_id" character(36) constraint "t_sarif_import_api_key_id_not_null" not null,
    "tool_keys" text
);
alter table "t_sarif_import" add constraint "t_sarif_import_pkey" PRIMARY KEY (id);

create table "t_sarif_source" (
    "id" bigint generated always as identity constraint "t_sarif_source_id_not_null" not null,
    "slug" character varying(40) constraint "t_sarif_source_slug_not_null" not null,
    "name" character varying(100) constraint "t_sarif_source_name_not_null" not null,
    "api_key_id" character(36) constraint "t_sarif_source_api_key_id_not_null" not null,
    "project_id" bigint,
    "repository_id" bigint,
    "tools" character varying(1000) constraint "t_sarif_source_tools_not_null" not null,
    "enabled" boolean constraint "t_sarif_source_enabled_not_null" not null,
    "created_at" timestamp with time zone constraint "t_sarif_source_created_at_not_null" not null,
    "created_by" character varying(255) constraint "t_sarif_source_created_by_not_null" not null,
    "kinds" character varying(100) default 'sarif'::character varying constraint "t_sarif_source_kinds_not_null" not null
);
alter table "t_sarif_source" add constraint "t_sarif_source_pkey" PRIMARY KEY (id);
alter table "t_sarif_source" add constraint "uq_sarif_source_key" UNIQUE (api_key_id);
alter table "t_sarif_source" add constraint "uq_sarif_source_slug" UNIQUE (slug);

create table "t_scan" (
    "id" bigint generated always as identity constraint "t_scan_id_not_null" not null,
    "branch" character varying(255) constraint "t_scan_branch_not_null" not null,
    "sub_path" character varying(255),
    "status" character varying(255) constraint "t_scan_status_not_null" not null,
    "sbom" text,
    "cves" text,
    "summary" text,
    "duration_ms" bigint,
    "findings_count" integer default 0 constraint "t_scan_findings_count_not_null" not null,
    "new_issues_count" integer default 0 constraint "t_scan_new_issues_count_not_null" not null,
    "resolved_issues_count" integer default 0 constraint "t_scan_resolved_issues_count_not_null" not null,
    "error" text,
    "created_at" timestamp with time zone constraint "t_scan_created_at_not_null" not null,
    "version" character varying(255),
    "project_type" character varying(255),
    "repo_id" bigint,
    "container_id" bigint,
    "required_agent_label" character varying(255),
    "claimed_by" character varying(64),
    "claimed_at" timestamp with time zone,
    "lease_expires_at" timestamp with time zone,
    "attempts" integer default 0 constraint "t_scan_attempts_not_null" not null,
    "plugin_steps" text,
    "not_before" timestamp with time zone,
    "examined_types" character varying(255),
    "detected_languages" character varying(512),
    "sast_languages" character varying(512),
    "has_sbom" boolean generated always as ((sbom IS NOT NULL)) stored,
    "scanned_commit" character varying(64),
    "scanned_image_digest" character varying(128),
    "evidence_reported" boolean default false constraint "t_scan_evidence_reported_not_null" not null
);
alter table "t_scan" add constraint "t_scan_pkey" PRIMARY KEY (id);

create table "t_scan_evidence" (
    "id" bigint generated always as identity constraint "t_scan_evidence_id_not_null" not null,
    "scan_id" bigint constraint "t_scan_evidence_scan_id_not_null" not null,
    "tool" character varying(32) constraint "t_scan_evidence_tool_not_null" not null,
    "image_ref" character varying(512) constraint "t_scan_evidence_image_ref_not_null" not null,
    "image_digest" character varying(128),
    "tool_version" character varying(128),
    "started_at" timestamp with time zone constraint "t_scan_evidence_started_at_not_null" not null,
    "ended_at" timestamp with time zone constraint "t_scan_evidence_ended_at_not_null" not null,
    "exit_code" integer,
    "details" text,
    "raw" bytea,
    "raw_sha256" character varying(64),
    "raw_bytes" bigint,
    "raw_absent_reason" character varying(512)
);
alter table "t_scan_evidence" add constraint "t_scan_evidence_pkey" PRIMARY KEY (id);

create table "t_semgrep_rule_set" (
    "id" bigint generated always as identity constraint "t_semgrep_rule_set_id_not_null" not null,
    "name" character varying(255) constraint "t_semgrep_rule_set_name_not_null" not null,
    "files" text constraint "t_semgrep_rule_set_files_not_null" not null,
    "content_hash" character varying(64) constraint "t_semgrep_rule_set_content_hash_not_null" not null,
    "rule_count" integer constraint "t_semgrep_rule_set_rule_count_not_null" not null,
    "file_count" integer constraint "t_semgrep_rule_set_file_count_not_null" not null,
    "size_bytes" bigint constraint "t_semgrep_rule_set_size_bytes_not_null" not null,
    "is_active" boolean,
    "uploaded_by" character varying(255),
    "uploaded_at" timestamp with time zone constraint "t_semgrep_rule_set_uploaded_at_not_null" not null,
    "activation_note" text
);
alter table "t_semgrep_rule_set" add constraint "t_semgrep_rule_set_pkey" PRIMARY KEY (id);

create table "t_session" (
    "token_hash" character varying(64) constraint "t_session_token_hash_not_null" not null,
    "user_id" bigint constraint "t_session_user_id_not_null" not null,
    "created_at" timestamp with time zone constraint "t_session_created_at_not_null" not null,
    "last_seen_at" timestamp with time zone constraint "t_session_last_seen_at_not_null" not null,
    "expires_at" timestamp with time zone constraint "t_session_expires_at_not_null" not null,
    "user_agent" character varying(255),
    "ip_address" character varying(64)
);
alter table "t_session" add constraint "t_session_pkey" PRIMARY KEY (token_hash);

create table "t_setting" (
    "key" character varying(255) constraint "t_setting_key_not_null" not null,
    "value" text
);
alter table "t_setting" add constraint "t_setting_pkey" PRIMARY KEY (key);

create table "t_siem_config" (
    "id" bigint constraint "t_siem_config_id_not_null" not null,
    "enabled" boolean default false constraint "t_siem_config_enabled_not_null" not null,
    "protocol" character varying(16) default 'WEBHOOK'::character varying constraint "t_siem_config_protocol_not_null" not null,
    "endpoint" character varying(1024),
    "auth_header" character varying(2048),
    "min_severity" character varying(32) default 'HIGH'::character varying constraint "t_siem_config_min_severity_not_null" not null,
    "created_at" timestamp without time zone default CURRENT_TIMESTAMP constraint "t_siem_config_created_at_not_null" not null,
    "updated_at" timestamp without time zone default CURRENT_TIMESTAMP constraint "t_siem_config_updated_at_not_null" not null,
    "tls_ca_pem" text
);
alter table "t_siem_config" add constraint "t_siem_config_pkey" PRIMARY KEY (id);

create table "t_sign_in_client" (
    "client_key" character varying(64) constraint "t_sign_in_client_client_key_not_null" not null,
    "account_id" bigint constraint "t_sign_in_client_account_id_not_null" not null,
    "last_signed_in_at" timestamp with time zone constraint "t_sign_in_client_last_signed_in_at_not_null" not null
);
alter table "t_sign_in_client" add constraint "t_sign_in_client_pkey" PRIMARY KEY (client_key);

create table "t_solution" (
    "id" bigint generated always as identity constraint "t_solution_id_not_null" not null,
    "name" character varying(100) constraint "t_solution_name_not_null" not null,
    "description" character varying(255),
    "created_at" timestamp with time zone constraint "t_solution_created_at_not_null" not null
);
alter table "t_solution" add constraint "t_solution_pkey" PRIMARY KEY (id);
alter table "t_solution" add constraint "uq_solution_name" UNIQUE (name);

create table "t_ssh_key" (
    "id" character(36) constraint "t_ssh_key_id_not_null" not null,
    "name" character varying(255) constraint "t_ssh_key_name_not_null" not null,
    "private_key" text constraint "t_ssh_key_private_key_not_null" not null,
    "public_key" text,
    "created_at" timestamp with time zone constraint "t_ssh_key_created_at_not_null" not null
);
alter table "t_ssh_key" add constraint "t_ssh_key_pkey" PRIMARY KEY (id);

create table "t_team" (
    "id" bigint generated always as identity constraint "t_team_id_not_null" not null,
    "name" character varying(100) constraint "t_team_name_not_null" not null,
    "description" character varying(255),
    "created_at" timestamp with time zone constraint "t_team_created_at_not_null" not null
);
alter table "t_team" add constraint "t_team_pkey" PRIMARY KEY (id);
alter table "t_team" add constraint "t_team_name_key" UNIQUE (name);

create table "t_team_member" (
    "team_id" bigint constraint "t_team_member_team_id_not_null" not null,
    "user_id" bigint constraint "t_team_member_user_id_not_null" not null,
    "origin" character varying(16) default 'manual'::character varying constraint "t_team_member_origin_not_null" not null
);
alter table "t_team_member" add constraint "t_team_member_pkey" PRIMARY KEY (team_id, user_id);

create table "t_team_target" (
    "team_id" bigint constraint "t_team_target_team_id_not_null" not null,
    "target_kind" character varying(20) constraint "t_team_target_target_kind_not_null" not null,
    "target_id" bigint constraint "t_team_target_target_id_not_null" not null
);
alter table "t_team_target" add constraint "t_team_target_pkey" PRIMARY KEY (team_id, target_kind, target_id);

create table "t_team_webhook" (
    "team_id" bigint constraint "t_team_webhook_team_id_not_null" not null,
    "url" character varying(500) constraint "t_team_webhook_url_not_null" not null
);
alter table "t_team_webhook" add constraint "t_team_webhook_pkey" PRIMARY KEY (team_id);

create table "t_test_report_import" (
    "id" bigint generated always as identity constraint "t_test_report_import_id_not_null" not null,
    "source_id" bigint constraint "t_test_report_import_source_id_not_null" not null,
    "source_slug" character varying(40) constraint "t_test_report_import_source_slug_not_null" not null,
    "repo_id" bigint constraint "t_test_report_import_repo_id_not_null" not null,
    "format" character varying(20) constraint "t_test_report_import_format_not_null" not null,
    "documents_count" integer constraint "t_test_report_import_documents_count_not_null" not null,
    "suites_count" integer constraint "t_test_report_import_suites_count_not_null" not null,
    "tests_count" integer constraint "t_test_report_import_tests_count_not_null" not null,
    "failures_count" integer constraint "t_test_report_import_failures_count_not_null" not null,
    "errors_count" integer constraint "t_test_report_import_errors_count_not_null" not null,
    "skipped_count" integer constraint "t_test_report_import_skipped_count_not_null" not null,
    "commit_sha" character varying(64),
    "branch_name" character varying(255),
    "document_sha256" character varying(64) constraint "t_test_report_import_document_sha256_not_null" not null,
    "imported_at" timestamp with time zone constraint "t_test_report_import_imported_at_not_null" not null,
    "imported_by" character varying(255) constraint "t_test_report_import_imported_by_not_null" not null,
    "api_key_id" character(36) constraint "t_test_report_import_api_key_id_not_null" not null
);
alter table "t_test_report_import" add constraint "t_test_report_import_pkey" PRIMARY KEY (id);

create table "t_test_suite_result" (
    "id" bigint generated always as identity constraint "t_test_suite_result_id_not_null" not null,
    "import_id" bigint constraint "t_test_suite_result_import_id_not_null" not null,
    "name" character varying(500) constraint "t_test_suite_result_name_not_null" not null,
    "tests_count" integer constraint "t_test_suite_result_tests_count_not_null" not null,
    "failures_count" integer constraint "t_test_suite_result_failures_count_not_null" not null,
    "errors_count" integer constraint "t_test_suite_result_errors_count_not_null" not null,
    "skipped_count" integer constraint "t_test_suite_result_skipped_count_not_null" not null
);
alter table "t_test_suite_result" add constraint "t_test_suite_result_pkey" PRIMARY KEY (id);

create table "t_threat_intel_feed" (
    "cve_id" character varying(64) constraint "t_threat_intel_feed_cve_id_not_null" not null,
    "is_kev" boolean default false constraint "t_threat_intel_feed_is_kev_not_null" not null,
    "date_added" timestamp with time zone,
    "updated_at" timestamp with time zone constraint "t_threat_intel_feed_updated_at_not_null" not null
);
alter table "t_threat_intel_feed" add constraint "t_threat_intel_feed_pkey" PRIMARY KEY (cve_id);

create table "t_threat_intel_sync" (
    "id" bigint constraint "t_threat_intel_sync_id_not_null" not null,
    "last_synced_at" timestamp with time zone,
    "cve_count" bigint default 0 constraint "t_threat_intel_sync_cve_count_not_null" not null,
    "kev_count" bigint default 0 constraint "t_threat_intel_sync_kev_count_not_null" not null,
    "status" character varying(32) default 'SYNCED'::character varying constraint "t_threat_intel_sync_status_not_null" not null,
    "kev_catalog_version" character varying(32),
    "kev_released_at" timestamp with time zone,
    "last_attempt_at" timestamp with time zone,
    "last_error" character varying(500),
    "epss_status" character varying(32) default 'NEVER_SYNCED'::character varying constraint "t_threat_intel_sync_epss_status_not_null" not null,
    "epss_synced_at" timestamp with time zone,
    "epss_model_version" character varying(32),
    "epss_score_date" timestamp with time zone,
    "epss_count" bigint default 0 constraint "t_threat_intel_sync_epss_count_not_null" not null,
    "epss_generation" bigint,
    "epss_attempt_at" timestamp with time zone,
    "epss_lease_until" timestamp with time zone,
    "epss_claim" bigint,
    "epss_error" character varying(500),
    "epss_previous_generation" bigint
);
alter table "t_threat_intel_sync" add constraint "t_threat_intel_sync_pkey" PRIMARY KEY (id);

create table "t_triage_rule" (
    "id" bigint generated always as identity constraint "t_triage_rule_id_not_null" not null,
    "state" character varying(20) constraint "t_triage_rule_state_not_null" not null,
    "finding_type" character varying(50) constraint "t_triage_rule_finding_type_not_null" not null,
    "identifier" character varying(255),
    "path_glob" character varying(500) constraint "t_triage_rule_path_glob_not_null" not null,
    "tool" character varying(200),
    "repository_id" bigint,
    "project_id" bigint,
    "status" character varying(30) constraint "t_triage_rule_status_not_null" not null,
    "justification" character varying(64),
    "comment" text constraint "t_triage_rule_comment_not_null" not null,
    "expires_at" timestamp with time zone constraint "t_triage_rule_expires_at_not_null" not null,
    "proposed_by" character varying(255) constraint "t_triage_rule_proposed_by_not_null" not null,
    "proposed_by_id" bigint,
    "proposed_at" timestamp with time zone constraint "t_triage_rule_proposed_at_not_null" not null,
    "approved_by" character varying(255),
    "approved_at" timestamp with time zone,
    "ended_by" character varying(255),
    "ended_at" timestamp with time zone,
    "ended_reason" text,
    "revision" bigint default 0 constraint "t_triage_rule_revision_not_null" not null
);
alter table "t_triage_rule" add constraint "t_triage_rule_pkey" PRIMARY KEY (id);
alter table "t_triage_rule" add constraint "ck_triage_rule_one_scope" CHECK ((((repository_id IS NOT NULL) AND (project_id IS NULL)) OR ((repository_id IS NULL) AND (project_id IS NOT NULL))));

create table "t_user" (
    "id" bigint generated always as identity constraint "t_user_id_not_null" not null,
    "username" character varying(255) constraint "t_user_username_not_null" not null,
    "email" character varying(255),
    "password" character varying(255),
    "display_name" character varying(255),
    "avatar_url" character varying(255),
    "role" character varying(255) constraint "t_user_role_not_null" not null,
    "is_active" boolean constraint "t_user_is_active_not_null" not null,
    "github_id" character varying(255),
    "keycloak_id" character varying(255),
    "created_at" timestamp with time zone constraint "t_user_created_at_not_null" not null,
    "updated_at" timestamp with time zone constraint "t_user_updated_at_not_null" not null,
    "must_change_password" boolean constraint "t_user_must_change_password_not_null" not null,
    "mfa_enabled" boolean default false constraint "t_user_mfa_enabled_not_null" not null,
    "totp_secret" text,
    "mfa_backup_codes" text,
    "totp_last_step" bigint,
    "scim_lowered_from" character varying(32),
    "scim_managed" boolean default false constraint "t_user_scim_managed_not_null" not null
);
alter table "t_user" add constraint "t_user_pkey" PRIMARY KEY (id);
alter table "t_user" add constraint "t_user_email_key" UNIQUE (email);
alter table "t_user" add constraint "t_user_github_id_key" UNIQUE (github_id);
alter table "t_user" add constraint "t_user_keycloak_id_key" UNIQUE (keycloak_id);
alter table "t_user" add constraint "t_user_username_key" UNIQUE (username);

create table "t_user_target" (
    "user_id" bigint constraint "t_user_target_user_id_not_null" not null,
    "target_kind" character varying(20) constraint "t_user_target_target_kind_not_null" not null,
    "target_id" bigint constraint "t_user_target_target_id_not_null" not null
);
alter table "t_user_target" add constraint "t_user_target_pkey" PRIMARY KEY (user_id, target_kind, target_id);

create table "t_webhook_delivery" (
    "body_hash" character varying(64) constraint "t_webhook_delivery_body_hash_not_null" not null,
    "provider" character varying(16) constraint "t_webhook_delivery_provider_not_null" not null,
    "received_at" timestamp with time zone constraint "t_webhook_delivery_received_at_not_null" not null
);
alter table "t_webhook_delivery" add constraint "t_webhook_delivery_pkey" PRIMARY KEY (body_hash);

CREATE INDEX idx_account_administration_lookup ON t_account_administration USING btree (account_id, administrator_id, occurred_at);
CREATE INDEX idx_account_request_status ON t_account_request USING btree (status, requested_at);
CREATE INDEX idx_ai_review_repository ON t_ai_review_result USING btree (repo_id, created_at);
CREATE INDEX idx_ai_review_scan ON t_ai_review_result USING btree (scan_id);
CREATE INDEX idx_api_contract_repo ON t_api_contract USING btree (repository_id);
CREATE INDEX idx_api_contract_scan ON t_api_contract USING btree (scan_id);
CREATE INDEX idx_api_endpoint_path ON t_api_endpoint USING btree (path, http_method);
CREATE INDEX idx_api_endpoint_repo ON t_api_endpoint USING btree (repository_id, scan_id);
CREATE INDEX idx_api_endpoint_scan ON t_api_endpoint USING btree (scan_id);
CREATE INDEX idx_api_key_prefix ON t_api_key USING btree (prefix);
CREATE INDEX idx_audit_log_order ON t_audit_log USING btree ("timestamp", id);
CREATE INDEX idx_build_sbom_imported ON t_build_sbom USING btree (imported_at);
CREATE INDEX idx_build_sbom_repo ON t_build_sbom USING btree (repo_id, id);
CREATE INDEX idx_build_sbom_component_import ON t_build_sbom_component USING btree (import_id);
CREATE INDEX idx_checklist_answer_line ON t_checklist_answer USING btree (checklist_id, item_id);
CREATE INDEX idx_checklist_document_project ON t_checklist_document USING btree (project_id);
CREATE INDEX idx_checklist_evidence_line ON t_checklist_evidence USING btree (checklist_id, item_id);
CREATE INDEX idx_checklist_file_project ON t_checklist_file USING btree (project_id);
CREATE INDEX idx_checklist_item_position ON t_checklist_item USING btree (version_id, item_position);
CREATE INDEX idx_checklist_measurement_line ON t_checklist_measurement USING btree (checklist_id, item_id);
CREATE INDEX idx_checklist_template_version_status ON t_checklist_template_version USING btree (template_id, status);
CREATE INDEX idx_compliance_snapshot_framework ON t_compliance_snapshot USING btree (framework, period);
CREATE UNIQUE INDEX uq_compliance_snapshot ON t_compliance_snapshot USING btree (period, framework);
CREATE INDEX idx_component_build_sbom ON t_component USING btree (build_sbom_id);
CREATE INDEX idx_component_scan ON t_component USING btree (scan_id);
CREATE INDEX idx_component_search ON t_component USING btree (name, version, scan_id);
CREATE INDEX idx_component_target_purl_type ON t_component USING btree (repo_id, container_id, purl_type);
CREATE INDEX idx_container_project ON t_container USING btree (project_id);
CREATE INDEX idx_control_declaration_review ON t_control_declaration USING btree (review_due_at);
CREATE UNIQUE INDEX uq_control_declaration ON t_control_declaration USING btree (framework, control_id);
CREATE INDEX idx_coverage_import_repo ON t_coverage_import USING btree (repo_id, imported_at);
CREATE INDEX idx_coverage_package_import ON t_coverage_package USING btree (import_id);
CREATE INDEX idx_finding_issue ON t_finding USING btree (issue_id);
CREATE INDEX idx_finding_package ON t_finding USING btree (package_name);
CREATE INDEX idx_finding_scan ON t_finding USING btree (scan_id);
CREATE INDEX idx_forge_discovery_connection ON t_forge_discovery USING btree (connection_id, requested_at);
CREATE INDEX idx_forge_discovery_state ON t_forge_discovery USING btree (state, requested_at);
CREATE INDEX idx_forge_import_link_forge ON t_forge_import_link USING btree (connection_id, forge_id);
CREATE INDEX idx_forge_repository_seen ON t_forge_repository USING btree (connection_id, last_seen_by);
CREATE INDEX idx_gate_verdict_container ON t_gate_verdict USING btree (container_id, decided_at);
CREATE INDEX idx_gate_verdict_decided_at ON t_gate_verdict USING btree (decided_at);
CREATE INDEX idx_gate_verdict_repo ON t_gate_verdict USING btree (repo_id, decided_at);
CREATE INDEX idx_issue_identifier ON t_issue USING btree (identifier);
CREATE INDEX idx_issue_state_container ON t_issue USING btree (state, container_id);
CREATE INDEX idx_issue_state_repo ON t_issue USING btree (state, repo_id);
CREATE INDEX idx_issue_ticket_ref ON t_issue USING btree (ticket_ref);
CREATE INDEX idx_issue_triage_expires_at ON t_issue USING btree (triage_expires_at);
CREATE INDEX idx_issue_triage_rule ON t_issue USING btree (triage_rule_id);
CREATE UNIQUE INDEX uq_issue_fingerprint ON t_issue USING btree (fingerprint);
CREATE INDEX idx_issue_ticket_issue_id ON t_issue_ticket USING btree (issue_id);
CREATE INDEX idx_triage_event_issue ON t_issue_triage_event USING btree (issue_id, occurred_at, id);
CREATE INDEX idx_triage_event_rule ON t_issue_triage_event USING btree (rule_id);
CREATE INDEX idx_login_attempt_key ON t_login_attempt USING btree (counter_key, occurred_at);
CREATE INDEX idx_mfa_challenge_expires ON t_mfa_challenge USING btree (expires_at);
CREATE INDEX idx_outbox_due ON t_outbox_message USING btree (status, next_attempt_at);
CREATE INDEX idx_owasp_weekly_coverage_target ON t_owasp_weekly_coverage USING btree (target_kind, target_id);
CREATE INDEX idx_rate_window_expires ON t_rate_window USING btree (expires_at);
CREATE INDEX idx_report_document_created ON t_report_document USING btree (created_at);
CREATE INDEX idx_report_export_created ON t_report_export USING btree (created_at);
CREATE INDEX idx_report_plugin_activation_project ON t_report_plugin_activation USING btree (project_id);
CREATE INDEX idx_report_plugin_manifest_plugin ON t_report_plugin_manifest USING btree (plugin_id, registered_at);
CREATE INDEX idx_report_run_manifest ON t_report_run USING btree (manifest_digest);
CREATE INDEX idx_report_run_output ON t_report_run USING btree (output_sha256);
CREATE INDEX idx_report_run_package ON t_report_run USING btree (package_sha256);
CREATE INDEX idx_report_run_project ON t_report_run USING btree (project_id, requested_at);
CREATE INDEX idx_report_run_state ON t_report_run USING btree (state, requested_at);
CREATE UNIQUE INDEX idx_repository_badge_token ON t_repository USING btree (badge_token);
CREATE INDEX idx_repository_project ON t_repository USING btree (project_id);
CREATE INDEX idx_repository_url_identity ON t_repository USING btree (url_identity);
CREATE UNIQUE INDEX uq_repository_identity_guard ON t_repository USING btree (identity_guard);
CREATE INDEX idx_sarif_import_repo ON t_sarif_import USING btree (repo_id, imported_at);
CREATE INDEX idx_scan_container ON t_scan USING btree (container_id, id);
CREATE INDEX idx_scan_created ON t_scan USING btree (created_at, id);
CREATE INDEX idx_scan_queue ON t_scan USING btree (status, required_agent_label, created_at, id);
CREATE INDEX idx_scan_repo ON t_scan USING btree (repo_id, id);
CREATE INDEX idx_scan_evidence_scan ON t_scan_evidence USING btree (scan_id);
CREATE UNIQUE INDEX uq_semgrep_rule_set_active ON t_semgrep_rule_set USING btree (is_active);
CREATE INDEX idx_sign_in_client_seen ON t_sign_in_client USING btree (last_signed_in_at);
CREATE INDEX idx_team_member_user ON t_team_member USING btree (user_id);
CREATE INDEX idx_test_report_import_repo ON t_test_report_import USING btree (repo_id, imported_at);
CREATE INDEX idx_test_suite_result_import ON t_test_suite_result USING btree (import_id);
CREATE INDEX idx_triage_rule_project ON t_triage_rule USING btree (project_id, state);
CREATE INDEX idx_triage_rule_repository ON t_triage_rule USING btree (repository_id, state);
CREATE INDEX idx_triage_rule_state ON t_triage_rule USING btree (state, expires_at);
CREATE INDEX idx_webhook_delivery_received ON t_webhook_delivery USING btree (received_at);

alter table "t_account_administration" add constraint "fk_account_administration_account" FOREIGN KEY (account_id) REFERENCES t_user(id) ON DELETE CASCADE;
alter table "t_account_administration" add constraint "fk_account_administration_administrator" FOREIGN KEY (administrator_id) REFERENCES t_user(id) ON DELETE CASCADE;
alter table "t_account_request" add constraint "fk_account_request_account" FOREIGN KEY (account_id) REFERENCES t_user(id) ON DELETE CASCADE;
alter table "t_account_request" add constraint "fk_account_request_requester" FOREIGN KEY (requested_by_id) REFERENCES t_user(id) ON DELETE CASCADE;
alter table "t_agent" add constraint "t_agent_api_key_id_fkey" FOREIGN KEY (api_key_id) REFERENCES t_api_key(id) ON DELETE SET NULL;
alter table "t_ai_review_result" add constraint "t_ai_review_result_scan_id_fkey" FOREIGN KEY (scan_id) REFERENCES t_scan(id) ON DELETE CASCADE;
alter table "t_api_contract" add constraint "t_api_contract_repository_id_fkey" FOREIGN KEY (repository_id) REFERENCES t_repository(id) ON DELETE CASCADE;
alter table "t_api_contract" add constraint "t_api_contract_scan_id_fkey" FOREIGN KEY (scan_id) REFERENCES t_scan(id) ON DELETE CASCADE;
alter table "t_api_endpoint" add constraint "t_api_endpoint_repository_id_fkey" FOREIGN KEY (repository_id) REFERENCES t_repository(id) ON DELETE CASCADE;
alter table "t_api_endpoint" add constraint "t_api_endpoint_scan_id_fkey" FOREIGN KEY (scan_id) REFERENCES t_scan(id) ON DELETE CASCADE;
alter table "t_api_key" add constraint "fk_api_key_owner" FOREIGN KEY (owner_user_id) REFERENCES t_user(id) ON DELETE CASCADE;
alter table "t_component" add constraint "t_component_scan_id_fkey" FOREIGN KEY (scan_id) REFERENCES t_scan(id) ON DELETE CASCADE;
alter table "t_container" add constraint "fk_container_project" FOREIGN KEY (project_id) REFERENCES t_project(id) ON DELETE SET NULL;
alter table "t_finding" add constraint "t_finding_issue_id_fkey" FOREIGN KEY (issue_id) REFERENCES t_issue(id) ON DELETE SET NULL;
alter table "t_finding" add constraint "t_finding_scan_id_fkey" FOREIGN KEY (scan_id) REFERENCES t_scan(id) ON DELETE CASCADE;
alter table "t_gate_verdict" add constraint "t_gate_verdict_container_id_fkey" FOREIGN KEY (container_id) REFERENCES t_container(id) ON DELETE CASCADE;
alter table "t_gate_verdict" add constraint "t_gate_verdict_repo_id_fkey" FOREIGN KEY (repo_id) REFERENCES t_repository(id) ON DELETE CASCADE;
alter table "t_issue" add constraint "fk_issue_triage_rule" FOREIGN KEY (triage_rule_id) REFERENCES t_triage_rule(id);
alter table "t_issue" add constraint "t_issue_container_id_fkey" FOREIGN KEY (container_id) REFERENCES t_container(id) ON DELETE CASCADE;
alter table "t_issue" add constraint "t_issue_first_seen_scan_id_fkey" FOREIGN KEY (first_seen_scan_id) REFERENCES t_scan(id) ON DELETE SET NULL;
alter table "t_issue" add constraint "t_issue_last_seen_scan_id_fkey" FOREIGN KEY (last_seen_scan_id) REFERENCES t_scan(id) ON DELETE SET NULL;
alter table "t_issue" add constraint "t_issue_repo_id_fkey" FOREIGN KEY (repo_id) REFERENCES t_repository(id) ON DELETE CASCADE;
alter table "t_issue_ticket" add constraint "t_issue_ticket_issue_id_fkey" FOREIGN KEY (issue_id) REFERENCES t_issue(id) ON DELETE CASCADE;
alter table "t_issue_triage_event" add constraint "fk_triage_event_rule" FOREIGN KEY (rule_id) REFERENCES t_triage_rule(id);
alter table "t_issue_triage_event" add constraint "t_issue_triage_event_issue_id_fkey" FOREIGN KEY (issue_id) REFERENCES t_issue(id) ON DELETE CASCADE;
alter table "t_issue_triage_event" add constraint "t_issue_triage_event_scan_id_fkey" FOREIGN KEY (scan_id) REFERENCES t_scan(id) ON DELETE SET NULL;
alter table "t_mfa_challenge" add constraint "t_mfa_challenge_user_id_fkey" FOREIGN KEY (user_id) REFERENCES t_user(id) ON DELETE CASCADE;
alter table "t_project" add constraint "fk_project_solution" FOREIGN KEY (solution_id) REFERENCES t_solution(id) ON DELETE RESTRICT;
alter table "t_repository" add constraint "fk_repository_https_token" FOREIGN KEY (https_token_id) REFERENCES t_git_token(id) ON DELETE SET NULL;
alter table "t_repository" add constraint "fk_repository_project" FOREIGN KEY (project_id) REFERENCES t_project(id) ON DELETE SET NULL;
alter table "t_repository" add constraint "t_repository_ssh_key_id_fkey" FOREIGN KEY (ssh_key_id) REFERENCES t_ssh_key(id) ON DELETE SET NULL;
alter table "t_scan" add constraint "t_scan_container_id_fkey" FOREIGN KEY (container_id) REFERENCES t_container(id) ON DELETE CASCADE;
alter table "t_scan" add constraint "t_scan_repo_id_fkey" FOREIGN KEY (repo_id) REFERENCES t_repository(id) ON DELETE CASCADE;
alter table "t_scan_evidence" add constraint "fk_scan_evidence_scan" FOREIGN KEY (scan_id) REFERENCES t_scan(id) ON DELETE CASCADE;
alter table "t_session" add constraint "t_session_user_id_fkey" FOREIGN KEY (user_id) REFERENCES t_user(id) ON DELETE CASCADE;
alter table "t_team_member" add constraint "t_team_member_team_id_fkey" FOREIGN KEY (team_id) REFERENCES t_team(id) ON DELETE CASCADE;
alter table "t_team_member" add constraint "t_team_member_user_id_fkey" FOREIGN KEY (user_id) REFERENCES t_user(id) ON DELETE CASCADE;
alter table "t_team_target" add constraint "t_team_target_team_id_fkey" FOREIGN KEY (team_id) REFERENCES t_team(id) ON DELETE CASCADE;
alter table "t_team_webhook" add constraint "t_team_webhook_team_id_fkey" FOREIGN KEY (team_id) REFERENCES t_team(id) ON DELETE CASCADE;
alter table "t_user_target" add constraint "t_user_target_user_id_fkey" FOREIGN KEY (user_id) REFERENCES t_user(id) ON DELETE CASCADE;

insert into "t_audit_chain_head" ("id") values
    ('1');
insert into "t_integration" ("integration_key", "enabled", "updated_at", "updated_by") values
    ('ai.ollama', true, NULL, NULL),
    ('ai.openai', true, NULL, NULL),
    ('forge.github', true, NULL, NULL),
    ('forge.gitlab', true, NULL, NULL),
    ('notification.discord', true, NULL, NULL),
    ('notification.mail', true, NULL, NULL),
    ('notification.slack', true, NULL, NULL),
    ('notification.teams', true, NULL, NULL),
    ('notification.webhook', true, NULL, NULL),
    ('siem.syslog_tcp', true, NULL, NULL),
    ('siem.syslog_tls', true, NULL, NULL),
    ('siem.syslog_udp', true, NULL, NULL),
    ('siem.webhook', true, NULL, NULL),
    ('tracker.github', true, NULL, NULL),
    ('tracker.gitlab', true, NULL, NULL),
    ('tracker.jira', true, NULL, NULL),
    ('tracker.servicenow', true, NULL, NULL);
insert into "t_license_policy" ("id", "disallowed_categories", "allowed_licenses", "disallowed_licenses", "updated_at") values
    ('1', 'STRONG_COPYLEFT,FORBIDDEN', '', '', current_timestamp);
insert into "t_threat_intel_sync" ("id", "last_synced_at", "cve_count", "kev_count", "status", "kev_catalog_version", "kev_released_at", "last_attempt_at", "last_error", "epss_status", "epss_synced_at", "epss_model_version", "epss_score_date", "epss_count", "epss_generation", "epss_attempt_at", "epss_lease_until", "epss_claim", "epss_error", "epss_previous_generation") values
    ('1', NULL, '0', '0', 'NEVER_SYNCED', NULL, NULL, NULL, NULL, 'NEVER_SYNCED', NULL, NULL, NULL, '0', NULL, NULL, NULL, NULL, NULL, NULL);
