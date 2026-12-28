-- Rust's baseline: the schema Java's migrations build at V106 on mysql, generated from a database
-- they built (vectispire-storage/src/schema_dump.rs, VECTISPIRE_WRITE_BASELINE=1 in tests/database.rs)
-- and proven equal to the one the real Flyway builds. Never edited by hand: regenerated.

CREATE TABLE `t_account_administration` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `account_id` bigint NOT NULL,
  `administrator_id` bigint NOT NULL,
  `gesture` varchar(32) NOT NULL,
  `held_role` varchar(32) DEFAULT NULL,
  `occurred_at` datetime(6) NOT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_account_administration_lookup` (`account_id`,`administrator_id`,`occurred_at`),
  KEY `fk_account_administration_administrator` (`administrator_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_account_request` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `kind` varchar(16) NOT NULL,
  `status` varchar(16) NOT NULL,
  `account_id` bigint DEFAULT NULL,
  `username` varchar(255) NOT NULL,
  `email` varchar(255) DEFAULT NULL,
  `display_name` varchar(255) DEFAULT NULL,
  `held_role` varchar(32) DEFAULT NULL,
  `requested_role` varchar(32) DEFAULT NULL,
  `password_hash` varchar(255) DEFAULT NULL,
  `requested_by_id` bigint NOT NULL,
  `requested_by` varchar(255) NOT NULL,
  `requested_at` datetime(6) NOT NULL,
  `decided_by` varchar(255) DEFAULT NULL,
  `decided_at` datetime(6) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_account_request_status` (`status`,`requested_at`),
  KEY `fk_account_request_account` (`account_id`),
  KEY `fk_account_request_requester` (`requested_by_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_agent` (
  `id` char(36) NOT NULL,
  `name` varchar(255) NOT NULL,
  `description` varchar(500) DEFAULT NULL,
  `kind` varchar(20) NOT NULL,
  `labels` varchar(255) DEFAULT NULL,
  `credentials_mode` varchar(20) NOT NULL,
  `enabled` bit(1) NOT NULL,
  `max_concurrent` int DEFAULT NULL,
  `api_key_id` char(36) DEFAULT NULL,
  `hostname` varchar(255) DEFAULT NULL,
  `platform` varchar(255) DEFAULT NULL,
  `version` varchar(50) DEFAULT NULL,
  `scanner_engine` varchar(50) DEFAULT NULL,
  `capabilities` longtext,
  `contract_version` varchar(20) DEFAULT NULL,
  `sealing_public_key` varchar(255) DEFAULT NULL,
  `last_seen_at` datetime(6) DEFAULT NULL,
  `created_at` datetime(6) NOT NULL,
  `signing_public_key` varchar(255) DEFAULT NULL,
  `sealing_key_generation` bigint DEFAULT NULL,
  `executors` longtext,
  `executors_reported_at` datetime(6) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `fk_agent_api_key` (`api_key_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_ai_review_result` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `scan_id` bigint NOT NULL,
  `model` varchar(255) NOT NULL,
  `prompt` text NOT NULL,
  `response` text,
  `status` varchar(50) NOT NULL,
  `error` varchar(500) DEFAULT NULL,
  `created_at` datetime(6) NOT NULL,
  `inputs` longtext,
  `deadline_at` datetime(6) DEFAULT NULL,
  `repo_id` bigint DEFAULT NULL,
  `evidence_identifiers` longtext,
  PRIMARY KEY (`id`),
  KEY `idx_ai_review_scan` (`scan_id`),
  KEY `idx_ai_review_repository` (`repo_id`,`created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_api_contract` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `repository_id` bigint NOT NULL,
  `scan_id` bigint DEFAULT NULL,
  `contract_path` varchar(1000) NOT NULL,
  `format` varchar(50) DEFAULT NULL,
  `title` varchar(255) DEFAULT NULL,
  `version` varchar(50) DEFAULT NULL,
  `endpoints_count` int NOT NULL DEFAULT '0',
  `created_at` datetime(6) NOT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_api_contract_repo` (`repository_id`),
  KEY `idx_api_contract_scan` (`scan_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_api_endpoint` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `scan_id` bigint NOT NULL,
  `repository_id` bigint DEFAULT NULL,
  `http_method` varchar(20) NOT NULL,
  `path` varchar(1000) NOT NULL,
  `auth_required` bit(1) NOT NULL DEFAULT b'0',
  `auth_type` varchar(50) DEFAULT NULL,
  `visibility` varchar(20) NOT NULL DEFAULT 'UNKNOWN',
  `file_path` varchar(1000) DEFAULT NULL,
  `line_number` int DEFAULT NULL,
  `framework` varchar(50) DEFAULT NULL,
  `operation_id` varchar(255) DEFAULT NULL,
  `summary` varchar(500) DEFAULT NULL,
  `tags` varchar(255) DEFAULT NULL,
  `created_at` datetime(6) NOT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_api_endpoint_repo` (`repository_id`,`scan_id`),
  KEY `idx_api_endpoint_path` (`path`(255),`http_method`),
  KEY `idx_api_endpoint_scan` (`scan_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_api_key` (
  `id` char(36) NOT NULL,
  `name` varchar(255) NOT NULL,
  `key_hash` varchar(255) NOT NULL,
  `prefix` varchar(16) DEFAULT NULL,
  `created_at` datetime(6) NOT NULL,
  `last_used_at` datetime(6) DEFAULT NULL,
  `scopes` varchar(255) NOT NULL DEFAULT 'read,scan,export',
  `target_kind` varchar(20) DEFAULT NULL,
  `target_id` bigint DEFAULT NULL,
  `expires_at` datetime(6) DEFAULT NULL,
  `owner_user_id` bigint DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_api_key_prefix` (`prefix`),
  KEY `fk_api_key_owner` (`owner_user_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_audit_chain_head` (
  `id` int NOT NULL,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_audit_log` (
  `id` char(36) NOT NULL,
  `description` varchar(255) NOT NULL,
  `operation_type` varchar(255) NOT NULL,
  `resource_id` varchar(255) NOT NULL,
  `timestamp` datetime(6) NOT NULL,
  `user_id` varchar(255) DEFAULT NULL,
  `ip_address` varchar(64) DEFAULT NULL,
  `user_agent` varchar(255) DEFAULT NULL,
  `previous_hash` varchar(64) DEFAULT NULL,
  `entry_hash` varchar(64) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_audit_log_order` (`timestamp`,`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_build_sbom` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `source_id` bigint NOT NULL,
  `source_slug` varchar(40) NOT NULL,
  `repo_id` bigint NOT NULL,
  `spec_version` varchar(10) NOT NULL,
  `tool` varchar(200) DEFAULT NULL,
  `components_count` int NOT NULL,
  `commit_sha` varchar(64) DEFAULT NULL,
  `branch_name` varchar(255) DEFAULT NULL,
  `document_sha256` varchar(64) NOT NULL,
  `imported_at` datetime(6) NOT NULL,
  `imported_by` varchar(255) NOT NULL,
  `api_key_id` char(36) NOT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_build_sbom_repo` (`repo_id`,`id`),
  KEY `idx_build_sbom_imported` (`imported_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_build_sbom_component` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `import_id` bigint NOT NULL,
  `name` varchar(255) NOT NULL,
  `version` varchar(255) DEFAULT NULL,
  `purl` varchar(500) DEFAULT NULL,
  `type` varchar(50) DEFAULT NULL,
  `license` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_build_sbom_component_import` (`import_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_checklist` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `project_id` bigint NOT NULL,
  `template_version_id` bigint NOT NULL,
  `revision` int NOT NULL,
  `status` varchar(20) NOT NULL,
  `edition` int NOT NULL,
  `open_slot` int DEFAULT NULL,
  `author_id` bigint NOT NULL,
  `author` varchar(255) NOT NULL,
  `opened_at` datetime(6) NOT NULL,
  `opened_by` varchar(255) NOT NULL,
  `supersedes_id` bigint DEFAULT NULL,
  `submitted_at` datetime(6) DEFAULT NULL,
  `submitted_by` varchar(255) DEFAULT NULL,
  `submitted_by_id` bigint DEFAULT NULL,
  `returned_at` datetime(6) DEFAULT NULL,
  `returned_by` varchar(255) DEFAULT NULL,
  `return_reason` longtext,
  `signed_off_at` datetime(6) DEFAULT NULL,
  `signed_off_by` varchar(255) DEFAULT NULL,
  `signed_off_by_id` bigint DEFAULT NULL,
  `sign_off_four_eyes` bit(1) DEFAULT NULL,
  `superseded_at` datetime(6) DEFAULT NULL,
  `superseded_by` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_checklist_revision` (`project_id`,`revision`),
  UNIQUE KEY `uq_checklist_open_slot` (`project_id`,`open_slot`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_checklist_answer` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `checklist_id` bigint NOT NULL,
  `item_id` bigint NOT NULL,
  `answer_value` varchar(20) NOT NULL,
  `answer_comment` longtext,
  `answered_by` varchar(255) NOT NULL,
  `answered_by_id` bigint DEFAULT NULL,
  `answered_at` datetime(6) NOT NULL,
  `measurement_id` bigint DEFAULT NULL,
  `carried_from_id` bigint DEFAULT NULL,
  `carried_by` varchar(255) DEFAULT NULL,
  `carried_by_id` bigint DEFAULT NULL,
  `carried_at` datetime(6) DEFAULT NULL,
  `needs_confirmation` bit(1) NOT NULL DEFAULT b'0',
  `edition` int NOT NULL,
  `answered_by_kind` varchar(10) NOT NULL DEFAULT 'person',
  `withdrawn` bit(1) NOT NULL DEFAULT b'0',
  PRIMARY KEY (`id`),
  KEY `idx_checklist_answer_line` (`checklist_id`,`item_id`),
  CONSTRAINT `ck_checklist_answer_author` CHECK ((((`answered_by_kind` = _utf8mb4'person') and (`answered_by_id` is not null) and (`withdrawn` = 0x00)) or ((`answered_by_kind` = _utf8mb4'system') and (`answered_by_id` is null))))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_checklist_contact` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `project_id` bigint NOT NULL,
  `profile` varchar(255) NOT NULL,
  `account_id` bigint NOT NULL,
  `linked_by` varchar(255) NOT NULL,
  `linked_at` datetime(6) NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_checklist_contact` (`project_id`,`profile`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_checklist_document` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `checklist_id` bigint NOT NULL,
  `project_id` bigint NOT NULL,
  `content` longblob NOT NULL,
  `size_bytes` bigint NOT NULL,
  `sha256` varchar(64) NOT NULL,
  `workbook_sha256` varchar(64) NOT NULL,
  `workbook_signature` varchar(255) NOT NULL,
  `statement_sha256` varchar(64) NOT NULL,
  `statement_signature` varchar(255) NOT NULL,
  `signing_key_id` varchar(128) NOT NULL,
  `product_version` varchar(100) DEFAULT NULL,
  `produced_at` datetime(6) NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_checklist_document` (`checklist_id`),
  KEY `idx_checklist_document_project` (`project_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_checklist_evidence` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `checklist_id` bigint NOT NULL,
  `item_id` bigint NOT NULL,
  `kind` varchar(10) NOT NULL,
  `link` varchar(2000) DEFAULT NULL,
  `file_id` bigint DEFAULT NULL,
  `file_name` varchar(255) DEFAULT NULL,
  `media_type` varchar(255) DEFAULT NULL,
  `file_size` bigint DEFAULT NULL,
  `file_sha256` varchar(64) DEFAULT NULL,
  `performed_on` datetime(6) NOT NULL,
  `valid_until` datetime(6) DEFAULT NULL,
  `added_by` varchar(255) NOT NULL,
  `added_by_id` bigint NOT NULL,
  `added_at` datetime(6) NOT NULL,
  `carried_from_id` bigint DEFAULT NULL,
  `carried_by_id` bigint DEFAULT NULL,
  `edition` int NOT NULL,
  `withdrawn_by` varchar(255) DEFAULT NULL,
  `withdrawn_by_id` bigint DEFAULT NULL,
  `withdrawn_at` datetime(6) DEFAULT NULL,
  `withdrawn_edition` int DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_checklist_evidence_line` (`checklist_id`,`item_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_checklist_file` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `project_id` bigint NOT NULL,
  `sha256` varchar(64) NOT NULL,
  `size_bytes` bigint NOT NULL,
  `content` longblob NOT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_checklist_file_project` (`project_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_checklist_item` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `version_id` bigint NOT NULL,
  `item_key` varchar(255) NOT NULL,
  `item_position` int NOT NULL,
  `domain` varchar(1000) NOT NULL,
  `objective` varchar(1000) NOT NULL,
  `control` longtext NOT NULL,
  `contact` varchar(255) NOT NULL,
  `kpi` longtext NOT NULL,
  `content_digest` varchar(64) NOT NULL,
  `sheet_row` int NOT NULL,
  `evidence_kind` varchar(20) NOT NULL,
  `evidence_validity_months` int DEFAULT NULL,
  `bound_rule` longtext,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_checklist_item_key` (`version_id`,`item_key`),
  KEY `idx_checklist_item_position` (`version_id`,`item_position`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_checklist_measurement` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `checklist_id` bigint NOT NULL,
  `item_id` bigint NOT NULL,
  `purpose` varchar(20) NOT NULL,
  `rule_kind` varchar(40) NOT NULL,
  `rule_digest` varchar(64) NOT NULL,
  `bound_rule` longtext NOT NULL,
  `outcome` varchar(10) NOT NULL,
  `reason` varchar(40) DEFAULT NULL,
  `as_of` datetime(6) DEFAULT NULL,
  `computed_at` datetime(6) NOT NULL,
  `computed_by` varchar(255) NOT NULL,
  `answer_id` bigint DEFAULT NULL,
  `answer_value` varchar(20) DEFAULT NULL,
  `reconciliation` varchar(30) DEFAULT NULL,
  `evidence_digest` varchar(64) NOT NULL,
  `evidence` longtext NOT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_checklist_measurement_line` (`checklist_id`,`item_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_checklist_template` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `slug` varchar(64) NOT NULL,
  `name` varchar(200) NOT NULL,
  `created_at` datetime(6) NOT NULL,
  `created_by` varchar(255) NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_checklist_template_slug` (`slug`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_checklist_template_version` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `template_id` bigint NOT NULL,
  `ordinal` int NOT NULL,
  `label` varchar(200) DEFAULT NULL,
  `status` varchar(20) NOT NULL,
  `revision` int NOT NULL,
  `source_sha256` varchar(64) NOT NULL,
  `source_size` bigint NOT NULL,
  `source_bytes` longblob NOT NULL,
  `layout` longtext,
  `offers_not_applicable` bit(1) NOT NULL DEFAULT b'0',
  `item_pairs` longtext,
  `previous_version_id` bigint DEFAULT NULL,
  `derived_from_version_id` bigint DEFAULT NULL,
  `draft_authors` longtext NOT NULL,
  `imported_at` datetime(6) NOT NULL,
  `imported_by` varchar(255) NOT NULL,
  `published_at` datetime(6) DEFAULT NULL,
  `published_by` varchar(255) DEFAULT NULL,
  `retired_at` datetime(6) DEFAULT NULL,
  `retired_by` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_checklist_template_version_ordinal` (`template_id`,`ordinal`),
  KEY `idx_checklist_template_version_status` (`template_id`,`status`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_compliance_snapshot` (
  `id` char(36) NOT NULL,
  `period` varchar(7) NOT NULL,
  `framework` varchar(32) NOT NULL,
  `score` int NOT NULL,
  `status` varchar(16) NOT NULL,
  `targets` int NOT NULL,
  `observed_targets` int NOT NULL,
  `fresh_targets` int NOT NULL,
  `freshness_days` int NOT NULL,
  `eol_enabled` tinyint(1) NOT NULL DEFAULT '0',
  `code_analysis_reaches` tinyint(1) NOT NULL DEFAULT '0',
  `controls_total` int NOT NULL DEFAULT '0',
  `controls_declared` int NOT NULL DEFAULT '0',
  `soa_findings` int NOT NULL DEFAULT '0',
  `captured_at` datetime(6) NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_compliance_snapshot` (`period`,`framework`),
  KEY `idx_compliance_snapshot_framework` (`framework`,`period`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_component` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `scan_id` bigint NOT NULL,
  `name` varchar(255) NOT NULL,
  `version` varchar(255) DEFAULT NULL,
  `purl` varchar(500) DEFAULT NULL,
  `type` varchar(50) DEFAULT NULL,
  `is_direct` bit(1) DEFAULT NULL,
  `repo_id` bigint DEFAULT NULL,
  `container_id` bigint DEFAULT NULL,
  `scan_created_at` datetime(6) DEFAULT NULL,
  `origin` varchar(10) DEFAULT NULL,
  `build_sbom_id` bigint DEFAULT NULL,
  `scanned_version` varchar(255) DEFAULT NULL,
  `scanned_purl` varchar(500) DEFAULT NULL,
  `declared_license` varchar(255) DEFAULT NULL,
  `purl_type` varchar(500) GENERATED ALWAYS AS (substr(`purl`,1,locate(_utf8mb4'/',`purl`))) STORED,
  PRIMARY KEY (`id`),
  KEY `idx_component_search` (`name`,`version`,`scan_id`),
  KEY `idx_component_scan` (`scan_id`),
  KEY `idx_component_build_sbom` (`build_sbom_id`),
  KEY `idx_component_target_purl_type` (`repo_id`,`container_id`,`purl_type`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_container` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `registry` varchar(255) DEFAULT NULL,
  `image_name` varchar(255) NOT NULL,
  `tag` varchar(255) NOT NULL,
  `scan_interval_minutes` int DEFAULT NULL,
  `scan_cron` varchar(255) DEFAULT NULL,
  `required_agent_label` varchar(255) DEFAULT NULL,
  `last_scheduled_scan_at` datetime(6) DEFAULT NULL,
  `tier` varchar(32) NOT NULL DEFAULT 'TIER_2_BUSINESS_OPERATIONAL',
  `in_certified_scope` tinyint(1) NOT NULL DEFAULT '0',
  `project_id` bigint DEFAULT NULL,
  `scan_manual_only` tinyint(1) NOT NULL DEFAULT '0',
  PRIMARY KEY (`id`),
  KEY `idx_container_project` (`project_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_control_declaration` (
  `id` char(36) NOT NULL,
  `framework` varchar(32) NOT NULL,
  `control_id` varchar(64) NOT NULL,
  `applicability` varchar(16) NOT NULL,
  `justification` text,
  `implementation` varchar(32) DEFAULT NULL,
  `evidence_source` varchar(16) NOT NULL,
  `external_evidence` text,
  `control_owner` varchar(255) DEFAULT NULL,
  `decided_by` varchar(255) DEFAULT NULL,
  `decided_at` datetime(6) NOT NULL,
  `reviewed_at` datetime(6) DEFAULT NULL,
  `review_due_at` datetime(6) DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_control_declaration` (`framework`,`control_id`),
  KEY `idx_control_declaration_review` (`review_due_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_coverage_import` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `source_id` bigint NOT NULL,
  `source_slug` varchar(40) NOT NULL,
  `repo_id` bigint NOT NULL,
  `format` varchar(20) NOT NULL,
  `tool_version` varchar(100) DEFAULT NULL,
  `lines_covered` bigint NOT NULL,
  `lines_total` bigint NOT NULL,
  `branches_covered` bigint DEFAULT NULL,
  `branches_total` bigint DEFAULT NULL,
  `commit_sha` varchar(64) DEFAULT NULL,
  `branch_name` varchar(255) DEFAULT NULL,
  `document_sha256` varchar(64) NOT NULL,
  `imported_at` datetime(6) NOT NULL,
  `imported_by` varchar(255) NOT NULL,
  `api_key_id` char(36) NOT NULL,
  `packages_state` varchar(20) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_coverage_import_repo` (`repo_id`,`imported_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_coverage_package` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `import_id` bigint NOT NULL,
  `path` varchar(1000) NOT NULL,
  `lines_covered` bigint NOT NULL,
  `lines_total` bigint NOT NULL,
  `branches_covered` bigint DEFAULT NULL,
  `branches_total` bigint DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_coverage_package_import` (`import_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_epss_score` (
  `generation` bigint NOT NULL,
  `cve_id` varchar(32) NOT NULL,
  `score` double NOT NULL,
  `percentile` double NOT NULL,
  PRIMARY KEY (`generation`,`cve_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_finding` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `scan_id` bigint NOT NULL,
  `type` varchar(50) NOT NULL,
  `severity` varchar(50) DEFAULT NULL,
  `identifier` varchar(255) DEFAULT NULL,
  `package_name` varchar(255) DEFAULT NULL,
  `package_version` varchar(255) DEFAULT NULL,
  `purl` varchar(255) DEFAULT NULL,
  `file_path` varchar(500) DEFAULT NULL,
  `source` varchar(50) NOT NULL,
  `epss_score` double DEFAULT NULL,
  `is_kev` bit(1) NOT NULL,
  `created_at` datetime(6) NOT NULL,
  `cvss_score` double DEFAULT NULL,
  `cvss_vector` varchar(255) DEFAULT NULL,
  `fix_state` varchar(50) DEFAULT NULL,
  `fix_versions` varchar(255) DEFAULT NULL,
  `link` varchar(500) DEFAULT NULL,
  `issue_id` bigint DEFAULT NULL,
  `is_direct_dependency` bit(1) DEFAULT NULL,
  `line` int DEFAULT NULL,
  `description` text,
  `reachability` varchar(16) NOT NULL DEFAULT 'UNKNOWN',
  `reachable_symbols` text,
  `owasp_category` varchar(3) DEFAULT NULL,
  `tool` varchar(200) DEFAULT NULL,
  `tool_name` varchar(100) DEFAULT NULL,
  `tool_version` varchar(100) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_finding_scan` (`scan_id`),
  KEY `idx_finding_package` (`package_name`),
  KEY `idx_finding_issue` (`issue_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_forge_connection` (
  `id` char(36) NOT NULL,
  `name` varchar(255) NOT NULL,
  `kind` varchar(20) NOT NULL,
  `edition` varchar(40) NOT NULL,
  `base_url` varchar(512) NOT NULL,
  `owner` varchar(100) DEFAULT NULL,
  `internal_network` bit(1) NOT NULL,
  `ca_pem` longtext,
  `token` varchar(2048) NOT NULL,
  `credential_kind` varchar(40) NOT NULL,
  `scopes` varchar(1000) DEFAULT NULL,
  `can_write` bit(1) DEFAULT NULL,
  `token_expires_at` datetime(6) DEFAULT NULL,
  `forge_version` varchar(64) DEFAULT NULL,
  `probed_at` datetime(6) NOT NULL,
  `created_at` datetime(6) NOT NULL,
  `created_by` varchar(255) NOT NULL,
  `updated_at` datetime(6) NOT NULL,
  `updated_by` varchar(255) NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_forge_connection_name` (`name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_forge_discovery` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `connection_id` char(36) NOT NULL,
  `state` varchar(20) NOT NULL,
  `reason` varchar(40) DEFAULT NULL,
  `detail` varchar(2000) DEFAULT NULL,
  `active_key` varchar(36) DEFAULT NULL,
  `requested_at` datetime(6) NOT NULL,
  `requested_by` varchar(255) NOT NULL,
  `claimed_by` varchar(100) DEFAULT NULL,
  `lease_expires_at` datetime(6) DEFAULT NULL,
  `attempts` int NOT NULL,
  `started_at` datetime(6) DEFAULT NULL,
  `finished_at` datetime(6) DEFAULT NULL,
  `namespaces_seen` int NOT NULL,
  `repositories_seen` int NOT NULL,
  `repositories_skipped` int NOT NULL,
  `requests_made` int NOT NULL,
  `rate_limit_wait_seconds` bigint NOT NULL,
  `rate_limit_reset_at` datetime(6) DEFAULT NULL,
  `new_count` int DEFAULT NULL,
  `changed_count` int DEFAULT NULL,
  `gone_count` int DEFAULT NULL,
  `unreadable_namespaces` longtext,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_forge_discovery_active` (`active_key`),
  KEY `idx_forge_discovery_state` (`state`,`requested_at`),
  KEY `idx_forge_discovery_connection` (`connection_id`,`requested_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_forge_import_link` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `repository_id` bigint NOT NULL,
  `connection_id` char(36) NOT NULL,
  `forge_id` varchar(64) NOT NULL,
  `discovery_id` bigint NOT NULL,
  `imported_at` datetime(6) NOT NULL,
  `imported_by` varchar(255) NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_forge_import_link_repository` (`repository_id`),
  KEY `idx_forge_import_link_forge` (`connection_id`,`forge_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_forge_repository` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `connection_id` char(36) NOT NULL,
  `forge_id` varchar(64) NOT NULL,
  `full_path` varchar(1000) NOT NULL,
  `namespace_path` varchar(1000) NOT NULL,
  `personal` bit(1) NOT NULL,
  `name` varchar(255) NOT NULL,
  `default_branch` varchar(255) DEFAULT NULL,
  `archived` bit(1) DEFAULT NULL,
  `fork` bit(1) DEFAULT NULL,
  `visibility` varchar(20) DEFAULT NULL,
  `last_activity_at` datetime(6) DEFAULT NULL,
  `language` varchar(100) DEFAULT NULL,
  `size_bytes` bigint DEFAULT NULL,
  `http_url` varchar(1024) DEFAULT NULL,
  `ssh_url` varchar(1024) DEFAULT NULL,
  `web_url` varchar(1024) DEFAULT NULL,
  `first_seen_by` bigint NOT NULL,
  `first_seen_at` datetime(6) NOT NULL,
  `last_seen_by` bigint NOT NULL,
  `last_seen_at` datetime(6) NOT NULL,
  `changed_by` bigint DEFAULT NULL,
  `change_summary` varchar(1500) DEFAULT NULL,
  `gone_by` bigint DEFAULT NULL,
  `gone_at` datetime(6) DEFAULT NULL,
  `tracked_branches` varchar(2600) DEFAULT NULL,
  `branches_asked` varchar(2600) DEFAULT NULL,
  `branches_read_activity_at` datetime(6) DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_forge_repository` (`connection_id`,`forge_id`),
  KEY `idx_forge_repository_seen` (`connection_id`,`last_seen_by`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_forge_review_reading` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `repository_id` bigint NOT NULL,
  `wanted_branch` varchar(255) NOT NULL,
  `state` varchar(20) NOT NULL,
  `connection_id` char(36) DEFAULT NULL,
  `forge_id` varchar(64) DEFAULT NULL,
  `window_days` int NOT NULL,
  `read_at` datetime(6) DEFAULT NULL,
  `reason` varchar(1000) DEFAULT NULL,
  `evidence` longtext,
  `evidence_sha256` varchar(64) DEFAULT NULL,
  `claimed_until` datetime(6) DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_forge_review_reading` (`repository_id`,`wanted_branch`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_gate_policy` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `target_kind` varchar(20) NOT NULL,
  `target_id` bigint NOT NULL,
  `version` int NOT NULL,
  `is_active` bit(1) DEFAULT NULL,
  `fail_on_severity` varchar(20) DEFAULT NULL,
  `fail_on_kev` bit(1) NOT NULL,
  `fixable_only` bit(1) NOT NULL,
  `include_triaged` bit(1) NOT NULL,
  `include_ai_review` bit(1) NOT NULL,
  `note` text,
  `created_by` varchar(255) DEFAULT NULL,
  `created_at` datetime(6) NOT NULL,
  `fail_on_uncovered_languages` tinyint(1) NOT NULL DEFAULT '0',
  `include_plugins` bit(1) NOT NULL DEFAULT b'0',
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_gate_verdict` (
  `id` char(36) NOT NULL,
  `repo_id` bigint DEFAULT NULL,
  `container_id` bigint DEFAULT NULL,
  `passed` tinyint(1) NOT NULL,
  `evaluated` int NOT NULL,
  `violations` int NOT NULL,
  `critical_count` bigint NOT NULL DEFAULT '0',
  `high_count` bigint NOT NULL DEFAULT '0',
  `medium_count` bigint NOT NULL DEFAULT '0',
  `low_count` bigint NOT NULL DEFAULT '0',
  `fail_on_severity` varchar(20) DEFAULT NULL,
  `policy_source` varchar(32) NOT NULL,
  `policy_version` bigint DEFAULT NULL,
  `relaxations_ignored` tinyint(1) NOT NULL DEFAULT '0',
  `decided_at` datetime(6) NOT NULL,
  `decided_by` varchar(255) DEFAULT NULL,
  `ip_address` varchar(64) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_gate_verdict_decided_at` (`decided_at`),
  KEY `idx_gate_verdict_repo` (`repo_id`,`decided_at`),
  KEY `idx_gate_verdict_container` (`container_id`,`decided_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_git_token` (
  `id` char(36) NOT NULL,
  `name` varchar(255) NOT NULL,
  `host` varchar(255) NOT NULL,
  `username` varchar(255) DEFAULT NULL,
  `token` text NOT NULL,
  `created_at` datetime(6) NOT NULL,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_integration` (
  `integration_key` varchar(64) NOT NULL,
  `enabled` bit(1) NOT NULL,
  `updated_at` datetime(6) DEFAULT NULL,
  `updated_by` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`integration_key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_issue` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `repo_id` bigint DEFAULT NULL,
  `container_id` bigint DEFAULT NULL,
  `fingerprint` varchar(64) NOT NULL,
  `type` varchar(50) NOT NULL,
  `identifier` varchar(255) DEFAULT NULL,
  `package_name` varchar(255) DEFAULT NULL,
  `package_version` varchar(255) DEFAULT NULL,
  `purl` varchar(255) DEFAULT NULL,
  `file_path` varchar(500) DEFAULT NULL,
  `source` varchar(50) DEFAULT NULL,
  `severity` varchar(50) DEFAULT NULL,
  `epss_score` double DEFAULT NULL,
  `is_kev` bit(1) NOT NULL DEFAULT b'0',
  `cvss_score` double DEFAULT NULL,
  `cvss_vector` varchar(255) DEFAULT NULL,
  `fix_state` varchar(50) DEFAULT NULL,
  `fix_versions` varchar(255) DEFAULT NULL,
  `link` varchar(500) DEFAULT NULL,
  `description` text,
  `state` varchar(20) NOT NULL DEFAULT 'open',
  `first_seen_at` datetime(6) NOT NULL,
  `last_seen_at` datetime(6) NOT NULL,
  `resolved_at` datetime(6) DEFAULT NULL,
  `first_seen_scan_id` bigint DEFAULT NULL,
  `last_seen_scan_id` bigint DEFAULT NULL,
  `times_seen` int NOT NULL DEFAULT '1',
  `triage_status` varchar(30) NOT NULL DEFAULT 'under_review',
  `triage_justification` varchar(64) DEFAULT NULL,
  `triage_comment` text,
  `triaged_by` varchar(255) DEFAULT NULL,
  `triaged_at` datetime(6) DEFAULT NULL,
  `triage_expires_at` datetime(6) DEFAULT NULL,
  `is_direct_dependency` bit(1) DEFAULT NULL,
  `line` int DEFAULT NULL,
  `ticket_ref` varchar(64) DEFAULT NULL,
  `ticket_url` varchar(500) DEFAULT NULL,
  `reachability` varchar(16) NOT NULL DEFAULT 'UNKNOWN',
  `reachable_symbols` text,
  `resolution_seconds` bigint DEFAULT NULL,
  `owasp_category` varchar(3) DEFAULT NULL,
  `ticket_attached_by` varchar(255) DEFAULT NULL,
  `tool` varchar(200) DEFAULT NULL,
  `tool_name` varchar(100) DEFAULT NULL,
  `tool_version` varchar(100) DEFAULT NULL,
  `import_source` varchar(40) DEFAULT NULL,
  `sla_breach_signalled_at` datetime(6) DEFAULT NULL,
  `triage_requested_status` varchar(30) DEFAULT NULL,
  `revision` bigint NOT NULL DEFAULT '0',
  `ticket_claimed_by` varchar(64) DEFAULT NULL,
  `ticket_claim_until` datetime(6) DEFAULT NULL,
  `triage_rule_id` bigint DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_issue_fingerprint` (`fingerprint`),
  KEY `idx_issue_state_repo` (`state`,`repo_id`),
  KEY `idx_issue_state_container` (`state`,`container_id`),
  KEY `idx_issue_identifier` (`identifier`),
  KEY `fk_issue_repo` (`repo_id`),
  KEY `fk_issue_container` (`container_id`),
  KEY `fk_issue_first_scan` (`first_seen_scan_id`),
  KEY `fk_issue_last_scan` (`last_seen_scan_id`),
  KEY `idx_issue_ticket_ref` (`ticket_ref`),
  KEY `idx_issue_triage_expires_at` (`triage_expires_at`),
  KEY `idx_issue_triage_rule` (`triage_rule_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_issue_ticket` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `issue_id` bigint NOT NULL,
  `provider` varchar(32) NOT NULL,
  `ticket_key` varchar(128) NOT NULL,
  `ticket_url` varchar(512) NOT NULL,
  `status` varchar(64) NOT NULL,
  `created_at` datetime(6) NOT NULL,
  `updated_at` datetime(6) NOT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_issue_ticket_issue_id` (`issue_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_issue_triage_event` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `issue_id` bigint NOT NULL,
  `from_status` varchar(30) NOT NULL,
  `to_status` varchar(30) NOT NULL,
  `justification` varchar(64) DEFAULT NULL,
  `comment` longtext,
  `actor` varchar(255) DEFAULT NULL,
  `origin` varchar(20) NOT NULL,
  `occurred_at` datetime(6) NOT NULL,
  `expires_at` datetime(6) DEFAULT NULL,
  `scan_id` bigint DEFAULT NULL,
  `previous_resolved_at` datetime(6) DEFAULT NULL,
  `requested_status` varchar(30) DEFAULT NULL,
  `rule_id` bigint DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_triage_event_issue` (`issue_id`,`occurred_at`,`id`),
  KEY `fk_triage_event_scan` (`scan_id`),
  KEY `idx_triage_event_rule` (`rule_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_leader_lease` (
  `name` varchar(64) NOT NULL,
  `holder` varchar(64) DEFAULT NULL,
  `acquired_at` datetime(6) DEFAULT NULL,
  `expires_at` datetime(6) DEFAULT NULL,
  `updated_at` datetime(6) NOT NULL,
  PRIMARY KEY (`name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_license_policy` (
  `id` bigint NOT NULL,
  `disallowed_categories` varchar(255) NOT NULL DEFAULT 'STRONG_COPYLEFT,FORBIDDEN',
  `allowed_licenses` text,
  `disallowed_licenses` text,
  `updated_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_login_attempt` (
  `id` char(36) NOT NULL,
  `counter_key` varchar(255) NOT NULL,
  `occurred_at` datetime(6) NOT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_login_attempt_key` (`counter_key`,`occurred_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_mfa_challenge` (
  `token_hash` varchar(64) NOT NULL,
  `user_id` bigint NOT NULL,
  `expires_at` datetime(6) NOT NULL,
  `attempts` int NOT NULL DEFAULT '0',
  `user_agent` varchar(255) DEFAULT NULL,
  `ip_address` varchar(64) DEFAULT NULL,
  PRIMARY KEY (`token_hash`),
  KEY `idx_mfa_challenge_expires` (`expires_at`),
  KEY `fk_mfa_challenge_user` (`user_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_one_shot_job` (
  `name` varchar(64) NOT NULL,
  `ran_at` datetime(6) NOT NULL,
  PRIMARY KEY (`name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_outbox_message` (
  `id` char(36) NOT NULL,
  `message_type` varchar(50) NOT NULL,
  `payload` longtext NOT NULL,
  `status` varchar(20) NOT NULL,
  `attempts` int NOT NULL,
  `next_attempt_at` datetime(6) DEFAULT NULL,
  `last_error` text,
  `created_at` datetime(6) NOT NULL,
  `sent_at` datetime(6) DEFAULT NULL,
  `team_id` bigint DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_outbox_due` (`status`,`next_attempt_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_owasp_weekly_coverage` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `week_start` datetime(6) NOT NULL,
  `target_kind` varchar(16) NOT NULL,
  `target_id` bigint NOT NULL,
  `category` varchar(3) NOT NULL,
  `state` varchar(16) NOT NULL,
  `open_count` bigint NOT NULL,
  `settled_count` bigint NOT NULL,
  `captured_at` datetime(6) NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_owasp_weekly_coverage` (`week_start`,`target_kind`,`target_id`,`category`),
  KEY `idx_owasp_weekly_coverage_target` (`target_kind`,`target_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_plugin` (
  `id` varchar(40) NOT NULL,
  `name` varchar(100) NOT NULL,
  `manifest_digest` varchar(64) NOT NULL,
  `enabled` bit(1) NOT NULL,
  `created_at` datetime(6) NOT NULL,
  `created_by` varchar(255) NOT NULL,
  `updated_at` datetime(6) NOT NULL,
  `updated_by` varchar(255) NOT NULL,
  `unsigned_waiver` varchar(500) DEFAULT NULL,
  `unsigned_waived_by` varchar(255) DEFAULT NULL,
  `unsigned_waived_at` datetime(6) DEFAULT NULL,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_plugin_activation` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `plugin_id` varchar(40) NOT NULL,
  `project_id` bigint NOT NULL,
  `activated_at` datetime(6) NOT NULL,
  `activated_by` varchar(255) NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_plugin_activation` (`plugin_id`,`project_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_plugin_manifest` (
  `digest` varchar(64) NOT NULL,
  `plugin_id` varchar(40) NOT NULL,
  `manifest` longtext NOT NULL,
  `created_at` datetime(6) NOT NULL,
  PRIMARY KEY (`digest`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_processed_message` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `message_id` varchar(64) NOT NULL,
  `message_type` varchar(50) NOT NULL,
  `agent_id` char(36) DEFAULT NULL,
  `processed_at` datetime(6) NOT NULL,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_project` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `solution_id` bigint NOT NULL,
  `name` varchar(100) NOT NULL,
  `description` varchar(255) DEFAULT NULL,
  `created_at` datetime(6) NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_project_solution_name` (`solution_id`,`name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_rate_window` (
  `window_key` varchar(120) NOT NULL,
  `hits` int NOT NULL,
  `expires_at` datetime(6) NOT NULL,
  PRIMARY KEY (`window_key`),
  KEY `idx_rate_window_expires` (`expires_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_report_document` (
  `run_id` bigint NOT NULL,
  `content` longblob NOT NULL,
  `sha256` varchar(64) NOT NULL,
  `size_bytes` bigint NOT NULL,
  `created_at` datetime(6) NOT NULL,
  PRIMARY KEY (`run_id`),
  KEY `idx_report_document_created` (`created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_report_export` (
  `run_id` bigint NOT NULL,
  `content` longblob NOT NULL,
  `sha256` varchar(64) NOT NULL,
  `size_bytes` bigint NOT NULL,
  `created_at` datetime(6) NOT NULL,
  PRIMARY KEY (`run_id`),
  KEY `idx_report_export_created` (`created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_report_plugin` (
  `id` varchar(40) NOT NULL,
  `name` varchar(100) NOT NULL,
  `approved_digest` varchar(64) DEFAULT NULL,
  `pending_digest` varchar(64) DEFAULT NULL,
  `enabled` bit(1) NOT NULL,
  `revision` bigint NOT NULL,
  `created_at` datetime(6) NOT NULL,
  `created_by` varchar(255) NOT NULL,
  `updated_at` datetime(6) NOT NULL,
  `updated_by` varchar(255) NOT NULL,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_report_plugin_activation` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `plugin_id` varchar(40) NOT NULL,
  `project_id` bigint NOT NULL,
  `activated_at` datetime(6) NOT NULL,
  `activated_by` varchar(255) NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_report_plugin_activation` (`plugin_id`,`project_id`),
  KEY `idx_report_plugin_activation_project` (`project_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_report_plugin_manifest` (
  `digest` varchar(64) NOT NULL,
  `plugin_id` varchar(40) NOT NULL,
  `manifest` longtext NOT NULL,
  `status` varchar(20) NOT NULL,
  `registered_at` datetime(6) NOT NULL,
  `registered_by` varchar(255) NOT NULL,
  `registered_by_id` bigint NOT NULL,
  `approved_at` datetime(6) DEFAULT NULL,
  `approved_by` varchar(255) DEFAULT NULL,
  `approved_by_id` bigint DEFAULT NULL,
  `approval_four_eyes` bit(1) DEFAULT NULL,
  `withdrawn_at` datetime(6) DEFAULT NULL,
  `withdrawn_by` varchar(255) DEFAULT NULL,
  `withdrawal_justification` varchar(500) DEFAULT NULL,
  PRIMARY KEY (`digest`),
  KEY `idx_report_plugin_manifest_plugin` (`plugin_id`,`registered_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_report_run` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `project_id` bigint NOT NULL,
  `project_name` varchar(255) DEFAULT NULL,
  `plugin_id` varchar(40) NOT NULL,
  `state` varchar(20) NOT NULL,
  `reason` varchar(40) DEFAULT NULL,
  `detail` varchar(2000) DEFAULT NULL,
  `active_key` varchar(80) DEFAULT NULL,
  `requested_at` datetime(6) NOT NULL,
  `requested_by` varchar(255) NOT NULL,
  `requested_by_id` bigint NOT NULL,
  `requester_locale` varchar(35) DEFAULT NULL,
  `claimed_by` varchar(100) DEFAULT NULL,
  `lease_expires_at` datetime(6) DEFAULT NULL,
  `started_at` datetime(6) DEFAULT NULL,
  `exported_at` datetime(6) DEFAULT NULL,
  `finished_at` datetime(6) DEFAULT NULL,
  `manifest_digest` varchar(64) DEFAULT NULL,
  `image_digest` varchar(71) DEFAULT NULL,
  `signer_identity` varchar(500) DEFAULT NULL,
  `signer_issuer` varchar(500) DEFAULT NULL,
  `signer_key_sha256` varchar(64) DEFAULT NULL,
  `export_schema_version` varchar(10) DEFAULT NULL,
  `export_sha256` varchar(64) DEFAULT NULL,
  `export_size` bigint DEFAULT NULL,
  `exit_code` int DEFAULT NULL,
  `output_size` bigint DEFAULT NULL,
  `output_sha256` varchar(64) DEFAULT NULL,
  `product_version` varchar(100) DEFAULT NULL,
  `output_media_type` varchar(120) DEFAULT NULL,
  `signing_key_id` varchar(64) DEFAULT NULL,
  `package_sha256` varchar(64) DEFAULT NULL,
  `export_targets` longtext,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_report_run_active` (`active_key`),
  KEY `idx_report_run_state` (`state`,`requested_at`),
  KEY `idx_report_run_project` (`project_id`,`requested_at`),
  KEY `idx_report_run_package` (`package_sha256`),
  KEY `idx_report_run_output` (`output_sha256`),
  KEY `idx_report_run_manifest` (`manifest_digest`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_repository` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `url` varchar(255) NOT NULL,
  `branch` varchar(255) NOT NULL,
  `sub_path` varchar(255) DEFAULT NULL,
  `name` varchar(255) DEFAULT NULL,
  `scan_interval_minutes` int DEFAULT NULL,
  `scan_cron` varchar(255) DEFAULT NULL,
  `required_agent_label` varchar(255) DEFAULT NULL,
  `last_scheduled_scan_at` datetime(6) DEFAULT NULL,
  `ssh_key_id` char(36) DEFAULT NULL,
  `tier` varchar(32) NOT NULL DEFAULT 'TIER_2_BUSINESS_OPERATIONAL',
  `badge_token` varchar(64) DEFAULT NULL,
  `in_certified_scope` tinyint(1) NOT NULL DEFAULT '0',
  `https_token_id` char(36) DEFAULT NULL,
  `project_id` bigint DEFAULT NULL,
  `scan_manual_only` tinyint(1) NOT NULL DEFAULT '0',
  `url_identity` varchar(255) DEFAULT NULL,
  `identity_guard` varchar(64) DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `idx_repository_badge_token` (`badge_token`),
  UNIQUE KEY `uq_repository_identity_guard` (`identity_guard`),
  KEY `fk_repository_ssh_key` (`ssh_key_id`),
  KEY `fk_repository_https_token` (`https_token_id`),
  KEY `idx_repository_project` (`project_id`),
  KEY `idx_repository_url_identity` (`url_identity`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_sarif_import` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `source_id` bigint NOT NULL,
  `source_slug` varchar(40) NOT NULL,
  `repo_id` bigint NOT NULL,
  `tools` varchar(1000) NOT NULL,
  `document_sha256` varchar(64) NOT NULL,
  `results_count` int NOT NULL,
  `created_count` int NOT NULL,
  `resolved_count` int NOT NULL,
  `reopened_count` int NOT NULL,
  `imported_at` datetime(6) NOT NULL,
  `imported_by` varchar(255) NOT NULL,
  `api_key_id` char(36) NOT NULL,
  `tool_keys` longtext,
  PRIMARY KEY (`id`),
  KEY `idx_sarif_import_repo` (`repo_id`,`imported_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_sarif_source` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `slug` varchar(40) NOT NULL,
  `name` varchar(100) NOT NULL,
  `api_key_id` char(36) NOT NULL,
  `project_id` bigint DEFAULT NULL,
  `repository_id` bigint DEFAULT NULL,
  `tools` varchar(1000) NOT NULL,
  `enabled` bit(1) NOT NULL,
  `created_at` datetime(6) NOT NULL,
  `created_by` varchar(255) NOT NULL,
  `kinds` varchar(100) NOT NULL DEFAULT 'sarif',
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_sarif_source_slug` (`slug`),
  UNIQUE KEY `uq_sarif_source_key` (`api_key_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_scan` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `branch` varchar(255) NOT NULL,
  `sub_path` varchar(255) DEFAULT NULL,
  `status` varchar(255) NOT NULL,
  `sbom` longtext,
  `cves` longtext,
  `summary` longtext,
  `duration_ms` bigint DEFAULT NULL,
  `findings_count` int NOT NULL DEFAULT '0',
  `new_issues_count` int NOT NULL DEFAULT '0',
  `resolved_issues_count` int NOT NULL DEFAULT '0',
  `error` text,
  `created_at` datetime(6) NOT NULL,
  `version` varchar(255) DEFAULT NULL,
  `project_type` varchar(255) DEFAULT NULL,
  `repo_id` bigint DEFAULT NULL,
  `container_id` bigint DEFAULT NULL,
  `required_agent_label` varchar(255) DEFAULT NULL,
  `claimed_by` varchar(64) DEFAULT NULL,
  `claimed_at` datetime(6) DEFAULT NULL,
  `lease_expires_at` datetime(6) DEFAULT NULL,
  `attempts` int NOT NULL DEFAULT '0',
  `plugin_steps` longtext,
  `not_before` datetime(6) DEFAULT NULL,
  `examined_types` varchar(255) DEFAULT NULL,
  `detected_languages` varchar(512) DEFAULT NULL,
  `sast_languages` varchar(512) DEFAULT NULL,
  `has_sbom` bit(1) GENERATED ALWAYS AS ((`sbom` is not null)) STORED,
  `scanned_commit` varchar(64) DEFAULT NULL,
  `scanned_image_digest` varchar(128) DEFAULT NULL,
  `evidence_reported` bit(1) NOT NULL DEFAULT b'0',
  PRIMARY KEY (`id`),
  KEY `idx_scan_queue` (`status`,`required_agent_label`,`created_at`,`id`),
  KEY `idx_scan_repo` (`repo_id`,`id`),
  KEY `idx_scan_container` (`container_id`,`id`),
  KEY `idx_scan_created` (`created_at`,`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_scan_evidence` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `scan_id` bigint NOT NULL,
  `tool` varchar(32) NOT NULL,
  `image_ref` varchar(512) NOT NULL,
  `image_digest` varchar(128) DEFAULT NULL,
  `tool_version` varchar(128) DEFAULT NULL,
  `started_at` datetime(6) NOT NULL,
  `ended_at` datetime(6) NOT NULL,
  `exit_code` int DEFAULT NULL,
  `details` longtext,
  `raw` longblob,
  `raw_sha256` varchar(64) DEFAULT NULL,
  `raw_bytes` bigint DEFAULT NULL,
  `raw_absent_reason` varchar(512) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_scan_evidence_scan` (`scan_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_semgrep_rule_set` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `name` varchar(255) NOT NULL,
  `files` longtext NOT NULL,
  `content_hash` varchar(64) NOT NULL,
  `rule_count` int NOT NULL,
  `file_count` int NOT NULL,
  `size_bytes` bigint NOT NULL,
  `is_active` bit(1) DEFAULT NULL,
  `uploaded_by` varchar(255) DEFAULT NULL,
  `uploaded_at` datetime(6) NOT NULL,
  `activation_note` text,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_semgrep_rule_set_active` (`is_active`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_session` (
  `token_hash` varchar(64) NOT NULL,
  `user_id` bigint NOT NULL,
  `created_at` datetime(6) NOT NULL,
  `last_seen_at` datetime(6) NOT NULL,
  `expires_at` datetime(6) NOT NULL,
  `user_agent` varchar(255) DEFAULT NULL,
  `ip_address` varchar(64) DEFAULT NULL,
  PRIMARY KEY (`token_hash`),
  KEY `fk_session_user` (`user_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_setting` (
  `key` varchar(255) NOT NULL,
  `value` text,
  PRIMARY KEY (`key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_siem_config` (
  `id` bigint NOT NULL,
  `enabled` tinyint(1) NOT NULL DEFAULT '0',
  `protocol` varchar(16) NOT NULL DEFAULT 'WEBHOOK',
  `endpoint` varchar(1024) DEFAULT NULL,
  `auth_header` varchar(2048) DEFAULT NULL,
  `min_severity` varchar(32) NOT NULL DEFAULT 'HIGH',
  `created_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  `tls_ca_pem` longtext,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_sign_in_client` (
  `client_key` varchar(64) NOT NULL,
  `account_id` bigint NOT NULL,
  `last_signed_in_at` datetime(6) NOT NULL,
  PRIMARY KEY (`client_key`),
  KEY `idx_sign_in_client_seen` (`last_signed_in_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_solution` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `name` varchar(100) NOT NULL,
  `description` varchar(255) DEFAULT NULL,
  `created_at` datetime(6) NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_solution_name` (`name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_ssh_key` (
  `id` char(36) NOT NULL,
  `name` varchar(255) NOT NULL,
  `private_key` text NOT NULL,
  `public_key` text,
  `created_at` datetime(6) NOT NULL,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_team` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `name` varchar(100) NOT NULL,
  `description` varchar(255) DEFAULT NULL,
  `created_at` datetime(6) NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `name` (`name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_team_member` (
  `team_id` bigint NOT NULL,
  `user_id` bigint NOT NULL,
  `origin` varchar(16) NOT NULL DEFAULT 'manual',
  PRIMARY KEY (`team_id`,`user_id`),
  KEY `idx_team_member_user` (`user_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_team_target` (
  `team_id` bigint NOT NULL,
  `target_kind` varchar(20) NOT NULL,
  `target_id` bigint NOT NULL,
  PRIMARY KEY (`team_id`,`target_kind`,`target_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_team_webhook` (
  `team_id` bigint NOT NULL,
  `url` varchar(500) NOT NULL,
  PRIMARY KEY (`team_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_test_report_import` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `source_id` bigint NOT NULL,
  `source_slug` varchar(40) NOT NULL,
  `repo_id` bigint NOT NULL,
  `format` varchar(20) NOT NULL,
  `documents_count` int NOT NULL,
  `suites_count` int NOT NULL,
  `tests_count` int NOT NULL,
  `failures_count` int NOT NULL,
  `errors_count` int NOT NULL,
  `skipped_count` int NOT NULL,
  `commit_sha` varchar(64) DEFAULT NULL,
  `branch_name` varchar(255) DEFAULT NULL,
  `document_sha256` varchar(64) NOT NULL,
  `imported_at` datetime(6) NOT NULL,
  `imported_by` varchar(255) NOT NULL,
  `api_key_id` char(36) NOT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_test_report_import_repo` (`repo_id`,`imported_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_test_suite_result` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `import_id` bigint NOT NULL,
  `name` varchar(500) NOT NULL,
  `tests_count` int NOT NULL,
  `failures_count` int NOT NULL,
  `errors_count` int NOT NULL,
  `skipped_count` int NOT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_test_suite_result_import` (`import_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_threat_intel_feed` (
  `cve_id` varchar(64) NOT NULL,
  `is_kev` tinyint(1) NOT NULL DEFAULT '0',
  `date_added` timestamp NULL DEFAULT NULL,
  `updated_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`cve_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_threat_intel_sync` (
  `id` bigint NOT NULL,
  `last_synced_at` timestamp NULL DEFAULT NULL,
  `cve_count` bigint NOT NULL DEFAULT '0',
  `kev_count` bigint NOT NULL DEFAULT '0',
  `status` varchar(32) NOT NULL DEFAULT 'SYNCED',
  `kev_catalog_version` varchar(32) DEFAULT NULL,
  `kev_released_at` datetime(6) DEFAULT NULL,
  `last_attempt_at` datetime(6) DEFAULT NULL,
  `last_error` varchar(500) DEFAULT NULL,
  `epss_status` varchar(32) NOT NULL DEFAULT 'NEVER_SYNCED',
  `epss_synced_at` datetime(6) DEFAULT NULL,
  `epss_model_version` varchar(32) DEFAULT NULL,
  `epss_score_date` datetime(6) DEFAULT NULL,
  `epss_count` bigint NOT NULL DEFAULT '0',
  `epss_generation` bigint DEFAULT NULL,
  `epss_attempt_at` datetime(6) DEFAULT NULL,
  `epss_lease_until` datetime(6) DEFAULT NULL,
  `epss_claim` bigint DEFAULT NULL,
  `epss_error` varchar(500) DEFAULT NULL,
  `epss_previous_generation` bigint DEFAULT NULL,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_triage_rule` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `state` varchar(20) NOT NULL,
  `finding_type` varchar(50) NOT NULL,
  `identifier` varchar(255) DEFAULT NULL,
  `path_glob` varchar(500) NOT NULL,
  `tool` varchar(200) DEFAULT NULL,
  `repository_id` bigint DEFAULT NULL,
  `project_id` bigint DEFAULT NULL,
  `status` varchar(30) NOT NULL,
  `justification` varchar(64) DEFAULT NULL,
  `comment` longtext NOT NULL,
  `expires_at` datetime(6) NOT NULL,
  `proposed_by` varchar(255) NOT NULL,
  `proposed_by_id` bigint DEFAULT NULL,
  `proposed_at` datetime(6) NOT NULL,
  `approved_by` varchar(255) DEFAULT NULL,
  `approved_at` datetime(6) DEFAULT NULL,
  `ended_by` varchar(255) DEFAULT NULL,
  `ended_at` datetime(6) DEFAULT NULL,
  `ended_reason` longtext,
  `revision` bigint NOT NULL DEFAULT '0',
  PRIMARY KEY (`id`),
  KEY `idx_triage_rule_repository` (`repository_id`,`state`),
  KEY `idx_triage_rule_project` (`project_id`,`state`),
  KEY `idx_triage_rule_state` (`state`,`expires_at`),
  CONSTRAINT `ck_triage_rule_one_scope` CHECK ((((`repository_id` is not null) and (`project_id` is null)) or ((`repository_id` is null) and (`project_id` is not null))))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_user` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `username` varchar(255) NOT NULL,
  `email` varchar(255) DEFAULT NULL,
  `password` varchar(255) DEFAULT NULL,
  `display_name` varchar(255) DEFAULT NULL,
  `avatar_url` varchar(255) DEFAULT NULL,
  `role` varchar(255) NOT NULL,
  `is_active` bit(1) NOT NULL,
  `github_id` varchar(255) DEFAULT NULL,
  `keycloak_id` varchar(255) DEFAULT NULL,
  `created_at` datetime(6) NOT NULL,
  `updated_at` datetime(6) NOT NULL,
  `must_change_password` bit(1) NOT NULL,
  `mfa_enabled` tinyint(1) NOT NULL DEFAULT '0',
  `totp_secret` text,
  `mfa_backup_codes` text,
  `totp_last_step` bigint DEFAULT NULL,
  `scim_lowered_from` varchar(32) DEFAULT NULL,
  `scim_managed` bit(1) NOT NULL DEFAULT b'0',
  PRIMARY KEY (`id`),
  UNIQUE KEY `username` (`username`),
  UNIQUE KEY `email` (`email`),
  UNIQUE KEY `github_id` (`github_id`),
  UNIQUE KEY `keycloak_id` (`keycloak_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_user_target` (
  `user_id` bigint NOT NULL,
  `target_kind` varchar(20) NOT NULL,
  `target_id` bigint NOT NULL,
  PRIMARY KEY (`user_id`,`target_kind`,`target_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `t_webhook_delivery` (
  `body_hash` varchar(64) NOT NULL,
  `provider` varchar(16) NOT NULL,
  `received_at` datetime(6) NOT NULL,
  PRIMARY KEY (`body_hash`),
  KEY `idx_webhook_delivery_received` (`received_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

alter table `t_account_administration` add CONSTRAINT `fk_account_administration_account` FOREIGN KEY (`account_id`) REFERENCES `t_user` (`id`) ON DELETE CASCADE;
alter table `t_account_administration` add CONSTRAINT `fk_account_administration_administrator` FOREIGN KEY (`administrator_id`) REFERENCES `t_user` (`id`) ON DELETE CASCADE;
alter table `t_account_request` add CONSTRAINT `fk_account_request_account` FOREIGN KEY (`account_id`) REFERENCES `t_user` (`id`) ON DELETE CASCADE;
alter table `t_account_request` add CONSTRAINT `fk_account_request_requester` FOREIGN KEY (`requested_by_id`) REFERENCES `t_user` (`id`) ON DELETE CASCADE;
alter table `t_agent` add CONSTRAINT `fk_agent_api_key` FOREIGN KEY (`api_key_id`) REFERENCES `t_api_key` (`id`) ON DELETE SET NULL;
alter table `t_ai_review_result` add CONSTRAINT `fk_ai_review_scan` FOREIGN KEY (`scan_id`) REFERENCES `t_scan` (`id`) ON DELETE CASCADE;
alter table `t_api_contract` add CONSTRAINT `fk_api_contract_repository` FOREIGN KEY (`repository_id`) REFERENCES `t_repository` (`id`) ON DELETE CASCADE;
alter table `t_api_contract` add CONSTRAINT `fk_api_contract_scan` FOREIGN KEY (`scan_id`) REFERENCES `t_scan` (`id`) ON DELETE CASCADE;
alter table `t_api_endpoint` add CONSTRAINT `fk_api_endpoint_repository` FOREIGN KEY (`repository_id`) REFERENCES `t_repository` (`id`) ON DELETE CASCADE;
alter table `t_api_endpoint` add CONSTRAINT `fk_api_endpoint_scan` FOREIGN KEY (`scan_id`) REFERENCES `t_scan` (`id`) ON DELETE CASCADE;
alter table `t_api_key` add CONSTRAINT `fk_api_key_owner` FOREIGN KEY (`owner_user_id`) REFERENCES `t_user` (`id`) ON DELETE CASCADE;
alter table `t_component` add CONSTRAINT `fk_component_scan` FOREIGN KEY (`scan_id`) REFERENCES `t_scan` (`id`) ON DELETE CASCADE;
alter table `t_container` add CONSTRAINT `fk_container_project` FOREIGN KEY (`project_id`) REFERENCES `t_project` (`id`) ON DELETE SET NULL;
alter table `t_finding` add CONSTRAINT `fk_finding_issue` FOREIGN KEY (`issue_id`) REFERENCES `t_issue` (`id`) ON DELETE SET NULL;
alter table `t_finding` add CONSTRAINT `fk_finding_scan` FOREIGN KEY (`scan_id`) REFERENCES `t_scan` (`id`) ON DELETE CASCADE;
alter table `t_gate_verdict` add CONSTRAINT `fk_gate_verdict_container` FOREIGN KEY (`container_id`) REFERENCES `t_container` (`id`) ON DELETE CASCADE;
alter table `t_gate_verdict` add CONSTRAINT `fk_gate_verdict_repo` FOREIGN KEY (`repo_id`) REFERENCES `t_repository` (`id`) ON DELETE CASCADE;
alter table `t_issue` add CONSTRAINT `fk_issue_container` FOREIGN KEY (`container_id`) REFERENCES `t_container` (`id`) ON DELETE CASCADE;
alter table `t_issue` add CONSTRAINT `fk_issue_first_scan` FOREIGN KEY (`first_seen_scan_id`) REFERENCES `t_scan` (`id`) ON DELETE SET NULL;
alter table `t_issue` add CONSTRAINT `fk_issue_last_scan` FOREIGN KEY (`last_seen_scan_id`) REFERENCES `t_scan` (`id`) ON DELETE SET NULL;
alter table `t_issue` add CONSTRAINT `fk_issue_repo` FOREIGN KEY (`repo_id`) REFERENCES `t_repository` (`id`) ON DELETE CASCADE;
alter table `t_issue` add CONSTRAINT `fk_issue_triage_rule` FOREIGN KEY (`triage_rule_id`) REFERENCES `t_triage_rule` (`id`);
alter table `t_issue_ticket` add CONSTRAINT `fk_issue_ticket_issue` FOREIGN KEY (`issue_id`) REFERENCES `t_issue` (`id`) ON DELETE CASCADE;
alter table `t_issue_triage_event` add CONSTRAINT `fk_triage_event_issue` FOREIGN KEY (`issue_id`) REFERENCES `t_issue` (`id`) ON DELETE CASCADE;
alter table `t_issue_triage_event` add CONSTRAINT `fk_triage_event_rule` FOREIGN KEY (`rule_id`) REFERENCES `t_triage_rule` (`id`);
alter table `t_issue_triage_event` add CONSTRAINT `fk_triage_event_scan` FOREIGN KEY (`scan_id`) REFERENCES `t_scan` (`id`) ON DELETE SET NULL;
alter table `t_mfa_challenge` add CONSTRAINT `fk_mfa_challenge_user` FOREIGN KEY (`user_id`) REFERENCES `t_user` (`id`) ON DELETE CASCADE;
alter table `t_project` add CONSTRAINT `fk_project_solution` FOREIGN KEY (`solution_id`) REFERENCES `t_solution` (`id`) ON DELETE RESTRICT;
alter table `t_repository` add CONSTRAINT `fk_repository_https_token` FOREIGN KEY (`https_token_id`) REFERENCES `t_git_token` (`id`) ON DELETE SET NULL;
alter table `t_repository` add CONSTRAINT `fk_repository_project` FOREIGN KEY (`project_id`) REFERENCES `t_project` (`id`) ON DELETE SET NULL;
alter table `t_repository` add CONSTRAINT `fk_repository_ssh_key` FOREIGN KEY (`ssh_key_id`) REFERENCES `t_ssh_key` (`id`) ON DELETE SET NULL;
alter table `t_scan` add CONSTRAINT `fk_scan_container` FOREIGN KEY (`container_id`) REFERENCES `t_container` (`id`) ON DELETE CASCADE;
alter table `t_scan` add CONSTRAINT `fk_scan_repo` FOREIGN KEY (`repo_id`) REFERENCES `t_repository` (`id`) ON DELETE CASCADE;
alter table `t_scan_evidence` add CONSTRAINT `fk_scan_evidence_scan` FOREIGN KEY (`scan_id`) REFERENCES `t_scan` (`id`) ON DELETE CASCADE;
alter table `t_session` add CONSTRAINT `fk_session_user` FOREIGN KEY (`user_id`) REFERENCES `t_user` (`id`) ON DELETE CASCADE;
alter table `t_team_member` add CONSTRAINT `fk_team_member_team` FOREIGN KEY (`team_id`) REFERENCES `t_team` (`id`) ON DELETE CASCADE;
alter table `t_team_member` add CONSTRAINT `fk_team_member_user` FOREIGN KEY (`user_id`) REFERENCES `t_user` (`id`) ON DELETE CASCADE;
alter table `t_team_target` add CONSTRAINT `fk_team_target_team` FOREIGN KEY (`team_id`) REFERENCES `t_team` (`id`) ON DELETE CASCADE;
alter table `t_team_webhook` add CONSTRAINT `fk_team_webhook_team` FOREIGN KEY (`team_id`) REFERENCES `t_team` (`id`) ON DELETE CASCADE;
alter table `t_user_target` add CONSTRAINT `fk_user_target_user` FOREIGN KEY (`user_id`) REFERENCES `t_user` (`id`) ON DELETE CASCADE;

insert into `t_audit_chain_head` (`id`) values
    ('1');
insert into `t_integration` (`integration_key`, `enabled`, `updated_at`, `updated_by`) values
    ('ai.ollama', b'1', NULL, NULL),
    ('ai.openai', b'1', NULL, NULL),
    ('forge.github', b'1', NULL, NULL),
    ('forge.gitlab', b'1', NULL, NULL),
    ('notification.discord', b'1', NULL, NULL),
    ('notification.mail', b'1', NULL, NULL),
    ('notification.slack', b'1', NULL, NULL),
    ('notification.teams', b'1', NULL, NULL),
    ('notification.webhook', b'1', NULL, NULL),
    ('siem.syslog_tcp', b'1', NULL, NULL),
    ('siem.syslog_tls', b'1', NULL, NULL),
    ('siem.syslog_udp', b'1', NULL, NULL),
    ('siem.webhook', b'1', NULL, NULL),
    ('tracker.github', b'1', NULL, NULL),
    ('tracker.gitlab', b'1', NULL, NULL),
    ('tracker.jira', b'1', NULL, NULL),
    ('tracker.servicenow', b'1', NULL, NULL);
insert into `t_license_policy` (`id`, `disallowed_categories`, `allowed_licenses`, `disallowed_licenses`, `updated_at`) values
    ('1', 'STRONG_COPYLEFT,FORBIDDEN', '', '', current_timestamp(6));
insert into `t_threat_intel_sync` (`id`, `last_synced_at`, `cve_count`, `kev_count`, `status`, `kev_catalog_version`, `kev_released_at`, `last_attempt_at`, `last_error`, `epss_status`, `epss_synced_at`, `epss_model_version`, `epss_score_date`, `epss_count`, `epss_generation`, `epss_attempt_at`, `epss_lease_until`, `epss_claim`, `epss_error`, `epss_previous_generation`) values
    ('1', NULL, '0', '0', 'NEVER_SYNCED', NULL, NULL, NULL, NULL, 'NEVER_SYNCED', NULL, NULL, NULL, '0', NULL, NULL, NULL, NULL, NULL, NULL);
