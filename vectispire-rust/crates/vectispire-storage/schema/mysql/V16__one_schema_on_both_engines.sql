-- Four places where MySQL held less than PostgreSQL does, or held it differently, closed so that a
-- value one engine keeps is a value the other keeps (`catalogue/admitted-differences.txt` named each).
--
-- 1. The five tables the common migrations created took **the database's** character set and collation:
--    their `create table` wrote none, where the baseline writes `utf8mb4` / `utf8mb4_0900_ai_ci` on every
--    table. In a database created as `latin1`, an ASVS decision's comment lost every character outside
--    it; under another collation the first join by name to a baseline table was refused. The migrator
--    now writes the options itself on every `create table` (`script::with_table_options`); this brings
--    the tables already created to what the others are. A table already there is rebuilt as it was.
alter table t_schema_milestone convert to character set utf8mb4 collate utf8mb4_0900_ai_ci;
alter table t_administrator_removal convert to character set utf8mb4 collate utf8mb4_0900_ai_ci;
alter table t_audit_anchor convert to character set utf8mb4 collate utf8mb4_0900_ai_ci;
alter table t_project_asvs_config convert to character set utf8mb4 collate utf8mb4_0900_ai_ci;
alter table t_project_asvs_entry convert to character set utf8mb4 collate utf8mb4_0900_ai_ci;

-- 2. Java's `text` holds 65 535 bytes here and has no bound on PostgreSQL. Every session is strict, so a
--    longer value was refused, never cut — but refused on MySQL only: an AI review not recorded, a scan
--    whose failure could not be written and so never left `RUNNING`. `longtext`, what `${text}` already
--    means in every Rust migration.
--    **Not** `t_issue` and `t_finding` (`description`, `triage_comment`, `reachable_symbols`): the domain
--    bounds what it writes there under the limit, nothing writes `reachable_symbols` any more, and
--    changing a column's type copies the table — the two largest of an installation, for no value they
--    can hold today.
alter table t_ai_review_result modify prompt longtext not null, modify response longtext;
alter table t_control_declaration modify justification longtext, modify external_evidence longtext;
alter table t_gate_policy modify note longtext;
alter table t_git_token modify token longtext not null;
alter table t_license_policy modify allowed_licenses longtext, modify disallowed_licenses longtext;
alter table t_outbox_message modify last_error longtext;
alter table t_scan modify error longtext;
alter table t_semgrep_rule_set modify activation_note longtext;
alter table t_setting modify value longtext;
alter table t_ssh_key modify private_key longtext not null, modify public_key longtext;
alter table t_user modify totp_secret longtext, modify mfa_backup_codes longtext;

-- 3. Six instants Java declared `timestamp`: whole seconds, nothing after 19 January 2038, where every
--    other instant is `datetime(6)` and PostgreSQL keeps microseconds. The session is UTC
--    (`Database::connect`), so the conversion keeps each instant. The storage writes every one of these
--    itself, on both engines — so the two defaults PostgreSQL never had go, and so does `on update`,
--    which made MySQL alone move `t_siem_config.updated_at` on a write that did not name it.
alter table t_license_policy modify updated_at datetime(6) not null;
alter table t_siem_config
    modify created_at datetime(6) not null default current_timestamp(6),
    modify updated_at datetime(6) not null default current_timestamp(6);
alter table t_threat_intel_feed modify date_added datetime(6), modify updated_at datetime(6) not null;
alter table t_threat_intel_sync modify last_synced_at datetime(6);

-- 4. A Git branch is its bytes: `Release` and `release` are two branches, of two histories. Under the
--    table's collation they were one key, so the change-review reading of one was found — and served as
--    evidence — for the other. `utf8mb4_bin` compares as PostgreSQL does. No row can collide: a
--    comparison that tells more values apart never makes two rows equal.
alter table t_forge_review_reading
    modify wanted_branch varchar(255) character set utf8mb4 collate utf8mb4_bin not null;
