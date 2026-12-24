//! A deleted account's personal data erased where its rows outlive it — run by [`crate::accounts::delete`],
//! in the deletion's own transaction: an account is never gone with its names still in the log, nor its
//! names erased from an account that stayed.
//!
//! What the deletion removes outright (the account row, its sessions, challenges, grants, memberships,
//! keys, requests, known clients, checklist contacts) is `accounts::delete`'s. What stays, because it
//! records what somebody did and is evidence for others, is pseudonymised here with
//! `vectispire_domain::erasure`:
//!
//! - **the audit log**: every entry naming the person, by username, address or display name — as the
//!   actor, as the resource or in the description — is rewritten with `erased:<id>`; where the person was
//!   the actor, their IP address and user agent go. The entry keeps its hash and its link and is marked
//!   `erased_by` the deletion's own entry, which the chain's verification requires (`audit::verify_chain`).
//! - **the attributions** ([`ATTRIBUTIONS`]): who triaged, approved, signed off, imported — the username
//!   replaced, where it is the whole value or an API key's attribution of it.
//! - **two free-text columns** ([`FREE_TEXT`]) known to hold people's names: a control's owner and a
//!   template's draft authors, rewritten token by token.
//!
//! **Not reached** — said in `docs/*/PERSONAL_DATA*`: free text people typed (triage comments, answers,
//! justifications), documents already produced and signed (checklist statements, report packages), and
//! every copy outside the database (the audit mirror, the SIEM, backups).

use crate::SqlText;
use crate::text;
use crate::{InTransaction, Result, within};
use vectispire_domain::erasure::{AuditFields, Person, erase_entry};

/// The columns that hold the username of who did something, and nothing else: `(table, column)`.
/// Agents' and instances' claims (`claimed_by`) and the forge repositories' numeric `*_by` are not people.
pub const ATTRIBUTIONS: &[(&str, &str)] = &[
    ("t_account_request", "requested_by"),
    ("t_account_request", "decided_by"),
    ("t_build_sbom", "imported_by"),
    ("t_checklist", "author"),
    ("t_checklist", "opened_by"),
    ("t_checklist", "submitted_by"),
    ("t_checklist", "returned_by"),
    ("t_checklist", "signed_off_by"),
    ("t_checklist", "superseded_by"),
    ("t_checklist_answer", "answered_by"),
    ("t_checklist_answer", "carried_by"),
    ("t_checklist_contact", "linked_by"),
    ("t_checklist_evidence", "added_by"),
    ("t_checklist_evidence", "withdrawn_by"),
    ("t_checklist_measurement", "computed_by"),
    ("t_checklist_suggestion", "dismissed_by"),
    ("t_checklist_suggestion_request", "requested_by"),
    ("t_checklist_template", "created_by"),
    ("t_checklist_template_version", "imported_by"),
    ("t_checklist_template_version", "published_by"),
    ("t_checklist_template_version", "retired_by"),
    ("t_control_declaration", "decided_by"),
    ("t_coverage_import", "imported_by"),
    ("t_forge_connection", "created_by"),
    ("t_forge_connection", "updated_by"),
    ("t_forge_discovery", "requested_by"),
    ("t_forge_import_link", "imported_by"),
    ("t_gate_policy", "created_by"),
    ("t_gate_verdict", "decided_by"),
    ("t_integration", "updated_by"),
    ("t_issue", "triaged_by"),
    ("t_issue", "triage_requested_by"),
    ("t_issue", "triage_approved_by"),
    ("t_issue", "ticket_attached_by"),
    ("t_issue_triage_event", "actor"),
    ("t_plugin", "created_by"),
    ("t_plugin", "updated_by"),
    ("t_plugin", "unsigned_waived_by"),
    ("t_plugin_activation", "activated_by"),
    ("t_project_asvs_config", "updated_by"),
    ("t_project_asvs_entry", "decided_by"),
    ("t_report_plugin", "created_by"),
    ("t_report_plugin", "updated_by"),
    ("t_report_plugin_activation", "activated_by"),
    ("t_report_plugin_manifest", "registered_by"),
    ("t_report_plugin_manifest", "approved_by"),
    ("t_report_plugin_manifest", "withdrawn_by"),
    ("t_report_run", "requested_by"),
    ("t_sarif_import", "imported_by"),
    ("t_sarif_source", "created_by"),
    ("t_semgrep_rule_set", "uploaded_by"),
    ("t_test_report_import", "imported_by"),
    ("t_triage_rule", "proposed_by"),
    ("t_triage_rule", "approved_by"),
    ("t_triage_rule", "ended_by"),
];

/// Free text known to name people: `(table, key, column)`. Small tables — a control per framework, a few
/// template versions — whose cells holding a name are read and rewritten token by token. The first is keyed
/// by a UUID, the second by a number ([`erase_in`] reads each key as what it is).
pub const FREE_TEXT: [(&str, &str, &str); 2] = [
    ("t_control_declaration", "id", "control_owner"),
    ("t_checklist_template_version", "id", "draft_authors"),
];

/// One [`FREE_TEXT`] column's cells naming the person, rewritten; how many. A macro for the key's type,
/// which differs between the two tables and must decode on both engines; `char(36)` keys come back
/// blank-padded on PostgreSQL and must be trimmed before binding back as text.
macro_rules! free_text {
    ($tx:expr, $person:expr, $names:expr, $target:expr, $key:ty, $normalize_key:expr) => {{
        let (table, key, column) = $target;
        let mut search = text!(
            "select {key}, {column} from {table} where 1 = 0",
            key,
            column,
            table
        );
        for _ in $names {
            search.push(text!(" or lower({column}) like ? escape '!'", column));
        }
        let cells: Vec<($key, String)> = within!($tx, |connection, engine| {
            let sql = engine.sql(&search);
            let mut query = sqlx::query_as::<_, ($key, String)>(&sql);
            for name in $names {
                query = query.bind(contains(name));
            }
            query.fetch_all(&mut *connection).await?
        });
        let mut rewritten = 0_u64;
        for (id, text) in cells {
            let redacted = $person.redact(&text);
            if redacted == text {
                continue;
            }
            let id = ($normalize_key)(id);
            within!($tx, |connection, engine| {
                sqlx::query(&engine.sql(&text!(
                    "update {table} set {column} = ? where {key} = ?",
                    table,
                    column,
                    key
                )))
                .bind(&redacted)
                .bind(&id)
                .execute(&mut *connection)
                .await?;
            });
            rewritten += 1;
        }
        rewritten
    }};
}

/// What an erasure rewrote.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Erased {
    /// Audit entries pseudonymised.
    pub audit_entries: u64,
    /// Attribution and free-text cells rewritten.
    pub attributions: u64,
}

#[derive(sqlx::FromRow)]
struct AuditRow {
    id: String,
    resource_id: String,
    user_id: Option<String>,
    ip_address: Option<String>,
    user_agent: Option<String>,
    description: String,
}

#[derive(sqlx::FromRow)]
struct HeldRow {
    id: String,
    resource_id: Option<String>,
    user_id: Option<String>,
    ip_address: Option<String>,
    user_agent: Option<String>,
    description: String,
}

/// The `like` pattern a name is searched with: lower-cased, LIKE wildcards escaped with `!`, inside
/// `%…%`. Prevents `%` or `_` in a name from scanning every row.
fn contains(name: &str) -> String {
    let mut escaped = String::with_capacity(name.len() + 2);
    escaped.push('%');
    for ch in name.to_lowercase().chars() {
        if matches!(ch, '!' | '%' | '_') {
            escaped.push('!');
        }
        escaped.push(ch);
    }
    escaped.push('%');
    escaped
}

/// Pseudonymises `person` everywhere their rows outlive them, inside the caller's transaction; `erasure`
/// is the id of the audit entry the caller writes once it commits (`erased_by`).
pub(crate) async fn erase_in(
    tx: &mut InTransaction<'_, '_>,
    person: &Person,
    erasure: &str,
) -> Result<Erased> {
    let names = person.names();
    let mut erased = Erased::default();

    // The audit log. Already-erased entries are read too: an administrator erased earlier may have acted
    // on this person, and the entry then answers to the newer erasure.
    let mut search = SqlText::from(
        "select id, resource_id, user_id, ip_address, user_agent, description from t_audit_log where 1 = 0",
    );
    for _ in &names {
        search.push(
            " or lower(user_id) like ? escape '!' or lower(resource_id) like ? escape '!' or lower(description) like ? escape '!'",
        );
    }
    let rows: Vec<AuditRow> = within!(tx, |connection, engine| {
        let sql = engine.sql(&search);
        let mut query = sqlx::query_as::<_, AuditRow>(&sql);
        for name in &names {
            for _ in 0..3 {
                query = query.bind(contains(name));
            }
        }
        query.fetch_all(&mut *connection).await?
    });
    for row in rows {
        let fields = AuditFields {
            resource_id: row.resource_id,
            user_id: row.user_id,
            ip_address: row.ip_address,
            user_agent: row.user_agent,
            description: row.description,
        };
        let Some(after) = erase_entry(&fields, person) else {
            continue;
        };
        let id = row.id.trim();
        within!(tx, |connection, engine| {
            sqlx::query(&engine.sql(
                "update t_audit_log set resource_id = ?, user_id = ?, ip_address = ?, user_agent = ?,
                        description = ?, erased_by = ? where id = ?",
            ))
            .bind(&after.resource_id)
            .bind(&after.user_id)
            .bind(&after.ip_address)
            .bind(&after.user_agent)
            .bind(&after.description)
            .bind(erasure)
            .bind(id)
            .execute(&mut *connection)
            .await?;
        });
        erased.audit_entries += 1;
    }

    // The entries actions hold until they are chained (V19): rewritten before they are, so the chain never
    // takes the name in. Not marked `erased_by` — no hash covers them yet — and not counted: the erasure's
    // entry counts what the chain held.
    let mut search = SqlText::from(
        "select id, resource_id, user_id, ip_address, user_agent, description from t_audit_held where 1 = 0",
    );
    for _ in &names {
        search.push(
            " or lower(user_id) like ? escape '!' or lower(resource_id) like ? escape '!' or lower(description) like ? escape '!'",
        );
    }
    let held: Vec<HeldRow> = within!(tx, |connection, engine| {
        let sql = engine.sql(&search);
        let mut query = sqlx::query_as::<_, HeldRow>(&sql);
        for name in &names {
            for _ in 0..3 {
                query = query.bind(contains(name));
            }
        }
        query.fetch_all(&mut *connection).await?
    });
    for row in held {
        let had_resource = row.resource_id.is_some();
        let fields = AuditFields {
            resource_id: row.resource_id.unwrap_or_default(),
            user_id: row.user_id,
            ip_address: row.ip_address,
            user_agent: row.user_agent,
            description: row.description,
        };
        let Some(after) = erase_entry(&fields, person) else {
            continue;
        };
        let resource_id =
            (had_resource || !after.resource_id.is_empty()).then_some(after.resource_id);
        within!(tx, |connection, engine| {
            sqlx::query(&engine.sql(
                "update t_audit_held set resource_id = ?, user_id = ?, ip_address = ?, user_agent = ?,
                        description = ? where id = ?",
            ))
            .bind(&resource_id)
            .bind(&after.user_id)
            .bind(&after.ip_address)
            .bind(&after.user_agent)
            .bind(&after.description)
            .bind(row.id.trim())
            .execute(&mut *connection)
            .await?;
        });
    }

    // The attributions: the username whole, or an API key's attribution of it.
    let pseudonym = person.pseudonym();
    let key_prefix = format!("{} (API key ", person.username);
    let prefix_length = key_prefix.chars().count();
    for (table, column) in ATTRIBUTIONS {
        let rewritten = within!(tx, |connection, engine| {
            sqlx::query(&engine.sql(&text!(
                "update {table} set {column} = ? where {column} = ? or substr({column}, 1, {prefix_length}) = ?"
            , table, column, prefix_length)))
            .bind(&pseudonym)
            .bind(&person.username)
            .bind(&key_prefix)
            .execute(&mut *connection)
            .await?
            .rows_affected()
        });
        erased.attributions += rewritten;
    }

    erased.attributions += free_text!(tx, person, &names, FREE_TEXT[0], String, |id: String| id
        .trim()
        .to_owned());
    erased.attributions += free_text!(tx, person, &names, FREE_TEXT[1], i64, |id: i64| id);
    Ok(erased)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;

    /// Columns named like an attribution (`*_by`, `author`, `actor`, `*_owner`, `*_authors`) that hold
    /// something other than a person's username or name, each with the reason it is not erased here.
    const NON_PERSON_COLUMNS: &[(&str, &str, &str)] = &[
        (
            "t_administrator_removal",
            "removed_by",
            "numeric account id (bigint, null for SCIM), not a username",
        ),
        (
            "t_audit_log",
            "erased_by",
            "UUID of the erasure audit entry, not a person",
        ),
        (
            "t_forge_discovery",
            "claimed_by",
            "control-plane instance lease identifier, not a person",
        ),
        (
            "t_forge_repository",
            "changed_by",
            "numeric t_forge_discovery.id, not a person",
        ),
        (
            "t_forge_repository",
            "first_seen_by",
            "numeric t_forge_discovery.id, not a person",
        ),
        (
            "t_forge_repository",
            "gone_by",
            "numeric t_forge_discovery.id, not a person",
        ),
        (
            "t_forge_repository",
            "last_seen_by",
            "numeric t_forge_discovery.id, not a person",
        ),
        (
            "t_issue",
            "ticket_claimed_by",
            "control-plane instance lease identifier, not a person",
        ),
        (
            "t_report_run",
            "claimed_by",
            "control-plane instance lease identifier, not a person",
        ),
        (
            "t_scan",
            "claimed_by",
            "agent or built-in worker identifier, not a person",
        ),
    ];

    #[test]
    fn the_prefilter_is_lower_case_and_unanchored() {
        assert_eq!(
            contains("Alice.Martin@Example.org"),
            "%alice.martin@example.org%"
        );
    }

    fn strip_sql_comments(script: &str) -> String {
        script
            .lines()
            .map(|line| line.split("--").next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn unquote(token: &str) -> &str {
        token.trim().trim_matches(['`', '"'])
    }

    /// Parses `(table, column) -> column_type` across every SQL file in `schema/common/` and
    /// `schema/mysql/` (`create table` and `alter table … add [column] …`, multi-column `alter table`
    /// clauses included) so any future migration is checked automatically.
    fn schema_columns() -> BTreeMap<(String, String), String> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("schema");
        let mut scripts = Vec::new();
        for dir in ["mysql", "common"] {
            let entries = std::fs::read_dir(root.join(dir)).expect("schema directory");
            for entry in entries {
                let path = entry.expect("dir entry").path();
                if path.extension().and_then(|e| e.to_str()) == Some("sql") {
                    scripts.push(std::fs::read_to_string(&path).expect("read migration"));
                }
            }
        }
        let mut columns = BTreeMap::new();
        for raw in &scripts {
            let cleaned = strip_sql_comments(raw).to_lowercase();
            for statement in cleaned.split(';') {
                let trimmed = statement.trim();
                if let Some(rest) = trimmed.strip_prefix("create table ") {
                    let rest = rest.strip_prefix("if not exists ").unwrap_or(rest).trim();
                    let Some((table_part, body_part)) = rest.split_once('(') else {
                        continue;
                    };
                    let table = unquote(table_part).to_owned();
                    let body = body_part.rsplit_once(')').map_or(body_part, |(b, _)| b);
                    for line in body.lines() {
                        let line = line.trim().trim_end_matches(',');
                        if line.is_empty() {
                            continue;
                        }
                        let mut parts = line.split_whitespace();
                        let Some(first) = parts.next() else {
                            continue;
                        };
                        let name = unquote(first);
                        if matches!(
                            name,
                            "primary"
                                | "unique"
                                | "key"
                                | "index"
                                | "constraint"
                                | "foreign"
                                | "check"
                        ) {
                            continue;
                        }
                        let Some(ty) = parts.next() else {
                            continue;
                        };
                        columns.insert((table.clone(), name.to_owned()), ty.to_owned());
                    }
                } else if let Some(rest) = trimmed.strip_prefix("alter table ") {
                    let mut tokens = rest.split_whitespace();
                    let Some(table_token) = tokens.next() else {
                        continue;
                    };
                    let table = unquote(table_token).to_owned();
                    let remainder = rest[table_token.len()..].trim();
                    for clause in remainder.split(',') {
                        let clause = clause.trim();
                        let added = clause
                            .strip_prefix("add column ")
                            .or_else(|| clause.strip_prefix("add "));
                        let Some(added) = added else {
                            continue;
                        };
                        let mut parts = added.split_whitespace();
                        let Some(first) = parts.next() else {
                            continue;
                        };
                        let name = unquote(first);
                        if matches!(
                            name,
                            "constraint"
                                | "primary"
                                | "unique"
                                | "key"
                                | "index"
                                | "foreign"
                                | "check"
                        ) {
                            continue;
                        }
                        let Some(ty) = parts.next() else {
                            continue;
                        };
                        columns.insert((table.clone(), name.to_owned()), ty.to_owned());
                    }
                }
            }
        }
        columns
    }

    fn is_text_type(ty: &str) -> bool {
        ty.contains("varchar") || ty.contains("text") || ty == "${text}"
    }

    fn looks_like_attribution(column: &str) -> bool {
        column.ends_with("_by")
            || matches!(
                column,
                "author" | "actor" | "draft_authors" | "control_owner"
            )
    }

    /// Every attribution column exists in the schema as text, AND every attribution-shaped column in
    /// the schema (`V1`..latest) is either erased here or explicitly allow-listed with its reason.
    #[test]
    fn every_attribution_column_of_the_schema_is_erased_or_accounted_for() {
        let columns = schema_columns();
        let mut covered = BTreeSet::new();

        for &(table, column) in ATTRIBUTIONS {
            let key = (table.to_owned(), column.to_owned());
            assert!(
                covered.insert(key.clone()),
                "duplicate attribution {table}.{column}"
            );
            let ty = columns
                .get(&key)
                .unwrap_or_else(|| panic!("{table}.{column} is not in the schema"));
            assert!(
                is_text_type(ty),
                "{table}.{column} has non-text type {ty:?}"
            );
        }
        for (table, _, column) in FREE_TEXT {
            let key = (table.to_owned(), column.to_owned());
            covered.insert(key.clone());
            let ty = columns
                .get(&key)
                .unwrap_or_else(|| panic!("{table}.{column} is not in the schema"));
            assert!(
                is_text_type(ty),
                "{table}.{column} has non-text type {ty:?}"
            );
        }

        let mut allow_listed = BTreeSet::new();
        for &(table, column, reason) in NON_PERSON_COLUMNS {
            assert!(!reason.trim().is_empty(), "{table}.{column} lacks a reason");
            let key = (table.to_owned(), column.to_owned());
            assert!(
                columns.contains_key(&key),
                "allow-listed {table}.{column} is not in the schema"
            );
            assert!(
                !covered.contains(&key),
                "{table}.{column} is both erased and allow-listed"
            );
            allow_listed.insert(key);
        }

        let forgotten: Vec<String> = columns
            .keys()
            .filter(|(_, column)| looks_like_attribution(column))
            .filter(|key| !covered.contains(*key) && !allow_listed.contains(*key))
            .map(|(table, column)| format!("{table}.{column}"))
            .collect();
        assert!(
            forgotten.is_empty(),
            "user-attribution columns missing from erasure::ATTRIBUTIONS (or NON_PERSON_COLUMNS): {forgotten:?}"
        );
    }
}
