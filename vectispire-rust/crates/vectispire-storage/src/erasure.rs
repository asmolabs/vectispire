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
    ("t_issue", "ticket_attached_by"),
    ("t_issue_triage_event", "actor"),
    ("t_plugin", "created_by"),
    ("t_plugin", "updated_by"),
    ("t_plugin", "unsigned_waived_by"),
    ("t_plugin_activation", "activated_by"),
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
/// which differs between the two tables and must decode on both engines.
macro_rules! free_text {
    ($tx:expr, $person:expr, $names:expr, $target:expr, $key:ty) => {{
        let (table, key, column) = $target;
        let mut search = format!("select {key}, {column} from {table} where 1 = 0");
        for _ in $names {
            search.push_str(&format!(" or lower({column}) like ?"));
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
            within!($tx, |connection, engine| {
                sqlx::query(
                    &engine.sql(&format!("update {table} set {column} = ? where {key} = ?")),
                )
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

/// The `like` pattern a name is searched with: lower-cased, inside `%…%`. **A prefilter only** — `_` and
/// `%` in a name widen it, never narrow it — the token test is `Person::redact`'s, in Rust.
fn contains(name: &str) -> String {
    format!("%{}%", name.to_lowercase())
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
    let mut search = String::from(
        "select id, resource_id, user_id, ip_address, user_agent, description from t_audit_log where 1 = 0",
    );
    for _ in &names {
        search.push_str(
            " or lower(user_id) like ? or lower(resource_id) like ? or lower(description) like ?",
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
            .bind(&row.id)
            .execute(&mut *connection)
            .await?;
        });
        erased.audit_entries += 1;
    }

    // The attributions: the username whole, or an API key's attribution of it.
    let pseudonym = person.pseudonym();
    let key_prefix = format!("{} (API key ", person.username);
    let prefix_length = key_prefix.chars().count();
    for (table, column) in ATTRIBUTIONS {
        let rewritten = within!(tx, |connection, engine| {
            sqlx::query(&engine.sql(&format!(
                "update {table} set {column} = ? where {column} = ? or substr({column}, 1, {prefix_length}) = ?"
            )))
            .bind(&pseudonym)
            .bind(&person.username)
            .bind(&key_prefix)
            .execute(&mut *connection)
            .await?
            .rows_affected()
        });
        erased.attributions += rewritten;
    }

    erased.attributions += free_text!(tx, person, &names, FREE_TEXT[0], String);
    erased.attributions += free_text!(tx, person, &names, FREE_TEXT[1], i64);
    Ok(erased)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_prefilter_is_lower_case_and_unanchored() {
        assert_eq!(
            contains("Alice.Martin@Example.org"),
            "%alice.martin@example.org%"
        );
    }

    /// Every attribution column exists in the baseline as text — a renamed column would fail the deletion
    /// on the database, not here; this catches the typo before.
    #[test]
    fn every_column_named_is_a_text_column_of_the_schema() {
        // The baseline is written as MySQL dumps it, later versions by hand: both spellings are read.
        let versions = [
            (include_str!("../schema/mysql/V1__baseline.sql"), "`"),
            (
                include_str!("../schema/mysql/V13__checklist_suggestions_and_progress.sql"),
                "",
            ),
        ];
        let text_column = |table: &str, column: &str| {
            versions.iter().any(|(schema, quote)| {
                let lower = schema.to_lowercase();
                let Some(start) = lower.find(&format!("create table {quote}{table}{quote} ("))
                else {
                    return false;
                };
                let body = &lower[start..];
                let body = &body[..body.find("\n)").unwrap_or(body.len())];
                body.lines().any(|line| {
                    let line = line.trim();
                    line.starts_with(&format!("{quote}{column}{quote} "))
                        && (line.contains("varchar") || line.contains("text"))
                })
            })
        };
        for (table, column) in ATTRIBUTIONS {
            assert!(text_column(table, column), "{table}.{column}");
        }
        for (table, _, column) in FREE_TEXT {
            assert!(text_column(table, column), "{table}.{column}");
        }
    }
}
