//! The audit log's second copy — Java's `AuditMirror`: one JSON line per entry, outside the database.
//!
//! **The limit this exists for.** The chain makes *selective* editing detectable: change one row and its
//! hash stops matching. It cannot see the deletion of an entry nobody descends from — the last one
//! written, which is exactly the entry somebody covering their tracks removes — nor a chain rewritten from
//! the edited row onward. A copy in another medium, shipped off the host by a log collector, makes that
//! edit one to be made twice; the comparison here is one subtraction.
//!
//! **What is written is what is hashed, plus the two hashes** — Java's `AuditMirror.Entry`, its members in
//! its order, `null` where it writes `null`, the instant in the canonical form the hash uses. A file Java
//! wrote and a file this build writes are one file to the comparison, which reads `entryHash` alone.

use crate::audit::Entry;
use serde::Serialize;
use std::collections::HashMap;
use vectispire_kernel::digest::canonical_instant;

/// One line of the mirror.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct MirroredEntry {
    pub id: String,
    pub timestamp: Option<String>,
    pub operation: String,
    pub resource_id: Option<String>,
    pub user_id: Option<String>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub description: Option<String>,
    pub previous_hash: Option<String>,
    pub entry_hash: String,
}

impl MirroredEntry {
    /// The entry as stored, its id and its hash.
    #[must_use]
    pub fn of(id: &str, entry: &Entry, entry_hash: &str) -> Self {
        Self {
            id: id.to_owned(),
            timestamp: entry.timestamp.map(canonical_instant),
            operation: entry.operation_type.clone(),
            resource_id: entry.resource_id.clone(),
            user_id: entry.user_id.clone(),
            ip_address: entry.ip_address.clone(),
            user_agent: entry.user_agent.clone(),
            description: entry.description.clone(),
            previous_hash: entry.previous_hash.clone(),
            entry_hash: entry_hash.to_owned(),
        }
    }

    /// The line, without its terminator.
    #[must_use]
    pub fn line(&self) -> String {
        // A struct of strings serialises; nothing here can fail.
        serde_json::to_string(self).unwrap_or_default()
    }
}

/// The `entryHash` of one line, or `None` for a line that is blank or no audit entry — skipped, which makes
/// the counts differ from the table's: what the comparison reports.
#[must_use]
pub fn entry_hash_of(line: &str) -> Option<String> {
    if line.trim().is_empty() {
        return None;
    }
    let value: serde_json::Value = serde_json::from_str(line).ok()?;
    value
        .get("entryHash")?
        .as_str()
        .filter(|hash| !hash.trim().is_empty())
        .map(str::to_owned)
}

/// What the table and the mirror say about each other — Java's `MirrorComparison`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MirrorComparison {
    /// Entries the mirror holds and the table does not: **the case the chain cannot see**.
    pub missing_from_table: u32,
    /// Entries the table holds and the mirror does not: written before the mirror was configured, while its
    /// disk was full, or inserted by somebody who had the database and not the file — indistinguishable here.
    pub missing_from_mirror: u32,
}

/// Compares by entry hash, as a **multiset**: a line written twice and an entry stored once differ by one,
/// so a retried write cannot hide a deletion. A row without a hash predates the chain and is not counted.
#[must_use]
pub fn compare<'a>(
    table: impl IntoIterator<Item = Option<&'a str>>,
    mirror: impl IntoIterator<Item = String>,
) -> MirrorComparison {
    let mut in_mirror: HashMap<String, u32> = HashMap::new();
    for hash in mirror {
        *in_mirror.entry(hash).or_default() += 1;
    }
    let mut missing_from_mirror: u32 = 0;
    for hash in table
        .into_iter()
        .flatten()
        .filter(|hash| !hash.trim().is_empty())
    {
        match in_mirror.get_mut(hash) {
            Some(remaining) if *remaining > 0 => *remaining -= 1,
            _ => missing_from_mirror = missing_from_mirror.saturating_add(1),
        }
    }
    MirrorComparison {
        missing_from_table: in_mirror.values().copied().fold(0, u32::saturating_add),
        missing_from_mirror,
    }
}

/// `AuditChainBroken.describe`: worded for a SOC analyst reading one line.
#[must_use]
pub fn tampering(broken_at: Option<&str>, missing_from_table: u32) -> String {
    match broken_at {
        Some(entry) => format!("The audit chain breaks at entry {entry}"),
        None => format!(
            "{missing_from_table} entr{} held by the mirror are missing from the table",
            if missing_from_table == 1 { "y" } else { "ies" }
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vectispire_kernel::instant::Instant;

    #[test]
    fn the_line_carries_javas_members_in_javas_order() {
        let entry = Entry {
            previous_hash: None,
            timestamp: Instant::utc(2026, 8, 21, 10, 0, 0),
            operation_type: "LOGIN_SUCCESS".to_owned(),
            resource_id: Some("alice".to_owned()),
            user_id: Some("alice".to_owned()),
            ip_address: None,
            user_agent: None,
            description: Some("Login succeeded".to_owned()),
        };
        let line = MirroredEntry::of("0b4e7c1a-3f2d-4e5b-9a8c-1d2e3f4a5b6c", &entry, "abc").line();
        // Java's `AuditMirrorTest`: the instant on the second written with its three digits.
        assert_eq!(
            line,
            r#"{"id":"0b4e7c1a-3f2d-4e5b-9a8c-1d2e3f4a5b6c","timestamp":"2026-08-21T10:00:00.000Z","operation":"LOGIN_SUCCESS","resourceId":"alice","userId":"alice","ipAddress":null,"userAgent":null,"description":"Login succeeded","previousHash":null,"entryHash":"abc"}"#
        );
        assert_eq!(entry_hash_of(&line).as_deref(), Some("abc"));
        assert_eq!(entry_hash_of("  "), None);
        assert_eq!(entry_hash_of("{\"entryHash\": \"\"}"), None);
        assert_eq!(entry_hash_of("not json"), None);
    }

    #[test]
    fn a_deleted_tail_and_an_unmirrored_insert_are_each_counted() {
        let mirror = || ["a", "b", "c"].map(str::to_owned);
        assert_eq!(
            compare([Some("a"), Some("b"), Some("c")], mirror()),
            MirrorComparison::default()
        );
        assert_eq!(
            compare([Some("a"), Some("b")], mirror()).missing_from_table,
            1
        );
        let forged = compare([Some("a"), Some("b"), Some("c"), Some("x"), None], mirror());
        assert_eq!(
            (forged.missing_from_table, forged.missing_from_mirror),
            (0, 1)
        );
        // A line written twice does not hide the deletion of its entry.
        let twice = compare([Some("a"), Some("b")], ["a", "a", "b"].map(str::to_owned));
        assert_eq!(twice.missing_from_table, 1);
        assert_eq!(
            tampering(None, 1),
            "1 entry held by the mirror are missing from the table"
        );
        assert_eq!(
            tampering(None, 2),
            "2 entries held by the mirror are missing from the table"
        );
    }
}
