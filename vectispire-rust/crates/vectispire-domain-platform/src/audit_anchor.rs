//! The audit chain's head, anchored outside the installation — what a time-stamping authority (RFC 3161)
//! is asked to stamp, and how a stored anchor is held against a log.
//!
//! **The limit this closes.** The chain makes an edit of one row visible ([`crate::audit::verify_chain`]).
//! It cannot see the newest rows deleted, nor the whole chain rewritten from some row onward by someone with
//! the database in hand: a rewritten chain verifies. The mirror file ([`crate::audit_mirror`]) is a second
//! copy on the same host. An anchor is a third party's signed statement that, at a given time, the chain's
//! head was a given hash and the chain held so many entries. A log that no longer contains that head, or
//! whose history up to it no longer counts that many entries, was rewritten after the stamp — and a stamp
//! cannot be obtained afterwards with an earlier date.
//!
//! **What is stamped is [`statement`]'s text**, its SHA-256 the imprint: a few lines anyone can read and
//! recompute from an exported log, never a binary structure of our own.

use crate::audit::VerifiableEntry;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use vectispire_kernel::instant::Instant;

/// The first line of every statement: its form, versioned.
pub const STATEMENT_FORM: &str = "vectispire-audit-anchor/1";
/// The anchors document, as `GET /api/v1/audit-log/anchors` serves it and the evidence bundle carries it.
pub const DOCUMENT_SCHEMA: &str = "vectispire-audit-anchors";
pub const DOCUMENT_VERSION: &str = "1.0";
/// The evidence bundle's section carrying them.
pub const SECTION: &str = "16_audit_chain_anchors.json";

/// The chain's heads: every hashed entry no other hashed entry links to — one, unless instances of a Java
/// installation started several branches. Sorted, so a statement is written one way.
#[must_use]
pub fn heads(entries: &[VerifiableEntry]) -> Vec<String> {
    let hashes: BTreeSet<&str> = entries.iter().filter_map(hash).collect();
    let linked: BTreeSet<&str> = entries
        .iter()
        .filter(|e| hash(e).is_some())
        .filter_map(|e| e.entry.previous_hash.as_deref())
        .collect();
    hashes
        .difference(&linked)
        .map(|h| (*h).to_owned())
        .collect()
}

fn hash(entry: &VerifiableEntry) -> Option<&str> {
    entry.entry_hash.as_deref().filter(|h| !h.is_empty())
}

/// How many hashed entries the log holds — what a statement counts.
#[must_use]
pub fn chained(entries: &[VerifiableEntry]) -> u64 {
    entries.iter().filter(|e| hash(e).is_some()).count() as u64
}

/// The text a TSA stamps, its SHA-256 the imprint: the form, the count of hashed entries, each head.
#[must_use]
pub fn statement(heads: &[String], chained_entries: u64) -> String {
    let mut text = format!("{STATEMENT_FORM}\nchained-entries: {chained_entries}\n");
    let sorted: BTreeSet<&String> = heads.iter().collect();
    for head in sorted {
        text.push_str(&format!("head: {head}\n"));
    }
    text
}

/// SHA-256 of a statement — the message imprint.
#[must_use]
pub fn imprint(statement: &str) -> [u8; 32] {
    Sha256::digest(statement.as_bytes()).into()
}

/// One stored anchor, as exported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Anchor {
    pub id: i64,
    /// When the control plane asked; the TSA's own time is `genTime`.
    pub anchored_at: Instant,
    pub chained_entries: u64,
    pub heads: Vec<String>,
    /// The text stamped, exactly.
    pub statement: String,
    /// Its SHA-256, hexadecimal.
    pub imprint: String,
    /// The TSA asked.
    pub tsa_url: String,
    /// The time the TSA states, ISO-8601, as its token spells it.
    pub gen_time: String,
    /// The `TimeStampToken`, DER, base64.
    pub token: String,
}

/// Every anchor, oldest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AnchorsDocument {
    pub schema: String,
    pub version: String,
    pub anchors: Vec<Anchor>,
}

impl AnchorsDocument {
    #[must_use]
    pub fn of(anchors: Vec<Anchor>) -> Self {
        Self {
            schema: DOCUMENT_SCHEMA.to_owned(),
            version: DOCUMENT_VERSION.to_owned(),
            anchors,
        }
    }
}

/// Why an audit anchor failed verification against its log entries.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AnchorCheckError {
    #[error("Anchor {id}: its statement does not say what its heads and count say.")]
    StatementMismatch { id: i64 },
    #[error("Anchor {id}: its imprint is not the statement's SHA-256.")]
    ImprintMismatch { id: i64 },
    #[error(
        "Anchor {id} ({gen_time}): the head it stamped, {head}, is no longer in the log — the newest entries were deleted or the chain rewritten after it."
    )]
    MissingHead {
        id: i64,
        gen_time: String,
        head: String,
    },
    #[error(
        "Anchor {id} ({gen_time}): the entry {entry}, in the history it stamped, is no longer in the log."
    )]
    MissingEntry {
        id: i64,
        gen_time: String,
        entry: String,
    },
    #[error(
        "Anchor {id} ({gen_time}): it stamped {stamped} chained entries and the history up to its heads now holds {counted}."
    )]
    CountMismatch {
        id: i64,
        gen_time: String,
        stamped: u64,
        counted: u64,
    },
}

/// Holds `anchor` against `entries` — everything but the token's signature, which needs the TSA's pinned
/// certificate (`vectispire_crypto::timestamp::verify`, against [`imprint`] of the statement).
///
/// # Errors
/// Returns [`AnchorCheckError`] on the first mismatch or missing history entry.
pub fn check(anchor: &Anchor, entries: &[VerifiableEntry]) -> Result<(), AnchorCheckError> {
    if statement(&anchor.heads, anchor.chained_entries) != anchor.statement {
        return Err(AnchorCheckError::StatementMismatch { id: anchor.id });
    }
    if hex::encode(imprint(&anchor.statement)) != anchor.imprint.to_ascii_lowercase() {
        return Err(AnchorCheckError::ImprintMismatch { id: anchor.id });
    }
    let by_hash: HashMap<&str, &VerifiableEntry> =
        entries.iter().filter_map(|e| Some((hash(e)?, e))).collect();
    let mut history: BTreeSet<&str> = BTreeSet::new();
    for head in &anchor.heads {
        if !by_hash.contains_key(head.as_str()) {
            return Err(AnchorCheckError::MissingHead {
                id: anchor.id,
                gen_time: anchor.gen_time.clone(),
                head: head.clone(),
            });
        }
        let mut current = Some(head.as_str());
        while let Some(at) = current {
            if !history.insert(at) {
                break;
            }
            current = match by_hash.get(at) {
                Some(entry) => entry.entry.previous_hash.as_deref(),
                None => {
                    return Err(AnchorCheckError::MissingEntry {
                        id: anchor.id,
                        gen_time: anchor.gen_time.clone(),
                        entry: at.to_owned(),
                    });
                }
            };
        }
    }
    let counted = history.len() as u64;
    if counted != anchor.chained_entries {
        return Err(AnchorCheckError::CountMismatch {
            id: anchor.id,
            gen_time: anchor.gen_time.clone(),
            stamped: anchor.chained_entries,
            counted,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{Entry, rebuild_chain};

    fn log(count: i64) -> Vec<VerifiableEntry> {
        let rows: Vec<VerifiableEntry> = (1..=count)
            .map(|second| VerifiableEntry {
                id: format!("e{second}"),
                entry_hash: None,
                entry: Entry {
                    previous_hash: None,
                    timestamp: Instant::from_unix_millis(second * 1000),
                    operation_type: "LOGIN_SUCCESS".into(),
                    resource_id: Some("r".into()),
                    user_id: Some("u".into()),
                    ip_address: None,
                    user_agent: None,
                    description: Some(format!("entry {second}")),
                },
                erased_by: None,
            })
            .collect();
        rebuild_chain(&rows)
    }

    fn anchor_of(entries: &[VerifiableEntry]) -> Anchor {
        let heads = heads(entries);
        let chained_entries = chained(entries);
        let statement = statement(&heads, chained_entries);
        Anchor {
            id: 1,
            anchored_at: Instant::from_unix_millis(0).expect("epoch"),
            chained_entries,
            heads,
            imprint: hex::encode(imprint(&statement)),
            statement,
            tsa_url: "http://tsa.test".into(),
            gen_time: "2026-12-14T10:00:00Z".into(),
            token: String::new(),
        }
    }

    #[test]
    fn a_log_grown_after_its_anchor_still_holds_it() {
        let log = log(5);
        let anchor = anchor_of(&log[..3]);
        assert_eq!(
            anchor.heads,
            vec![log[2].entry_hash.clone().unwrap_or_default()]
        );
        assert!(
            anchor
                .statement
                .starts_with("vectispire-audit-anchor/1\nchained-entries: 3\nhead: ")
        );
        assert_eq!(check(&anchor, &log), Ok(()));
    }

    #[test]
    fn the_newest_rows_deleted_are_seen() {
        let log = log(5);
        let anchor = anchor_of(&log);
        let refused = check(&anchor, &log[..4]).expect_err("refused");
        assert!(
            refused.to_string().contains("no longer in the log"),
            "{refused}"
        );
    }

    #[test]
    fn a_chain_rewritten_from_a_row_onward_is_seen() {
        let original = log(4);
        let anchor = anchor_of(&original);
        let mut rewritten = original.clone();
        rewritten[1].entry.description = Some("rewritten".into());
        let rewritten = rebuild_chain(&rewritten);
        assert!(crate::audit::verify_chain(&rewritten).broken.is_none());
        assert!(check(&anchor, &rewritten).is_err());
    }

    #[test]
    fn a_history_missing_an_entry_is_seen() {
        let log = log(4);
        let anchor = anchor_of(&log);
        let mut gapped = log.clone();
        gapped.remove(1);
        assert!(
            check(&anchor, &gapped)
                .is_err_and(|e| e.to_string().contains("e2") || e.to_string().contains("no longer"))
        );
    }

    #[test]
    fn an_anchor_whose_fields_disagree_with_its_statement_is_refused() {
        let log = log(3);
        let mut anchor = anchor_of(&log);
        anchor.chained_entries = 2;
        assert!(check(&anchor, &log).is_err_and(|e| e.to_string().contains("statement")));
        let mut anchor = anchor_of(&log);
        anchor.imprint = "00".repeat(32);
        assert!(check(&anchor, &log).is_err_and(|e| e.to_string().contains("imprint")));
        let mut anchor = anchor_of(&log);
        anchor.chained_entries = 4;
        anchor.statement = statement(&anchor.heads, 4);
        anchor.imprint = hex::encode(imprint(&anchor.statement));
        assert!(check(&anchor, &log).is_err_and(|e| e.to_string().contains("now holds 3")));
    }
}
