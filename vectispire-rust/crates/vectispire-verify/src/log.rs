//! The audit log as section 02 writes it, its chain rechecked end to end, its order, and its anchors.

use crate::{AnchorResult, AnchorStatus, AuditSummary, BrokenLink, Report};
use base64::Engine as _;
use vectispire_domain::audit::{self, Entry, VerifiableEntry};
use vectispire_domain::audit_anchor::{self, AnchorsDocument};
use vectispire_domain::evidence_bundle::AuditLine;

/// The entries of an exported log: one JSON document per entry, as many as there are, oldest first.
pub(crate) fn read(bytes: &[u8]) -> Result<Vec<VerifiableEntry>, String> {
    let lines = serde_json::Deserializer::from_slice(bytes)
        .into_iter::<AuditLine>()
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("not an exported audit log ({e})"))?;
    if lines.is_empty() {
        return Err("not an exported audit log (no entry)".to_owned());
    }
    Ok(lines.into_iter().map(verifiable).collect())
}

/// An exported line as the chain reads a stored row (`storage::audit::StoredEntry::verifiable`).
fn verifiable(line: AuditLine) -> VerifiableEntry {
    VerifiableEntry {
        id: line.id.to_string(),
        entry_hash: line.entry_hash,
        entry: Entry {
            previous_hash: line.previous_hash,
            timestamp: Some(line.timestamp),
            operation_type: line.operation_type,
            resource_id: Some(line.resource_id),
            user_id: line.user_id,
            ip_address: line.ip_address,
            user_agent: line.user_agent,
            description: Some(line.description),
        },
        erased_by: line.erased_by,
    }
}

fn position(entries: &[VerifiableEntry], id: &str) -> usize {
    entries
        .iter()
        .position(|e| e.id.trim() == id)
        .map_or(0, |at| at + 1)
}

/// The chain, then the order, then each anchor — into `report`.
pub(crate) fn verify_into(
    report: &mut Report,
    entries: &[VerifiableEntry],
    anchors: Option<&[u8]>,
    tsa: &[Vec<u8>],
) {
    let chain = audit::verify_chain(entries);
    let order = audit::out_of_order(entries);
    report.audit_log = Some(AuditSummary {
        entries: entries.len(),
        verified: entries.len() - chain.unverifiable - chain.erased,
        erased: chain.erased,
        unverifiable: chain.unverifiable,
        heads: audit_anchor::heads(entries),
    });
    let broken = chain
        .broken
        .clone()
        .zip(chain.broken_entry.clone())
        .map(|(reason, entry)| (entry, reason))
        .or(order);
    match broken {
        Some((entry, reason)) => {
            report.check("audit chain", false, reason.clone());
            report.first_broken_link = Some(BrokenLink {
                position: position(entries, &entry),
                entry,
                reason,
            });
        }
        None => report.check(
            "audit chain",
            true,
            format!(
                "{} entries, every hash and link holds, in the order written ({} erased, {} from before the chain)",
                entries.len(),
                chain.erased,
                chain.unverifiable
            ),
        ),
    }
    let Some(anchors) = anchors else {
        report.check(
            "anchors",
            true,
            "none given: the newest entries, and a chain rewritten whole, cannot be told from the original without them",
        );
        return;
    };
    let document: AnchorsDocument = match serde_json::from_slice(anchors) {
        Ok(document) => document,
        Err(e) => {
            report.check(
                "anchors",
                false,
                format!("the anchors document does not read ({e})"),
            );
            return;
        }
    };
    if document.schema != audit_anchor::DOCUMENT_SCHEMA {
        report.check(
            "anchors",
            false,
            format!("not an anchors document (schema {:?})", document.schema),
        );
        return;
    }
    for anchor in &document.anchors {
        let result = one(anchor, entries, tsa);
        report.check(
            &format!("anchor {}", anchor.id),
            result.status != AnchorStatus::Failed,
            result.detail.clone(),
        );
        report.anchors.push(result);
    }
    if document.anchors.is_empty() {
        report.check("anchors", true, "the document lists none");
    }
}

fn one(
    anchor: &audit_anchor::Anchor,
    entries: &[VerifiableEntry],
    tsa: &[Vec<u8>],
) -> AnchorResult {
    let result = |status, detail: String| AnchorResult {
        id: anchor.id,
        gen_time: anchor.gen_time.clone(),
        status,
        detail,
    };
    if let Err(reason) = audit_anchor::check(anchor, entries) {
        return result(AnchorStatus::Failed, reason.to_string());
    }
    if tsa.is_empty() {
        return result(
            AnchorStatus::Unchecked,
            format!(
                "the log holds the head stamped at {}; the token was not verified: pin the TSA's certificate with --tsa-cert",
                anchor.gen_time
            ),
        );
    }
    let Ok(token) = base64::engine::general_purpose::STANDARD.decode(anchor.token.trim()) else {
        return result(AnchorStatus::Failed, "its token is not base64".to_owned());
    };
    let imprint = audit_anchor::imprint(&anchor.statement);
    match vectispire_crypto::timestamp::verify(&token, &imprint, tsa) {
        Ok(stamp) if stamp.gen_time != anchor.gen_time => result(
            AnchorStatus::Failed,
            format!(
                "its token states {} and the anchor says {}: the anchor was edited",
                stamp.gen_time, anchor.gen_time
            ),
        ),
        Ok(stamp) => result(
            AnchorStatus::Verified,
            format!(
                "{} chained entries up to {} stamped at {} by the pinned TSA (serial {}, policy {})",
                anchor.chained_entries,
                anchor.heads.join(", "),
                stamp.gen_time,
                stamp.serial,
                stamp.policy
            ),
        ),
        Err(refused) => result(AnchorStatus::Failed, refused.0),
    }
}
