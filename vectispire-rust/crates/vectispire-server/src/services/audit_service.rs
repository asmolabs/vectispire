//! The audit log's readings — what `routes::audit` answers, and what the audit dossier exports.

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use vectispire_domain::api::{AuditEntryView, AuditVerification, Page};
use vectispire_domain::audit::verify_chain;
use vectispire_domain::audit_anchor::AnchorsDocument;
use vectispire_domain::audit_mirror;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::siem::{CefEvent, SecurityEventType};
use vectispire_storage::audit::{self, Filter, StoredEntry};

/// What a page of the log is narrowed to and ordered by, as the request asked — each member already
/// trimmed and judged by the route.
#[derive(Debug, Default)]
pub(crate) struct Search {
    pub(crate) operation_type: Option<String>,
    pub(crate) user_id: Option<String>,
    pub(crate) search: Option<String>,
    pub(crate) oldest_first: bool,
}

pub(crate) fn view(entry: StoredEntry) -> ApiResult<AuditEntryView> {
    Ok(AuditEntryView {
        id: entry.uuid()?,
        timestamp: entry.timestamp,
        operation_type: entry.operation_type,
        resource_id: entry.resource_id,
        description: entry.description,
        user_id: entry.user_id,
        ip_address: entry.ip_address,
        user_agent: entry.user_agent,
        previous_hash: entry.previous_hash,
        entry_hash: entry.entry_hash,
    })
}

/// One page of the log, and how many entries the search matches.
pub(crate) async fn page(
    state: &AppState,
    asked: Search,
    window: ListWindow,
) -> ApiResult<Page<AuditEntryView>> {
    let filter = Filter {
        operation_type: asked.operation_type,
        user_id: asked.user_id,
        search: asked.search,
        oldest_first: asked.oldest_first,
    };
    let (items, total) = audit::page(&state.db, &filter, window).await?;
    Ok(Page {
        items: items.into_iter().map(view).collect::<ApiResult<_>>()?,
        total,
        limit: window.limit(),
        offset: window.offset(),
    })
}

/// Every anchor of the chain, oldest first, with its token.
pub(crate) async fn anchors(state: &AppState) -> ApiResult<AnchorsDocument> {
    Ok(crate::audit_anchoring::document(&state.db).await?)
}

pub(crate) async fn operation_types(state: &AppState) -> ApiResult<Vec<String>> {
    Ok(audit::operation_types(&state.db).await?)
}

/// The whole trail in chain order and its verification — the route's answer, and the audit dossier's.
pub(crate) async fn verified(state: &AppState) -> ApiResult<(Vec<StoredEntry>, AuditVerification)> {
    let entries = audit::all_in_chain_order(&state.db).await?;
    let verifiable: Vec<_> = entries.iter().map(StoredEntry::verifiable).collect();
    let result = verify_chain(&verifiable);
    let mirror = match &state.audit_mirror {
        Some(file) => {
            let file = std::sync::Arc::clone(file);
            let hashes = tokio::task::spawn_blocking(move || file.entry_hashes())
                .await
                .map_err(|e| ApiError::internal(&e))?
                .map_err(|e| ApiError::internal(&e))?;
            Some(audit_mirror::compare(
                entries.iter().map(|entry| entry.entry_hash.as_deref()),
                hashes,
            ))
        }
        None => None,
    };
    let comparison = mirror.unwrap_or_default();
    let total = entries.len() as u64;
    let unverifiable = u32::try_from(result.unverifiable).unwrap_or(u32::MAX);
    let erased = u32::try_from(result.erased).unwrap_or(u32::MAX);
    let intact = result.broken.is_none() && comparison.missing_from_table == 0;
    if !intact {
        tracing::error!(broken = ?result.broken, missing_from_table = comparison.missing_from_table, "the audit trail was tampered with");
        // Java's words, Java's quirk: `broken` is already a sentence, prefixed as an entry id would be.
        let now = state.clock.now();
        let event = CefEvent::builder(SecurityEventType::AuditChainBroken, now)
            .message(Some(&audit_mirror::tampering(
                result.broken.as_deref(),
                comparison.missing_from_table,
            )))
            .action(Some("AUDIT_VERIFIED"))
            .target(result.broken.as_deref())
            .build();
        crate::siem::publish(&state.db, &event, now).await;
    }
    let verification = AuditVerification {
        intact,
        broken: result.broken,
        total,
        // An erased entry's link is verified, its content is not: counted apart, never as verified.
        verified: total.saturating_sub(u64::from(unverifiable) + u64::from(erased)),
        unverifiable,
        erased,
        // Reported rather than hidden: "nothing missing" from a mirror that does not exist reads as
        // reassurance and is not.
        mirrored: mirror.is_some(),
        missing_from_mirror: comparison.missing_from_mirror,
        missing_from_table: comparison.missing_from_table,
        checked_at: state.clock.now(),
    };
    Ok((entries, verification))
}
