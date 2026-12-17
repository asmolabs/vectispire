//! `/api/v1/audit-log` — the governance readers and the audit reader.

use crate::auth::{AuditLogReader, Caller};
use crate::error::{ApiError, ApiResult};
use crate::extract::Params;
use crate::state::AppState;
use axum::Json;
use axum::extract::State;
use serde::Deserialize;
use vectispire_domain::api::{AuditEntryView, AuditVerification, Page};
use vectispire_domain::audit::verify_chain;
use vectispire_domain::audit_mirror;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::siem::{CefEvent, SecurityEventType};
use vectispire_kernel::text::non_blank;
use vectispire_storage::audit::{self, Filter, StoredEntry};

const DEFAULT_LIMIT: u32 = 50;
/// `BoundedText.SEARCH_MAX`: a search term past it is refused in words, never cut.
const SEARCH_MAX: usize = 200;

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub(in crate::routes) struct PageQuery {
    operation_type: Option<String>,
    user_id: Option<String>,
    search: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
    /// `-timestamp` (the default, newest first) or `timestamp`, oldest first.
    sort: Option<String>,
}

pub(in crate::routes) fn view(entry: StoredEntry) -> ApiResult<AuditEntryView> {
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

/// Newest first unless `sort=timestamp` asks the oldest first, a page at a time, by the one paging rule (`ListWindow`): a limit past 500 or an
/// offset between two pages is a 400. The audit log is the screens' own route — Java clamped the
/// limit to 200 instead, and no other program depends on that.
pub(in crate::routes) async fn page(
    State(state): State<AppState>,
    _caller: Caller<AuditLogReader>,
    Params(query): Params<PageQuery>,
) -> ApiResult<Json<Page<AuditEntryView>>> {
    let window = ListWindow::with_default(query.limit, query.offset, DEFAULT_LIMIT)?;
    let search = non_blank(query.search.as_deref()).map(str::to_owned);
    if search
        .as_ref()
        .is_some_and(|s| s.encode_utf16().count() > SEARCH_MAX)
    {
        return Err(ApiError::bad_request(format!(
            "\"search\" is at most {SEARCH_MAX} characters."
        )));
    }
    let oldest_first = match non_blank(query.sort.as_deref()) {
        None | Some("-timestamp") => false,
        Some("timestamp") => true,
        Some(other) => {
            return Err(ApiError::bad_request(format!(
                "Unknown sort \"{other}\". Expected timestamp or -timestamp."
            )));
        }
    };
    let filter = Filter {
        operation_type: non_blank(query.operation_type.as_deref()).map(str::to_owned),
        user_id: non_blank(query.user_id.as_deref()).map(str::to_owned),
        search,
        oldest_first,
    };
    let (items, total) = audit::page(&state.db, &filter, window).await?;
    Ok(Json(Page {
        items: items.into_iter().map(view).collect::<ApiResult<_>>()?,
        total,
        limit: window.limit(),
        offset: window.offset(),
    }))
}

/// `GET /api/v1/audit-log/anchors`: every anchor of the chain, oldest first, with its token — what an auditor
/// verifies a log against, offline (`vectispire-verify --anchors … --tsa-cert …`). The audit log's readers.
pub(in crate::routes) async fn anchors(
    State(state): State<AppState>,
    _caller: Caller<AuditLogReader>,
) -> ApiResult<Json<vectispire_domain::audit_anchor::AnchorsDocument>> {
    Ok(Json(crate::audit_anchoring::document(&state.db).await?))
}

pub(in crate::routes) async fn operation_types(
    State(state): State<AppState>,
    _caller: Caller<AuditLogReader>,
) -> ApiResult<Json<Vec<String>>> {
    Ok(Json(audit::operation_types(&state.db).await?))
}

/// The chain verified end to end, and compared with the mirror when one is configured — Java's
/// `AuditLogQueryService.verify`. **The chain holding is not the whole answer**: an entry the mirror has
/// and the table lost leaves the chain intact by construction, so `intact` says both. A tampering found is
/// said to the SIEM every time it is found, through the outbox the tampering did not touch.
pub(in crate::routes) async fn verify(
    State(state): State<AppState>,
    _caller: Caller<AuditLogReader>,
) -> ApiResult<Json<AuditVerification>> {
    Ok(Json(verified(&state).await?.1))
}

/// The whole trail in chain order and its verification — the route's answer, and the audit dossier's.
pub(in crate::routes) async fn verified(
    state: &AppState,
) -> ApiResult<(Vec<StoredEntry>, AuditVerification)> {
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
