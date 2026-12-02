//! `/api/v1/audit-log` — governance readers only.

use crate::auth::{Caller, GovernanceReader};
use crate::error::{ApiError, ApiResult};
use crate::extract::Params;
use crate::state::AppState;
use axum::Json;
use axum::extract::State;
use serde::Deserialize;
use vectispire_domain::api::{AuditEntryView, AuditVerification, Page};
use vectispire_domain::audit::verify_chain;
use vectispire_domain::text::non_blank;
use vectispire_storage::audit::{self, Filter, StoredEntry};

const DEFAULT_LIMIT: i64 = 50;
const MAX_PAGE_SIZE: i64 = 200;
/// `BoundedText.SEARCH_MAX`: a search term past it is refused in words, never cut.
const SEARCH_MAX: usize = 200;

#[derive(Debug, Deserialize)]
pub struct PageQuery {
    operation_type: Option<String>,
    user_id: Option<String>,
    search: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

fn view(entry: StoredEntry) -> ApiResult<AuditEntryView> {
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

/// Newest first. The limit is clamped, as Java clamps it, rather than refused: this list predates
/// `ListWindow` and its clients send what it always accepted.
pub async fn page(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
    Params(query): Params<PageQuery>,
) -> ApiResult<Json<Page<AuditEntryView>>> {
    let limit = query.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_PAGE_SIZE);
    let offset = query.offset.unwrap_or(0).max(0);
    let search = non_blank(query.search.as_deref()).map(str::to_owned);
    if search
        .as_ref()
        .is_some_and(|s| s.encode_utf16().count() > SEARCH_MAX)
    {
        return Err(ApiError::bad_request(format!(
            "\"search\" is at most {SEARCH_MAX} characters."
        )));
    }
    let filter = Filter {
        operation_type: non_blank(query.operation_type.as_deref()).map(str::to_owned),
        user_id: non_blank(query.user_id.as_deref()).map(str::to_owned),
        search,
    };
    let (limit, offset) = (
        u32::try_from(limit).unwrap_or(50),
        u32::try_from(offset).unwrap_or(u32::MAX),
    );
    let (items, total) = audit::page(&state.db, &filter, limit, offset).await?;
    Ok(Json(Page {
        items: items.into_iter().map(view).collect::<ApiResult<_>>()?,
        total,
        limit,
        offset,
    }))
}

pub async fn operation_types(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
) -> ApiResult<Json<Vec<String>>> {
    Ok(Json(audit::operation_types(&state.db).await?))
}

/// The chain verified end to end. **No mirror yet**: `mirrored` is false, so a deletion of the
/// newest entries — which the chain cannot see — is not detected by this control plane.
pub async fn verify(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
) -> ApiResult<Json<AuditVerification>> {
    let entries = audit::all_in_chain_order(&state.db).await?;
    let verifiable: Vec<_> = entries.iter().map(StoredEntry::verifiable).collect();
    let result = verify_chain(&verifiable);
    let total = entries.len() as u64;
    let unverifiable = u32::try_from(result.unverifiable).unwrap_or(u32::MAX);
    if let Some(broken) = &result.broken {
        tracing::error!(%broken, "the audit chain is broken");
    }
    Ok(Json(AuditVerification {
        intact: result.broken.is_none(),
        broken: result.broken,
        total,
        verified: total - u64::from(unverifiable),
        unverifiable,
        mirrored: false,
        missing_from_mirror: 0,
        missing_from_table: 0,
        checked_at: state.clock.now(),
    }))
}
