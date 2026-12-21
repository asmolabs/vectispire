//! `/api/v1/audit-log` — the governance readers and the audit reader. The reads and the verification are
//! [`crate::audit_service`]'s, which the audit dossier calls too.

use crate::audit_service::{self as service, Search};
pub(in crate::routes) use crate::audit_service::{verified, view};
use crate::auth::{AuditLogReader, Caller};
use crate::error::{ApiError, ApiResult};
use crate::extract::Params;
use crate::state::AppState;
use axum::Json;
use axum::extract::State;
use serde::Deserialize;
use vectispire_domain::api::{AuditEntryView, AuditVerification, Page};
use vectispire_domain::paging::ListWindow;
use vectispire_kernel::text::non_blank;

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
    let asked = Search {
        operation_type: non_blank(query.operation_type.as_deref()).map(str::to_owned),
        user_id: non_blank(query.user_id.as_deref()).map(str::to_owned),
        search,
        oldest_first,
    };
    Ok(Json(service::page(&state, asked, window).await?))
}

/// `GET /api/v1/audit-log/anchors`: every anchor of the chain, oldest first, with its token — what an auditor
/// verifies a log against, offline (`vectispire-verify --anchors … --tsa-cert …`). The audit log's readers.
pub(in crate::routes) async fn anchors(
    State(state): State<AppState>,
    _caller: Caller<AuditLogReader>,
) -> ApiResult<Json<vectispire_domain::audit_anchor::AnchorsDocument>> {
    Ok(Json(service::anchors(&state).await?))
}

pub(in crate::routes) async fn operation_types(
    State(state): State<AppState>,
    _caller: Caller<AuditLogReader>,
) -> ApiResult<Json<Vec<String>>> {
    Ok(Json(service::operation_types(&state).await?))
}

/// The chain verified end to end, and compared with the mirror when one is configured — Java's
/// `AuditLogQueryService.verify`. **The chain holding is not the whole answer**: an entry the mirror has
/// and the table lost leaves the chain intact by construction, so `intact` says both. A tampering found is
/// said to the SIEM every time it is found, through the outbox the tampering did not touch.
pub(in crate::routes) async fn verify(
    State(state): State<AppState>,
    _caller: Caller<AuditLogReader>,
) -> ApiResult<Json<AuditVerification>> {
    Ok(Json(service::verified(&state).await?.1))
}
