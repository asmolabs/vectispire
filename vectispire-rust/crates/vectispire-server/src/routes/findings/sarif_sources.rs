//! `/api/v1/sarif-sources` — the declared internal sources (decisions 0017 §7, 0032 §7). **Declaring,
//! suspending and removing one is the platform governor's**: it is the platform saying "this producer is
//! inside the organisation", the kind of rule `Role::governs_platform` exists for. Reading them is
//! governance, answered to the roles that read it. **A screen's routes**: camelCase, `ListWindow`
//! paging; the rules, the refusals and the audit sentences are Java's (`SarifSourceService`).
//!
//! The reads, the refusals that need one and the audit entries are `sarif_sources_service`'s.

use crate::auth::{Actor, Caller, GovernanceReader, PlatformGovernor};
use crate::error::ApiResult;
use crate::extract::{Body, Params};
use crate::routes::accounts::{ListQuery, path_id};
use crate::sarif_sources_service as service;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::sarif_sources::{
    Declaration, DeclarationRequest, EnabledRequest, SarifSourceView, SourceInputError,
};

/// `GET /api/v1/sarif-sources`: by slug, all of them or one page, each with its key's name.
pub(in crate::routes) async fn list(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<SarifSourceView>>> {
    let window = ListWindow::requested(query.limit, query.offset)?;
    Ok(Json(service::list(&state, window).await?))
}

/// `POST /api/v1/sarif-sources`: refused with a reason the governor can act on, before anything is
/// written — a declaration that could never work is worse than none.
pub(in crate::routes) async fn declare(
    State(state): State<AppState>,
    caller: Caller<PlatformGovernor>,
    Body(body): Body<DeclarationRequest>,
) -> ApiResult<(StatusCode, Json<SarifSourceView>)> {
    let declaration = Declaration::try_from(&body)?;
    let view = service::declare(&state, &Actor::from(&caller), &declaration).await?;
    Ok((StatusCode::CREATED, Json(view)))
}

/// `PUT /api/v1/sarif-sources/{id}/enabled`: its key is refused while it is disabled. Repeating records
/// nothing.
pub(in crate::routes) async fn set_enabled(
    State(state): State<AppState>,
    caller: Caller<PlatformGovernor>,
    Path(raw): Path<segment::Id>,
    Body(body): Body<EnabledRequest>,
) -> ApiResult<Json<SarifSourceView>> {
    let id = path_id(&raw, "SARIF source")?;
    let enabled = body.enabled.ok_or(SourceInputError::EnabledMissing)?;
    Ok(Json(
        service::set_enabled(&state, &Actor::from(&caller), id, enabled).await?,
    ))
}

/// `DELETE /api/v1/sarif-sources/{id}`: the issues it imported stay, and keep naming it — a slug
/// declared again continues the same backlog.
pub(in crate::routes) async fn remove(
    State(state): State<AppState>,
    caller: Caller<PlatformGovernor>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<StatusCode> {
    let id = path_id(&raw, "SARIF source")?;
    service::remove(&state, &Actor::from(&caller), id).await?;
    Ok(StatusCode::NO_CONTENT)
}
