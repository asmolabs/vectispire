//! The tickets on one issue — Java's `TicketingController` (`GET`/`POST /api/v1/issues/{id}/tickets`: links a
//! person records) and `IssuesController.attachTicket` (`PUT /api/v1/issues/{id}/ticket`: the reference the
//! issue itself carries, which the sweep leaves alone, the webhook finds it by and the list shows). **Screen
//! routes**: camelCase, `ListWindow`, Java's sentences and audit entries.
//!
//! **The issue's visibility comes first**, so a hidden issue answers "Issue not found." whatever the body
//! holds — a 400 for a malformed body on an issue the caller may not see would tell the two apart. **Not onto
//! a suspended tracker**: a link of a tracker the governor switched off, and a reference while the configured
//! one is off, are refused 409 `integration-disabled` — the synchronisation the switch stopped would reopen.
//! All of it is `issue_tickets_service`'s: a handler parses the path's id (400) and hands the body, or the
//! window, on as it came.

use crate::auth::{Actor, AnyAccount, Scoped, Writer};
use crate::error::ApiResult;
use crate::extract::{Body, Params};
use crate::issue_tickets_service as service;
use crate::routes::accounts::ListQuery;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use vectispire_domain::issue_view::IssueView;
use vectispire_domain::query_param;
use vectispire_domain::tickets::links::{AttachTicketRequest, IssueTicketView, LinkRequest};

/// `GET /api/v1/issues/{id}/tickets`: the links, newest first, all of them or one page.
pub(in crate::routes) async fn list(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Path(id): Path<segment::Id>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<IssueTicketView>>> {
    let id = query_param::path_id(&id)?;
    Ok(Json(
        service::list(&state, &allowance, id, query.limit, query.offset).await?,
    ))
}

/// `POST /api/v1/issues/{id}/tickets`: a link recorded, `TICKET_LINKED` audited.
pub(in crate::routes) async fn link(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<Writer>,
    Path(id): Path<segment::Id>,
    Body(body): Body<LinkRequest>,
) -> ApiResult<(StatusCode, Json<IssueTicketView>)> {
    let id = query_param::path_id(&id)?;
    let saved = service::link(&state, &Actor::from(&caller), &allowance, id, &body).await?;
    Ok((StatusCode::CREATED, Json(saved)))
}

/// `PUT /api/v1/issues/{id}/ticket`: the reference the issue carries, attached or replaced — a person may
/// correct a typo, and the replacement is recorded. Recorded with its author: Vectispire will not close a
/// ticket a person attached, and attaching one stops the sweep from opening a second.
pub(in crate::routes) async fn attach(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<Writer>,
    Path(id): Path<segment::Id>,
    Body(body): Body<AttachTicketRequest>,
) -> ApiResult<Json<IssueView>> {
    let id = query_param::path_id(&id)?;
    Ok(Json(
        service::attach(&state, &Actor::from(&caller), &allowance, id, &body).await?,
    ))
}
