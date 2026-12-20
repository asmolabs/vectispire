//! `/api/v1/teams` — the teams' administration screen, administrators only. **A screen's routes**:
//! camelCase, `ListWindow` paging; the rules, the refusals and the audit sentences are Java's
//! (`TeamAdministrationService`, `TeamRules`). A team's grants are read by the visibility with the
//! account's own, unioned.

use crate::auth::{Administrator, Caller};
use crate::error::{ApiError, ApiResult};
use crate::extract::{Body, Params};
use crate::routes::accounts::{ListQuery, path_id, require_grantable};
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use std::sync::Arc;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::grants::{self, GrantRequest, TargetGrant};
use vectispire_domain::notification_channel::ChannelKind;
use vectispire_domain::outbound::Policy;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::team::{
    self, TeamChange, TeamChannel, TeamInputError, TeamName, TeamRequest, TeamSummary,
    WebhookRequest,
};
use vectispire_kernel::text::java_trim;
use vectispire_storage::teams::ChannelWrite;
use vectispire_storage::{grants as grant_store, notifications as notification_store, teams};

impl From<TeamInputError> for ApiError {
    fn from(error: TeamInputError) -> Self {
        Self::bad_request(error.to_string())
    }
}

fn not_found() -> ApiError {
    ApiError::not_found("Team not found.")
}

async fn team(state: &AppState, raw: &str) -> ApiResult<TeamSummary> {
    let id = path_id(raw, "team")?;
    teams::find(&state.db, id).await?.ok_or_else(not_found)
}

async fn refuse_taken(state: &AppState, name: &TeamName, except: Option<i64>) -> ApiResult<()> {
    if teams::name_taken(&state.db, name, except).await? {
        return Err(ApiError::bad_request(format!(
            "A team named \"{}\" already exists.",
            name.as_str()
        )));
    }
    Ok(())
}

/// `GET /api/v1/teams`: by name whatever its casing, all of them or one page.
pub(in crate::routes) async fn list(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<TeamSummary>>> {
    let window = ListWindow::requested(query.limit, query.offset)?;
    let every = teams::list(&state.db).await?;
    Ok(Json(match window {
        Some(window) => window.cut(&every),
        None => every,
    }))
}

/// `POST /api/v1/teams`.
pub(in crate::routes) async fn create(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Body(body): Body<TeamRequest>,
) -> ApiResult<(StatusCode, Json<TeamSummary>)> {
    let name = TeamName::try_from(body.name.as_deref().unwrap_or(""))?;
    refuse_taken(&state, &name, None).await?;
    let description = body.description.as_deref().and_then(team::description);
    let id = teams::create(&state.db, &name, description.as_deref(), state.clock.now()).await?;
    state
        .audit(caller.record(
            AuditOperation::TeamUpdated,
            id.to_string(),
            format!("Team created: {}", name.as_str()),
        ))
        .await;
    let created = teams::find(&state.db, id).await?.ok_or_else(not_found)?;
    Ok((StatusCode::CREATED, Json(created)))
}

/// `PATCH /api/v1/teams/{id}`: either member may be left out, which leaves it as it is.
pub(in crate::routes) async fn change(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Id>,
    Body(body): Body<TeamRequest>,
) -> ApiResult<Json<TeamSummary>> {
    let held = team(&state, &raw).await?;
    let change = TeamChange::try_from(&body)?;
    if let Some(name) = &change.name {
        refuse_taken(&state, name, Some(held.id)).await?;
    }
    teams::update(
        &state.db,
        held.id,
        change.name.as_ref(),
        change.description.as_ref().map(Option::as_deref),
    )
    .await?;
    let after = teams::find(&state.db, held.id)
        .await?
        .ok_or_else(not_found)?;
    let renamed = if after.name == held.name {
        String::new()
    } else {
        format!(" → {}", after.name)
    };
    state
        .audit(caller.record(
            AuditOperation::TeamUpdated,
            held.id.to_string(),
            format!("Team {} updated{renamed}", held.name),
        ))
        .await;
    Ok(Json(after))
}

/// `DELETE /api/v1/teams/{id}`: every member loses, at once, everything the team owned — the entry names
/// the counts, since "deleted team Backend" and "deleted Backend, 11 people, 40 repositories" are not the
/// same sentence to whoever reads the log afterwards.
pub(in crate::routes) async fn remove(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<StatusCode> {
    let held = team(&state, &raw).await?;
    teams::delete(&state.db, held.id).await?;
    state
        .audit(caller.record(
            AuditOperation::TeamUpdated,
            held.id.to_string(),
            format!(
                "Team deleted: {} ({} member(s), {} target(s))",
                held.name, held.member_count, held.target_count
            ),
        ))
        .await;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /api/v1/teams/{id}/members`: the members' account ids, ascending, all of them or one page.
pub(in crate::routes) async fn members(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
    Path(raw): Path<segment::Id>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<i64>>> {
    let held = team(&state, &raw).await?;
    let window = ListWindow::requested(query.limit, query.offset)?;
    let every = teams::members(&state.db, held.id).await?;
    Ok(Json(match window {
        Some(window) => window.cut(&every),
        None => every,
    }))
}

/// `PUT /api/v1/teams/{id}/members`: wholesale. An id that is no account is refused rather than
/// skipped: a screen sending one is out of date, and dropping it silently makes the result differ from
/// what was sent without anybody being told.
pub(in crate::routes) async fn replace_members(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Id>,
    Body(body): Body<Vec<Option<i64>>>,
) -> ApiResult<Json<Vec<i64>>> {
    let held = team(&state, &raw).await?;
    let wanted = team::members(&body);
    let existing = teams::existing_accounts(&state.db, &wanted).await?;
    let unknown: Vec<i64> = wanted
        .iter()
        .copied()
        .filter(|id| !existing.contains(id))
        .collect();
    if !unknown.is_empty() {
        return Err(TeamInputError::UnknownAccounts(unknown).into());
    }
    teams::replace_members(&state.db, held.id, &wanted).await?;
    state
        .audit(caller.record(
            AuditOperation::TeamAccessChanged,
            held.id.to_string(),
            format!("Members of {}: {}", held.name, wanted.len()),
        ))
        .await;
    Ok(Json(wanted))
}

/// `GET /api/v1/teams/{id}/targets`: what the team owns, each named — a project grant included.
pub(in crate::routes) async fn grants(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
    Path(raw): Path<segment::Id>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<TargetGrant>>> {
    let held = team(&state, &raw).await?;
    let window = ListWindow::requested(query.limit, query.offset)?;
    let every = teams::grants(&state.db, held.id).await?;
    let page = match window {
        Some(window) => window.cut(&every),
        None => every,
    };
    Ok(Json(grant_store::named(&state.db, &page).await?))
}

/// `PUT /api/v1/teams/{id}/targets`: wholesale, each new grant checked against what exists and what
/// the granter sees.
pub(in crate::routes) async fn replace_grants(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Id>,
    Body(body): Body<Vec<Option<GrantRequest>>>,
) -> ApiResult<Json<Vec<TargetGrant>>> {
    let held = team(&state, &raw).await?;
    let owned = teams::grants(&state.db, held.id).await?;
    let wanted = grants::requested(&body)?;
    let granter = caller.allowance(&state).await?.visibility;
    require_grantable(&state, &wanted, &owned, &granter).await?;
    teams::replace_grants(&state.db, held.id, &wanted).await?;
    state
        .audit(caller.record(
            AuditOperation::TeamAccessChanged,
            held.id.to_string(),
            format!("Targets of {}: {}", held.name, wanted.len()),
        ))
        .await;
    Ok(Json(grant_store::named(&state.db, &wanted).await?))
}

/// `PUT /api/v1/teams/{id}/webhook`: sets or clears the team's own notification channel; empty falls
/// back to the global webhook. **Checked against the outbound guard as it is typed** — the policy of the
/// global webhook, private destinations only when the operator allowed them — and again at every send,
/// which is what stops a value written straight into the database. Setting one while the governor has
/// switched `notification.webhook` off is refused (409 `integration-disabled`), before anything is
/// resolved; removing one is always accepted.
pub(in crate::routes) async fn set_webhook(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Id>,
    Body(body): Body<WebhookRequest>,
) -> ApiResult<Json<TeamSummary>> {
    let held = team(&state, &raw).await?;
    let off =
        || crate::routes::settings::integration_disabled(ChannelKind::Webhook.integration_key());
    // Java's order: the switch before the URL's length, and both before the guard resolves anything.
    let asks_one = !java_trim(body.url.as_deref().unwrap_or("")).is_empty();
    if asks_one && !notification_store::switched_on(&state.db, ChannelKind::Webhook).await? {
        return Err(off());
    }
    let channel = TeamChannel::try_from(&body)?;
    match &channel {
        TeamChannel::Cleared => teams::clear_webhook(&state.db, held.id).await?,
        TeamChannel::Set(url) => {
            let policy = if notification_store::settings(&state.db)
                .await?
                .allow_private_url
            {
                Policy::InternalAllowed
            } else {
                Policy::PublicOnly
            };
            let guard = Arc::clone(&state.egress.guard);
            let typed = url.clone();
            tokio::task::spawn_blocking(move || guard.validate(&typed, policy, "team webhook URL"))
                .await
                .map_err(|failure| ApiError::internal(&failure))?
                .map_err(|refused| {
                    ApiError::new(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        ProblemCode::UnsafeUrl,
                        refused.to_string(),
                    )
                })?;
            match teams::set_webhook(&state.db, held.id, url).await? {
                ChannelWrite::Done => {}
                ChannelWrite::NoTeam => return Err(not_found()),
                ChannelWrite::ChannelOff => return Err(off()),
            }
        }
    }
    state
        .audit(caller.record(
            AuditOperation::TeamAccessChanged,
            held.id.to_string(),
            channel.described(&held.name),
        ))
        .await;
    Ok(Json(
        teams::find(&state.db, held.id)
            .await?
            .ok_or_else(not_found)?,
    ))
}
