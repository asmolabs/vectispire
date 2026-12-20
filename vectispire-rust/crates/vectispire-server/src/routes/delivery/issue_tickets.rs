//! The tickets on one issue — Java's `TicketingController` (`GET`/`POST /api/v1/issues/{id}/tickets`: links a
//! person records) and `IssuesController.attachTicket` (`PUT /api/v1/issues/{id}/ticket`: the reference the
//! issue itself carries, which the sweep leaves alone, the webhook finds it by and the list shows). **Screen
//! routes**: camelCase, `ListWindow`, Java's sentences and audit entries.
//!
//! **The issue's visibility comes first**, so a hidden issue answers "Issue not found." whatever the body
//! holds — a 400 for a malformed body on an issue the caller may not see would tell the two apart. **Not onto
//! a suspended tracker**: a link of a tracker the governor switched off, and a reference while the configured
//! one is off, are refused 409 `integration-disabled` — the synchronisation the switch stopped would reopen.

use crate::auth::{AnyAccount, Caller, Writer};
use crate::error::{ApiError, ApiResult};
use crate::extract::{Body, Params};
use crate::routes::accounts::ListQuery;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::integrations::{Integration, IntegrationDisabled};
use vectispire_domain::issue_view::IssueView;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::query_param;
use vectispire_domain::settings::Setting;
use vectispire_domain::ticket_provider::TicketProvider;
use vectispire_domain::tickets::links::AttachTicketRequestExt;
use vectispire_domain::tickets::links::LinkRequestExt;
use vectispire_domain::tickets::links::{
    AttachTicketRequest, Attachment, AttachmentRefusal, IssueTicketView, LinkRefusal, LinkRequest,
};
use vectispire_domain::tickets::tracker::reference_refusal;
use vectispire_storage::issue_tickets::{self as store, IssueTicketRef};
use vectispire_storage::{integrations, issues, settings_admin};

impl From<LinkRefusal> for ApiError {
    fn from(refusal: LinkRefusal) -> Self {
        Self::bad_request(refusal.to_string())
    }
}

impl From<AttachmentRefusal> for ApiError {
    fn from(refusal: AttachmentRefusal) -> Self {
        Self::bad_request(refusal.to_string())
    }
}

/// The issue, if the caller sees it — "Issue not found." for the absent and the hidden alike.
async fn visible_issue<R: crate::auth::Requirement>(
    state: &AppState,
    caller: &Caller<R>,
    raw: &str,
) -> ApiResult<(i64, IssueTicketRef)> {
    let id = query_param::path_id(raw)?;
    let visibility = caller.allowance(state).await?.visibility;
    store::issue(&state.db, id)
        .await?
        .filter(|issue| visibility.permits_row(issue.target))
        .map(|issue| (id, issue))
        .ok_or_else(|| ApiError::not_found("Issue not found."))
}

/// `GET /api/v1/issues/{id}/tickets`: the links, newest first, all of them or one page.
pub(in crate::routes) async fn list(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Path(id): Path<segment::Id>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<IssueTicketView>>> {
    let (id, _) = visible_issue(&state, &caller, &id).await?;
    let window = ListWindow::requested(query.limit, query.offset)?;
    let every = store::links(&state.db, id).await?;
    Ok(Json(match window {
        Some(window) => window.cut(&every),
        None => every,
    }))
}

/// `POST /api/v1/issues/{id}/tickets`: a link recorded, `TICKET_LINKED` audited.
pub(in crate::routes) async fn link(
    State(state): State<AppState>,
    caller: Caller<Writer>,
    Path(id): Path<segment::Id>,
    Body(body): Body<LinkRequest>,
) -> ApiResult<(StatusCode, Json<IssueTicketView>)> {
    let (id, _) = visible_issue(&state, &caller, &id).await?;
    let provider = body.provider()?;
    if !integrations::is_enabled(&state.db, provider.integration()).await? {
        return Err(IntegrationDisabled(provider.integration()).into());
    }
    let link = body.checked()?;
    let saved = store::insert_link(&state.db, id, &link, state.clock.now()).await?;
    state
        .audit(caller.record(
            AuditOperation::TicketLinked,
            id.to_string(),
            link.audit_description(),
        ))
        .await;
    Ok((StatusCode::CREATED, Json(saved)))
}

/// `PUT /api/v1/issues/{id}/ticket`: the reference the issue carries, attached or replaced — a person may
/// correct a typo, and the replacement is recorded. Recorded with its author: Vectispire will not close a
/// ticket a person attached, and attaching one stops the sweep from opening a second.
pub(in crate::routes) async fn attach(
    State(state): State<AppState>,
    caller: Caller<Writer>,
    Path(id): Path<segment::Id>,
    Body(body): Body<AttachTicketRequest>,
) -> ApiResult<Json<IssueView>> {
    let (id, issue) = visible_issue(&state, &caller, &id).await?;
    let reference = body.reference()?;
    let settings = settings_admin::snapshot(&state.db).await?;
    let provider = TicketProvider::configured(Some(settings.value(Setting::TicketProvider)));
    if let Some(integration) = provider
        .integration_key()
        .and_then(|key| Integration::by_key(&key))
        .filter(|integration| !settings.integration_on(integration.key()))
    {
        return Err(IntegrationDisabled(integration).into());
    }
    let project = vectispire_kernel::text::java_trim(settings.value(Setting::TicketProject));
    if let Some(refused) = reference_refusal(provider, &reference, project) {
        return Err(AttachmentRefusal::NotTheTrackers(refused).into());
    }
    let attachment = Attachment {
        reference,
        url: body.url()?,
    };
    if !store::attach_by_person(&state.db, id, &attachment, &caller.actor()).await? {
        return Err(ApiError::not_found("Issue not found."));
    }
    state
        .audit(caller.record(
            AuditOperation::IssueTriaged,
            id.to_string(),
            attachment.audit_description(issue.ticket_ref.as_deref()),
        ))
        .await;
    issues::find(&state.db, vectispire_kernel::ids::IssueId(id))
        .await?
        .map(Json)
        .ok_or_else(|| ApiError::not_found("Issue not found."))
}
