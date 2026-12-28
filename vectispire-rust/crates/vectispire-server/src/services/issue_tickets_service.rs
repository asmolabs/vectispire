//! The tickets on one issue — what `routes::issue_tickets` calls: the links a person records (Java's
//! `TicketingController`) and the reference the issue itself carries (`IssuesController.attachTicket`), which
//! the sweep leaves alone, the webhook finds it by and the list shows.
//!
//! **The issue's visibility comes first**, so a hidden issue answers "Issue not found." whatever the body or
//! the window holds — a 400 for a malformed body on an issue the caller may not see would tell the two apart:
//! each function takes the body, or the window, as it came and judges it after the issue. **Not onto a
//! suspended tracker**: a link of a tracker the governor switched off, and a reference while the configured
//! one is off, are refused 409 `integration-disabled` — the synchronisation the switch stopped would reopen.

use crate::auth::Actor;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::integrations::{Integration, IntegrationDisabled};
use vectispire_domain::issue_view::IssueView;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::settings::Setting;
use vectispire_domain::ticket_provider::TicketProvider;
use vectispire_domain::tickets::links::AttachTicketRequestExt;
use vectispire_domain::tickets::links::LinkRequestExt;
use vectispire_domain::tickets::links::{
    AttachTicketRequest, Attachment, AttachmentRefusal, IssueTicketView, LinkRefusal, LinkRequest,
};
use vectispire_domain::tickets::tracker::reference_refusal;
use vectispire_storage::issue_tickets::{self as store, IssueTicketRef};
use vectispire_storage::visibility::Allowance;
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
async fn visible_issue(
    state: &AppState,
    allowance: &Allowance,
    id: i64,
) -> ApiResult<IssueTicketRef> {
    store::issue(&state.db, id)
        .await?
        .filter(|issue| allowance.visibility.permits_row(issue.target))
        .ok_or_else(|| ApiError::not_found("Issue not found."))
}

/// The links, newest first, all of them or one window — judged after the issue.
pub(crate) async fn list(
    state: &AppState,
    allowance: &Allowance,
    id: i64,
    limit: Option<i64>,
    offset: Option<i64>,
) -> ApiResult<Vec<IssueTicketView>> {
    visible_issue(state, allowance, id).await?;
    let window = ListWindow::requested(limit, offset)?;
    let every = store::links(&state.db, id).await?;
    Ok(match window {
        Some(window) => window.cut(&every),
        None => every,
    })
}

/// A link recorded, `TICKET_LINKED` audited.
pub(crate) async fn link(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
    id: i64,
    body: &LinkRequest,
) -> ApiResult<IssueTicketView> {
    visible_issue(state, allowance, id).await?;
    let provider = body.provider()?;
    if !integrations::is_enabled(&state.db, provider.integration()).await? {
        return Err(IntegrationDisabled(provider.integration()).into());
    }
    let link = body.checked()?;
    let saved = store::insert_link(&state.db, id, &link, state.clock.now()).await?;
    state
        .audit(actor.record(
            AuditOperation::TicketLinked,
            id.to_string(),
            link.audit_description(),
        ))
        .await;
    Ok(saved)
}

/// The reference the issue carries, attached or replaced — a person may correct a typo, and the replacement
/// is recorded. Recorded with its author: Vectispire will not close a ticket a person attached, and attaching
/// one stops the sweep from opening a second.
pub(crate) async fn attach(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
    id: i64,
    body: &AttachTicketRequest,
) -> ApiResult<IssueView> {
    let issue = visible_issue(state, allowance, id).await?;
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
    if !store::attach_by_person(&state.db, id, &attachment, &actor.recorded_as).await? {
        return Err(ApiError::not_found("Issue not found."));
    }
    state
        .audit(actor.record(
            AuditOperation::IssueTriaged,
            id.to_string(),
            attachment.audit_description(issue.ticket_ref.as_deref()),
        ))
        .await;
    issues::find(&state.db, vectispire_kernel::ids::IssueId(id))
        .await?
        .ok_or_else(|| ApiError::not_found("Issue not found."))
}
