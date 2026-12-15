//! `/api/v1/forge-connections/**` — forge connections, their discoveries, the selection and the import (decision
//! 0037; Java's `ForgeConnectionsController`, `ForgeDiscoveriesController` and `ForgeImportsController`).
//! **Screen routes**, administrators only and sessions only: a connection reveals the name of every repository
//! an organisation holds, and an import creates targets. camelCase, `ListWindow`, Java's sentences, Java's audit
//! entries and SIEM signals.
//!
//! **Two refusals are recorded and signalled** — `FORGE_CONNECTION_REFUSED`, `VECTI-SEC-036` — the ones that
//! are how an attack through this form looks: an address the outbound guard blocks and a token broader than
//! read-only. **A pinned CA** (`caPem`) is read as Java's `PinnedCa` reads a pasted one — CA certificates only,
//! current now, the whole paste read — and the token is presented through it alone, the public CAs not trusted
//! for the server.

use super::accounts::ListQuery;
use super::credentials::sealed;
use crate::auth::{Administrator, Caller};
use crate::error::{ApiError, ApiResult};
use crate::extract::{Body, Params};
use crate::forges::probe::{self, Target};
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::Deserialize;
use std::collections::HashMap;
use uuid::Uuid;
use vectispire_crypto::{Context, Decrypted};
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::forges::ForgeConnectionViewExt;
use vectispire_domain::forges::ForgeKindExt;
use vectispire_domain::forges::discovery::{
    Change, DiscoveryState, ForgeDiscoveryView, LISTED, RepositoryPage, requested_description,
};
use vectispire_domain::forges::selection::{
    self, ForgeCandidatePage, ForgeImportPreview, ForgeImportResult, ForgeImportedTarget,
    ForgeSelection, ImportRequest, Plan, PlanInputs, SelectionChange, SelectionFilter,
    SelectionFilters,
};
use vectispire_domain::forges::{
    ConnectionRefusal, ForgeAddress, ForgeConnectionChange, ForgeConnectionRequest,
    ForgeConnectionView, ForgeKind, ForgeToken, FormRefusal, StoredConnection, connection_name,
    name_taken, owner_of, policy_of, refuse_for_cloud,
};
use vectispire_domain::integrations::IntegrationDisabled;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::pinned_ca::{PinnedCa, Refused, Subject};
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::siem::SecurityEventType;
use vectispire_domain::target::redact_url;
use vectispire_kernel::encryption::EncryptionState;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::secret::Secret;
use vectispire_storage::forges::{self as store, ImportTarget, SnapshotColumn};
use vectispire_storage::{integrations, target_admin};

const NOT_FOUND: &str = "Forge connection not found.";
/// `caOf`: a pasted CA read and checked, `None` for a blank one — which clears the pin.
fn ca_of(pem: Option<&str>, now: Instant) -> Result<Option<PinnedCa>, Refused> {
    pem.filter(|pem| !pem.trim().is_empty())
        .map(|pem| PinnedCa::parse_pasted(pem, now, Subject::FORGE))
        .transpose()
}

impl From<FormRefusal> for ApiError {
    fn from(refusal: FormRefusal) -> Self {
        Self::bad_request(refusal.0)
    }
}

impl From<ConnectionRefusal> for ApiError {
    fn from(refusal: ConnectionRefusal) -> Self {
        Self::bad_request(refusal.sentence)
    }
}

fn with_code(
    status: StatusCode,
    code: &str,
    detail: String,
    members: &[(&str, serde_json::Value)],
) -> ApiError {
    let mut error = ApiError {
        code: code.to_owned(),
        ..ApiError::new(status, ProblemCode::Conflict, detail)
    };
    for (name, value) in members {
        error.members.insert((*name).to_owned(), value.clone());
    }
    error
}

fn connection_id(raw: &str) -> ApiResult<Uuid> {
    Uuid::try_parse(raw)
        .ok()
        .filter(|id| id.hyphenated().to_string() == raw.to_ascii_lowercase())
        .ok_or_else(|| {
            ApiError::bad_request(format!(
                "\"{}\" is not a valid forge connection identifier.",
                raw.chars().take(40).collect::<String>()
            ))
        })
}

async fn require(state: &AppState, raw: &str) -> ApiResult<StoredConnection> {
    store::connection(&state.db, connection_id(raw)?)
        .await?
        .ok_or_else(|| ApiError::not_found(NOT_FOUND))
}

async fn require_enabled(state: &AppState, kind: ForgeKind) -> ApiResult<()> {
    if integrations::is_enabled(&state.db, kind.integration()).await? {
        Ok(())
    } else {
        Err(IntegrationDisabled(kind.integration()).into())
    }
}

async fn encryption_state(state: &AppState, connection: &StoredConnection) -> EncryptionState {
    state
        .keys
        .open(
            &connection.sealed_token,
            &Context::forge_connection(&connection.id.to_string()),
        )
        .await
        .state()
        .into()
}

async fn view(state: &AppState, connection: &StoredConnection) -> ApiResult<ForgeConnectionView> {
    let enabled = integrations::is_enabled(&state.db, connection.kind.integration()).await?;
    let latest = store::latest_discoveries(&state.db)
        .await?
        .remove(&connection.id);
    let imported = store::imported_counts(&state.db)
        .await?
        .get(&connection.id)
        .copied()
        .unwrap_or(0);
    Ok(ForgeConnectionView::of(
        connection,
        encryption_state(state, connection).await,
        enabled,
        latest,
        imported,
    ))
}

/// Presents the token; a refusal that is how an attack looks is recorded and signalled, then answered 400.
async fn probe_or_refuse(
    state: &AppState,
    caller: &Caller<Administrator>,
    target: &Target,
    token: &str,
    id: Option<Uuid>,
    refusal: &str,
) -> ApiResult<vectispire_domain::forges::Probe> {
    require_enabled(state, target.address.edition.kind()).await?;
    match probe::probe(state, target, token).await {
        Ok(probe) => Ok(probe),
        Err(refused) => {
            if refused.reason.signalled() {
                state
                    .audit(caller.record(
                        AuditOperation::ForgeConnectionRefused,
                        id.map_or_else(|| "null".to_owned(), |id| id.to_string()),
                        format!(
                            "{refusal} ({}, {}): {}",
                            refused.reason.wire_name(),
                            target.where_(),
                            refused.sentence
                        ),
                    ))
                    .await;
            }
            Err(refused.into())
        }
    }
}

async fn changed(
    state: &AppState,
    caller: &Caller<Administrator>,
    connection: &StoredConnection,
    description: String,
    signalled: bool,
) {
    let record = caller.record(
        AuditOperation::ForgeConnectionChanged,
        connection.id.to_string(),
        description,
    );
    state
        .audit(if signalled {
            record.signalling(SecurityEventType::ForgeConnectionChanged)
        } else {
            record
        })
        .await;
}

/// `GET /api/v1/forge-connections`: by name, all or one page — never a token.
pub async fn list(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<ForgeConnectionView>>> {
    let window = ListWindow::requested(query.limit, query.offset)?;
    let every = store::connections(&state.db).await?;
    let page = match window {
        Some(window) => window.cut(&every),
        None => every,
    };
    let latest = store::latest_discoveries(&state.db).await?;
    let imported = store::imported_counts(&state.db).await?;
    let mut views = Vec::with_capacity(page.len());
    for connection in &page {
        let enabled = integrations::is_enabled(&state.db, connection.kind.integration()).await?;
        views.push(ForgeConnectionView::of(
            connection,
            encryption_state(&state, connection).await,
            enabled,
            latest.get(&connection.id).cloned(),
            imported.get(&connection.id).copied().unwrap_or(0),
        ));
    }
    Ok(Json(views))
}

/// `GET /api/v1/forge-connections/{id}`.
pub async fn get_one(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
    Path(id): Path<String>,
) -> ApiResult<Json<ForgeConnectionView>> {
    let connection = require(&state, &id).await?;
    Ok(Json(view(&state, &connection).await?))
}

/// `POST /api/v1/forge-connections`: the token probed against the forge before anything is kept.
pub async fn create(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Body(body): Body<ForgeConnectionRequest>,
) -> ApiResult<(StatusCode, Json<ForgeConnectionView>)> {
    let name = connection_name(body.name.as_deref())?;
    let kind = ForgeKind::parse(body.kind.as_deref())?;
    // Before the form's other words: no field of it can make a disabled forge acceptable.
    require_enabled(&state, kind).await?;
    let address = ForgeAddress::of(kind, body.base_url.as_deref())?;
    let owner = owner_of(kind, body.owner.as_deref())?;
    let internal = body.internal_network == Some(true);
    let ca = ca_of(body.ca_pem.as_deref(), state.clock.now())?;
    refuse_for_cloud(address.edition, internal, ca.is_some())?;
    let token = ForgeToken::parse(body.token.as_ref().map(Secret::expose))?;
    if store::name_taken(&state.db, &name, None).await? {
        return Err(name_taken(&name).into());
    }
    let target = Target {
        address: address.clone(),
        owner: owner.clone(),
        policy: policy_of(internal),
        trust: ca.clone(),
    };
    let probed = probe_or_refuse(
        &state,
        &caller,
        &target,
        token.expose(),
        None,
        &format!("Forge connection {name} refused"),
    )
    .await?;
    let now = state.clock.now();
    let id = Uuid::new_v4();
    let mut connection = StoredConnection {
        id,
        name,
        kind,
        edition: address.edition,
        base_url: address.base_url,
        owner,
        internal_network: internal,
        ca_pem: ca.map(|ca| ca.pem().to_owned()),
        sealed_token: sealed(
            &state,
            token.expose(),
            &Context::forge_connection(&id.to_string()),
        )
        .await?,
        credential_kind: String::new(),
        scopes: None,
        can_write: None,
        token_expires_at: None,
        forge_version: None,
        probed_at: now,
        created_at: now,
        created_by: caller.actor(),
        updated_at: now,
        updated_by: caller.actor(),
    };
    connection.apply(&probed, now);
    if store::insert_connection(&state.db, &connection)
        .await?
        .is_err()
    {
        return Err(name_taken(&connection.name).into());
    }
    changed(
        &state,
        &caller,
        &connection,
        format!("Forge connection created: {}", connection.describe()),
        true,
    )
    .await;
    Ok((StatusCode::CREATED, Json(view(&state, &connection).await?)))
}

/// `PUT /api/v1/forge-connections/{id}/token`: rotation in place, the new token probed as at creation.
pub async fn replace_token(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(id): Path<String>,
    Body(body): Body<vectispire_domain::forges::ForgeTokenReplacement>,
) -> ApiResult<Json<ForgeConnectionView>> {
    let mut connection = require(&state, &id).await?;
    let token = ForgeToken::parse(body.token.as_ref().map(Secret::expose))?;
    let trust = connection.trust(state.clock.now())?;
    let target = stored_target(&connection, connection.internal_network, trust)?;
    let probed = probe_or_refuse(
        &state,
        &caller,
        &target,
        token.expose(),
        Some(connection.id),
        &format!("Forge connection {}: new token refused", connection.name),
    )
    .await?;
    let now = state.clock.now();
    connection.sealed_token = sealed(
        &state,
        token.expose(),
        &Context::forge_connection(&connection.id.to_string()),
    )
    .await?;
    connection.apply(&probed, now);
    connection.updated_at = now;
    connection.updated_by = caller.actor();
    if !matches!(
        store::update_connection(&state.db, &connection).await?,
        Ok(true)
    ) {
        return Err(ApiError::not_found(NOT_FOUND));
    }
    changed(
        &state,
        &caller,
        &connection,
        format!("Forge connection token replaced: {}", connection.describe()),
        true,
    )
    .await;
    Ok(Json(view(&state, &connection).await?))
}

fn stored_target(
    connection: &StoredConnection,
    internal: bool,
    trust: Option<PinnedCa>,
) -> ApiResult<Target> {
    Ok(Target {
        address: connection.address()?,
        owner: connection.owner.clone(),
        policy: policy_of(internal),
        trust,
    })
}

/// `PATCH /api/v1/forge-connections/{id}`: renamed, or presented otherwise — which probes the stored token
/// again first. Saving re-seals a token still sealed under a previous key.
pub async fn update(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(id): Path<String>,
    Body(body): Body<ForgeConnectionChange>,
) -> ApiResult<Json<ForgeConnectionView>> {
    let mut connection = require(&state, &id).await?;
    let name = match body.name.as_deref() {
        Some(raw) => connection_name(Some(raw))?,
        None => connection.name.clone(),
    };
    let internal = body.internal_network.unwrap_or(connection.internal_network);
    let now = state.clock.now();
    // The stored one checked current too: a lapsed CA is replaced before anything else changes, as in Java.
    let ca = match body.ca_pem.as_deref() {
        None => connection.trust(now)?,
        Some(pem) => ca_of(Some(pem), now)?,
    };
    let pem = ca.as_ref().map(|ca| ca.pem().to_owned());
    refuse_for_cloud(connection.edition, internal, ca.is_some())?;
    if name.to_lowercase() != connection.name.to_lowercase()
        && store::name_taken(&state.db, &name, Some(connection.id)).await?
    {
        return Err(name_taken(&name).into());
    }
    let trust_changed = internal != connection.internal_network || pem != connection.ca_pem;
    let context = Context::forge_connection(&connection.id.to_string());
    let opened = state.keys.open(&connection.sealed_token, &context).await;
    if trust_changed {
        let Some(token) = opened.plain() else {
            return Err(ApiError::bad_request(
                "The token can no longer be decrypted by any configured key: replace it first, then change how it is presented.",
            ));
        };
        let target = stored_target(&connection, internal, ca.clone())?;
        let probed = probe_or_refuse(
            &state,
            &caller,
            &target,
            token.expose(),
            Some(connection.id),
            &format!("Forge connection {}: change refused", connection.name),
        )
        .await?;
        connection.apply(&probed, now);
    }
    // Re-sealed only under a current key (or Vault): an edit made while only previous keys are set keeps the
    // token as it is.
    let resealed = if let (Decrypted::PreviousKey(token), true) = (&opened, state.keys.can_seal()) {
        connection.sealed_token = sealed(&state, token.expose(), &context).await?;
        true
    } else {
        false
    };
    let previous = std::mem::replace(&mut connection.name, name);
    connection.internal_network = internal;
    connection.ca_pem = pem;
    connection.updated_at = now;
    connection.updated_by = caller.actor();
    match store::update_connection(&state.db, &connection).await? {
        Ok(true) => {}
        Ok(false) => return Err(ApiError::not_found(NOT_FOUND)),
        Err(_) => return Err(name_taken(&connection.name).into()),
    }
    let what = format!(
        "{}{}{}",
        if previous == connection.name {
            String::new()
        } else {
            format!("renamed from {previous}; ")
        },
        if trust_changed {
            format!(
                "presented {}{}; ",
                if internal {
                    "on the internal network"
                } else {
                    "on the public network"
                },
                ca.as_ref().map_or_else(
                    || ", runtime trust store".to_owned(),
                    |pinned| format!(", CA \"{}\" pinned", pinned.subject())
                )
            )
        } else {
            String::new()
        },
        if resealed {
            "token re-sealed under the current key; "
        } else {
            ""
        }
    );
    changed(
        &state,
        &caller,
        &connection,
        format!("Forge connection updated: {what}{}", connection.describe()),
        trust_changed,
    )
    .await;
    Ok(Json(view(&state, &connection).await?))
}

/// `DELETE /api/v1/forge-connections/{id}`: no target goes with it.
pub async fn remove(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let connection = require(&state, &id).await?;
    store::delete_connection(&state.db, connection.id).await?;
    changed(
        &state,
        &caller,
        &connection,
        format!("Forge connection deleted: {}", connection.describe()),
        true,
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------------------------------------- discoveries

/// `POST /api/v1/forge-connections/{id}/discoveries`: queued, answered at once — 202 with the run to poll.
pub async fn request_discovery(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(id): Path<String>,
) -> ApiResult<(StatusCode, Json<ForgeDiscoveryView>)> {
    let connection = require(&state, &id).await?;
    require_enabled(&state, connection.kind).await?;
    let queued =
        store::request(&state.db, connection.id, &caller.actor(), state.clock.now()).await?;
    let view = queued.map_err(|running| {
        with_code(
            StatusCode::CONFLICT,
            "forge-discovery-in-progress",
            format!(
                "A discovery of this connection is already {} (discovery {}): it is the one to follow.",
                running.state, running.id
            ),
            &[("discoveryId", running.id.into())],
        )
    })?;
    state
        .audit(caller.record(
            AuditOperation::ForgeDiscoveryRequested,
            connection.id.to_string(),
            requested_description(
                view.id,
                &connection.name,
                connection.id,
                connection.kind,
                &connection.base_url,
            ),
        ))
        .await;
    Ok((StatusCode::ACCEPTED, Json(view)))
}

/// `GET /api/v1/forge-connections/{id}/discoveries`: newest first, the latest fifty unless a page is asked.
pub async fn discoveries(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
    Path(id): Path<String>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<ForgeDiscoveryView>>> {
    let connection = require(&state, &id).await?;
    let window = ListWindow::requested(query.limit, query.offset)?;
    let (limit, offset) = window.map_or((LISTED, 0), |w| (w.limit(), w.offset()));
    Ok(Json(
        store::discoveries(&state.db, connection.id, limit, offset).await?,
    ))
}

async fn require_discovery(
    state: &AppState,
    connection: Uuid,
    raw: &str,
) -> ApiResult<store::StoredDiscovery> {
    let id = vectispire_domain::query_param::path_id(raw)?;
    store::discovery(&state.db, connection, id)
        .await?
        .ok_or_else(|| ApiError::not_found(format!("Forge discovery {id} not found.")))
}

/// `GET /api/v1/forge-connections/{id}/discoveries/{discoveryId}`: what a screen polls.
pub async fn discovery(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
    Path((id, discovery)): Path<(String, String)>,
) -> ApiResult<Json<ForgeDiscoveryView>> {
    let connection = require(&state, &id).await?;
    Ok(Json(
        require_discovery(&state, connection.id, &discovery)
            .await?
            .view,
    ))
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RepositoriesQuery {
    change: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

/// `GET …/discoveries/{discoveryId}/repositories`: listed, new, changed or gone, by full path. Gone is a
/// completed run's word only — an empty list would say that nothing went.
pub async fn repositories(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
    Path((id, discovery)): Path<(String, String)>,
    Params(query): Params<RepositoriesQuery>,
) -> ApiResult<Json<RepositoryPage>> {
    let connection = require(&state, &id).await?;
    let run = require_discovery(&state, connection.id, &discovery)
        .await?
        .view;
    let change = Change::parse(query.change.as_deref())?;
    let window = ListWindow::with_default(query.limit, query.offset, 100)?;
    if change == Change::Gone && run.state != DiscoveryState::Completed {
        return Err(ApiError::bad_request(format!(
            "Only a completed discovery says which repositories are gone; this one is {}{}.",
            run.state,
            run.reason.map(|r| format!(" ({r})")).unwrap_or_default()
        )));
    }
    let column = match change {
        Change::All => SnapshotColumn::LastSeenBy,
        Change::New => SnapshotColumn::FirstSeenBy,
        Change::Changed => SnapshotColumn::ChangedBy,
        Change::Gone => SnapshotColumn::GoneBy,
    };
    let (items, total) = store::repositories_page(
        &state.db,
        connection.id,
        run.id,
        column,
        window.limit(),
        window.offset(),
    )
    .await?;
    Ok(Json(RepositoryPage {
        items,
        total,
        limit: window.limit(),
        offset: window.offset(),
    }))
}

// -------------------------------------------------------------------------------- selection, import

/// The discovery to select from: the connection's latest that ended with something to choose.
async fn source(state: &AppState, connection: &StoredConnection, discovery: i64) -> ApiResult<i64> {
    let run = store::discovery(&state.db, connection.id, discovery)
        .await?
        .ok_or_else(|| ApiError::not_found(format!("Forge discovery {discovery} not found.")))?
        .view;
    if !run.state.selectable() {
        return Err(with_code(
            StatusCode::CONFLICT,
            "forge-discovery-not-selectable",
            format!(
                "Discovery {discovery} is {}: repositories are selected from a discovery that completed, or ended partial.",
                run.state
            ),
            &[("state", run.state.wire_name().into())],
        ));
    }
    let latest = store::latest_selectable(&state.db, connection.id)
        .await?
        .unwrap_or(discovery);
    if latest != discovery {
        return Err(with_code(
            StatusCode::CONFLICT,
            "forge-discovery-superseded",
            format!("Discovery {latest} has ended since discovery {discovery}: select from it."),
            &[("latestDiscoveryId", latest.into())],
        ));
    }
    Ok(discovery)
}

async fn rows(
    state: &AppState,
    connection: &StoredConnection,
    discovery: i64,
) -> ApiResult<Vec<selection::Row>> {
    let listed = store::listed_by(&state.db, connection.id, discovery).await?;
    let links = store::import_links(&state.db, connection.id).await?;
    let present = store::present_by_identity(&state.db).await?;
    Ok(selection::rows(connection.kind, listed, &links, &present))
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CandidatesQuery {
    archived: Option<String>,
    forks: Option<String>,
    inactive_days: Option<i32>,
    language: Option<String>,
    visibility: Option<String>,
    namespace: Option<String>,
    path: Option<String>,
    personal: Option<String>,
    present: Option<String>,
    /// Tracked branch names, repeated or comma-separated: repositories having any one of them.
    #[schemars(with = "Option<Vec<String>>")]
    branches: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

impl crate::extract::ListedParams for CandidatesQuery {
    const LISTS: &'static [&'static str] = &["branches"];
}

/// `GET …/discoveries/{discoveryId}/selection`: a page of the table the filters match.
pub async fn candidates(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
    Path((id, discovery)): Path<(String, String)>,
    crate::extract::ListParams(query): crate::extract::ListParams<CandidatesQuery>,
) -> ApiResult<Json<ForgeCandidatePage>> {
    let connection = require(&state, &id).await?;
    let discovery = source(
        &state,
        &connection,
        vectispire_domain::query_param::path_id(&discovery)?,
    )
    .await?;
    let tracked = &state.work.tracked_branches;
    let filter = SelectionFilter::parse(
        &SelectionFilters {
            archived: query.archived,
            forks: query.forks,
            inactive_days: query.inactive_days,
            language: query.language,
            visibility: query.visibility,
            namespace: query.namespace,
            path: query.path,
            personal: query.personal,
            present: query.present,
            branches: query
                .branches
                .map(|listed| listed.split(',').map(str::to_owned).collect()),
        },
        tracked,
    )?;
    let window = ListWindow::with_default(query.limit, query.offset, 100)?;
    let rows = rows(&state, &connection, discovery).await?;
    Ok(Json(selection::candidates(
        discovery,
        &rows,
        &filter,
        tracked,
        window,
        state.clock.now(),
    )))
}

/// `POST …/discoveries/{discoveryId}/selection`: the selection after one operation; nothing is written.
pub async fn select(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
    Path((id, discovery)): Path<(String, String)>,
    Body(body): Body<SelectionChange>,
) -> ApiResult<Json<ForgeSelection>> {
    let connection = require(&state, &id).await?;
    let discovery = source(
        &state,
        &connection,
        vectispire_domain::query_param::path_id(&discovery)?,
    )
    .await?;
    let rows = rows(&state, &connection, discovery).await?;
    Ok(Json(selection::select(
        discovery,
        &rows,
        &body,
        &state.work.tracked_branches,
        state.clock.now(),
    )?))
}

/// Plans the request from what is committed now.
async fn plan(
    state: &AppState,
    connection: &StoredConnection,
    request: &ImportRequest,
) -> ApiResult<Plan> {
    let discovery = request
        .discovery_id
        .ok_or_else(|| ApiError::bad_request("Name the discovery to import from: discoveryId."))?;
    let discovery = source(state, connection, discovery).await?;
    // The import acts on what a discovery said: the forge's switch is asked where that is read.
    require_enabled(state, connection.kind).await?;
    let rows = rows(state, connection, discovery).await?;
    let credentials = target_admin::credential_choices(&state.db).await?;
    let estate = store::plan_estate(&state.db).await?;
    let mut host_refusals = HashMap::new();
    for row in &rows {
        for url in [&row.repository.http_url, &row.repository.ssh_url]
            .into_iter()
            .flatten()
        {
            if !host_refusals.contains_key(url)
                && let Some(refusal) = state.egress.git_hosts.refusal(url).await?
            {
                host_refusals.insert(url.clone(), refusal);
            }
        }
    }
    let scanned =
        store::target_branches(&state.db, &selection::targets_to_read(&rows, request)).await?;
    Ok(selection::plan(
        &PlanInputs {
            connection_id: connection.id,
            discovery_id: discovery,
            kind: connection.kind,
            base_url: &connection.base_url,
            rows: &rows,
            credentials: &credentials,
            estate: &estate,
            host_refusals: &host_refusals,
            tracked: &state.work.tracked_branches,
            scanned: &scanned,
            now: state.clock.now(),
        },
        request,
    )?)
}

/// `POST /api/v1/forge-connections/{id}/imports/preview`: what the import would do, nothing written.
pub async fn preview(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
    Path(id): Path<String>,
    Body(body): Body<ImportRequest>,
) -> ApiResult<Json<ForgeImportPreview>> {
    let connection = require(&state, &id).await?;
    Ok(Json(plan(&state, &connection, &body).await?.preview))
}

/// How many times an import that lost a race is planned again: each attempt skips what the winner created.
const ATTEMPTS: u32 = 3;

/// `POST /api/v1/forge-connections/{id}/imports`: the selected repositories created as targets in one
/// transaction — everything or nothing — planned again inside it, so replaying an import creates nothing.
pub async fn import(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(id): Path<String>,
    Body(body): Body<ImportRequest>,
) -> ApiResult<Json<ForgeImportResult>> {
    let connection = require(&state, &id).await?;
    let mut attempt = 1;
    let (plan, imported) = loop {
        let plan = plan(&state, &connection, &body).await?;
        selection::refuse_if_any_refused(&plan.preview.refused)?;
        let targets: Vec<ImportTarget<'_>> = plan
            .targets
            .iter()
            .map(|t| ImportTarget {
                forge_id: &t.view.forge_id,
                settings: &t.settings,
                placement: t.view.solution.as_deref().zip(t.view.project.as_deref()),
                first_scan_not_before: t.view.first_scan_not_before,
                scheduled_from: t.scheduled_from,
            })
            .collect();
        match store::import(
            &state.db,
            connection.id,
            plan.preview.discovery_id,
            &caller.actor(),
            &targets,
            state.clock.now(),
        )
        .await?
        {
            Ok(imported) => break (plan, imported),
            Err(store::Raced) if attempt < ATTEMPTS => {
                tracing::info!(connection = %connection.id, attempt, "Forge import lost a race: planned again from what is committed");
                attempt += 1;
            }
            Err(store::Raced) => {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    ProblemCode::Conflict,
                    "Another import or a person filed some of these repositories meanwhile, three times over: preview again, then import.",
                ));
            }
        }
    };
    // After the commit: each creation's entry as the forms write it, with where it came from.
    for (id, solution) in &imported.solutions_created {
        state
            .audit(caller.record(
                AuditOperation::SolutionUpdated,
                id.to_string(),
                format!("Solution created: {solution}"),
            ))
            .await;
    }
    for (id, project) in &imported.projects_created {
        state
            .audit(caller.record(
                AuditOperation::ProjectUpdated,
                id.to_string(),
                format!("Project created: {project}"),
            ))
            .await;
    }
    let origin = format!(
        " — imported from connection {}, discovery {}",
        connection.name.chars().take(40).collect::<String>(),
        plan.preview.discovery_id
    );
    let mut created = Vec::with_capacity(plan.targets.len());
    for (target, (repository, scan)) in plan.targets.iter().zip(&imported.targets) {
        let filed = target
            .view
            .solution
            .as_deref()
            .zip(target.view.project.as_deref())
            .map(|(s, p)| format!(", into project {s} / {p}"))
            .unwrap_or_default();
        state
            .audit(caller.record(
                AuditOperation::SettingUpdated,
                repository.to_string(),
                format!(
                    "Repository added: {}{origin}, forge id {}{}{filed}",
                    redact_url(&target.settings.url),
                    target.view.forge_id,
                    if plan.per_branch {
                        format!(", branch {}", target.view.branch)
                    } else {
                        String::new()
                    }
                ),
            ))
            .await;
        created.push(ForgeImportedTarget {
            forge_id: target.view.forge_id.clone(),
            full_path: target.view.full_path.clone(),
            repository_id: *repository,
            url: target.settings.url.clone(),
            solution: target.view.solution.clone(),
            project: target.view.project.clone(),
            first_scan_id: *scan,
            first_scan_not_before: target.view.first_scan_not_before,
            branch: target.view.branch.clone(),
        });
    }
    let summary = selection::applied_description(
        &connection.name,
        plan.preview.discovery_id,
        &plan,
        created.len(),
        imported.solutions_created.len(),
        imported.projects_created.len(),
    );
    let record = caller.record(
        AuditOperation::ForgeImportApplied,
        connection.id.to_string(),
        summary,
    );
    state
        .audit(if created.is_empty() {
            record
        } else {
            record.signalling(SecurityEventType::ForgeImportApplied)
        })
        .await;
    Ok(Json(ForgeImportResult {
        connection_id: connection.id,
        discovery_id: plan.preview.discovery_id,
        created,
        skipped: plan.preview.skipped.clone(),
        solutions_created: imported
            .solutions_created
            .into_iter()
            .map(|(_, name)| name)
            .collect(),
        projects_created: imported
            .projects_created
            .into_iter()
            .map(|(_, name)| name)
            .collect(),
        first_scans: plan.preview.first_scans.clone(),
    }))
}
