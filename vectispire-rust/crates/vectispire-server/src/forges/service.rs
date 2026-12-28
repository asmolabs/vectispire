//! Forge connections, discoveries, selection and import — what `routes::forges` calls.

use crate::auth::{Administrator, Caller};
use crate::error::{ApiError, ApiResult};
use crate::forges::probe::{self, Target};
use crate::state::AppState;
use axum::http::StatusCode;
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
};
use vectispire_domain::forges::{
    ConnectionRefusal, ForgeAddress, ForgeConnectionChange, ForgeConnectionRequest,
    ForgeConnectionView, ForgeKind, ForgeToken, ForgeTokenReplacement, FormRefusal,
    StoredConnection, connection_name, name_taken, owner_of, policy_of, refuse_for_cloud,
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
/// How many times an import that lost a race is planned again: each attempt skips what the winner created.
const ATTEMPTS: u32 = 3;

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

/// `caOf`: a pasted CA read and checked, `None` for a blank one — which clears the pin.
fn ca_of(pem: Option<&str>, now: Instant) -> Result<Option<PinnedCa>, Refused> {
    pem.filter(|pem| !pem.trim().is_empty())
        .map(|pem| PinnedCa::parse_pasted(pem, now, Subject::FORGE))
        .transpose()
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
    let (enabled, mut latest, imported) = tokio::try_join!(
        async {
            Ok::<_, ApiError>(
                integrations::is_enabled(&state.db, connection.kind.integration()).await?,
            )
        },
        async { Ok::<_, ApiError>(store::latest_discoveries(&state.db).await?) },
        async { Ok::<_, ApiError>(store::imported_counts(&state.db).await?) },
    )?;
    Ok(ForgeConnectionView::of(
        connection,
        encryption_state(state, connection).await,
        enabled,
        latest.remove(&connection.id),
        imported.get(&connection.id).copied().unwrap_or(0),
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
    let (listed, links, present) = tokio::try_join!(
        store::listed_by(&state.db, connection.id, discovery),
        store::import_links(&state.db, connection.id),
        store::present_by_identity(&state.db),
    )?;
    Ok(selection::rows(connection.kind, listed, &links, &present))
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
    let (credentials, estate) = tokio::try_join!(
        target_admin::credential_choices(&state.db),
        store::plan_estate(&state.db),
    )?;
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

pub(crate) async fn list(
    state: &AppState,
    window: Option<ListWindow>,
) -> ApiResult<Vec<ForgeConnectionView>> {
    let every = store::connections(&state.db).await?;
    let page = match window {
        Some(window) => window.cut(&every),
        None => every,
    };
    let (latest, imported) = tokio::try_join!(
        store::latest_discoveries(&state.db),
        store::imported_counts(&state.db),
    )?;
    // Query each distinct forge integration kind once instead of once per connection row.
    let mut enabled_by_kind: Vec<(ForgeKind, bool)> = Vec::new();
    for connection in &page {
        if !enabled_by_kind
            .iter()
            .any(|(kind, _)| *kind == connection.kind)
        {
            let enabled =
                integrations::is_enabled(&state.db, connection.kind.integration()).await?;
            enabled_by_kind.push((connection.kind, enabled));
        }
    }
    // Open Vault/local ciphertexts concurrently with bounded fan-out while preserving page order.
    let states = crate::join_bounded(page.iter(), 8, |connection| {
        let keys = state.keys.clone();
        let sealed = connection.sealed_token.clone();
        let id = connection.id;
        async move {
            EncryptionState::from(
                keys.open(&sealed, &Context::forge_connection(&id.to_string()))
                    .await
                    .state(),
            )
        }
    })
    .await
    .map_err(|e| ApiError::internal(&e))?;
    Ok(page
        .iter()
        .zip(states)
        .map(|(connection, enc_state)| {
            let enabled = enabled_by_kind
                .iter()
                .find(|(kind, _)| *kind == connection.kind)
                .is_some_and(|(_, enabled)| *enabled);
            ForgeConnectionView::of(
                connection,
                enc_state,
                enabled,
                latest.get(&connection.id).cloned(),
                imported.get(&connection.id).copied().unwrap_or(0),
            )
        })
        .collect())
}

pub(crate) async fn get_one(state: &AppState, id: &str) -> ApiResult<ForgeConnectionView> {
    let connection = require(state, id).await?;
    view(state, &connection).await
}

pub(crate) async fn create(
    state: &AppState,
    caller: &Caller<Administrator>,
    body: ForgeConnectionRequest,
) -> ApiResult<ForgeConnectionView> {
    let name = connection_name(body.name.as_deref())?;
    let kind = ForgeKind::parse(body.kind.as_deref())?;
    // Before the form's other words: no field of it can make a disabled forge acceptable.
    require_enabled(state, kind).await?;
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
        state,
        caller,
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
        sealed_token: state
            .keys
            .seal(token.expose(), &Context::forge_connection(&id.to_string()))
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
        state,
        caller,
        &connection,
        format!("Forge connection created: {}", connection.describe()),
        true,
    )
    .await;
    view(state, &connection).await
}

pub(crate) async fn replace_token(
    state: &AppState,
    caller: &Caller<Administrator>,
    id: &str,
    body: ForgeTokenReplacement,
) -> ApiResult<ForgeConnectionView> {
    let mut connection = require(state, id).await?;
    let token = ForgeToken::parse(body.token.as_ref().map(Secret::expose))?;
    let trust = connection.trust(state.clock.now())?;
    let target = stored_target(&connection, connection.internal_network, trust)?;
    let probed = probe_or_refuse(
        state,
        caller,
        &target,
        token.expose(),
        Some(connection.id),
        &format!("Forge connection {}: new token refused", connection.name),
    )
    .await?;
    let now = state.clock.now();
    connection.sealed_token = state
        .keys
        .seal(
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
        state,
        caller,
        &connection,
        format!("Forge connection token replaced: {}", connection.describe()),
        true,
    )
    .await;
    view(state, &connection).await
}

pub(crate) async fn update(
    state: &AppState,
    caller: &Caller<Administrator>,
    id: &str,
    body: ForgeConnectionChange,
) -> ApiResult<ForgeConnectionView> {
    let mut connection = require(state, id).await?;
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
            state,
            caller,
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
        connection.sealed_token = state.keys.seal(token.expose(), &context).await?;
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
        state,
        caller,
        &connection,
        format!("Forge connection updated: {what}{}", connection.describe()),
        trust_changed,
    )
    .await;
    view(state, &connection).await
}

pub(crate) async fn remove(
    state: &AppState,
    caller: &Caller<Administrator>,
    id: &str,
) -> ApiResult<()> {
    let connection = require(state, id).await?;
    store::delete_connection(&state.db, connection.id).await?;
    changed(
        state,
        caller,
        &connection,
        format!("Forge connection deleted: {}", connection.describe()),
        true,
    )
    .await;
    Ok(())
}

pub(crate) async fn request_discovery(
    state: &AppState,
    caller: &Caller<Administrator>,
    id: &str,
) -> ApiResult<ForgeDiscoveryView> {
    let connection = require(state, id).await?;
    require_enabled(state, connection.kind).await?;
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
    Ok(view)
}

pub(crate) async fn discoveries(
    state: &AppState,
    id: &str,
    window: Option<ListWindow>,
) -> ApiResult<Vec<ForgeDiscoveryView>> {
    let connection = require(state, id).await?;
    let (limit, offset) = window.map_or((LISTED, 0), |w| (w.limit(), w.offset()));
    Ok(store::discoveries(&state.db, connection.id, limit, offset).await?)
}

pub(crate) async fn discovery(
    state: &AppState,
    id: &str,
    discovery: &str,
) -> ApiResult<ForgeDiscoveryView> {
    let connection = require(state, id).await?;
    Ok(require_discovery(state, connection.id, discovery)
        .await?
        .view)
}

pub(crate) async fn repositories(
    state: &AppState,
    id: &str,
    discovery: &str,
    change: Option<&str>,
    window: ListWindow,
) -> ApiResult<RepositoryPage> {
    let connection = require(state, id).await?;
    let run = require_discovery(state, connection.id, discovery)
        .await?
        .view;
    let change = Change::parse(change)?;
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
    Ok(RepositoryPage {
        items,
        total,
        limit: window.limit(),
        offset: window.offset(),
    })
}

pub(crate) async fn candidates(
    state: &AppState,
    id: &str,
    discovery: &str,
    filter: &SelectionFilter,
    window: ListWindow,
) -> ApiResult<ForgeCandidatePage> {
    let connection = require(state, id).await?;
    let discovery = source(
        state,
        &connection,
        vectispire_domain::query_param::path_id(discovery)?,
    )
    .await?;
    let rows = rows(state, &connection, discovery).await?;
    Ok(selection::candidates(
        discovery,
        &rows,
        filter,
        &state.work.tracked_branches,
        window,
        state.clock.now(),
    ))
}

pub(crate) async fn select(
    state: &AppState,
    id: &str,
    discovery: &str,
    body: &SelectionChange,
) -> ApiResult<ForgeSelection> {
    let connection = require(state, id).await?;
    let discovery = source(
        state,
        &connection,
        vectispire_domain::query_param::path_id(discovery)?,
    )
    .await?;
    let rows = rows(state, &connection, discovery).await?;
    Ok(selection::select(
        discovery,
        &rows,
        body,
        &state.work.tracked_branches,
        state.clock.now(),
    )?)
}

pub(crate) async fn preview(
    state: &AppState,
    id: &str,
    body: &ImportRequest,
) -> ApiResult<ForgeImportPreview> {
    let connection = require(state, id).await?;
    Ok(plan(state, &connection, body).await?.preview)
}

pub(crate) async fn import(
    state: &AppState,
    caller: &Caller<Administrator>,
    id: &str,
    body: &ImportRequest,
) -> ApiResult<ForgeImportResult> {
    let connection = require(state, id).await?;
    let mut attempt = 1;
    let (plan, imported) = loop {
        let plan = plan(state, &connection, body).await?;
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
    Ok(ForgeImportResult {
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
    })
}
