//! Filing, changing and deleting repositories and images — administrators. **Screen routes** (not in
//! `contracts/external-routes.txt`): camelCase bodies, 201 on a filing, the refusals and audit sentences
//! of Java's `RepositoryAdministrationService` and `ContainerAdministrationService`. The lists and the scan
//! triggers beside them are the CI/CD contracts of `routes::repositories` and `routes::containers`.
//!
//! A target named in the path is refused as absent when the caller may not see it (404, never 403). An
//! administrator sees everything today; the check is there for the narrower callers that come next.

use crate::auth::{Administrator, Caller};
use crate::error::{ApiError, ApiResult};
use crate::extract::Body;
use crate::routes::accounts::path_id;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use vectispire_domain::api::RepositorySummary;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::siem::SecurityEventType;
use vectispire_domain::target::{ScanTarget, redact_url, repository_display_name};
use vectispire_domain::target_admin::{
    AlreadyRegistered, ContainerRequest, CredentialChoices, ImageSettings, NewUrl,
    RepositoryIdentity, RepositoryRequest, RepositorySettings, TargetInputError,
};
use vectispire_domain::target_view::ContainerSummary;
use vectispire_domain::visibility::{NotVisible, Visibility};
use vectispire_kernel::ids::{ContainerId, RepositoryId};
use vectispire_storage::target_admin::{self as store, Deleted, Stamp};
use vectispire_storage::targets;

impl From<TargetInputError> for ApiError {
    fn from(error: TargetInputError) -> Self {
        Self::bad_request(error.to_string())
    }
}

impl From<AlreadyRegistered> for ApiError {
    fn from(refusal: AlreadyRegistered) -> Self {
        Self {
            existing_repository_id: refusal.existing_id(),
            ..Self::new(
                StatusCode::CONFLICT,
                ProblemCode::TargetAlreadyRegistered,
                refusal.to_string(),
            )
        }
    }
}

/// `GET /api/v1/repositories/credentials`: the SSH keys and HTTPS tokens the form offers, by name —
/// never a secret.
pub(in crate::routes) async fn credentials(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
) -> ApiResult<Json<CredentialChoices>> {
    Ok(Json(store::credential_choices(&state.db).await?))
}

/// The operator's host list, and Vectispire's own endpoints refused whatever it says — asked on entry,
/// and again before every clone.
async fn refuse_unlisted_host(state: &AppState, url: &NewUrl) -> ApiResult<()> {
    match state.egress.git_hosts.refusal(url.as_str()).await? {
        Some(refusal) => Err(ApiError::bad_request(refusal)),
        None => Ok(()),
    }
}

/// The 409 when another row holds this identity's guard, naming it only to a caller who sees it.
async fn refuse_twin(
    state: &AppState,
    visible: &Visibility,
    identity: &RepositoryIdentity,
    this: Option<i64>,
) -> ApiResult<()> {
    let Some(holder) = store::guard_holder(&state.db, &identity.guard())
        .await?
        .filter(|holder| Some(holder.id) != this)
    else {
        return Ok(());
    };
    Err(
        if visible.permits(ScanTarget::Repository(RepositoryId(holder.id))) {
            AlreadyRegistered::Visible {
                id: holder.id,
                name: repository_display_name(holder.name.as_deref(), &holder.url),
                branch: identity.branch.clone(),
                sub_path: identity.sub_path.clone(),
            }
        } else {
            AlreadyRegistered::Hidden
        }
        .into(),
    )
}

/// A write refused by the database is read as the race it may have been: two filings passing the check
/// together, the unique guard letting one commit. The failure does not say why it failed — a lock
/// timeout fails the same way — so the committed row answers: present, the 409 the check would have
/// given a moment later; absent, the failure as it came.
async fn raced(
    state: &AppState,
    visible: &Visibility,
    stamp: &Stamp,
    identity: Option<&RepositoryIdentity>,
    this: Option<i64>,
    failure: vectispire_storage::StorageError,
) -> ApiError {
    if stamp.guard.is_some()
        && let Some(identity) = identity
        && let Err(refusal) = refuse_twin(state, visible, identity, this).await
    {
        return refusal;
    }
    failure.into()
}

/// Whether no row but `this` holds the guard.
async fn holds_guard(
    state: &AppState,
    identity: Option<&RepositoryIdentity>,
    this: i64,
) -> ApiResult<bool> {
    let Some(identity) = identity else {
        return Ok(true);
    };
    Ok(store::guard_holder(&state.db, &identity.guard())
        .await?
        .is_none_or(|holder| holder.id == this))
}

async fn repository_summary(
    state: &AppState,
    visible: &Visibility,
    id: i64,
) -> ApiResult<RepositorySummary> {
    targets::repository_summary(&state.db, visible, RepositoryId(id))
        .await?
        .ok_or_else(|| NotVisible.into())
}

async fn container_summary(
    state: &AppState,
    visible: &Visibility,
    id: i64,
) -> ApiResult<ContainerSummary> {
    targets::container_summary(&state.db, visible, ContainerId(id))
        .await?
        .ok_or_else(|| NotVisible.into())
}

/// `POST /api/v1/repositories`.
pub(in crate::routes) async fn create_repository(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Body(body): Body<RepositoryRequest>,
) -> ApiResult<(StatusCode, Json<RepositorySummary>)> {
    let visible = caller.allowance(&state).await?.visibility;
    let url = NewUrl::parse(body.url.as_deref().unwrap_or_default())?;
    refuse_unlisted_host(&state, &url).await?;
    let choices = store::credential_choices(&state.db).await?;
    let settings = RepositorySettings::create(url, &body, &choices)?;
    let identity = settings.identity();
    // Checked before the write although the unique index would refuse it: the ordinary duplicate — the
    // SSH URL of a repository filed over HTTPS — is then refused without a failed statement. The index is
    // for the race this check cannot see.
    if let Some(identity) = &identity {
        refuse_twin(&state, &visible, identity, None).await?;
    }
    let stamp = Stamp::of(identity.as_ref(), true);
    let id = match store::insert_repository(&state.db, &settings, &stamp).await {
        Ok(id) => id,
        Err(failure) => {
            return Err(raced(&state, &visible, &stamp, identity.as_ref(), None, failure).await);
        }
    };
    state
        .audit(caller.record(
            AuditOperation::SettingUpdated,
            id.to_string(),
            format!("Repository added: {}", redact_url(&settings.url)),
        ))
        .await;
    Ok((
        StatusCode::CREATED,
        Json(repository_summary(&state, &visible, id).await?),
    ))
}

/// `PATCH /api/v1/repositories/{id}`: absent leaves a field, empty clears it. **Changing the URL keeps
/// the issues** — the fingerprint does not include the repository — which is right for a repository that
/// moved host; the audit entry names both URLs so the surprise has an explanation.
pub(in crate::routes) async fn change_repository(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Id>,
    Body(body): Body<RepositoryRequest>,
) -> ApiResult<Json<RepositorySummary>> {
    let id = path_id(&raw, "repository")?;
    let visible = caller.allowance(&state).await?.visibility;
    visible.require(ScanTarget::Repository(RepositoryId(id)))?;
    let stored = store::repository(&state.db, id).await?.ok_or(NotVisible)?;
    let url = stored.url_asked(&body).map(NewUrl::parse).transpose()?;
    if let Some(url) = &url {
        refuse_unlisted_host(&state, url).await?;
    }
    let choices = store::credential_choices(&state.db).await?;
    let changed = stored.change(url, &body, &choices)?;
    // Refused only when the edit makes this row another target's twin: a row filed twice before the rule
    // keeps its name, schedule and credential editable.
    let identity = changed.identity();
    if identity != stored.identity()
        && let Some(identity) = &identity
    {
        refuse_twin(&state, &visible, identity, Some(id)).await?;
    }
    let stamp = Stamp::of(
        identity.as_ref(),
        holds_guard(&state, identity.as_ref(), id).await?,
    );
    match store::update_repository(&state.db, id, &changed, &stamp).await {
        Ok(true) => {}
        Ok(false) => return Err(NotVisible.into()),
        Err(failure) => {
            return Err(raced(
                &state,
                &visible,
                &stamp,
                identity.as_ref(),
                Some(id),
                failure,
            )
            .await);
        }
    }
    let moved = if changed.url == stored.url {
        String::new()
    } else {
        format!(" (was {})", redact_url(&stored.url))
    };
    state
        .audit(caller.record(
            AuditOperation::SettingUpdated,
            id.to_string(),
            format!("Repository updated: {}{moved}", redact_url(&changed.url)),
        ))
        .await;
    Ok(Json(repository_summary(&state, &visible, id).await?))
}

/// The entries a deletion leaves: the deletion, saying what went with it, signalled as an access change
/// when grants went; and one per integration key revoked — the same act as a revocation by hand, so
/// recorded the same way, under the key's own id.
async fn audit_deletion<R: crate::auth::Requirement>(
    state: &AppState,
    caller: &Caller<R>,
    target: ScanTarget,
    sentence: String,
    deleted: &Deleted,
) {
    let entry = caller.record(
        AuditOperation::SettingUpdated,
        target.id().to_string(),
        format!(
            "{sentence} ({} grant(s) and {} API key(s) revoked)",
            deleted.grants,
            deleted.keys.len()
        ),
    );
    state
        .audit(if deleted.grants > 0 {
            entry.signalling(SecurityEventType::AccessGrantChanged)
        } else {
            entry
        })
        .await;
    let what = match target {
        ScanTarget::Repository(_) => "repository",
        ScanTarget::Container(_) => "image",
    };
    for (key, name) in &deleted.keys {
        state
            .audit(caller.record(
                AuditOperation::ApiKeyDeleted,
                key.to_string(),
                format!(
                    "API key revoked with its target: {name} (restricted to {what} {}, deleted)",
                    target.id()
                ),
            ))
            .await;
    }
}

async fn delete(
    state: &AppState,
    caller: &Caller<Administrator>,
    target: ScanTarget,
) -> ApiResult<Deleted> {
    caller.allowance(state).await?.visibility.require(target)?;
    Ok(store::delete(&state.db, target).await?.ok_or(NotVisible)?)
}

/// `DELETE /api/v1/repositories/{id}`: the repository and everything naming it — scans, findings,
/// issues and their triage, imports, gate policies, grants and the keys restricted to it — in one
/// transaction.
pub(in crate::routes) async fn delete_repository(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<StatusCode> {
    let target = ScanTarget::Repository(RepositoryId(path_id(&raw, "repository")?));
    let deleted = delete(&state, &caller, target).await?;
    let sentence = format!("Repository deleted: {}", redact_url(&deleted.described));
    audit_deletion(&state, &caller, target, sentence, &deleted).await;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/v1/containers`.
pub(in crate::routes) async fn create_container(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Body(body): Body<ContainerRequest>,
) -> ApiResult<(StatusCode, Json<ContainerSummary>)> {
    let visible = caller.allowance(&state).await?.visibility;
    let settings = ImageSettings::create(&body)?;
    let id = store::insert_container(&state.db, &settings).await?;
    state
        .audit(caller.record(
            AuditOperation::SettingUpdated,
            id.to_string(),
            format!("Image added: {}", settings.reference()),
        ))
        .await;
    Ok((
        StatusCode::CREATED,
        Json(container_summary(&state, &visible, id).await?),
    ))
}

/// `PATCH /api/v1/containers/{id}`. Changing the reference keeps the issues, as for a repository's URL.
pub(in crate::routes) async fn change_container(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Id>,
    Body(body): Body<ContainerRequest>,
) -> ApiResult<Json<ContainerSummary>> {
    let id = path_id(&raw, "image")?;
    let visible = caller.allowance(&state).await?.visibility;
    visible.require(ScanTarget::Container(ContainerId(id)))?;
    let stored = store::container(&state.db, id).await?.ok_or(NotVisible)?;
    let changed = stored.change(&body)?;
    if !store::update_container(&state.db, id, &changed).await? {
        return Err(NotVisible.into());
    }
    let (before, now) = (stored.reference(), changed.reference());
    let moved = if now == before {
        String::new()
    } else {
        format!(" (was {before})")
    };
    state
        .audit(caller.record(
            AuditOperation::SettingUpdated,
            id.to_string(),
            format!("Image updated: {now}{moved}"),
        ))
        .await;
    Ok(Json(container_summary(&state, &visible, id).await?))
}

/// `DELETE /api/v1/containers/{id}`, as for a repository.
pub(in crate::routes) async fn delete_container(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<StatusCode> {
    let target = ScanTarget::Container(ContainerId(path_id(&raw, "image")?));
    let deleted = delete(&state, &caller, target).await?;
    let sentence = format!("Image deleted: {}", deleted.described);
    audit_deletion(&state, &caller, target, sentence, &deleted).await;
    Ok(StatusCode::NO_CONTENT)
}
