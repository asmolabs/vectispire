//! Filing, changing and deleting repositories and images — administrators. **Screen routes** (not in
//! `contracts/external-routes.txt`): camelCase bodies, 201 on a filing, the refusals and audit sentences
//! of Java's `RepositoryAdministrationService` and `ContainerAdministrationService`. The lists and the scan
//! triggers beside them are the CI/CD contracts of `routes::repositories` and `routes::containers`.
//!
//! A target named in the path is refused as absent when the caller may not see it (404, never 403). An
//! administrator sees everything today; the check is there for the narrower callers that come next. The
//! reads, the writes and the audit entries are `target_admin_service`'s.

use crate::auth::{Actor, Administrator, Caller, Scoped};
use crate::error::ApiResult;
use crate::extract::Body;
use crate::routes::accounts::path_id;
use crate::segment;
use crate::state::AppState;
use crate::target_admin_service as service;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use vectispire_domain::api::RepositorySummary;
use vectispire_domain::target::ScanTarget;
use vectispire_domain::target_admin::{ContainerRequest, CredentialChoices, RepositoryRequest};
use vectispire_domain::target_view::ContainerSummary;
use vectispire_kernel::ids::{ContainerId, RepositoryId};

/// `GET /api/v1/repositories/credentials`: the SSH keys and HTTPS tokens the form offers, by name —
/// never a secret.
pub(in crate::routes) async fn credentials(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
) -> ApiResult<Json<CredentialChoices>> {
    Ok(Json(service::credential_choices(&state).await?))
}

/// `POST /api/v1/repositories`.
pub(in crate::routes) async fn create_repository(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<Administrator>,
    Body(body): Body<RepositoryRequest>,
) -> ApiResult<(StatusCode, Json<RepositorySummary>)> {
    let created =
        service::create_repository(&state, &Actor::from(&caller), &allowance, &body).await?;
    Ok((StatusCode::CREATED, Json(created)))
}

/// `PATCH /api/v1/repositories/{id}`: absent leaves a field, empty clears it. **Changing the URL keeps
/// the issues** — the fingerprint does not include the repository — which is right for a repository that
/// moved host; the audit entry names both URLs so the surprise has an explanation.
pub(in crate::routes) async fn change_repository(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<Administrator>,
    Path(raw): Path<segment::Id>,
    Body(body): Body<RepositoryRequest>,
) -> ApiResult<Json<RepositorySummary>> {
    let id = path_id(&raw, "repository")?;
    Ok(Json(
        service::change_repository(&state, &Actor::from(&caller), &allowance, id, &body).await?,
    ))
}

/// `DELETE /api/v1/repositories/{id}`: the repository and everything naming it — scans, findings,
/// issues and their triage, imports, gate policies, grants and the keys restricted to it — in one
/// transaction.
pub(in crate::routes) async fn delete_repository(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<Administrator>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<StatusCode> {
    let target = ScanTarget::Repository(RepositoryId(path_id(&raw, "repository")?));
    service::delete(&state, &Actor::from(&caller), &allowance, target).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/v1/containers`.
pub(in crate::routes) async fn create_container(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<Administrator>,
    Body(body): Body<ContainerRequest>,
) -> ApiResult<(StatusCode, Json<ContainerSummary>)> {
    let created =
        service::create_container(&state, &Actor::from(&caller), &allowance, &body).await?;
    Ok((StatusCode::CREATED, Json(created)))
}

/// `PATCH /api/v1/containers/{id}`. Changing the reference keeps the issues, as for a repository's URL.
pub(in crate::routes) async fn change_container(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<Administrator>,
    Path(raw): Path<segment::Id>,
    Body(body): Body<ContainerRequest>,
) -> ApiResult<Json<ContainerSummary>> {
    let id = path_id(&raw, "image")?;
    Ok(Json(
        service::change_container(&state, &Actor::from(&caller), &allowance, id, &body).await?,
    ))
}

/// `DELETE /api/v1/containers/{id}`, as for a repository.
pub(in crate::routes) async fn delete_container(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<Administrator>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<StatusCode> {
    let target = ScanTarget::Container(ContainerId(path_id(&raw, "image")?));
    service::delete(&state, &Actor::from(&caller), &allowance, target).await?;
    Ok(StatusCode::NO_CONTENT)
}
