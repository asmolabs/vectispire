//! `/api/v1/ssh-keys` and `/api/v1/git-tokens` — the clone credentials' administration, administrators
//! only (Java's `SshKeysController` and `GitTokensController`). **Screen routes**: camelCase bodies,
//! `ListWindow` paging, 201 on a creation, 409 for a credential still in use; the refusals' sentences and
//! the audit entries are Java's.
//!
//! **The secret goes one way.** `credentials_service` seals it with the current key under the row's own
//! context (`Context::ssh_private_key`, `Context::git_token` — the JVM's bytes), and nothing ever answers it:
//! the list says whether the configured keys still open it, nothing more. There is no rotation in place,
//! as in Java: a credential is replaced by adding the new one, moving the repositories to it and deleting
//! the old.

use crate::auth::{Actor, Administrator, Caller};
use crate::credentials_service as service;
use crate::error::{ApiError, ApiResult};
use crate::extract::{Body, Params};
use crate::routes::accounts::ListQuery;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use uuid::Uuid;
use vectispire_domain::credentials::{
    CredentialInputError, CredentialKind, GitTokenRequest, GitTokenSummary, NewGitToken, NewSshKey,
    SshKeyRequest, SshKeySummary,
};
use vectispire_domain::paging::ListWindow;

impl From<CredentialInputError> for ApiError {
    fn from(error: CredentialInputError) -> Self {
        Self::bad_request(error.to_string())
    }
}

/// A credential's id in the path: the canonical form, or Java's 400 for a malformed identifier.
fn credential_id(raw: &str, kind: CredentialKind) -> ApiResult<Uuid> {
    let what = match kind {
        CredentialKind::SshKey => "SSH key",
        CredentialKind::HttpsToken => "HTTPS token",
    };
    Uuid::try_parse(raw)
        .ok()
        .filter(|id| id.hyphenated().to_string() == raw.to_ascii_lowercase())
        .ok_or_else(|| {
            ApiError::bad_request(format!(
                "\"{}\" is not a valid {what} identifier.",
                raw.chars().take(40).collect::<String>()
            ))
        })
}

/// `GET /api/v1/ssh-keys`: newest first, all of them or one page — never a private key.
pub(in crate::routes) async fn list_ssh_keys(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<SshKeySummary>>> {
    let window = ListWindow::requested(query.limit, query.offset)?;
    Ok(Json(service::ssh_keys(&state, window).await?))
}

/// `POST /api/v1/ssh-keys`: the private key sealed under the new row's id, then filed.
pub(in crate::routes) async fn add_ssh_key(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Body(body): Body<SshKeyRequest>,
) -> ApiResult<(StatusCode, Json<SshKeySummary>)> {
    let key = NewSshKey::try_from(&body)?;
    let added = service::add_ssh_key(&state, &Actor::from(&caller), key).await?;
    Ok((StatusCode::CREATED, Json(added)))
}

/// `GET /api/v1/git-tokens`: newest first, all of them or one page — never a token.
pub(in crate::routes) async fn list_git_tokens(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<GitTokenSummary>>> {
    let window = ListWindow::requested(query.limit, query.offset)?;
    Ok(Json(service::git_tokens(&state, window).await?))
}

/// `POST /api/v1/git-tokens`: bound to the one host it will be presented to (decision 0022).
pub(in crate::routes) async fn add_git_token(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Body(body): Body<GitTokenRequest>,
) -> ApiResult<(StatusCode, Json<GitTokenSummary>)> {
    let token = NewGitToken::try_from(&body)?;
    let added = service::add_git_token(&state, &Actor::from(&caller), token).await?;
    Ok((StatusCode::CREATED, Json(added)))
}

/// `DELETE /api/v1/ssh-keys/{id}`: refused while a repository uses it.
pub(in crate::routes) async fn remove_ssh_key(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Uuid>,
) -> ApiResult<StatusCode> {
    let id = credential_id(&raw, CredentialKind::SshKey)?;
    service::remove(&state, &Actor::from(&caller), CredentialKind::SshKey, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /api/v1/git-tokens/{id}`: refused while a repository uses it.
pub(in crate::routes) async fn remove_git_token(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Uuid>,
) -> ApiResult<StatusCode> {
    let id = credential_id(&raw, CredentialKind::HttpsToken)?;
    service::remove(
        &state,
        &Actor::from(&caller),
        CredentialKind::HttpsToken,
        id,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
