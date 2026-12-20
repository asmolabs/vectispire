//! `/api/v1/ssh-keys` and `/api/v1/git-tokens` — the clone credentials' administration, administrators
//! only (Java's `SshKeysController` and `GitTokensController`). **Screen routes**: camelCase bodies,
//! `ListWindow` paging, 201 on a creation, 409 for a credential still in use; the refusals' sentences and
//! the audit entries are Java's.
//!
//! **The secret goes one way.** It is sealed with the current key under the row's own context
//! (`Context::ssh_private_key`, `Context::git_token` — the JVM's bytes), and nothing here ever answers it:
//! the list says whether the configured keys still open it, nothing more. There is no rotation in place,
//! as in Java: a credential is replaced by adding the new one, moving the repositories to it and deleting
//! the old.

use crate::auth::{Administrator, Caller};
use crate::error::{ApiError, ApiResult};
use crate::extract::{Body, Params};
use crate::kms::Kms;
use crate::routes::accounts::ListQuery;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use uuid::Uuid;
use vectispire_crypto::Context;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::credentials::{
    CredentialInputError, CredentialKind, GitTokenRequest, GitTokenSummary, InUse, NewGitToken,
    NewSshKey, SshKeyRequest, SshKeySummary,
};
use vectispire_domain::paging::ListWindow;
use vectispire_domain::problem::ProblemCode;
use vectispire_kernel::encryption::EncryptionState;
use vectispire_storage::credentials::{self as store, Removal};

impl From<CredentialInputError> for ApiError {
    fn from(error: CredentialInputError) -> Self {
        Self::bad_request(error.to_string())
    }
}

impl From<InUse> for ApiError {
    fn from(refusal: InUse) -> Self {
        Self::new(
            StatusCode::CONFLICT,
            ProblemCode::Conflict,
            refusal.to_string(),
        )
    }
}

/// Sealed under the deployment's custody ([`crate::kms`]): a missing key is Java's 412, a Vault that does not
/// answer a 503 — and nothing is stored either way.
pub(in crate::routes) async fn sealed(
    state: &AppState,
    plain: &str,
    context: &Context,
) -> ApiResult<String> {
    Ok(state.keys.seal(plain, context).await?)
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

/// Which configured key opens a stored secret — the page's rows only, as Java decrypts them.
async fn state_of(keys: Kms, sealed: String, context: Context) -> EncryptionState {
    keys.open(&sealed, &context).await.state().into()
}

/// `GET /api/v1/ssh-keys`: newest first, all of them or one page — never a private key.
pub(in crate::routes) async fn list_ssh_keys(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<SshKeySummary>>> {
    let window = ListWindow::requested(query.limit, query.offset)?;
    let every = store::ssh_keys(&state.db).await?;
    let page = match window {
        Some(window) => window.cut(&every),
        None => every,
    };
    let states = crate::join_bounded(page.iter(), 8, |key| {
        state_of(
            state.keys.clone(),
            key.sealed.clone(),
            Context::ssh_private_key(&key.id.to_string()),
        )
    })
    .await
    .map_err(|e| ApiError::internal(&e))?;
    let summaries = page
        .into_iter()
        .zip(states)
        .map(|(key, encryption_state)| SshKeySummary {
            encryption_state,
            id: key.id,
            name: key.name,
            public_key: key.public_key,
            created_at: key.created_at,
            used_by_repositories: key.used_by,
        })
        .collect();
    Ok(Json(summaries))
}

/// `POST /api/v1/ssh-keys`: the private key sealed under the new row's id, then filed.
pub(in crate::routes) async fn add_ssh_key(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Body(body): Body<SshKeyRequest>,
) -> ApiResult<(StatusCode, Json<SshKeySummary>)> {
    let key = NewSshKey::try_from(&body)?;
    let id = Uuid::new_v4();
    // The context binds the ciphertext to this row: copied into another, it opens nothing.
    let ciphertext = sealed(
        &state,
        key.private_key.expose(),
        &Context::ssh_private_key(&id.to_string()),
    )
    .await?;
    let now = state.clock.now();
    store::insert_ssh_key(&state.db, id, &key, &ciphertext, now).await?;
    state
        .audit(caller.record(
            AuditOperation::SettingUpdated,
            id.to_string(),
            CredentialKind::SshKey.added(&key.name, None),
        ))
        .await;
    Ok((
        StatusCode::CREATED,
        Json(SshKeySummary {
            id,
            name: key.name,
            public_key: key.public_key,
            created_at: now,
            encryption_state: EncryptionState::Current,
            used_by_repositories: 0,
        }),
    ))
}

/// `GET /api/v1/git-tokens`: newest first, all of them or one page — never a token.
pub(in crate::routes) async fn list_git_tokens(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<GitTokenSummary>>> {
    let window = ListWindow::requested(query.limit, query.offset)?;
    let every = store::git_tokens(&state.db).await?;
    let page = match window {
        Some(window) => window.cut(&every),
        None => every,
    };
    let states = crate::join_bounded(page.iter(), 8, |token| {
        state_of(
            state.keys.clone(),
            token.sealed.clone(),
            Context::git_token(&token.id.to_string(), &token.host),
        )
    })
    .await
    .map_err(|e| ApiError::internal(&e))?;
    let summaries = page
        .into_iter()
        .zip(states)
        .map(|(token, encryption_state)| GitTokenSummary {
            encryption_state,
            id: token.id,
            name: token.name,
            host: token.host,
            username: token.username,
            created_at: token.created_at,
            used_by_repositories: token.used_by,
        })
        .collect();
    Ok(Json(summaries))
}

/// `POST /api/v1/git-tokens`: bound to the one host it will be presented to (decision 0022).
pub(in crate::routes) async fn add_git_token(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Body(body): Body<GitTokenRequest>,
) -> ApiResult<(StatusCode, Json<GitTokenSummary>)> {
    let token = NewGitToken::try_from(&body)?;
    let id = Uuid::new_v4();
    let ciphertext = sealed(
        &state,
        token.token.expose(),
        &Context::git_token(&id.to_string(), token.host.as_str()),
    )
    .await?;
    let now = state.clock.now();
    store::insert_git_token(&state.db, id, &token, &ciphertext, now).await?;
    state
        .audit(caller.record(
            AuditOperation::SettingUpdated,
            id.to_string(),
            CredentialKind::HttpsToken.added(&token.name, Some(token.host.as_str())),
        ))
        .await;
    Ok((
        StatusCode::CREATED,
        Json(GitTokenSummary {
            id,
            name: token.name,
            host: token.host.as_str().to_owned(),
            username: token.username,
            created_at: now,
            encryption_state: EncryptionState::Current,
            used_by_repositories: 0,
        }),
    ))
}

async fn remove(
    state: &AppState,
    caller: &Caller<Administrator>,
    kind: CredentialKind,
    raw: &str,
) -> ApiResult<StatusCode> {
    let id = credential_id(raw, kind)?;
    match store::delete(&state.db, kind, id).await? {
        Removal::Absent => Err(ApiError::not_found(kind.not_found())),
        Removal::InUse(count) => Err(InUse { kind, count }.into()),
        Removal::Deleted { name } => {
            state
                .audit(caller.record(
                    AuditOperation::SettingUpdated,
                    id.to_string(),
                    kind.deleted(&name),
                ))
                .await;
            Ok(StatusCode::NO_CONTENT)
        }
    }
}

/// `DELETE /api/v1/ssh-keys/{id}`: refused while a repository uses it.
pub(in crate::routes) async fn remove_ssh_key(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Uuid>,
) -> ApiResult<StatusCode> {
    remove(&state, &caller, CredentialKind::SshKey, &raw).await
}

/// `DELETE /api/v1/git-tokens/{id}`: refused while a repository uses it.
pub(in crate::routes) async fn remove_git_token(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Uuid>,
) -> ApiResult<StatusCode> {
    remove(&state, &caller, CredentialKind::HttpsToken, &raw).await
}
