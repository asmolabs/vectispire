//! The clone credentials' administration — SSH keys and HTTPS tokens — what `routes::credentials` calls
//! (Java's `SshKeyService` and `GitTokenService`). The refusals' sentences and the audit entries are Java's.
//!
//! **The secret goes one way.** It is sealed with the current key under the row's own context
//! (`Context::ssh_private_key`, `Context::git_token` — the JVM's bytes), and nothing here ever answers it:
//! the list says whether the configured keys still open it, nothing more. There is no rotation in place,
//! as in Java: a credential is replaced by adding the new one, moving the repositories to it and deleting
//! the old.

use crate::auth::Actor;
use crate::error::{ApiError, ApiResult};
use crate::kms::Kms;
use crate::state::AppState;
use axum::http::StatusCode;
use uuid::Uuid;
use vectispire_crypto::Context;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::credentials::{
    CredentialKind, GitTokenSummary, InUse, NewGitToken, NewSshKey, SshKeySummary,
};
use vectispire_domain::paging::ListWindow;
use vectispire_domain::problem::ProblemCode;
use vectispire_kernel::encryption::EncryptionState;
use vectispire_storage::credentials::{self as store, Removal};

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
async fn sealed(state: &AppState, plain: &str, context: &Context) -> ApiResult<String> {
    Ok(state.keys.seal(plain, context).await?)
}

/// Which configured key opens a stored secret — the page's rows only, as Java decrypts them.
async fn state_of(keys: Kms, sealed: String, context: Context) -> EncryptionState {
    keys.open(&sealed, &context).await.state().into()
}

/// The SSH keys, newest first, all of them or one page — never a private key.
pub(crate) async fn ssh_keys(
    state: &AppState,
    window: Option<ListWindow>,
) -> ApiResult<Vec<SshKeySummary>> {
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
    Ok(page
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
        .collect())
}

/// An SSH key filed: the private key sealed under the new row's id, then stored.
pub(crate) async fn add_ssh_key(
    state: &AppState,
    actor: &Actor,
    key: NewSshKey,
) -> ApiResult<SshKeySummary> {
    let id = Uuid::new_v4();
    // The context binds the ciphertext to this row: copied into another, it opens nothing.
    let ciphertext = sealed(
        state,
        key.private_key.expose(),
        &Context::ssh_private_key(&id.to_string()),
    )
    .await?;
    let now = state.clock.now();
    store::insert_ssh_key(&state.db, id, &key, &ciphertext, now).await?;
    state
        .audit(actor.record(
            AuditOperation::SettingUpdated,
            id.to_string(),
            CredentialKind::SshKey.added(&key.name, None),
        ))
        .await;
    Ok(SshKeySummary {
        id,
        name: key.name,
        public_key: key.public_key,
        created_at: now,
        encryption_state: EncryptionState::Current,
        used_by_repositories: 0,
    })
}

/// The HTTPS tokens, newest first, all of them or one page — never a token.
pub(crate) async fn git_tokens(
    state: &AppState,
    window: Option<ListWindow>,
) -> ApiResult<Vec<GitTokenSummary>> {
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
    Ok(page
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
        .collect())
}

/// An HTTPS token filed, bound to the one host it will be presented to (decision 0022).
pub(crate) async fn add_git_token(
    state: &AppState,
    actor: &Actor,
    token: NewGitToken,
) -> ApiResult<GitTokenSummary> {
    let id = Uuid::new_v4();
    let ciphertext = sealed(
        state,
        token.token.expose(),
        &Context::git_token(&id.to_string(), token.host.as_str()),
    )
    .await?;
    let now = state.clock.now();
    store::insert_git_token(&state.db, id, &token, &ciphertext, now).await?;
    state
        .audit(actor.record(
            AuditOperation::SettingUpdated,
            id.to_string(),
            CredentialKind::HttpsToken.added(&token.name, Some(token.host.as_str())),
        ))
        .await;
    Ok(GitTokenSummary {
        id,
        name: token.name,
        host: token.host.as_str().to_owned(),
        username: token.username,
        created_at: now,
        encryption_state: EncryptionState::Current,
        used_by_repositories: 0,
    })
}

/// A credential deleted: refused while a repository uses it.
pub(crate) async fn remove(
    state: &AppState,
    actor: &Actor,
    kind: CredentialKind,
    id: Uuid,
) -> ApiResult<()> {
    match store::delete(&state.db, kind, id).await? {
        Removal::Absent => Err(ApiError::not_found(kind.not_found())),
        Removal::InUse(count) => Err(InUse { kind, count }.into()),
        Removal::Deleted { name } => {
            state
                .audit(actor.record(
                    AuditOperation::SettingUpdated,
                    id.to_string(),
                    kind.deleted(&name),
                ))
                .await;
            Ok(())
        }
    }
}
