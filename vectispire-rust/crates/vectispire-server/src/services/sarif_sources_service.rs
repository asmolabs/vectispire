//! The declared internal sources (decisions 0017 §7, 0032 §7) — what `routes::sarif_sources` calls. The
//! rules, the refusals and the audit sentences are Java's (`SarifSourceService`).

use crate::auth::Actor;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use axum::http::StatusCode;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::grants::{Grant, GrantKind};
use vectispire_domain::imports::source::SourceScope;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::sarif_sources::{
    Declaration, KeyRefusal, SarifSourceView, SourceInputError, SourceKey,
};
use vectispire_storage::sarif_sources::{self as store, Taken};
use vectispire_storage::{api_key_admin, grants as grant_store};

impl From<SourceInputError> for ApiError {
    fn from(error: SourceInputError) -> Self {
        Self::bad_request(error.to_string())
    }
}

impl From<KeyRefusal> for ApiError {
    fn from(error: KeyRefusal) -> Self {
        Self::bad_request(error.to_string())
    }
}

/// The slug or the key is an identity already taken: 409, nothing malformed in the request.
impl From<Taken> for ApiError {
    fn from(error: Taken) -> Self {
        Self::new(
            StatusCode::CONFLICT,
            ProblemCode::PluginConflict,
            error.to_string(),
        )
    }
}

fn not_found(id: i64) -> ApiError {
    ApiError::not_found(format!("No SARIF source {id}."))
}

/// By slug, all of them or one page, each with its key's name.
pub(crate) async fn list(
    state: &AppState,
    window: Option<ListWindow>,
) -> ApiResult<Vec<SarifSourceView>> {
    let every = store::list(&state.db).await?;
    Ok(match window {
        Some(window) => window.cut(&every),
        None => every,
    })
}

/// A source declared: refused with a reason the governor can act on, before anything is written — a
/// declaration that could never work is worse than none.
pub(crate) async fn declare(
    state: &AppState,
    actor: &Actor,
    declaration: &Declaration,
) -> ApiResult<SarifSourceView> {
    let scope = match declaration.scope {
        SourceScope::Project(project) => {
            let name = store::project_name(&state.db, project)
                .await?
                .ok_or_else(|| ApiError::not_found(format!("No project {project}.")))?;
            format!("project \"{name}\" ({project})")
        }
        SourceScope::Repository(repository) => {
            let grant = Grant {
                kind: GrantKind::Repository,
                id: repository.0,
            };
            if !grant_store::exists(&state.db, grant).await? {
                return Err(ApiError::not_found(format!(
                    "No repository {}.",
                    repository.0
                )));
            }
            format!("repository {}", repository.0)
        }
        SourceScope::Nowhere => return Err(SourceInputError::Scope.into()),
    };
    let key = api_key_admin::find(&state.db, declaration.api_key_id)
        .await?
        .ok_or(KeyRefusal::Unknown(declaration.api_key_id))?;
    let now = state.clock.now();
    SourceKey {
        name: key.name.clone(),
        scopes: key.scopes.split(',').map(str::to_owned).collect(),
        owner_active: key.owner.as_ref().is_some_and(|owner| owner.active),
        expires_at: key.expires_at,
    }
    .admits(&declaration.kinds, now)?;

    let id = store::declare(&state.db, declaration, &actor.recorded_as, now).await??;
    let tools = declaration.tools.join(",");
    let tools = if tools.is_empty() {
        String::new()
    } else {
        format!(", tools {tools}")
    };
    state
        .audit(actor.record(
            AuditOperation::SarifSourceChanged,
            declaration.slug.clone(),
            format!(
                "Source \"{}\" declared for {scope}, key {}, delivering {}{tools}.",
                declaration.slug,
                declaration.api_key_id,
                declaration.stored_kinds()
            ),
        ))
        .await;
    store::find(&state.db, id)
        .await?
        .ok_or_else(|| not_found(id))
}

/// A source enabled or disabled: its key is refused while it is disabled. Repeating records nothing.
pub(crate) async fn set_enabled(
    state: &AppState,
    actor: &Actor,
    id: i64,
    enabled: bool,
) -> ApiResult<SarifSourceView> {
    let changed = store::set_enabled(&state.db, id, enabled)
        .await?
        .ok_or_else(|| not_found(id))?;
    let view = store::find(&state.db, id)
        .await?
        .ok_or_else(|| not_found(id))?;
    if changed {
        state
            .audit(actor.record(
                AuditOperation::SarifSourceChanged,
                view.slug.clone(),
                format!(
                    "SARIF source \"{}\" {}.",
                    view.slug,
                    if enabled { "enabled" } else { "disabled" }
                ),
            ))
            .await;
    }
    Ok(view)
}

/// A source removed: the issues it imported stay, and keep naming it — a slug declared again continues the
/// same backlog.
pub(crate) async fn remove(state: &AppState, actor: &Actor, id: i64) -> ApiResult<()> {
    let source = store::find(&state.db, id)
        .await?
        .ok_or_else(|| not_found(id))?;
    if !store::delete(&state.db, id).await? {
        return Err(not_found(id));
    }
    state
        .audit(actor.record(
            AuditOperation::SarifSourceChanged,
            source.slug.clone(),
            format!(
                "SARIF source \"{}\" removed; its key imports nothing any more.",
                source.slug
            ),
        ))
        .await;
    Ok(())
}
