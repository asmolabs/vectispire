//! `/api/v1/sarif-sources` — the declared internal sources (decisions 0017 §7, 0032 §7). **Declaring,
//! suspending and removing one is the platform governor's**: it is the platform saying "this producer is
//! inside the organisation", the kind of rule `Role::governs_platform` exists for. Reading them is
//! governance, answered to the roles that read it. **A screen's routes**: camelCase, `ListWindow`
//! paging; the rules, the refusals and the audit sentences are Java's (`SarifSourceService`).

use crate::auth::{Caller, GovernanceReader, PlatformGovernor};
use crate::error::{ApiError, ApiResult};
use crate::extract::{Body, Params};
use crate::routes::accounts::{ListQuery, path_id};
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::grants::{Grant, GrantKind};
use vectispire_domain::imports::source::SourceScope;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::sarif_sources::{
    Declaration, DeclarationRequest, EnabledRequest, KeyRefusal, SarifSourceView, SourceInputError,
    SourceKey,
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

/// `GET /api/v1/sarif-sources`: by slug, all of them or one page, each with its key's name.
pub(in crate::routes) async fn list(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<SarifSourceView>>> {
    let window = ListWindow::requested(query.limit, query.offset)?;
    let every = store::list(&state.db).await?;
    Ok(Json(match window {
        Some(window) => window.cut(&every),
        None => every,
    }))
}

/// `POST /api/v1/sarif-sources`: refused with a reason the governor can act on, before anything is
/// written — a declaration that could never work is worse than none.
pub(in crate::routes) async fn declare(
    State(state): State<AppState>,
    caller: Caller<PlatformGovernor>,
    Body(body): Body<DeclarationRequest>,
) -> ApiResult<(StatusCode, Json<SarifSourceView>)> {
    let declaration = Declaration::try_from(&body)?;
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

    let id = store::declare(&state.db, &declaration, &caller.actor(), now).await??;
    let tools = declaration.tools.join(",");
    let tools = if tools.is_empty() {
        String::new()
    } else {
        format!(", tools {tools}")
    };
    state
        .audit(caller.record(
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
    let view = store::find(&state.db, id)
        .await?
        .ok_or_else(|| not_found(id))?;
    Ok((StatusCode::CREATED, Json(view)))
}

/// `PUT /api/v1/sarif-sources/{id}/enabled`: its key is refused while it is disabled. Repeating records
/// nothing.
pub(in crate::routes) async fn set_enabled(
    State(state): State<AppState>,
    caller: Caller<PlatformGovernor>,
    Path(raw): Path<segment::Id>,
    Body(body): Body<EnabledRequest>,
) -> ApiResult<Json<SarifSourceView>> {
    let id = path_id(&raw, "SARIF source")?;
    let enabled = body.enabled.ok_or(SourceInputError::EnabledMissing)?;
    let changed = store::set_enabled(&state.db, id, enabled)
        .await?
        .ok_or_else(|| not_found(id))?;
    let view = store::find(&state.db, id)
        .await?
        .ok_or_else(|| not_found(id))?;
    if changed {
        state
            .audit(caller.record(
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
    Ok(Json(view))
}

/// `DELETE /api/v1/sarif-sources/{id}`: the issues it imported stay, and keep naming it — a slug
/// declared again continues the same backlog.
pub(in crate::routes) async fn remove(
    State(state): State<AppState>,
    caller: Caller<PlatformGovernor>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<StatusCode> {
    let id = path_id(&raw, "SARIF source")?;
    let source = store::find(&state.db, id)
        .await?
        .ok_or_else(|| not_found(id))?;
    if !store::delete(&state.db, id).await? {
        return Err(not_found(id));
    }
    state
        .audit(caller.record(
            AuditOperation::SarifSourceChanged,
            source.slug.clone(),
            format!(
                "SARIF source \"{}\" removed; its key imports nothing any more.",
                source.slug
            ),
        ))
        .await;
    Ok(StatusCode::NO_CONTENT)
}
