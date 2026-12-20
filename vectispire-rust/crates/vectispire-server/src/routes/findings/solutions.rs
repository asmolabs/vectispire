//! `/api/v1/solutions` — Java's `SolutionsController` (decision 0023).
//!
//! `GET /api/v1/solutions` is an **external contract** (a read key's: pipelines reading the estate by
//! project): Java's fields, `null`s and orderings, the tree built over the caller's visibility. The writes
//! are **the solutions screen's**, administrators only: Java's paths, bodies, statuses, sentences and
//! audit entries, a name held refused with the code `solution-name-taken` / `project-name-taken` where Java
//! set the problem's `type` to the matching URN.

use crate::auth::{Administrator, AnyAccount, Caller, Held, ReadScope};
use crate::error::{ApiError, ApiResult};
use crate::extract::Body;
use crate::routes::accounts::path_id;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::solution_tree::{Figures, Reader, SolutionTree};
use vectispire_domain::solutions::{
    Level, NewNode, NodeChange, NodeInputError, NodeRequest, ProjectView, SolutionView, TreeRefusal,
};
use vectispire_domain::visibility::Visibility;
use vectispire_storage::solutions as store;

impl From<NodeInputError> for ApiError {
    fn from(error: NodeInputError) -> Self {
        Self::bad_request(error.to_string())
    }
}

impl From<TreeRefusal> for ApiError {
    fn from(refusal: TreeRefusal) -> Self {
        let detail = refusal.to_string();
        match refusal {
            TreeRefusal::SolutionNotFound | TreeRefusal::ProjectNotFound => Self::not_found(detail),
            TreeRefusal::SolutionNameTaken(_) => {
                Self::new(StatusCode::CONFLICT, ProblemCode::SolutionNameTaken, detail)
            }
            TreeRefusal::ProjectNameTaken(_) | TreeRefusal::ProjectNameTakenThere { .. } => {
                Self::new(StatusCode::CONFLICT, ProblemCode::ProjectNameTaken, detail)
            }
            TreeRefusal::SolutionNotEmpty { .. } => {
                Self::new(StatusCode::CONFLICT, ProblemCode::SolutionNotEmpty, detail)
            }
        }
    }
}

/// `GET /api/v1/solutions`: the tree as far as the caller may see it. A read key sees its account's
/// tree; one narrowed to a target sees the projects holding it, partial, and none through the account's
/// project grants.
pub(in crate::routes) async fn tree(
    State(state): State<AppState>,
    caller: Caller<AnyAccount, ReadScope>,
) -> ApiResult<Json<SolutionTree>> {
    let allowance = caller.allowance(&state).await?;
    let reader = Reader {
        visibility: &allowance.visibility,
        granted_projects: &allowance.granted_projects,
        narrowed_by_credential: caller.credential.restriction() != Visibility::Everything,
    };
    let estate = store::estate(&state.db).await?;
    // Asked about the visible targets only, written into the statement: never the estate's figures,
    // filtered afterwards. An unrestricted reader is not narrowed at all.
    let narrowed = match reader.visibility {
        Visibility::Everything => Visibility::Everything,
        Visibility::Only(_) => Visibility::Only(estate.visible_targets(&reader)),
    };
    let figures = Figures {
        open: store::open_by_target(&state.db, &narrowed).await?,
        languages: store::languages(&state.db, &estate.languages_asked(&reader)).await?,
    };
    Ok(Json(estate.tree(&reader, &figures)))
}

/// `POST /api/v1/solutions`.
pub(in crate::routes) async fn create(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Body(body): Body<NodeRequest>,
) -> ApiResult<(StatusCode, Json<SolutionView>)> {
    let node = NewNode::parse(&body, Level::Solution)?;
    let created = store::create_solution(&state.db, &node, state.clock.now()).await??;
    state
        .audit(caller.record(
            AuditOperation::SolutionUpdated,
            created.id.to_string(),
            format!("Solution created: {}", created.name),
        ))
        .await;
    Ok((StatusCode::CREATED, Json(created)))
}

/// `PATCH /api/v1/solutions/{id}`: an absent field is left as it is; an empty description clears it.
pub(in crate::routes) async fn update(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Id>,
    Body(body): Body<NodeRequest>,
) -> ApiResult<Json<SolutionView>> {
    let id = path_id(&raw, "solution")?;
    let change = NodeChange::of_solution(&body)?;
    let updated = store::update_solution(&state.db, id, &change).await??;
    state
        .audit(caller.record(
            AuditOperation::SolutionUpdated,
            id.to_string(),
            updated.audit_description(),
        ))
        .await;
    Ok(Json(updated.view))
}

/// `DELETE /api/v1/solutions/{id}`: refused (409) while it holds a project — its projects are moved or
/// deleted first, one audited gesture each.
pub(in crate::routes) async fn remove(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<StatusCode> {
    let id = path_id(&raw, "solution")?;
    let name = store::delete_solution(&state.db, id).await??;
    state
        .audit(caller.record(
            AuditOperation::SolutionUpdated,
            id.to_string(),
            format!("Solution deleted: {name}"),
        ))
        .await;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/v1/solutions/{id}/projects`: 404 when the solution does not exist.
pub(in crate::routes) async fn create_project(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Id>,
    Body(body): Body<NodeRequest>,
) -> ApiResult<(StatusCode, Json<ProjectView>)> {
    let solution = path_id(&raw, "solution")?;
    let node = NewNode::parse(&body, Level::Project)?;
    let (created, solution_name) =
        store::create_project(&state.db, solution, &node, state.clock.now()).await??;
    state
        .audit(caller.record(
            AuditOperation::ProjectUpdated,
            created.id.to_string(),
            format!("Project created: {solution_name} / {}", created.name),
        ))
        .await;
    Ok((StatusCode::CREATED, Json(created)))
}
