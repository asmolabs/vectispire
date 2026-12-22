//! `/api/v1/solutions` — Java's `SolutionsController` (decision 0023).
//!
//! `GET /api/v1/solutions` is an **external contract** (a read key's: pipelines reading the estate by
//! project): Java's fields, `null`s and orderings, the tree built over the caller's visibility. The writes
//! are **the solutions screen's**, administrators only: Java's paths, bodies, statuses, sentences and
//! audit entries, a name held refused with the code `solution-name-taken` / `project-name-taken` where Java
//! set the problem's `type` to the matching URN.
//!
//! The reads, the writes and their audit entries are `solutions_service`'s.

use crate::auth::{Actor, Administrator, AnyAccount, Caller, ReadScope, Scoped};
use crate::error::{ApiError, ApiResult};
use crate::extract::Body;
use crate::routes::accounts::path_id;
use crate::segment;
use crate::solutions_service as service;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::solution_tree::SolutionTree;
use vectispire_domain::solutions::{
    Level, NewNode, NodeChange, NodeInputError, NodeRequest, ProjectView, SolutionView, TreeRefusal,
};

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
    Scoped { caller, allowance }: Scoped<AnyAccount, ReadScope>,
) -> ApiResult<Json<SolutionTree>> {
    Ok(Json(
        service::tree(&state, &Actor::from(&caller), &allowance).await?,
    ))
}

/// `POST /api/v1/solutions`.
pub(in crate::routes) async fn create(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Body(body): Body<NodeRequest>,
) -> ApiResult<(StatusCode, Json<SolutionView>)> {
    let node = NewNode::parse(&body, Level::Solution)?;
    let created = service::create(&state, &Actor::from(&caller), &node).await?;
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
    Ok(Json(
        service::update(&state, &Actor::from(&caller), id, &change).await?,
    ))
}

/// `DELETE /api/v1/solutions/{id}`: refused (409) while it holds a project — its projects are moved or
/// deleted first, one audited gesture each.
pub(in crate::routes) async fn remove(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<StatusCode> {
    let id = path_id(&raw, "solution")?;
    service::remove(&state, &Actor::from(&caller), id).await?;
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
    let created = service::create_project(&state, &Actor::from(&caller), solution, &node).await?;
    Ok((StatusCode::CREATED, Json(created)))
}
