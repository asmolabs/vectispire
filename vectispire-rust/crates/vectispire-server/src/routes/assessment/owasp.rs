//! `/api/v1/owasp/coverage…` and `/api/v1/repositories/{id}/owasp-review` — Java's `OwaspCoverageController`
//! and `OwaspController`. **The screen's routes** (no integration key opens them in Java either): camelCase,
//! the scope named `projectId` or `solutionId`; the stored values, the states' names, the reasons' sentences
//! and the CSV's bytes are Java's.
//!
//! **The Top 10 by rule** ([`vectispire_domain::owasp`]), beside the report **a model writes**: the first is
//! evidence an assessor can check, the second prose that is not. **Who reads is who sees**: every count of
//! the grid, its CSV and its weekly record is narrowed to the caller's visibility — and to a project's or a
//! solution's visible targets, one the caller sees nothing of answering 404 in the words an absent one does.
//!
//! The scope's resolution, the grid's reads, the declaration's write and the report's are
//! `owasp_service`'s; every reader comes as [`Scoped`], its allowance handed on.

use crate::auth::{Actor, AnyAccount, Caller, Scoped, SecurityLead, Writer};
use crate::error::{ApiError, ApiResult};
use crate::extract::{Body, Params};
use crate::owasp_service::{self as service, Named};
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use vectispire_domain::advisor::AdviceLanguage;
use vectispire_domain::advisor::AdviceLanguageExt;
use vectispire_domain::compliance::soa::{Declaration, DeclarationRequest};
use vectispire_domain::owasp::coverage::{self, DeclaredGrid};
use vectispire_domain::owasp::review::Report;
use vectispire_domain::owasp::weekly::{self, WeeklyCoverage, WindowError};
use vectispire_domain::query_param;
use vectispire_kernel::ids::RepositoryId;

impl From<WindowError> for ApiError {
    fn from(error: WindowError) -> Self {
        Self::bad_request(error.to_string())
    }
}

/// The project or solution a figure is narrowed to.
#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(in crate::routes) struct ScopeParams {
    project_id: Option<String>,
    solution_id: Option<String>,
}

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(in crate::routes) struct CsvParams {
    project_id: Option<String>,
    solution_id: Option<String>,
    language: Option<String>,
}

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(in crate::routes) struct WeeklyParams {
    from: Option<String>,
    to: Option<String>,
    project_id: Option<String>,
    solution_id: Option<String>,
}

/// A project or a solution named, or neither — never both.
fn named(project: Option<&str>, solution: Option<&str>) -> ApiResult<Named> {
    match (
        query_param::long("projectId", project)?,
        query_param::long("solutionId", solution)?,
    ) {
        (Some(_), Some(_)) => Err(ApiError::bad_request(
            "Name a project or a solution, not both.",
        )),
        (Some(id), None) => Ok(Named::Project(id)),
        (None, Some(id)) => Ok(Named::Solution(id)),
        (None, None) => Ok(Named::Estate),
    }
}

/// `GET /api/v1/owasp/coverage`: the grid over the caller's estate or one project or solution of it, each
/// category beside what was declared about it, and the open code findings no category holds.
pub(in crate::routes) async fn coverage(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Params(params): Params<ScopeParams>,
) -> ApiResult<Json<DeclaredGrid>> {
    let named = named(params.project_id.as_deref(), params.solution_id.as_deref())?;
    Ok(Json(service::coverage(&state, &allowance, named).await?))
}

/// `GET /api/v1/owasp/coverage/export.csv`: the same read written down — the same scope, refusals and
/// reader; the reason in `language` (`en`, the default, or `fr`), read before anything is looked up.
pub(in crate::routes) async fn coverage_csv(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Params(params): Params<CsvParams>,
) -> ApiResult<Response> {
    let language = AdviceLanguage::parse(params.language.as_deref())?;
    let named = named(params.project_id.as_deref(), params.solution_id.as_deref())?;
    let (body, file_name) = service::coverage_csv(&state, &allowance, named, language).await?;
    let mut response = (StatusCode::OK, body).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    let disposition = format!("attachment; filename=\"{file_name}\"");
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&disposition).map_err(|e| ApiError::internal(&e))?,
    );
    Ok(response)
}

/// `GET /api/v1/owasp/coverage/weekly`: one entry per ISO week, oldest first — the record's state where it
/// captured the week, the issues' dates otherwise, said apart.
pub(in crate::routes) async fn weekly_coverage(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Params(params): Params<WeeklyParams>,
) -> ApiResult<Json<WeeklyCoverage>> {
    let named = named(params.project_id.as_deref(), params.solution_id.as_deref())?;
    let weeks = weekly::window(
        params.from.as_deref(),
        params.to.as_deref(),
        state.clock.now(),
    )?;
    Ok(Json(
        service::weekly_coverage(&state, &allowance, named, &weeks).await?,
    ))
}

/// `PUT /api/v1/owasp/coverage/{category}/declaration`: what the organisation states about a category —
/// the statement of applicability's rules, filed under `OWASP_2021`, audited `CONTROL_DECLARED`.
pub(in crate::routes) async fn declare(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Path(category): Path<String>,
    Body(body): Body<DeclarationRequest>,
) -> ApiResult<Json<Declaration>> {
    // Checked against the grid: a declaration under a key nothing reads is evidence nobody finds again.
    let Some(category) = coverage::category(&category) else {
        let shown: String = category.chars().take(64).collect();
        return Err(ApiError::not_found(format!(
            "{shown} is not a category of the OWASP Top 10:2021."
        )));
    };
    Ok(Json(
        service::declare(&state, &Actor::from(&caller), category, &body).await?,
    ))
}

// ---------------------------------------------------------------------------------- the report

/// `GET /api/v1/repositories/{id}/owasp-review`: the newest report — a failed run returned, not hidden; a
/// running one past its deadline read as failed, with the reason.
pub(in crate::routes) async fn latest_review(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<Json<Report>> {
    let id = RepositoryId(query_param::path_id(&raw)?);
    Ok(Json(service::latest_review(&state, &allowance, id).await?))
}

/// `POST /api/v1/repositories/{id}/owasp-review`: the report of the repository's newest scan, written now —
/// refused before anything is stored when review or its provider is off, or nothing was ever scanned;
/// **audited like any outbound send**: the findings went to a host an operator configured.
pub(in crate::routes) async fn request_review(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<Writer>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<Json<Report>> {
    let id = RepositoryId(query_param::path_id(&raw)?);
    let actor = Actor::from(&caller);
    Ok(Json(
        service::request_review(&state, &actor, &allowance, id).await?,
    ))
}

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(in crate::routes) struct LanguageParams {
    language: Option<String>,
}

/// `GET /api/v1/repositories/{id}/owasp-review/export.pdf?language=`: the newest report as a document — its
/// provenance and how to read it, the repository's grid as the rules read it **now** (narrowed to this
/// repository), then the model's text as written. The document's own words in `language` (`en`, the
/// default, or `fr`), read before anything is looked up; 404 for a repository absent, hidden or never
/// reviewed; 409 while the report is being written or when the last run produced none.
pub(in crate::routes) async fn review_pdf(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Path(raw): Path<segment::Id>,
    Params(params): Params<LanguageParams>,
) -> ApiResult<Response> {
    let language = AdviceLanguage::parse(params.language.as_deref())?;
    let id = RepositoryId(query_param::path_id(&raw)?);
    let document = service::review_document(&state, &allowance, id, language).await?;
    let body = crate::pdf::render_blocking(document).await?;
    let disposition = HeaderValue::from_str(&format!(
        "attachment; filename=\"vectispire-owasp-{}.pdf\"",
        id.0
    ))
    .map_err(|e| ApiError::internal(&e))?;
    Ok((
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/pdf"),
            ),
            (header::CONTENT_DISPOSITION, disposition),
        ],
        body,
    )
        .into_response())
}
