//! `/api/v1/asvs` and `/api/v1/projects/{id}/asvs…`: dedicated OWASP ASVS 5.0 project assessments,
//! evaluated deterministically from Vectispire's scanners, SARIF imports, JUnit suites, SBOM, API
//! discovery, and code excerpts — without AI and distinct from company checklist templates.
//!
//! **Whole project or nothing**: a project is visible here when the caller sees everything, holds the
//! project granted as such, or sees every repository filed in it (and there is at least one). Any
//! other project answers `404` in the same words an absent project does.
//!
//! The project's lookup and its refusal, the evaluation's reads, the writes and their audit entries are
//! `asvs_service`'s; the caller comes as [`Scoped`], its allowance handed on.

use crate::asvs_service::{self as service, ExportFormat};
use crate::auth::{Actor, AnyAccount, Scoped, Writer};
use crate::error::ApiResult;
use crate::extract::{Body, Params};
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use vectispire_domain::asvs::{
    self, AsvsEntryRequest, AsvsLevelRequest, AsvsOverview, AsvsProjectView, CatalogueLang,
};
use vectispire_domain::query_param::{self, Unconvertible};

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(in crate::routes) struct LangParams {
    lang: Option<String>,
}

fn path_id(value: &str) -> ApiResult<i64> {
    Ok(
        query_param::long("id", Some(value))?.ok_or_else(|| Unconvertible {
            name: "id",
            value: value.chars().take(256).collect(),
        })?,
    )
}

/// `GET /api/v1/asvs`: overview of every fully visible project's OWASP ASVS 5.0 posture.
pub(in crate::routes) async fn overview(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Params(params): Params<LangParams>,
) -> ApiResult<Json<AsvsOverview>> {
    let lang = CatalogueLang::parse(params.lang.as_deref());
    Ok(Json(service::overview(&state, &allowance, lang).await?))
}

/// `GET /api/v1/projects/{id}/asvs`: full ASVS 5.0 evaluation for one project.
pub(in crate::routes) async fn project_view(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Path(raw_id): Path<segment::Id>,
    Params(params): Params<LangParams>,
) -> ApiResult<Json<AsvsProjectView>> {
    let id = path_id(&raw_id)?;
    let lang = CatalogueLang::parse(params.lang.as_deref());
    Ok(Json(
        service::project_view(&state, &allowance, id, lang).await?,
    ))
}

/// `PUT /api/v1/projects/{id}/asvs/level`: change a project's target ASVS 5.0 level (L1, L2, or L3).
pub(in crate::routes) async fn set_level(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<Writer>,
    Path(raw_id): Path<segment::Id>,
    Params(params): Params<LangParams>,
    Body(body): Body<AsvsLevelRequest>,
) -> ApiResult<Json<AsvsProjectView>> {
    let id = path_id(&raw_id)?;
    let lang = CatalogueLang::parse(params.lang.as_deref());
    let actor = Actor::from(&caller);
    Ok(Json(
        service::set_level(&state, &actor, &allowance, id, lang, &body).await?,
    ))
}

/// `PUT /api/v1/projects/{id}/asvs/requirements/{req_id}`: record or update a human decision.
pub(in crate::routes) async fn save_entry(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<Writer>,
    Path((raw_id, req_id)): Path<(segment::Id, String)>,
    Params(params): Params<LangParams>,
    Body(body): Body<AsvsEntryRequest>,
) -> ApiResult<Json<AsvsProjectView>> {
    let id = path_id(&raw_id)?;
    let lang = CatalogueLang::parse(params.lang.as_deref());
    let actor = Actor::from(&caller);
    Ok(Json(
        service::save_entry(&state, &actor, &allowance, id, &req_id, lang, &body).await?,
    ))
}

/// `GET /api/v1/projects/{id}/asvs/export.csv`: download the project's ASVS 5.0 assessment as CSV.
pub(in crate::routes) async fn export_csv(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<AnyAccount>,
    Path(raw_id): Path<segment::Id>,
    Params(params): Params<LangParams>,
) -> ApiResult<Response> {
    let id = path_id(&raw_id)?;
    let lang = CatalogueLang::parse(params.lang.as_deref());
    let actor = Actor::from(&caller);
    let (project, view) =
        service::exported(&state, &actor, &allowance, id, lang, ExportFormat::Csv).await?;
    let disposition = format!("attachment; filename=\"asvs-project-{project}.csv\"");
    let mut response = (StatusCode::OK, asvs::to_csv(&view)).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    if let Ok(value) = HeaderValue::from_str(&disposition) {
        response
            .headers_mut()
            .insert(header::CONTENT_DISPOSITION, value);
    }
    Ok(response)
}

/// `GET /api/v1/projects/{id}/asvs/export.json`: export the project's ASVS 5.0 assessment as JSON.
pub(in crate::routes) async fn export_json(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<AnyAccount>,
    Path(raw_id): Path<segment::Id>,
    Params(params): Params<LangParams>,
) -> ApiResult<Json<AsvsProjectView>> {
    let id = path_id(&raw_id)?;
    let lang = CatalogueLang::parse(params.lang.as_deref());
    let actor = Actor::from(&caller);
    let (_, view) =
        service::exported(&state, &actor, &allowance, id, lang, ExportFormat::Json).await?;
    Ok(Json(view))
}
