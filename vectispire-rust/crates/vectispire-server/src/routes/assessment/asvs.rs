//! `/api/v1/asvs` and `/api/v1/projects/{id}/asvs…`: dedicated OWASP ASVS 5.0 project assessments,
//! evaluated deterministically from Vectispire's scanners, SARIF imports, JUnit suites, SBOM, API
//! discovery, and code excerpts — without AI and distinct from company checklist templates.
//!
//! **Whole project or nothing**: a project is visible here when the caller sees everything, holds the
//! project granted as such, or sees every repository filed in it (and there is at least one). Any
//! other project answers `404` in the same words an absent project does.

use crate::auth::{AnyAccount, Caller, Writer};
use crate::error::{ApiError, ApiResult};
use crate::extract::{Body, Params};
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use std::collections::HashMap;
use vectispire_crypto::Context as Sealing;
use vectispire_domain::asvs::{
    self, AsvsEntryRequest, AsvsError, AsvsLevelRequest, AsvsOverview, AsvsProjectView,
    CatalogueLang, ProjectFacts, STANDARD_VERSION, ValidatedEntry,
};
use vectispire_domain::asvs_excerpts::AsvsExcerpts;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::exports::cyclonedx::ProjectNotFound;
use vectispire_domain::query_param::{self, Unconvertible};
use vectispire_domain::target::ScanTarget;
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::ids::RepositoryId;
use vectispire_storage::asvs::{self as store, ProjectRecord};
use vectispire_storage::checklist_suggestions as excerpt_store;
use vectispire_storage::visibility::Allowance;

impl From<AsvsError> for ApiError {
    fn from(error: AsvsError) -> Self {
        match error {
            AsvsError::UnknownRequirement(_) => Self::not_found(error.to_string()),
            AsvsError::JustificationRequired
            | AsvsError::CommentTooLong
            | AsvsError::InvalidEvidenceUrl => Self::bad_request(error.to_string()),
        }
    }
}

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

/// Whether `allowance` sees `project` whole: full visibility, direct project grant, or every
/// repository filed in the project.
fn sees_whole_project(allowance: &Allowance, project: &ProjectRecord) -> bool {
    allowance.visibility == Visibility::Everything
        || allowance.granted_projects.contains(&project.id)
        || (!project.repositories.is_empty()
            && project.repositories.iter().all(|&id| {
                allowance
                    .visibility
                    .permits(ScanTarget::Repository(RepositoryId(id)))
            }))
}

async fn resolve_visible_project<R: crate::auth::Requirement>(
    state: &AppState,
    caller: &Caller<R>,
    raw_id: &str,
) -> ApiResult<ProjectRecord> {
    let id = path_id(raw_id)?;
    let allowance = caller.allowance(state).await?;
    let project = store::project(&state.db, vectispire_kernel::ids::ProjectId(id))
        .await?
        .ok_or(ProjectNotFound)?;
    if !sees_whole_project(&allowance, &project) {
        return Err(ProjectNotFound.into());
    }
    Ok(project)
}

async fn load_facts_with_excerpts(
    state: &AppState,
    project: &ProjectRecord,
) -> ApiResult<ProjectFacts> {
    let mut facts = store::load_project_facts(&state.db, project).await?;
    if !project.repositories.is_empty() {
        let sealed_rows = excerpt_store::latest_excerpts(&state.db, &project.repositories).await?;
        let mut by_repo: HashMap<i64, AsvsExcerpts> = HashMap::new();
        for row in sealed_rows {
            if let Some(plain) = state
                .keys
                .open(&row.sealed, &Sealing::scan_excerpts(row.scan_id))
                .await
                .into_plain()
                && let Ok(parsed) = serde_json::from_str::<AsvsExcerpts>(plain.expose())
            {
                by_repo.insert(row.repository_id, parsed);
            }
        }
        for repo in &mut facts.repositories {
            repo.excerpts = by_repo.remove(&repo.id);
        }
    }
    Ok(facts)
}

/// `GET /api/v1/asvs`: overview of every fully visible project's OWASP ASVS 5.0 posture.
pub(in crate::routes) async fn overview(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Params(params): Params<LangParams>,
) -> ApiResult<Json<AsvsOverview>> {
    let allowance = caller.allowance(&state).await?;
    let lang = CatalogueLang::parse(params.lang.as_deref());
    let now = state.clock.now();
    let all = store::list_projects(&state.db).await?;
    let mut projects = Vec::new();
    for record in all {
        if !sees_whole_project(&allowance, &record) {
            continue;
        }
        let facts = load_facts_with_excerpts(&state, &record).await?;
        projects.push(asvs::overview_of(&facts, record.target_level, lang, now));
    }
    Ok(Json(AsvsOverview {
        standard_version: STANDARD_VERSION.to_owned(),
        ruleset_version: asvs::ruleset_version().to_owned(),
        computed_at: now,
        projects,
    }))
}

/// `GET /api/v1/projects/{id}/asvs`: full ASVS 5.0 evaluation for one project.
pub(in crate::routes) async fn project_view(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Path(raw_id): Path<segment::Id>,
    Params(params): Params<LangParams>,
) -> ApiResult<Json<AsvsProjectView>> {
    let project = resolve_visible_project(&state, &caller, &raw_id).await?;
    let lang = CatalogueLang::parse(params.lang.as_deref());
    let facts = load_facts_with_excerpts(&state, &project).await?;
    let view = asvs::evaluate_project(&facts, project.target_level, lang, state.clock.now());
    Ok(Json(view))
}

/// `PUT /api/v1/projects/{id}/asvs/level`: change a project's target ASVS 5.0 level (L1, L2, or L3).
pub(in crate::routes) async fn set_level(
    State(state): State<AppState>,
    caller: Caller<Writer>,
    Path(raw_id): Path<segment::Id>,
    Params(params): Params<LangParams>,
    Body(body): Body<AsvsLevelRequest>,
) -> ApiResult<Json<AsvsProjectView>> {
    let mut project = resolve_visible_project(&state, &caller, &raw_id).await?;
    let now = state.clock.now();
    store::set_project_level(
        &state.db,
        vectispire_kernel::ids::ProjectId(project.id),
        body.level,
        &caller.account.username,
        now,
    )
    .await?;
    project.target_level = body.level;
    state
        .audit(caller.record(
            AuditOperation::AsvsLevelUpdated,
            format!("project/{}/asvs", project.id),
            format!(
                "ASVS 5.0 target level set to {} for project {}",
                body.level.wire_name(),
                project.name
            ),
        ))
        .await;
    let lang = CatalogueLang::parse(params.lang.as_deref());
    let facts = load_facts_with_excerpts(&state, &project).await?;
    let view = asvs::evaluate_project(&facts, project.target_level, lang, now);
    Ok(Json(view))
}

/// `PUT /api/v1/projects/{id}/asvs/requirements/{req_id}`: record or update a human decision.
pub(in crate::routes) async fn save_entry(
    State(state): State<AppState>,
    caller: Caller<Writer>,
    Path((raw_id, req_id)): Path<(segment::Id, String)>,
    Params(params): Params<LangParams>,
    Body(body): Body<AsvsEntryRequest>,
) -> ApiResult<Json<AsvsProjectView>> {
    let project = resolve_visible_project(&state, &caller, &raw_id).await?;
    let entry = ValidatedEntry::parse(&req_id, &body)?;
    let now = state.clock.now();
    store::save_entry(
        &state.db,
        vectispire_kernel::ids::ProjectId(project.id),
        &entry,
        &caller.account.username,
        now,
    )
    .await?;
    state
        .audit(caller.record(
            AuditOperation::AsvsRequirementDecided,
            format!("project/{}/asvs/{}", project.id, entry.req_id),
            format!(
                "ASVS {} set to {} for project {}",
                entry.req_id,
                entry.status.wire_name(),
                project.name
            ),
        ))
        .await;
    let lang = CatalogueLang::parse(params.lang.as_deref());
    let facts = load_facts_with_excerpts(&state, &project).await?;
    let view = asvs::evaluate_project(&facts, project.target_level, lang, now);
    Ok(Json(view))
}

/// `GET /api/v1/projects/{id}/asvs/export.csv`: download the project's ASVS 5.0 assessment as CSV.
pub(in crate::routes) async fn export_csv(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Path(raw_id): Path<segment::Id>,
    Params(params): Params<LangParams>,
) -> ApiResult<Response> {
    let project = resolve_visible_project(&state, &caller, &raw_id).await?;
    let lang = CatalogueLang::parse(params.lang.as_deref());
    let facts = load_facts_with_excerpts(&state, &project).await?;
    let view = asvs::evaluate_project(&facts, project.target_level, lang, state.clock.now());
    let csv = asvs::to_csv(&view);
    state
        .audit(caller.record(
            AuditOperation::ReportExported,
            format!("project/{}/asvs/export.csv", project.id),
            format!(
                "Exported OWASP ASVS 5.0 ({}) CSV for project {}",
                view.target_level.wire_name(),
                project.name
            ),
        ))
        .await;
    let disposition = format!("attachment; filename=\"asvs-project-{}.csv\"", project.id);
    let mut response = (StatusCode::OK, csv).into_response();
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
    caller: Caller<AnyAccount>,
    Path(raw_id): Path<segment::Id>,
    Params(params): Params<LangParams>,
) -> ApiResult<Json<AsvsProjectView>> {
    let project = resolve_visible_project(&state, &caller, &raw_id).await?;
    let lang = CatalogueLang::parse(params.lang.as_deref());
    let facts = load_facts_with_excerpts(&state, &project).await?;
    let view = asvs::evaluate_project(&facts, project.target_level, lang, state.clock.now());
    state
        .audit(caller.record(
            AuditOperation::ReportExported,
            format!("project/{}/asvs/export.json", project.id),
            format!(
                "Exported OWASP ASVS 5.0 ({}) JSON for project {}",
                view.target_level.wire_name(),
                project.name
            ),
        ))
        .await;
    Ok(Json(view))
}
