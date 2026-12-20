//! `/api/v1/owasp/coverage…` and `/api/v1/repositories/{id}/owasp-review` — Java's `OwaspCoverageController`
//! and `OwaspController`. **The screen's routes** (no integration key opens them in Java either): camelCase,
//! the scope named `projectId` or `solutionId`; the stored values, the states' names, the reasons' sentences
//! and the CSV's bytes are Java's.
//!
//! **The Top 10 by rule** ([`vectispire_domain::owasp`]), beside the report **a model writes**: the first is
//! evidence an assessor can check, the second prose that is not. **Who reads is who sees**: every count of
//! the grid, its CSV and its weekly record is narrowed to the caller's visibility — and to a project's or a
//! solution's visible targets, one the caller sees nothing of answering 404 in the words an absent one does.

use crate::auth::{AnyAccount, Caller, SecurityLead, Writer};
use crate::error::{ApiError, ApiResult};
use crate::extract::{Body, Params};
use crate::owasp;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use std::collections::BTreeMap;
use vectispire_domain::advisor::AdviceLanguage;
use vectispire_domain::advisor::AdviceLanguageExt;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::backlog_query::{BacklogParams, BacklogQuery};
use vectispire_domain::compliance::soa::{Declaration, DeclarationRequest, NewDeclaration};
use vectispire_domain::exports::cyclonedx::{ProjectNotFound, VisibleScope};
use vectispire_domain::issue::FindingType;
use vectispire_domain::owasp::coverage::DeclaredGridExt;
use vectispire_domain::owasp::coverage::{
    self, CATEGORIES, DeclaredGrid, FRAMEWORK, OwaspScope, placement_with_sarif,
};
use vectispire_domain::owasp::review::ReportExt;
use vectispire_domain::owasp::review::StoredReviewExt;
use vectispire_domain::owasp::review::{self, IssueLink, NO_REPORT, Report, ReviewRefused};
use vectispire_domain::owasp::weekly::{self, Flow, WeeklyCoverage, WindowError};
use vectispire_domain::query_param;
use vectispire_domain::report;
use vectispire_domain::scope::{self, Allowance, Scope};
use vectispire_domain::target::ScanTarget;
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::ids::RepositoryId;
use vectispire_storage::{compliance, issues, owasp as store, solutions};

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
#[derive(Debug, Clone, Copy)]
enum Named {
    Estate,
    Project(i64),
    Solution(i64),
}

impl Named {
    fn parse(project: Option<&str>, solution: Option<&str>) -> ApiResult<Self> {
        match (
            query_param::long("projectId", project)?,
            query_param::long("solutionId", solution)?,
        ) {
            (Some(_), Some(_)) => Err(ApiError::bad_request(
                "Name a project or a solution, not both.",
            )),
            (Some(id), None) => Ok(Self::Project(id)),
            (None, Some(id)) => Ok(Self::Solution(id)),
            (None, None) => Ok(Self::Estate),
        }
    }
}

/// What a figure is computed over: the caller's visibility intersected with the scope's targets, and the
/// scope as far as the caller sees it.
async fn scoped<A: crate::auth::Admission>(
    state: &AppState,
    caller: &Caller<AnyAccount, A>,
    named: Named,
) -> ApiResult<(Visibility, Option<Scope>)> {
    let allowance = caller.allowance(state).await?;
    let scope = match named {
        Named::Estate => None,
        Named::Project(id) => {
            let members = solutions::project(&state.db, id)
                .await?
                .ok_or(ProjectNotFound)?;
            Some(Scope::from(VisibleScope::require(
                id,
                Some(members.row.name.clone()),
                &members.targets(),
                &allowance.visibility,
                allowance.granted_projects.contains(&id),
            )?))
        }
        Named::Solution(id) => {
            let estate = solutions::estate(&state.db).await?;
            Some(scope::solution(
                &estate,
                id,
                Allowance {
                    visibility: &allowance.visibility,
                    granted_projects: &allowance.granted_projects,
                },
            )?)
        }
    };
    let visibility = scope
        .as_ref()
        .map_or_else(|| allowance.visibility.clone(), Scope::visibility);
    Ok((visibility, scope))
}

async fn declarations(state: &AppState) -> ApiResult<Vec<Declaration>> {
    Ok(compliance::declarations(&state.db)
        .await?
        .into_iter()
        .filter(|d| d.framework == FRAMEWORK)
        .collect())
}

/// `GET /api/v1/owasp/coverage`: the grid over the caller's estate or one project or solution of it, each
/// category beside what was declared about it, and the open code findings no category holds.
pub(in crate::routes) async fn coverage(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Params(params): Params<ScopeParams>,
) -> ApiResult<Json<DeclaredGrid>> {
    let named = Named::parse(params.project_id.as_deref(), params.solution_id.as_deref())?;
    let (visible, scope) = scoped(&state, &caller, named).await?;
    let (grid, unplaced) = owasp::grid(&state, &visible).await?;
    Ok(Json(DeclaredGrid::of(
        grid,
        &declarations(&state).await?,
        scope.as_ref().map(OwaspScope::from),
        unplaced,
    )))
}

/// `GET /api/v1/owasp/coverage/export.csv`: the same read written down — the same scope, refusals and
/// reader; the reason in `language` (`en`, the default, or `fr`), read before anything is looked up.
pub(in crate::routes) async fn coverage_csv(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Params(params): Params<CsvParams>,
) -> ApiResult<Response> {
    let language = AdviceLanguage::parse(params.language.as_deref())?;
    let named = Named::parse(params.project_id.as_deref(), params.solution_id.as_deref())?;
    let (visible, scope) = scoped(&state, &caller, named).await?;
    let (grid, _) = owasp::grid(&state, &visible).await?;
    let declared = declarations(&state).await?;
    let scope = scope.as_ref().map(OwaspScope::from);
    let body = vectispire_domain::owasp::csv::render(
        &grid.lines,
        |category| declared.iter().find(|d| d.control_id == category),
        scope.as_ref(),
        language,
    );
    let mut response = (StatusCode::OK, body).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    let disposition = format!(
        "attachment; filename=\"{}\"",
        vectispire_domain::owasp::csv::file_name(scope.as_ref())
    );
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
    caller: Caller<AnyAccount>,
    Params(params): Params<WeeklyParams>,
) -> ApiResult<Json<WeeklyCoverage>> {
    let named = Named::parse(params.project_id.as_deref(), params.solution_id.as_deref())?;
    let weeks = weekly::window(
        params.from.as_deref(),
        params.to.as_deref(),
        state.clock.now(),
    )?;
    let (visible, scope) = scoped(&state, &caller, named).await?;
    let (Some(first), Some(last)) = (weeks.first().copied(), weeks.last().copied()) else {
        return Err(ApiError::internal(&"an empty window"));
    };
    let recorded = store::recorded(&state.db, first, last, &visible).await?;
    let mut flows: BTreeMap<_, BTreeMap<String, Flow>> = BTreeMap::new();
    for row in store::flows(&state.db, &visible, &weeks).await? {
        let Some(category) = FindingType::from_wire(&row.kind)
            .and_then(|kind| placement_with_sarif(kind, row.category.as_deref()))
        else {
            continue;
        };
        *flows
            .entry(row.week_start)
            .or_default()
            .entry(category.to_owned())
            .or_default() += Flow {
            open_at_end: row.open_at_end,
            opened: row.opened,
            resolved: row.resolved,
            reopened: row.reopened,
        };
    }
    // A day's margin: the date carried from Flyway's history held no zone, and a whole week is lost at most.
    let reopened_from = store::reopenings_recorded_since(&state.db)
        .await?
        .map(|at| weekly::first_week_from(at + vectispire_kernel::instant::Duration::days(1)));
    let empty = BTreeMap::new();
    let answered = weeks
        .iter()
        .map(|week| {
            let rows: Vec<_> = recorded.iter().filter(|r| r.week_start == *week).collect();
            weekly::week(
                *week,
                &rows,
                flows.get(week).unwrap_or(&empty),
                reopened_from.is_some_and(|from| *week >= from),
            )
        })
        .collect();
    Ok(Json(WeeklyCoverage {
        from: weekly::day(first),
        to: weekly::day(last),
        scope: scope.as_ref().map(OwaspScope::from),
        reopened_recorded_from: reopened_from.map(weekly::day),
        weeks: answered,
    }))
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
    let now = state.clock.now();
    let line = NewDeclaration::parse(&body, now)?;
    let declared = compliance::declare(
        &state.db,
        FRAMEWORK,
        category,
        &line,
        &caller.account.username,
        now,
    )
    .await?;
    state
        .audit(caller.record(
            AuditOperation::ControlDeclared,
            format!("{FRAMEWORK}/{category}"),
            line.describe(FRAMEWORK, category),
        ))
        .await;
    Ok(Json(declared))
}

// ---------------------------------------------------------------------------------- the report

/// The repository as the caller may see it: absent and hidden answer alike.
async fn visible_repository<R: crate::auth::Requirement>(
    state: &AppState,
    caller: &Caller<R>,
    raw: &str,
) -> ApiResult<(owasp::Reviewed, Visibility)> {
    let id = RepositoryId(query_param::path_id(raw)?);
    let visible = caller.allowance(state).await?.visibility;
    let not_found = || ApiError::not_found("Repository not found.");
    if !visible.permits(ScanTarget::Repository(id)) {
        return Err(not_found());
    }
    let repository = owasp::reviewed(state, id).await?.ok_or_else(not_found)?;
    Ok((repository, visible))
}

/// The review with the backlog's figures and the cited issues, as the caller sees them now.
async fn linked(
    state: &AppState,
    repository: RepositoryId,
    stored: &review::StoredReview,
    visible: &Visibility,
) -> ApiResult<Report> {
    let mut category_findings = BTreeMap::new();
    for (category, _) in CATEGORIES {
        // The backlog's own count for the query the link carries — never a second placement rule.
        let query = BacklogQuery::parse(&BacklogParams {
            repository_id: Some(repository.0.to_string()),
            owasp_category: Some(category.to_owned()),
            unsettled: Some("true".to_owned()),
            ..BacklogParams::default()
        })?;
        category_findings.insert(
            category.to_owned(),
            issues::count(&state.db, &query, visible).await?,
        );
    }
    let issue_links = match review::read_identifiers(stored.evidence_identifiers.as_deref()) {
        None => None,
        Some(shown) if shown.is_empty() => Some(BTreeMap::new()),
        Some(shown) => {
            // Matched by the list's own rule: case aside, never a substring.
            let mut carrying: BTreeMap<String, Vec<i64>> = BTreeMap::new();
            for (id, identifier) in store::open_identified(&state.db, repository, visible).await? {
                if let Some(identifier) = identifier {
                    carrying
                        .entry(identifier.to_lowercase())
                        .or_default()
                        .push(id);
                }
            }
            Some(
                shown
                    .into_iter()
                    .filter_map(|identifier| {
                        let ids = carrying.get(&identifier.to_lowercase())?;
                        let count = i64::try_from(ids.len()).unwrap_or(i64::MAX);
                        Some((
                            identifier,
                            IssueLink {
                                issue_id: (ids.len() == 1).then(|| ids[0]),
                                count,
                            },
                        ))
                    })
                    .collect(),
            )
        }
    };
    Ok(Report::of(
        stored,
        state.clock.now(),
        category_findings,
        issue_links,
    ))
}

/// `GET /api/v1/repositories/{id}/owasp-review`: the newest report — a failed run returned, not hidden; a
/// running one past its deadline read as failed, with the reason.
pub(in crate::routes) async fn latest_review(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<Json<Report>> {
    let (repository, visible) = visible_repository(&state, &caller, &raw).await?;
    let stored = store::latest_review(&state.db, repository.id)
        .await?
        .ok_or_else(|| ApiError::not_found(NO_REPORT))?;
    Ok(Json(
        linked(&state, repository.id, &stored, &visible).await?,
    ))
}

/// `POST /api/v1/repositories/{id}/owasp-review`: the report of the repository's newest scan, written now —
/// refused before anything is stored when review or its provider is off, or nothing was ever scanned;
/// **audited like any outbound send**: the findings went to a host an operator configured.
pub(in crate::routes) async fn request_review(
    State(state): State<AppState>,
    caller: Caller<Writer>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<Json<Report>> {
    let (repository, visible) = visible_repository(&state, &caller, &raw).await?;
    owasp::require_review(&state).await?;
    let scan = store::newest_scan(&state.db, repository.id)
        .await?
        .ok_or(ReviewRefused::NeverScanned)?;
    let stored = owasp::write_report(&state, &repository, &scan).await?;
    state
        .audit(caller.record(
            AuditOperation::AiReviewRequested,
            repository.id.0.to_string(),
            format!(
                "OWASP report requested ({}, {})",
                stored.model, stored.status
            ),
        ))
        .await;
    Ok(Json(
        linked(&state, repository.id, &stored, &visible).await?,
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
    caller: Caller<AnyAccount>,
    Path(raw): Path<segment::Id>,
    Params(params): Params<LanguageParams>,
) -> ApiResult<Response> {
    let language = AdviceLanguage::parse(params.language.as_deref())?;
    let (repository, _) = visible_repository(&state, &caller, &raw).await?;
    let stored = store::latest_review(&state.db, repository.id)
        .await?
        .ok_or_else(|| ApiError::not_found(NO_REPORT))?;
    let text = stored.document(state.clock.now())?;
    let scan =
        vectispire_storage::scans::find(&state.db, vectispire_kernel::ids::ScanId(stored.scan_id))
            .await?;
    let (grid, _) = owasp::grid(
        &state,
        &Visibility::only([ScanTarget::Repository(repository.id)]),
    )
    .await?;
    let open_issues = store::open_issue_count(&state.db, repository.id).await?;
    let document = report::owasp::document(
        &report::owasp::Subject {
            target_name: &repository.name,
            branch: repository.branch.as_deref().unwrap_or_default(),
            project_version: scan.as_ref().and_then(|scan| scan.version.as_deref()),
            model: &stored.model,
            scan_id: stored.scan_id,
            scan_at: scan.as_ref().map(|scan| scan.created_at),
            generated_at: stored.created_at,
            open_issues,
            brand: &state.documents.brand,
            placed_by_rule: review::placed_by_rule(stored.inputs.as_deref()),
        },
        text,
        &grid,
        language,
    );
    let body = crate::pdf::render_blocking(document).await?;
    let disposition = HeaderValue::from_str(&format!(
        "attachment; filename=\"vectispire-owasp-{}.pdf\"",
        repository.id.0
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
