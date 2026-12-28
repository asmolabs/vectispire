//! The OWASP Top 10 coverage and a repository's report as the screens read them — what `routes::owasp` calls
//! (Java's `OwaspCoverageController` and `OwaspController`). The grid's own reading, the report's writing and
//! the weekly record are [`crate::owasp`]'s.
//!
//! **Who reads is who sees**: every count of the grid, its CSV and its weekly record is narrowed to the
//! caller's visibility — and to a project's or a solution's visible targets, one the caller sees nothing of
//! answering 404 in the words an absent one does. A repository's report is reached through the same
//! [`Allowance`]: absent and hidden answer alike.

use crate::auth::Actor;
use crate::error::{ApiError, ApiResult};
use crate::owasp;
use crate::state::AppState;
use std::collections::BTreeMap;
use vectispire_domain::advisor::AdviceLanguage;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::backlog_query::{BacklogParams, BacklogQuery};
use vectispire_domain::compliance::soa::{Declaration, DeclarationRequest, NewDeclaration};
use vectispire_domain::exports::cyclonedx::{ProjectNotFound, VisibleScope};
use vectispire_domain::issue::FindingType;
use vectispire_domain::owasp::coverage::DeclaredGridExt;
use vectispire_domain::owasp::coverage::{
    CATEGORIES, DeclaredGrid, FRAMEWORK, OwaspScope, placement_with_sarif,
};
use vectispire_domain::owasp::review::ReportExt;
use vectispire_domain::owasp::review::StoredReviewExt;
use vectispire_domain::owasp::review::{self, IssueLink, NO_REPORT, Report, ReviewRefused};
use vectispire_domain::owasp::weekly::{self, Flow, WeeklyCoverage};
use vectispire_domain::report;
use vectispire_domain::scope::{self, Scope};
use vectispire_domain::target::ScanTarget;
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::ids::RepositoryId;
use vectispire_kernel::instant::Instant;
use vectispire_storage::visibility::Allowance;
use vectispire_storage::{compliance, issues, owasp as store, solutions};

/// A project or a solution named, or neither — never both.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Named {
    Estate,
    Project(i64),
    Solution(i64),
}

/// What a figure is computed over: the caller's visibility intersected with the scope's targets, and the
/// scope as far as the caller sees it.
async fn scoped(
    state: &AppState,
    allowance: &Allowance,
    named: Named,
) -> ApiResult<(Visibility, Option<Scope>)> {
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
                scope::Allowance {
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

/// The grid over the caller's estate or one project or solution of it, each category beside what was
/// declared about it, and the open code findings no category holds.
pub(crate) async fn coverage(
    state: &AppState,
    allowance: &Allowance,
    named: Named,
) -> ApiResult<DeclaredGrid> {
    let (visible, scope) = scoped(state, allowance, named).await?;
    let (grid, unplaced) = owasp::grid(state, &visible).await?;
    Ok(DeclaredGrid::of(
        grid,
        &declarations(state).await?,
        scope.as_ref().map(OwaspScope::from),
        unplaced,
    ))
}

/// The same read written down — the same scope, refusals and reader: the CSV's bytes and its file's name.
pub(crate) async fn coverage_csv(
    state: &AppState,
    allowance: &Allowance,
    named: Named,
    language: AdviceLanguage,
) -> ApiResult<(String, String)> {
    let (visible, scope) = scoped(state, allowance, named).await?;
    let (grid, _) = owasp::grid(state, &visible).await?;
    let declared = declarations(state).await?;
    let scope = scope.as_ref().map(OwaspScope::from);
    let body = vectispire_domain::owasp::csv::render(
        &grid.lines,
        |category| declared.iter().find(|d| d.control_id == category),
        scope.as_ref(),
        language,
    );
    Ok((
        body,
        vectispire_domain::owasp::csv::file_name(scope.as_ref()),
    ))
}

/// One entry per ISO week of `weeks`, oldest first — the record's state where it captured the week, the
/// issues' dates otherwise, said apart.
pub(crate) async fn weekly_coverage(
    state: &AppState,
    allowance: &Allowance,
    named: Named,
    weeks: &[Instant],
) -> ApiResult<WeeklyCoverage> {
    let (visible, scope) = scoped(state, allowance, named).await?;
    let (Some(first), Some(last)) = (weeks.first().copied(), weeks.last().copied()) else {
        return Err(ApiError::internal(&"an empty window"));
    };
    let recorded = store::recorded(&state.db, first, last, &visible).await?;
    let mut flows: BTreeMap<_, BTreeMap<String, Flow>> = BTreeMap::new();
    for row in store::flows(&state.db, &visible, weeks).await? {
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
    Ok(WeeklyCoverage {
        from: weekly::day(first),
        to: weekly::day(last),
        scope: scope.as_ref().map(OwaspScope::from),
        reopened_recorded_from: reopened_from.map(weekly::day),
        weeks: answered,
    })
}

/// What the organisation states about `category`, a category of the grid — the statement of applicability's
/// rules, filed under `OWASP_2021`, audited `CONTROL_DECLARED`.
pub(crate) async fn declare(
    state: &AppState,
    actor: &Actor,
    category: &str,
    body: &DeclarationRequest,
) -> ApiResult<Declaration> {
    let now = state.clock.now();
    let line = NewDeclaration::parse(body, now)?;
    let declared =
        compliance::declare(&state.db, FRAMEWORK, category, &line, &actor.username, now).await?;
    state
        .audit(actor.record(
            AuditOperation::ControlDeclared,
            format!("{FRAMEWORK}/{category}"),
            line.describe(FRAMEWORK, category),
        ))
        .await;
    Ok(declared)
}

// ---------------------------------------------------------------------------------- the report

/// The repository as the caller may see it: absent and hidden answer alike.
async fn visible_repository<'a>(
    state: &AppState,
    allowance: &'a Allowance,
    id: RepositoryId,
) -> ApiResult<(owasp::Reviewed, &'a Visibility)> {
    let visible = &allowance.visibility;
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

/// The newest report — a failed run returned, not hidden; a running one past its deadline read as failed,
/// with the reason.
pub(crate) async fn latest_review(
    state: &AppState,
    allowance: &Allowance,
    id: RepositoryId,
) -> ApiResult<Report> {
    let (repository, visible) = visible_repository(state, allowance, id).await?;
    let stored = store::latest_review(&state.db, repository.id)
        .await?
        .ok_or_else(|| ApiError::not_found(NO_REPORT))?;
    linked(state, repository.id, &stored, visible).await
}

/// The report of the repository's newest scan, written now — refused before anything is stored when review
/// or its provider is off, or nothing was ever scanned; **audited like any outbound send**: the findings
/// went to a host an operator configured.
pub(crate) async fn request_review(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
    id: RepositoryId,
) -> ApiResult<Report> {
    let (repository, visible) = visible_repository(state, allowance, id).await?;
    owasp::require_review(state).await?;
    let scan = store::newest_scan(&state.db, repository.id)
        .await?
        .ok_or(ReviewRefused::NeverScanned)?;
    let stored = owasp::write_report(state, &repository, &scan).await?;
    state
        .audit(actor.record(
            AuditOperation::AiReviewRequested,
            repository.id.0.to_string(),
            format!(
                "OWASP report requested ({}, {})",
                stored.model, stored.status
            ),
        ))
        .await;
    linked(state, repository.id, &stored, visible).await
}

/// The newest report as a document — its provenance and how to read it, the repository's grid as the rules
/// read it **now** (narrowed to this repository), then the model's text as written. 404 for a repository
/// absent, hidden or never reviewed; 409 while the report is being written or when the last run produced
/// none.
pub(crate) async fn review_document(
    state: &AppState,
    allowance: &Allowance,
    id: RepositoryId,
    language: AdviceLanguage,
) -> ApiResult<report::Document> {
    let (repository, _) = visible_repository(state, allowance, id).await?;
    let stored = store::latest_review(&state.db, repository.id)
        .await?
        .ok_or_else(|| ApiError::not_found(NO_REPORT))?;
    let text = stored.document(state.clock.now())?;
    let scan =
        vectispire_storage::scans::find(&state.db, vectispire_kernel::ids::ScanId(stored.scan_id))
            .await?;
    let (grid, _) = owasp::grid(
        state,
        &Visibility::only([ScanTarget::Repository(repository.id)]),
    )
    .await?;
    let open_issues = store::open_issue_count(&state.db, repository.id).await?;
    Ok(report::owasp::document(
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
    ))
}
