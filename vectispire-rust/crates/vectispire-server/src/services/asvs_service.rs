//! The OWASP ASVS 5.0 project assessments — what `routes::asvs` calls: the overview, one project's
//! evaluation, its target level, a requirement's human decision, and the exports.
//!
//! **Whole project or nothing**: a project is visible here when the caller sees everything, holds the
//! project granted as such, or sees every repository filed in it (and there is at least one). Any
//! other project answers `404` in the same words an absent project does. Every function takes the caller's
//! [`Allowance`]: there is no way to a project that does not pass [`sees_whole_project`].

use crate::auth::Actor;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use std::collections::HashMap;
use vectispire_crypto::Context as Sealing;
use vectispire_domain::asvs::{
    self, AsvsEntryRequest, AsvsError, AsvsLevelRequest, AsvsOverview, AsvsProjectView,
    CatalogueLang, ProjectFacts, STANDARD_VERSION, ValidatedEntry,
};
use vectispire_domain::asvs_excerpts::AsvsExcerpts;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::exports::cyclonedx::ProjectNotFound;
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

async fn resolve_visible_project(
    state: &AppState,
    allowance: &Allowance,
    id: i64,
) -> ApiResult<ProjectRecord> {
    let project = store::project(&state.db, vectispire_kernel::ids::ProjectId(id))
        .await?
        .ok_or(ProjectNotFound)?;
    if !sees_whole_project(allowance, &project) {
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

/// Every fully visible project's OWASP ASVS 5.0 posture.
pub(crate) async fn overview(
    state: &AppState,
    allowance: &Allowance,
    lang: CatalogueLang,
) -> ApiResult<AsvsOverview> {
    let now = state.clock.now();
    let all = store::list_projects(&state.db).await?;
    let mut projects = Vec::new();
    for record in all {
        if !sees_whole_project(allowance, &record) {
            continue;
        }
        let facts = load_facts_with_excerpts(state, &record).await?;
        projects.push(asvs::overview_of(&facts, record.target_level, lang, now));
    }
    Ok(AsvsOverview {
        standard_version: STANDARD_VERSION.to_owned(),
        ruleset_version: asvs::ruleset_version().to_owned(),
        computed_at: now,
        projects,
    })
}

/// The full ASVS 5.0 evaluation of one project.
pub(crate) async fn project_view(
    state: &AppState,
    allowance: &Allowance,
    id: i64,
    lang: CatalogueLang,
) -> ApiResult<AsvsProjectView> {
    let project = resolve_visible_project(state, allowance, id).await?;
    let facts = load_facts_with_excerpts(state, &project).await?;
    Ok(asvs::evaluate_project(
        &facts,
        project.target_level,
        lang,
        state.clock.now(),
    ))
}

/// A project's target level changed (L1, L2 or L3), audited, and the project evaluated against it.
pub(crate) async fn set_level(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
    id: i64,
    lang: CatalogueLang,
    body: &AsvsLevelRequest,
) -> ApiResult<AsvsProjectView> {
    let mut project = resolve_visible_project(state, allowance, id).await?;
    let now = state.clock.now();
    store::set_project_level(
        &state.db,
        vectispire_kernel::ids::ProjectId(project.id),
        body.level,
        &actor.username,
        now,
    )
    .await?;
    project.target_level = body.level;
    state
        .audit(actor.record(
            AuditOperation::AsvsLevelUpdated,
            format!("project/{}/asvs", project.id),
            format!(
                "ASVS 5.0 target level set to {} for project {}",
                body.level.wire_name(),
                project.name
            ),
        ))
        .await;
    let facts = load_facts_with_excerpts(state, &project).await?;
    Ok(asvs::evaluate_project(
        &facts,
        project.target_level,
        lang,
        now,
    ))
}

/// A human decision on one requirement recorded or revised, audited, and the project evaluated with it.
/// **The project is judged before the entry**: a hidden project is a 404 whatever body came with it.
pub(crate) async fn save_entry(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
    id: i64,
    requirement: &str,
    lang: CatalogueLang,
    body: &AsvsEntryRequest,
) -> ApiResult<AsvsProjectView> {
    let project = resolve_visible_project(state, allowance, id).await?;
    let entry = ValidatedEntry::parse(requirement, body)?;
    let now = state.clock.now();
    store::save_entry(
        &state.db,
        vectispire_kernel::ids::ProjectId(project.id),
        &entry,
        &actor.username,
        now,
    )
    .await?;
    state
        .audit(actor.record(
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
    let facts = load_facts_with_excerpts(state, &project).await?;
    Ok(asvs::evaluate_project(
        &facts,
        project.target_level,
        lang,
        now,
    ))
}

/// What an export is written as: its name in the audit entry and in the resource the entry names.
#[derive(Debug, Clone, Copy)]
pub(crate) enum ExportFormat {
    Csv,
    Json,
}

impl ExportFormat {
    const fn name(self) -> &'static str {
        match self {
            Self::Csv => "CSV",
            Self::Json => "JSON",
        }
    }

    const fn extension(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Json => "json",
        }
    }
}

/// A project's assessment evaluated for an export, audited `REPORT_EXPORTED` once it is read: the project's
/// id, and the view the route writes down.
pub(crate) async fn exported(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
    id: i64,
    lang: CatalogueLang,
    format: ExportFormat,
) -> ApiResult<(i64, AsvsProjectView)> {
    let project = resolve_visible_project(state, allowance, id).await?;
    let facts = load_facts_with_excerpts(state, &project).await?;
    let view = asvs::evaluate_project(&facts, project.target_level, lang, state.clock.now());
    state
        .audit(actor.record(
            AuditOperation::ReportExported,
            format!("project/{}/asvs/export.{}", project.id, format.extension()),
            format!(
                "Exported OWASP ASVS 5.0 ({}) {} for project {}",
                view.target_level.wire_name(),
                format.name(),
                project.name
            ),
        ))
        .await;
    Ok((project.id, view))
}
