//! SARIF, coverage, test-report and CycloneDX build-SBOM import orchestration — what `routes::imports` calls.

use crate::antivirus::{self, File, Upload, UploadKind};
use crate::auth::{Admission, Caller, Credential, Writer};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use axum::body::Bytes;
use axum::http::StatusCode;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::backlog::ImportObservation;
use vectispire_domain::imports::build_sbom::BuildSbom;
use vectispire_domain::imports::coverage::{self, CoverageFormat, CoverageReport};
use vectispire_domain::imports::sarif::SarifReport;
use vectispire_domain::imports::sarif_import::{self, NotImported, SarifImport};
use vectispire_domain::imports::source::{
    self, DeclaredSource, Family, Refusal, Refused, SourceKind, Stated,
};
use vectispire_domain::imports::test_report::{TestReport, TestReportFormat};
use vectispire_domain::imports::views::CoverageImportViewExt;
use vectispire_domain::imports::views::TestReportImportViewExt;
use vectispire_domain::imports::views::{
    BuildSbomView, CoverageImportView, SarifImportView, TestReportImportView,
};
use vectispire_domain::imports::{InvalidReport, InvalidSarif, TooLarge, ceilings};
use vectispire_domain::paging::ListWindow;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::query_param;
use vectispire_domain::target::ScanTarget;
use vectispire_kernel::digest::sha256_hex;
use vectispire_kernel::ids::RepositoryId;
use vectispire_storage::imports::{self as stored, Provenance, SarifFigures};
use vectispire_storage::visibility::Allowance;

impl From<InvalidSarif> for ApiError {
    fn from(error: InvalidSarif) -> Self {
        Self::bad_request(error.0)
    }
}

impl From<InvalidReport> for ApiError {
    fn from(error: InvalidReport) -> Self {
        Self::bad_request(error.0)
    }
}

impl From<TooLarge> for ApiError {
    fn from(error: TooLarge) -> Self {
        Self::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            ProblemCode::ContentTooLarge,
            error.0,
        )
    }
}

impl From<Refused> for ApiError {
    fn from(error: Refused) -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            ProblemCode::ImportRefused,
            error.answer,
        )
    }
}

impl From<vectispire_storage::backlog::FoldError> for ApiError {
    fn from(error: vectispire_storage::backlog::FoldError) -> Self {
        Self::internal(&error)
    }
}

/// The pipeline's word about what it built — the commit and the branch — as the query string sent them:
/// read ([`Stated::parse`]) after the source is admitted and the document screened, in each import's order.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Said<'a> {
    pub commit: Option<&'a str>,
    pub branch: Option<&'a str>,
}

fn repository_of(path: &str) -> ApiResult<RepositoryId> {
    query_param::long("repositoryId", Some(path))?
        .map(RepositoryId)
        .ok_or_else(|| query_param::Unconvertible {
            name: "repositoryId",
            value: path.to_owned(),
        })
        .map_err(ApiError::from)
}

/// The repository's project, if the repository is filed and within `allowance` — the caller's, resolved as
/// the request was admitted (`auth::Scoped`) and handed down, never resolved again here. Absent and hidden
/// answer alike.
async fn visible_repository(
    state: &AppState,
    allowance: &Allowance,
    repository: RepositoryId,
) -> ApiResult<Option<i64>> {
    let visible = &allowance.visibility;
    let project = stored::repository_project(&state.db, repository).await?;
    match project {
        Some(project) if visible.permits(ScanTarget::Repository(repository)) => Ok(project),
        _ => Err(ApiError::not_found(source::no_repository(repository))),
    }
}

async fn audit_refusal<R: crate::auth::Requirement, A: Admission>(
    state: &AppState,
    caller: &Caller<R, A>,
    family: Family,
    repository: RepositoryId,
    refusal: &Refusal,
) {
    let operation = match family {
        Family::Sarif => AuditOperation::SarifImportRefused,
        Family::Report => AuditOperation::ReportImportRefused,
    };
    state
        .audit(caller.record(
            operation,
            repository.0.to_string(),
            refusal.described(family),
        ))
        .await;
}

async fn refuse<R: crate::auth::Requirement, A: Admission>(
    state: &AppState,
    caller: &Caller<R, A>,
    family: Family,
    repository: RepositoryId,
    refusal: Refusal,
) -> ApiError {
    audit_refusal(state, caller, family, repository, &refusal).await;
    match refusal.answer {
        Some(answer) => answer.into(),
        None => ApiError::not_found(source::no_repository(repository)),
    }
}

async fn admit<R: crate::auth::Requirement, A: Admission<Credential = Credential>>(
    state: &AppState,
    caller: &Caller<R, A>,
    allowance: &Allowance,
    family: Family,
    kind: SourceKind,
    repository: RepositoryId,
) -> ApiResult<(DeclaredSource, String)> {
    let Credential::Key(key) = &caller.credential else {
        return Err(source::session_refused(family).into());
    };
    let declared = stored::source_for_key(&state.db, &key.id)
        .await?
        .filter(|s| s.enabled);
    let Some(declared) = declared else {
        let refusal = source::undeclared_key(family, &key.name);
        return Err(refuse(state, caller, family, repository, refusal).await);
    };
    if !declared.delivers(kind) {
        let refusal = source::undeclared_kind(&declared, kind);
        return Err(refuse(state, caller, family, repository, refusal).await);
    }
    let project = visible_repository(state, allowance, repository).await?;
    if !declared.scope.covers(repository, project) {
        let refusal = source::out_of_scope(&declared, repository);
        return Err(refuse(state, caller, family, repository, refusal).await);
    }
    Ok((declared, key.id.clone()))
}

fn within(document: &[u8], ceiling: usize, what: &str) -> ApiResult<()> {
    if document.len() > ceiling {
        return Err(TooLarge::report(what, ceiling).into());
    }
    Ok(())
}

fn provenance<'a>(
    state: &AppState,
    source: &'a DeclaredSource,
    repository: RepositoryId,
    sha256: &'a str,
    imported_by: &'a str,
    key_id: &'a str,
) -> Provenance<'a> {
    Provenance {
        source,
        repository,
        document_sha256: sha256,
        imported_at: state.clock.now(),
        imported_by,
        api_key_id: key_id,
    }
}

async fn history_window(
    state: &AppState,
    allowance: &Allowance,
    repository: &str,
    limit: Option<&str>,
    offset: Option<&str>,
) -> ApiResult<(RepositoryId, Option<ListWindow>)> {
    let repository = repository_of(repository)?;
    let limit = query_param::integer("limit", limit)?;
    let offset = query_param::integer("offset", offset)?;
    visible_repository(state, allowance, repository).await?;
    let window = ListWindow::requested(limit.map(i64::from), offset.map(i64::from))?;
    Ok((repository, window))
}

pub(crate) async fn import_sarif<A: Admission<Credential = Credential>>(
    state: &AppState,
    caller: &Caller<Writer, A>,
    allowance: &Allowance,
    repository: &str,
    document: Bytes,
) -> ApiResult<SarifImportView> {
    let repository = repository_of(repository)?;
    let (declared, key_id) = admit(
        state,
        caller,
        allowance,
        Family::Sarif,
        SourceKind::Sarif,
        repository,
    )
    .await?;
    if document.len() > ceilings::SARIF {
        return Err(TooLarge::sarif(ceilings::SARIF).into());
    }
    antivirus::screen(
        state,
        caller,
        &Upload::new(UploadKind::SarifReport, repository.0.to_string()),
        &[File::new(&document)],
    )
    .await?;
    let doc = document.clone();
    let report = tokio::task::spawn_blocking(move || SarifReport::read(&doc, ceilings::SARIF, &[]))
        .await
        .map_err(|e| ApiError::internal(&e))??;
    let plan = match SarifImport::plan(&report, &declared) {
        Ok(plan) => plan,
        Err(NotImported::Invalid(invalid)) => return Err(invalid.into()),
        Err(NotImported::Refused(refusal)) => {
            return Err(refuse(state, caller, Family::Sarif, repository, refusal).await);
        }
    };
    let sha256 = sha256_hex(&document);
    let imported_by = caller.actor();
    let provenance = provenance(state, &declared, repository, &sha256, &imported_by, &key_id);
    let observation = ImportObservation {
        target: ScanTarget::Repository(repository),
        source: declared.slug.clone(),
        findings: plan.findings(),
        tools: plan.scope(),
    };
    let figures = SarifFigures {
        tools: &plan.tools,
        tool_keys: &plan.tool_keys,
        results: plan.results,
    };
    let saved = stored::record_sarif(&state.db, &provenance, &figures, &observation).await?;
    state
        .audit(caller.record(
            AuditOperation::SarifImported,
            repository.0.to_string(),
            sarif_import::described(
                &declared.slug,
                &plan.tools,
                repository.0,
                plan.results,
                saved.created_count,
                saved.resolved_count,
                &sha256,
            ),
        ))
        .await;
    Ok(saved)
}

pub(crate) async fn import_coverage<A: Admission<Credential = Credential>>(
    state: &AppState,
    caller: &Caller<Writer, A>,
    allowance: &Allowance,
    repository: &str,
    format: Option<&str>,
    said: Said<'_>,
    document: Bytes,
) -> ApiResult<CoverageImportView> {
    let repository = repository_of(repository)?;
    let (declared, key_id) = admit(
        state,
        caller,
        allowance,
        Family::Report,
        SourceKind::Coverage,
        repository,
    )
    .await?;
    within(&document, ceilings::COVERAGE, "coverage report")?;
    antivirus::screen(
        state,
        caller,
        &Upload::new(UploadKind::CoverageReport, repository.0.to_string()),
        &[File::new(&document)],
    )
    .await?;
    let stated = Stated::parse(said.commit, said.branch)?;
    let format = CoverageFormat::parse(format)?;
    let doc = document.clone();
    let report =
        tokio::task::spawn_blocking(move || CoverageReport::read(format, &doc, ceilings::COVERAGE))
            .await
            .map_err(|e| ApiError::internal(&e))??;
    let sha256 = sha256_hex(&document);
    let imported_by = caller.actor();
    let provenance = provenance(state, &declared, repository, &sha256, &imported_by, &key_id);
    let saved = stored::record_coverage(&state.db, &provenance, &report, &stated).await?;
    state
        .audit(caller.record(
            AuditOperation::CoverageImported,
            repository.0.to_string(),
            saved.described(&coverage::packages_described(&report.packages)),
        ))
        .await;
    Ok(saved)
}

pub(crate) async fn import_test_report<A: Admission<Credential = Credential>>(
    state: &AppState,
    caller: &Caller<Writer, A>,
    allowance: &Allowance,
    repository: &str,
    media_type: Option<&str>,
    said: Said<'_>,
    document: Bytes,
) -> ApiResult<TestReportImportView> {
    let repository = repository_of(repository)?;
    let (declared, key_id) = admit(
        state,
        caller,
        allowance,
        Family::Report,
        SourceKind::TestReport,
        repository,
    )
    .await?;
    within(&document, ceilings::TEST_REPORT, "test report")?;
    antivirus::screen(
        state,
        caller,
        &Upload::new(UploadKind::TestReport, repository.0.to_string()),
        &[File::new(&document)],
    )
    .await?;
    let stated = Stated::parse(said.commit, said.branch)?;
    let format = TestReportFormat::of_media_type(media_type)?;
    let doc = document.clone();
    let report =
        tokio::task::spawn_blocking(move || TestReport::read(format, &doc, ceilings::TEST_REPORT))
            .await
            .map_err(|e| ApiError::internal(&e))??;
    let sha256 = sha256_hex(&document);
    let imported_by = caller.actor();
    let provenance = provenance(state, &declared, repository, &sha256, &imported_by, &key_id);
    let saved = stored::record_test_report(&state.db, &provenance, &report, &stated).await?;
    state
        .audit(caller.record(
            AuditOperation::TestReportImported,
            repository.0.to_string(),
            saved.described(),
        ))
        .await;
    Ok(saved)
}

pub(crate) async fn import_build_sbom<A: Admission<Credential = Credential>>(
    state: &AppState,
    caller: &Caller<Writer, A>,
    allowance: &Allowance,
    repository: &str,
    said: Said<'_>,
    document: Bytes,
) -> ApiResult<BuildSbomView> {
    let repository = repository_of(repository)?;
    let (declared, key_id) = admit(
        state,
        caller,
        allowance,
        Family::Report,
        SourceKind::Sbom,
        repository,
    )
    .await?;
    within(&document, ceilings::SBOM, "SBOM")?;
    antivirus::screen(
        state,
        caller,
        &Upload::new(UploadKind::BuildSbom, repository.0.to_string()),
        &[File::new(&document)],
    )
    .await?;
    let stated = Stated::parse(said.commit, said.branch)?;
    let doc = document.clone();
    let sbom = tokio::task::spawn_blocking(move || BuildSbom::read(&doc, ceilings::SBOM))
        .await
        .map_err(|e| ApiError::internal(&e))??;
    let sha256 = sha256_hex(&document);
    let imported_by = caller.actor();
    let provenance = provenance(state, &declared, repository, &sha256, &imported_by, &key_id);
    let saved = stored::record_build_sbom(&state.db, &provenance, &sbom, &stated).await?;
    state
        .audit(caller.record(
            AuditOperation::BuildSbomImported,
            repository.0.to_string(),
            saved.described(),
        ))
        .await;
    Ok(saved)
}

pub(crate) async fn sarif_history(
    state: &AppState,
    allowance: &Allowance,
    repository: &str,
    limit: Option<&str>,
    offset: Option<&str>,
) -> ApiResult<Vec<SarifImportView>> {
    let (repository, window) = history_window(state, allowance, repository, limit, offset).await?;
    Ok(stored::sarif_history(&state.db, repository, window).await?)
}

pub(crate) async fn coverage_history(
    state: &AppState,
    allowance: &Allowance,
    repository: &str,
    limit: Option<&str>,
    offset: Option<&str>,
) -> ApiResult<Vec<CoverageImportView>> {
    let (repository, window) = history_window(state, allowance, repository, limit, offset).await?;
    Ok(stored::coverage_history(&state.db, repository, window).await?)
}

pub(crate) async fn test_report_history(
    state: &AppState,
    allowance: &Allowance,
    repository: &str,
    limit: Option<&str>,
    offset: Option<&str>,
) -> ApiResult<Vec<TestReportImportView>> {
    let (repository, window) = history_window(state, allowance, repository, limit, offset).await?;
    Ok(stored::test_report_history(&state.db, repository, window).await?)
}

pub(crate) async fn build_sbom_history(
    state: &AppState,
    allowance: &Allowance,
    repository: &str,
    limit: Option<&str>,
    offset: Option<&str>,
) -> ApiResult<Vec<BuildSbomView>> {
    let (repository, window) = history_window(state, allowance, repository, limit, offset).await?;
    Ok(stored::build_sbom_history(&state.db, repository, window).await?)
}
