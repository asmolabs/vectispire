//! What a declared source deposits — `t_sarif_source` read, and the four imports written and listed:
//! `t_sarif_import` (with the backlog folded in the same transaction), `t_coverage_import` and its
//! `t_coverage_package`s, `t_test_report_import` and its `t_test_suite_result`s, `t_build_sbom` and
//! its `t_build_sbom_component`s (with the repository's newest scan completed in the same
//! transaction). Java's `SarifImportService`, `ReportImportService` and `BuildSbomInventory`, their
//! repositories, on both engines.
//!
//! **Each import commits whole or not at all**: its row, its parts, and what it changes — the issues,
//! the inventory. A SARIF import folds again from what is committed when a person's triage committed
//! meanwhile ([`backlog::WRITE_ATTEMPTS`] times), rather than failing the pipeline that sent it.

use crate::backlog::{self, Fold, FoldError, WRITE_ATTEMPTS};
use crate::{
    Database, Engine, InTransaction, Result, StorageError, inventory, on, reactions, within,
};
use vectispire_domain::backlog::ImportObservation;
use vectispire_domain::imports::build_sbom::BuildSbom;
use vectispire_domain::imports::coverage::CoverageReport;
use vectispire_domain::imports::source::{DeclaredSource, SourceKind, SourceScope, Stated};
use vectispire_domain::imports::test_report::TestReport;
use vectispire_domain::imports::views::{
    BuildSbomView, CoverageImportView, SarifImportRecord, SarifImportView, TestReportImportView,
};
use vectispire_domain::instant::Instant;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::reactions::Evidence;
use vectispire_domain::target::RepositoryId;

/// An insert's generated id: `last_insert_id` on MySQL, `returning id` on PostgreSQL. `$bound` is a
/// local macro binding the statement's values, the same on both engines.
macro_rules! inserted {
    ($tx:expr, $sql:expr, $bound:ident) => {
        match $tx {
            InTransaction::MySql(transaction) => {
                let done = $bound!(sqlx::query($sql))
                    .execute(&mut **transaction)
                    .await?;
                i64::try_from(done.last_insert_id())
                    .map_err(|_| StorageError::Corrupt("an import id past i64".to_owned()))
            }
            InTransaction::Postgres(transaction) => {
                let text = format!("{} returning id", Engine::Postgres.sql($sql));
                Ok(
                    $bound!(sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(text)))
                        .fetch_one(&mut **transaction)
                        .await?,
                )
            }
        }
    };
}

/// Rows per insert of an import's parts.
const ROWS_PER_INSERT: usize = 500;

/// The source a key speaks for — at most one: the key names it (`uq_sarif_source_key`).
pub async fn source_for_key(db: &Database, key_id: &str) -> Result<Option<DeclaredSource>> {
    #[derive(sqlx::FromRow)]
    struct Row {
        id: i64,
        slug: String,
        project_id: Option<i64>,
        repository_id: Option<i64>,
        tools: String,
        kinds: String,
        enabled: i64,
    }
    let row: Option<Row> = on!(db, |pool, engine| {
        let text = format!(
            "select id, slug, project_id, repository_id, tools, kinds, {} as enabled
               from t_sarif_source where api_key_id = ?",
            engine.flag("enabled")
        );
        sqlx::query_as::<_, Row>(&engine.sql(&text))
            .bind(key_id)
            .fetch_optional(pool)
            .await?
    });
    Ok(row.map(|row| DeclaredSource {
        id: row.id,
        slug: row.slug,
        enabled: crate::flag(row.enabled),
        kinds: SourceKind::from_stored(&row.kinds),
        tools: DeclaredSource::tools_of(&row.tools),
        scope: SourceScope::of_columns(row.repository_id, row.project_id),
    }))
}

/// A repository and the project it is filed in — `None` when there is no such repository,
/// `Some(None)` when it is filed in none.
pub async fn repository_project(
    db: &Database,
    repository: RepositoryId,
) -> Result<Option<Option<i64>>> {
    let row: Option<(Option<i64>,)> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql("select project_id from t_repository where id = ?"))
            .bind(repository.0)
            .fetch_optional(pool)
            .await?
    });
    Ok(row.map(|(project,)| project))
}

/// Who and what an import came through, as the route established it.
#[derive(Debug, Clone)]
pub struct Provenance<'a> {
    pub source: &'a DeclaredSource,
    pub repository: RepositoryId,
    pub document_sha256: &'a str,
    pub imported_at: Instant,
    pub imported_by: &'a str,
    pub api_key_id: &'a str,
}

// ------------------------------------------------------------------------------------------- SARIF

/// The SARIF report's own figures, beside the fold.
#[derive(Debug, Clone)]
pub struct SarifFigures<'a> {
    pub tools: &'a str,
    pub tool_keys: &'a str,
    pub results: i32,
}

/// Folds the import into the backlog and records it, in one transaction — folded again, up to
/// [`WRITE_ATTEMPTS`] times, when an issue changed meanwhile.
pub async fn record_sarif(
    db: &Database,
    provenance: &Provenance<'_>,
    figures: &SarifFigures<'_>,
    observation: &ImportObservation,
) -> std::result::Result<SarifImportView, FoldError> {
    let mut attempt = 1;
    loop {
        match record_sarif_once(db, provenance, figures, observation).await {
            Err(conflict) if conflict.changed_meanwhile() && attempt < WRITE_ATTEMPTS => {
                tracing::info!(source = %provenance.source.slug, attempt = attempt + 1, error = %conflict,
                    "an issue the SARIF import folds changed meanwhile; folding again");
                attempt += 1;
            }
            outcome => return outcome,
        }
    }
}

/// One attempt, in a function of its own: a `?` in an `on!` body leaves the function around it.
async fn record_sarif_once(
    db: &Database,
    provenance: &Provenance<'_>,
    figures: &SarifFigures<'_>,
    observation: &ImportObservation,
) -> std::result::Result<SarifImportView, FoldError> {
    on!(db, |pool, _engine| {
        let mut transaction = pool.begin().await?;
        let fold =
            backlog::fold_import_in(&mut transaction, observation, provenance.imported_at).await?;
        let id = insert_sarif(&mut transaction, provenance, figures, &fold).await?;
        // An accepted report is new evidence about the repository: what reacts to it is queued with it
        // (Java's `ReportedRepositories.announce`).
        reactions::queue_in(
            &mut transaction,
            Evidence::Reported {
                repository: provenance.repository,
            },
            provenance.imported_at,
        )
        .await?;
        transaction.commit().await?;
        Ok(SarifImportView::from(SarifImportRecord {
            id,
            source_id: provenance.source.id,
            source_slug: provenance.source.slug.clone(),
            repo_id: provenance.repository.0,
            tools: figures.tools.to_owned(),
            tool_keys: Some(figures.tool_keys.to_owned()),
            document_sha256: provenance.document_sha256.to_owned(),
            results_count: figures.results,
            created_count: fold.reconciliation.created,
            resolved_count: fold.reconciliation.resolved,
            reopened_count: fold.reconciliation.reopened,
            imported_at: provenance.imported_at,
            imported_by: provenance.imported_by.to_owned(),
            api_key_id: provenance.api_key_id.to_owned(),
        }))
    })
}

const INSERT_SARIF: &str = "insert into t_sarif_import (source_id, source_slug, repo_id, tools, tool_keys, document_sha256,
        results_count, created_count, resolved_count, reopened_count, imported_at, imported_by, api_key_id)
    values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";

async fn insert_sarif<'t, 'c: 't>(
    transaction: impl Into<InTransaction<'t, 'c>>,
    provenance: &Provenance<'_>,
    figures: &SarifFigures<'_>,
    fold: &Fold,
) -> Result<i64> {
    macro_rules! bound {
        ($query:expr) => {
            $query
                .bind(provenance.source.id)
                .bind(&provenance.source.slug)
                .bind(provenance.repository.0)
                .bind(figures.tools)
                .bind(figures.tool_keys)
                .bind(provenance.document_sha256)
                .bind(figures.results)
                .bind(fold.reconciliation.created)
                .bind(fold.reconciliation.resolved)
                .bind(fold.reconciliation.reopened)
                .bind(provenance.imported_at.offset_date_time())
                .bind(provenance.imported_by)
                .bind(provenance.api_key_id)
        };
    }
    inserted!(transaction.into(), INSERT_SARIF, bound)
}

/// A repository's SARIF imports, newest first: the window asked for, or the latest fifty.
pub async fn sarif_history(
    db: &Database,
    repository: RepositoryId,
    window: Option<ListWindow>,
) -> Result<Vec<SarifImportView>> {
    #[derive(sqlx::FromRow)]
    struct Row {
        id: i64,
        source_id: i64,
        source_slug: String,
        repo_id: i64,
        tools: String,
        tool_keys: Option<String>,
        document_sha256: String,
        results_count: i32,
        created_count: i32,
        resolved_count: i32,
        reopened_count: i32,
        #[sqlx(try_from = "time::OffsetDateTime")]
        imported_at: Instant,
        imported_by: String,
        api_key_id: String,
    }
    let (limit, offset) = page(window);
    let rows: Vec<Row> = on!(db, |pool, engine| {
        sqlx::query_as::<_, Row>(&engine.sql(
            "select id, source_id, source_slug, repo_id, tools, tool_keys, document_sha256, results_count,
                    created_count, resolved_count, reopened_count, imported_at, imported_by, api_key_id
               from t_sarif_import where repo_id = ? order by imported_at desc, id desc limit ? offset ?",
        ))
        .bind(repository.0)
        .bind(limit)
        .bind(offset)
        .fetch_all(pool)
        .await?
    });
    Ok(rows
        .into_iter()
        .map(|row| {
            SarifImportView::from(SarifImportRecord {
                id: row.id,
                source_id: row.source_id,
                source_slug: row.source_slug,
                repo_id: row.repo_id,
                tools: row.tools,
                tool_keys: row.tool_keys,
                document_sha256: row.document_sha256,
                results_count: row.results_count,
                created_count: row.created_count,
                resolved_count: row.resolved_count,
                reopened_count: row.reopened_count,
                imported_at: row.imported_at,
                imported_by: row.imported_by,
                api_key_id: row.api_key_id.trim().to_owned(),
            })
        })
        .collect())
}

/// `(limit, offset)` of a window, or of the latest fifty.
fn page(window: Option<ListWindow>) -> (i64, i64) {
    window.map_or((i64::from(vectispire_domain::imports::HISTORY), 0), |w| {
        (i64::from(w.limit()), i64::from(w.offset()))
    })
}

// ---------------------------------------------------------------------------------------- coverage

/// Records a coverage report's figures and its packages, in one transaction.
pub async fn record_coverage(
    db: &Database,
    provenance: &Provenance<'_>,
    report: &CoverageReport,
    stated: &Stated,
) -> Result<CoverageImportView> {
    let view = CoverageImportView {
        id: 0,
        source_id: provenance.source.id,
        source_slug: provenance.source.slug.clone(),
        repo_id: provenance.repository.0,
        format: report.format.wire_name().to_owned(),
        tool_version: report.tool_version.clone(),
        lines_covered: report.lines.covered,
        lines_total: report.lines.total,
        branches_covered: report.branches.map(|b| b.covered),
        branches_total: report.branches.map(|b| b.total),
        commit: stated.commit.clone(),
        branch: stated.branch.clone(),
        document_sha256: provenance.document_sha256.to_owned(),
        imported_at: provenance.imported_at,
        imported_by: provenance.imported_by.to_owned(),
        api_key_id: provenance.api_key_id.to_owned(),
        packages_state: Some(report.packages.state().wire_name().to_owned()),
    };
    let id = on!(db, |pool, _engine| {
        let mut transaction = pool.begin().await?;
        let id = insert_coverage(&mut transaction, &view).await?;
        insert_packages(&mut transaction, id, report).await?;
        // An accepted report is new evidence about the repository: what reacts to it is queued with it
        // (Java's `ReportedRepositories.announce`).
        reactions::queue_in(
            &mut transaction,
            Evidence::Reported {
                repository: provenance.repository,
            },
            provenance.imported_at,
        )
        .await?;
        transaction.commit().await?;
        Ok::<_, StorageError>(id)
    })?;
    Ok(CoverageImportView { id, ..view })
}

const INSERT_COVERAGE: &str = "insert into t_coverage_import (source_id, source_slug, repo_id, format, tool_version, lines_covered,
        lines_total, branches_covered, branches_total, commit_sha, branch_name, document_sha256, imported_at,
        imported_by, api_key_id, packages_state)
    values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";

async fn insert_coverage<'t, 'c: 't>(
    transaction: impl Into<InTransaction<'t, 'c>>,
    view: &CoverageImportView,
) -> Result<i64> {
    macro_rules! bound {
        ($query:expr) => {
            $query
                .bind(view.source_id)
                .bind(&view.source_slug)
                .bind(view.repo_id)
                .bind(&view.format)
                .bind(&view.tool_version)
                .bind(view.lines_covered)
                .bind(view.lines_total)
                .bind(view.branches_covered)
                .bind(view.branches_total)
                .bind(&view.commit)
                .bind(&view.branch)
                .bind(&view.document_sha256)
                .bind(view.imported_at.offset_date_time())
                .bind(&view.imported_by)
                .bind(&view.api_key_id)
                .bind(&view.packages_state)
        };
    }
    inserted!(transaction.into(), INSERT_COVERAGE, bound)
}

async fn insert_packages<'t, 'c: 't>(
    transaction: impl Into<InTransaction<'t, 'c>>,
    import_id: i64,
    report: &CoverageReport,
) -> Result<()> {
    let mut tx = transaction.into();
    for batch in report.packages.packages().chunks(ROWS_PER_INSERT) {
        let text = format!(
            "insert into t_coverage_package (import_id, path, lines_covered, lines_total, branches_covered,
                                             branches_total) values {}",
            tuples(6, batch.len())
        );
        within!(&mut tx, |conn, engine| {
            let sql = engine.sql(&text);
            let mut query = sqlx::query(&sql);
            for part in batch {
                query = query
                    .bind(import_id)
                    .bind(&part.path)
                    .bind(part.lines.covered)
                    .bind(part.lines.total)
                    .bind(part.branches.map(|b| b.covered))
                    .bind(part.branches.map(|b| b.total));
            }
            query.execute(&mut *conn).await?;
        });
    }
    Ok(())
}

/// A repository's coverage imports, newest first: the window asked for, or the latest fifty.
pub async fn coverage_history(
    db: &Database,
    repository: RepositoryId,
    window: Option<ListWindow>,
) -> Result<Vec<CoverageImportView>> {
    #[derive(sqlx::FromRow)]
    struct Row {
        id: i64,
        source_id: i64,
        source_slug: String,
        repo_id: i64,
        format: String,
        tool_version: Option<String>,
        lines_covered: i64,
        lines_total: i64,
        branches_covered: Option<i64>,
        branches_total: Option<i64>,
        commit_sha: Option<String>,
        branch_name: Option<String>,
        document_sha256: String,
        #[sqlx(try_from = "time::OffsetDateTime")]
        imported_at: Instant,
        imported_by: String,
        api_key_id: String,
        packages_state: Option<String>,
    }
    let (limit, offset) = page(window);
    let rows: Vec<Row> = on!(db, |pool, engine| {
        sqlx::query_as::<_, Row>(&engine.sql(
            "select id, source_id, source_slug, repo_id, format, tool_version, lines_covered, lines_total,
                    branches_covered, branches_total, commit_sha, branch_name, document_sha256, imported_at,
                    imported_by, api_key_id, packages_state
               from t_coverage_import where repo_id = ? order by imported_at desc, id desc limit ? offset ?",
        ))
        .bind(repository.0)
        .bind(limit)
        .bind(offset)
        .fetch_all(pool)
        .await?
    });
    Ok(rows
        .into_iter()
        .map(|row| CoverageImportView {
            id: row.id,
            source_id: row.source_id,
            source_slug: row.source_slug,
            repo_id: row.repo_id,
            format: row.format,
            tool_version: row.tool_version,
            lines_covered: row.lines_covered,
            lines_total: row.lines_total,
            branches_covered: row.branches_covered,
            branches_total: row.branches_total,
            commit: row.commit_sha,
            branch: row.branch_name,
            document_sha256: row.document_sha256,
            imported_at: row.imported_at,
            imported_by: row.imported_by,
            api_key_id: row.api_key_id.trim().to_owned(),
            packages_state: row.packages_state,
        })
        .collect())
}

/// An import's packages, by path — what a scoped rule reads; the tests' window on what was kept.
pub async fn coverage_packages(
    db: &Database,
    import_id: i64,
) -> Result<Vec<(String, i64, i64, Option<i64>, Option<i64>)>> {
    on!(db, |pool, engine| {
        Ok(sqlx::query_as(&engine.sql(
            "select path, lines_covered, lines_total, branches_covered, branches_total
               from t_coverage_package where import_id = ? order by path",
        ))
        .bind(import_id)
        .fetch_all(pool)
        .await?)
    })
}

// ------------------------------------------------------------------------------------ test reports

/// Records a test report's totals and its suites, in one transaction.
pub async fn record_test_report(
    db: &Database,
    provenance: &Provenance<'_>,
    report: &TestReport,
    stated: &Stated,
) -> Result<TestReportImportView> {
    let count = |n: usize| i32::try_from(n).unwrap_or(i32::MAX);
    let view = TestReportImportView {
        id: 0,
        source_id: provenance.source.id,
        source_slug: provenance.source.slug.clone(),
        repo_id: provenance.repository.0,
        format: report.format.wire_name().to_owned(),
        documents_count: report.documents,
        suites_count: count(report.suites.len()),
        tests_count: report.tests(),
        failures_count: report.failures(),
        errors_count: report.errors(),
        skipped_count: report.skipped(),
        commit: stated.commit.clone(),
        branch: stated.branch.clone(),
        document_sha256: provenance.document_sha256.to_owned(),
        imported_at: provenance.imported_at,
        imported_by: provenance.imported_by.to_owned(),
        api_key_id: provenance.api_key_id.to_owned(),
    };
    let id = on!(db, |pool, _engine| {
        let mut transaction = pool.begin().await?;
        let id = insert_test_report(&mut transaction, &view).await?;
        insert_suites(&mut transaction, id, report).await?;
        // An accepted report is new evidence about the repository: what reacts to it is queued with it
        // (Java's `ReportedRepositories.announce`).
        reactions::queue_in(
            &mut transaction,
            Evidence::Reported {
                repository: provenance.repository,
            },
            provenance.imported_at,
        )
        .await?;
        transaction.commit().await?;
        Ok::<_, StorageError>(id)
    })?;
    Ok(TestReportImportView { id, ..view })
}

const INSERT_TEST_REPORT: &str = "insert into t_test_report_import (source_id, source_slug, repo_id, format, documents_count,
        suites_count, tests_count, failures_count, errors_count, skipped_count, commit_sha, branch_name,
        document_sha256, imported_at, imported_by, api_key_id)
    values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";

async fn insert_test_report<'t, 'c: 't>(
    transaction: impl Into<InTransaction<'t, 'c>>,
    view: &TestReportImportView,
) -> Result<i64> {
    macro_rules! bound {
        ($query:expr) => {
            $query
                .bind(view.source_id)
                .bind(&view.source_slug)
                .bind(view.repo_id)
                .bind(&view.format)
                .bind(view.documents_count)
                .bind(view.suites_count)
                .bind(view.tests_count)
                .bind(view.failures_count)
                .bind(view.errors_count)
                .bind(view.skipped_count)
                .bind(&view.commit)
                .bind(&view.branch)
                .bind(&view.document_sha256)
                .bind(view.imported_at.offset_date_time())
                .bind(&view.imported_by)
                .bind(&view.api_key_id)
        };
    }
    inserted!(transaction.into(), INSERT_TEST_REPORT, bound)
}

async fn insert_suites<'t, 'c: 't>(
    transaction: impl Into<InTransaction<'t, 'c>>,
    import_id: i64,
    report: &TestReport,
) -> Result<()> {
    let mut tx = transaction.into();
    for batch in report.suites.chunks(ROWS_PER_INSERT) {
        let text = format!(
            "insert into t_test_suite_result (import_id, name, tests_count, failures_count, errors_count,
                                              skipped_count) values {}",
            tuples(6, batch.len())
        );
        within!(&mut tx, |conn, engine| {
            let sql = engine.sql(&text);
            let mut query = sqlx::query(&sql);
            for suite in batch {
                query = query
                    .bind(import_id)
                    .bind(&suite.name)
                    .bind(suite.tests)
                    .bind(suite.failures)
                    .bind(suite.errors)
                    .bind(suite.skipped);
            }
            query.execute(&mut *conn).await?;
        });
    }
    Ok(())
}

/// A repository's test-report imports, newest first: the window asked for, or the latest fifty.
pub async fn test_report_history(
    db: &Database,
    repository: RepositoryId,
    window: Option<ListWindow>,
) -> Result<Vec<TestReportImportView>> {
    #[derive(sqlx::FromRow)]
    struct Row {
        id: i64,
        source_id: i64,
        source_slug: String,
        repo_id: i64,
        format: String,
        documents_count: i32,
        suites_count: i32,
        tests_count: i32,
        failures_count: i32,
        errors_count: i32,
        skipped_count: i32,
        commit_sha: Option<String>,
        branch_name: Option<String>,
        document_sha256: String,
        #[sqlx(try_from = "time::OffsetDateTime")]
        imported_at: Instant,
        imported_by: String,
        api_key_id: String,
    }
    let (limit, offset) = page(window);
    let rows: Vec<Row> = on!(db, |pool, engine| {
        sqlx::query_as::<_, Row>(&engine.sql(
            "select id, source_id, source_slug, repo_id, format, documents_count, suites_count, tests_count,
                    failures_count, errors_count, skipped_count, commit_sha, branch_name, document_sha256,
                    imported_at, imported_by, api_key_id
               from t_test_report_import where repo_id = ? order by imported_at desc, id desc limit ? offset ?",
        ))
        .bind(repository.0)
        .bind(limit)
        .bind(offset)
        .fetch_all(pool)
        .await?
    });
    Ok(rows
        .into_iter()
        .map(|row| TestReportImportView {
            id: row.id,
            source_id: row.source_id,
            source_slug: row.source_slug,
            repo_id: row.repo_id,
            format: row.format,
            documents_count: row.documents_count,
            suites_count: row.suites_count,
            tests_count: row.tests_count,
            failures_count: row.failures_count,
            errors_count: row.errors_count,
            skipped_count: row.skipped_count,
            commit: row.commit_sha,
            branch: row.branch_name,
            document_sha256: row.document_sha256,
            imported_at: row.imported_at,
            imported_by: row.imported_by,
            api_key_id: row.api_key_id.trim().to_owned(),
        })
        .collect())
}

/// An import's suites, in the order read — the tests' window on what was kept.
pub async fn test_suites(db: &Database, import_id: i64) -> Result<Vec<String>> {
    on!(db, |pool, engine| {
        Ok(sqlx::query_scalar(
            &engine.sql("select name from t_test_suite_result where import_id = ? order by id"),
        )
        .bind(import_id)
        .fetch_all(pool)
        .await?)
    })
}

// -------------------------------------------------------------------------------------- build SBOM

/// Keeps a build's SBOM and completes the repository's newest scan with the newest SBOM, in one
/// transaction — `BuildSbomInventory.record`; then asks once more, in a transaction of its own, for a
/// scan whose result committed just after this import chose the scan before it.
pub async fn record_build_sbom(
    db: &Database,
    provenance: &Provenance<'_>,
    sbom: &BuildSbom,
    stated: &Stated,
) -> Result<BuildSbomView> {
    let mut view = BuildSbomView {
        id: 0,
        source_id: provenance.source.id,
        source_slug: provenance.source.slug.clone(),
        repo_id: provenance.repository.0,
        spec_version: sbom.spec_version.clone(),
        tool: sbom.tool.clone(),
        components_count: i32::try_from(sbom.components.len()).unwrap_or(i32::MAX),
        commit: stated.commit.clone(),
        branch: stated.branch.clone(),
        document_sha256: provenance.document_sha256.to_owned(),
        imported_at: provenance.imported_at,
        imported_by: provenance.imported_by.to_owned(),
        api_key_id: provenance.api_key_id.to_owned(),
        completed_scan_id: None,
    };
    let (id, completed) = on!(db, |pool, _engine| {
        let mut transaction = pool.begin().await?;
        let id = insert_build_sbom(&mut transaction, &view).await?;
        insert_build_components(&mut transaction, id, sbom).await?;
        let newest = inventory::complete_newest_in(&mut transaction, provenance.repository).await?;
        let completed = match newest {
            Some(scan) if completed_by(&mut transaction, scan).await? == Some(id) => Some(scan),
            _ => None,
        };
        transaction.commit().await?;
        Ok::<_, StorageError>((id, completed))
    })?;
    complete_newest(db, provenance.repository).await?;
    view.id = id;
    view.completed_scan_id = completed;
    Ok(view)
}

/// [`inventory::complete_newest_in`] in a transaction of its own.
pub async fn complete_newest(db: &Database, repository: RepositoryId) -> Result<Option<i64>> {
    on!(db, |pool, _engine| {
        let mut transaction = pool.begin().await?;
        let scan = inventory::complete_newest_in(&mut transaction, repository).await?;
        transaction.commit().await?;
        Ok(scan)
    })
}

/// The import whose components a scan's inventory holds now.
async fn completed_by<'t, 'c: 't>(
    transaction: impl Into<InTransaction<'t, 'c>>,
    scan_id: i64,
) -> Result<Option<i64>> {
    let mut tx = transaction.into();
    Ok(within!(&mut tx, |conn, engine| {
        sqlx::query_scalar::<_, Option<i64>>(&engine.sql(&format!(
            "select {} from t_component where scan_id = ? and build_sbom_id is not null",
            engine.as_bigint("max(build_sbom_id)")
        )))
        .bind(scan_id)
        .fetch_one(&mut *conn)
        .await?
    }))
}

const INSERT_BUILD_SBOM: &str = "insert into t_build_sbom (source_id, source_slug, repo_id, spec_version, tool, components_count,
        commit_sha, branch_name, document_sha256, imported_at, imported_by, api_key_id)
    values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";

async fn insert_build_sbom<'t, 'c: 't>(
    transaction: impl Into<InTransaction<'t, 'c>>,
    view: &BuildSbomView,
) -> Result<i64> {
    macro_rules! bound {
        ($query:expr) => {
            $query
                .bind(view.source_id)
                .bind(&view.source_slug)
                .bind(view.repo_id)
                .bind(&view.spec_version)
                .bind(&view.tool)
                .bind(view.components_count)
                .bind(&view.commit)
                .bind(&view.branch)
                .bind(&view.document_sha256)
                .bind(view.imported_at.offset_date_time())
                .bind(&view.imported_by)
                .bind(&view.api_key_id)
        };
    }
    inserted!(transaction.into(), INSERT_BUILD_SBOM, bound)
}

async fn insert_build_components<'t, 'c: 't>(
    transaction: impl Into<InTransaction<'t, 'c>>,
    import_id: i64,
    sbom: &BuildSbom,
) -> Result<()> {
    let mut tx = transaction.into();
    for batch in sbom.components.chunks(ROWS_PER_INSERT) {
        let text = format!(
            "insert into t_build_sbom_component (import_id, name, version, purl, type, license) values {}",
            tuples(6, batch.len())
        );
        within!(&mut tx, |conn, engine| {
            let sql = engine.sql(&text);
            let mut query = sqlx::query(&sql);
            for component in batch {
                query = query
                    .bind(import_id)
                    .bind(&component.name)
                    .bind(&component.version)
                    .bind(&component.purl)
                    .bind(&component.kind)
                    .bind(&component.license);
            }
            query.execute(&mut *conn).await?;
        });
    }
    Ok(())
}

/// A repository's build SBOMs, newest first, each with the newest scan it completed: the window asked
/// for, or the latest fifty.
pub async fn build_sbom_history(
    db: &Database,
    repository: RepositoryId,
    window: Option<ListWindow>,
) -> Result<Vec<BuildSbomView>> {
    #[derive(sqlx::FromRow)]
    struct Row {
        id: i64,
        source_id: i64,
        source_slug: String,
        repo_id: i64,
        spec_version: String,
        tool: Option<String>,
        components_count: i32,
        commit_sha: Option<String>,
        branch_name: Option<String>,
        document_sha256: String,
        #[sqlx(try_from = "time::OffsetDateTime")]
        imported_at: Instant,
        imported_by: String,
        api_key_id: String,
    }
    let (limit, offset) = page(window);
    let rows: Vec<Row> = on!(db, |pool, engine| {
        sqlx::query_as::<_, Row>(&engine.sql(
            "select id, source_id, source_slug, repo_id, spec_version, tool, components_count, commit_sha,
                    branch_name, document_sha256, imported_at, imported_by, api_key_id
               from t_build_sbom where repo_id = ? order by id desc limit ? offset ?",
        ))
        .bind(repository.0)
        .bind(limit)
        .bind(offset)
        .fetch_all(pool)
        .await?
    });
    // Never an empty `in ()`: on some engines it matches every row.
    let completed: Vec<(i64, i64)> = if rows.is_empty() {
        Vec::new()
    } else {
        let marks = vec!["?"; rows.len()].join(", ");
        on!(db, |pool, engine| {
            let text = format!(
                "select build_sbom_id, {} from t_component where build_sbom_id in ({marks}) group by build_sbom_id",
                engine.as_bigint("max(scan_id)")
            );
            let sql = engine.sql(&text);
            let mut query = sqlx::query_as::<_, (i64, i64)>(&sql);
            for row in &rows {
                query = query.bind(row.id);
            }
            query.fetch_all(pool).await?
        })
    };
    Ok(rows
        .into_iter()
        .map(|row| BuildSbomView {
            completed_scan_id: completed
                .iter()
                .find(|(import, _)| *import == row.id)
                .map(|(_, scan)| *scan),
            id: row.id,
            source_id: row.source_id,
            source_slug: row.source_slug,
            repo_id: row.repo_id,
            spec_version: row.spec_version,
            tool: row.tool,
            components_count: row.components_count,
            commit: row.commit_sha,
            branch: row.branch_name,
            document_sha256: row.document_sha256,
            imported_at: row.imported_at,
            imported_by: row.imported_by,
            api_key_id: row.api_key_id.trim().to_owned(),
        })
        .collect())
}

/// `(?, …), (?, …)` — never called with zero rows: `chunks` yields no empty batch.
fn tuples(width: usize, rows: usize) -> String {
    let tuple = format!("({})", vec!["?"; width].join(", "));
    vec![tuple; rows].join(", ")
}
