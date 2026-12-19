//! What a checklist rule is applied to (`ChecklistMeasurer.facts`): each owner's own record, asked the
//! question Java's catalogues ask — the scans (`ScanCatalog.newestExamining`, `completedWithin`,
//! `pluginRunsWithin`, `namingPluginBefore`, `languagesOf`), the backlog (`IssueCatalog.countUnsettledOf…`,
//! settled triage left out), the imports (`ReportImportCatalog`), the inventory (`ComponentCatalog`), the
//! schedules, and the forges' change-review readings (`ForgeChangeReviews.recorded`).
//!
//! **Batched**: a project's repositories reach every `in (…)` a thousand at a time, and an empty list
//! reaches none — `in ()` matches every row on some engines.

#![allow(clippy::type_complexity)]

use crate::{Database, Result, flag, on};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use vectispire_domain::checklists::measurement::{
    ChangeReviewEvidence, Component, CoverageReport, Facts, IssueCount, Look, PackageCounts,
    Packages, PluginRun, PluginState, ReviewFacts, ScanLanguages, ScopeFacts, Source, Suite,
    TestReport,
};
use vectispire_domain::checklists::rule::{Rule, ToolScope};
use vectispire_domain::imports::coverage_packages::State as PackagesState;
use vectispire_domain::integrations::Integration;
use vectispire_domain::issue::FindingType;
use vectispire_domain::issue::TriageStatus;
use vectispire_domain::rules::Language;
use vectispire_domain::scan_view::PluginOutcome;
use vectispire_domain::schedule::{DEFAULT_INTERVAL_SETTING, Schedulable, default_interval};
use vectispire_kernel::instant::{Duration, Instant};

const BATCH: usize = 1_000;
const COMPLETED: &str = "completed";

use crate::marks;

fn batches(ids: &[i64]) -> impl Iterator<Item = &[i64]> {
    ids.chunks(BATCH)
}

fn at(value: time::OffsetDateTime) -> Instant {
    Instant::from(value)
}

/// `DetectedLanguages.read`: each name trimmed and lower-cased, unknown ones dropped; `None` for no column.
fn languages(column: Option<&str>) -> Option<BTreeSet<Language>> {
    column.map(|c| {
        c.split(',')
            .map(|name| vectispire_kernel::text::java_trim(name).to_lowercase())
            .filter_map(|name| Language::from_wire(&name))
            .collect()
    })
}

// ------------------------------------------------------------------ the scans

#[derive(sqlx::FromRow)]
struct Examining {
    repo_id: i64,
    id: i64,
    created_at: time::OffsetDateTime,
    has_sbom: i64,
}

/// Each repository's newest completed scan whose step for `kind` produced, at any age.
async fn newest_examining(
    db: &Database,
    repositories: &[i64],
    kind: FindingType,
) -> Result<HashMap<i64, Examining>> {
    let mut newest = HashMap::new();
    let pattern = format!("%,{},%", kind.wire_name());
    for batch in batches(repositories) {
        let rows: Vec<Examining> = on!(db, |pool, engine| {
            let sql = format!(
                "select s.repo_id, s.id, s.created_at, {sbom} as has_sbom from t_scan s
                  where s.repo_id in ({m})
                    and s.id = (select max(l.id) from t_scan l where l.repo_id = s.repo_id and l.status = ?
                                and concat(',', l.examined_types, ',') like ?)",
                sbom = engine.flag("s.has_sbom"),
                m = marks(batch.len())
            );
            let text = engine.sql(&sql);
            let mut query = sqlx::query_as(&text);
            for id in batch {
                query = query.bind(*id);
            }
            query.bind(COMPLETED).bind(&pattern).fetch_all(pool).await?
        });
        newest.extend(rows.into_iter().map(|r| (r.repo_id, r)));
    }
    Ok(newest)
}

/// Each repository's completed scans since `since`, and how many of them recorded no examined types.
async fn completed_within(
    db: &Database,
    repositories: &[i64],
    since: Instant,
) -> Result<HashMap<i64, (i64, i64)>> {
    let mut counted = HashMap::new();
    for batch in batches(repositories) {
        let rows: Vec<(i64, i64, i64)> = on!(db, |pool, engine| {
            let sql = format!(
                "select repo_id, {n}, {u} from t_scan where repo_id in ({m}) and status = ? and created_at >= ?
                  group by repo_id",
                n = engine.as_bigint("count(id)"),
                u = engine.as_bigint("coalesce(sum(case when examined_types is null then 1 else 0 end), 0)"),
                m = marks(batch.len())
            );
            let text = engine.sql(&sql);
            let mut query = sqlx::query_as(&text);
            for id in batch {
                query = query.bind(*id);
            }
            query
                .bind(COMPLETED)
                .bind(since.offset_date_time())
                .fetch_all(pool)
                .await?
        });
        counted.extend(rows.into_iter().map(|(r, n, u)| (r, (n, u))));
    }
    Ok(counted)
}

/// The scans naming a plugin in their steps: within the age (`within = true`, newest first per
/// repository) or before it.
async fn naming_plugin(
    db: &Database,
    repositories: &[i64],
    plugin: &str,
    since: Instant,
    within: bool,
) -> Result<Vec<(i64, i64, time::OffsetDateTime, Option<String>)>> {
    let escaped = plugin
        .replace('!', "!!")
        .replace('%', "!%")
        .replace('_', "!_");
    let pattern = format!("%\"pluginId\":\"{escaped}\"%");
    let mut out = Vec::new();
    for batch in batches(repositories) {
        let rows: Vec<(i64, i64, time::OffsetDateTime, Option<String>)> = on!(
            db,
            |pool, engine| {
                let sql = format!(
                "select repo_id, id, created_at, plugin_steps from t_scan
                  where repo_id in ({m}) and status = ? and created_at {op} ? and plugin_steps like ? escape '!'
                  order by repo_id asc, id desc",
                m = marks(batch.len()),
                op = if within { ">=" } else { "<" }
            );
                let text = engine.sql(&sql);
                let mut query = sqlx::query_as(&text);
                for id in batch {
                    query = query.bind(*id);
                }
                query
                    .bind(COMPLETED)
                    .bind(since.offset_date_time())
                    .bind(&pattern)
                    .fetch_all(pool)
                    .await?
            }
        );
        out.extend(rows);
    }
    Ok(out)
}

async fn languages_of(db: &Database, scans: &[i64]) -> Result<BTreeMap<i64, ScanLanguages>> {
    let mut out = BTreeMap::new();
    for batch in batches(scans) {
        let rows: Vec<(i64, Option<String>, Option<String>)> = on!(db, |pool, engine| {
            let sql = format!(
                "select id, detected_languages, sast_languages from t_scan where id in ({})",
                marks(batch.len())
            );
            let text = engine.sql(&sql);
            let mut query = sqlx::query_as(&text);
            for id in batch {
                query = query.bind(*id);
            }
            query.fetch_all(pool).await?
        });
        for (id, detected, sast) in rows {
            out.insert(
                id,
                ScanLanguages {
                    detected: languages(detected.as_deref()),
                    sast_rules: languages(sast.as_deref()),
                },
            );
        }
    }
    Ok(out)
}

// ------------------------------------------------------------------ the backlog

/// Open and resolved issues by repository, severity and state, settled triage left out — of one type or
/// one tool.
async fn unsettled(
    db: &Database,
    repositories: &[i64],
    column: &str,
    value: &str,
) -> Result<BTreeMap<i64, Vec<IssueCount>>> {
    counted(db, repositories, &format!("{column} = ?"), &[value]).await
}

/// `!`, `%` and `_` of a text escaped for a `like … escape '!'`.
fn like_escaped(text: &str) -> String {
    text.replace('!', "!!")
        .replace('%', "!%")
        .replace('_', "!_")
}

/// The same for one imported tool whichever source deposited it: every issue whose tool key is
/// `import:<a slug>/<tool>`.
///
/// A slug holds no `/` but a tool's name may, so `like 'import:%/<tool>'` alone would also count the
/// tool `x/<tool>` of some source — another tool's findings in this line's figures. The second
/// pattern takes those out: a key with one more segment before the tool is not this tool.
async fn unsettled_from_any_source(
    db: &Database,
    repositories: &[i64],
    tool: &str,
) -> Result<BTreeMap<i64, Vec<IssueCount>>> {
    let tool = like_escaped(tool);
    counted(
        db,
        repositories,
        "tool like ? escape '!' and tool not like ? escape '!'",
        &[&format!("import:%/{tool}"), &format!("import:%/%/{tool}")],
    )
    .await
}

/// Open and resolved issues by repository, severity and state, settled triage left out, of the issues
/// `condition` keeps — a fragment of this module's own, its values bound.
async fn counted(
    db: &Database,
    repositories: &[i64],
    condition: &str,
    values: &[&str],
) -> Result<BTreeMap<i64, Vec<IssueCount>>> {
    let settled: Vec<&str> = TriageStatus::ALL
        .iter()
        .filter(|s| s.is_settled())
        .map(|s| s.wire_name())
        .collect();
    let mut counts: BTreeMap<i64, Vec<IssueCount>> = BTreeMap::new();
    for batch in batches(repositories) {
        let rows: Vec<(i64, String, String, i64)> = on!(db, |pool, engine| {
            let sql = format!(
                "select repo_id, severity, state, {n} from t_issue
                  where repo_id in ({m}) and {condition} and triage_status not in ({s})
                  group by repo_id, severity, state",
                n = engine.as_bigint("count(id)"),
                m = marks(batch.len()),
                s = marks(settled.len())
            );
            let text = engine.sql(&sql);
            let mut query = sqlx::query_as(&text);
            for id in batch {
                query = query.bind(*id);
            }
            for value in values {
                query = query.bind(*value);
            }
            for s in &settled {
                query = query.bind(*s);
            }
            query.fetch_all(pool).await?
        });
        for (repository, severity, state, count) in rows {
            counts.entry(repository).or_default().push(IssueCount {
                severity,
                state,
                count,
            });
        }
    }
    Ok(counts)
}

// ------------------------------------------------------------------ the imports

/// Which imports a scope reads.
#[derive(Clone, Copy)]
enum Deposited<'a> {
    /// One declared source's, under the scope's whole key.
    By { key: &'a str, source: &'a str },
    /// Any declared source's, of this tool.
    ByAnySource { tool: &'a str },
}

async fn sarif(
    db: &Database,
    repositories: &[i64],
    deposited: Deposited<'_>,
    since: Instant,
) -> Result<BTreeMap<i64, ScopeFacts>> {
    // An import is one source's, and its row names it: the key looked for under any source is built
    // from the row's own slug, so the star matches exactly `import:<that source>/<tool>` and never a
    // longer tool name that ends the same way.
    let (producing, pattern, of_source) = match deposited {
        Deposited::By { key, source } => (
            "concat(',', o.tool_keys, ',') like ? escape '!'",
            format!("%,{},%", like_escaped(key)),
            Some(source),
        ),
        Deposited::ByAnySource { tool } => (
            "concat(',', o.tool_keys, ',') like concat('%,import:', o.source_slug, '/', ?, ',%') escape '!'",
            like_escaped(tool),
            None,
        ),
    };
    let mut newest: HashMap<i64, Look> = HashMap::new();
    let mut unrecorded: BTreeSet<i64> = BTreeSet::new();
    for batch in batches(repositories) {
        let rows: Vec<(i64, i64, time::OffsetDateTime, Option<String>)> = on!(
            db,
            |pool, engine| {
                let sql = format!(
                "select i.repo_id, i.id, i.imported_at, i.document_sha256 from t_sarif_import i
                  where i.repo_id in ({m}) and i.id = (select max(o.id) from t_sarif_import o where o.repo_id = i.repo_id
                    and {producing})",
                m = marks(batch.len())
            );
                let text = engine.sql(&sql);
                let mut query = sqlx::query_as(&text);
                for id in batch {
                    query = query.bind(*id);
                }
                query.bind(&pattern).fetch_all(pool).await?
            }
        );
        for (repository, id, imported_at, digest) in rows {
            newest.insert(
                repository,
                Look {
                    source: Source::SarifImport,
                    id,
                    at: at(imported_at),
                    digest,
                },
            );
        }
        let rows: Vec<i64> = on!(db, |pool, engine| {
            let sql = format!(
                "select distinct repo_id from t_sarif_import where repo_id in ({m}){named}
                  and imported_at >= ? and tool_keys is null",
                m = marks(batch.len()),
                named = if of_source.is_some() {
                    " and source_slug = ?"
                } else {
                    ""
                }
            );
            let text = engine.sql(&sql);
            let mut query = sqlx::query_scalar(&text);
            for id in batch {
                query = query.bind(*id);
            }
            if let Some(source) = of_source {
                query = query.bind(source);
            }
            query.bind(since.offset_date_time()).fetch_all(pool).await?
        });
        unrecorded.extend(rows);
    }
    Ok(repositories
        .iter()
        .map(|r| {
            (
                *r,
                ScopeFacts::Imported {
                    newest_producing: newest.get(r).cloned(),
                    unrecorded_within_age: unrecorded.contains(r),
                },
            )
        })
        .collect())
}

#[derive(sqlx::FromRow)]
struct CoverageRow {
    id: i64,
    repo_id: i64,
    imported_at: time::OffsetDateTime,
    document_sha256: Option<String>,
    lines_covered: i64,
    lines_total: i64,
    branches_covered: Option<i64>,
    branches_total: Option<i64>,
    packages_state: Option<String>,
}

async fn coverage(
    db: &Database,
    repositories: &[i64],
    scoped: bool,
) -> Result<BTreeMap<i64, CoverageReport>> {
    let mut reports = BTreeMap::new();
    for batch in batches(repositories) {
        let rows: Vec<CoverageRow> = on!(db, |pool, engine| {
            let sql = format!(
                "select c.id, c.repo_id, c.imported_at, c.document_sha256, {lc} as lines_covered, {lt} as lines_total,
                        {bc} as branches_covered, {bt} as branches_total, c.packages_state
                   from t_coverage_import c
                  where c.repo_id in ({m}) and c.id = (select max(o.id) from t_coverage_import o where o.repo_id = c.repo_id)",
                lc = engine.as_bigint("c.lines_covered"),
                lt = engine.as_bigint("c.lines_total"),
                bc = engine.as_bigint("c.branches_covered"),
                bt = engine.as_bigint("c.branches_total"),
                m = marks(batch.len())
            );
            let text = engine.sql(&sql);
            let mut query = sqlx::query_as(&text);
            for id in batch {
                query = query.bind(*id);
            }
            query.fetch_all(pool).await?
        });
        for row in rows {
            let packages = if !scoped {
                Packages::NotRead
            } else {
                match row.packages_state.as_deref() {
                    None => Packages::Unrecorded,
                    Some(stored) => match PackagesState::from_wire(stored) {
                        None => Packages::NotKept {
                            why: format!(
                                "the import's packages are in a state this version does not know ({stored})"
                            ),
                        },
                        Some(PackagesState::Kept) => Packages::Kept {
                            packages: coverage_packages(db, row.id).await?,
                        },
                        Some(other) => Packages::NotKept { why: other.why() },
                    },
                }
            };
            reports.insert(
                row.repo_id,
                CoverageReport {
                    look: Look {
                        source: Source::CoverageImport,
                        id: row.id,
                        at: at(row.imported_at),
                        digest: row.document_sha256,
                    },
                    lines_covered: row.lines_covered,
                    lines_total: row.lines_total,
                    branches_covered: row.branches_covered,
                    branches_total: row.branches_total,
                    packages,
                },
            );
        }
    }
    Ok(reports)
}

async fn coverage_packages(db: &Database, import: i64) -> Result<Vec<PackageCounts>> {
    let rows: Vec<(String, i64, i64, Option<i64>, Option<i64>)> = on!(db, |pool, engine| {
        let sql = format!(
            "select path, {lc}, {lt}, {bc}, {bt} from t_coverage_package where import_id = ? order by path",
            lc = engine.as_bigint("lines_covered"),
            lt = engine.as_bigint("lines_total"),
            bc = engine.as_bigint("branches_covered"),
            bt = engine.as_bigint("branches_total"),
        );
        sqlx::query_as(&engine.sql(&sql))
            .bind(import)
            .fetch_all(pool)
            .await?
    });
    Ok(rows
        .into_iter()
        .map(
            |(path, lines_covered, lines_total, branches_covered, branches_total)| PackageCounts {
                path,
                lines_covered,
                lines_total,
                branches_covered,
                branches_total,
            },
        )
        .collect())
}

async fn test_reports(db: &Database, repositories: &[i64]) -> Result<BTreeMap<i64, TestReport>> {
    let mut reports = BTreeMap::new();
    for batch in batches(repositories) {
        let rows: Vec<(i64, i64, time::OffsetDateTime, Option<String>)> = on!(
            db,
            |pool, engine| {
                let sql = format!(
                "select t.id, t.repo_id, t.imported_at, t.document_sha256 from t_test_report_import t
                  where t.repo_id in ({m}) and t.id = (select max(o.id) from t_test_report_import o where o.repo_id = t.repo_id)",
                m = marks(batch.len())
            );
                let text = engine.sql(&sql);
                let mut query = sqlx::query_as(&text);
                for id in batch {
                    query = query.bind(*id);
                }
                query.fetch_all(pool).await?
            }
        );
        for (id, repository, imported_at, digest) in rows {
            let suites: Vec<(String, i64, i64, i64, i64)> = on!(db, |pool, engine| {
                let sql = format!(
                    "select name, {t}, {f}, {e}, {s} from t_test_suite_result where import_id = ? order by id",
                    t = engine.as_bigint("tests_count"),
                    f = engine.as_bigint("failures_count"),
                    e = engine.as_bigint("errors_count"),
                    s = engine.as_bigint("skipped_count"),
                );
                sqlx::query_as(&engine.sql(&sql))
                    .bind(id)
                    .fetch_all(pool)
                    .await?
            });
            reports.insert(
                repository,
                TestReport {
                    look: Look {
                        source: Source::TestReportImport,
                        id,
                        at: at(imported_at),
                        digest,
                    },
                    suites: suites
                        .into_iter()
                        .map(|(name, tests, failures, errors, skipped)| Suite {
                            name,
                            tests,
                            failures,
                            errors,
                            skipped,
                        })
                        .collect(),
                },
            );
        }
    }
    Ok(reports)
}

async fn components_of(db: &Database, scans: &[i64]) -> Result<HashMap<i64, Vec<Component>>> {
    let mut by_scan: HashMap<i64, Vec<Component>> = HashMap::new();
    for batch in batches(scans) {
        let rows: Vec<(i64, Option<String>, Option<String>, Option<String>)> = on!(
            db,
            |pool, engine| {
                let sql = format!(
                    "select scan_id, name, version, purl from t_component where scan_id in ({}) order by id",
                    marks(batch.len())
                );
                let text = engine.sql(&sql);
                let mut query = sqlx::query_as(&text);
                for id in batch {
                    query = query.bind(*id);
                }
                query.fetch_all(pool).await?
            }
        );
        for (scan, name, version, purl) in rows {
            by_scan.entry(scan).or_default().push(Component {
                name,
                version,
                purl,
            });
        }
    }
    Ok(by_scan)
}

// ------------------------------------------------------------------ schedules and forges

async fn scheduled(
    db: &Database,
    repositories: &[i64],
    max_age: Duration,
    now: Instant,
) -> Result<BTreeMap<i64, bool>> {
    let interval = default_interval(
        crate::settings::get(db, DEFAULT_INTERVAL_SETTING)
            .await?
            .as_deref(),
    );
    let mut out = BTreeMap::new();
    for batch in batches(repositories) {
        let rows: Vec<(i64, i64, Option<String>, Option<i32>)> = on!(db, |pool, engine| {
            let sql = format!(
                "select id, {}, scan_cron, scan_interval_minutes from t_repository where id in ({})",
                engine.flag("scan_manual_only"),
                marks(batch.len())
            );
            let text = engine.sql(&sql);
            let mut query = sqlx::query_as(&text);
            for id in batch {
                query = query.bind(*id);
            }
            query.fetch_all(pool).await?
        });
        for (id, manual, cron, minutes) in rows {
            let schedule = Schedulable {
                manual_only: flag(manual),
                cron: cron.as_deref(),
                interval_minutes: minutes,
            };
            out.insert(id, schedule.runs_at_least_every(interval, max_age, now));
        }
    }
    Ok(out)
}

async fn reviews(
    db: &Database,
    repositories: &[i64],
    branch: Option<&str>,
) -> Result<BTreeMap<i64, ReviewFacts>> {
    let mut suspended: HashMap<String, &'static str> = HashMap::new();
    for (kind, integration) in [
        ("github", Integration::ForgeGithub),
        ("gitlab", Integration::ForgeGitlab),
    ] {
        if !crate::integrations::is_enabled(db, integration).await? {
            let connections: Vec<(String, String)> = on!(db, |pool, engine| {
                sqlx::query_as(&engine.sql("select id, kind from t_forge_connection"))
                    .fetch_all(pool)
                    .await?
            });
            for (id, connection_kind) in connections {
                if connection_kind.trim().eq_ignore_ascii_case(kind) {
                    suspended.insert(id.trim().to_owned(), integration.wire_name());
                }
            }
        }
    }
    let mut recorded = BTreeMap::new();
    for batch in batches(repositories) {
        #[allow(clippy::type_complexity)]
        let rows: Vec<(
            i64,
            i64,
            String,
            Option<String>,
            Option<time::OffsetDateTime>,
            Option<String>,
            Option<String>,
            Option<String>,
        )> = on!(db, |pool, engine| {
            let sql = format!(
                    "select id, repository_id, state, connection_id, read_at, reason, evidence, evidence_sha256
                       from t_forge_review_reading where wanted_branch = ? and repository_id in ({})",
                    marks(batch.len())
                );
            let text = engine.sql(&sql);
            let mut query = sqlx::query_as(&text).bind(branch.unwrap_or(""));
            for id in batch {
                query = query.bind(*id);
            }
            query.fetch_all(pool).await?
        });
        for (id, repository, state, connection, read_at, reason, evidence, digest) in rows {
            let look = read_at.map(|t| Look {
                source: Source::ForgeReview,
                id,
                at: at(t),
                digest: digest.clone(),
            });
            if let Some(key) = connection.as_deref().and_then(|c| suspended.get(c.trim())) {
                recorded.insert(
                    repository,
                    ReviewFacts::Suspended {
                        look,
                        why: format!(
                            "the {key} integration is disabled: the forge connection is suspended and its change reviews are not read; a platform governor re-enables it with PUT /api/v1/integrations/{key}/enabled"
                        ),
                    },
                );
                continue;
            }
            let Some(look) = look else { continue };
            let why = reason.unwrap_or_default();
            let facts = match state.to_lowercase().as_str() {
                "read" => match evidence.as_deref().and_then(ChangeReviewEvidence::read) {
                    Some(evidence) => ReviewFacts::Read { look, evidence },
                    None => continue,
                },
                "unreadable" => ReviewFacts::Unreadable { look, why },
                "unlinked" => ReviewFacts::Unlinked { look, why },
                _ => continue,
            };
            recorded.insert(repository, facts);
        }
    }
    Ok(recorded)
}

// ------------------------------------------------------------------ the facts of one rule

async fn scanned(
    db: &Database,
    repositories: &[i64],
    kind: FindingType,
    since: Instant,
) -> Result<(BTreeMap<i64, ScopeFacts>, HashMap<i64, Examining>)> {
    let newest = newest_examining(db, repositories, kind).await?;
    let within = completed_within(db, repositories, since).await?;
    let facts = repositories
        .iter()
        .map(|r| {
            let (completed, unrecorded) = within.get(r).copied().unwrap_or((0, 0));
            let row = newest.get(r);
            (
                *r,
                ScopeFacts::Scanned {
                    newest_producing: row.map(|s| Look {
                        source: Source::Scan,
                        id: s.id,
                        at: at(s.created_at),
                        digest: None,
                    }),
                    sbom_stored: row.is_some_and(|s| flag(s.has_sbom)),
                    recorded_within_age: completed - unrecorded,
                    unrecorded_within_age: unrecorded,
                },
            )
        })
        .collect();
    Ok((facts, newest))
}

/// A plugin's stored state, decision 0017's three and a refusal by its reason; anything else — a state or
/// a reason this version does not know — did not produce, read as absent.
fn state(outcome: &PluginOutcome) -> PluginState {
    match outcome.state.as_deref() {
        Some("produced") => PluginState::Produced,
        Some("not_applicable") => PluginState::NotApplicable,
        Some("refused") => match outcome.refusal.as_deref() {
            Some("unsigned") => PluginState::RefusedUnsigned,
            Some("signature_unverified") => PluginState::RefusedSignatureUnverified,
            Some("registry_authentication_required") => {
                PluginState::RefusedRegistryAuthenticationRequired
            }
            _ => PluginState::Absent,
        },
        _ => PluginState::Absent,
    }
}

async fn plugin(
    db: &Database,
    repositories: &[i64],
    plugin_id: &str,
    since: Instant,
    scans: &mut BTreeSet<i64>,
) -> Result<BTreeMap<i64, ScopeFacts>> {
    let runs = naming_plugin(db, repositories, plugin_id, since, true).await?;
    let within = completed_within(db, repositories, since).await?;
    let before: BTreeSet<i64> = naming_plugin(db, repositories, plugin_id, since, false)
        .await?
        .into_iter()
        .map(|(r, ..)| r)
        .collect();
    let mut declared: HashMap<String, Option<BTreeSet<Language>>> = HashMap::new();
    let mut by_repository: BTreeMap<i64, Vec<PluginRun>> = BTreeMap::new();
    for (repository, scan, created_at, steps) in runs {
        let Some(outcome) = PluginOutcome::read(steps.as_deref())
            .into_iter()
            .find(|o| o.plugin_id.as_deref() == Some(plugin_id))
        else {
            continue;
        };
        let reads = match outcome.manifest_digest.clone() {
            None => None,
            Some(digest) => {
                if !declared.contains_key(&digest) {
                    let languages = crate::plugins::manifest(db, plugin_id, &digest)
                        .await?
                        .and_then(|m| {
                            vectispire_domain::checklists::measurement::manifest_languages(&m)
                        });
                    declared.insert(digest.clone(), languages);
                }
                declared.get(&digest).cloned().flatten()
            }
        };
        scans.insert(scan);
        by_repository
            .entry(repository)
            .or_default()
            .push(PluginRun {
                scan: Look {
                    source: Source::Scan,
                    id: scan,
                    at: at(created_at),
                    digest: None,
                },
                state: state(&outcome),
                reads,
            });
    }
    Ok(repositories
        .iter()
        .map(|r| {
            (
                *r,
                ScopeFacts::PluginRuns {
                    within_age: by_repository.remove(r).unwrap_or_default(),
                    scans_within_age: within.get(r).map_or(0, |(n, _)| *n),
                    named_before: before.contains(r),
                },
            )
        })
        .collect())
}

async fn listed(
    db: &Database,
    newest: &HashMap<i64, Examining>,
) -> Result<BTreeMap<i64, Vec<Component>>> {
    let scans: Vec<i64> = newest.values().map(|s| s.id).collect();
    let mut by_scan = components_of(db, &scans).await?;
    Ok(newest
        .iter()
        .map(|(repository, scan)| (*repository, by_scan.remove(&scan.id).unwrap_or_default()))
        .collect())
}

/// Everything `rule` is applied to, over these repositories, at `now`.
pub async fn gather(
    db: &Database,
    rule: &Rule,
    repository_ids: &[i64],
    now: Instant,
) -> Result<Facts> {
    let mut repositories = repository_ids.to_vec();
    repositories.sort_unstable();
    repositories.dedup();
    let mut facts = Facts {
        repository_ids: repositories.clone(),
        ..Facts::default()
    };
    if repositories.is_empty() {
        return Ok(facts);
    }
    let since = now - Duration::days(rule.max_age_days());
    let vulnerability = ToolScope::BuiltIn(FindingType::Vulnerability).key();
    let mut language_scans = BTreeSet::new();
    match rule {
        Rule::DependencyAnalysis {
            require_schedule,
            max_age_days,
            ..
        } => {
            let (scoped, _) = scanned(db, &repositories, FindingType::Vulnerability, since).await?;
            facts.scopes.insert(vulnerability.clone(), scoped);
            facts.counts.insert(
                vulnerability,
                unsettled(
                    db,
                    &repositories,
                    "type",
                    FindingType::Vulnerability.wire_name(),
                )
                .await?,
            );
            if *require_schedule {
                facts.scheduled =
                    scheduled(db, &repositories, Duration::days(*max_age_days), now).await?;
            }
        }
        Rule::FindingsThreshold { scopes, .. } => {
            for scope in scopes {
                let key = scope.key();
                match scope {
                    ToolScope::BuiltIn(kind) => {
                        let (scoped, newest) = scanned(db, &repositories, *kind, since).await?;
                        if matches!(kind, FindingType::Sast | FindingType::Quality) {
                            language_scans.extend(newest.values().map(|s| s.id));
                        }
                        facts.scopes.insert(key.clone(), scoped);
                        facts.counts.insert(
                            key,
                            unsettled(db, &repositories, "type", kind.wire_name()).await?,
                        );
                    }
                    ToolScope::Plugin(id) => {
                        let scoped =
                            plugin(db, &repositories, id, since, &mut language_scans).await?;
                        facts.scopes.insert(key.clone(), scoped);
                        facts.counts.insert(
                            key.clone(),
                            unsettled(db, &repositories, "tool", &key).await?,
                        );
                    }
                    ToolScope::Imported { source, .. } => {
                        let deposited = Deposited::By { key: &key, source };
                        let scoped = sarif(db, &repositories, deposited, since).await?;
                        facts.scopes.insert(key.clone(), scoped);
                        facts.counts.insert(
                            key.clone(),
                            unsettled(db, &repositories, "tool", &key).await?,
                        );
                    }
                    ToolScope::ImportedFromAnySource { tool } => {
                        let deposited = Deposited::ByAnySource { tool };
                        let scoped = sarif(db, &repositories, deposited, since).await?;
                        facts.scopes.insert(key.clone(), scoped);
                        facts.counts.insert(
                            key,
                            unsettled_from_any_source(db, &repositories, tool).await?,
                        );
                    }
                }
            }
        }
        Rule::CoverageThreshold { scope, .. } => {
            facts.coverage = coverage(db, &repositories, scope.is_some()).await?;
        }
        Rule::TestSuitePassed { .. } => facts.tests = test_reports(db, &repositories).await?,
        Rule::ComponentVersions { .. } | Rule::ComponentPresent { .. } => {
            let (scoped, newest) =
                scanned(db, &repositories, FindingType::Vulnerability, since).await?;
            facts.scopes.insert(vulnerability, scoped);
            facts.components = listed(db, &newest).await?;
        }
        Rule::ChangeReview { branch, .. } => {
            facts.reviews = reviews(db, &repositories, branch.as_deref()).await?
        }
    }
    if !language_scans.is_empty() {
        let scans: Vec<i64> = language_scans.into_iter().collect();
        facts.languages = languages_of(db, &scans).await?;
    }
    Ok(facts)
}
