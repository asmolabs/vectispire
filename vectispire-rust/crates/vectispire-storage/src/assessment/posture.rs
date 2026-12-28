//! What the posture views read — Java's `IssueAggregateQueries` (the grading counts, the severity and
//! type tallies, the package weights, the resolutions), `ScanCatalog.targetsWithStatus`, `SlaService`'s
//! overdue count, the quality rankings and the licence tallies.
//!
//! **Every read is narrowed to the caller's visibility in the statement** (`narrowing::targets_in`, the
//! targets written as integer literals), never filtered after the estate was read — except the completed
//! scans' targets, a distinct pair per target, which the caller's visibility filters before anything is
//! computed from them. An empty visibility reads nothing (`1 = 0`), never everything.

use crate::SqlText;
use crate::narrowing::targets_in;
use crate::text;
use crate::{Database, Result, flag, on};
use std::collections::{BTreeMap, BTreeSet};
use vectispire_domain::issue::{Severity, TriageStatus};
use vectispire_domain::posture::Violations;
use vectispire_domain::posture::analytics::{IssueObservation, TargetResolutions};
use vectispire_domain::posture::quality::{Bucket, QualityOverview, TOP};
use vectispire_domain::posture::remediation::{
    Open, OpenFamily, PackageDetail, PackageWeight, Resolved, SeverityTypeCount,
};
use vectispire_domain::posture::trends::Lifespan;
use vectispire_domain::scorecard::{GradingRow, TargetRow};
use vectispire_domain::sla::RemediationSla;
use vectispire_domain::target::ScanTarget;
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;

/// `and <the visibility>` over the issues' two columns, or nothing for an unrestricted reader.
fn narrowed(visible: &Visibility) -> SqlText {
    visible.as_filter().map_or_else(SqlText::new, |targets| {
        text!(
            " and {}",
            targets_in("i.repo_id", "i.container_id", targets)
        )
    })
}

/// The settled triage statuses, bound into `not (i.triage_status in (…))` as Java writes it — a status no
/// version knows still counts, and a row with no status at all is left out on both engines.
fn settled() -> Vec<&'static str> {
    TriageStatus::ALL
        .iter()
        .filter(|s| s.is_settled())
        .map(|s| s.wire_name())
        .collect()
}

fn unsettled_clause() -> SqlText {
    text!(
        " and not (i.triage_status in ({}))",
        crate::marks(settled().len())
    )
}

/// A target's two columns, its resolved count, how many were measured, and their summed seconds.
type ResolutionRow = (Option<i64>, Option<i64>, i64, i64, i64);
/// A ranked package's identifier, its target's two columns and its fixes.
type DetailRow = (String, String, Option<i64>, Option<i64>, Option<String>);

fn count(n: i64) -> u64 {
    u64::try_from(n).unwrap_or_default()
}

// ----------------------------------------------------------------------------------- the grading

#[derive(sqlx::FromRow)]
struct GradingRead {
    repo_id: Option<i64>,
    container_id: Option<i64>,
    severity: Option<String>,
    kev: i64,
    state: Option<String>,
    n: i64,
}

/// `countForGradingByTarget(openWithin(visible))`: every issue the caller sees whose triage is not
/// settled, grouped by its two target columns, severity, KEV and state — no clause on the state: the open
/// test is the grader's, as Java always wrote it.
pub async fn grading_rows(db: &Database, visible: &Visibility) -> Result<Vec<TargetRow>> {
    if visible.is_empty() {
        return Ok(Vec::new());
    }
    let settled = settled();
    let rows: Vec<GradingRead> = on!(db, |pool, engine| {
        let text = text!(
            "select i.repo_id, i.container_id, i.severity, {kev} as kev, i.state, {n} as n from t_issue i
              where 1 = 1{unsettled}{narrowed}
              group by i.repo_id, i.container_id, i.severity, i.is_kev, i.state", kev = engine.flag("i.is_kev"), n = engine.as_bigint("count(i.id)"), unsettled = unsettled_clause(), narrowed = narrowed(visible));
        let sql = engine.sql(&text);
        let mut query = sqlx::query_as::<_, GradingRead>(&sql);
        for status in &settled {
            query = query.bind(*status);
        }
        query.fetch_all(pool).await?
    });
    Ok(rows
        .into_iter()
        .map(|r| TargetRow {
            target: ScanTarget::of_columns(r.repo_id, r.container_id),
            row: GradingRow {
                severity: r.severity.map(Lenient::read),
                kev: flag(r.kev),
                state: r.state.map(Lenient::read),
                count: count(r.n),
            },
        })
        .collect())
}

/// `ScanCatalog.targetsWithStatus("completed")` narrowed to `visible`: the targets holding a completed
/// scan, each under the target its scan is attributed to — the repository, else the image. The status is
/// compared exactly, as Java's query compares it.
pub async fn completed_targets(
    db: &Database,
    visible: &Visibility,
) -> Result<BTreeSet<ScanTarget>> {
    let rows: Vec<(Option<i64>, Option<i64>)> = on!(db, |pool, engine| {
        sqlx::query_as(
            &engine.sql("select distinct repo_id, container_id from t_scan where status = ?"),
        )
        .bind("completed")
        .fetch_all(pool)
        .await?
    });
    Ok(rows
        .into_iter()
        .filter_map(|(repository, container)| ScanTarget::of_columns(repository, container))
        .filter(|target| visible.permits(*target))
        .collect())
}

/// `hasScanWithStatus(target, "completed")`: a scan naming the target — by its own column — whose status
/// is `completed`, ignoring case. A target's own card reads this; the ranking reads [`completed_targets`].
pub async fn has_completed_scan(db: &Database, target: ScanTarget) -> Result<bool> {
    let column = match target {
        ScanTarget::Repository(_) => "repo_id",
        ScanTarget::Container(_) => "container_id",
    };
    on!(db, |pool, engine| {
        let found: Option<i64> = sqlx::query_scalar(&engine.sql(&text!(
            "select {} from t_scan where {column} = ? and upper(status) = upper(?) limit 1",
            engine.as_bigint("1"),
            column
        )))
        .bind(target.id())
        .bind("completed")
        .fetch_optional(pool)
        .await?;
        Ok(found.is_some())
    })
}

/// `SlaService.countOverdue(visible)`: open, unsettled issues past their severity's window. No window at
/// all asks nothing: an empty `or` has two readings, "none late" and "all late".
pub async fn overdue(
    db: &Database,
    visible: &Visibility,
    sla: &RemediationSla,
    now: Instant,
) -> Result<i64> {
    let thresholds = sla.overdue_thresholds(now);
    if thresholds.is_empty() || visible.is_empty() {
        return Ok(0);
    }
    let settled = settled();
    on!(db, |pool, engine| {
        let late = SqlText::joined(
            std::iter::repeat_n("(i.severity = ? and i.first_seen_at < ?)", thresholds.len()),
            " or ",
        );
        let text = text!(
            "select {n} from t_issue i where i.state = 'open'{unsettled} and ({late}){narrowed}",
            n = engine.as_bigint("count(i.id)"),
            unsettled = unsettled_clause(),
            narrowed = narrowed(visible),
            late
        );
        let sql = engine.sql(&text);
        let mut query = sqlx::query_scalar::<_, i64>(&sql);
        for status in &settled {
            query = query.bind(*status);
        }
        for (severity, before) in &thresholds {
            query = query
                .bind(severity.wire_name())
                .bind(before.offset_date_time());
        }
        Ok(query.fetch_one(pool).await?)
    })
}

/// The disallowed licence entries of the inventory `visible` sees, per target and in all — the scans
/// attached to no target counted for a reader of the whole estate only. Read again at each call: no tally
/// is kept in memory (`ARCHITECTURE.md`).
pub async fn violations(db: &Database, visible: &Visibility) -> Result<Violations> {
    if visible.is_empty() {
        return Ok(Violations::default());
    }
    let policy = crate::scorecard::license_policy(db).await?;
    let rows = crate::licenses::rows(db, crate::licenses::Scans::Visible(visible.clone())).await?;
    Ok(Violations::of(
        &rows.scans,
        &rows.components,
        &rows.findings,
        &policy,
    ))
}

// ------------------------------------------------------------------------------- the dashboard

/// The open, unsettled backlog per severity, each spelt exactly as the API spells it — Java's six counts
/// with `severity = ?`, in one grouped read.
pub async fn backlog_by_severity(
    db: &Database,
    visible: &Visibility,
) -> Result<BTreeMap<String, i64>> {
    if visible.is_empty() {
        return Ok(BTreeMap::new());
    }
    let settled = settled();
    let rows: Vec<(Option<String>, i64)> = on!(db, |pool, engine| {
        let text = text!(
            "select i.severity, {n} from t_issue i where i.state = 'open'{unsettled}{narrowed}
              group by i.severity",
            n = engine.as_bigint("count(i.id)"),
            unsettled = unsettled_clause(),
            narrowed = narrowed(visible)
        );
        let sql = engine.sql(&text);
        let mut query = sqlx::query_as(&sql);
        for status in &settled {
            query = query.bind(*status);
        }
        query.fetch_all(pool).await?
    });
    // Folded before it is read, as Java's `Severity.of` read it: every write binds the wire name and V9 spelt the
    // rows already stored that way, but a row inserted by hand would otherwise vanish from these figures while the
    // list, under MySQL's case-insensitive collation, still shows it — and MySQL groups `High` with `high` under
    // whichever spelling it met first. Two spellings of one severity therefore add up instead of overwriting.
    let mut counts = BTreeMap::new();
    for (severity, n) in rows {
        let Some(severity) = severity.and_then(|s| Severity::from_wire(&s.trim().to_lowercase()))
        else {
            continue;
        };
        *counts.entry(severity.wire_name().to_owned()).or_insert(0) += n;
    }
    Ok(counts)
}

/// Open issues of one type the caller sees, triage notwithstanding — the dashboard's quality figure.
pub async fn open_of_type(db: &Database, visible: &Visibility, kind: &str) -> Result<i64> {
    if visible.is_empty() {
        return Ok(0);
    }
    on!(db, |pool, engine| {
        let text = text!(
            "select {n} from t_issue i where i.state = 'open' and i.type = ?{narrowed}",
            n = engine.as_bigint("count(i.id)"),
            narrowed = narrowed(visible)
        );
        Ok(sqlx::query_scalar(&engine.sql(&text))
            .bind(kind)
            .fetch_one(pool)
            .await?)
    })
}

#[derive(sqlx::FromRow)]
struct LifeRow {
    first_seen_at: Option<time::OffsetDateTime>,
    resolved_at: Option<time::OffsetDateTime>,
}

/// Two instants per issue the caller sees, every state: an issue resolved inside the window counts as
/// open on the days before it.
pub async fn lifespans(db: &Database, visible: &Visibility) -> Result<Vec<Lifespan>> {
    lifespans_since(db, visible, None).await
}

/// [`lifespans`] bounded below by `since` when a window start is known: an issue already resolved before
/// `since` cannot count as opened, resolved or open on any day from `since` onwards.
pub async fn lifespans_since(
    db: &Database,
    visible: &Visibility,
    since: Option<Instant>,
) -> Result<Vec<Lifespan>> {
    if visible.is_empty() {
        return Ok(Vec::new());
    }
    let rows: Vec<LifeRow> = on!(db, |pool, engine| {
        match since {
            Some(start) => {
                let text = text!(
                    "select i.first_seen_at, i.resolved_at from t_issue i
                      where (i.resolved_at is null or i.resolved_at >= ?){}",
                    narrowed(visible)
                );
                sqlx::query_as(&engine.sql(&text))
                    .bind(start.offset_date_time())
                    .fetch_all(pool)
                    .await?
            }
            None => {
                let text = text!(
                    "select i.first_seen_at, i.resolved_at from t_issue i where 1 = 1{}",
                    narrowed(visible)
                );
                sqlx::query_as(&engine.sql(&text)).fetch_all(pool).await?
            }
        }
    });
    Ok(rows
        .into_iter()
        .map(|r| Lifespan {
            first_seen: r.first_seen_at.map(Instant::from),
            resolved_at: r.resolved_at.map(Instant::from),
        })
        .collect())
}

#[derive(sqlx::FromRow)]
struct ObservationRow {
    severity: Option<String>,
    first_seen_at: Option<time::OffsetDateTime>,
    resolved_at: Option<time::OffsetDateTime>,
}

/// The issues that touch a window opening at `start` — `resolved_at is null or resolved_at >= start or
/// first_seen_at >= start` — with their severity upper-cased, `MEDIUM` when absent.
pub async fn observations(
    db: &Database,
    visible: &Visibility,
    start: Instant,
) -> Result<Vec<IssueObservation>> {
    if visible.is_empty() {
        return Ok(Vec::new());
    }
    let rows: Vec<ObservationRow> = on!(db, |pool, engine| {
        let text = text!(
            "select i.severity, i.first_seen_at, i.resolved_at from t_issue i
              where (i.resolved_at is null or i.resolved_at >= ? or i.first_seen_at >= ?){}",
            narrowed(visible)
        );
        sqlx::query_as(&engine.sql(&text))
            .bind(start.offset_date_time())
            .bind(start.offset_date_time())
            .fetch_all(pool)
            .await?
    });
    Ok(rows
        .into_iter()
        .map(|r| IssueObservation {
            severity: r.severity.as_deref().unwrap_or("MEDIUM").to_uppercase(),
            first_seen: r.first_seen_at.map(Instant::from),
            resolved_at: r.resolved_at.map(Instant::from),
        })
        .collect())
}

/// `countResolvedByTarget`: what each target closed — every issue with a resolution instant — and the
/// mean of the recorded resolution times, which skips the unmeasured ones.
pub async fn resolutions(db: &Database, visible: &Visibility) -> Result<Vec<TargetResolutions>> {
    if visible.is_empty() {
        return Ok(Vec::new());
    }
    let rows: Vec<ResolutionRow> = on!(db, |pool, engine| {
        let text = text!(
            "select i.repo_id, i.container_id, {n}, {measured}, {sum} from t_issue i
              where i.resolved_at is not null{narrowed}
              group by i.repo_id, i.container_id",
            n = engine.as_bigint("count(i.id)"),
            measured = engine.as_bigint("count(i.resolution_seconds)"),
            sum = engine.as_bigint("coalesce(sum(i.resolution_seconds), 0)"),
            narrowed = narrowed(visible)
        );
        sqlx::query_as(&engine.sql(&text)).fetch_all(pool).await?
    });
    Ok(rows
        .into_iter()
        .filter_map(|(repository, container, n, measured, sum)| {
            #[expect(clippy::cast_precision_loss)]
            let average = (measured > 0).then(|| sum as f64 / measured as f64);
            Some(TargetResolutions {
                target: ScanTarget::of_columns(repository, container)?,
                resolved: count(n),
                average_seconds: average,
            })
        })
        .collect())
}

// --------------------------------------------------------------------------------- the quality

/// The open quality backlog's shape over the repositories the caller sees — an image's quality findings
/// are not part of it, as in Java. Every ranking ordered by its count, then its label, so two reads agree.
pub async fn quality(db: &Database, visible: &Visibility) -> Result<QualityOverview> {
    let repositories: Option<SqlText> = match visible {
        Visibility::Everything => None,
        Visibility::Only(targets) => {
            let ids: Vec<i64> = targets
                .iter()
                .filter_map(|t| match t {
                    ScanTarget::Repository(id) => Some(id.0),
                    ScanTarget::Container(_) => None,
                })
                .collect();
            if ids.is_empty() {
                // `in ()` is not portable, and the answer is known.
                return Ok(QualityOverview::default());
            }
            Some(text!(" and i.repo_id in ({})", SqlText::joined(ids, ", ")))
        }
    };
    let within = repositories.unwrap_or_default();
    let base = text!(
        "from t_issue i where i.state = 'open' and i.type = 'quality'{within}",
        within
    );
    let (open_count, rule_count, file_count, repository_count, rules, files, targets) =
        on!(db, |pool, engine| {
            let n = engine.as_bigint("count(i.id)");
            let scalar = |select: SqlText| async move {
                sqlx::query_scalar::<_, i64>(&engine.sql(&select))
                    .fetch_one(pool)
                    .await
            };
            let open = scalar(text!("select {n} {base}", n, base)).await?;
            let rules = scalar(text!(
                "select {} {base} and i.identifier is not null",
                engine.as_bigint("count(distinct i.identifier)"),
                base
            ))
            .await?;
            let files = scalar(text!(
                "select {} {base} and i.file_path is not null",
                engine.as_bigint("count(distinct i.file_path)"),
                base
            ))
            .await?;
            let repositories = scalar(text!(
                "select {} {base} and i.repo_id is not null",
                engine.as_bigint("count(distinct i.repo_id)"),
                base
            ))
            .await?;
            let ranked = |column: &'static str, extra: &'static str| {
                let text = text!(
                    "select {column}, {n} as total {base}{extra} group by {column}
                  order by total desc, {column} limit {TOP}",
                    column,
                    n,
                    base,
                    extra,
                    TOP
                );
                async move {
                    sqlx::query_as::<_, (Option<String>, i64)>(&engine.sql(&text))
                        .fetch_all(pool)
                        .await
                }
            };
            let by_rule = ranked("i.identifier", "").await?;
            let by_file = ranked("i.file_path", "").await?;
            let by_target: Vec<(i64, i64)> =
                sqlx::query_as(&engine.sql(&text!(
                "select i.repo_id, {n} as total {base} and i.repo_id is not null group by i.repo_id
              order by total desc, i.repo_id limit {TOP}"
            , n, base, TOP)))
                .fetch_all(pool)
                .await?;
            (
                open,
                rules,
                files,
                repositories,
                by_rule,
                by_file,
                by_target,
            )
        });
    let names = crate::gate::target_names(db).await?;
    let bucket = |(label, count): (Option<String>, i64)| Bucket {
        label: label.unwrap_or_default(),
        count,
        repository_id: None,
    };
    Ok(QualityOverview {
        open_count,
        rule_count,
        file_count,
        repository_count,
        top_rules: rules.into_iter().map(bucket).collect(),
        top_files: files.into_iter().map(bucket).collect(),
        top_targets: targets
            .into_iter()
            .map(|(id, count)| Bucket {
                label: names
                    .get(&ScanTarget::Repository(
                        vectispire_kernel::ids::RepositoryId(id),
                    ))
                    .cloned()
                    .unwrap_or_else(|| vectispire_domain::scorecard::card::DELETED.to_owned()),
                count,
                repository_id: Some(id),
            })
            .collect(),
    })
}

// ----------------------------------------------------------------------------- the remediation

/// The open, unsettled issues of the remediation views — one statement's `where`, its binds the settled
/// statuses.
fn open_unsettled(visible: &Visibility) -> SqlText {
    text!(
        "where i.state = 'open'{}{}",
        unsettled_clause(),
        narrowed(visible)
    )
}

/// A vulnerability naming a package — `trim(package_name) <> ''`, as `isBlank` was tested.
const NAMED_VULNERABILITY: &str =
    "i.type = 'vulnerability' and i.package_name is not null and trim(i.package_name) <> ''";

/// `countGroupedBySeverityAndType` over the open, unsettled issues.
pub async fn severity_type_counts(
    db: &Database,
    visible: &Visibility,
) -> Result<Vec<SeverityTypeCount>> {
    if visible.is_empty() {
        return Ok(Vec::new());
    }
    let settled = settled();
    let rows: Vec<(Option<String>, Option<String>, i64)> = on!(db, |pool, engine| {
        let text = text!(
            "select i.severity, i.type, {n} from t_issue i {filter} group by i.severity, i.type",
            n = engine.as_bigint("count(i.id)"),
            filter = open_unsettled(visible)
        );
        let sql = engine.sql(&text);
        let mut query = sqlx::query_as(&sql);
        for status in &settled {
            query = query.bind(*status);
        }
        query.fetch_all(pool).await?
    });
    Ok(rows
        .into_iter()
        .map(|(severity, kind, count)| SeverityTypeCount {
            severity,
            kind,
            count,
        })
        .collect())
}

/// `weighPackages`: per named package, its smallest version, its distinct identifiers (an unnamed one
/// counted once as `UNKNOWN-CVE`) and how many of its findings are critical or high.
pub async fn package_weights(db: &Database, visible: &Visibility) -> Result<Vec<PackageWeight>> {
    if visible.is_empty() {
        return Ok(Vec::new());
    }
    let settled = settled();
    let rows: Vec<(String, Option<String>, i64, i64, i64)> = on!(db, |pool, engine| {
        let text = text!(
            "select i.package_name, min(i.package_version), {ids}, {critical}, {high} from t_issue i
              {filter} and {NAMED_VULNERABILITY} group by i.package_name", ids = engine.as_bigint("count(distinct coalesce(i.identifier, 'UNKNOWN-CVE'))"), critical = engine
                .as_bigint("sum(case when i.severity = 'critical' then 1 else 0 end)"), high = engine.as_bigint("sum(case when i.severity = 'high' then 1 else 0 end)"), filter = open_unsettled(visible), NAMED_VULNERABILITY);
        let sql = engine.sql(&text);
        let mut query = sqlx::query_as(&sql);
        for status in &settled {
            query = query.bind(*status);
        }
        query.fetch_all(pool).await?
    });
    Ok(rows
        .into_iter()
        .map(
            |(package_name, version, distinct_identifiers, critical, high)| PackageWeight {
                package_name,
                version,
                distinct_identifiers,
                critical,
                high,
            },
        )
        .collect())
}

/// `detailPackages`: the distinct identifiers, targets and fixes of the ranked packages — read for
/// those alone.
pub async fn package_details(
    db: &Database,
    visible: &Visibility,
    packages: &[String],
) -> Result<Vec<PackageDetail>> {
    if packages.is_empty() || visible.is_empty() {
        return Ok(Vec::new());
    }
    let settled = settled();
    let rows: Vec<DetailRow> = on!(db, |pool, engine| {
        let text = text!(
            "select distinct i.package_name, coalesce(i.identifier, 'UNKNOWN-CVE'), i.repo_id,
                        i.container_id, i.fix_versions from t_issue i
                  {filter} and {NAMED_VULNERABILITY} and i.package_name in ({marks})
                  order by 1, 2, 3, 4",
            filter = open_unsettled(visible),
            marks = crate::marks(packages.len()),
            NAMED_VULNERABILITY
        );
        let sql = engine.sql(&text);
        let mut query = sqlx::query_as(&sql);
        for status in &settled {
            query = query.bind(*status);
        }
        for package in packages {
            query = query.bind(package.as_str());
        }
        query.fetch_all(pool).await?
    });
    Ok(rows
        .into_iter()
        .map(
            |(package_name, identifier, repository, container, fix_versions)| PackageDetail {
                package_name,
                identifier,
                target: ScanTarget::of_columns(repository, container),
                fix_versions,
            },
        )
        .collect())
}

/// `countOpenByTypeAndPackaging`: per type, how many open, unsettled findings name a package.
pub async fn open_families(db: &Database, visible: &Visibility) -> Result<Vec<OpenFamily>> {
    if visible.is_empty() {
        return Ok(Vec::new());
    }
    let settled = settled();
    let named = "i.package_name is not null and trim(i.package_name) <> ''";
    let rows: Vec<(Option<String>, i64, i64)> = on!(db, |pool, engine| {
        let text = text!(
            "select i.type, {with}, {without} from t_issue i {filter} group by i.type",
            with = engine.as_bigint(text!("sum(case when {named} then 1 else 0 end)", named)),
            without = engine.as_bigint(text!("sum(case when {named} then 0 else 1 end)", named)),
            filter = open_unsettled(visible)
        );
        let sql = engine.sql(&text);
        let mut query = sqlx::query_as(&sql);
        for status in &settled {
            query = query.bind(*status);
        }
        query.fetch_all(pool).await?
    });
    Ok(rows
        .into_iter()
        .map(|(kind, package_named, unnamed)| OpenFamily {
            kind,
            package_named,
            unnamed,
        })
        .collect())
}

/// `resolvedDurationsSince`: every issue resolved since `since` whose resolution time was recorded — one
/// closed the instant it was seen is unmeasured, not a resolution of zero length.
pub async fn resolved_durations(
    db: &Database,
    visible: &Visibility,
    since: Instant,
) -> Result<Vec<Resolved>> {
    if visible.is_empty() {
        return Ok(Vec::new());
    }
    let rows: Vec<(Option<String>, i64)> = on!(db, |pool, engine| {
        let text = text!(
            "select i.severity, {} from t_issue i
              where i.resolution_seconds is not null and i.resolved_at >= ?{}",
            engine.as_bigint("i.resolution_seconds"),
            narrowed(visible)
        );
        sqlx::query_as(&engine.sql(&text))
            .bind(since.offset_date_time())
            .fetch_all(pool)
            .await?
    });
    Ok(rows
        .into_iter()
        .map(|(severity, seconds)| Resolved {
            severity: Severity::lenient(severity.as_deref()),
            seconds,
        })
        .collect())
}

/// `openBacklogBySeverity` and each severity's overdue count: the unresolved issues per severity (read
/// leniently and summed), their oldest sighting in whole days, and — through the overdue clause — how many
/// of the open, unsettled ones are late. A severity unknown, or with no sighting, has no row.
pub async fn open_backlog(
    db: &Database,
    visible: &Visibility,
    sla: &RemediationSla,
    now: Instant,
) -> Result<Vec<Open>> {
    if visible.is_empty() {
        return Ok(Vec::new());
    }
    let rows: Vec<(Option<String>, i64, Option<time::OffsetDateTime>)> = on!(db, |pool, engine| {
        let text = text!(
            "select i.severity, {}, min(i.first_seen_at) from t_issue i
              where i.resolved_at is null{} group by i.severity",
            engine.as_bigint("count(i.id)"),
            narrowed(visible)
        );
        sqlx::query_as(&engine.sql(&text)).fetch_all(pool).await?
    });
    let mut by_severity: BTreeMap<Severity, (i64, Option<Instant>)> = BTreeMap::new();
    for (severity, total, oldest) in rows {
        let entry = by_severity
            .entry(Severity::lenient(severity.as_deref()))
            .or_default();
        entry.0 += total;
        let oldest = oldest.map(Instant::from);
        entry.1 = match (entry.1, oldest) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
    }
    let mut open = Vec::new();
    for (severity, (total, oldest)) in by_severity {
        let Some(oldest) = oldest.filter(|_| severity != Severity::Unknown) else {
            continue;
        };
        let overdue = match sla.overdue_thresholds(now).get(&severity) {
            Some(before) => overdue_of(db, visible, severity, *before).await?,
            None => 0,
        };
        open.push(Open {
            severity,
            total,
            overdue,
            oldest_days: Some((now - oldest).whole_days()),
        });
    }
    Ok(open)
}

/// The open, unsettled issues of one severity seen before `before` — `SlaService.overdue` for one window.
async fn overdue_of(
    db: &Database,
    visible: &Visibility,
    severity: Severity,
    before: Instant,
) -> Result<i64> {
    let settled = settled();
    on!(db, |pool, engine| {
        let text = text!(
            "select {} from t_issue i where i.state = 'open'{} and i.severity = ? and i.first_seen_at < ?{}",
            engine.as_bigint("count(i.id)"),
            unsettled_clause(),
            narrowed(visible)
        );
        let sql = engine.sql(&text);
        let mut query = sqlx::query_scalar::<_, i64>(&sql);
        for status in &settled {
            query = query.bind(*status);
        }
        Ok(query
            .bind(severity.wire_name())
            .bind(before.offset_date_time())
            .fetch_one(pool)
            .await?)
    })
}

// ------------------------------------------------------------------------- the evidence bundle

/// Every completed scan, newest first (`created_at`, then id) — the attestations' candidates, narrowed by
/// the caller afterwards as Java narrows them, a scan of no target left to an unrestricted reader.
pub async fn completed_scans_newest_first(db: &Database) -> Result<Vec<(i64, Option<ScanTarget>)>> {
    let rows: Vec<(i64, Option<i64>, Option<i64>)> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(
            "select id, repo_id, container_id from t_scan where status = ? order by created_at desc, id desc",
        ))
        .bind("completed")
        .fetch_all(pool)
        .await?
    });
    Ok(rows
        .into_iter()
        .map(|(id, repository, container)| (id, ScanTarget::of_columns(repository, container)))
        .collect())
}

/// The issues the caller sees that carry a triage decision — `triage_status` set and not `untriaged` —
/// by id: the register of section 03.
pub async fn triaged(db: &Database, visible: &Visibility) -> Result<Vec<i64>> {
    if visible.is_empty() {
        return Ok(Vec::new());
    }
    on!(db, |pool, engine| {
        let text = text!(
            "select i.id from t_issue i
              where i.triage_status is not null and i.triage_status <> 'untriaged'{} order by i.id",
            narrowed(visible)
        );
        Ok(sqlx::query_scalar(&engine.sql(&text))
            .fetch_all(pool)
            .await?)
    })
}
