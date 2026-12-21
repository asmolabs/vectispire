//! Scans as the CI/CD API reads and requests them: the history, one scan and its findings, its SBOM,
//! and a scan queued on request — Java's `ScanQueryService` and `ScanTriggerService`.

use crate::SqlText;
use crate::narrowing::targets_in;
use crate::text;
use crate::{Database, Engine, InTransaction, Result, StorageError, flag, on};
use vectispire_domain::paging::ListWindow;
use vectispire_domain::scan::ScanStatus;
use vectispire_domain::scan_history::ScanHistoryFilter;
use vectispire_domain::scan_view::{FindingView, QueuedScan, ScanRecord};
use vectispire_domain::target::ScanTarget;
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::ids::ScanId;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;

/// What a scan's detail shows of its findings: the most severe five hundred.
pub const MAX_FINDINGS: i64 = 500;

const SCAN_COLUMNS: &str = "s.id, s.status, s.branch, s.sub_path, s.created_at, s.duration_ms, s.findings_count,
    s.new_issues_count, s.resolved_issues_count, s.error, s.claimed_by, s.attempts, s.not_before, s.repo_id,
    s.container_id, s.version, s.project_type, s.plugin_steps, s.examined_types";

#[derive(sqlx::FromRow)]
struct ScanRow {
    id: i64,
    status: String,
    branch: String,
    sub_path: Option<String>,
    created_at: time::OffsetDateTime,
    duration_ms: Option<i64>,
    findings_count: i32,
    new_issues_count: i32,
    resolved_issues_count: i32,
    error: Option<String>,
    claimed_by: Option<String>,
    attempts: i32,
    not_before: Option<time::OffsetDateTime>,
    repo_id: Option<i64>,
    container_id: Option<i64>,
    version: Option<String>,
    project_type: Option<String>,
    plugin_steps: Option<String>,
    examined_types: Option<String>,
    has_sbom: i64,
}

impl From<ScanRow> for ScanRecord {
    fn from(row: ScanRow) -> Self {
        Self {
            id: row.id,
            status: Lenient::read(row.status),
            branch: row.branch,
            sub_path: row.sub_path,
            created_at: row.created_at.into(),
            duration_ms: row.duration_ms,
            findings_count: row.findings_count,
            new_issues_count: row.new_issues_count,
            resolved_issues_count: row.resolved_issues_count,
            error: row.error,
            claimed_by: row.claimed_by,
            attempts: row.attempts,
            not_before: row.not_before.map(Instant::from),
            repo_id: row.repo_id,
            container_id: row.container_id,
            version: row.version,
            project_type: row.project_type,
            has_sbom: flag(row.has_sbom),
            plugin_steps: row.plugin_steps,
            examined_types: row.examined_types,
        }
    }
}

/// `sbom is not null`, as an integer on either engine — the column `has_sbom` mirrors it, but the
/// document's own presence is what Java's detail reads.
const fn has_sbom(engine: Engine) -> &'static str {
    match engine {
        Engine::MySql => "(s.sbom is not null)",
        Engine::Postgres => "(s.sbom is not null)::int::int8",
    }
}

/// What the scan history can be read in order of — each a column of `t_scan`, the target's name being another
/// table's. Unasked, the newest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanSort {
    Created,
    Status,
    Duration,
    Findings,
    NewIssues,
}

impl ScanSort {
    pub const ALL: [Self; 5] = [
        Self::Created,
        Self::Status,
        Self::Duration,
        Self::Findings,
        Self::NewIssues,
    ];

    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Status => "status",
            Self::Duration => "duration",
            Self::Findings => "findings",
            Self::NewIssues => "new_issues",
        }
    }

    const fn column(self) -> &'static str {
        match self {
            Self::Created => "s.created_at",
            Self::Status => "s.status",
            Self::Duration => "s.duration_ms",
            Self::Findings => "s.findings_count",
            Self::NewIssues => "s.new_issues_count",
        }
    }
}

/// The column and the direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanOrder {
    pub by: ScanSort,
    pub descending: bool,
}

impl Default for ScanOrder {
    fn default() -> Self {
        Self {
            by: ScanSort::Created,
            descending: true,
        }
    }
}

impl ScanOrder {
    /// `created`, `-created`, …: a wire name, a leading `-` for descending. `None` for anything else.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let raw = raw.trim();
        let (descending, name) = raw
            .strip_prefix('-')
            .map_or((false, raw), |rest| (true, rest));
        ScanSort::ALL
            .into_iter()
            .find(|s| s.wire_name() == name.to_lowercase())
            .map(|by| Self { by, descending })
    }

    /// Only ever built from the enumeration — never the request's text. An empty value goes last both ways (a
    /// scan still running has no duration), the id settling ties so that a page boundary stays put.
    ///
    /// **The creation date takes no such guard**: it is never empty, and an expression leading the `order by`
    /// keeps `idx_scan_created` out of it — the default order, which the dashboard and the latest SBOM read
    /// too, then sorted every visible scan to return twenty.
    fn clause(self) -> SqlText {
        let column = self.by.column();
        let direction = if self.descending { "desc" } else { "asc" };
        if self.by == ScanSort::Created {
            return text!("{column} {direction}, s.id {direction}", column, direction);
        }
        text!(
            "case when {column} is null then 1 else 0 end asc, {column} {direction}, s.id {direction}",
            column,
            direction
        )
    }
}

#[cfg(test)]
mod order_tests {
    use super::{ScanOrder, ScanSort};

    #[test]
    fn the_default_order_is_the_index_s_own_and_only_a_nullable_column_is_guarded() {
        assert_eq!(
            ScanOrder::default().clause(),
            "s.created_at desc, s.id desc"
        );
        let by_duration = ScanOrder {
            by: ScanSort::Duration,
            descending: false,
        };
        assert!(
            by_duration
                .clause()
                .as_str()
                .starts_with("case when s.duration_ms is null"),
            "{}",
            by_duration.clause()
        );
    }
}

/// A value the history's statement binds: each narrowing is a placeholder, never the request's text.
enum Bound {
    Id(i64),
    Text(String),
    Time(time::OffsetDateTime),
}

/// The scans `visible` permits, newest first (`created_at`, then id) unless `order` says otherwise, optionally of
/// one repository or one image and narrowed by `narrowing`, one window of them. **The visibility is in the
/// statement and the window cut after it**: a restricted reader's second page starts at their own twenty-first
/// scan, and a filtered page at the twenty-first scan that matches.
pub async fn history(
    db: &Database,
    visible: &Visibility,
    repository: Option<i64>,
    container: Option<i64>,
    narrowing: &ScanHistoryFilter,
    window: ListWindow,
    order: ScanOrder,
) -> Result<Vec<ScanRecord>> {
    if visible.is_empty() {
        return Ok(Vec::new());
    }
    let mut conditions = Vec::new();
    let mut values = Vec::new();
    // Branched here rather than written `(? is null or …)`: PostgreSQL refuses an untyped null test.
    if let Some(id) = repository {
        conditions.push(SqlText::from("s.repo_id = ?"));
        values.push(Bound::Id(id));
    }
    if let Some(id) = container {
        conditions.push(SqlText::from("s.container_id = ?"));
        values.push(Bound::Id(id));
    }
    if !narrowing.statuses.is_empty() {
        conditions.push(text!(
            "s.status in ({})",
            crate::marks(narrowing.statuses.len())
        ));
        values.extend(
            narrowing
                .statuses
                .iter()
                .map(|s| Bound::Text(s.wire_name().to_owned())),
        );
    }
    if let Some(branch) = &narrowing.branch {
        conditions.push(SqlText::from("s.branch = ?"));
        values.push(Bound::Text(branch.clone()));
    }
    if let Some(from) = narrowing.from {
        conditions.push(SqlText::from("s.created_at >= ?"));
        values.push(Bound::Time(from.offset_date_time()));
    }
    if let Some(before) = narrowing.before {
        conditions.push(SqlText::from("s.created_at < ?"));
        values.push(Bound::Time(before.offset_date_time()));
    }
    if narrowing.with_new_issues {
        conditions.push(SqlText::from("s.new_issues_count > 0"));
    }
    if let Some(targets) = visible.as_filter() {
        conditions.push(targets_in("s.repo_id", "s.container_id", targets));
    }
    let filter = if conditions.is_empty() {
        SqlText::new()
    } else {
        text!("where {}", SqlText::joined(conditions, " and "))
    };
    let rows: Vec<ScanRow> = on!(db, |pool, engine| {
        let sql = text!(
            "select {SCAN_COLUMNS}, {} as has_sbom from t_scan s {filter}
              order by {} limit ? offset ?",
            has_sbom(engine),
            order.clause(),
            SCAN_COLUMNS,
            filter
        );
        let text = engine.sql(&sql);
        let mut query = sqlx::query_as::<_, ScanRow>(&text);
        for value in &values {
            query = match value {
                Bound::Id(id) => query.bind(*id),
                Bound::Text(text) => query.bind(text.clone()),
                Bound::Time(at) => query.bind(*at),
            };
        }
        query
            .bind(i64::from(window.limit()))
            .bind(i64::from(window.offset()))
            .fetch_all(pool)
            .await?
    });
    Ok(rows.into_iter().map(ScanRecord::from).collect())
}

/// One scan, whoever may see it — the route asks the visibility of its target.
pub async fn find(db: &Database, id: ScanId) -> Result<Option<ScanRecord>> {
    let row: Option<ScanRow> = on!(db, |pool, engine| {
        let sql = text!(
            "select {SCAN_COLUMNS}, {} as has_sbom from t_scan s where s.id = ?",
            has_sbom(engine),
            SCAN_COLUMNS
        );
        sqlx::query_as::<_, ScanRow>(&engine.sql(&sql))
            .bind(id.0)
            .fetch_optional(pool)
            .await?
    });
    Ok(row.map(ScanRecord::from))
}

/// The scan's SBOM exactly as the cataloguer wrote it; `None` when it produced none.
pub async fn sbom(db: &Database, id: ScanId) -> Result<Option<String>> {
    let document: Option<Option<String>> = on!(db, |pool, engine| {
        sqlx::query_scalar(&engine.sql("select sbom from t_scan where id = ?"))
            .bind(id.0)
            .fetch_optional(pool)
            .await?
    });
    Ok(document.flatten())
}

#[derive(sqlx::FromRow)]
struct FindingRow {
    id: i64,
    #[sqlx(rename = "type")]
    kind: String,
    severity: Option<String>,
    identifier: Option<String>,
    package_name: Option<String>,
    package_version: Option<String>,
    fix_versions: Option<String>,
    file_path: Option<String>,
    line: Option<i32>,
    description: Option<String>,
    link: Option<String>,
    tool: Option<String>,
    tool_name: Option<String>,
    tool_version: Option<String>,
}

/// A scan's findings, most severe first then by id, at most [`MAX_FINDINGS`] — and how many it
/// recorded, which may be more.
pub async fn findings(db: &Database, scan_id: ScanId) -> Result<(Vec<FindingView>, i64)> {
    let rows: Vec<FindingRow> = on!(db, |pool, engine| {
        sqlx::query_as::<_, FindingRow>(&engine.sql(
            "select id, type, severity, identifier, package_name, package_version, fix_versions, file_path, line,
                    description, link, tool, tool_name, tool_version
               from t_finding where scan_id = ?
              order by case severity when 'critical' then 0 when 'high' then 1 when 'medium' then 2
                                     when 'low' then 3 when 'negligible' then 4 else 5 end asc, id asc
              limit ?",
        ))
        .bind(scan_id.0)
        .bind(MAX_FINDINGS)
        .fetch_all(pool)
        .await?
    });
    let total: i64 = on!(db, |pool, engine| {
        sqlx::query_scalar(&engine.sql(&text!(
            "select {} from t_finding where scan_id = ?",
            engine.as_bigint("count(id)")
        )))
        .bind(scan_id.0)
        .fetch_one(pool)
        .await?
    });
    let findings = rows
        .into_iter()
        .map(|r| FindingView {
            id: r.id,
            kind: Lenient::read(r.kind),
            severity: r.severity.map(Lenient::read),
            identifier: r.identifier,
            package_name: r.package_name,
            package_version: r.package_version,
            fix_versions: r.fix_versions,
            file_path: r.file_path,
            line: r.line,
            description: r.description,
            link: r.link,
            tool: r.tool,
            tool_name: r.tool_name,
            tool_version: r.tool_version,
        })
        .collect();
    Ok((findings, total))
}

/// What a scan request names, as the audit entry describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Requested {
    /// The repository's URL, as stored — redacted by whoever writes it down.
    Repository { url: String },
    Image {
        registry: Option<String>,
        image_name: String,
        tag: String,
    },
}

/// The outcome of a scan request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trigger {
    Queued {
        scan: QueuedScan,
        target: Requested,
    },
    /// A scan of this target is already waiting: ten clicks are one scan, not ten.
    AlreadyQueued,
    NoSuchTarget,
}

/// Queues a scan of the target as it stands now — a repository's branch, sub-path and required label,
/// an image's label and `n/a` for a branch, copied onto the scan, which keeps them whatever the target
/// becomes — or refuses while one is already **pending** (a running scan does not refuse: it reports on
/// the tree as it was when it started).
///
/// **The target's row is locked first**, so two requests at once cannot both find the queue empty:
/// Java counts and inserts without a lock, and two simultaneous clicks there queue two scans.
pub async fn trigger(db: &Database, target: ScanTarget, now: Instant) -> Result<Trigger> {
    on!(db, |pool, engine| {
        let mut tx = pool.begin().await?;
        let (lock, pending, insert) = match target {
            ScanTarget::Repository(_) => (
                "select url, branch, sub_path, required_agent_label from t_repository where id = ? for update",
                "repo_id",
                INSERT_REPOSITORY_SCAN,
            ),
            ScanTarget::Container(_) => (
                "select image_name, tag, registry, required_agent_label from t_container where id = ? for update",
                "container_id",
                INSERT_CONTAINER_SCAN,
            ),
        };
        let row: Option<(String, String, Option<String>, Option<String>)> =
            sqlx::query_as(&engine.sql(lock))
                .bind(target.id())
                .fetch_optional(&mut *tx)
                .await?;
        let Some((first, second, third, label)) = row else {
            return Ok(Trigger::NoSuchTarget);
        };
        let waiting: i64 = sqlx::query_scalar(&engine.sql(&text!(
            "select {} from t_scan where status = ? and {pending} = ?",
            engine.as_bigint("count(id)"),
            pending
        )))
        .bind(ScanStatus::Pending.wire_name())
        .bind(target.id())
        .fetch_one(&mut *tx)
        .await?;
        if waiting > 0 {
            return Ok(Trigger::AlreadyQueued);
        }
        let (branch, sub_path, requested) = match target {
            ScanTarget::Repository(_) => (second, third, Requested::Repository { url: first }),
            // "n/a", the value the scheduler writes: a manual scan and a scheduled one are alike downstream.
            ScanTarget::Container(_) => (
                "n/a".to_owned(),
                None,
                Requested::Image {
                    registry: third,
                    image_name: first,
                    tag: second,
                },
            ),
        };
        let scan = NewScan {
            target,
            branch: &branch,
            sub_path: sub_path.as_deref(),
            label: label.as_deref(),
            now,
        };
        let id = insert_scan((&mut tx).into(), insert, &scan).await?;
        tx.commit().await?;
        Ok(Trigger::Queued {
            scan: QueuedScan {
                id,
                status: ScanStatus::Pending,
            },
            target: requested,
        })
    })
}

/// A pending scan of a repository, as a manual trigger and the scheduler write it.
pub(crate) const INSERT_REPOSITORY_SCAN: &str =
    "insert into t_scan (repo_id, branch, sub_path, required_agent_label, status, created_at,
                         findings_count, new_issues_count, resolved_issues_count, attempts)
     values (?, ?, ?, ?, ?, ?, 0, 0, 0, 0)";

/// A pending scan of an image.
pub(crate) const INSERT_CONTAINER_SCAN: &str =
    "insert into t_scan (container_id, branch, sub_path, required_agent_label, status, created_at,
                         findings_count, new_issues_count, resolved_issues_count, attempts)
     values (?, ?, ?, ?, ?, ?, 0, 0, 0, 0)";

pub(crate) struct NewScan<'a> {
    pub(crate) target: ScanTarget,
    pub(crate) branch: &'a str,
    pub(crate) sub_path: Option<&'a str>,
    pub(crate) label: Option<&'a str>,
    pub(crate) now: Instant,
}

/// The new scan's id — `last_insert_id` on MySQL, `returning id` on PostgreSQL.
pub(crate) async fn insert_scan(
    tx: InTransaction<'_, '_>,
    insert: &'static str,
    scan: &NewScan<'_>,
) -> Result<i64> {
    macro_rules! bound {
        ($query:expr) => {
            $query
                .bind(scan.target.id())
                .bind(scan.branch)
                .bind(scan.sub_path)
                .bind(scan.label)
                .bind(ScanStatus::Pending.wire_name())
                .bind(scan.now.offset_date_time())
        };
    }
    match tx {
        InTransaction::MySql(transaction) => {
            let done = bound!(sqlx::query(insert))
                .execute(&mut **transaction)
                .await?;
            i64::try_from(done.last_insert_id())
                .map_err(|_| StorageError::Corrupt("a scan id past i64".to_owned()))
        }
        InTransaction::Postgres(transaction) => {
            let text = text!("{} returning id", Engine::Postgres.sql(insert));
            Ok(
                bound!(sqlx::query_scalar::<_, i64>(&Engine::Postgres.sql(&text)))
                    .fetch_one(&mut **transaction)
                    .await?,
            )
        }
    }
}
