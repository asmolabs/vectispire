//! The backlog as the issues routes read it — Java's `IssueQueryService` over `IssueSpecifications`:
//! one page and its total under **one** definition of the filters, and one issue with where it was seen
//! and what was decided.
//!
//! **The visibility is a parameter, never a filter the request carries**, and it is in the statement:
//! the page is cut from what the caller sees, and `total` counts only that.

use crate::SqlText;
use crate::narrowing::targets_in;
use crate::text;
use crate::{Database, Result, flag, on, settings};
use std::collections::{BTreeMap, HashMap};
use vectispire_domain::backlog_query::{
    BacklogOrder, BacklogQuery, BacklogSort, Lifetime, OWASP_CATEGORIES, OwaspPlacement,
};
use vectispire_domain::exports::MAX_EXPORTED;
use vectispire_domain::issue::{IssueState, Severity, TriageStatus};
use vectispire_domain::issue_view::{IssueView, Sighting, TriageDecision};
use vectispire_domain::sla::RemediationSlaExt;
use vectispire_domain::sla::{RemediationSla, WINDOWS};
use vectispire_domain::target::ScanTarget;
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::ids::{IssueId, RepositoryId};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;

/// A detail shows where an issue was seen, not every scan that ever ran.
const MAX_SIGHTINGS: i64 = 100;
/// `TriageOrigin.REOPENING`'s stored spelling.
const REOPENING: &str = "reopen";

/// A value bound into a filter, in the order its `?` appears.
#[derive(Debug, Clone)]
enum Value {
    Text(String),
    Int(i64),
    Time(time::OffsetDateTime),
}

/// The conditions of a backlog query and the values they bind, built once for the page and its count.
#[derive(Debug, Default)]
struct Filters {
    conditions: Vec<SqlText>,
    values: Vec<Value>,
}

impl Filters {
    fn and(&mut self, condition: impl Into<SqlText>, values: impl IntoIterator<Item = Value>) {
        self.conditions.push(condition.into());
        self.values.extend(values);
    }

    fn clause(&self) -> SqlText {
        if self.conditions.is_empty() {
            SqlText::new()
        } else {
            text!("where {}", SqlText::joined(&self.conditions, " and "))
        }
    }
}

macro_rules! bind_values {
    ($query:expr, $values:expr) => {{
        let mut query = $query;
        for value in $values {
            query = match value {
                Value::Text(text) => query.bind(text.clone()),
                Value::Int(number) => query.bind(*number),
                Value::Time(at) => query.bind(*at),
            };
        }
        query
    }};
}

fn time(at: Instant) -> Value {
    Value::Time(at.offset_date_time())
}

/// `SlaService.policy`: the four windows as stored, each falling back to the catalogue's.
pub async fn remediation_sla(db: &Database) -> Result<RemediationSla> {
    let mut stored = BTreeMap::new();
    for (_, key, _) in WINDOWS {
        if let Some(value) = settings::get(db, key).await? {
            stored.insert(key, value);
        }
    }
    Ok(RemediationSla::from_settings(|key| {
        stored.get(key).cloned()
    }))
}

/// The filters `IssueSpecifications.of` builds, in SQL. `flag` spells a boolean column per engine.
fn filters(
    query: &BacklogQuery,
    visible: &Visibility,
    overdue_before: &BTreeMap<Severity, Instant>,
    flag_of: &dyn Fn(&'static str) -> SqlText,
) -> Filters {
    let mut f = Filters::default();
    if let Some(state) = query.state {
        f.and("i.state = ?", [Value::Text(state.wire_name().to_owned())]);
    }
    if let Some(severity) = query.severity {
        f.and(
            "i.severity = ?",
            [Value::Text(severity.wire_name().to_owned())],
        );
    }
    if let Some(kind) = query.kind {
        f.and("i.type = ?", [Value::Text(kind.wire_name().to_owned())]);
    }
    if let Some(status) = &query.triage_status {
        f.and("i.triage_status = ?", [Value::Text(status.clone())]);
    }
    if let Some(id) = query.repository {
        f.and("i.repo_id = ?", [Value::Int(id)]);
    }
    if let Some(id) = query.container {
        f.and("i.container_id = ?", [Value::Int(id)]);
    }
    // A project or a solution narrows like a repository: intersected with the visibility, never refused.
    // One hidden or absent answers an empty page, as a repository does.
    if let Some(project) = query.project {
        f.and(
            "(i.repo_id in (select r.id from t_repository r where r.project_id = ?)
              or (i.repo_id is null and i.container_id in (select c.id from t_container c where c.project_id = ?)))",
            [Value::Int(project), Value::Int(project)],
        );
    }
    if let Some(solution) = query.solution {
        f.and(
            "(i.repo_id in (select r.id from t_repository r join t_project p on p.id = r.project_id where p.solution_id = ?)
              or (i.repo_id is null and i.container_id in
                    (select c.id from t_container c join t_project p on p.id = c.project_id where p.solution_id = ?)))",
            [Value::Int(solution), Value::Int(solution)],
        );
    }
    if query.only_direct {
        f.and(text!("{} = 1", flag_of("i.is_direct_dependency")), []);
    }
    if query.only_kev {
        f.and(text!("{} = 1", flag_of("i.is_kev")), []);
    }
    if query.exclude_settled {
        let settled: Vec<Value> = TriageStatus::ALL
            .iter()
            .filter(|s| s.is_settled())
            .map(|s| Value::Text(s.wire_name().to_owned()))
            .collect();
        let marks = crate::marks(settled.len());
        f.and(text!("i.triage_status not in ({marks})", marks), settled);
    }
    // No window at all asks nothing here — an empty `or` has two readings, "none late" and "all late".
    if !overdue_before.is_empty() {
        let late = SqlText::joined(
            overdue_before
                .keys()
                .map(|_| "(i.severity = ? and i.first_seen_at < ?)"),
            " or ",
        );
        let values = overdue_before
            .iter()
            .flat_map(|(severity, at)| [Value::Text(severity.wire_name().to_owned()), time(*at)]);
        f.and(text!("({late})", late), values);
    }
    if let Some(targets) = visible.as_filter() {
        f.and(targets_in("i.repo_id", "i.container_id", targets), []);
    }
    if let Some(search) = &query.search {
        let escaped = search
            .to_lowercase()
            .replace('!', "!!")
            .replace('%', "!%")
            .replace('_', "!_");
        let pattern = format!("%{escaped}%");
        f.and(
            "(lower(i.identifier) like ? escape '!' or lower(i.package_name) like ? escape '!' or lower(i.file_path) like ? escape '!')",
            [
                Value::Text(pattern.clone()),
                Value::Text(pattern.clone()),
                Value::Text(pattern),
            ],
        );
    }
    if let Some(identifier) = &query.identifier {
        f.and(
            "lower(i.identifier) = ?",
            [Value::Text(identifier.to_lowercase())],
        );
    }
    if let Some(tool) = &query.tool {
        f.and(
            text!("lower({TOOL}) = ?", TOOL),
            [Value::Text(tool.to_lowercase())],
        );
    }
    if let Some(placement) = query.owasp {
        owasp(&mut f, placement);
    }
    lifetime(&mut f, &query.lifetime);
    f
}

fn owasp(f: &mut Filters, placement: OwaspPlacement) {
    let types = placement.types_placed();
    let mut either = Vec::new();
    let mut values = Vec::new();
    if !types.is_empty() {
        either.push(text!("i.type in ({})", crate::marks(types.len())));
        values.extend(types.iter().map(|t| Value::Text(t.wire_name().to_owned())));
    }
    let declared: Vec<&str> = match placement {
        OwaspPlacement::In(category) => vec![category],
        OwaspPlacement::Anywhere => OWASP_CATEGORIES.to_vec(),
    };
    either.push(text!(
        "(i.type in ({}) and i.owasp_category in ({}))",
        crate::marks(OwaspPlacement::DECLARING_TYPES.len()),
        crate::marks(declared.len())
    ));
    values.extend(
        OwaspPlacement::DECLARING_TYPES
            .iter()
            .map(|kind| Value::Text(kind.wire_name().to_owned())),
    );
    values.extend(declared.iter().map(|c| Value::Text((*c).to_owned())));
    f.and(text!("({})", SqlText::joined(&either, " or ")), values);
}

/// The dates of an issue's life, as the weekly view counts them — a reopening the triage history
/// recorded ends one resolution and starts the issue's next life.
fn lifetime(f: &mut Filters, lifetime: &Lifetime) {
    let reopening = |condition: SqlText| {
        text!(
            "exists (select e.id from t_issue_triage_event e where e.issue_id = i.id and e.origin = '{REOPENING}'
                     and e.previous_resolved_at is not null and {condition})"
        , REOPENING, condition)
    };
    if let Some(at) = lifetime.open_at {
        f.and(
            text!(
                "i.first_seen_at < ? and (i.resolved_at is null or i.resolved_at >= ?) and not {}",
                reopening("e.previous_resolved_at < ? and e.occurred_at >= ?".into())
            ),
            [time(at), time(at), time(at), time(at)],
        );
    }
    if let Some(from) = lifetime.first_seen_from {
        f.and("i.first_seen_at >= ?", [time(from)]);
    }
    if let Some(before) = lifetime.first_seen_before {
        f.and("i.first_seen_at < ?", [time(before)]);
    }
    let within = |column: &'static str, from: Option<Instant>, before: Option<Instant>| {
        let mut bounds = vec![text!("{column} is not null", column)];
        let mut values = Vec::new();
        if let Some(from) = from {
            bounds.push(text!("{column} >= ?", column));
            values.push(time(from));
        }
        if let Some(before) = before {
            bounds.push(text!("{column} < ?", column));
            values.push(time(before));
        }
        (text!("({})", SqlText::joined(&bounds, " and ")), values)
    };
    if lifetime.resolved_from.is_some() || lifetime.resolved_before.is_some() {
        let (resolved, mut values) = within(
            "i.resolved_at",
            lifetime.resolved_from,
            lifetime.resolved_before,
        );
        let (ended, more) = within(
            "e.previous_resolved_at",
            lifetime.resolved_from,
            lifetime.resolved_before,
        );
        values.extend(more);
        f.and(
            text!("({resolved} or {})", reopening(ended), resolved),
            values,
        );
    }
    if lifetime.reopened_from.is_some() || lifetime.reopened_before.is_some() {
        let (reopened, values) = within(
            "e.occurred_at",
            lifetime.reopened_from,
            lifetime.reopened_before,
        );
        // Any reopening: one before V68 recorded no previous resolution and is still a reopening here.
        f.and(
            text!(
                "exists (select e.id from t_issue_triage_event e where e.issue_id = i.id and e.origin = '{REOPENING}' and {reopened})"
            , REOPENING, reopened),
            values,
        );
    }
}

/// Severity's declaration order, unknown values last — `IssueOrdering.MOST_SEVERE_FIRST`. Read from
/// `t_issue.severity_rank`, the stored column V7 generates from this very expression, so that the backlog's
/// order is an index's (`idx_issue_state_rank_seen`) instead of a sort of every matching row per page — the
/// load test's first finding. [`severity_rank_expression`] is what the migration must spell.
const SEVERITY_RANK: &str = "i.severity_rank";

/// The expression V7 stores in `severity_rank`, from [`Severity::ALL`]: `tests::v7_ranks_severities_in_their_order`
/// holds the migration's text to it, so a severity added to the domain cannot sort in the wrong place silently.
#[cfg(test)]
fn severity_rank_expression() -> String {
    let arms: Vec<String> = Severity::ALL
        .iter()
        .enumerate()
        .map(|(rank, s)| format!("when '{}' then {rank}", s.wire_name()))
        .collect();
    format!(
        "case severity {} else {} end",
        arms.join(" "),
        Severity::ALL.len()
    )
}

/// The tool that reported an issue, as [`IssueView::detected_by`] chooses it: the first of the three columns
/// set and not blank. `nullif(trim(…))` on each, so a blank name falls through as it does there.
const TOOL: &str =
    "coalesce(nullif(trim(i.tool_name), ''), nullif(trim(i.tool), ''), nullif(trim(i.source), ''))";

const ISSUE_COLUMNS: &str = "i.id, i.repo_id, i.container_id, i.fingerprint, i.type, i.identifier, i.package_name,
    i.package_version, i.purl, i.file_path, i.owasp_category, i.source, i.tool, i.tool_name, i.tool_version,
    i.import_source, i.severity, i.epss_score, i.cvss_score, i.cvss_vector, i.fix_state, i.fix_versions, i.link,
    i.description, i.state, i.first_seen_at, i.last_seen_at, i.resolved_at, i.resolution_seconds,
    i.first_seen_scan_id, i.last_seen_scan_id, i.times_seen, i.triage_status, i.triage_justification,
    i.triage_comment, i.triaged_by, i.triaged_at, i.triage_expires_at, i.triage_requested_status, i.line,
    i.ticket_ref, i.ticket_attached_by, i.ticket_url, i.suppressed_in_source, i.triage_rule_id,
    i.triage_requested_by, i.triage_requested_at, i.triage_approved_by, i.triage_approved_at, i.triage_approval";

fn select_issue(flag_of: &dyn Fn(&'static str) -> SqlText) -> SqlText {
    text!(
        "select {ISSUE_COLUMNS}, {} as is_kev, {} as is_direct_dependency from t_issue i",
        flag_of("i.is_kev"),
        flag_of("i.is_direct_dependency"),
        ISSUE_COLUMNS
    )
}

#[derive(sqlx::FromRow)]
struct IssueRow {
    id: i64,
    repo_id: Option<i64>,
    container_id: Option<i64>,
    fingerprint: String,
    #[sqlx(rename = "type")]
    kind: String,
    identifier: Option<String>,
    package_name: Option<String>,
    package_version: Option<String>,
    purl: Option<String>,
    file_path: Option<String>,
    owasp_category: Option<String>,
    source: Option<String>,
    tool: Option<String>,
    tool_name: Option<String>,
    tool_version: Option<String>,
    import_source: Option<String>,
    severity: Option<String>,
    epss_score: Option<f64>,
    is_kev: i64,
    cvss_score: Option<f64>,
    cvss_vector: Option<String>,
    fix_state: Option<String>,
    fix_versions: Option<String>,
    link: Option<String>,
    description: Option<String>,
    state: String,
    first_seen_at: time::OffsetDateTime,
    last_seen_at: time::OffsetDateTime,
    resolved_at: Option<time::OffsetDateTime>,
    resolution_seconds: Option<i64>,
    first_seen_scan_id: Option<i64>,
    last_seen_scan_id: Option<i64>,
    times_seen: i32,
    triage_status: String,
    triage_justification: Option<String>,
    triage_comment: Option<String>,
    triaged_by: Option<String>,
    triaged_at: Option<time::OffsetDateTime>,
    triage_expires_at: Option<time::OffsetDateTime>,
    triage_requested_status: Option<String>,
    is_direct_dependency: Option<i64>,
    line: Option<i32>,
    ticket_ref: Option<String>,
    ticket_attached_by: Option<String>,
    ticket_url: Option<String>,
    suppressed_in_source: Option<String>,
    triage_rule_id: Option<i64>,
    triage_requested_by: Option<String>,
    triage_requested_at: Option<time::OffsetDateTime>,
    triage_approved_by: Option<String>,
    triage_approved_at: Option<time::OffsetDateTime>,
    triage_approval: Option<String>,
}

impl From<IssueRow> for IssueView {
    fn from(r: IssueRow) -> Self {
        Self {
            id: r.id,
            repo_id: r.repo_id,
            container_id: r.container_id,
            fingerprint: r.fingerprint,
            kind: Lenient::read(r.kind),
            identifier: r.identifier,
            package_name: r.package_name,
            package_version: r.package_version,
            purl: r.purl,
            file_path: r.file_path,
            owasp_category: r.owasp_category,
            source: r.source,
            tool: r.tool,
            tool_name: r.tool_name,
            tool_version: r.tool_version,
            import_source: r.import_source,
            severity: r.severity.map(Lenient::read),
            epss_score: r.epss_score,
            is_kev: flag(r.is_kev),
            cvss_score: r.cvss_score,
            cvss_vector: r.cvss_vector,
            fix_state: r.fix_state,
            fix_versions: r.fix_versions,
            link: r.link,
            description: r.description,
            state: Lenient::read(r.state),
            first_seen_at: r.first_seen_at.into(),
            last_seen_at: r.last_seen_at.into(),
            resolved_at: r.resolved_at.map(Instant::from),
            resolution_seconds: r.resolution_seconds,
            first_seen_scan_id: r.first_seen_scan_id,
            last_seen_scan_id: r.last_seen_scan_id,
            times_seen: r.times_seen,
            triage_status: Lenient::read(r.triage_status),
            triage_justification: r.triage_justification,
            triage_comment: r.triage_comment,
            triaged_by: r.triaged_by,
            triaged_at: r.triaged_at.map(Instant::from),
            triage_expires_at: r.triage_expires_at.map(Instant::from),
            triage_requested_status: r.triage_requested_status.map(Lenient::read),
            is_direct_dependency: r.is_direct_dependency.map(flag),
            line: r.line,
            ticket_ref: r.ticket_ref,
            ticket_attached_by: r.ticket_attached_by,
            ticket_url: r.ticket_url,
            suppressed_in_source: r.suppressed_in_source,
            triage_rule_id: r.triage_rule_id,
            triage_requested_by: r.triage_requested_by,
            triage_requested_at: r.triage_requested_at.map(Instant::from),
            triage_approved_by: r.triage_approved_by,
            triage_approved_at: r.triage_approved_at.map(Instant::from),
            triage_approval: r.triage_approval,
        }
    }
}

/// The `order by` a page is read in — only ever one of these texts, never the request's: the column comes from a
/// closed enumeration. An empty value goes last whichever the direction, as MySQL would put it first and
/// PostgreSQL last; the id settles ties so that a page boundary never moves between two reads.
fn order_by(order: BacklogOrder) -> SqlText {
    let column = match order.by {
        BacklogSort::Severity => {
            // The index's order (`idx_issue_state_rank_seen`); reversed, the least severe first.
            return if order.descending {
                text!(
                    "{SEVERITY_RANK} desc, i.last_seen_at desc, i.id desc",
                    SEVERITY_RANK
                )
            } else {
                text!(
                    "{SEVERITY_RANK} asc, i.last_seen_at desc, i.id desc",
                    SEVERITY_RANK
                )
            };
        }
        BacklogSort::Identifier => "i.identifier",
        BacklogSort::FirstSeen => "i.first_seen_at",
        BacklogSort::LastSeen => "i.last_seen_at",
        // The name the screen shows (`IssueView::detected_by`): the reported name, else the tool, else the source.
        BacklogSort::Tool => "coalesce(i.tool_name, i.tool, i.source)",
        BacklogSort::Epss => "i.epss_score",
        BacklogSort::Cvss => "i.cvss_score",
        BacklogSort::TimesSeen => "i.times_seen",
    };
    let direction = if order.descending { "desc" } else { "asc" };
    text!(
        "case when {column} is null then 1 else 0 end asc, {column} {direction}, i.id {direction}",
        column,
        direction
    )
}

/// One page of the backlog, most severe first, then the most recently seen, then by id — and how many
/// issues the same filters match.
pub async fn page(
    db: &Database,
    query: &BacklogQuery,
    visible: &Visibility,
    now: Instant,
    sla: &RemediationSla,
) -> Result<(Vec<IssueView>, i64)> {
    // Asking for the overdue measures lateness against the windows in force now.
    let overdue_before = if query.overdue {
        sla.overdue_thresholds(now)
    } else {
        BTreeMap::new()
    };
    let (rows, total): (Vec<IssueRow>, i64) = on!(db, |pool, engine| {
        let flag_of = |column: &'static str| engine.flag(column);
        let f = filters(query, visible, &overdue_before, &flag_of);
        let clause = f.clause();
        let page_sql = text!(
            "{} {clause} order by {} limit ? offset ?",
            select_issue(&flag_of),
            order_by(query.order),
            clause
        );
        let page_text = engine.sql(&page_sql);
        let rows = bind_values!(sqlx::query_as::<_, IssueRow>(&page_text), &f.values)
            .bind(i64::from(query.window.limit))
            .bind(i64::from(query.window.first_row()))
            .fetch_all(pool)
            .await?;
        let count_sql = text!(
            "select {} from t_issue i {clause}",
            engine.as_bigint("count(i.id)"),
            clause
        );
        let count_text = engine.sql(&count_sql);
        let total: i64 = bind_values!(sqlx::query_scalar(&count_text), &f.values)
            .fetch_one(pool)
            .await?;
        (rows, total)
    });
    Ok((rows.into_iter().map(IssueView::from).collect(), total))
}

/// One issue, whoever may see it — the route asks the visibility of its target.
pub async fn find(db: &Database, id: IssueId) -> Result<Option<IssueView>> {
    let row: Option<IssueRow> = on!(db, |pool, engine| {
        let flag_of = |column: &'static str| engine.flag(column);
        let sql = text!("{} where i.id = ?", select_issue(&flag_of));
        sqlx::query_as::<_, IssueRow>(&engine.sql(&sql))
            .bind(id.0)
            .fetch_optional(pool)
            .await?
    });
    Ok(row.map(IssueView::from))
}

/// A repository's open issues, whoever may see them — what the OWASP report's model is shown, the route
/// having refused a repository its caller does not see. In Java's read order (type, identifier, id); the
/// caller sorts them by risk.
pub async fn open_of_repository(db: &Database, repository: RepositoryId) -> Result<Vec<IssueView>> {
    let rows: Vec<IssueRow> = on!(db, |pool, engine| {
        let flag_of = |column: &'static str| engine.flag(column);
        let sql = text!(
            "{} where i.repo_id = ? and i.state = 'open' order by i.type asc, i.identifier asc, i.id asc",
            select_issue(&flag_of)
        );
        sqlx::query_as::<_, IssueRow>(&engine.sql(&sql))
            .bind(repository.0)
            .fetch_all(pool)
            .await?
    });
    Ok(rows.into_iter().map(IssueView::from).collect())
}

/// How many issues a backlog query lists for `visible` — the list's own filters, so a figure on a link and
/// the length of the list it opens cannot drift apart. Never asks the overdue windows.
pub async fn count(db: &Database, query: &BacklogQuery, visible: &Visibility) -> Result<i64> {
    let none = BTreeMap::new();
    on!(db, |pool, engine| {
        let flag_of = |column: &'static str| engine.flag(column);
        let f = filters(query, visible, &none, &flag_of);
        let sql = text!(
            "select {} from t_issue i {}",
            engine.as_bigint("count(i.id)"),
            f.clause()
        );
        let text = engine.sql(&sql);
        Ok(bind_values!(sqlx::query_scalar(&text), &f.values)
            .fetch_one(pool)
            .await?)
    })
}

/// The issues of `ids` that exist, in the order named — what a decision answers with, read after its
/// commit. At most a backlog page's 500, inside every engine's bind limit.
pub async fn find_all(db: &Database, ids: &[IssueId]) -> Result<Vec<IssueView>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let rows: Vec<IssueRow> = on!(db, |pool, engine| {
        let flag_of = |column: &'static str| engine.flag(column);
        let sql = text!(
            "{} where i.id in ({})",
            select_issue(&flag_of),
            crate::marks(ids.len())
        );
        let text = engine.sql(&sql);
        let mut query = sqlx::query_as::<_, IssueRow>(&text);
        for id in ids {
            query = query.bind(id.0);
        }
        query.fetch_all(pool).await?
    });
    let mut by_id: BTreeMap<i64, IssueView> = rows
        .into_iter()
        .map(|row| (row.id, IssueView::from(row)))
        .collect();
    Ok(ids.iter().filter_map(|id| by_id.remove(&id.0)).collect())
}

#[derive(sqlx::FromRow)]
struct SightingRow {
    scan_id: i64,
    status: String,
    branch: String,
    version: Option<String>,
    scanned_at: time::OffsetDateTime,
    severity: Option<String>,
}

/// The scans that observed the issue, newest first, at most a hundred.
pub async fn sightings(db: &Database, issue_id: IssueId) -> Result<Vec<Sighting>> {
    let rows: Vec<SightingRow> = on!(db, |pool, engine| {
        sqlx::query_as::<_, SightingRow>(&engine.sql(
            "select s.id as scan_id, s.status, s.branch, s.version, s.created_at as scanned_at, f.severity
               from t_finding f join t_scan s on s.id = f.scan_id
              where f.issue_id = ?
              order by s.created_at desc, s.id desc limit ?",
        ))
        .bind(issue_id.0)
        .bind(MAX_SIGHTINGS)
        .fetch_all(pool)
        .await?
    });
    Ok(rows
        .into_iter()
        .map(|r| Sighting {
            scan_id: r.scan_id,
            status: Lenient::read(r.status),
            branch: r.branch,
            version: r.version,
            scanned_at: r.scanned_at.into(),
            severity: r.severity.map(Lenient::read),
        })
        .collect())
}

#[derive(sqlx::FromRow)]
struct DecisionRow {
    from_status: Option<String>,
    to_status: Option<String>,
    justification: Option<String>,
    comment: Option<String>,
    actor: Option<String>,
    origin: Option<String>,
    occurred_at: Option<time::OffsetDateTime>,
    expires_at: Option<time::OffsetDateTime>,
    scan_id: Option<i64>,
    previous_resolved_at: Option<time::OffsetDateTime>,
    requested_status: Option<String>,
    rule_id: Option<i64>,
}

/// Identifiers to one `in (…)`: far under both engines' parameter limits.
const DECISIONS_BATCH: usize = 1_000;

/// The tools that reported an issue `visible` permits — the backlog's `tool` filter's choices, each once,
/// in alphabetical order, case aside.
pub async fn tools(db: &Database, visible: &Visibility) -> Result<Vec<String>> {
    let narrowing = visible
        .as_filter()
        .map(|targets| {
            text!(
                "where {}",
                targets_in("i.repo_id", "i.container_id", targets)
            )
        })
        .unwrap_or_default();
    let names: Vec<Option<String>> = on!(db, |pool, engine| {
        sqlx::query_scalar(&engine.sql(&text!(
            "select distinct {TOOL} from t_issue i {narrowing}",
            TOOL,
            narrowing
        )))
        .fetch_all(pool)
        .await?
    });
    let mut names: Vec<String> = names.into_iter().flatten().collect();
    names.sort_by_key(|name| name.to_lowercase());
    names.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    Ok(names)
}

/// A target's open issues of one type still under review, by id after `after`, at most `limit` — what a
/// standing triage rule's preview reads its glob over (`TriageRuleService.matches`).
pub async fn under_review_after(
    db: &Database,
    target: ScanTarget,
    kind: &str,
    after: i64,
    limit: i64,
) -> Result<Vec<IssueView>> {
    let column = match target {
        ScanTarget::Repository(_) => "i.repo_id",
        ScanTarget::Container(_) => "i.container_id",
    };
    let rows: Vec<IssueRow> = on!(db, |pool, engine| {
        let flag_of = |column: &'static str| engine.flag(column);
        let sql = text!(
            "{} where {column} = ? and i.type = ? and i.state = ? and i.triage_status = ? and i.id > ?
              order by i.id asc limit ?", select_issue(&flag_of), column);
        sqlx::query_as::<_, IssueRow>(&engine.sql(&sql))
            .bind(target.id())
            .bind(kind)
            .bind(IssueState::Open.wire_name())
            .bind(TriageStatus::UnderReview.wire_name())
            .bind(after)
            .bind(limit)
            .fetch_all(pool)
            .await?
    });
    Ok(rows.into_iter().map(IssueView::from).collect())
}

/// One target's issues as the screens read them, most severe first, at most [`MAX_EXPORTED`] — in one state
/// (`open`, `resolved`) or every one. What the complete exports are written from.
pub async fn of_target(
    db: &Database,
    target: ScanTarget,
    state: Option<&str>,
) -> Result<Vec<IssueView>> {
    let column = match target {
        ScanTarget::Repository(_) => "i.repo_id",
        ScanTarget::Container(_) => "i.container_id",
    };
    let rows: Vec<IssueRow> = on!(db, |pool, engine| {
        let flag_of = |column: &'static str| engine.flag(column);
        let state_clause = if state.is_some() {
            " and i.state = ?"
        } else {
            ""
        };
        let sql = text!(
            "{} where {column} = ?{state_clause} order by {SEVERITY_RANK} asc, i.id asc limit ?",
            select_issue(&flag_of),
            column,
            state_clause,
            SEVERITY_RANK
        );
        let sql = engine.sql(&sql);
        let mut query = sqlx::query_as::<_, IssueRow>(&sql).bind(target.id());
        if let Some(state) = state {
            query = query.bind(state);
        }
        query.bind(MAX_EXPORTED).fetch_all(pool).await?
    });
    Ok(rows.into_iter().map(IssueView::from).collect())
}

/// The triage transitions of each of `issues`, oldest first — one statement per thousand issues, not one
/// per issue. An issue never triaged has no entry.
pub async fn decisions_of(
    db: &Database,
    issues: &[i64],
) -> Result<HashMap<i64, Vec<TriageDecision>>> {
    let mut by_issue: HashMap<i64, Vec<TriageDecision>> = HashMap::new();
    for batch in issues.chunks(DECISIONS_BATCH) {
        let marks = crate::marks(batch.len());
        let text = text!(
            "select issue_id, from_status, to_status, justification, comment, actor, origin, occurred_at,
                    expires_at, scan_id, previous_resolved_at, requested_status, rule_id
               from t_issue_triage_event where issue_id in ({marks}) order by occurred_at asc, id asc"
        , marks);
        let rows: Vec<(i64, DecisionRow)> = on!(db, |pool, engine| {
            let sql = engine.sql(&text);
            let mut query = sqlx::query_as::<_, IssueDecisionRow>(&sql);
            for id in batch {
                query = query.bind(*id);
            }
            query
                .fetch_all(pool)
                .await?
                .into_iter()
                .map(|row| (row.issue_id, row.decision))
                .collect()
        });
        for (issue, row) in rows {
            by_issue
                .entry(issue)
                .or_default()
                .push(TriageDecision::from(row));
        }
    }
    Ok(by_issue)
}

#[derive(sqlx::FromRow)]
struct IssueDecisionRow {
    issue_id: i64,
    #[sqlx(flatten)]
    decision: DecisionRow,
}

impl From<DecisionRow> for TriageDecision {
    fn from(r: DecisionRow) -> Self {
        Self {
            from_status: r.from_status.map(Lenient::read),
            to_status: r.to_status.map(Lenient::read),
            justification: r.justification,
            comment: r.comment,
            actor: r.actor,
            origin: r.origin,
            occurred_at: r.occurred_at.map(Instant::from),
            expires_at: r.expires_at.map(Instant::from),
            scan_id: r.scan_id,
            version: None,
            previous_resolved_at: r.previous_resolved_at.map(Instant::from),
            requested_status: r.requested_status.map(Lenient::read),
            rule_id: r.rule_id,
        }
    }
}

/// Every triage transition of the issue, oldest first.
pub async fn decisions(db: &Database, issue_id: i64) -> Result<Vec<TriageDecision>> {
    let rows: Vec<DecisionRow> = on!(db, |pool, engine| {
        sqlx::query_as::<_, DecisionRow>(&engine.sql(
            "select from_status, to_status, justification, comment, actor, origin, occurred_at, expires_at, scan_id,
                    previous_resolved_at, requested_status, rule_id
               from t_issue_triage_event where issue_id = ? order by occurred_at asc, id asc",
        ))
        .bind(issue_id)
        .fetch_all(pool)
        .await?
    });
    Ok(rows.into_iter().map(TriageDecision::from).collect())
}

#[cfg(test)]
mod tests {
    use super::severity_rank_expression;

    /// The stored rank is the order the backlog promises: V7's generated expression is the one built from
    /// `Severity::ALL`, character for character once the whitespace is folded. A severity added, renamed or
    /// moved in the domain fails here until a migration regenerates the column.
    #[test]
    fn v7_ranks_severities_in_their_order() {
        let migration = include_str!("../../schema/common/V7__issue_severity_rank.sql");
        let statements: String = migration
            .lines()
            .filter(|line| !line.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join(" ");
        let folded = statements.split_whitespace().collect::<Vec<_>>().join(" ");
        let expected = format!(
            "alter table t_issue add column severity_rank integer generated always as ({}) stored;",
            severity_rank_expression()
        );
        assert!(
            folded.contains(&expected),
            "V7 must store `{}`; it reads:\n{folded}",
            severity_rank_expression()
        );
    }
}
