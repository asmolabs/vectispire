//! What `GET /api/v1/issues` can ask for, read and refused as Java's `IssueQueryService` reads it —
//! **an external contract**: the parameter names, the defaults, the clamps and the sentences.
//!
//! The query string becomes a [`BacklogQuery`] at the edge; storage receives it with the caller's
//! visibility beside it, never inside it — a filter the request supplies is a filter the request can
//! omit.

use crate::issue::{FindingType, IssueState, Severity};
use crate::query_param::{self, Unconvertible};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::text::java_trim;

/// The page ceiling. A larger `limit` is brought within, not refused — Java's rule on this route.
pub const MAX_PAGE_SIZE: i32 = 500;
/// The longest `search` term (`BoundedText.SEARCH_MAX`), in UTF-16 units.
const SEARCH_MAX: usize = 500;
/// The longest `identifier`: the column's length.
const IDENTIFIER_MAX: usize = 255;
/// The longest `tool`: the widest of the columns it is compared with (`tool`).
const TOOL_MAX: usize = 200;

pub use vectispire_contracts::backlog_query::OWASP_CATEGORIES;

/// The query string as it arrives: every parameter a text, read by [`BacklogQuery::parse`].
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BacklogParams {
    pub state: Option<String>,
    pub severity: Option<String>,
    #[serde(rename = "type")]
    pub kind: Option<String>,
    pub triage_status: Option<String>,
    pub repository_id: Option<String>,
    pub container_id: Option<String>,
    pub project_id: Option<String>,
    pub solution_id: Option<String>,
    pub only_direct: Option<String>,
    pub is_kev: Option<String>,
    pub overdue: Option<String>,
    pub unsettled: Option<String>,
    pub search: Option<String>,
    pub identifier: Option<String>,
    pub tool: Option<String>,
    pub limit: Option<String>,
    pub offset: Option<String>,
    pub owasp_category: Option<String>,
    pub open_at: Option<String>,
    pub first_seen_from: Option<String>,
    pub first_seen_to: Option<String>,
    pub resolved_from: Option<String>,
    pub resolved_to: Option<String>,
    pub reopened_from: Option<String>,
    pub reopened_to: Option<String>,
    /// The column a page is read in order of — [`BacklogSort`]'s wire names, a leading `-` for descending.
    /// Absent: most severe first, then the most recently seen.
    pub sort: Option<String>,
}

/// Where the OWASP grid places an issue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwaspPlacement {
    /// One category: the finding types placed there, or a SAST finding declaring it.
    In(&'static str),
    /// Any of the ten.
    Anywhere,
}

impl OwaspPlacement {
    /// The types the grid places in a category by their type alone (`OwaspCoverage.BY_TYPE`).
    #[must_use]
    pub fn types_placed(self) -> Vec<FindingType> {
        const BY_TYPE: [(FindingType, &str); 4] = [
            (FindingType::Iac, "A05"),
            (FindingType::Vulnerability, "A06"),
            (FindingType::Eol, "A06"),
            (FindingType::Secret, "A07"),
        ];
        let mut types: Vec<FindingType> = BY_TYPE
            .iter()
            .filter(|(_, category)| match self {
                Self::In(asked) => *category == asked,
                Self::Anywhere => true,
            })
            .map(|(kind, _)| *kind)
            .collect();
        types.sort_by_key(|t| t.wire_name());
        types
    }

    /// The type that declares its own category (`OwaspCoverage.DECLARES_ITS_CATEGORY`).
    pub const DECLARING: FindingType = FindingType::Sast;

    /// Every finding type whose issues carry a declared `owasp_category` column (`sast`, `plugin`, `imported`).
    pub const DECLARING_TYPES: [FindingType; 3] = [
        FindingType::Sast,
        FindingType::Plugin,
        FindingType::Imported,
    ];
}

/// The dates of an issue's life the weekly view drills into: each a bound in UTC, `_to` days included,
/// so a `before` is the next midnight, excluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Lifetime {
    pub open_at: Option<Instant>,
    pub first_seen_from: Option<Instant>,
    pub first_seen_before: Option<Instant>,
    pub resolved_from: Option<Instant>,
    pub resolved_before: Option<Instant>,
    pub reopened_from: Option<Instant>,
    pub reopened_before: Option<Instant>,
}

impl Lifetime {
    fn asks_anything(&self) -> bool {
        *self != Self::default()
    }
}

/// The page asked: `limit` clamped to 1–500, `offset` at least 0 — and the rows cut from the page the
/// offset falls in (`PageRequest.of(offset / limit, limit)`), so an offset between two boundaries
/// answers the page that contains it while the answer still says the offset asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BacklogWindow {
    pub limit: u32,
    pub offset: u32,
}

impl BacklogWindow {
    /// The first row the database is asked for.
    #[must_use]
    pub const fn first_row(self) -> u32 {
        (self.offset / self.limit) * self.limit
    }
}

/// A backlog request, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BacklogQuery {
    /// `None`: every state.
    pub state: Option<IssueState>,
    pub severity: Option<Severity>,
    pub kind: Option<FindingType>,
    /// Compared as sent, untrimmed — Java's: `triage_status=AFFECTED` matches nothing, and is not refused.
    pub triage_status: Option<String>,
    pub repository: Option<i64>,
    pub container: Option<i64>,
    pub project: Option<i64>,
    pub solution: Option<i64>,
    pub only_direct: bool,
    pub only_kev: bool,
    pub overdue: bool,
    /// Settled triage left out — asked by `unsettled`, and by `overdue` (a dismissed issue is not late).
    pub exclude_settled: bool,
    /// Matched as a substring of the identifier, the package or the file path, case aside.
    pub search: Option<String>,
    /// Matched exactly, case aside.
    pub identifier: Option<String>,
    /// The tool that reported the issue ([`crate::issue_view::IssueView::detected_by`]), matched exactly,
    /// case aside.
    pub tool: Option<String>,
    pub window: BacklogWindow,
    pub owasp: Option<OwaspPlacement>,
    pub lifetime: Lifetime,
    pub order: BacklogOrder,
}

/// What a page of the backlog can be read in order of. Each is a column of `t_issue`: the deadline is not one —
/// it depends on the remediation windows in force — and the target's name lives in another table, so neither is
/// offered rather than sorted wrongly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BacklogSort {
    /// Most severe first, then the most recently seen — the order the backlog always had.
    #[default]
    Severity,
    Identifier,
    FirstSeen,
    LastSeen,
    Tool,
    Epss,
    Cvss,
    TimesSeen,
}

impl BacklogSort {
    pub const ALL: [Self; 8] = [
        Self::Severity,
        Self::Identifier,
        Self::FirstSeen,
        Self::LastSeen,
        Self::Tool,
        Self::Epss,
        Self::Cvss,
        Self::TimesSeen,
    ];

    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Severity => "severity",
            Self::Identifier => "identifier",
            Self::FirstSeen => "first_seen",
            Self::LastSeen => "last_seen",
            Self::Tool => "tool",
            Self::Epss => "epss",
            Self::Cvss => "cvss",
            Self::TimesSeen => "times_seen",
        }
    }
}

/// The column and the direction. Descending on severity reads the least severe first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BacklogOrder {
    pub by: BacklogSort,
    pub descending: bool,
}

fn order(raw: Option<&str>) -> Result<BacklogOrder, BacklogQueryError> {
    let Some(raw) = raw.map(java_trim).filter(|r| !r.is_empty()) else {
        return Ok(BacklogOrder::default());
    };
    let (descending, name) = raw
        .strip_prefix('-')
        .map_or((false, raw), |rest| (true, rest));
    BacklogSort::ALL
        .into_iter()
        .find(|s| s.wire_name() == name.to_lowercase())
        .map(|by| BacklogOrder { by, descending })
        .ok_or_else(|| BacklogQueryError::Sort(raw.to_owned()))
}

/// Why a backlog request was refused: a 400 carrying Java's sentence.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BacklogQueryError {
    #[error(transparent)]
    Unconvertible(#[from] Unconvertible),
    #[error("Unknown state \"{0}\". Expected open, resolved or all.")]
    State(String),
    #[error("Unknown severity \"{0}\". Expected one of: {list}.", list = wire_list(Severity::ALL))]
    Severity(String),
    #[error("Unknown finding type \"{0}\". Expected one of: {list}.", list = wire_list(FindingType::ALL))]
    FindingType(String),
    #[error("Unknown OWASP category \"{0}\". Expected one of: {list}, or any.", list = OWASP_CATEGORIES.join(", "))]
    OwaspCategory(String),
    #[error("{0} is longer than {1} characters.")]
    TooLong(&'static str, usize),
    #[error("{0} must be a date between 1970 and 9998.")]
    YearOutOfRange(&'static str),
    #[error("{0} must be an ISO date, YYYY-MM-DD: \"{1}\".")]
    NotADate(&'static str, String),
    #[error("{0}_to comes before {0}_from.")]
    Disordered(&'static str),
    #[error("Unknown sort \"{0}\". Expected one of: {list}, each with a leading - to reverse it.", list = BacklogSort::ALL.map(BacklogSort::wire_name).join(", "))]
    Sort(String),
}

fn wire_list<T: std::fmt::Display>(values: &[T]) -> String {
    values
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// `isBlank`.
fn blank(value: Option<&str>) -> bool {
    vectispire_kernel::text::non_blank(value).is_none()
}

impl BacklogQuery {
    pub fn parse(params: &BacklogParams) -> Result<Self, BacklogQueryError> {
        let lifetime = lifetime(params)?;
        let asks_dates = lifetime.asks_anything();
        let unsettled = query_param::boolean("unsettled", params.unsettled.as_deref())?;
        let overdue = query_param::boolean("overdue", params.overdue.as_deref())?;
        let limit = query_param::int("limit", params.limit.as_deref(), 50)?.clamp(1, MAX_PAGE_SIZE);
        let offset = query_param::int("offset", params.offset.as_deref(), 0)?.max(0);
        Ok(Self {
            state: state(params.state.as_deref(), asks_dates)?,
            severity: severity(params.severity.as_deref())?,
            kind: finding_type(params.kind.as_deref())?,
            triage_status: params.triage_status.clone().filter(|s| !blank(Some(s))),
            repository: query_param::long("repository_id", params.repository_id.as_deref())?,
            container: query_param::long("container_id", params.container_id.as_deref())?,
            project: query_param::long("project_id", params.project_id.as_deref())?,
            solution: query_param::long("solution_id", params.solution_id.as_deref())?,
            only_direct: query_param::boolean("only_direct", params.only_direct.as_deref())?,
            only_kev: query_param::boolean("is_kev", params.is_kev.as_deref())?,
            overdue,
            exclude_settled: overdue || unsettled,
            search: bounded(params.search.as_deref(), SEARCH_MAX, "search")?,
            identifier: bounded(params.identifier.as_deref(), IDENTIFIER_MAX, "identifier")?,
            tool: bounded(params.tool.as_deref(), TOOL_MAX, "tool")?,
            window: BacklogWindow {
                limit: u32::try_from(limit).unwrap_or(1),
                offset: u32::try_from(offset).unwrap_or(0),
            },
            owasp: owasp(params.owasp_category.as_deref())?,
            lifetime,
            order: order(params.sort.as_deref())?,
        })
    }
}

fn state(raw: Option<&str>, asks_dates: bool) -> Result<Option<IssueState>, BacklogQueryError> {
    let Some(raw) = raw.filter(|r| !blank(Some(r))) else {
        return Ok((!asks_dates).then_some(IssueState::Open));
    };
    let value = java_trim(raw).to_lowercase();
    if value == "all" {
        return Ok(None);
    }
    IssueState::from_wire(&value)
        .map(Some)
        .ok_or_else(|| BacklogQueryError::State(java_trim(raw).to_owned()))
}

fn severity(raw: Option<&str>) -> Result<Option<Severity>, BacklogQueryError> {
    raw.filter(|r| !blank(Some(r)))
        .map(|raw| {
            Severity::from_wire(&java_trim(raw).to_lowercase())
                .ok_or_else(|| BacklogQueryError::Severity(java_trim(raw).to_owned()))
        })
        .transpose()
}

fn finding_type(raw: Option<&str>) -> Result<Option<FindingType>, BacklogQueryError> {
    raw.filter(|r| !blank(Some(r)))
        .map(|raw| {
            FindingType::from_wire(&java_trim(raw).to_lowercase())
                .ok_or_else(|| BacklogQueryError::FindingType(java_trim(raw).to_owned()))
        })
        .transpose()
}

fn owasp(raw: Option<&str>) -> Result<Option<OwaspPlacement>, BacklogQueryError> {
    let Some(raw) = raw.filter(|r| !blank(Some(r))) else {
        return Ok(None);
    };
    let value = java_trim(raw).to_uppercase();
    if value == "ANY" {
        return Ok(Some(OwaspPlacement::Anywhere));
    }
    OWASP_CATEGORIES
        .iter()
        .find(|c| **c == value)
        .map(|c| Some(OwaspPlacement::In(c)))
        .ok_or_else(|| BacklogQueryError::OwaspCategory(java_trim(raw).to_owned()))
}

/// `BoundedText.optional`: trimmed (`String.trim`), `None` when empty, refused past `max` UTF-16 units.
fn bounded(
    raw: Option<&str>,
    max: usize,
    what: &'static str,
) -> Result<Option<String>, BacklogQueryError> {
    let trimmed = java_trim(raw.unwrap_or_default());
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.encode_utf16().count() > max {
        return Err(BacklogQueryError::TooLong(what, max));
    }
    Ok(Some(trimmed.to_owned()))
}

fn lifetime(params: &BacklogParams) -> Result<Lifetime, BacklogQueryError> {
    let lifetime = Lifetime {
        open_at: day(params.open_at.as_deref(), "open_at", 1)?,
        first_seen_from: day(params.first_seen_from.as_deref(), "first_seen_from", 0)?,
        first_seen_before: day(params.first_seen_to.as_deref(), "first_seen_to", 1)?,
        resolved_from: day(params.resolved_from.as_deref(), "resolved_from", 0)?,
        resolved_before: day(params.resolved_to.as_deref(), "resolved_to", 1)?,
        reopened_from: day(params.reopened_from.as_deref(), "reopened_from", 0)?,
        reopened_before: day(params.reopened_to.as_deref(), "reopened_to", 1)?,
    };
    ordered(
        "first_seen",
        lifetime.first_seen_from,
        lifetime.first_seen_before,
    )?;
    ordered("resolved", lifetime.resolved_from, lifetime.resolved_before)?;
    ordered("reopened", lifetime.reopened_from, lifetime.reopened_before)?;
    Ok(lifetime)
}

fn ordered(
    name: &'static str,
    from: Option<Instant>,
    before: Option<Instant>,
) -> Result<(), BacklogQueryError> {
    match (from, before) {
        (Some(from), Some(before)) if from >= before => Err(BacklogQueryError::Disordered(name)),
        _ => Ok(()),
    }
}

/// An ISO date (`LocalDate.parse`, strict), as the midnight `days_after` days later in UTC.
fn day(
    raw: Option<&str>,
    name: &'static str,
    days_after: i64,
) -> Result<Option<Instant>, BacklogQueryError> {
    let Some(raw) = raw.filter(|r| !blank(Some(r))) else {
        return Ok(None);
    };
    let text = java_trim(raw);
    let not_a_date = || BacklogQueryError::NotADate(name, text.to_owned());
    let (year, month, day) = iso_date(text).ok_or_else(not_a_date)?;
    if !(1970..=9998).contains(&year) {
        return Err(BacklogQueryError::YearOutOfRange(name));
    }
    let month = u8::try_from(month).ok().ok_or_else(not_a_date)?;
    let day = u8::try_from(day).ok().ok_or_else(not_a_date)?;
    let midnight = Instant::utc(
        i32::try_from(year).map_err(|_| not_a_date())?,
        month,
        day,
        0,
        0,
        0,
    )
    .ok_or_else(not_a_date)?;
    Ok(Some(
        midnight + vectispire_kernel::instant::Duration::days(days_after),
    ))
}

/// `ISO_LOCAL_DATE`'s shape: a year of four digits — more only behind a sign —, then two-digit month
/// and day. Whether the date exists is the calendar's to say.
fn iso_date(text: &str) -> Option<(i64, u32, u32)> {
    let (sign, rest) = match text.as_bytes().first() {
        Some(b'+') => (1, &text[1..]),
        Some(b'-') => (-1, &text[1..]),
        _ => (1, text),
    };
    let mut parts = rest.splitn(3, '-');
    let (year, month, day) = (parts.next()?, parts.next()?, parts.next()?);
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    let signed = text.starts_with(['+', '-']);
    let year_ok = digits(year) && (4..=9).contains(&year.len()) && (year.len() == 4 || signed);
    if !year_ok || !digits(month) || month.len() != 2 || !digits(day) || day.len() != 2 {
        return None;
    }
    Some((
        sign * year.parse::<i64>().ok()?,
        month.parse().ok()?,
        day.parse().ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(pairs: &[(&str, &str)]) -> Result<BacklogQuery, String> {
        let query: String = pairs
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("&");
        let params: BacklogParams = serde_json::from_value(serde_json::Value::Object(
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), serde_json::Value::String((*v).to_owned())))
                .collect(),
        ))
        .map_err(|e| format!("{query}: {e}"))?;
        BacklogQuery::parse(&params).map_err(|e| e.to_string())
    }

    #[test]
    fn the_sorts_are_the_ones_the_interface_offers() {
        assert_eq!(
            BacklogSort::ALL.map(BacklogSort::wire_name),
            vectispire_contracts::backlog_query::BACKLOG_SORTS
        );
    }

    #[test]
    fn a_sort_names_a_column_a_leading_minus_reverses_it_and_anything_else_is_refused() {
        assert_eq!(parse(&[]).expect("valid").order, BacklogOrder::default());
        assert_eq!(
            parse(&[("sort", "-first_seen")]).expect("valid").order,
            BacklogOrder {
                by: BacklogSort::FirstSeen,
                descending: true
            }
        );
        assert_eq!(
            parse(&[("sort", " EPSS ")]).expect("valid").order,
            BacklogOrder {
                by: BacklogSort::Epss,
                descending: false
            }
        );
        // Never a column of the request's choosing: what is not listed is a 400 naming what is.
        let refused = parse(&[("sort", "id; drop table t_issue")]).expect_err("refused");
        assert!(
            refused.contains("Unknown sort") && refused.contains("first_seen"),
            "{refused}"
        );
    }

    #[test]
    fn the_defaults_are_the_open_backlog_fifty_at_a_time() {
        let query = parse(&[]).expect("valid");
        assert_eq!(query.state, Some(IssueState::Open));
        assert_eq!(
            query.window,
            BacklogWindow {
                limit: 50,
                offset: 0
            }
        );
        assert!(!query.exclude_settled);
        assert_eq!(parse(&[("state", " ALL ")]).expect("valid").state, None);
        // A date asks about the past: every state, unless one is named.
        assert_eq!(
            parse(&[("open_at", "2026-01-04")]).expect("valid").state,
            None
        );
        assert_eq!(
            parse(&[("open_at", "2026-01-04"), ("state", "resolved")])
                .expect("valid")
                .state,
            Some(IssueState::Resolved)
        );
    }

    #[test]
    fn the_window_is_clamped_and_cut_at_its_page() {
        let query = parse(&[("limit", "100000"), ("offset", "-3")]).expect("valid");
        assert_eq!(
            query.window,
            BacklogWindow {
                limit: 500,
                offset: 0
            }
        );
        let query = parse(&[("limit", "5"), ("offset", "7")]).expect("valid");
        assert_eq!((query.window.offset, query.window.first_row()), (7, 5));
        assert_eq!(
            parse(&[("limit", "ten")]),
            Err("Failed to convert 'limit' with value: 'ten'".to_owned())
        );
    }

    #[test]
    fn unknown_values_are_refused_in_java_s_words() {
        assert_eq!(
            parse(&[("state", "opne")]),
            Err("Unknown state \"opne\". Expected open, resolved or all.".to_owned())
        );
        assert_eq!(
            parse(&[("severity", "HIGHEST")]),
            Err("Unknown severity \"HIGHEST\". Expected one of: critical, high, medium, low, negligible, unknown.".to_owned())
        );
        assert_eq!(
            parse(&[("type", "virus")]),
            Err("Unknown finding type \"virus\". Expected one of: vulnerability, secret, iac, license, eol, sast, ai_review, plugin, imported, quality.".to_owned())
        );
        assert_eq!(
            parse(&[("owasp_category", "A11")]),
            Err("Unknown OWASP category \"A11\". Expected one of: A01, A02, A03, A04, A05, A06, A07, A08, A09, A10, or any.".to_owned())
        );
        assert_eq!(
            parse(&[("severity", "HIGH")]).expect("valid").severity,
            Some(Severity::High)
        );
        assert_eq!(
            parse(&[("owasp_category", "any")]).expect("valid").owasp,
            Some(OwaspPlacement::Anywhere)
        );
    }

    #[test]
    fn texts_are_bounded_and_dates_strict() {
        assert_eq!(
            parse(&[("identifier", &"x".repeat(256))]),
            Err("identifier is longer than 255 characters.".to_owned())
        );
        assert_eq!(
            parse(&[("search", &"x".repeat(501))]),
            Err("search is longer than 500 characters.".to_owned())
        );
        assert_eq!(
            parse(&[("first_seen_from", "2026-2-03")]),
            Err("first_seen_from must be an ISO date, YYYY-MM-DD: \"2026-2-03\".".to_owned())
        );
        assert_eq!(
            parse(&[("first_seen_from", "2026-02-30")]),
            Err("first_seen_from must be an ISO date, YYYY-MM-DD: \"2026-02-30\".".to_owned())
        );
        assert_eq!(
            parse(&[("resolved_to", "1969-12-31")]),
            Err("resolved_to must be a date between 1970 and 9998.".to_owned())
        );
        assert_eq!(
            parse(&[
                ("first_seen_from", "2026-01-05"),
                ("first_seen_to", "2026-01-04")
            ]),
            Err("first_seen_to comes before first_seen_from.".to_owned())
        );
        // `_to` includes its day: the bound is the next midnight.
        let query = parse(&[
            ("first_seen_from", "2026-01-04"),
            ("first_seen_to", "2026-01-04"),
        ])
        .expect("one day");
        assert_eq!(
            query.lifetime.first_seen_before,
            Instant::utc(2026, 1, 5, 0, 0, 0)
        );
        assert_eq!(
            parse(&[("search", "  log4j ")])
                .expect("valid")
                .search
                .as_deref(),
            Some("log4j")
        );
    }

    #[test]
    fn the_grid_places_types_as_java_does() {
        assert_eq!(
            OwaspPlacement::In("A06").types_placed(),
            vec![FindingType::Eol, FindingType::Vulnerability]
        );
        assert!(OwaspPlacement::In("A01").types_placed().is_empty());
        assert_eq!(OwaspPlacement::Anywhere.types_placed().len(), 4);
    }
}
