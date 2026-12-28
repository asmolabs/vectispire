//! **The address is the backlog's filter.** `/issues?severity=high&unsettled=true` opens the list narrowed, a copied
//! link reopens the same view, and the screens that count issues — the dashboard, the tree, a project, a target,
//! the OWASP grid, the remediation plan — link to the list their figure counts rather than to the whole backlog.
//! Angular learnt each of these the hard way: "8 high" opened every issue, and a list narrowed by a link while every
//! control read "all" looked like a backlog that had lost most of its rows.
//!
//! **Read leniently, written canonically.** A value this screen does not know — an unknown severity, a garbled id,
//! a date that is no day, a range whose end comes before its start — is dropped, never sent: the server would answer
//! it with a 400, and a bad link would show an error where a list was asked for. What is written leaves every
//! default out, so a plain visit stays `/issues`.
//!
//! **Encoded twice, on purpose.** The router percent-decodes the whole query string before handing it to
//! [`BacklogFilter::from`], so a value holding `&` or `=` encoded once would split there. Each value is therefore
//! encoded, then its `%` encoded again: the router's decoding leaves the first encoding, which this reader undoes
//! after splitting. A link typed by hand with plain values reads the same.

use crate::api::BacklogFilter;
use crate::api::encoded;
use dioxus::prelude::*;
use vectispire_contracts::issue::{FindingType, Severity, TriageStatus};

/// The states the list knows; any other is the default's.
const STATES: [&str; 3] = ["open", "resolved", "all"];
/// The server's bounds (`BacklogQuery`), in characters: past them it refuses rather than cuts.
const SEARCH_MAX: usize = 500;
const IDENTIFIER_MAX: usize = 255;
const TOOL_MAX: usize = 200;
/// The years the server accepts in a date.
const YEARS: std::ops::RangeInclusive<i32> = 1970..=9998;

impl BacklogFilter {
    /// Whether a date of an issue's life is asked.
    #[must_use]
    pub fn asks_dates(&self) -> bool {
        [
            &self.open_at,
            &self.first_seen_from,
            &self.first_seen_to,
            &self.resolved_from,
            &self.resolved_to,
            &self.reopened_from,
            &self.reopened_to,
        ]
        .iter()
        .any(|d| d.is_some())
    }

    /// The state a URL leaves out: `all` when a date is asked — "open on that Sunday" is mostly issues resolved
    /// since, which `open` would hide —, `open` otherwise. The server's own default.
    #[must_use]
    pub fn default_state(&self) -> &'static str {
        if self.asks_dates() { "all" } else { "open" }
    }

    /// The filter with its state spelled out: the default's where none or an unknown one is given.
    #[must_use]
    pub fn normalized(mut self) -> Self {
        if !STATES.contains(&self.state.as_str()) {
            self.state = self.default_state().to_owned();
        }
        self
    }

    /// The part of the filter that says *whose* issues — a target, a project, a solution. The views over the
    /// backlog keep it: a project's "exploited" tab is that project's exploited issues.
    #[must_use]
    pub fn scope(&self) -> Self {
        Self {
            repository_id: self.repository_id,
            container_id: self.container_id,
            project_id: self.project_id,
            solution_id: self.solution_id,
            ..Self::default()
        }
    }

    /// The filter narrowed to `scope`'s target, project and solution, its own left as they were where `scope` has
    /// none.
    #[must_use]
    pub fn with_scope(mut self, scope: &Self) -> Self {
        self.repository_id = scope.repository_id.or(self.repository_id);
        self.container_id = scope.container_id.or(self.container_id);
        self.project_id = scope.project_id.or(self.project_id);
        self.solution_id = scope.solution_id.or(self.solution_id);
        self
    }

    /// The query string's pairs, in a fixed order, every default left out, the values not yet encoded.
    #[must_use]
    pub fn url_pairs(&self) -> Vec<(&'static str, String)> {
        let normal = self.clone().normalized();
        let mut pairs = Vec::new();
        for (name, id) in [
            ("repository_id", normal.repository_id),
            ("container_id", normal.container_id),
            ("project_id", normal.project_id),
            ("solution_id", normal.solution_id),
        ] {
            if let Some(id) = id {
                pairs.push((name, id.to_string()));
            }
        }
        if normal.state != normal.default_state() {
            pairs.push(("state", normal.state.clone()));
        }
        for (name, value) in [
            ("severity", &normal.severity),
            ("type", &normal.kind),
            ("triage_status", &normal.triage_status),
        ] {
            if let Some(value) = value {
                pairs.push((name, value.clone()));
            }
        }
        for (name, on) in [
            ("only_direct", normal.only_direct),
            ("is_kev", normal.only_kev),
            ("overdue", normal.overdue),
            ("unsettled", normal.unsettled),
        ] {
            if on {
                pairs.push((name, "true".to_owned()));
            }
        }
        if !normal.search.trim().is_empty() {
            pairs.push(("search", normal.search.trim().to_owned()));
        }
        for (name, value) in [
            ("identifier", &normal.identifier),
            ("tool", &normal.tool),
            ("owasp_category", &normal.owasp_category),
            ("open_at", &normal.open_at),
            ("first_seen_from", &normal.first_seen_from),
            ("first_seen_to", &normal.first_seen_to),
            ("resolved_from", &normal.resolved_from),
            ("resolved_to", &normal.resolved_to),
            ("reopened_from", &normal.reopened_from),
            ("reopened_to", &normal.reopened_to),
            ("sort", &normal.sort),
        ] {
            if let Some(value) = value {
                pairs.push((name, value.clone()));
            }
        }
        pairs
    }

    /// One pair of a query string, as decoded, into the filter; a value it does not know leaves the filter as it
    /// was.
    fn read_pair(&mut self, name: &str, value: &str) {
        let text = value.trim();
        match name {
            "state" => {
                let state = text.to_lowercase();
                if STATES.contains(&state.as_str()) {
                    self.state = state;
                }
            }
            "severity" => {
                if let Some(s) = Severity::from_wire(&text.to_lowercase()) {
                    self.severity = Some(s.wire_name().to_owned());
                }
            }
            "type" => {
                if let Some(t) = FindingType::from_wire(&text.to_lowercase()) {
                    self.kind = Some(t.wire_name().to_owned());
                }
            }
            "sort" => {
                let wanted = text.to_lowercase();
                let column = wanted.strip_prefix('-').unwrap_or(&wanted);
                if vectispire_contracts::backlog_query::BACKLOG_SORTS.contains(&column) {
                    self.sort = Some(wanted);
                }
            }
            "triage_status" => {
                if let Some(t) = TriageStatus::from_wire(&text.to_lowercase()) {
                    self.triage_status = Some(t.wire_name().to_owned());
                }
            }
            "repository_id" => self.repository_id = id(text).or(self.repository_id),
            "container_id" => self.container_id = id(text).or(self.container_id),
            "project_id" => self.project_id = id(text).or(self.project_id),
            "solution_id" => self.solution_id = id(text).or(self.solution_id),
            "only_direct" => self.only_direct |= switch(text),
            "is_kev" => self.only_kev |= switch(text),
            "overdue" => self.overdue |= switch(text),
            "unsettled" => self.unsettled |= switch(text),
            "search" => {
                if let Some(text) = bounded(text, SEARCH_MAX) {
                    self.search = text;
                }
            }
            "identifier" => {
                self.identifier = bounded(text, IDENTIFIER_MAX).or(self.identifier.take())
            }
            "tool" => self.tool = bounded(text, TOOL_MAX).or(self.tool.take()),
            "owasp_category" => {
                self.owasp_category = owasp_category(text).or(self.owasp_category.take());
            }
            "open_at" => self.open_at = iso_day(text).or(self.open_at.take()),
            "first_seen_from" => {
                self.first_seen_from = iso_day(text).or(self.first_seen_from.take());
            }
            "first_seen_to" => self.first_seen_to = iso_day(text).or(self.first_seen_to.take()),
            "resolved_from" => self.resolved_from = iso_day(text).or(self.resolved_from.take()),
            "resolved_to" => self.resolved_to = iso_day(text).or(self.resolved_to.take()),
            "reopened_from" => self.reopened_from = iso_day(text).or(self.reopened_from.take()),
            "reopened_to" => self.reopened_to = iso_day(text).or(self.reopened_to.take()),
            // `limit`, `offset` and anything else: not this screen's to take from a link.
            _ => {}
        }
    }

    /// What a link may not ask together, taken apart: a repository and an image at once matched nothing — the
    /// repository stays, as Angular's single control read it —, and a range whose end comes before its start is
    /// refused by the server.
    fn reconciled(mut self) -> Self {
        if self.repository_id.is_some() {
            self.container_id = None;
        }
        disordered(&mut self.first_seen_from, &mut self.first_seen_to);
        disordered(&mut self.resolved_from, &mut self.resolved_to);
        disordered(&mut self.reopened_from, &mut self.reopened_to);
        self.normalized()
    }
}

/// The query string as the router hands it — already percent-decoded once.
impl From<&str> for BacklogFilter {
    fn from(query: &str) -> Self {
        let mut filter = Self::default();
        for pair in query.trim_start_matches('?').split('&') {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            filter.read_pair(&decoded(name), &decoded(value));
        }
        filter.reconciled()
    }
}

/// The query string the router writes after `?` — see the module's note for why each value is encoded twice.
impl std::fmt::Display for BacklogFilter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = self
            .url_pairs()
            .into_iter()
            .map(|(name, value)| format!("{name}={}", encoded(&encoded(&value))))
            .collect::<Vec<_>>()
            .join("&");
        f.write_str(&text)
    }
}

/// `%XX` undone; anything else — a `%` with no two hex digits after it, a `+` — kept as written.
pub(super) fn decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let hex = |b: u8| char::from(b).to_digit(16);
        match (bytes[at], bytes.get(at + 1), bytes.get(at + 2)) {
            (b'%', Some(&h), Some(&l)) if hex(h).is_some() && hex(l).is_some() => {
                let (h, l) = (hex(h).unwrap_or(0), hex(l).unwrap_or(0));
                out.push(u8::try_from(h * 16 + l).unwrap_or(b'?'));
                at += 3;
            }
            (b, _, _) => {
                out.push(b);
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A range whose end comes before its start is dropped whole: which bound was meant is not this screen's to guess.
pub(super) fn disordered(from: &mut Option<String>, to: &mut Option<String>) {
    // ISO days compare as text.
    if matches!((from.as_deref(), to.as_deref()), (Some(a), Some(b)) if b < a) {
        *from = None;
        *to = None;
    }
}

/// A positive id, digits only — `-1`, `abc` and `0` are no id.
pub(super) fn id(text: &str) -> Option<i64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok().filter(|id| *id > 0)
}

/// A switch is on by `true` alone, as the server reads it.
pub(super) fn switch(text: &str) -> bool {
    text.eq_ignore_ascii_case("true")
}

/// A text within the server's bound, empty being none.
pub(super) fn bounded(text: &str, max: usize) -> Option<String> {
    (!text.is_empty() && text.chars().count() <= max).then(|| text.to_owned())
}

/// `A01`…`A10`, or `any`.
#[must_use]
pub fn owasp_category(text: &str) -> Option<String> {
    let upper = text.to_uppercase();
    if upper == "ANY" {
        return Some("any".to_owned());
    }
    vectispire_contracts::backlog_query::OWASP_CATEGORIES
        .contains(&upper.as_str())
        .then_some(upper)
}

/// A calendar day, `YYYY-MM-DD`, that exists and that the server accepts.
#[must_use]
pub fn iso_day(text: &str) -> Option<String> {
    let b = text.as_bytes();
    let shaped = b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit());
    if !shaped {
        return None;
    }
    let year: i32 = text[..4].parse().ok()?;
    let month: u8 = text[5..7].parse().ok()?;
    let day: u8 = text[8..].parse().ok()?;
    let month = time::Month::try_from(month).ok()?;
    time::Date::from_calendar_date(year, month, day).ok()?;
    YEARS.contains(&year).then(|| text.to_owned())
}

/// A link to the backlog narrowed by `filter` — the way every figure that counts issues opens the list it counts.
/// The router's `Link` where there is one, and the same `<a href>` where there is none, as in a pure component's
/// render test (`RouteLink`'s rule). `label` says what a bare number opens, in a visually hidden span **after** the
/// visible text rather than as an `aria-label`: a name that does not contain what the eye reads fails WCAG 2.5.3
/// (axe's `label-content-name-mismatch`), and someone speaking "0" to a voice control would reach nothing.
#[component]
pub fn BacklogLink(
    filter: BacklogFilter,
    #[props(default)] label: Option<String>,
    #[props(default)] class: Option<String>,
    children: Element,
) -> Element {
    let href = backlog_address(&filter);
    let context = rsx! {
        if let Some(label) = label {
            span { class: "visually-hidden", " — {label}" }
        }
    };
    if try_consume_context::<dioxus::router::RouterContext>().is_some() {
        rsx! { Link { to: NavigationTarget::Internal(href), class, {children} {context} } }
    } else {
        rsx! { a { href, class, {children} {context} } }
    }
}

/// The backlog's address for `filter`: `/issues` with no filter — the router writes `?` after a route with a query
/// segment even when it is empty, and `/issues?` is no address anybody would type or keep.
#[must_use]
pub fn backlog_address(filter: &BacklogFilter) -> String {
    address(&crate::app::Route::issues(filter.clone()))
}

/// A route's address, without the `?` the router leaves after an empty query.
#[must_use]
pub fn address(route: &crate::app::Route) -> String {
    let text = route.to_string();
    text.strip_suffix('?')
        .map_or_else(|| text.clone(), str::to_owned)
}

/// The backlog of one severity, open and unsettled — what the dashboard's and the tree's figures count: settled
/// triage left out, or "3 critical" would open a list of five.
#[must_use]
pub fn severity_filter(severity: &str) -> BacklogFilter {
    BacklogFilter {
        severity: Some(severity.to_owned()),
        unsettled: true,
        ..BacklogFilter::default()
    }
}

/// One target's backlog, open — every issue of it, as "issues of this target" means.
#[must_use]
pub fn target_filter(target: vectispire_contracts::target::ScanTarget) -> BacklogFilter {
    use vectispire_contracts::target::ScanTarget;
    match target {
        ScanTarget::Repository(id) => BacklogFilter {
            repository_id: Some(id.0),
            ..BacklogFilter::default()
        },
        ScanTarget::Container(id) => BacklogFilter {
            container_id: Some(id.0),
            ..BacklogFilter::default()
        },
    }
}

/// The Sunday closing the week that starts on `monday` — the day a week's "open" figure counts at.
#[must_use]
pub fn sunday_of(monday: &str) -> Option<String> {
    let day = iso_day(monday)?;
    let month = time::Month::try_from(day[5..7].parse::<u8>().ok()?).ok()?;
    let date =
        time::Date::from_calendar_date(day[..4].parse().ok()?, month, day[8..].parse().ok()?)
            .ok()?;
    let sunday = date.checked_add(time::Duration::days(6))?;
    Some(format!(
        "{:04}-{:02}-{:02}",
        sunday.year(),
        u8::from(sunday.month()),
        sunday.day()
    ))
}
