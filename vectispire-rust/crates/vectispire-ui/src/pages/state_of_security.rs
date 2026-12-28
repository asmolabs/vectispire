//! "State of security": the simplified view's home for the roles that see the whole estate — one sentence of
//! verdict, five figures each leading to its detail, and what got worse in the last 30 days.
//!
//! **No new read and no figure of its own**: the dashboard's posture (`/dashboard`) and the posture analytics over
//! 30 days (`/dashboard/posture-analytics`), the same numbers the six detailed screens show — a CISO who opens the
//! detail behind a figure finds that figure there. **"Got worse" is the estate's series, never a guess per
//! target**: the server keeps no per-target history to compare, so the page says what the series say — the
//! backlog, the time to fix, found against fixed — and says that it measures the estate.

use super::{Loaded, LoadedValue, RouteLink, use_api};
use crate::api::BacklogFilter;
use crate::app::{Route, use_lang};
use crate::i18n::security_roles::Words;
use crate::i18n::{Lang, fill};
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_contracts::issue::Severity;
use vectispire_contracts::posture::analytics::PostureTrendAnalytics;
use vectispire_contracts::posture::dashboard::DashboardOverview;
use vectispire_contracts::role::Role;

/// The window "got worse" compares.
pub const WINDOW_DAYS: u32 = 30;

/// The verdict's sentence, the worst thing first: an exploited flaw outranks a blocked release, which outranks a
/// late one.
#[must_use]
pub fn verdict(lang: Lang, overview: &DashboardOverview) -> String {
    let c = overview.posture.counts;
    let l = lang;
    if c.total_count == 0 {
        Words::VerdictEmpty.get(l).to_owned()
    } else if c.kev_count == 1 {
        Words::VerdictExploitedOne.get(l).to_owned()
    } else if c.kev_count > 1 {
        fill(
            Words::VerdictExploited.get(l),
            &[("count", &c.kev_count.to_string())],
        )
    } else if c.failing_count > 0 {
        fill(
            Words::VerdictBlocked.get(l),
            &[
                ("failing", &c.failing_count.to_string()),
                ("total", &c.total_count.to_string()),
            ],
        )
    } else if overview.posture.overdue_count > 0 {
        fill(
            Words::VerdictLate.get(l),
            &[("count", &overview.posture.overdue_count.to_string())],
        )
    } else {
        Words::VerdictGood.get(l).to_owned()
    }
}

/// One thing that got worse over the window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Worse {
    Backlog {
        from: u64,
        to: u64,
    },
    /// Whole days, rounded as they are said: a tenth of a day is not news.
    SlowerFixes {
        from: i64,
        to: i64,
    },
    Outpaced {
        found: u64,
        fixed: u64,
    },
}

/// What the series say got worse, in that order — at most these three. A series too short to compare says nothing.
#[must_use]
pub fn worse(analytics: &PostureTrendAnalytics) -> Vec<Worse> {
    let mut found = Vec::new();
    if let (Some(first), Some(last)) = (
        analytics.daily_series.first(),
        analytics.daily_series.last(),
    ) && last.open_backlog > first.open_backlog
    {
        found.push(Worse::Backlog {
            from: first.open_backlog,
            to: last.open_backlog,
        });
    }
    // The first and last days that have a rolling mean: a window that starts before anything was fixed has none.
    let days = |point: &vectispire_contracts::posture::analytics::DailyPosturePoint| {
        point.rolling_mttr_days
    };
    let measured: Vec<f64> = analytics.daily_series.iter().filter_map(days).collect();
    if let (Some(from), Some(to)) = (measured.first(), measured.last()) {
        #[expect(clippy::cast_possible_truncation)]
        let (from, to) = (from.round() as i64, to.round() as i64);
        if to > from {
            found.push(Worse::SlowerFixes { from, to });
        }
    }
    if analytics.total_opened_in_window > analytics.total_resolved_in_window {
        found.push(Worse::Outpaced {
            found: analytics.total_opened_in_window,
            fixed: analytics.total_resolved_in_window,
        });
    }
    found
}

#[must_use]
pub fn worse_words(lang: Lang, worse: Worse) -> String {
    match worse {
        Worse::Backlog { from, to } => fill(
            Words::WorseBacklog.get(lang),
            &[("from", &from.to_string()), ("to", &to.to_string())],
        ),
        Worse::SlowerFixes { from, to } => fill(
            Words::WorseSlower.get(lang),
            &[("from", &from.to_string()), ("to", &to.to_string())],
        ),
        Worse::Outpaced { found, fixed } => fill(
            Words::WorseOutpaced.get(lang),
            &[("found", &found.to_string()), ("fixed", &fixed.to_string())],
        ),
    }
}

/// The verdict and the five figures — a pure component.
#[component]
pub fn StateFigures(lang: Lang, overview: DashboardOverview) -> Element {
    let l = lang;
    let c = overview.posture.counts;
    let critical = overview
        .backlog_by_severity
        .get(Severity::Critical.wire_name())
        .copied()
        .unwrap_or(0);
    let releasable = format!(
        "{} / {}",
        c.total_count.saturating_sub(c.failing_count),
        c.total_count
    );
    let unscanned = c.never_scanned_count + c.last_scan_failed_count;
    let figures: Vec<(String, Words, Route, bool)> = vec![
        (
            releasable,
            Words::FigureReleasable,
            Route::Security {},
            c.failing_count > 0,
        ),
        (
            c.kev_count.to_string(),
            Words::FigureExploited,
            Route::issues(BacklogFilter {
                only_kev: true,
                unsettled: true,
                ..BacklogFilter::default()
            }),
            c.kev_count > 0,
        ),
        (
            overview.posture.overdue_count.to_string(),
            Words::FigureLate,
            Route::issues(BacklogFilter {
                overdue: true,
                unsettled: true,
                ..BacklogFilter::default()
            }),
            overview.posture.overdue_count > 0,
        ),
        (
            critical.to_string(),
            Words::FigureCritical,
            Route::issues(BacklogFilter {
                severity: Some(Severity::Critical.wire_name().to_owned()),
                unsettled: true,
                ..BacklogFilter::default()
            }),
            critical > 0,
        ),
        (
            unscanned.to_string(),
            Words::FigureScans,
            Route::ScanCoverage {},
            unscanned > 0,
        ),
    ];
    let alarm = c.kev_count > 0 || c.failing_count > 0;
    rsx! {
        p { class: if c.total_count == 0 { "verdict-banner info" } else if alarm { "verdict-banner danger" } else if overview.posture.overdue_count > 0 { "verdict-banner warn" } else { "verdict-banner ok" },
            role: "status", {verdict(l, &overview)} }
        ul { class: "figures", aria_label: Words::FiguresAria.get(l),
            for (value, label, route, raised) in figures {
                li { key: "{label.get(l)}", class: if raised { "figure raised" } else { "figure" },
                    RouteLink { to: route, class: "figure-link".to_owned(),
                        span { class: "value", {value} }
                        " "
                        span { class: "label", {label.get(l)} }
                    }
                }
            }
        }
    }
}

/// What got worse — a pure component.
#[component]
pub fn WorseList(lang: Lang, worse: Vec<Worse>) -> Element {
    let l = lang;
    rsx! {
        if worse.is_empty() {
            p { class: "empty", {Words::WorseNothing.get(l)} }
        } else {
            ul { class: "work-list",
                for (at, item) in worse.iter().enumerate() {
                    li { key: "{at}", {worse_words(l, *item)} }
                }
            }
        }
        p { class: "hint", {Words::WorseScope.get(l)} }
    }
}

/// The requests an approver can decide: not their own, not reserved to someone else.
#[must_use]
pub fn decidable(pending: &vectispire_contracts::exceptions::PendingApprovals, me: &str) -> usize {
    pending
        .issues
        .iter()
        .filter(|e| {
            !e.requested_by
                .as_deref()
                .is_some_and(|by| super::same_person(by, me))
        })
        .filter(|e| !pending.reserved_issues.contains(&e.issue_id))
        .count()
}

#[component]
pub fn StateOfSecurity() -> Element {
    let l = use_lang()();
    let session = use_session();
    let me = session()
        .map(|s| s.user.username.clone())
        .unwrap_or_default();
    let approves = session()
        .map(|s| s.role())
        .is_some_and(Role::can_approve_triage);
    let governs = session()
        .map(|s| s.role())
        .is_some_and(Role::can_read_governance);
    let overview = use_api(move |api, token| async move { api.dashboard(&token).await });
    let analytics =
        use_api(move |api, token| async move { api.posture_analytics(&token, WINDOW_DAYS).await });
    let pending = super::use_api_when(move |api, token| {
        approves.then_some(async move { api.pending_approvals(&token).await })
    });
    // Only a count to point at the queue: unread, the line is left out — the queue is one click away in the menu.
    let waiting = pending
        .loaded()
        .map(|p| decidable(&p, &me))
        .filter(|n| *n > 0);
    rsx! {
        section { class: "state-of-security",
            div { class: "page-head", h1 { {Words::StateTitle.get(l)} } }
            if let Some(count) = waiting {
                p { class: "decisions-wait",
                    {if count == 1 { Words::DecisionsWaitOne.get(l).to_owned() } else { fill(Words::DecisionsWait.get(l), &[("count", &count.to_string())]) }}
                    " "
                    RouteLink { to: Route::Approvals {}, class: "button small primary".to_owned(), {Words::DecideNow.get(l)} }
                }
            }
            div { class: "card",
                {Loaded::of(l, overview).lead(Words::StateLoadFailed.get(l)).show(|overview| rsx! {
                    StateFigures { lang: l, overview: overview.clone() }
                })}
            }
            div { class: "card",
                h2 { {Words::WorseTitle.get(l)} }
                {Loaded::of(l, analytics).lead(Words::WorseLoadFailed.get(l)).show(|analytics| rsx! {
                    WorseList { lang: l, worse: worse(analytics) }
                })}
            }
            // Left out of the short menu, which stays short: reached from the page its readers land on.
            if governs {
                p { RouteLink { to: Route::IsThisUsed {}, class: "more-link".to_owned(),
                    {crate::i18n::adoption::Words::Menu.get(l)} " \u{2192}" } }
            }
        }
    }
}
