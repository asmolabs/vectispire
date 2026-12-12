//! The posture page's analytics — Java's `PostureTrendAnalytics` and `PostureScoreboards`
//! (`GET /api/v1/dashboard/posture-analytics`): the window's curve and mean times to resolve, and the
//! all-time maturity ranking.
//!
//! **The ranking grades nothing.** Each row's score and grade are the target's card's
//! ([`crate::scorecard::grade_each`]); what is assembled here is which targets are listed, what they
//! closed and how fast, and the order. It used to grade with weights of its own, and a target read one
//! grade on the dashboard and another on its badge.

use super::trends::WindowDays;
use crate::day::Day;
use crate::scorecard::SecurityGrade;
use crate::scorecard::card::{Names, TargetGrade};
use crate::target::{ScanTarget, TargetKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use vectispire_kernel::instant::{Duration, Instant};

/// An issue that touches the window: open at its start or later, or resolved inside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueObservation {
    /// Upper-cased when read; `MEDIUM` for an issue with none.
    pub severity: String,
    pub first_seen: Option<Instant>,
    pub resolved_at: Option<Instant>,
}

/// What a target has closed, all time: how many, and the mean of their recorded resolution times.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TargetResolutions {
    pub target: ScanTarget,
    pub resolved: u64,
    /// `avg(resolution_seconds)`, `None` when none was measured.
    pub average_seconds: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct DailyPosturePoint {
    pub date: Day,
    pub open_backlog: u64,
    pub newly_discovered: u64,
    pub newly_resolved: u64,
    pub rolling_mttr_days: Option<f64>,
}

/// One target of the maturity ranking: its card's score and grade, and the counts beside them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct TargetMaturityScore {
    pub target_id: i64,
    pub target_kind: TargetKind,
    pub target_name: String,
    pub open_critical: u64,
    pub open_high: u64,
    pub open_medium: u64,
    pub open_low: u64,
    /// All time, like `target_mttr_days`; neither enters the score.
    pub total_resolved: u64,
    pub target_mttr_days: Option<f64>,
    /// `null` exactly when the grade is `NO_DATA`; such a target ranks after every graded one.
    pub security_score: Option<i64>,
    pub maturity_grade: SecurityGrade,
    pub risk_points: Option<f64>,
}

/// `GET /api/v1/dashboard/posture-analytics`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct PostureTrendAnalytics {
    pub window_days: u32,
    pub overall_mttr_days: Option<f64>,
    /// By upper-cased severity, `UNKNOWN` for an issue with none.
    pub mttr_by_severity: BTreeMap<String, Option<f64>>,
    pub total_opened_in_window: u64,
    pub total_resolved_in_window: u64,
    /// Resolved over opened, in per cent, one decimal.
    pub net_resolution_rate_percentage: f64,
    pub daily_series: Vec<DailyPosturePoint>,
    pub target_scoreboard: Vec<TargetMaturityScore>,
}

/// `Math.round(x * 10.0) / 10.0`: one decimal, a half rounded up.
#[must_use]
pub fn round_days(days: f64) -> f64 {
    (days * 10.0 + 0.5).floor() / 10.0
}

fn average(values: &[f64]) -> Option<f64> {
    #[allow(clippy::cast_precision_loss)]
    (!values.is_empty()).then(|| round_days(values.iter().sum::<f64>() / values.len() as f64))
}

/// The instant the window opens — what the store's `touchesWindow` filter is written against.
#[must_use]
pub fn window_start(window: WindowDays, now: Instant) -> Instant {
    now - Duration::days(i64::from(window.get()))
}

fn days_between(from: Instant, to: Instant) -> f64 {
    #[allow(clippy::cast_precision_loss)]
    let seconds = (to - from).whole_seconds() as f64;
    seconds / 86_400.0
}

/// `PostureTrendAnalytics.calculate`: the window's numbers from the issues that touch it, and the
/// ranking from the cards' grades and what each target closed.
#[must_use]
pub fn calculate(
    window: WindowDays,
    now: Instant,
    issues: &[IssueObservation],
    grades: &BTreeMap<ScanTarget, TargetGrade>,
    resolutions: &[TargetResolutions],
    names: &Names,
) -> PostureTrendAnalytics {
    let start = window_start(window, now);
    let mut by_severity: BTreeMap<String, Vec<f64>> = BTreeMap::new();
    let mut all = Vec::new();
    let mut opened = 0;
    for issue in issues {
        if let (Some(first), Some(resolved)) = (issue.first_seen, issue.resolved_at)
            && resolved > first
            && resolved >= start
        {
            let days = days_between(first, resolved);
            all.push(days);
            by_severity
                .entry(issue.severity.clone())
                .or_default()
                .push(days);
        }
        if issue.first_seen.is_some_and(|f| f >= start) {
            opened += 1;
        }
    }
    let resolved = u64::try_from(all.len()).unwrap_or(u64::MAX);
    #[allow(clippy::cast_precision_loss)]
    let rate = if opened > 0 {
        resolved as f64 / opened as f64 * 100.0
    } else if resolved > 0 {
        100.0
    } else {
        0.0
    };

    let daily_series = Day::of(start)
        .through(Day::of(now))
        .map(|day| {
            let (day_start, day_end) = (day.start(), day.next().start());
            let mut point = DailyPosturePoint {
                date: day,
                open_backlog: 0,
                newly_discovered: 0,
                newly_resolved: 0,
                rolling_mttr_days: None,
            };
            let mut durations = Vec::new();
            for issue in issues {
                // Open past the end of the day — strictly after, as Java's `isAfter` reads it.
                if issue.first_seen.is_some_and(|f| f < day_end)
                    && issue.resolved_at.is_none_or(|r| r > day_end)
                {
                    point.open_backlog += 1;
                }
                if issue
                    .first_seen
                    .is_some_and(|f| f >= day_start && f < day_end)
                {
                    point.newly_discovered += 1;
                }
                if let Some(r) = issue.resolved_at
                    && r >= day_start
                    && r < day_end
                {
                    point.newly_resolved += 1;
                    if let Some(f) = issue.first_seen {
                        durations.push(days_between(f, r));
                    }
                }
            }
            point.rolling_mttr_days = average(&durations);
            point
        })
        .collect();

    PostureTrendAnalytics {
        window_days: window.get(),
        overall_mttr_days: average(&all),
        mttr_by_severity: by_severity
            .iter()
            .map(|(severity, days)| (severity.clone(), average(days)))
            .collect(),
        total_opened_in_window: opened,
        total_resolved_in_window: resolved,
        net_resolution_rate_percentage: round_days(rate),
        daily_series,
        target_scoreboard: scoreboard(grades, resolutions, names),
    }
}

/// `PostureScoreboards.from`: every graded target and every target that closed something, graded first
/// (best score first), the fewer risk points first within one score, then the listing's order
/// (repositories, then images, each by id).
#[must_use]
pub fn scoreboard(
    grades: &BTreeMap<ScanTarget, TargetGrade>,
    resolutions: &[TargetResolutions],
    names: &Names,
) -> Vec<TargetMaturityScore> {
    let closed: HashMap<ScanTarget, &TargetResolutions> =
        resolutions.iter().map(|r| (r.target, r)).collect();
    let listed: BTreeSet<ScanTarget> = grades
        .keys()
        .copied()
        .chain(resolutions.iter().map(|r| r.target))
        .collect();
    let mut ranking: Vec<TargetMaturityScore> = listed
        .into_iter()
        .map(|target| {
            let grade = grades
                .get(&target)
                .copied()
                .unwrap_or(TargetGrade::UNOBSERVED);
            let closed = closed.get(&target);
            TargetMaturityScore {
                target_id: target.id(),
                target_kind: target.kind(),
                target_name: names.of(target),
                open_critical: grade.critical,
                open_high: grade.high,
                open_medium: grade.medium,
                open_low: grade.low,
                total_resolved: closed.map_or(0, |c| c.resolved),
                target_mttr_days: closed
                    .and_then(|c| c.average_seconds)
                    .map(|s| round_days(s / 86_400.0)),
                security_score: grade.score,
                maturity_grade: grade.grade,
                risk_points: grade.risk_points,
            }
        })
        .collect();
    // Stable: ties keep the listing's order.
    ranking.sort_by(|a, b| {
        let score = match (a.security_score, b.security_score) {
            (Some(x), Some(y)) => y.cmp(&x),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        };
        score.then_with(|| match (a.risk_points, b.risk_points) {
            (Some(x), Some(y)) => x.total_cmp(&y),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        })
    });
    ranking
}

#[cfg(test)]
mod tests {
    use super::*;
    use vectispire_kernel::ids::{ContainerId, RepositoryId};

    fn graded(score: Option<i64>, points: Option<f64>) -> TargetGrade {
        TargetGrade {
            score,
            grade: score.map_or(SecurityGrade::NoData, SecurityGrade::from_score),
            risk_points: points,
            ..TargetGrade::UNOBSERVED
        }
    }

    #[test]
    fn the_ranking_is_best_first_points_break_ties_and_no_data_comes_last() {
        let repo = |id| ScanTarget::Repository(RepositoryId(id));
        let grades = BTreeMap::from([
            (repo(1), graded(Some(1), Some(900.0))),
            (repo(2), graded(Some(1), Some(100.0))),
            (repo(3), graded(None, None)),
            (repo(4), graded(Some(100), Some(0.0))),
        ]);
        let closed = [TargetResolutions {
            target: ScanTarget::Container(ContainerId(9)),
            resolved: 2,
            average_seconds: Some(129_600.0),
        }];
        let ranking = scoreboard(&grades, &closed, &Names::default());
        let order: Vec<(TargetKind, i64)> = ranking
            .iter()
            .map(|r| (r.target_kind, r.target_id))
            .collect();
        assert_eq!(
            order,
            vec![
                (TargetKind::Repository, 4),
                (TargetKind::Repository, 2),
                (TargetKind::Repository, 1),
                (TargetKind::Repository, 3),
                (TargetKind::Container, 9),
            ]
        );
        assert_eq!(ranking[4].target_mttr_days, Some(1.5));
        assert_eq!(ranking[4].target_name, "deleted target");
    }

    #[test]
    fn the_rate_and_the_means_are_rounded_to_one_decimal() {
        let now = Instant::utc(2026, 3, 10, 12, 0, 0).expect("now");
        let window = WindowDays::parse(Some(7), 30, 7).expect("window");
        let issue = |first: i64, resolved: Option<i64>| IssueObservation {
            severity: "HIGH".into(),
            first_seen: Some(now - Duration::hours(first)),
            resolved_at: resolved.map(|h| now - Duration::hours(h)),
        };
        let issues = [issue(48, Some(12)), issue(24, None), issue(30, None)];
        let analytics = calculate(
            window,
            now,
            &issues,
            &BTreeMap::new(),
            &[],
            &Names::default(),
        );
        assert_eq!(analytics.total_opened_in_window, 3);
        assert_eq!(analytics.total_resolved_in_window, 1);
        assert_eq!(analytics.net_resolution_rate_percentage, 33.3);
        assert_eq!(analytics.overall_mttr_days, Some(1.5));
        assert_eq!(analytics.daily_series.len(), 8);
    }
}
