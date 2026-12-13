//! The compliance verdict month by month — Java's `ComplianceSnapshot`, `ComplianceHistory` and
//! `ComplianceHistoryService.capture`.
//!
//! **A capture, not a query over the past.** A verdict depends on settings and on code that both move,
//! so the past cannot be recomputed without rewriting it. The current month's row is rewritten at every
//! pass, so a closed month carries its end-of-month state. The capture is of the **whole estate**, never
//! of a reader's slice: a history narrowed per reader would give each a different past.
//!
//! **What is stored is data** (`t_compliance_snapshot`, read by Java's control plane on the same
//! database and by the migration): the period's spelling, the framework's and the status's names, and
//! every figure are Java's, proven by the JVM (`parity/Scorecards.java` prints the periods).
//!
//! Each month is attributed to what plausibly moved it: the score falls when a repository is registered
//! or a detector switched on — the estate watched more widely — and a chart that reports that as a
//! regression teaches a team to watch less.

use super::engine::Status;
use super::framework::Framework;
use super::soa::SoaStatement;
use super::summary::ComplianceSummary;
use crate::rules::Language;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::wire_enum;

/// Below this, a score change is noise: one issue opening or closing moves a percentage about this much.
const NOISE: i32 = 2;

/// One framework's capture for one month — a row of `t_compliance_snapshot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ComplianceSnapshot {
    /// `YearMonth.toString()`: `2026-08`.
    pub period: String,
    pub framework: Framework,
    pub score: i32,
    pub status: Status,
    pub targets: i32,
    pub observed: i32,
    pub fresh: i32,
    pub freshness_days: i32,
    pub end_of_life_enabled: bool,
    pub code_analysis_reaches: bool,
    pub controls_total: i32,
    pub controls_declared: i32,
    pub soa_findings: i32,
    pub captured_at: Instant,
}

/// The shape of the estate a score has to be read against: two months of one shape are comparable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Shape {
    targets: i32,
    freshness_days: i32,
    end_of_life_enabled: bool,
    code_analysis_reaches: bool,
}

impl ComplianceSnapshot {
    const fn shape(&self) -> Shape {
        Shape {
            targets: self.targets,
            freshness_days: self.freshness_days,
            end_of_life_enabled: self.end_of_life_enabled,
            code_analysis_reaches: self.code_analysis_reaches,
        }
    }
}

wire_enum! {
    /// Why the verdict is where it is, relative to the month before — by its constant's name.
    pub enum Movement {
        First => "FIRST",
        EstateGrew => "ESTATE_GREW",
        EstateShrank => "ESTATE_SHRANK",
        RulesChanged => "RULES_CHANGED",
        Improved => "IMPROVED",
        Declined => "DECLINED",
        Steady => "STEADY",
    }
}

/// One month, attributed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Step {
    pub snapshot: ComplianceSnapshot,
    /// The score change since the month before; zero on the first capture.
    pub delta: i32,
    pub movement: Movement,
    /// One sentence, meant to sit under the point on a chart.
    pub because: String,
}

/// One framework's progression, oldest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Series {
    pub framework: Framework,
    pub steps: Vec<Step>,
    /// Every step shares the shape of the last one. **Read this before the trend**: a series whose
    /// estate kept changing has a shape, not a trend.
    pub comparable: bool,
}

/// The order of the tests is the model: a change of shape is named first, even when the score also
/// moved, because the shape is what makes two months incomparable.
fn step(snapshot: &ComplianceSnapshot, previous: Option<&ComplianceSnapshot>) -> Step {
    let attributed = |delta, movement, because: String| Step {
        snapshot: snapshot.clone(),
        delta,
        movement,
        because,
    };
    let Some(previous) = previous else {
        return attributed(
            0,
            Movement::First,
            "First capture for this framework: nothing to compare it against yet.".to_owned(),
        );
    };
    let delta = snapshot.score.wrapping_sub(previous.score);
    if snapshot.targets > previous.targets {
        return attributed(
            delta,
            Movement::EstateGrew,
            format!(
                "{} target(s) more than last month. A score that falls here is the cost of watching wider, not a regression.",
                snapshot.targets.wrapping_sub(previous.targets)
            ),
        );
    }
    if snapshot.targets < previous.targets {
        return attributed(
            delta,
            Movement::EstateShrank,
            format!(
                "{} target(s) fewer than last month. A score that rises here was bought by removing something.",
                previous.targets.wrapping_sub(snapshot.targets)
            ),
        );
    }
    if snapshot.shape() != previous.shape() {
        return attributed(
            delta,
            Movement::RulesChanged,
            what_changed(snapshot, previous),
        );
    }
    if delta >= NOISE {
        return attributed(
            delta,
            Movement::Improved,
            format!("Same estate, same rules, {delta} points up. This one is the work."),
        );
    }
    if delta <= -NOISE {
        return attributed(
            delta,
            Movement::Declined,
            format!(
                "Same estate, same rules, {} points down.",
                delta.wrapping_neg()
            ),
        );
    }
    attributed(
        delta,
        Movement::Steady,
        "Unchanged, within the noise of a single issue.".to_owned(),
    )
}

fn what_changed(now: &ComplianceSnapshot, before: &ComplianceSnapshot) -> String {
    if now.freshness_days != before.freshness_days {
        return format!(
            "The freshness window moved from {} to {} days: the same estate is judged against a different rule.",
            before.freshness_days, now.freshness_days
        );
    }
    if now.end_of_life_enabled != before.end_of_life_enabled {
        return if now.end_of_life_enabled {
            "End-of-life detection was switched on: findings appear that were always there."
        } else {
            "End-of-life detection was switched off. Its findings stay open; they are simply no longer refreshed."
        }
        .to_owned();
    }
    if now.code_analysis_reaches {
        "Code analysis now reaches this estate: findings appear that were always there."
    } else {
        "Code analysis no longer reaches this estate — no rule covers the languages present, or (before 2.0) it was switched off."
    }
    .to_owned()
}

/// `ComplianceHistory.of`: one framework's months, oldest first, each attributed.
#[must_use]
pub fn series(framework: Framework, snapshots: &[ComplianceSnapshot]) -> Series {
    let mut ordered: Vec<&ComplianceSnapshot> = snapshots
        .iter()
        .filter(|s| s.framework == framework)
        .collect();
    // Stable, by the period's text — `Comparator.comparing(period)`.
    ordered.sort_by(|a, b| a.period.cmp(&b.period));
    let steps: Vec<Step> = ordered
        .iter()
        .enumerate()
        .map(|(i, snapshot)| step(snapshot, i.checked_sub(1).map(|p| ordered[p])))
        .collect();
    let comparable = steps.len() > 1
        && steps.iter().skip(1).all(|s| {
            !matches!(
                s.movement,
                Movement::EstateGrew | Movement::EstateShrank | Movement::RulesChanged
            )
        });
    Series {
        framework,
        steps,
        comparable,
    }
}

/// `ComplianceHistoryService.history`: every framework with at least one capture, in declaration order.
#[must_use]
pub fn history(snapshots: &[ComplianceSnapshot]) -> Vec<Series> {
    Framework::ALL
        .iter()
        .map(|framework| series(*framework, snapshots))
        .filter(|s| !s.steps.is_empty())
        .collect()
}

/// What a pass decides for one framework.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Capture {
    /// Measured: this month's row, written or rewritten.
    Write(ComplianceSnapshot),
    /// Nothing measured: no verdict to chart, and an earlier pass's row this month goes with it — its zero
    /// read as a fall to nothing, then as a rise the month scanning began.
    Forget {
        period: String,
        framework: Framework,
    },
}

/// The settings a capture records beside the verdict — what a month is read against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rules {
    /// `compliance_freshness_days`, at least zero.
    pub freshness_days: i32,
    pub end_of_life_enabled: bool,
    /// Code analysis on, more than the shipped rule installed, and reaching the languages of every
    /// repository whose newest finished scan read them.
    pub code_analysis_reaches: bool,
}

/// `capture()`'s decision, for every framework of the estate's summary: the targets, observed and fresh
/// counts are the summary's own — the very numbers that capped the verdicts — never recounted.
#[must_use]
pub fn capture(
    summary: &ComplianceSummary,
    statements: &[SoaStatement],
    rules: Rules,
    now: Instant,
) -> Vec<Capture> {
    let period = crate::day::Day::of(now).year_month();
    let int = |n: usize| i32::try_from(n).unwrap_or(i32::MAX);
    summary
        .evaluations
        .iter()
        .map(|evaluation| {
            if !evaluation.overall_status.measured() {
                return Capture::Forget {
                    period: period.clone(),
                    framework: evaluation.framework,
                };
            }
            let statement = statements
                .iter()
                .find(|s| s.framework == evaluation.framework);
            Capture::Write(ComplianceSnapshot {
                period: period.clone(),
                framework: evaluation.framework,
                score: evaluation.score_percentage,
                status: evaluation.overall_status,
                targets: summary.total_monitored_targets,
                observed: summary.observed_targets,
                fresh: summary.fresh_targets,
                freshness_days: rules.freshness_days,
                end_of_life_enabled: rules.end_of_life_enabled,
                code_analysis_reaches: rules.code_analysis_reaches,
                controls_total: statement.map_or(0, |s| int(s.total)),
                controls_declared: statement.map_or(0, |s| int(s.declared)),
                soa_findings: statement.map_or(0, |s| int(s.findings)),
                captured_at: now,
            })
        })
        .collect()
}

/// One repository's evidence of code analysis, from its newest finished scan — Java's `OwaspCoverage.Evidence`
/// as the monthly record reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryEvidence {
    /// The scan completed (not failed, not of a status this version does not know).
    pub examined: bool,
    /// It recorded code analysis among the types it examined.
    pub examined_code: bool,
    /// The languages its census found; `None` when unrecorded.
    pub detected: Option<BTreeSet<Language>>,
    /// The languages its code-analysis rules read; `None` when unrecorded.
    pub analysed_by_rules: Option<BTreeSet<Language>>,
}

/// `Reading.codeAnalysisReachesItsRepositories`, less Java's switch — code analysis runs on every scan
/// since 2.0 — and the caller's check that more than the shipped rule is installed: for every repository
/// whose newest finished scan completed its code analysis and recorded the languages, its rules read a
/// language of its tree. A repository that was not examined is
/// left out rather than counted against the rules. One global flag answered true for a Java estate the
/// day a Python rule set was installed.
#[must_use]
pub fn code_analysis_reaches(repositories: &[RepositoryEvidence]) -> bool {
    let read: Vec<BTreeSet<Language>> = repositories
        .iter()
        .filter(|r| r.examined && r.examined_code)
        .filter_map(|r| match (&r.detected, &r.analysed_by_rules) {
            (Some(detected), Some(rules)) => Some(detected.intersection(rules).copied().collect()),
            _ => None,
        })
        .collect();
    !read.is_empty() && read.iter().all(|analysed| !analysed.is_empty())
}

#[cfg(test)]
mod tests;
