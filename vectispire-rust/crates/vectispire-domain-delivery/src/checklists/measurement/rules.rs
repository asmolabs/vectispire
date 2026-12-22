//! Checklist rule evaluation entry point and findings / dependencies / coverage / tests evaluators.

use super::super::answers::MeasurementOutcome;
use super::super::rule::{
    Aggregation, CoverageScope, Metric, Ratio, Rule, SeverityThreshold, ToolScope,
};
use super::collector::{Collector, ScopeState, classify, missing};
use super::facts::{
    Facts, Figure, IssueCount, Measurement, NoDataReason, PackageCounts, Packages, ScopeFacts,
    Suite,
};
use super::inventory::{present, versions};
use super::review::change_review;
use crate::issue::{IssueState, Severity};
use std::collections::{BTreeMap, BTreeSet};
use vectispire_kernel::instant::{Duration, Instant};

pub(super) const VULNERABILITY_SCOPE: &str = "builtin:vulnerability";

/// Applies a rule to the facts, at `now`.
#[must_use]
pub fn evaluate(rule: &Rule, facts: &Facts, now: Instant) -> Measurement {
    let mut repositories: Vec<i64> = facts.repository_ids.clone();
    repositories.sort_unstable();
    repositories.dedup();
    if repositories.is_empty() {
        return Measurement {
            outcome: MeasurementOutcome::NoData,
            reason: Some(NoDataReason::NoRepository),
            as_of: None,
            repositories: Vec::new(),
            figures: Vec::new(),
            summary:
                "No data: the project has no repository, and a line is not passed by none of them."
                    .to_owned(),
        };
    }
    let since = now - Duration::days(rule.max_age_days());
    match rule {
        Rule::DependencyAnalysis {
            max_age_days,
            require_schedule,
            thresholds,
        } => dependencies(
            *max_age_days,
            *require_schedule,
            thresholds,
            facts,
            &repositories,
            since,
        ),
        Rule::FindingsThreshold {
            scopes, thresholds, ..
        } => findings(scopes, thresholds, facts, &repositories, since),
        Rule::CoverageThreshold {
            metric,
            minimum_ratio,
            aggregation,
            scope,
            ..
        } => coverage(
            *metric,
            minimum_ratio,
            *aggregation,
            scope.as_ref(),
            facts,
            &repositories,
            since,
        ),
        Rule::TestSuitePassed {
            suite_patterns,
            minimum_tests,
            ..
        } => tests(suite_patterns, *minimum_tests, facts, &repositories, since),
        Rule::ComponentVersions { components, .. } => {
            versions(components, facts, &repositories, since)
        }
        Rule::ComponentPresent { purl_prefixes, .. } => {
            present(purl_prefixes, facts, &repositories, since)
        }
        Rule::ChangeReview {
            minimum_approvals,
            window_days,
            minimum_ratio,
            branch,
            ..
        } => change_review(
            *minimum_approvals,
            *window_days,
            minimum_ratio,
            branch.as_deref(),
            facts,
            &repositories,
            since,
        ),
    }
}

/// Open and resolved per severity, over the included repositories.
fn counts(
    by_repository: Option<&BTreeMap<i64, Vec<IssueCount>>>,
    included: &BTreeSet<i64>,
) -> BTreeMap<Severity, (i64, i64)> {
    let mut counts = BTreeMap::new();
    let Some(by_repository) = by_repository else {
        return counts;
    };
    for repository in included {
        for count in by_repository.get(repository).into_iter().flatten() {
            let pair: &mut (i64, i64) = counts
                .entry(Severity::lenient(Some(&count.severity)))
                .or_default();
            if IssueState::from_wire(&count.state) == Some(IssueState::Resolved) {
                pair.1 += count.count;
            } else {
                pair.0 += count.count;
            }
        }
    }
    counts
}

pub(super) fn days(days: i64) -> String {
    format!("{days} {}", if days == 1 { "day" } else { "days" })
}

/// `ratio.movePointRight(2).stripTrailingZeros().toPlainString() + " %"`.
pub(super) fn percent(ratio: &Ratio) -> String {
    format!("{} %", ratio.percent_text())
}

fn judged(
    collector: Collector,
    thresholds: &BTreeMap<Severity, SeverityThreshold>,
    totals: &BTreeMap<Severity, (i64, i64)>,
    mut figures: Vec<Figure>,
    what: &str,
) -> Measurement {
    let mut unmet = Vec::new();
    let complete = collector.complete();
    for (severity, threshold) in thresholds {
        let (open, resolved) = totals.get(severity).copied().unwrap_or((0, 0));
        let mut failures = Vec::new();
        if let Some(max) = threshold.max_open.filter(|max| open > *max) {
            failures.push(format!("{open} open, more than {max}"));
        }
        if let Some(min) = threshold
            .min_resolved_ratio
            .as_ref()
            .filter(|min| !min.at_least(resolved, resolved + open))
        {
            failures.push(format!(
                "{resolved} of {} resolved, under {}",
                resolved + open,
                percent(min)
            ));
        }
        figures.push(Figure {
            scope: "all".to_owned(),
            severity: severity.wire_name().to_owned(),
            open,
            resolved,
            met: complete.then_some(failures.is_empty()),
            detail: (!failures.is_empty()).then(|| failures.join("; ")),
        });
        if complete {
            unmet.extend(failures.into_iter().map(|f| format!("{severity}: {f}")));
        }
    }
    collector.outcome(unmet, figures, what, false)
}

fn findings(
    scopes: &[ToolScope],
    thresholds: &BTreeMap<Severity, SeverityThreshold>,
    facts: &Facts,
    repositories: &[i64],
    since: Instant,
) -> Measurement {
    let mut collector = Collector::default();
    let mut totals: BTreeMap<Severity, (i64, i64)> = BTreeMap::new();
    let mut figures = Vec::new();
    for scope in scopes {
        let included = collector.scope(scope, facts, repositories, since);
        let key = scope.key();
        for (severity, (open, resolved)) in counts(facts.counts.get(&key), &included) {
            figures.push(Figure {
                scope: key.clone(),
                severity: severity.wire_name().to_owned(),
                open,
                resolved,
                met: None,
                detail: None,
            });
            let total = totals.entry(severity).or_default();
            total.0 += open;
            total.1 += resolved;
        }
    }
    let what: Vec<String> = scopes.iter().map(ToolScope::key).collect();
    judged(collector, thresholds, &totals, figures, &what.join(", "))
}

fn dependencies(
    max_age_days: i64,
    require_schedule: bool,
    thresholds: &BTreeMap<Severity, SeverityThreshold>,
    facts: &Facts,
    repositories: &[i64],
    since: Instant,
) -> Measurement {
    let mut collector = Collector::default();
    let scoped = facts.scopes.get(VULNERABILITY_SCOPE);
    for repository in repositories {
        let about = scoped.and_then(|s| s.get(repository));
        let state = classify(about, since);
        let ScopeState::Examined(look, _) = state else {
            collector.add(*repository, None, state);
            continue;
        };
        let mut unmet = Vec::new();
        if !matches!(
            about,
            Some(ScopeFacts::Scanned {
                sbom_stored: true,
                ..
            })
        ) {
            unmet.push("its newest analysed scan stored no SBOM".to_owned());
        }
        if require_schedule && !facts.scheduled.get(repository).copied().unwrap_or(false) {
            unmet.push(format!(
                "it is not scheduled at least every {}",
                days(max_age_days)
            ));
        }
        collector.examined(*repository, look, unmet, None);
    }
    let totals = counts(facts.counts.get(VULNERABILITY_SCOPE), &collector.included);
    let figures = totals
        .iter()
        .map(|(severity, (open, resolved))| Figure {
            scope: VULNERABILITY_SCOPE.to_owned(),
            severity: severity.wire_name().to_owned(),
            open: *open,
            resolved: *resolved,
            met: None,
            detail: None,
        })
        .collect();
    judged(
        collector,
        thresholds,
        &totals,
        figures,
        "dependency analysis",
    )
}

fn plural(metric: Metric) -> &'static str {
    match metric {
        Metric::Line => "lines",
        Metric::Branch => "branches",
    }
}

#[expect(clippy::too_many_lines)]
fn coverage(
    metric: Metric,
    minimum: &Ratio,
    aggregation: Aggregation,
    scope: Option<&CoverageScope>,
    facts: &Facts,
    repositories: &[i64],
    since: Instant,
) -> Measurement {
    let mut collector = Collector::default();
    let (mut covered_sum, mut total_sum) = (0_i64, 0_i64);
    for repository in repositories {
        let Some(report) = facts.coverage.get(repository) else {
            collector.add(
                *repository,
                None,
                missing(NoDataReason::NeverExamined, None),
            );
            continue;
        };
        if report.look.at < since {
            collector.add(
                *repository,
                None,
                missing(NoDataReason::Stale, Some(report.look.clone())),
            );
            continue;
        }
        let look = || Some(report.look.clone());
        if metric == Metric::Branch
            && (report.branches_total.is_none() || report.branches_covered.is_none())
        {
            collector.missing(
                *repository,
                None,
                NoDataReason::StepAbsent,
                look(),
                Some("the report counted no branch".to_owned()),
            );
            continue;
        }
        let mut in_scope = String::new();
        let (covered, total) = if let Some(scope) = scope {
            let packages = match &report.packages {
                Packages::NotRead => {
                    collector.missing(
                        *repository,
                        None,
                        NoDataReason::PackagesUnrecorded,
                        look(),
                        None,
                    );
                    continue;
                }
                Packages::Unrecorded => {
                    collector.missing(
                        *repository,
                        None,
                        NoDataReason::PackagesUnrecorded,
                        look(),
                        Some(format!(
                            "the import predates per-package counts: re-import the report to measure {}",
                            scope.describe()
                        )),
                    );
                    continue;
                }
                Packages::NotKept { why } => {
                    collector.missing(
                        *repository,
                        None,
                        NoDataReason::PackagesNotKept,
                        look(),
                        Some(why.clone()),
                    );
                    continue;
                }
                Packages::Kept { packages } => packages,
            };
            let matched: Vec<&PackageCounts> =
                packages.iter().filter(|p| scope.matches(&p.path)).collect();
            if matched.is_empty() {
                collector.missing(
                    *repository,
                    None,
                    NoDataReason::ScopeMatchesNothing,
                    look(),
                    Some(format!(
                        "none of the report's {} {} is in {}",
                        packages.len(),
                        if packages.len() == 1 {
                            "package"
                        } else {
                            "packages"
                        },
                        scope.describe()
                    )),
                );
                continue;
            }
            let sums = matched
                .iter()
                .fold((0_i64, 0_i64), |(c, t), p| match metric {
                    Metric::Branch => (
                        c + p.branches_covered.unwrap_or(0),
                        t + p.branches_total.unwrap_or(0),
                    ),
                    Metric::Line => (c + p.lines_covered, t + p.lines_total),
                });
            in_scope = format!(
                "{} of {} packages in the scope; ",
                matched.len(),
                packages.len()
            );
            sums
        } else if metric == Metric::Branch {
            (
                report.branches_covered.unwrap_or(0),
                report.branches_total.unwrap_or(0),
            )
        } else {
            (report.lines_covered, report.lines_total)
        };
        if total <= 0 {
            collector.missing(
                *repository,
                None,
                NoDataReason::StepAbsent,
                look(),
                Some(if scope.is_some() {
                    format!("{in_scope}they count no {metric}")
                } else {
                    "the report counted nothing".to_owned()
                }),
            );
            continue;
        }
        covered_sum += covered;
        total_sum += total;
        let ratio = format!("{in_scope}{covered} of {total} {} covered", plural(metric));
        if aggregation == Aggregation::PerRepository {
            let failures = if minimum.at_least(covered, total) {
                Vec::new()
            } else {
                vec![format!("{ratio}, under {}", percent(minimum))]
            };
            collector.examined(*repository, report.look.clone(), failures, Some(ratio));
        } else {
            collector.examined_unjudged(*repository, report.look.clone(), ratio);
        }
    }
    let mut project_unmet = Vec::new();
    if aggregation == Aggregation::ProjectWeighted
        && collector.complete()
        && !minimum.at_least(covered_sum, total_sum)
    {
        project_unmet.push(format!(
            "the project's {covered_sum} of {total_sum} {} covered is under {}",
            plural(metric),
            percent(minimum)
        ));
    }
    let what = format!(
        "{metric} coverage of at least {}{}",
        percent(minimum),
        scope.map_or_else(String::new, |s| format!(" over {}", s.describe()))
    );
    collector.outcome(project_unmet, Vec::new(), &what, scope.is_some())
}

/// `SuitePattern.matches`: `*` any run, `?` one character, over the whole name — the star tried first.
fn suite_matches(pattern: &str, name: &str) -> bool {
    let (p, n): (Vec<char>, Vec<char>) = (pattern.chars().collect(), name.chars().collect());
    let (mut pi, mut ni, mut star, mut resume) = (0, 0, None, 0);
    while ni < n.len() {
        if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            pi += 1;
            resume = ni;
        } else if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            resume += 1;
            ni = resume;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn tests(
    patterns: &[String],
    minimum: i64,
    facts: &Facts,
    repositories: &[i64],
    since: Instant,
) -> Measurement {
    let mut collector = Collector::default();
    let several = patterns.len() > 1;
    'repositories: for repository in repositories {
        let Some(report) = facts.tests.get(repository) else {
            collector.add(
                *repository,
                None,
                missing(NoDataReason::NeverExamined, None),
            );
            continue;
        };
        if report.look.at < since {
            collector.add(
                *repository,
                None,
                missing(NoDataReason::Stale, Some(report.look.clone())),
            );
            continue;
        }
        let mut unmet = Vec::new();
        let mut ran_per = Vec::new();
        for named in patterns {
            let matched: Vec<&Suite> = report
                .suites
                .iter()
                .filter(|s| suite_matches(named, &s.name))
                .collect();
            if matched.is_empty() {
                collector.missing(
                    *repository,
                    None,
                    NoDataReason::SuiteNotFound,
                    Some(report.look.clone()),
                    Some(format!("no suite matches {named}")),
                );
                continue 'repositories;
            }
            let ran: i64 = matched.iter().map(|s| s.tests - s.skipped).sum();
            if ran <= 0 {
                collector.missing(
                    *repository,
                    None,
                    NoDataReason::NoTestRan,
                    Some(report.look.clone()),
                    Some(format!(
                        "{}{} {} and ran no test",
                        if several {
                            format!("{named}: ")
                        } else {
                            String::new()
                        },
                        matched.len(),
                        if matched.len() == 1 {
                            "suite matches"
                        } else {
                            "suites match"
                        }
                    )),
                );
                continue 'repositories;
            }
            let failures: i64 = matched.iter().map(|s| s.failures).sum();
            let errors: i64 = matched.iter().map(|s| s.errors).sum();
            let prefix = if several {
                format!("{named}: ")
            } else {
                String::new()
            };
            if failures > 0 || errors > 0 {
                unmet.push(format!("{prefix}{failures} failed and {errors} errored"));
            }
            if ran < minimum {
                unmet.push(format!("{prefix}{ran} ran, fewer than {minimum}"));
            }
            ran_per.push(format!(
                "{prefix}{} {}, {ran} tests ran",
                matched.len(),
                if matched.len() == 1 {
                    "suite"
                } else {
                    "suites"
                }
            ));
        }
        collector.examined(
            *repository,
            report.look.clone(),
            unmet,
            Some(ran_per.join("; ")),
        );
    }
    collector.outcome(
        Vec::new(),
        Vec::new(),
        &format!("suites matching {} passed", patterns.join(" and ")),
        false,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suite_patterns_match_as_java_s() {
        assert!(suite_matches("*Test", "com.example.LedgerTest"));
        assert!(suite_matches("*a", "*xa"));
        assert!(suite_matches("com.?x", "com.ax"));
        assert!(!suite_matches("*IT", "LedgerTest"));
    }
}
