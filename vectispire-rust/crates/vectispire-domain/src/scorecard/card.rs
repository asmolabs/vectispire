//! The scorecards — Java's `SecurityScorecardService`: a target's card, a project's or a solution's card
//! graded by its weakest observed target (decision 0036), every target graded for the ranking, and the
//! portfolio's distribution of grades.
//!
//! **One formula** — [`Counts::score`] with [`WEIGHTS`], the badge's own. A card here and the badge of the
//! same repository read one number and one letter; a second copy of the arithmetic is how the ranking once
//! disagreed with both.
//!
//! **A scope's card is a CI/CD contract** (`GET /api/v1/projects/{id}/compliance`,
//! `GET /api/v1/solutions/{id}/compliance`): its fields, `null`s, recommendations and their order are
//! Java's, proven by the JVM (`parity/Scorecards.java`).

use super::{Counts, GradingRow, SecurityGrade, WEIGHTS};
use crate::compliance::engine::round_float;
use crate::scope::Scope;
use crate::target::ScanTarget;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use vectispire_kernel::lenient::Lenient;

/// What a target nobody can name any more is called — `TargetNaming.DELETED`.
pub const DELETED: &str = "deleted target";

/// A grading row with the target it is filed under — its repository, else its image; `None` for a row
/// attached to neither, which ranks nowhere but still counts in the whole allowance's backlog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetRow {
    pub target: Option<ScanTarget>,
    pub row: GradingRow,
}

/// The open backlog counted twice over the same rows — `SecurityScorecardService.Terms`: as the card
/// **shows** it (KEV counted whatever the severity and also under it: "two criticals, one of them
/// exploited") and as the formula **weighs** it ([`Counts`]: an exploited issue in its own class only).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Terms {
    pub critical: u64,
    pub high: u64,
    /// An issue with no severity is counted here, as the ranking always counted it.
    pub medium: u64,
    pub low: u64,
    pub kev: u64,
    weighed: Counts,
}

impl Terms {
    /// Open is neither `closed` nor `resolved`, ignoring case (a missing state is open).
    pub fn of<'a>(rows: impl IntoIterator<Item = &'a GradingRow>) -> Self {
        let mut terms = Self::default();
        for row in rows {
            if !row.is_open() {
                continue;
            }
            let shown = match row.class() {
                Class::Critical => &mut terms.critical,
                Class::High => &mut terms.high,
                Class::Medium => &mut terms.medium,
                Class::Low => &mut terms.low,
            };
            *shown += row.count;
            let weighed = if row.kev {
                terms.kev += row.count;
                &mut terms.weighed.exploited
            } else {
                match row.class() {
                    Class::Critical => &mut terms.weighed.critical,
                    Class::High => &mut terms.weighed.high,
                    Class::Medium => &mut terms.weighed.medium,
                    Class::Low => &mut terms.weighed.low,
                }
            };
            *weighed += row.count;
        }
        terms
    }

    /// The formula's classes, with the licence count the card charges.
    #[must_use]
    pub const fn weighed(self, licences: u64) -> Counts {
        Counts {
            licences,
            ..self.weighed
        }
    }
}

/// A severity's class on the card: none is a medium, anything but critical, high or medium a low.
#[derive(Debug, Clone, Copy)]
pub(super) enum Class {
    Critical,
    High,
    Medium,
    Low,
}

impl GradingRow {
    pub(super) fn is_open(&self) -> bool {
        use vectispire_kernel::text::java_equals_ignore_case;
        self.state
            .as_ref()
            .map(Lenient::as_str)
            .is_none_or(|state| {
                !java_equals_ignore_case("closed", state)
                    && !java_equals_ignore_case("resolved", state)
            })
    }

    pub(super) fn class(&self) -> Class {
        match self
            .severity
            .as_ref()
            .map(|severity| severity.as_str().to_uppercase())
            .as_deref()
        {
            Some("CRITICAL") => Class::Critical,
            Some("HIGH") => Class::High,
            None | Some("MEDIUM") => Class::Medium,
            Some(_) => Class::Low,
        }
    }
}

/// How much of the scope the graded backlog was read from: observed means holding a completed scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Coverage {
    pub total: usize,
    pub observed: usize,
}

impl Coverage {
    #[must_use]
    pub const fn of_one(observed: bool) -> Self {
        Self {
            total: 1,
            observed: if observed { 1 } else { 0 },
        }
    }

    /// A score held at the observed share, in the compliance summary's rounding — `Math.round` of a
    /// `float` ratio times a hundred.
    #[must_use]
    pub fn capped(self, score: i64) -> i64 {
        if self.observed >= self.total {
            return score;
        }
        #[allow(clippy::cast_precision_loss)]
        let share = round_float((self.observed as f32 / self.total as f32) * 100.0);
        score.min(i64::from(share))
    }
}

/// The target a scope's or the portfolio's weakest link is — one the caller sees, graded as its own card
/// grades it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct WeakestTarget {
    /// `repository` or `container`.
    pub target_kind: String,
    pub target_id: i64,
    pub target_name: String,
    /// Its own card's score, before the scope's coverage cap.
    pub score: i64,
    pub grade: SecurityGrade,
    pub risk_points: f64,
}

impl WeakestTarget {
    fn named(target: ScanTarget, score: i64, risk_points: f64, names: &Names) -> Self {
        Self {
            target_kind: target.kind().wire_name().to_owned(),
            target_id: target.id(),
            target_name: names.of(target),
            score,
            grade: SecurityGrade::from_score(score),
            risk_points,
        }
    }
}

/// Java's `SecurityScorecard`, field for field.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SecurityScorecard {
    pub target_id: Option<i64>,
    /// `repository`, `container`, `project` or `solution`.
    pub target_kind: Option<String>,
    pub target_name: Option<String>,
    /// `null` exactly when the grade is `NO_DATA`; else 1 to 100, at most the observed share.
    pub score: Option<i64>,
    pub grade: SecurityGrade,
    /// `null` exactly when the score is.
    pub risk_points: Option<f64>,
    pub total_targets: usize,
    pub observed_targets: usize,
    pub open_critical_count: u64,
    pub open_high_count: u64,
    pub open_kev_count: u64,
    pub overdue_count: i64,
    pub license_violation_count: u64,
    pub has_attestation: bool,
    /// A scope's: the observed target its score is read from. `null` on a target's card and with no data.
    pub weakest_target: Option<WeakestTarget>,
    pub recommendations: Vec<String>,
}

/// Each target's name of the moment, `deleted target` for one that no longer has a row.
#[derive(Debug, Clone, Default)]
pub struct Names(pub HashMap<ScanTarget, String>);

impl Names {
    #[must_use]
    pub fn of(&self, target: ScanTarget) -> String {
        self.0
            .get(&target)
            .cloned()
            .unwrap_or_else(|| DELETED.to_owned())
    }
}

/// Who a card is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject {
    pub id: i64,
    pub kind: String,
    pub name: String,
}

/// What a card is computed from.
#[derive(Debug, Clone)]
struct CardInput {
    subject: Option<Subject>,
    open: Terms,
    licences: u64,
    has_attestation: bool,
    overdue: i64,
    coverage: Coverage,
    /// The target's own score, or a scope's weakest target's; ignored with no data.
    uncapped: Option<i64>,
    weakest: Option<WeakestTarget>,
}

/// `card(...)`: the score handed in, held at the coverage, with the risk points of `open` and the
/// recommendations, in Java's words and order.
fn card(input: CardInput) -> SecurityScorecard {
    let CardInput {
        subject,
        open,
        licences,
        has_attestation,
        overdue,
        coverage,
        uncapped,
        weakest,
    } = input;
    let mut recommendations = Vec::new();
    if licences > 0 {
        recommendations.push(format!(
            "Remediate {licences} disallowed open source license violation(s)."
        ));
    }
    if !has_attestation {
        recommendations.push(
            "Complete a scan: no in-toto attestation can be issued for a target never scanned."
                .to_owned(),
        );
    }
    if open.kev > 0 {
        recommendations.push(format!(
            "Urgent: Eliminate {} actively exploited CISA KEV vulnerability(ies).",
            open.kev
        ));
    }
    if open.critical > 0 {
        recommendations.push(format!(
            "Prioritize resolution of {} critical severity issue(s).",
            open.critical
        ));
    }
    if open.high > 0 {
        recommendations.push(format!(
            "Schedule remediation of {} high severity issue(s).",
            open.high
        ));
    }
    if overdue > 0 {
        recommendations.push(format!(
            "Resolve {overdue} issue(s) past their remediation deadline."
        ));
    }
    let never = coverage.total.saturating_sub(coverage.observed);
    if coverage.observed > 0 && never > 0 {
        recommendations.insert(
            0,
            format!(
                "Scan the {never} target(s) never scanned: the score covers {}/{} target(s), and is capped at that share.",
                coverage.observed, coverage.total
            ),
        );
    }
    if recommendations.is_empty() {
        recommendations
            .push("Maintain current posture with continuous automated scanning.".to_owned());
    }
    // Nothing observed is no grade at all (decision 0007), not the hundred an empty backlog scores.
    let score = uncapped
        .filter(|_| coverage.observed > 0)
        .map(|s| coverage.capped(s));
    let (target_id, target_kind, target_name) = match subject {
        Some(s) => (Some(s.id), Some(s.kind), Some(s.name)),
        None => (None, None, None),
    };
    SecurityScorecard {
        target_id,
        target_kind,
        target_name,
        score,
        grade: score.map_or(SecurityGrade::NoData, SecurityGrade::from_score),
        risk_points: score.map(|_| open.weighed(licences).risk_points(WEIGHTS)),
        total_targets: coverage.total,
        observed_targets: coverage.observed,
        open_critical_count: open.critical,
        open_high_count: open.high,
        open_kev_count: open.kev,
        overdue_count: overdue,
        license_violation_count: licences,
        has_attestation,
        weakest_target: weakest.filter(|_| score.is_some()),
        recommendations,
    }
}

/// A repository's or an image's own card: its backlog and licences through decision 0036's formula, no
/// data until a scan completed.
#[must_use]
pub fn target_card(
    subject: Subject,
    rows: &[GradingRow],
    licences: u64,
    completed_scan: bool,
    overdue: i64,
) -> SecurityScorecard {
    let open = Terms::of(rows);
    card(CardInput {
        subject: Some(subject),
        open,
        licences,
        has_attestation: completed_scan,
        overdue,
        coverage: Coverage::of_one(completed_scan),
        uncapped: Some(open.weighed(licences).score(WEIGHTS)),
        weakest: None,
    })
}

/// A target's score and grade as its own card gives them, and the counts a ranking prints beside them.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TargetGrade {
    /// `None` exactly when the grade is `NO_DATA`.
    pub score: Option<i64>,
    pub grade: SecurityGrade,
    pub risk_points: Option<f64>,
    pub critical: u64,
    pub high: u64,
    pub medium: u64,
    pub low: u64,
}

impl TargetGrade {
    /// A target listed for what it closed, holding no completed scan and nothing open.
    pub const UNOBSERVED: Self = Self {
        score: None,
        grade: SecurityGrade::NoData,
        risk_points: None,
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
    };
}

/// Every graded target, and the whole allowance's open backlog read from the same rows.
#[derive(Debug, Clone, Default)]
pub struct Graded {
    pub grades: BTreeMap<ScanTarget, TargetGrade>,
    pub whole: Terms,
}

/// The rows grouped under their target — a row attached to neither ranks nowhere.
fn by_target(rows: &[TargetRow]) -> BTreeMap<ScanTarget, Terms> {
    let mut grouped: BTreeMap<ScanTarget, Vec<&GradingRow>> = BTreeMap::new();
    for row in rows {
        if let Some(target) = row.target
            && row.row.is_open()
        {
            grouped.entry(target).or_default().push(&row.row);
        }
    }
    grouped
        .into_iter()
        .map(|(target, rows)| (target, Terms::of(rows)))
        .collect()
}

/// `gradeEach`: every target holding an open issue or a completed scan, graded **by the computation its
/// own card runs**.
///
/// `observed`: the targets holding a completed scan, already narrowed to what the caller sees — a reader
/// must not learn of a clean target they were not given. `violations`: each target's disallowed licences.
#[must_use]
pub fn grade_each(
    rows: &[TargetRow],
    observed: &BTreeSet<ScanTarget>,
    violations: &HashMap<ScanTarget, u64>,
) -> Graded {
    let terms = by_target(rows);
    let listed: BTreeSet<ScanTarget> = terms.keys().chain(observed.iter()).copied().collect();
    let grades = listed
        .into_iter()
        .map(|target| {
            let open = terms.get(&target).copied().unwrap_or_default();
            let refused = violations.get(&target).copied().unwrap_or(0);
            let scanned = observed.contains(&target);
            let graded = card(CardInput {
                subject: None,
                open,
                licences: refused,
                has_attestation: scanned,
                overdue: 0,
                coverage: Coverage::of_one(scanned),
                uncapped: Some(open.weighed(refused).score(WEIGHTS)),
                weakest: None,
            });
            (
                target,
                TargetGrade {
                    score: graded.score,
                    grade: graded.grade,
                    risk_points: graded.risk_points,
                    critical: open.critical,
                    high: open.high,
                    medium: open.medium,
                    low: open.low,
                },
            )
        })
        .collect();
    Graded {
        grades,
        whole: Terms::of(rows.iter().map(|r| &r.row)),
    }
}

/// `weaker`: the lower score, then — both held at one score — the more risk points. Neither: the first
/// listed stays, so the answer does not move from one call to the next.
fn weaker(candidate: (i64, f64), current: (i64, f64)) -> bool {
    candidate.0 < current.0 || (candidate.0 == current.0 && candidate.1 > current.1)
}

/// What a scope's card reads besides the scope itself, all narrowed to its visible targets.
#[derive(Debug, Clone, Default)]
pub struct ScopeReads {
    pub rows: Vec<TargetRow>,
    pub violations: HashMap<ScanTarget, u64>,
    /// Which of the scope's targets hold a completed scan.
    pub completed: BTreeSet<ScanTarget>,
    pub overdue: i64,
    pub names: Names,
}

/// `getScopeScorecard`: a project's or a solution's card over its visible targets, **graded by its
/// weakest link** — the lowest score among its observed targets, each as its own card computes it, held
/// at the scope's observed share; `NO_DATA` when none is observed. The risk points and the counts are the
/// scope's, each issue and each licence entry once.
#[must_use]
pub fn scope_card(scope: &Scope, reads: &ScopeReads) -> SecurityScorecard {
    let terms = by_target(&reads.rows);
    let observed: BTreeSet<ScanTarget> = scope
        .targets
        .iter()
        .copied()
        .filter(|t| reads.completed.contains(t))
        .collect();
    let mut weakest: Option<(ScanTarget, i64, f64)> = None;
    let mut licences = 0;
    for target in &scope.targets {
        let refused = reads.violations.get(target).copied().unwrap_or(0);
        licences += refused;
        if !observed.contains(target) {
            // A target never scanned does not compete: its issues are in the risk points.
            continue;
        }
        let counts = terms
            .get(target)
            .copied()
            .unwrap_or_default()
            .weighed(refused);
        let result = (counts.score(WEIGHTS), counts.risk_points(WEIGHTS));
        if weakest.is_none_or(|(_, score, points)| weaker(result, (score, points))) {
            weakest = Some((*target, result.0, result.1));
        }
    }
    let named = weakest
        .map(|(target, score, points)| WeakestTarget::named(target, score, points, &reads.names));
    card(CardInput {
        subject: Some(Subject {
            id: scope.id,
            kind: scope.kind.wire_name().to_owned(),
            name: scope.name.clone(),
        }),
        open: Terms::of(reads.rows.iter().map(|r| &r.row)),
        licences,
        has_attestation: !observed.is_empty(),
        overdue: reads.overdue,
        coverage: Coverage {
            total: scope.targets.len(),
            observed: observed.len(),
        },
        uncapped: named.as_ref().map(|w| w.score),
        weakest: named,
    })
}

/// How many of the caller's targets read one grade.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct GradeCount {
    pub grade: SecurityGrade,
    pub targets: u64,
}

/// Java's `PortfolioScorecard`: the estate a reader sees, **with no grade of its own** (decision 0036).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct PortfolioScorecard {
    pub total_targets: usize,
    pub observed_targets: usize,
    /// Every grade, `NO_DATA` included, in the scale's order; a zero row stays.
    pub grades: Vec<GradeCount>,
    pub weakest_target: Option<WeakestTarget>,
    pub risk_points: f64,
    pub open_critical_count: u64,
    pub open_high_count: u64,
    pub open_kev_count: u64,
    pub overdue_count: i64,
    pub license_violation_count: u64,
}

/// `getPortfolioScorecard`: over the targets the reader sees (`visible`), each graded by [`grade_each`].
/// `licence_total`: the disallowed entries of the reader's inventory, scans of no target included for a
/// reader of the whole estate.
#[must_use]
pub fn portfolio(
    visible: &BTreeSet<ScanTarget>,
    graded: &Graded,
    licence_total: u64,
    overdue: i64,
    names: &Names,
) -> PortfolioScorecard {
    let mut distribution: BTreeMap<SecurityGrade, u64> =
        SecurityGrade::ALL.iter().map(|g| (*g, 0)).collect();
    let mut weakest: Option<(ScanTarget, i64, f64)> = None;
    let mut observed = 0;
    for target in visible {
        let grade = graded
            .grades
            .get(target)
            .copied()
            .unwrap_or(TargetGrade::UNOBSERVED);
        *distribution.entry(grade.grade).or_default() += 1;
        let (Some(score), Some(points)) = (grade.score, grade.risk_points) else {
            continue;
        };
        observed += 1;
        if weakest.is_none_or(|(_, s, p)| weaker((score, points), (s, p))) {
            weakest = Some((*target, score, points));
        }
    }
    PortfolioScorecard {
        total_targets: visible.len(),
        observed_targets: observed,
        grades: SecurityGrade::ALL
            .iter()
            .map(|grade| GradeCount {
                grade: *grade,
                targets: distribution.get(grade).copied().unwrap_or(0),
            })
            .collect(),
        weakest_target: weakest
            .map(|(target, score, points)| WeakestTarget::named(target, score, points, names)),
        risk_points: graded.whole.weighed(licence_total).risk_points(WEIGHTS),
        open_critical_count: graded.whole.critical,
        open_high_count: graded.whole.high,
        open_kev_count: graded.whole.kev,
        overdue_count: overdue,
        license_violation_count: licence_total,
    }
}
