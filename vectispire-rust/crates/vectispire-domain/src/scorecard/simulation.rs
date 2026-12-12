//! **Experimental**: the production score beside a candidate's, over the caller's own estate — Java's
//! `ScoreSimulationService` (`GET /api/v1/scorecards/simulation`, administrators). Nothing is graded that a
//! card, a badge or the ranking shows, and nothing is written.
//!
//! With every weight left out the candidate *is* the production formula (decision 0036), so a target's
//! `current…` and `candidate…` agree, and a scope's `current…` and `weakest…` do.

use super::card::{self, Coverage, Names, ScopeReads, TargetGrade, TargetRow, Terms};
use super::{Counts, SecurityGrade, WEIGHTS, Weights};
use crate::scope::Scope;
use crate::target::ScanTarget;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// A ceiling on every parameter, so a typing slip is refused in words rather than producing a table of
/// zeros.
const MAX_PARAMETER: f64 = 1_000_000.0;

/// The weights a request asks for; each one left out is the production one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SimulationQuery {
    pub exploited: Option<f64>,
    pub critical: Option<f64>,
    pub high: Option<f64>,
    pub medium: Option<f64>,
    pub low: Option<f64>,
    pub licence: Option<f64>,
    pub k: Option<f64>,
}

/// A weight that is negative, not finite or past the ceiling, or a `k` that is not positive — Java's
/// sentences.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WeightRefusal {
    #[error("{0} must be a number between 0 and 1000000.")]
    OutOfRange(&'static str),
    #[error("k must be greater than zero.")]
    KNotPositive,
}

impl TryFrom<SimulationQuery> for Weights {
    type Error = WeightRefusal;

    /// `CandidateScore.Weights`' checks, in its order: every weight in turn, then `k > 0`.
    fn try_from(query: SimulationQuery) -> Result<Self, WeightRefusal> {
        let weights = Self {
            exploited: query.exploited.unwrap_or(WEIGHTS.exploited),
            critical: query.critical.unwrap_or(WEIGHTS.critical),
            high: query.high.unwrap_or(WEIGHTS.high),
            medium: query.medium.unwrap_or(WEIGHTS.medium),
            low: query.low.unwrap_or(WEIGHTS.low),
            licence: query.licence.unwrap_or(WEIGHTS.licence),
            k: query.k.unwrap_or(WEIGHTS.k),
        };
        for (name, value) in [
            ("exploited", weights.exploited),
            ("critical", weights.critical),
            ("high", weights.high),
            ("medium", weights.medium),
            ("low", weights.low),
            ("licence", weights.licence),
            ("k", weights.k),
        ] {
            if !value.is_finite() || !(0.0..=MAX_PARAMETER).contains(&value) {
                return Err(WeightRefusal::OutOfRange(name));
            }
        }
        if weights.k <= 0.0 {
            return Err(WeightRefusal::KNotPositive);
        }
        Ok(weights)
    }
}

/// The parameters the simulation ran with.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ScoreSimulationWeights {
    pub exploited: f64,
    pub critical: f64,
    pub high: f64,
    pub medium: f64,
    pub low: f64,
    pub licence: f64,
    pub k: f64,
}

impl From<Weights> for ScoreSimulationWeights {
    fn from(w: Weights) -> Self {
        Self {
            exploited: w.exploited,
            critical: w.critical,
            high: w.high,
            medium: w.medium,
            low: w.low,
            licence: w.licence,
            k: w.k,
        }
    }
}

/// One target under both formulas.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ScoreSimulationTarget {
    pub target_kind: String,
    pub target_id: i64,
    pub target_name: String,
    pub current_score: Option<i64>,
    pub current_grade: SecurityGrade,
    pub candidate_score: Option<i64>,
    pub candidate_grade: SecurityGrade,
    pub candidate_exact: Option<f64>,
    pub candidate_risk_points: Option<f64>,
    pub exploited: u64,
    pub critical: u64,
    pub high: u64,
    pub medium: u64,
    pub low: u64,
    pub licences: u64,
}

/// The target a scope's weakest-link score is read from — listed among the response's `targets`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ScoreSimulationWeakestTarget {
    pub target_kind: String,
    pub target_id: i64,
    pub target_name: String,
}

/// One project or solution under both formulas, over the targets of it the caller sees.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ScoreSimulationScope {
    pub kind: String,
    pub id: i64,
    pub name: String,
    pub partial: bool,
    pub target_count: usize,
    pub observed_targets: usize,
    pub current_score: Option<i64>,
    pub current_grade: SecurityGrade,
    pub candidate_score: Option<i64>,
    pub candidate_grade: SecurityGrade,
    pub candidate_exact: Option<f64>,
    pub candidate_risk_points: Option<f64>,
    pub exploited: u64,
    pub critical: u64,
    pub high: u64,
    pub medium: u64,
    pub low: u64,
    pub licences: u64,
    pub current_licences: u64,
    /// False since 0.11.0, when the card started counting a scope's licences once; kept so a
    /// regression would show here.
    pub current_double_counted: bool,
    pub weakest_score: Option<i64>,
    pub weakest_grade: SecurityGrade,
    pub weakest_target: Option<ScoreSimulationWeakestTarget>,
}

/// How many of the listed targets read this grade under each formula.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ScoreSimulationGrade {
    pub grade: SecurityGrade,
    pub current: u64,
    pub candidate: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ScoreSimulation {
    pub weights: ScoreSimulationWeights,
    pub targets: Vec<ScoreSimulationTarget>,
    /// Every grade, `NO_DATA` included, in the scale's order; a zero row stays.
    pub grades: Vec<ScoreSimulationGrade>,
    /// Projects, then solutions, each by name.
    pub scopes: Vec<ScoreSimulationScope>,
}

/// What the simulation reads, all narrowed to the caller: the grading rows, the targets holding a
/// completed scan, each target's disallowed licences, the names, and the scopes the tree lists.
#[derive(Debug, Clone, Default)]
pub struct SimulationReads {
    pub rows: Vec<TargetRow>,
    pub completed: BTreeSet<ScanTarget>,
    pub violations: HashMap<ScanTarget, u64>,
    pub names: Names,
    pub scopes: Vec<Scope>,
}

fn by_target(rows: &[TargetRow]) -> BTreeMap<ScanTarget, Terms> {
    let mut grouped: BTreeMap<ScanTarget, Vec<&super::GradingRow>> = BTreeMap::new();
    for row in rows {
        if let Some(target) = row.target {
            grouped.entry(target).or_default().push(&row.row);
        }
    }
    grouped
        .into_iter()
        .map(|(target, rows)| (target, Terms::of(rows)))
        .collect()
}

/// Both scores for every target, project and solution the caller may see.
#[must_use]
pub fn simulate(reads: &SimulationReads, weights: Weights) -> ScoreSimulation {
    let current = card::grade_each(&reads.rows, &reads.completed, &reads.violations).grades;
    let terms = by_target(&reads.rows);
    let mut tally: BTreeMap<SecurityGrade, (u64, u64)> =
        SecurityGrade::ALL.iter().map(|g| (*g, (0, 0))).collect();
    let targets: Vec<(ScanTarget, ScoreSimulationTarget)> = current
        .iter()
        .map(|(target, before)| {
            let open = terms
                .get(target)
                .copied()
                .unwrap_or_default()
                .weighed(reads.violations.get(target).copied().unwrap_or(0));
            let row = target_row(*target, before, open, weights, &reads.names);
            if let Some(counts) = tally.get_mut(&before.grade) {
                counts.0 += 1;
            }
            if let Some(counts) = tally.get_mut(&row.candidate_grade) {
                counts.1 += 1;
            }
            (*target, row)
        })
        .collect();
    let mut scopes: Vec<ScoreSimulationScope> = reads
        .scopes
        .iter()
        .map(|scope| scope_row(scope, reads, &targets, weights))
        .collect();
    scopes.sort_by(|a, b| {
        (a.kind == "solution")
            .cmp(&(b.kind == "solution"))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then(a.id.cmp(&b.id))
    });
    ScoreSimulation {
        weights: weights.into(),
        grades: tally
            .into_iter()
            .map(|(grade, (current, candidate))| ScoreSimulationGrade {
                grade,
                current,
                candidate,
            })
            .collect(),
        targets: targets.into_iter().map(|(_, row)| row).collect(),
        scopes,
    }
}

fn target_row(
    target: ScanTarget,
    before: &TargetGrade,
    open: Counts,
    weights: Weights,
    names: &Names,
) -> ScoreSimulationTarget {
    // NO_DATA under both: the candidate changes the arithmetic, not what counts as observed.
    let observed = before.grade != SecurityGrade::NoData;
    let score = observed.then(|| open.score(weights));
    ScoreSimulationTarget {
        target_kind: target.kind().wire_name().to_owned(),
        target_id: target.id(),
        target_name: names.of(target),
        current_score: before.score,
        current_grade: before.grade,
        candidate_score: score,
        candidate_grade: score.map_or(SecurityGrade::NoData, SecurityGrade::from_score),
        candidate_exact: observed.then(|| open.exact(weights)),
        candidate_risk_points: observed.then(|| open.risk_points(weights)),
        exploited: open.exploited,
        critical: open.critical,
        high: open.high,
        medium: open.medium,
        low: open.low,
        licences: open.licences,
    }
}

fn scope_row(
    scope: &Scope,
    reads: &SimulationReads,
    targets: &[(ScanTarget, ScoreSimulationTarget)],
    weights: Weights,
) -> ScoreSimulationScope {
    let in_scope = |target: Option<ScanTarget>| target.is_some_and(|t| scope.targets.contains(&t));
    let scope_reads = ScopeReads {
        rows: reads
            .rows
            .iter()
            .filter(|row| in_scope(row.target))
            .cloned()
            .collect(),
        violations: reads.violations.clone(),
        completed: reads.completed.clone(),
        overdue: 0,
        names: reads.names.clone(),
    };
    let before = card::scope_card(scope, &scope_reads);
    let licences: u64 = scope
        .targets
        .iter()
        .map(|t| reads.violations.get(t).copied().unwrap_or(0))
        .sum();
    let counts = Terms::of(scope_reads.rows.iter().map(|r| &r.row)).weighed(licences);
    let coverage = Coverage {
        total: scope.targets.len(),
        observed: scope
            .targets
            .iter()
            .filter(|t| reads.completed.contains(t))
            .count(),
    };
    let observed = coverage.observed > 0;
    let candidate = observed.then(|| coverage.capped(counts.score(weights)));
    // The weakest observed target's candidate score, held at the scope's observed share as the sum is.
    let weakest = targets
        .iter()
        .filter(|(target, row)| scope.targets.contains(target) && row.candidate_score.is_some())
        .fold(None::<&ScoreSimulationTarget>, |weakest, (_, row)| {
            match (weakest, row.candidate_score, row.candidate_risk_points) {
                (None, _, _) => Some(row),
                (Some(w), Some(score), Some(points)) => {
                    let (ws, wp) = (
                        w.candidate_score.unwrap_or(i64::MAX),
                        w.candidate_risk_points.unwrap_or(0.0),
                    );
                    if score < ws || (score == ws && points > wp) {
                        Some(row)
                    } else {
                        Some(w)
                    }
                }
                (Some(w), _, _) => Some(w),
            }
        });
    let weakest_score = weakest
        .and_then(|row| row.candidate_score)
        .map(|score| coverage.capped(score));
    ScoreSimulationScope {
        kind: scope.kind.wire_name().to_owned(),
        id: scope.id,
        name: scope.name.clone(),
        partial: scope.partial,
        target_count: coverage.total,
        observed_targets: coverage.observed,
        current_score: before.score,
        current_grade: before.grade,
        candidate_score: candidate,
        candidate_grade: candidate.map_or(SecurityGrade::NoData, SecurityGrade::from_score),
        candidate_exact: observed.then(|| counts.exact(weights)),
        candidate_risk_points: observed.then(|| counts.risk_points(weights)),
        exploited: counts.exploited,
        critical: counts.critical,
        high: counts.high,
        medium: counts.medium,
        low: counts.low,
        licences,
        current_licences: before.license_violation_count,
        current_double_counted: before.license_violation_count != licences,
        weakest_score,
        weakest_grade: weakest_score.map_or(SecurityGrade::NoData, SecurityGrade::from_score),
        weakest_target: weakest.map(|row| ScoreSimulationWeakestTarget {
            target_kind: row.target_kind.clone(),
            target_id: row.target_id,
            target_name: row.target_name.clone(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_weight_is_refused_in_java_s_words_and_in_its_order() {
        let refused = |q: SimulationQuery| Weights::try_from(q).map_err(|e| e.to_string());
        assert_eq!(
            refused(SimulationQuery {
                high: Some(-1.0),
                k: Some(0.0),
                ..SimulationQuery::default()
            }),
            Err("high must be a number between 0 and 1000000.".into())
        );
        assert_eq!(
            refused(SimulationQuery {
                k: Some(0.0),
                ..SimulationQuery::default()
            }),
            Err("k must be greater than zero.".into())
        );
        assert_eq!(
            refused(SimulationQuery {
                licence: Some(f64::NAN),
                ..SimulationQuery::default()
            }),
            Err("licence must be a number between 0 and 1000000.".into())
        );
        assert_eq!(
            refused(SimulationQuery {
                exploited: Some(1_000_000.5),
                ..SimulationQuery::default()
            }),
            Err("exploited must be a number between 0 and 1000000.".into())
        );
        assert_eq!(Weights::try_from(SimulationQuery::default()), Ok(WEIGHTS));
    }
}
