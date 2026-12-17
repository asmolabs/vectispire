//! The grid's rule — Java's `OwaspCoverage`, pure: what this deployment can say about each category,
//! and why.
//!
//! **An open finding is a fact, whatever examined the target since**: findings decide first, the
//! evidence decides only whether a zero means anything. **A scan having run is not the question; which
//! of its steps produced is** (decision 0032 §6, decision 0007): an image-only scope must not read the
//! secrets category clean, nor a repository whose secret step failed.
//!
//! The English sentence of each line ([`CoverageReason::sentence`]) is a rendering of its code and values,
//! never a second source; a screen in another language renders the code (decision 0019).

use crate::compliance::soa::Declaration;
use crate::gate::Observation;
use crate::issue::FindingType;
use crate::scope::Scope;
use crate::target::ScanTarget;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub use vectispire_contracts::owasp::coverage::{
    CATEGORIES, DeclaredGrid, Evidence, Measurement, OwaspScope,
};

/// The key the Top 10 declarations are filed under in `t_control_declaration` — not a compliance
/// framework: the engine does not evaluate it.
pub const FRAMEWORK: &str = "OWASP_2021";

pub use vectispire_contracts::owasp::coverage::{GapCount, category};

/// Its title.
#[must_use]
pub fn title_of(id: &str) -> Option<&'static str> {
    CATEGORIES.iter().find(|(c, _)| *c == id).map(|(_, t)| *t)
}

pub use vectispire_contracts::owasp::coverage::State;

/// The category a finding of this type belongs to, by rule: A05 ← infrastructure checks, A06 ← known
/// vulnerabilities and components past support, A07 ← exposed secrets (CWE-798; one category, never two).
#[must_use]
pub const fn category_of(kind: FindingType) -> Option<&'static str> {
    match kind {
        FindingType::Iac => Some("A05"),
        FindingType::Vulnerability | FindingType::Eol => Some("A06"),
        FindingType::Secret => Some("A07"),
        _ => None,
    }
}

/// The one type whose findings carry their category on the issue: code analysis, whose rules declare it.
pub const DECLARES_ITS_CATEGORY: FindingType = FindingType::Sast;

/// The types [`category_of`] places in this category, in the enumeration's order.
#[must_use]
pub fn types_placed_in(id: &str) -> Vec<FindingType> {
    FindingType::ALL
        .iter()
        .copied()
        .filter(|kind| category_of(*kind) == Some(id))
        .collect()
}

/// Where one issue lands, by the grid's placement and nothing else: its type's category, or for code
/// analysis the category its rule declared — the backlog's `owasp_category` filter selects the same set.
#[must_use]
pub fn placement_of(kind: FindingType, declared: Option<&str>) -> Option<&'static str> {
    category_of(kind).or_else(|| {
        if kind == DECLARES_ITS_CATEGORY {
            declared.and_then(category)
        } else {
            None
        }
    })
}

/// Where one issue lands, including SARIF plugins and CI imports (`sast`, `plugin`, `imported`) that
/// carry their own OWASP 2021 category — used by the weekly flows beside [`placement_of`].
#[must_use]
pub fn placement_with_sarif(kind: FindingType, declared: Option<&str>) -> Option<&'static str> {
    category_of(kind).or_else(|| {
        if matches!(
            kind,
            FindingType::Sast | FindingType::Plugin | FindingType::Imported
        ) {
            declared.and_then(category)
        } else {
            None
        }
    })
}

/// The open code findings the grid places in no category, never below zero: two reads, and a finding
/// categorised between them would count as minus one.
#[must_use]
pub fn unplaced_code(open_code: i64, open_by_category: &BTreeMap<String, i64>) -> i64 {
    let placed: i64 = open_by_category
        .iter()
        .filter(|(c, _)| category(c).is_some())
        .map(|(_, n)| *n)
        .sum();
    (open_code - placed).max(0)
}

/// Whether a target's scans can examine it for this type at all: an image's scan runs the dependency
/// step alone (vulnerabilities, components past support, licences).
#[must_use]
pub const fn examinable(kind: FindingType, target: ScanTarget) -> bool {
    match target {
        ScanTarget::Repository(_) => true,
        ScanTarget::Container(_) => matches!(
            kind,
            FindingType::Vulnerability | FindingType::Eol | FindingType::License
        ),
    }
}

pub use vectispire_contracts::owasp::coverage::Gap;

pub use vectispire_contracts::owasp::coverage::ReasonCode;
pub use vectispire_contracts::owasp::coverage::{CoverageReason, DeclaredCoverageLine};

const CODE_OFF: &str = "only the rule this product ships is installed";

fn nothing_open(what: &str) -> String {
    format!(
        "Scanned by {what} — the latest scan of every target it applies to examined it — with nothing open."
    )
}

fn wire_names(types: &[FindingType]) -> Vec<String> {
    types.iter().map(|t| t.wire_name().to_owned()).collect()
}

/// One category of one grid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct CoverageLine {
    pub id: String,
    pub title: String,
    pub state: State,
    /// Open findings; zero unless `state` is [`State::Findings`].
    pub findings: i64,
    /// `reason`, in English, meant to be quoted.
    pub because: String,
    pub reason: CoverageReason,
}

impl CoverageLine {
    fn of(id: &str, title: &str, state: State, findings: i64, reason: CoverageReason) -> Self {
        Self {
            id: id.to_owned(),
            title: title.to_owned(),
            state,
            findings,
            because: reason.sentence(),
            reason,
        }
    }
}

/// The ten lines and their figures. `covered` — how many of the ten any scanner here can speak to at all
/// — is the figure an assessment starts from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Grid {
    pub lines: Vec<CoverageLine>,
    pub covered: i64,
    pub with_findings: i64,
    pub unmeasured: i64,
}

/// Where a category's examination comes from: the types placed in it, or code analysis.
enum Source<'a> {
    Types(&'a [FindingType]),
    Code(&'a str),
}

impl Source<'_> {
    fn applies_to(&self, target: ScanTarget) -> bool {
        match self {
            Self::Types(types) => types.iter().any(|t| examinable(*t, target)),
            Self::Code(_) => matches!(target, ScanTarget::Repository(_)),
        }
    }

    fn gap_of(&self, evidence: &Evidence) -> Option<Gap> {
        match evidence.observation {
            Observation::Ok => {}
            Observation::LastScanFailed => return Some(Gap::LastScanFailed),
            Observation::NeverScanned | Observation::InProgress => return Some(Gap::NeverScanned),
        }
        if evidence.examined.is_none() {
            return Some(Gap::Unrecorded);
        }
        match self {
            // Every type this target can be examined for: A06 is "vulnerable *and* outdated".
            Self::Types(types) => (!types
                .iter()
                .filter(|t| examinable(**t, evidence.target))
                .all(|t| evidence.examined_for(*t)))
            .then_some(Gap::StepAbsent),
            Self::Code(category) => {
                if !evidence.examined_for(FindingType::Sast) {
                    Some(Gap::StepAbsent)
                } else {
                    match &evidence.code_reaches {
                        None => Some(Gap::LanguagesUnrecorded),
                        Some(reached) if reached.contains(*category) => None,
                        Some(_) => Some(Gap::NoRuleForItsLanguages),
                    }
                }
            }
        }
    }
}

/// The grid of a scope, read over `targets` — every target the counts were read over.
#[must_use]
pub fn assess(measurement: &Measurement, targets: &[Evidence]) -> Grid {
    grid(measurement, targets, false)
}

/// One target's own grid — the line the weekly record keeps for it. A category the target cannot be
/// examined for at all (an image, for secrets) reads [`State::NotCovered`] here, so a fold of a scope's
/// lines can leave it aside.
#[must_use]
pub fn assess_target(measurement: &Measurement, target: &Evidence) -> Grid {
    grid(measurement, std::slice::from_ref(target), true)
}

fn grid(measurement: &Measurement, targets: &[Evidence], one_target: bool) -> Grid {
    let lines: Vec<CoverageLine> = CATEGORIES
        .iter()
        .map(|(id, title)| line(id, title, measurement, targets, one_target))
        .collect();
    let count = |keep: &dyn Fn(&CoverageLine) -> bool| {
        i64::try_from(lines.iter().filter(|l| keep(l)).count()).unwrap_or(i64::MAX)
    };
    Grid {
        covered: count(&|l| l.state != State::NotCovered),
        with_findings: count(&|l| l.state == State::Findings),
        unmeasured: count(&|l| l.state == State::NotMeasured),
        lines,
    }
}

const fn measures(kind: FindingType, measurement: &Measurement) -> bool {
    match kind {
        FindingType::Eol => measurement.end_of_life_enabled,
        _ => true,
    }
}

fn line(
    id: &str,
    title: &str,
    measurement: &Measurement,
    targets: &[Evidence],
    one_target: bool,
) -> CoverageLine {
    let types = types_placed_in(id);
    // Two ways in: a type covers a category by rule; code analysis because an installed rule says so;
    // plugins and SARIF imports contribute open findings directly when tagged with an OWASP 2021 category.
    let declared = measurement.declared_by_rules.contains(id);
    let external_findings = measurement
        .open_external_by_category
        .get(id)
        .copied()
        .unwrap_or(0);
    if types.is_empty() && !declared && external_findings == 0 {
        return CoverageLine::of(
            id,
            title,
            State::NotCovered,
            0,
            CoverageReason::of(ReasonCode::NoScanner),
        );
    }
    // A type switched off measures nothing, and its zero is not a result.
    let measured: Vec<FindingType> = types
        .iter()
        .copied()
        .filter(|t| measures(*t, measurement))
        .collect();
    let code_measured = declared && measurement.code_analysis_enabled;
    if measured.is_empty() && !code_measured && external_findings == 0 {
        let reason = if types.is_empty() {
            CoverageReason::of(ReasonCode::CodeAnalysisOff)
        } else if declared {
            CoverageReason::naming(ReasonCode::DetectionAndCodeAnalysisOff, &types)
        } else {
            CoverageReason::naming(ReasonCode::DetectionOff, &types)
        };
        return CoverageLine::of(id, title, State::NotMeasured, 0, reason);
    }
    let findings: i64 = measured
        .iter()
        .map(|t| measurement.open_by_type.get(t).copied().unwrap_or(0))
        .sum::<i64>()
        + if code_measured {
            measurement.open_by_category.get(id).copied().unwrap_or(0)
        } else {
            0
        }
        + external_findings;
    if findings > 0 {
        return CoverageLine::of(
            id,
            title,
            State::Findings,
            findings,
            CoverageReason::of(ReasonCode::OpenFindings),
        );
    }
    let source = if measured.is_empty() {
        Source::Code(id)
    } else {
        Source::Types(&measured)
    };
    let by_types = matches!(source, Source::Types(_));
    if targets.is_empty() {
        return CoverageLine::of(
            id,
            title,
            State::NotMeasured,
            0,
            CoverageReason::of(ReasonCode::NothingScanned),
        );
    }
    let applicable: Vec<&Evidence> = targets
        .iter()
        .filter(|e| source.applies_to(e.target))
        .collect();
    if applicable.is_empty() {
        return match (one_target, by_types) {
            (true, true) => CoverageLine::of(
                id,
                title,
                State::NotCovered,
                0,
                CoverageReason::naming(ReasonCode::TargetKindNotExamined, &measured),
            ),
            (true, false) => CoverageLine::of(
                id,
                title,
                State::NotCovered,
                0,
                CoverageReason::of(ReasonCode::CodeAnalysisReadsRepositoriesOnly),
            ),
            (false, true) => CoverageLine::of(
                id,
                title,
                State::NotMeasured,
                0,
                CoverageReason::naming(ReasonCode::NoExaminableTargetInScope, &measured),
            ),
            (false, false) => CoverageLine::of(
                id,
                title,
                State::NotCovered,
                0,
                CoverageReason::of(ReasonCode::NoRepositoryInScope),
            ),
        };
    }
    let mut gaps: BTreeMap<Gap, i64> = BTreeMap::new();
    for evidence in &applicable {
        if let Some(gap) = source.gap_of(evidence) {
            *gaps.entry(gap).or_default() += 1;
        }
    }
    if gaps.is_empty() {
        let reason = if by_types {
            CoverageReason::naming(ReasonCode::ExaminedNothingOpen, &measured)
        } else {
            CoverageReason::of(ReasonCode::CodeExaminedNothingOpen)
        };
        return CoverageLine::of(id, title, State::NoFinding, 0, reason);
    }
    let reason = if by_types {
        CoverageReason::unexamined(
            ReasonCode::TargetsNotExamined,
            &measured,
            applicable.len(),
            &gaps,
        )
    } else {
        CoverageReason::unexamined(
            ReasonCode::RepositoriesNotExamined,
            &[],
            applicable.len(),
            &gaps,
        )
    };
    CoverageLine::of(id, title, State::NotMeasured, 0, reason)
}

/// One category of one target's grid, with the open findings whose triage is settled counted apart —
/// the line the weekly record keeps (`t_owasp_weekly_coverage`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Split {
    pub id: String,
    pub state: State,
    /// Open, triage not settled: the grid's own figure.
    pub open: i64,
    /// Open, triage settled — kept apart: dropped, an accepted risk vanishes; added in, it reads as work.
    pub settled: i64,
}

/// The two readings of one target side by side: the difference of two grids, never below zero.
#[must_use]
pub fn split(unsettled: &Grid, all: &Grid) -> Vec<Split> {
    unsettled
        .lines
        .iter()
        .map(|line| {
            let with_settled = all
                .lines
                .iter()
                .find(|l| l.id == line.id)
                .map_or(0, |l| l.findings);
            Split {
                id: line.id.clone(),
                state: line.state,
                open: line.findings,
                settled: (with_settled - line.findings).max(0),
            }
        })
        .collect()
}

/// One category over several targets, from each target's recorded line — the live grid's answer for the
/// same targets, by construction. `None` when no target was recorded.
#[must_use]
pub fn across_targets(id: &str, per_target: &[Split]) -> Option<Split> {
    if per_target.is_empty() {
        return None;
    }
    let open: i64 = per_target.iter().map(|s| s.open).sum();
    let settled: i64 = per_target.iter().map(|s| s.settled).sum();
    if open > 0 {
        return Some(Split {
            id: id.to_owned(),
            state: State::Findings,
            open,
            settled,
        });
    }
    let applicable: Vec<State> = per_target
        .iter()
        .map(|s| s.state)
        .filter(|s| *s != State::NotCovered)
        .collect();
    let state = if applicable.is_empty() {
        if types_placed_in(id).is_empty() {
            State::NotCovered
        } else {
            State::NotMeasured
        }
    } else if applicable
        .iter()
        .all(|s| matches!(s, State::NoFinding | State::Findings))
    {
        State::NoFinding
    } else {
        State::NotMeasured
    };
    Some(Split {
        id: id.to_owned(),
        state,
        open: 0,
        settled,
    })
}

// ------------------------------------------------------------------ the grid as the organisation reads it

/// What [`CoverageReason`] is built from or answers with this crate's own types: its methods that read the
/// domain, kept here when the view moved to `vectispire_contracts`.
pub trait CoverageReasonExt: Sized {
    fn naming(code: ReasonCode, types: &[FindingType]) -> Self;
    fn unexamined(
        code: ReasonCode,
        types: &[FindingType],
        applicable: usize,
        gaps: &BTreeMap<Gap, i64>,
    ) -> Self;
    /// The reason in English — the line's `because`, which an export quotes as it stands.
    #[must_use]
    fn sentence(&self) -> String;
}

impl CoverageReasonExt for CoverageReason {
    fn naming(code: ReasonCode, types: &[FindingType]) -> Self {
        Self {
            types: wire_names(types),
            ..Self::of(code)
        }
    }
    fn unexamined(
        code: ReasonCode,
        types: &[FindingType],
        applicable: usize,
        gaps: &BTreeMap<Gap, i64>,
    ) -> Self {
        let counts: Vec<GapCount> = gaps
            .iter()
            .map(|(gap, targets)| GapCount {
                gap: *gap,
                targets: *targets,
            })
            .collect();
        Self {
            code,
            types: wire_names(types),
            missing: Some(counts.iter().map(|c| c.targets).sum()),
            applicable: Some(i64::try_from(applicable).unwrap_or(i64::MAX)),
            gaps: counts,
        }
    }
    fn sentence(&self) -> String {
        let what = self.types.join(", ");
        match self.code {
            ReasonCode::NoScanner => {
                "No scanner in this deployment produces a finding in this category.".to_owned()
            }
            ReasonCode::CodeAnalysisOff => {
                "Only the rule this product ships is installed: code analysis runs, but reads almost nothing.".to_owned()
            }
            ReasonCode::DetectionOff => format!(
                "Detection is switched off for {what}, so this category is not measured."
            ),
            ReasonCode::DetectionAndCodeAnalysisOff => format!(
                "Detection is switched off for {what}, and {CODE_OFF}, so this category is not measured."
            ),
            ReasonCode::OpenFindings => "Open findings placed here by rule.".to_owned(),
            ReasonCode::NothingScanned => {
                "Nothing has been scanned yet, so no finding of this category could exist."
                    .to_owned()
            }
            ReasonCode::TargetKindNotExamined => format!(
                "Nothing here examines this kind of target for {what}: an image's scan reads its dependencies only."
            ),
            ReasonCode::CodeAnalysisReadsRepositoriesOnly => {
                "Only code analysis places findings here, and it reads repositories, not images."
                    .to_owned()
            }
            ReasonCode::NoExaminableTargetInScope => format!(
                "No target in this scope can be examined for {what}: an image's scan reads its dependencies only, and this scope holds no repository."
            ),
            ReasonCode::NoRepositoryInScope => {
                "Only code analysis places findings here, and this scope holds no repository for it to read."
                    .to_owned()
            }
            ReasonCode::ExaminedNothingOpen => nothing_open(&what),
            ReasonCode::CodeExaminedNothingOpen => nothing_open("code analysis"),
            ReasonCode::TargetsNotExamined => self.unexamined_sentence(&what, "target", "targets"),
            ReasonCode::RepositoriesNotExamined => {
                self.unexamined_sentence("code analysis", "repository", "repositories")
            }
        }
    }
}

/// What [`DeclaredGrid`] is built from or answers with this crate's own types: its methods that read the
/// domain, kept here when the view moved to `vectispire_contracts`.
pub trait DeclaredGridExt: Sized {
    /// The grid joined to the declarations filed under [`FRAMEWORK`]; any other framework's are ignored.
    #[must_use]
    fn of(
        grid: Grid,
        declarations: &[Declaration],
        scope: Option<OwaspScope>,
        unplaced_code: i64,
    ) -> Self;
}

impl DeclaredGridExt for DeclaredGrid {
    fn of(
        grid: Grid,
        declarations: &[Declaration],
        scope: Option<OwaspScope>,
        unplaced_code: i64,
    ) -> Self {
        let declared = |id: &str| {
            declarations
                .iter()
                .find(|d| d.framework == FRAMEWORK && d.control_id == id)
                .cloned()
        };
        Self {
            lines: grid
                .lines
                .into_iter()
                .map(|line| DeclaredCoverageLine {
                    declaration: declared(&line.id),
                    id: line.id,
                    title: line.title,
                    state: line.state,
                    findings: line.findings,
                    because: line.because,
                    reason: line.reason,
                })
                .collect(),
            covered: grid.covered,
            with_findings: grid.with_findings,
            unmeasured: grid.unmeasured,
            scope,
            unplaced_code,
        }
    }
}

impl From<&Scope> for OwaspScope {
    fn from(scope: &Scope) -> Self {
        Self {
            kind: scope.kind.wire_name().to_owned(),
            id: scope.id,
            name: scope.name.clone(),
            partial: scope.partial,
            target_count: i64::try_from(scope.targets.len()).unwrap_or(i64::MAX),
        }
    }
}

#[cfg(test)]
mod tests;
