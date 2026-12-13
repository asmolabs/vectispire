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
use crate::rules::Language;
use crate::scope::Scope;
use crate::target::ScanTarget;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use vectispire_kernel::wire_enum;

/// The 2021 edition, in the standard's order — the order a questionnaire asks the questions in.
pub const CATEGORIES: [(&str, &str); 10] = [
    ("A01", "Broken Access Control"),
    ("A02", "Cryptographic Failures"),
    ("A03", "Injection"),
    ("A04", "Insecure Design"),
    ("A05", "Security Misconfiguration"),
    ("A06", "Vulnerable and Outdated Components"),
    ("A07", "Identification and Authentication Failures"),
    ("A08", "Software and Data Integrity Failures"),
    ("A09", "Security Logging and Monitoring Failures"),
    ("A10", "Server-Side Request Forgery"),
];

/// The key the Top 10 declarations are filed under in `t_control_declaration` — not a compliance
/// framework: the engine does not evaluate it.
pub const FRAMEWORK: &str = "OWASP_2021";

/// The category's own spelling, when `id` is one of the ten.
#[must_use]
pub fn category(id: &str) -> Option<&'static str> {
    CATEGORIES.iter().find(|(c, _)| *c == id).map(|(c, _)| *c)
}

/// Its title.
#[must_use]
pub fn title_of(id: &str) -> Option<&'static str> {
    CATEGORIES.iter().find(|(c, _)| *c == id).map(|(_, t)| *t)
}

wire_enum! {
    /// What this deployment can say about one category — ordered from what needs attention to what does
    /// not. **Stored** by these names (`t_owasp_weekly_coverage.state`).
    pub enum State {
        /// A scanner covers it and found things.
        Findings => "FINDINGS",
        /// A scanner covers it and has not looked at this estate.
        NotMeasured => "NOT_MEASURED",
        /// No scanner here can produce a finding in it at all.
        NotCovered => "NOT_COVERED",
        /// A scanner covers it, looked, and found nothing.
        NoFinding => "NO_FINDING",
    }
}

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

/// What one target's newest finished scan says it was examined for — the evidence a category's "nothing
/// found" rests on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    pub target: ScanTarget,
    pub observation: Observation,
    /// The types whose step produced; `None` unless the scan completed and recorded them.
    pub examined: Option<BTreeSet<FindingType>>,
    /// The tree's languages its code-analysis rules read; `None` when either side went unrecorded —
    /// "nobody counted" is not "no rule reads it".
    pub analysed: Option<BTreeSet<Language>>,
    /// The categories an installed rule of one of `analysed` declares; `None` exactly when `analysed` is.
    pub code_reaches: Option<BTreeSet<String>>,
}

impl Evidence {
    /// A target with no finished scan.
    #[must_use]
    pub const fn never_scanned(target: ScanTarget) -> Self {
        Self {
            target,
            observation: Observation::NeverScanned,
            examined: None,
            analysed: None,
            code_reaches: None,
        }
    }

    /// The evidence of one finished scan: the rules' categories are today's, narrowed to the languages
    /// the scan's own rules read — a language they did not read is never credited.
    #[must_use]
    pub fn of(
        target: ScanTarget,
        observation: Observation,
        examined: Option<BTreeSet<FindingType>>,
        detected: Option<&BTreeSet<Language>>,
        sast_rules: Option<&BTreeSet<Language>>,
        declared_by_language: &BTreeMap<Language, BTreeSet<String>>,
    ) -> Self {
        let analysed: Option<BTreeSet<Language>> = match (detected, sast_rules) {
            (Some(detected), Some(rules)) => Some(detected.intersection(rules).copied().collect()),
            _ => None,
        };
        let code_reaches = analysed.as_ref().map(|languages| {
            languages
                .iter()
                .filter_map(|language| declared_by_language.get(language))
                .flatten()
                .cloned()
                .collect()
        });
        Self {
            target,
            examined: if observation == Observation::Ok {
                examined
            } else {
                None
            },
            observation,
            analysed,
            code_reaches,
        }
    }

    fn examined_for(&self, kind: FindingType) -> bool {
        self.examined.as_ref().is_some_and(|t| t.contains(&kind))
    }
}

wire_enum! {
    /// Why one target was not examined for a category, in the order the sentence names them.
    pub enum Gap {
        NeverScanned => "NEVER_SCANNED",
        LastScanFailed => "LAST_SCAN_FAILED",
        Unrecorded => "UNRECORDED",
        StepAbsent => "STEP_ABSENT",
        LanguagesUnrecorded => "LANGUAGES_UNRECORDED",
        NoRuleForItsLanguages => "NO_RULE_FOR_ITS_LANGUAGES",
    }
}

impl Gap {
    const fn words(self) -> &'static str {
        match self {
            Self::NeverScanned => "never finished a scan",
            Self::LastScanFailed => "whose latest scan failed",
            Self::Unrecorded => "whose latest scan predates the record of what it examined",
            Self::StepAbsent => "whose latest scan did not complete that step",
            Self::LanguagesUnrecorded => {
                "whose latest scan did not record its languages, or its rules'"
            }
            Self::NoRuleForItsLanguages => {
                "in whose languages no installed rule declares this category"
            }
        }
    }
}

wire_enum! {
    /// Why a line reads what it reads, as a token a screen translates.
    pub enum ReasonCode {
        NoScanner => "NO_SCANNER",
        // Spelled as when Java's switch could turn code analysis off: the token is a contract a screen and an
        // export read, and since 2.0 it means only the shipped rule is installed.
        CodeAnalysisOff => "CODE_ANALYSIS_OFF",
        DetectionOff => "DETECTION_OFF",
        DetectionAndCodeAnalysisOff => "DETECTION_AND_CODE_ANALYSIS_OFF",
        OpenFindings => "OPEN_FINDINGS",
        NothingScanned => "NOTHING_SCANNED",
        TargetKindNotExamined => "TARGET_KIND_NOT_EXAMINED",
        CodeAnalysisReadsRepositoriesOnly => "CODE_ANALYSIS_READS_REPOSITORIES_ONLY",
        NoExaminableTargetInScope => "NO_EXAMINABLE_TARGET_IN_SCOPE",
        NoRepositoryInScope => "NO_REPOSITORY_IN_SCOPE",
        ExaminedNothingOpen => "EXAMINED_NOTHING_OPEN",
        CodeExaminedNothingOpen => "CODE_EXAMINED_NOTHING_OPEN",
        TargetsNotExamined => "TARGETS_NOT_EXAMINED",
        RepositoriesNotExamined => "REPOSITORIES_NOT_EXAMINED",
    }
}

/// How many of the targets a category applies to were not examined for it, for one reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct GapCount {
    pub gap: Gap,
    pub targets: i64,
}

/// The reason of one line, with the values its sentence is made of — never inside a sentence, where a
/// translation could not reorder them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CoverageReason {
    pub code: ReasonCode,
    /// The finding types it names, by their wire names, in the order the sentence names them.
    pub types: Vec<String>,
    /// How many targets were not examined; only for the two "not examined" codes.
    pub missing: Option<i64>,
    pub applicable: Option<i64>,
    /// One count per reason, in [`Gap`]'s order, summing to `missing`.
    pub gaps: Vec<GapCount>,
}

const CODE_OFF: &str = "only the rule this product ships is installed";

impl CoverageReason {
    const fn of(code: ReasonCode) -> Self {
        Self {
            code,
            types: Vec::new(),
            missing: None,
            applicable: None,
            gaps: Vec::new(),
        }
    }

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

    /// The reason in English — the line's `because`, which an export quotes as it stands.
    #[must_use]
    pub fn sentence(&self) -> String {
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

    /// "2 of 3 targets…", and why each was not. Java concatenates the boxed counts, `null` included.
    fn unexamined_sentence(&self, what: &str, one: &str, many: &str) -> String {
        let why = self
            .gaps
            .iter()
            .map(|gap| format!("{} {}", gap.targets, gap.gap.words()))
            .collect::<Vec<_>>()
            .join(", ");
        let shown = |n: Option<i64>| n.map_or_else(|| "null".to_owned(), |n| n.to_string());
        format!(
            "{} of {} {} this category applies to {} not examined for it by {what} ({why}), so a zero here would not be a result.",
            shown(self.missing),
            shown(self.applicable),
            if self.applicable == Some(1) {
                one
            } else {
                many
            },
            if self.missing == Some(1) {
                "was"
            } else {
                "were"
            },
        )
    }
}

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

/// What the deployment measures, as opposed to what it found — read over some targets.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Measurement {
    /// Components past support are detected.
    pub end_of_life_enabled: bool,
    /// Code analysis runs **and** more than the shipped rule is installed.
    pub code_analysis_enabled: bool,
    /// Open findings per type (only the types [`category_of`] places are read).
    pub open_by_type: BTreeMap<FindingType, i64>,
    /// The categories the **installed** rules declare — what makes an empty category honest.
    pub declared_by_rules: BTreeSet<String>,
    /// Open code findings per declared category.
    pub open_by_category: BTreeMap<String, i64>,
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
    // Two ways in: a type covers a category by rule; code analysis because an installed rule says so.
    let declared = measurement.declared_by_rules.contains(id);
    if types.is_empty() && !declared {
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
    if measured.is_empty() && !code_measured {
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
        };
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

/// The project or solution a figure was computed over, as far as the reader sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct OwaspScope {
    /// `project` or `solution`.
    pub kind: String,
    pub id: i64,
    pub name: String,
    /// The scope holds targets the reader does not see; every figure covers the visible ones.
    pub partial: bool,
    pub target_count: i64,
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

/// One line of the grid and what the organisation states about it — `null` when nobody has.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct DeclaredCoverageLine {
    pub id: String,
    pub title: String,
    pub state: State,
    pub findings: i64,
    pub because: String,
    pub reason: CoverageReason,
    pub declaration: Option<Declaration>,
}

/// The grid beside the declarations — what the screen, the CSV and the evidence bundle's section 15 read
/// (Java's `OwaspGridService.DeclaredGrid`, the bundle's section written field for field).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct DeclaredGrid {
    pub lines: Vec<DeclaredCoverageLine>,
    pub covered: i64,
    pub with_findings: i64,
    pub unmeasured: i64,
    /// The project or solution, `null` for the reader's estate.
    pub scope: Option<OwaspScope>,
    /// Open code findings of the scope no category holds — counted beside the grid, never in a line.
    pub unplaced_code: i64,
}

impl DeclaredGrid {
    /// The grid joined to the declarations filed under [`FRAMEWORK`]; any other framework's are ignored.
    #[must_use]
    pub fn of(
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

#[cfg(test)]
mod tests;
