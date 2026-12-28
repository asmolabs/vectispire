//! The wire side of the domain's `owasp::coverage`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::owasp::coverage`.

use crate::compliance::soa::Declaration;
use crate::gate::Observation;
use crate::issue::FindingType;
use crate::rules::Language;
use crate::target::ScanTarget;
use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeMap;
use std::collections::BTreeSet;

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

    pub fn examined_for(&self, kind: FindingType) -> bool {
        self.examined.as_ref().is_some_and(|t| t.contains(&kind))
    }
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
    /// Open SARIF findings (`plugin` and `imported`) carrying an OWASP 2021 category or mapped CWE.
    pub open_external_by_category: BTreeMap<String, i64>,
}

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

impl CoverageReason {
    pub const fn of(code: ReasonCode) -> Self {
        Self {
            code,
            types: Vec::new(),
            missing: None,
            applicable: None,
            gaps: Vec::new(),
        }
    }

    /// "2 of 3 targets…", and why each was not. Java concatenates the boxed counts, `null` included.
    pub fn unexamined_sentence(&self, what: &str, one: &str, many: &str) -> String {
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

/// The category's own spelling, when `id` is one of the ten.
#[must_use]
pub fn category(id: &str) -> Option<&'static str> {
    CATEGORIES.iter().find(|(c, _)| *c == id).map(|(c, _)| *c)
}

/// How many of the targets a category applies to were not examined for it, for one reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct GapCount {
    pub gap: Gap,
    pub targets: i64,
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
