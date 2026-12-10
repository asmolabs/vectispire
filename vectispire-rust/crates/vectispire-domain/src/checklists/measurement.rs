//! What a line's rule finds on a project — Java's `MeasurementFacts`, `RuleEvaluation` and `Measurement`
//! (decision 0032 §6, and its amendments). The facts are what the owners recorded (scans, imports, the
//! backlog, the inventory, the schedules, the forges' readings); the evaluation applies the rule to them;
//! the measurement is the outcome, its typed reason when there is no data, the instant it is as of, and the
//! evidence — **stored as written** (`evidence_json`), its digest what an answer rests on.
//!
//! The evaluation, its sentences and the evidence's bytes are the JVM's, proven on facts the JVM evaluated
//! (`parity/Checklists.java`, `tests/java_parity_checklists.rs`). `NO_DATA` is never `PASS`: it says why.

use super::answers::MeasurementOutcome;
use super::rule::{
    Aggregation, AllowedComponent, CoverageScope, Metric, Ratio, Rule, SeverityThreshold,
    ToolScope, names,
};
use crate::digest::sha256_hex;
use crate::instant::{Duration, Instant};
use crate::issue::{FindingType, Severity};
use crate::rules::Language;
use crate::scan_artifacts::jackson::write_string;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

wire_enum! {
    /// Why a measurement has no data — declared in Java's order, which is the headline's: the first of the
    /// reasons met names the line.
    pub enum NoDataReason {
        NoRepository => "no_repository",
        NeverExamined => "never_examined",
        ForgeIntegrationDisabled => "forge_integration_disabled",
        ForgeUnlinked => "forge_unlinked",
        ForgeUnreadable => "forge_unreadable",
        StepAbsent => "step_absent",
        PluginUnsigned => "plugin_unsigned",
        PluginSignatureUnverified => "plugin_signature_unverified",
        PluginRegistryAuthenticationRequired => "plugin_registry_authentication_required",
        LanguageNotAnalysed => "language_not_analysed",
        ExaminationUnrecorded => "examination_unrecorded",
        LanguagesUnrecorded => "languages_unrecorded",
        InventoryAbsent => "inventory_absent",
        VersionUnrecorded => "version_unrecorded",
        PackagesUnrecorded => "packages_unrecorded",
        PackagesNotKept => "packages_not_kept",
        ScopeMatchesNothing => "scope_matches_nothing",
        ReviewIncomplete => "review_incomplete",
        NoChangeMerged => "no_change_merged",
        Stale => "stale",
        NotApplicableAnywhere => "not_applicable_anywhere",
        SuiteNotFound => "suite_not_found",
        NoTestRan => "no_test_ran",
    }
}

wire_enum! {
    /// What a look read.
    pub enum Source {
        Scan => "scan",
        SarifImport => "sarif_import",
        CoverageImport => "coverage_import",
        TestReportImport => "test_report_import",
        ForgeReview => "forge_review",
    }
}

/// A scan or an import a measurement read: which, when, and its digest when it has one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Look {
    pub source: Source,
    pub id: i64,
    pub at: Instant,
    #[serde(default)]
    pub digest: Option<String>,
}

wire_enum! {
    /// A plugin's state in a scan: decision 0017's three, and a refusal by its reason.
    pub enum PluginState {
        Produced => "PRODUCED",
        NotApplicable => "NOT_APPLICABLE",
        Absent => "ABSENT",
        RefusedUnsigned => "REFUSED_UNSIGNED",
        RefusedSignatureUnverified => "REFUSED_SIGNATURE_UNVERIFIED",
        RefusedRegistryAuthenticationRequired => "REFUSED_REGISTRY_AUTHENTICATION_REQUIRED",
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginRun {
    pub scan: Look,
    pub state: PluginState,
    /// The languages the manifest the scan named declares; `None` when that manifest is not known.
    #[serde(default)]
    pub reads: Option<BTreeSet<Language>>,
}

/// One scope on one repository, as its owner recorded it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum ScopeFacts {
    #[serde(rename_all = "camelCase")]
    Scanned {
        #[serde(default)]
        newest_producing: Option<Look>,
        sbom_stored: bool,
        recorded_within_age: i64,
        unrecorded_within_age: i64,
    },
    #[serde(rename_all = "camelCase")]
    PluginRuns {
        within_age: Vec<PluginRun>,
        scans_within_age: i64,
        named_before: bool,
    },
    #[serde(rename_all = "camelCase")]
    Imported {
        #[serde(default)]
        newest_producing: Option<Look>,
        unrecorded_within_age: bool,
    },
}

/// What a scan recorded of languages: its census, and what its SAST rules read.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanLanguages {
    #[serde(default)]
    pub detected: Option<BTreeSet<Language>>,
    #[serde(default)]
    pub sast_rules: Option<BTreeSet<Language>>,
}

/// Issues of one severity in one state, settled triage left out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssueCount {
    pub severity: String,
    pub state: String,
    pub count: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageCounts {
    pub path: String,
    pub lines_covered: i64,
    pub lines_total: i64,
    #[serde(default)]
    pub branches_covered: Option<i64>,
    #[serde(default)]
    pub branches_total: Option<i64>,
}

/// What a coverage import kept of its packages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Packages {
    /// An unscoped rule reads none.
    NotRead,
    /// The import predates per-package counts.
    Unrecorded,
    NotKept {
        why: String,
    },
    Kept {
        packages: Vec<PackageCounts>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoverageReport {
    pub look: Look,
    pub lines_covered: i64,
    pub lines_total: i64,
    #[serde(default)]
    pub branches_covered: Option<i64>,
    #[serde(default)]
    pub branches_total: Option<i64>,
    pub packages: Packages,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Suite {
    pub name: String,
    pub tests: i64,
    pub failures: i64,
    pub errors: i64,
    pub skipped: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestReport {
    pub look: Look,
    pub suites: Vec<Suite>,
}

/// A component of an SBOM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Component {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub purl: Option<String>,
}

impl Component {
    /// The version the SBOM states — none for a blank one or Syft's `UNKNOWN`.
    #[must_use]
    pub fn stated_version(&self) -> Option<&str> {
        self.version.as_deref().filter(|v| {
            let stripped = crate::text::java_strip(v);
            !stripped.is_empty() && !stripped.eq_ignore_ascii_case("UNKNOWN")
        })
    }

    fn purl(&self) -> &str {
        self.purl.as_deref().unwrap_or("")
    }
}

/// A forge's settings as a change-review reading stated them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReviewSettings {
    pub required_approvals: i64,
    pub author_approval_prevented: bool,
    pub direct_push_refused: bool,
    pub described: String,
}

impl ReviewSettings {
    #[must_use]
    pub const fn proves(&self, minimum_approvals: i64) -> bool {
        self.required_approvals >= minimum_approvals
            && self.author_approval_prevented
            && self.direct_push_refused
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MergedChange {
    pub reference: String,
    pub merged_at: Instant,
    pub peer_approvals: i64,
    pub author_approved: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewHistory {
    pub complete: bool,
    pub changes: Vec<MergedChange>,
}

/// `ChangeReviewEvidence`: what a reading of a forge found — each source read, or why it was not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangeReviewEvidence {
    pub forge: String,
    pub project: String,
    pub branch: String,
    pub window_days: i64,
    #[serde(default)]
    pub settings: Option<ReviewSettings>,
    #[serde(default)]
    pub settings_unread: Option<String>,
    #[serde(default)]
    pub history: Option<ReviewHistory>,
    #[serde(default)]
    pub history_unread: Option<String>,
}

impl ChangeReviewEvidence {
    /// `ChangeReviewEvidence.read`, leniently as Jackson's `path().asText()` reads a stored reading.
    #[must_use]
    pub fn read(stored: &str) -> Option<Self> {
        let node: serde_json::Value = serde_json::from_str(stored).ok()?;
        let text = |v: &serde_json::Value, key: &str| match v.get(key) {
            Some(serde_json::Value::String(s)) => s.clone(),
            Some(serde_json::Value::Null) | None => String::new(),
            Some(other) => other.to_string(),
        };
        let int = |v: &serde_json::Value, key: &str| {
            v.get(key).and_then(serde_json::Value::as_i64).unwrap_or(0)
        };
        let boolean = |v: &serde_json::Value, key: &str| {
            v.get(key)
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false)
        };
        let optional = |key: &str| {
            node.get(key)
                .filter(|v| !v.is_null())
                .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_owned))
        };
        let settings = node
            .get("settings")
            .filter(|v| v.is_object())
            .map(|s| ReviewSettings {
                required_approvals: int(s, "requiredApprovals"),
                author_approval_prevented: boolean(s, "authorApprovalPrevented"),
                direct_push_refused: boolean(s, "directPushRefused"),
                described: text(s, "described"),
            });
        let history = match node.get("history").filter(|v| v.is_object()) {
            Some(h) => {
                let mut changes = Vec::new();
                for entry in h
                    .get("changes")
                    .and_then(serde_json::Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    changes.push(MergedChange {
                        reference: text(entry, "reference"),
                        merged_at: Instant::parse(&text(entry, "mergedAt")).ok()?,
                        peer_approvals: int(entry, "peerApprovals"),
                        author_approved: boolean(entry, "authorApproved"),
                    });
                }
                Some(ReviewHistory {
                    complete: boolean(h, "complete"),
                    changes,
                })
            }
            None => None,
        };
        Some(Self {
            forge: text(&node, "forge").to_lowercase(),
            project: text(&node, "project"),
            branch: text(&node, "branch"),
            window_days: int(&node, "windowDays"),
            settings,
            settings_unread: optional("settingsUnread"),
            history,
            history_unread: optional("historyUnread"),
        })
    }

    /// `ChangeReviewEvidence.json`: the stored form, which a checklist line's look names by its SHA-256 — so
    /// written one way, as Java's `ObjectNode` writes it: the members in its order, an absent source `null`, an
    /// instant as `Instant.toString`, Jackson's escapes. Proven by the JVM (`tests/java_parity_change_reviews.rs`).
    #[must_use]
    pub fn json(&self) -> String {
        let mut out = String::from("{");
        put_string(&mut out, "forge", Some(&self.forge));
        out.push(',');
        put_string(&mut out, "project", Some(&self.project));
        out.push(',');
        put_string(&mut out, "branch", Some(&self.branch));
        out.push(',');
        put_raw(&mut out, "windowDays", &self.window_days.to_string());
        out.push(',');
        match &self.settings {
            Some(settings) => {
                out.push_str("\"settings\":{");
                put_raw(
                    &mut out,
                    "requiredApprovals",
                    &settings.required_approvals.to_string(),
                );
                out.push(',');
                put_raw(
                    &mut out,
                    "authorApprovalPrevented",
                    &settings.author_approval_prevented.to_string(),
                );
                out.push(',');
                put_raw(
                    &mut out,
                    "directPushRefused",
                    &settings.direct_push_refused.to_string(),
                );
                out.push(',');
                put_string(&mut out, "described", Some(&settings.described));
                out.push('}');
            }
            None => out.push_str("\"settings\":null"),
        }
        out.push(',');
        put_string(&mut out, "settingsUnread", self.settings_unread.as_deref());
        out.push(',');
        match &self.history {
            Some(history) => {
                out.push_str("\"history\":{");
                put_raw(&mut out, "complete", &history.complete.to_string());
                out.push_str(",\"changes\":[");
                for (index, change) in history.changes.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    out.push('{');
                    put_string(&mut out, "reference", Some(&change.reference));
                    out.push(',');
                    put_string(&mut out, "mergedAt", Some(&change.merged_at.to_string()));
                    out.push(',');
                    put_raw(
                        &mut out,
                        "peerApprovals",
                        &change.peer_approvals.to_string(),
                    );
                    out.push(',');
                    put_raw(
                        &mut out,
                        "authorApproved",
                        &change.author_approved.to_string(),
                    );
                    out.push('}');
                }
                out.push_str("]}");
            }
            None => out.push_str("\"history\":null"),
        }
        out.push(',');
        put_string(&mut out, "historyUnread", self.history_unread.as_deref());
        out.push('}');
        out
    }

    #[must_use]
    pub fn changes(&self) -> &'static str {
        if self.forge == "gitlab" {
            "merge requests"
        } else {
            "pull requests"
        }
    }
}

/// What the forges' readings say of one repository's reviews.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum ReviewFacts {
    Suspended {
        #[serde(default)]
        look: Option<Look>,
        why: String,
    },
    Unlinked {
        look: Look,
        why: String,
    },
    Unreadable {
        look: Look,
        why: String,
    },
    Read {
        look: Look,
        evidence: ChangeReviewEvidence,
    },
}

/// Everything a rule is applied to.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Facts {
    pub repository_ids: Vec<i64>,
    pub scopes: BTreeMap<String, BTreeMap<i64, ScopeFacts>>,
    pub counts: BTreeMap<String, BTreeMap<i64, Vec<IssueCount>>>,
    pub scheduled: BTreeMap<i64, bool>,
    pub coverage: BTreeMap<i64, CoverageReport>,
    pub tests: BTreeMap<i64, TestReport>,
    pub components: BTreeMap<i64, Vec<Component>>,
    pub languages: BTreeMap<i64, ScanLanguages>,
    pub reviews: BTreeMap<i64, ReviewFacts>,
}

// ------------------------------------------------------------------ the measurement

/// What one repository contributed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryEvidence {
    pub repository_id: i64,
    pub scope: Option<String>,
    /// `examined`, `not_applicable`, or the reason it lacks data for.
    pub status: EvidenceStatus,
    pub look: Option<Look>,
    pub met: Option<bool>,
    pub detail: Option<String>,
}

/// What one repository's line says: examined, not applicable, or the reason it lacks data. Its spelling is
/// the stored measurement's `status` — written once, here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceStatus {
    Examined,
    NotApplicable,
    Lacking(NoDataReason),
}

impl EvidenceStatus {
    /// The spelling the measurement's document stores.
    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Examined => "examined",
            Self::NotApplicable => "not_applicable",
            Self::Lacking(reason) => reason.wire_name(),
        }
    }
}

/// A figure over the project: issues of one severity in one scope, or under `all` the total judged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Figure {
    pub scope: String,
    pub severity: String,
    pub open: i64,
    pub resolved: i64,
    pub met: Option<bool>,
    pub detail: Option<String>,
}

/// What a rule found, at one instant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Measurement {
    pub outcome: MeasurementOutcome,
    pub reason: Option<NoDataReason>,
    /// The oldest evidence it rests on.
    pub as_of: Option<Instant>,
    pub repositories: Vec<RepositoryEvidence>,
    pub figures: Vec<Figure>,
    /// One sentence in English, for the audit entry and a document.
    pub summary: String,
}

fn put_string(out: &mut String, key: &str, value: Option<&str>) {
    out.push('"');
    out.push_str(key);
    out.push_str("\":");
    match value {
        Some(text) => write_string(out, text),
        None => out.push_str("null"),
    }
}

fn put_raw(out: &mut String, key: &str, value: &str) {
    out.push('"');
    out.push_str(key);
    out.push_str("\":");
    out.push_str(value);
}

fn bool_or_null(value: Option<bool>) -> String {
    value.map_or_else(|| "null".to_owned(), |b| b.to_string())
}

impl Measurement {
    /// The evidence as stored — keys in Jackson's insertion order, `null` written: what the row keeps and
    /// its digest covers.
    #[must_use]
    pub fn evidence_json(&self) -> String {
        let mut out = String::from("{");
        put_string(&mut out, "outcome", Some(self.outcome.wire_name()));
        out.push(',');
        put_string(&mut out, "reason", self.reason.map(NoDataReason::wire_name));
        out.push(',');
        put_string(
            &mut out,
            "asOf",
            self.as_of.map(Instant::java_string).as_deref(),
        );
        out.push_str(",\"repositories\":[");
        for (i, r) in self.repositories.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push('{');
            put_raw(&mut out, "repositoryId", &r.repository_id.to_string());
            out.push(',');
            put_string(&mut out, "scope", r.scope.as_deref());
            out.push(',');
            put_string(&mut out, "status", Some(r.status.wire_name()));
            out.push(',');
            match &r.look {
                Some(look) => {
                    put_string(&mut out, "source", Some(look.source.wire_name()));
                    out.push(',');
                    put_raw(&mut out, "sourceId", &look.id.to_string());
                    out.push(',');
                    put_string(&mut out, "at", Some(&look.at.java_string()));
                    out.push(',');
                    put_string(&mut out, "digest", look.digest.as_deref());
                }
                None => {
                    out.push_str("\"source\":null,\"sourceId\":null,\"at\":null,\"digest\":null")
                }
            }
            out.push(',');
            put_raw(&mut out, "met", &bool_or_null(r.met));
            out.push(',');
            put_string(&mut out, "detail", r.detail.as_deref());
            out.push('}');
        }
        out.push_str("],\"figures\":[");
        for (i, f) in self.figures.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push('{');
            put_string(&mut out, "scope", Some(&f.scope));
            out.push(',');
            put_string(&mut out, "severity", Some(&f.severity));
            out.push(',');
            put_raw(&mut out, "open", &f.open.to_string());
            out.push(',');
            put_raw(&mut out, "resolved", &f.resolved.to_string());
            out.push(',');
            put_raw(&mut out, "met", &bool_or_null(f.met));
            out.push(',');
            put_string(&mut out, "detail", f.detail.as_deref());
            out.push('}');
        }
        out.push_str("],");
        put_string(&mut out, "summary", Some(&self.summary));
        out.push('}');
        out
    }

    /// SHA-256 of the evidence: two measurements with the same digest judged the same evidence.
    #[must_use]
    pub fn evidence_digest(&self) -> String {
        sha256_hex(self.evidence_json())
    }

    /// "pass", "no_data (stale)".
    #[must_use]
    pub fn described(&self) -> String {
        match self.reason {
            Some(reason) => format!("{} ({reason})", self.outcome),
            None => self.outcome.wire_name().to_owned(),
        }
    }
}

// ------------------------------------------------------------------ one scope on one repository

#[derive(Debug, Clone)]
enum ScopeState {
    Examined(Look, Option<String>),
    NotApplicable(Look),
    Missing(NoDataReason, Option<Look>, Option<String>),
}

fn missing(reason: NoDataReason, newest: Option<Look>) -> ScopeState {
    ScopeState::Missing(reason, newest, None)
}

fn classify(facts: Option<&ScopeFacts>, since: Instant) -> ScopeState {
    match facts {
        None => missing(NoDataReason::NeverExamined, None),
        Some(ScopeFacts::Scanned {
            newest_producing,
            recorded_within_age,
            unrecorded_within_age,
            ..
        }) => {
            if let Some(newest) = newest_producing.as_ref().filter(|n| n.at >= since) {
                return ScopeState::Examined(newest.clone(), None);
            }
            if *recorded_within_age > 0 {
                return missing(NoDataReason::StepAbsent, newest_producing.clone());
            }
            if *unrecorded_within_age > 0 {
                return missing(
                    NoDataReason::ExaminationUnrecorded,
                    newest_producing.clone(),
                );
            }
            let reason = if newest_producing.is_some() {
                NoDataReason::Stale
            } else {
                NoDataReason::NeverExamined
            };
            missing(reason, newest_producing.clone())
        }
        Some(ScopeFacts::PluginRuns {
            within_age,
            scans_within_age,
            named_before,
        }) => {
            let mut within: Vec<&PluginRun> =
                within_age.iter().filter(|r| r.scan.at >= since).collect();
            // Newest first, a stable sort as Java's.
            within.sort_by_key(|r| std::cmp::Reverse(r.scan.at));
            if let Some(produced) = within.iter().find(|r| r.state == PluginState::Produced) {
                return ScopeState::Examined(produced.scan.clone(), None);
            }
            if let Some(failed) = within
                .iter()
                .find(|r| r.state != PluginState::NotApplicable)
            {
                let scan = Some(failed.scan.clone());
                let refused = |reason, why: &str| {
                    ScopeState::Missing(reason, scan.clone(), Some(why.to_owned()))
                };
                return match failed.state {
                    PluginState::RefusedUnsigned => refused(
                        NoDataReason::PluginUnsigned,
                        "the executor refused the plugin: its manifest declares no signer, a signer is required, and no waiver covers it",
                    ),
                    PluginState::RefusedSignatureUnverified => refused(
                        NoDataReason::PluginSignatureUnverified,
                        "the executor refused the plugin: the signer its manifest declares did not verify its image",
                    ),
                    PluginState::RefusedRegistryAuthenticationRequired => refused(
                        NoDataReason::PluginRegistryAuthenticationRequired,
                        "the executor refused the plugin: the registry of its image would not let the signature be read (authentication required)",
                    ),
                    _ => missing(NoDataReason::StepAbsent, scan.clone()),
                };
            }
            if let Some(first) = within.first() {
                return ScopeState::NotApplicable(first.scan.clone());
            }
            if *scans_within_age > 0 {
                return missing(NoDataReason::StepAbsent, None);
            }
            missing(
                if *named_before {
                    NoDataReason::Stale
                } else {
                    NoDataReason::NeverExamined
                },
                None,
            )
        }
        Some(ScopeFacts::Imported {
            newest_producing,
            unrecorded_within_age,
        }) => {
            if let Some(newest) = newest_producing.as_ref().filter(|n| n.at >= since) {
                return ScopeState::Examined(newest.clone(), None);
            }
            if *unrecorded_within_age {
                return missing(
                    NoDataReason::ExaminationUnrecorded,
                    newest_producing.clone(),
                );
            }
            let reason = if newest_producing.is_some() {
                NoDataReason::Stale
            } else {
                NoDataReason::NeverExamined
            };
            missing(reason, newest_producing.clone())
        }
    }
}

/// `SourceLanguages.isSource`: what a person writes code in, not a configuration or markup format.
#[must_use]
pub const fn is_source(language: Language) -> bool {
    !matches!(
        language,
        Language::Json
            | Language::Yaml
            | Language::Html
            | Language::Dockerfile
            | Language::Terraform
    )
}

fn language_names(languages: impl IntoIterator<Item = Language>) -> String {
    let mut names: Vec<&str> = languages.into_iter().map(Language::wire_name).collect();
    if names.is_empty() {
        return "none".to_owned();
    }
    names.sort_unstable();
    names.join(", ")
}

fn read(
    scope: &ToolScope,
    scoped: Option<&ScopeFacts>,
    state: ScopeState,
    languages: &BTreeMap<i64, ScanLanguages>,
) -> ScopeState {
    let ScopeState::Examined(look, _) = &state else {
        return state;
    };
    let recorded = (look.source == Source::Scan)
        .then(|| languages.get(&look.id))
        .flatten();
    match scope {
        ToolScope::BuiltIn(FindingType::Sast | FindingType::Quality) => semgrep(look, recorded),
        ToolScope::Plugin(_) => plugin(look, scoped, recorded),
        _ => state,
    }
}

fn semgrep(look: &Look, recorded: Option<&ScanLanguages>) -> ScopeState {
    let unrecorded = |why: String| {
        ScopeState::Missing(
            NoDataReason::LanguagesUnrecorded,
            Some(look.clone()),
            Some(why),
        )
    };
    let Some(detected) = recorded.and_then(|r| r.detected.as_ref()) else {
        return unrecorded(format!(
            "scan {} recorded no census of its tree: which languages it holds, and so whether its rules read any of them, is unknown",
            look.id
        ));
    };
    let Some(rules) = recorded.and_then(|r| r.sast_rules.as_ref()) else {
        return unrecorded(format!(
            "scan {} did not record which languages its SAST rules read",
            look.id
        ));
    };
    let source: BTreeSet<Language> = detected.iter().copied().filter(|l| is_source(*l)).collect();
    let read = format!(
        "its SAST rules read {}",
        language_names(rules.iter().copied())
    );
    if source.is_empty() {
        return ScopeState::Missing(
            NoDataReason::LanguageNotAnalysed,
            Some(look.clone()),
            Some(format!(
                "its tree holds no source language the census recognises (found: {}); {read} — nothing says its code was analysed",
                language_names(detected.iter().copied())
            )),
        );
    }
    let unread: Vec<Language> = source
        .iter()
        .copied()
        .filter(|l| !rules.contains(l))
        .collect();
    if !unread.is_empty() {
        return ScopeState::Missing(
            NoDataReason::LanguageNotAnalysed,
            Some(look.clone()),
            Some(format!(
                "not analysed: {} — source languages in its tree: {}; {read}",
                language_names(unread),
                language_names(source.iter().copied())
            )),
        );
    }
    ScopeState::Examined(
        look.clone(),
        Some(format!(
            "source languages analysed: {}",
            language_names(source)
        )),
    )
}

fn plugin(
    look: &Look,
    scoped: Option<&ScopeFacts>,
    recorded: Option<&ScanLanguages>,
) -> ScopeState {
    let Some(detected) = recorded.and_then(|r| r.detected.as_ref()) else {
        return ScopeState::Missing(
            NoDataReason::LanguagesUnrecorded,
            Some(look.clone()),
            Some(format!(
                "scan {} recorded no census of its tree: a plugin runs on such a tree whatever its languages, and may have read nothing",
                look.id
            )),
        );
    };
    let declared = match scoped {
        Some(ScopeFacts::PluginRuns { within_age, .. }) => within_age
            .iter()
            .find(|r| r.scan == *look)
            .and_then(|r| r.reads.as_ref()),
        _ => None,
    };
    let Some(reads) = declared else {
        return ScopeState::Missing(
            NoDataReason::LanguagesUnrecorded,
            Some(look.clone()),
            Some(format!(
                "the manifest scan {} ran the plugin with is no longer known: which languages it reads is unknown",
                look.id
            )),
        );
    };
    if !detected.iter().any(|l| reads.contains(l)) {
        return ScopeState::Missing(
            NoDataReason::LanguageNotAnalysed,
            Some(look.clone()),
            Some(format!(
                "it reads {}, and its tree holds none of them (found: {})",
                language_names(reads.iter().copied()),
                language_names(detected.iter().copied())
            )),
        );
    }
    let unread: Vec<Language> = detected
        .iter()
        .copied()
        .filter(|l| is_source(*l) && !reads.contains(l))
        .collect();
    ScopeState::Examined(
        look.clone(),
        Some(format!(
            "it reads {}{}",
            language_names(reads.iter().copied()),
            if unread.is_empty() {
                String::new()
            } else {
                format!(
                    "; source languages in its tree it does not read: {}",
                    language_names(unread)
                )
            }
        )),
    )
}

// ------------------------------------------------------------------ the collector

#[derive(Default)]
struct Collector {
    evidence: Vec<RepositoryEvidence>,
    missing: Vec<NoDataReason>,
    unmet: Vec<String>,
    included: BTreeSet<i64>,
    looks: Vec<Instant>,
}

const EXPLAINED: [NoDataReason; 11] = [
    NoDataReason::ForgeIntegrationDisabled,
    NoDataReason::ForgeUnlinked,
    NoDataReason::ForgeUnreadable,
    NoDataReason::ReviewIncomplete,
    NoDataReason::LanguageNotAnalysed,
    NoDataReason::LanguagesUnrecorded,
    NoDataReason::InventoryAbsent,
    NoDataReason::VersionUnrecorded,
    NoDataReason::PackagesUnrecorded,
    NoDataReason::PackagesNotKept,
    NoDataReason::ScopeMatchesNothing,
];

impl Collector {
    fn scope(
        &mut self,
        scope: &ToolScope,
        facts: &Facts,
        repositories: &[i64],
        since: Instant,
    ) -> BTreeSet<i64> {
        let key = scope.key();
        let scoped = facts.scopes.get(&key);
        let mut examined = BTreeSet::new();
        let mut everywhere_not_applicable = true;
        for repository in repositories {
            let about = scoped.and_then(|s| s.get(repository));
            let state = read(scope, about, classify(about, since), &facts.languages);
            let is_examined = matches!(state, ScopeState::Examined(..));
            everywhere_not_applicable &= matches!(state, ScopeState::NotApplicable(_));
            self.add(*repository, Some(&key), state);
            if is_examined {
                examined.insert(*repository);
            }
        }
        if everywhere_not_applicable {
            self.missing.push(NoDataReason::NotApplicableAnywhere);
        }
        examined
    }

    fn add(&mut self, repository: i64, scope: Option<&str>, state: ScopeState) {
        match state {
            ScopeState::Examined(look, note) => {
                self.looks.push(look.at);
                self.evidence.push(RepositoryEvidence {
                    repository_id: repository,
                    scope: scope.map(str::to_owned),
                    status: EvidenceStatus::Examined,
                    look: Some(look),
                    met: None,
                    detail: note,
                });
                self.included.insert(repository);
            }
            ScopeState::NotApplicable(look) => self.evidence.push(RepositoryEvidence {
                repository_id: repository,
                scope: scope.map(str::to_owned),
                status: EvidenceStatus::NotApplicable,
                look: Some(look),
                met: None,
                detail: Some(
                    "the plugin applies to none of its languages; left out of the figures"
                        .to_owned(),
                ),
            }),
            ScopeState::Missing(reason, newest, detail) => {
                self.missing(repository, scope, reason, newest, detail)
            }
        }
    }

    fn missing(
        &mut self,
        repository: i64,
        scope: Option<&str>,
        reason: NoDataReason,
        newest: Option<Look>,
        detail: Option<String>,
    ) {
        self.evidence.push(RepositoryEvidence {
            repository_id: repository,
            scope: scope.map(str::to_owned),
            status: EvidenceStatus::Lacking(reason),
            look: newest,
            met: None,
            detail,
        });
        self.missing.push(reason);
    }

    fn examined(
        &mut self,
        repository: i64,
        look: Look,
        failures: Vec<String>,
        detail: Option<String>,
    ) {
        let mut details: Vec<String> = detail
            .into_iter()
            .filter(|d| !d.trim().is_empty())
            .collect();
        details.extend(failures.iter().cloned());
        self.looks.push(look.at);
        self.evidence.push(RepositoryEvidence {
            repository_id: repository,
            scope: None,
            status: EvidenceStatus::Examined,
            look: Some(look),
            met: Some(failures.is_empty()),
            detail: (!details.is_empty()).then(|| details.join("; ")),
        });
        self.included.insert(repository);
        self.unmet.extend(
            failures
                .into_iter()
                .map(|f| format!("repository {repository}: {f}")),
        );
    }

    fn examined_unjudged(&mut self, repository: i64, look: Look, detail: String) {
        self.looks.push(look.at);
        self.evidence.push(RepositoryEvidence {
            repository_id: repository,
            scope: None,
            status: EvidenceStatus::Examined,
            look: Some(look),
            met: None,
            detail: Some(detail),
        });
        self.included.insert(repository);
    }

    fn complete(&self) -> bool {
        self.missing.is_empty()
    }

    fn first_reason(&self, headline: NoDataReason) -> String {
        if !EXPLAINED.contains(&headline) {
            return String::new();
        }
        self.evidence
            .iter()
            .find(|line| line.status == EvidenceStatus::Lacking(headline) && line.detail.is_some())
            .map_or_else(String::new, |line| {
                format!(
                    "; repository {}, {}",
                    line.repository_id,
                    line.detail.as_deref().unwrap_or("")
                )
            })
    }

    fn outcome(
        self,
        project_unmet: Vec<String>,
        figures: Vec<Figure>,
        what: &str,
        pass_figures: bool,
    ) -> Measurement {
        let as_of = self.looks.iter().min().copied();
        let distinct = |lines: &mut dyn Iterator<Item = &RepositoryEvidence>| {
            let mut seen: Vec<i64> = Vec::new();
            for line in lines {
                if !seen.contains(&line.repository_id) {
                    seen.push(line.repository_id);
                }
            }
            seen.len()
        };
        if let Some(headline) = self.missing.iter().min().copied() {
            let lacking = distinct(
                &mut self
                    .evidence
                    .iter()
                    .filter(|l| matches!(l.status, EvidenceStatus::Lacking(_))),
            );
            let summary = if headline == NoDataReason::NotApplicableAnywhere && lacking == 0 {
                "No data (not_applicable_anywhere): the plugin applies to no repository of the project.".to_owned()
            } else {
                format!(
                    "No data ({headline}) for {what}: {lacking} of {} repositories without evidence{}.",
                    distinct(&mut self.evidence.iter()),
                    self.first_reason(headline)
                )
            };
            return Measurement {
                outcome: MeasurementOutcome::NoData,
                reason: Some(headline),
                as_of,
                repositories: self.evidence,
                figures,
                summary,
            };
        }
        let mut failures = self.unmet.clone();
        failures.extend(project_unmet);
        if !failures.is_empty() {
            let shown = failures[..failures.len().min(10)].join("; ");
            let summary = format!(
                "Fail, {what}: {shown}{}",
                if failures.len() > 10 {
                    format!("; and {} more.", failures.len() - 10)
                } else {
                    ".".to_owned()
                }
            );
            return Measurement {
                outcome: MeasurementOutcome::Fail,
                reason: None,
                as_of,
                repositories: self.evidence,
                figures,
                summary,
            };
        }
        let passed: Vec<String> = if pass_figures {
            self.evidence
                .iter()
                .filter_map(|l| {
                    l.detail
                        .as_ref()
                        .map(|d| format!("repository {}: {d}", l.repository_id))
                })
                .collect()
        } else {
            Vec::new()
        };
        let summary = format!(
            "Pass, {what}, on {} {}{}{}.",
            self.included.len(),
            if self.included.len() == 1 {
                "repository"
            } else {
                "repositories"
            },
            as_of.map_or_else(String::new, |at| format!(", as of {}", at.java_string())),
            if passed.is_empty() {
                String::new()
            } else {
                format!(
                    ": {}{}",
                    passed[..passed.len().min(10)].join("; "),
                    if passed.len() > 10 {
                        format!("; and {} more", passed.len() - 10)
                    } else {
                        String::new()
                    }
                )
            }
        );
        Measurement {
            outcome: MeasurementOutcome::Pass,
            reason: None,
            as_of,
            repositories: self.evidence,
            figures,
            summary,
        }
    }
}

// ------------------------------------------------------------------ the kinds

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
            if count.state == "resolved" {
                pair.1 += count.count;
            } else {
                pair.0 += count.count;
            }
        }
    }
    counts
}

fn days(days: i64) -> String {
    format!("{days} {}", if days == 1 { "day" } else { "days" })
}

/// `ratio.movePointRight(2).stripTrailingZeros().toPlainString() + " %"`.
fn percent(ratio: &Ratio) -> String {
    format!("{} %", ratio.percent_text())
}

const VULNERABILITY_SCOPE: &str = "builtin:vulnerability";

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

#[allow(clippy::too_many_lines)]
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

const INVENTORY_ABSENT: &str = "its newest analysed scan no longer holds its SBOM and its inventory lists nothing — scan it again";
const MANAGED_ELSEWHERE: &str = "version managed outside the SBOM (a parent POM or a BOM, for one) — import an SBOM produced by the build, which states it";
const LISTED_PACKAGES: usize = 20;

fn inventory_absent(listed: &[Component], facts: Option<&ScopeFacts>) -> bool {
    listed.is_empty()
        && !matches!(
            facts,
            Some(ScopeFacts::Scanned {
                sbom_stored: true,
                ..
            })
        )
}

/// The package a purl names: up to its first `@`, `?` or `#`.
fn package_of(purl: &str) -> &str {
    let end = ['@', '?', '#']
        .iter()
        .filter_map(|c| purl.find(*c))
        .min()
        .unwrap_or(purl.len());
    &purl[..end]
}

fn packages<'a>(occurrences: &[&'a Component]) -> BTreeMap<String, Vec<&'a Component>> {
    let mut by_package: BTreeMap<String, Vec<&Component>> = BTreeMap::new();
    for c in occurrences {
        by_package
            .entry(package_of(c.purl()).to_owned())
            .or_default()
            .push(c);
    }
    by_package
}

fn described(name: &str, components: &[&Component]) -> String {
    let stated: BTreeSet<&str> = components
        .iter()
        .filter_map(|c| c.stated_version())
        .collect();
    let unstated = components.iter().any(|c| c.stated_version().is_none());
    if stated.is_empty() {
        format!("{name} with no version stated")
    } else {
        format!(
            "{name} at {}{}",
            stated.into_iter().collect::<Vec<_>>().join(", "),
            if unstated {
                " and with none stated"
            } else {
                ""
            }
        )
    }
}

fn listing(prefix: &str, occurrences: &[&Component]) -> String {
    let by_package = packages(occurrences);
    if by_package.len() == 1 {
        let (name, list) = by_package
            .iter()
            .next()
            .map(|(n, l)| (n.clone(), l.clone()))
            .unwrap_or_default();
        return described(&name, &list);
    }
    let named: Vec<String> = by_package
        .iter()
        .take(LISTED_PACKAGES)
        .map(|(name, list)| described(name, list))
        .collect();
    let rest = by_package.len() - named.len();
    format!(
        "{prefix} matches {} packages: {}{}",
        by_package.len(),
        named.join(", "),
        if rest > 0 {
            format!(", and {rest} more")
        } else {
            String::new()
        }
    )
}

fn occurrences(count: usize) -> String {
    format!(
        "{count} {}",
        if count == 1 {
            "occurrence"
        } else {
            "occurrences"
        }
    )
}

fn separator_sentence(prefix: &str) -> String {
    format!(
        "{prefix} ends on its separator and names no package — bind it without the last character"
    )
}

fn versions(
    components: &[AllowedComponent],
    facts: &Facts,
    repositories: &[i64],
    since: Instant,
) -> Measurement {
    let scoped = facts.scopes.get(VULNERABILITY_SCOPE);
    let mut collector = Collector::default();
    let empty = Vec::new();
    for repository in repositories {
        let about = scoped.and_then(|s| s.get(repository));
        let state = classify(about, since);
        let ScopeState::Examined(look, _) = state else {
            collector.add(*repository, None, state);
            continue;
        };
        let listed = facts.components.get(repository).unwrap_or(&empty);
        if inventory_absent(listed, about) {
            collector.missing(
                *repository,
                None,
                NoDataReason::InventoryAbsent,
                Some(look),
                Some(INVENTORY_ABSENT.to_owned()),
            );
            continue;
        }
        let (mut unmet, mut found, mut unrecorded) = (Vec::new(), Vec::new(), Vec::new());
        for allowed in components {
            let occurrences_of: Vec<&Component> = listed
                .iter()
                .filter(|c| names(&allowed.purl_prefix, c.purl()))
                .collect();
            if occurrences_of.is_empty() {
                unmet.push(if allowed.ends_on_separator() {
                    separator_sentence(&allowed.purl_prefix)
                } else {
                    format!("{} is not in its SBOM", allowed.purl_prefix)
                });
                continue;
            }
            let stated: BTreeSet<&str> = occurrences_of
                .iter()
                .filter_map(|c| c.stated_version())
                .collect();
            let unstated = occurrences_of
                .iter()
                .filter(|c| c.stated_version().is_none())
                .count();
            let several = packages(&occurrences_of).len() > 1;
            if stated.is_empty() {
                unrecorded.push(format!(
                    "{} is in its SBOM with no version stated ({}) — {MANAGED_ELSEWHERE}{}",
                    allowed.purl_prefix,
                    occurrences(unstated),
                    if several {
                        format!("; {}", listing(&allowed.purl_prefix, &occurrences_of))
                    } else {
                        String::new()
                    }
                ));
                continue;
            }
            found.push(if several {
                listing(&allowed.purl_prefix, &occurrences_of)
            } else {
                format!(
                    "{} at {}{}",
                    allowed.purl_prefix,
                    stated.iter().copied().collect::<Vec<_>>().join(", "),
                    if unstated > 0 {
                        format!(", and {} with no version stated", occurrences(unstated))
                    } else {
                        String::new()
                    }
                )
            });
            let refused: Vec<&str> = stated
                .iter()
                .copied()
                .filter(|v| !allowed.allows(v))
                .collect();
            if !refused.is_empty() {
                unmet.push(format!(
                    "{} at {}, not an allowed version",
                    allowed.purl_prefix,
                    refused.join(", ")
                ));
            }
        }
        if unmet.is_empty() && !unrecorded.is_empty() {
            let mut details = unrecorded;
            details.extend(found);
            collector.missing(
                *repository,
                None,
                NoDataReason::VersionUnrecorded,
                Some(look),
                Some(details.join("; ")),
            );
            continue;
        }
        found.extend(unrecorded);
        collector.examined(*repository, look, unmet, Some(found.join("; ")));
    }
    collector.outcome(
        Vec::new(),
        Vec::new(),
        &format!(
            "{} {} at allowed versions",
            components.len(),
            if components.len() == 1 {
                "declared package"
            } else {
                "declared packages"
            }
        ),
        false,
    )
}

fn present(
    prefixes: &[String],
    facts: &Facts,
    repositories: &[i64],
    since: Instant,
) -> Measurement {
    let scoped = facts.scopes.get(VULNERABILITY_SCOPE);
    let mut collector = Collector::default();
    let empty = Vec::new();
    for repository in repositories {
        let about = scoped.and_then(|s| s.get(repository));
        let state = classify(about, since);
        let ScopeState::Examined(look, _) = state else {
            collector.add(*repository, None, state);
            continue;
        };
        let listed = facts.components.get(repository).unwrap_or(&empty);
        if inventory_absent(listed, about) {
            collector.missing(
                *repository,
                None,
                NoDataReason::InventoryAbsent,
                Some(look),
                Some(INVENTORY_ABSENT.to_owned()),
            );
            continue;
        }
        let (mut unmet, mut found) = (Vec::new(), Vec::new());
        for prefix in prefixes {
            let occurrences_of: Vec<&Component> =
                listed.iter().filter(|c| names(prefix, c.purl())).collect();
            if occurrences_of.is_empty() {
                unmet.push(if prefix.ends_with(['/', '?', '#']) {
                    separator_sentence(prefix)
                } else {
                    format!("{prefix} is not in its SBOM")
                });
                continue;
            }
            found.push(listing(prefix, &occurrences_of));
        }
        collector.examined(*repository, look, unmet, Some(found.join("; ")));
    }
    collector.outcome(
        Vec::new(),
        Vec::new(),
        &format!(
            "{} {} present, whatever the version",
            prefixes.len(),
            if prefixes.len() == 1 {
                "declared package"
            } else {
                "declared packages"
            }
        ),
        false,
    )
}

fn peers(count: i64) -> String {
    format!("{count} {}", if count == 1 { "peer" } else { "peers" })
}

#[allow(clippy::too_many_lines)]
fn change_review(
    minimum_approvals: i64,
    window_days: i64,
    minimum_ratio: &Ratio,
    branch: Option<&str>,
    facts: &Facts,
    repositories: &[i64],
    since: Instant,
) -> Measurement {
    let mut collector = Collector::default();
    for repository in repositories {
        match facts.reviews.get(repository) {
            None => collector.missing(
                *repository,
                None,
                NoDataReason::NeverExamined,
                None,
                Some(
                    "no reading of its forge yet: the change-review measurement runs hourly"
                        .to_owned(),
                ),
            ),
            Some(ReviewFacts::Suspended { look, why }) => {
                collector.missing(
                    *repository,
                    None,
                    NoDataReason::ForgeIntegrationDisabled,
                    look.clone(),
                    Some(why.clone()),
                );
            }
            Some(ReviewFacts::Unlinked { look, why }) => {
                collector.missing(
                    *repository,
                    None,
                    NoDataReason::ForgeUnlinked,
                    Some(look.clone()),
                    Some(why.clone()),
                );
            }
            Some(ReviewFacts::Unreadable { look, why }) => {
                if look.at < since {
                    collector.missing(
                        *repository,
                        None,
                        NoDataReason::Stale,
                        Some(look.clone()),
                        None,
                    );
                } else {
                    collector.missing(
                        *repository,
                        None,
                        NoDataReason::ForgeUnreadable,
                        Some(look.clone()),
                        Some(why.clone()),
                    );
                }
            }
            Some(ReviewFacts::Read { look, evidence }) => {
                reviewed(
                    minimum_approvals,
                    window_days,
                    minimum_ratio,
                    &mut collector,
                    *repository,
                    look,
                    evidence,
                    since,
                );
            }
        }
    }
    let what = format!(
        "merged changes approved by at least {}{}, in {}{}",
        peers(minimum_approvals),
        if minimum_ratio.is_one() {
            ", every one".to_owned()
        } else {
            format!(", {} of them", percent(minimum_ratio))
        },
        days(window_days),
        branch.map_or_else(
            || " on the default branch".to_owned(),
            |b| format!(" on {b}")
        )
    );
    collector.outcome(Vec::new(), Vec::new(), &what, true)
}

#[allow(clippy::too_many_arguments)]
fn reviewed(
    minimum_approvals: i64,
    window_days: i64,
    minimum_ratio: &Ratio,
    collector: &mut Collector,
    repository: i64,
    look: &Look,
    evidence: &ChangeReviewEvidence,
    since: Instant,
) {
    if look.at < since {
        collector.missing(
            repository,
            None,
            NoDataReason::Stale,
            Some(look.clone()),
            None,
        );
        return;
    }
    let place = format!("{} {}", evidence.project, evidence.branch);
    if let Some(settings) = evidence
        .settings
        .as_ref()
        .filter(|s| s.proves(minimum_approvals))
    {
        collector.examined(
            repository,
            look.clone(),
            Vec::new(),
            Some(format!("{place}: settings: {}", settings.described)),
        );
        return;
    }
    let settings_note = evidence.settings.as_ref().map_or_else(
        || {
            format!(
                "settings not read: {}",
                evidence.settings_unread.as_deref().unwrap_or("unknown")
            )
        },
        |s| format!("settings: {}, not enough on their own", s.described),
    );
    let Some(history) = &evidence.history else {
        collector.missing(
            repository,
            None,
            NoDataReason::ForgeUnreadable,
            Some(look.clone()),
            Some(format!(
                "{place}: history not read: {}; {settings_note}",
                evidence.history_unread.as_deref().unwrap_or("unknown")
            )),
        );
        return;
    };
    if !history.complete {
        collector.missing(
            repository,
            None,
            NoDataReason::ReviewIncomplete,
            Some(look.clone()),
            Some(format!(
                "{place}: more {} were merged in the window than one reading takes ({} read)",
                evidence.changes(),
                history.changes.len()
            )),
        );
        return;
    }
    if evidence.window_days < window_days {
        collector.missing(
            repository,
            None,
            NoDataReason::ReviewIncomplete,
            Some(look.clone()),
            Some(format!(
                "{place}: the reading covers {}, the rule {}; the next reading covers it",
                days(evidence.window_days),
                days(window_days)
            )),
        );
        return;
    }
    let from = look.at - Duration::days(window_days);
    let merged: Vec<&MergedChange> = history
        .changes
        .iter()
        .filter(|c| c.merged_at >= from)
        .collect();
    if merged.is_empty() {
        collector.missing(
            repository,
            None,
            NoDataReason::NoChangeMerged,
            Some(look.clone()),
            Some(format!(
                "{place}: no {} merged in {}",
                evidence.changes().replace("requests", "request"),
                days(window_days)
            )),
        );
        return;
    }
    let unapproved: Vec<&str> = merged
        .iter()
        .filter(|c| c.peer_approvals < minimum_approvals)
        .map(|c| c.reference.as_str())
        .collect();
    let approved = i64::try_from(merged.len() - unapproved.len()).unwrap_or(0);
    let self_approved = merged.iter().filter(|c| c.author_approved).count();
    let counted = format!(
        "{approved} of {} merged {} approved by {} in {}{}",
        merged.len(),
        evidence.changes(),
        if minimum_approvals == 1 {
            "a peer".to_owned()
        } else {
            peers(minimum_approvals)
        },
        days(window_days),
        if self_approved == 0 {
            String::new()
        } else {
            format!(" ({self_approved} approved by their author too, not counted)")
        }
    );
    let mut unmet = Vec::new();
    if !minimum_ratio.at_least(approved, i64::try_from(merged.len()).unwrap_or(0)) {
        unmet.push(format!(
            "{counted}, fewer than {}; without: {}{}",
            percent(minimum_ratio),
            unapproved[..unapproved.len().min(10)].join(", "),
            if unapproved.len() > 10 {
                format!(" and {} more", unapproved.len() - 10)
            } else {
                String::new()
            }
        ));
    }
    let detail = format!(
        "{place}: {}{settings_note}",
        if unmet.is_empty() {
            format!("{counted}; ")
        } else {
            String::new()
        }
    );
    collector.examined(repository, look.clone(), unmet, Some(detail));
}

/// The languages a stored plugin manifest declares (`PluginManifest.languages`: none is the empty set);
/// `None` for a manifest that does not read.
#[must_use]
pub fn manifest_languages(stored: &str) -> Option<BTreeSet<Language>> {
    serde_json::from_str::<crate::plugins::PluginManifest>(stored)
        .ok()
        .map(|m| m.languages().clone())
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
