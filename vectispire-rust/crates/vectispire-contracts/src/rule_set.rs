//! The wire side of the domain's `rule_set`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::rule_set`.

use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::wire_enum;

/// An upload as the screen sends it: JSON, never an archive — nothing to extract server-side.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct UploadRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub files: Option<Vec<UploadedFile>>,
    /// `true` keeps the rules whose `metadata.subcategory` names `audit`. Absent or `false` leaves them out,
    /// rule by rule, as the catalogue's import does (Rust's: Java keeps an upload whole).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_audit_rules: Option<bool>,
    /// `true` keeps the rules whose `metadata.confidence` is `LOW`. Absent or `false` leaves them out; a rule
    /// that declares no confidence is kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_low_confidence_rules: Option<bool>,
}

/// One uploaded file: the operator's name — recorded, displayed, never a path — and its content.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct UploadedFile {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub content: Option<String>,
}

/// What a change of the active set would do to the backlog.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct TriageImpact {
    /// Rule ids holding open issues and absent from the new set, sorted.
    pub losing_issues: Vec<String>,
    /// The open issues that resolve at the next scan, with their triage.
    pub affected_issues: i64,
    pub added_rules: i32,
    pub removed_rules: i32,
}

/// A stored set as the screen lists it — everything but the rules themselves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct RuleSetSummary {
    pub id: i64,
    pub name: String,
    pub content_hash: String,
    pub rule_count: i32,
    pub file_count: i32,
    pub size_bytes: i64,
    /// The one set the scans run beside the bundled rules.
    pub active: bool,
    pub uploaded_by: Option<String>,
    pub uploaded_at: Instant,
    pub activation_note: Option<String>,
}

/// `POST /api/v1/rule-sets`'s answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Uploaded {
    pub id: i64,
    pub content_hash: String,
    pub rule_count: i32,
    pub file_count: i32,
    /// The rules declaring `subcategory: audit` the default filter left out — 0 when kept on request or when
    /// there were none. Rust's: said in the answer so a smaller set than uploaded is never a surprise.
    #[serde(default)]
    pub audit_rules_left_out: i32,
    /// The rules declaring `confidence: LOW` the default filter left out. A rule both audit and low counts in
    /// both.
    #[serde(default)]
    pub low_confidence_rules_left_out: i32,
}

/// `POST /api/v1/rule-sets/{id}/activate`'s answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Activated {
    pub id: i64,
    pub content_hash: String,
}

wire_enum! {
    /// Whether the installed rules reach the code in the estate.
    pub enum CoverageState {
        /// Only what Vectispire ships: one pattern, one language.
        Unconfigured => "unconfigured",
        /// Rules are present, and an ecosystem of the estate has none.
        Partial => "partial",
        Covered => "covered",
    }
}

/// `GET /api/v1/rule-sets/coverage`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Coverage {
    pub state: CoverageState,
    pub languages_with_rules: Vec<String>,
    pub ecosystems_in_estate: Vec<String>,
    /// Ecosystems present with no rule; empty unless partial.
    pub uncovered: Vec<String>,
    pub rule_files: i64,
    /// How the installed code-analysis rules declare their OWASP category — the rules tagged with another
    /// edition counted with their reason rather than left to be discovered category by category.
    #[serde(default)]
    pub owasp: crate::owasp_tag::OwaspTagging,
}
