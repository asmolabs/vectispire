//! The wire side of the domain's `advisor`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::advisor`.

use crate::threat_intel::KevListing;
use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::wire_enum;

wire_enum! {
    /// The reader's language, as the screen names it.
    pub enum AdviceLanguage {
        English => "en",
        French => "fr",
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct RemediationAdvice {
    pub fix_action: String,
    pub suggested_version: Option<String>,
    pub code_snippet_or_diff: String,
    pub cli_command: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct VexSuggestion {
    /// `affected` or `under_investigation` — never `not_affected`.
    pub status: String,
    pub justification: Option<String>,
    pub impact_statement: String,
    pub action_statement: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Advice {
    pub identifier: String,
    pub title: String,
    pub summary_explanation: String,
    pub exploit_mechanics: String,
    pub exposure_assessment: String,
    pub remediation: RemediationAdvice,
    pub vex_suggestion: VexSuggestion,
    pub references: Vec<String>,
    /// The values this product's own explanation was built from, for a screen to rebuild it in its reader's
    /// language; `null` on a model's advice — a model wrote the prose, and nothing should be rendered over it.
    pub deterministic: Option<Deterministic>,
}

/// What the advice is about: an issue the caller sees, or an identifier alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject {
    pub identifier: Option<String>,
    pub package_name: Option<String>,
    pub package_version: Option<String>,
    pub fix_version: Option<String>,
    pub purl: Option<String>,
    /// Whether a visible issue carries it — only then may a listed CVE be called `affected`.
    pub carried_by_an_issue: bool,
}

/// `AiVulnerabilityAdvice.percent`: a probability as a percentage to three decimals at most, half up,
/// trailing zeros stripped — `BigDecimal.valueOf(p × 100).setScale(3, HALF_UP)`.
#[must_use]
pub fn percent(probability: f64) -> String {
    let value = probability * 100.0;
    // The shortest decimal that reads back as the double, as `Double.toString` writes it.
    let text = format!("{value}");
    let (negative, digits) = text
        .strip_prefix('-')
        .map_or((false, text.as_str()), |d| (true, d));
    let (whole, fraction) = digits.split_once('.').unwrap_or((digits, ""));
    let mut kept: Vec<u8> = format!("{whole}{:0<3}", &fraction[..fraction.len().min(3)])
        .bytes()
        .map(|b| b - b'0')
        .collect();
    if fraction.as_bytes().get(3).is_some_and(|d| *d >= b'5') {
        let mut i = kept.len();
        loop {
            if i == 0 {
                kept.insert(0, 1);
                break;
            }
            i -= 1;
            if kept[i] == 9 {
                kept[i] = 0;
            } else {
                kept[i] += 1;
                break;
            }
        }
    }
    let split = kept.len() - 3;
    let whole: String = kept[..split].iter().map(|d| char::from(b'0' + d)).collect();
    let fraction: String = kept[split..].iter().map(|d| char::from(b'0' + d)).collect();
    let whole = whole.trim_start_matches('0');
    let whole = if whole.is_empty() { "0" } else { whole };
    let fraction = fraction.trim_end_matches('0');
    let body = if fraction.is_empty() {
        whole.to_owned()
    } else {
        format!("{whole}.{fraction}")
    };
    if negative && body != "0" {
        format!("-{body}")
    } else {
        body
    }
}

/// The advisor's status, as the screen reads it. **No address**: where the model lives is not the
/// screen's business, nor any signed-in account's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AdvisorStatus {
    pub enabled: bool,
    pub provider_enabled: bool,
    pub selected_model: String,
    pub available_models: Vec<String>,
}

/// The values the sentences were built from, so a screen rebuilds them in the reader's language.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Deterministic {
    pub package_name: Option<String>,
    pub current_version: Option<String>,
    pub target_version: Option<String>,
    pub kev: KevListing,
    pub exploit_probability: Option<f64>,
}
