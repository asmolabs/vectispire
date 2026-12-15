//! The wire side of the domain's `rule_catalogue`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::rule_catalogue`.

use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeMap;

/// The preview's answer — `GET /api/v1/rule-sets/catalogue`, Java's `CataloguePreview` with the counts of
/// `e1df7550e`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct CataloguePreview {
    pub upstream: String,
    /// The commit the archive was cut from: the import is refused unless it is still the upstream's head.
    pub commit: String,
    pub licence_name: String,
    /// The licence at this commit, in full: a summary of a licence is an opinion about a licence.
    pub licence: String,
    /// Echoed back on acceptance, which is what binds the two together. Java's spelling.
    #[serde(rename = "licence_sha256")]
    pub licence_sha256: String,
    /// Rule files by language.
    pub languages: BTreeMap<String, i32>,
    /// Rule files by OWASP category.
    pub categories: BTreeMap<String, i32>,
    /// Rule files that duplicate the secrets step, left out unless `includeGitleaksDuplicates`.
    pub gitleaks_duplicates: i32,
    /// By language, the rules declaring `subcategory: audit`, left out unless `includeAuditRules`.
    pub audit_rules: BTreeMap<String, i32>,
    /// By language, the rules declaring `confidence: LOW`, left out unless `includeLowConfidenceRules`.
    pub low_confidence_rules: BTreeMap<String, i32>,
}

/// The import's request — `POST /api/v1/rule-sets/catalogue`, Java's `CatalogueRequest`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct CatalogueRequest {
    /// The commit the preview showed.
    #[serde(default)]
    pub commit: Option<String>,
    #[serde(default)]
    pub languages: Option<Vec<String>>,
    /// The preview's `licence_sha256`: the acceptance of exactly that text.
    #[serde(default, rename = "licence_sha256")]
    pub licence_sha256: Option<String>,
    #[serde(default)]
    pub include_gitleaks_duplicates: Option<bool>,
    #[serde(default)]
    pub include_audit_rules: Option<bool>,
    #[serde(default)]
    pub include_low_confidence_rules: Option<bool>,
}
