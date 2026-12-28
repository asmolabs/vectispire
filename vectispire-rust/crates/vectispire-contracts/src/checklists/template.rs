//! The wire side of the domain's `checklists::template`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::checklists::template`.

use super::Invalid;
use super::text::clip;
use super::views::{ItemPair, LayoutForm};
use serde::Deserialize;
use serde::Serialize;
use serde_json::Value;
use vectispire_kernel::text::java_strip;

/// The ceiling on a workbook's body: `vectispire.http.max-body.checklist-template-import`, 10 MB.
pub const WORKBOOK_LIMIT: usize = 10 * 1024 * 1024;

/// A template's slug: 1 to 64 lowercase letters, digits and inner hyphens — what a URL segment reads
/// without escaping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slug(String);

impl Slug {
    /// # Errors
    /// [`Invalid`] for anything else.
    pub fn parse(value: &str) -> Result<Self, Invalid> {
        let value = java_strip(value);
        let bytes = value.as_bytes();
        let edge = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        let well_formed = (1..=64).contains(&bytes.len())
            && edge(bytes[0])
            && edge(bytes[bytes.len() - 1])
            && bytes.iter().all(|b| edge(*b) || *b == b'-');
        if well_formed {
            Ok(Self(value.to_owned()))
        } else {
            Err(Invalid(format!(
                "A template's slug is 1 to 64 lowercase letters, digits and inner hyphens{}",
                if value.is_empty() {
                    ".".to_owned()
                } else {
                    format!("; \"{}\" is not one.", clip(value, 70))
                }
            )))
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// `PUT …/pairs`: every pair the draft is to have; an empty list clears them.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PairsRequest {
    pub pairs: Option<Vec<Option<ItemPair>>>,
}

/// One line's requirement as a request states it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvidenceLine {
    pub item_key: Option<String>,
    pub evidence_kind: Option<String>,
    pub evidence_validity_months: Option<i64>,
}

/// `PUT …/evidence`: the lines whose requirement changes.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct EvidenceRequest {
    pub items: Option<Vec<Option<EvidenceLine>>>,
}

/// One line's rule as a request states it: `null` unbinds it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuleLine {
    pub item_key: Option<String>,
    #[serde(default)]
    pub rule: Option<Value>,
}

/// `PUT …/rules`: the lines whose rule changes.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RulesRequest {
    pub items: Option<Vec<Option<RuleLine>>>,
}

/// `POST …/derive`: how the new version is known, beside its number; optional.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DeriveRequest {
    pub label: Option<String>,
}

/// `POST …/publish`: the draft's revision the publisher reviewed.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PublishRequest {
    pub revision: Option<i64>,
}

/// The package format this version reads; a package states the one it was written for.
pub const PACKAGE_SCHEMA: &str = "1.0";

/// The ceiling on a package's body: the workbook's own ceiling in base64 — four characters for three
/// bytes — and a megabyte for everything said about it.
pub const PACKAGE_LIMIT: usize = WORKBOOK_LIMIT / 3 * 4 + 1024 * 1024;

/// The workbook a package carries, whole: the template travels with what is said about it, so the two
/// cannot be told apart at the moment they are installed.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PackageWorkbook {
    /// The file's name where the package was built; told back in a refusal, never opened.
    #[serde(default)]
    pub file_name: Option<String>,
    /// The file's SHA-256, lowercase hex. When stated, a package whose bytes differ is refused: the
    /// layout and the rules beside it were written against one file, not against whichever is inside.
    #[serde(default)]
    pub sha256: Option<String>,
    /// The `.xlsx` as it is, in standard base64.
    pub base64: Option<String>,
}

/// `POST /api/v1/checklist-packages`: a checklist as one file — the organisation's workbook and
/// everything a person would otherwise state about it by hand: where its lines are, what proof some
/// ask for, which rule measures which.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PackageRequest {
    pub schema_version: Option<String>,
    pub slug: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
    pub workbook: Option<PackageWorkbook>,
    pub layout: Option<LayoutForm>,
    /// The lines that ask for a proof; every other line asks for none.
    #[serde(default)]
    pub evidence: Vec<Option<EvidenceLine>>,
    /// The lines Vectispire measures, each with its rule.
    #[serde(default)]
    pub rules: Vec<Option<RuleLine>>,
}
