//! The wire side of the domain's `owasp_tag`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::owasp_tag`.

use serde::Deserialize;
use serde::Serialize;

use vectispire_kernel::wire_enum;

/// How the installed rule files declare their OWASP category — the rule coverage's `owasp`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct OwaspTagging {
    pub rule_files: i64,
    /// Declaring at least one 2021 category.
    pub tagged: i64,
    /// Declaring none, placed by a CWE they declare.
    pub by_cwe: i64,
    /// The rest, one count per reason in [`Untagged`]'s order, a reason with no file left out.
    pub untagged: Vec<UntaggedCount>,
}

/// What the domain's `owasp_tag::tally` answers over no rule file, written out: the tally reads rule files with
/// regular expressions this crate does not carry (`owasp_tag::tests` holds the two equal).
impl Default for OwaspTagging {
    fn default() -> Self {
        Self {
            rule_files: 0,
            tagged: 0,
            by_cwe: 0,
            untagged: Vec::new(),
        }
    }
}

/// How many rule files are untagged for one reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct UntaggedCount {
    pub reason: Untagged,
    pub rule_files: i64,
}

wire_enum! {
    /// Why a rule file declares no 2021 category.
    pub enum Untagged {
        /// Its `metadata.owasp` names the 2025 edition and not 2021 (decision 0046).
        Only2025Edition => "ONLY_2025_EDITION",
        /// Its `metadata.owasp` names the 2017 edition and not 2021.
        Only2017Edition => "ONLY_2017_EDITION",
        /// No `metadata.owasp` this reading recognises.
        NotDeclared => "NOT_DECLARED",
    }
}
