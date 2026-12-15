//! The forbidden licences, evaluated over the SBOM the cataloguer already produced — Java's
//! `LicenseBlocklist` and `LicenseService`. No network call, no extra tool.
//!
//! **Nothing is reported until a list is configured**: which licences are forbidden is an organisational
//! decision, and a default would impose a legal judgement in the operator's place. An empty list still
//! *examines* the catalogue — "no forbidden licence" is then true, and the type's old issues resolve
//! ([`crate::ingest`] declares the type whenever a catalogue exists).

use crate::catalogue::Catalogue;
use std::collections::BTreeSet;
use vectispire_kernel::text::{java_strip, java_trim};

/// `Setting.LICENSE_BLOCKLIST`: comma-separated SPDX identifiers, `""` by default (no row).
pub const BLOCKLIST_SETTING: &str = "license_blocklist";

/// `syft`: the source of a licence finding, as Java writes it.
pub const SOURCE: &str = "syft";

/// The configured list, upper-cased: the comparison ignores case.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Blocklist {
    forbidden: BTreeSet<String>,
}

/// A package one of whose licences is on the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    /// **As the SBOM spelled it**, not as the list did: the operator reads the component's own declaration,
    /// and normalising it would hide a mismatch worth seeing. The finding's identifier — a fingerprint
    /// input.
    pub license: String,
    pub package_name: Option<String>,
    pub package_version: Option<String>,
    pub purl: Option<String>,
}

impl Blocklist {
    /// `LicenseBlocklist.parse` of the stored value (`""` for no row): blank is empty; otherwise split on
    /// commas, each entry `String.trim()`med and upper-cased (`Locale.ROOT`), empty entries dropped.
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        // `isBlank` (Java's whitespace), not `trim` (≤ U+0020): a value of one em space is empty, where
        // splitting it would keep the space as a licence nobody can match.
        if java_strip(raw).is_empty() {
            return Self::default();
        }
        Self {
            forbidden: raw
                .split(',')
                .map(|entry| java_trim(entry).to_uppercase())
                .filter(|entry| !entry.is_empty())
                .collect(),
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.forbidden.is_empty()
    }

    /// The upper-cased identifiers, sorted.
    pub fn forbidden(&self) -> impl Iterator<Item = &str> {
        self.forbidden.iter().map(String::as_str)
    }

    /// Whether this licence, in any case, is on the list (`toUpperCase(Locale.ROOT)`).
    #[must_use]
    pub fn forbids(&self, license: &str) -> bool {
        self.forbidden.contains(&license.to_uppercase())
    }

    /// `LicenseBlocklist.violations`: package by package, licence by licence, in the SBOM's order.
    #[must_use]
    pub fn violations(&self, catalogue: &Catalogue) -> Vec<Violation> {
        if self.is_empty() {
            return Vec::new();
        }
        catalogue
            .packages
            .iter()
            .flat_map(|package| {
                package
                    .licenses
                    .iter()
                    .filter(|license| self.forbids(license))
                    .map(move |license| Violation {
                        license: license.clone(),
                        package_name: package.name.clone(),
                        package_version: package.version.clone(),
                        purl: package.purl.clone(),
                    })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    //! `LicenseBlocklistTest`, case for case.
    use super::*;
    use crate::scan_artifacts::ScanArtifacts;

    fn catalogue(sbom: &str) -> Catalogue {
        let artifacts = ScanArtifacts::read(format!(r#"{{"sbom":{sbom}}}"#).as_bytes())
            .unwrap_or_else(|e| panic!("{}", e.reason()));
        artifacts
            .sbom
            .as_ref()
            .and_then(Catalogue::of)
            .unwrap_or_else(|| panic!("not a catalogue: {sbom}"))
    }

    const TWO_PACKAGES: &str = r#"{"artifacts": [
        {"name": "lib-a", "version": "1.0", "purl": "pkg:npm/lib-a@1.0", "licenses": ["MIT"]},
        {"name": "lib-b", "version": "2.0", "purl": "pkg:npm/lib-b@2.0", "licenses": [{"value": "GPL-3.0-only"}]}]}"#;

    #[test]
    fn reports_the_components_whose_license_is_forbidden() {
        assert_eq!(
            Blocklist::parse("GPL-3.0-only").violations(&catalogue(TWO_PACKAGES)),
            [Violation {
                license: "GPL-3.0-only".into(),
                package_name: Some("lib-b".into()),
                package_version: Some("2.0".into()),
                purl: Some("pkg:npm/lib-b@2.0".into()),
            }]
        );
    }

    #[test]
    fn compares_without_regard_to_case_and_reports_the_sboms_own_spelling() {
        let found = Blocklist::parse("gpl-3.0-ONLY").violations(&catalogue(TWO_PACKAGES));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].license, "GPL-3.0-only");
    }

    #[test]
    fn reports_nothing_while_no_list_is_configured() {
        assert!(
            Blocklist::parse("")
                .violations(&catalogue(TWO_PACKAGES))
                .is_empty()
        );
        assert!(Blocklist::parse("").is_empty());
        assert!(
            Blocklist::parse(" \u{2003}").is_empty(),
            "blank by Java's whitespace"
        );
    }

    #[test]
    fn accepts_both_shapes_syft_has_used_for_a_license() {
        let mixed = catalogue(
            r#"{"artifacts": [
                {"name": "a", "licenses": ["MIT"]},
                {"name": "b", "licenses": [{"value": "MIT", "spdxExpression": "MIT"}]},
                {"name": "c", "licenses": [{"spdxExpression": "MIT"}]}]}"#,
        );
        assert_eq!(Blocklist::parse("MIT").violations(&mixed).len(), 3);
    }

    #[test]
    fn discards_entries_carrying_no_value_at_all() {
        let noisy = catalogue(r#"{"artifacts": [{"name": "a", "licenses": [{}, "", null, 42]}]}"#);
        assert!(Blocklist::parse("MIT").violations(&noisy).is_empty());
    }

    #[test]
    fn an_sbom_with_no_package_is_examined_and_finds_nothing() {
        // Java's `{}` and `{"artifacts": "unexpected"}` cases: those are no catalogue here at all, and
        // `Catalogue::of` refuses them (`catalogue.rs`); a catalogue of nothing finds nothing.
        assert!(
            Blocklist::parse("MIT")
                .violations(&catalogue(r#"{"artifacts":[]}"#))
                .is_empty()
        );
    }

    #[test]
    fn parses_and_normalizes_the_configured_list() {
        assert_eq!(
            Blocklist::parse(" gpl-3.0-only , AGPL-3.0-only ,")
                .forbidden()
                .collect::<Vec<_>>(),
            ["AGPL-3.0-ONLY", "GPL-3.0-ONLY"]
        );
    }

    #[test]
    fn one_package_with_two_forbidden_licences_is_two_findings() {
        let found = Blocklist::parse("MIT,GPL-2.0").violations(&catalogue(
            r#"{"artifacts":[{"name":"x","licenses":["GPL-2.0","Apache-2.0","mit"]}]}"#,
        ));
        assert_eq!(
            found.iter().map(|v| v.license.as_str()).collect::<Vec<_>>(),
            ["GPL-2.0", "mit"]
        );
    }
}
