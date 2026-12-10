//! A Syft SBOM read as a catalogue of packages — Java's `Sbom` record, which the licence and end-of-life
//! rules read.
//!
//! **Only a catalogue becomes one.** [`Catalogue::of`] answers `None` for a document without an
//! `artifacts` array (`Sbom.isCatalogue`): read as a catalogue, it would be an image holding no package —
//! no forbidden licence, no end-of-life platform, both backlogs resolved on a file the cataloguer never
//! wrote. A rule that takes a `&Catalogue` cannot be handed such a document.
//!
//! **A field it cannot read is no value**, never a failure: one malformed package costs the rules that
//! read it, not the scan. The values become finding identifiers and package names — fingerprint inputs —
//! so they are read as Java reads them: a field counts only when it is a JSON string, `String.trim()`med,
//! and blank is absent.

use crate::scan_artifacts::Sbom;
use serde_json::Value;
use vectispire_kernel::text::java_trim;

/// The packages of one SBOM, and the image's own distribution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Catalogue {
    pub packages: Vec<Package>,
    pub distro: Option<Distro>,
}

/// One `artifacts` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    pub name: Option<String>,
    pub version: Option<String>,
    pub purl: Option<String>,
    /// Flattened from whichever of Syft's two shapes the entry used: plain strings, then objects
    /// (`{"value": "MIT", "spdxExpression": "MIT"}`). Reading only one shape silences the licence rule at
    /// Syft's next version, with no error.
    pub licenses: Vec<String>,
}

/// The `distro` block: a container image's operating system, which carries no purl, so no package lookup
/// finds it — and it is the most useful end-of-life answer for an image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Distro {
    /// Lower-cased (`toLowerCase(Locale.ROOT)`): `debian`, `alpine`…
    pub id: String,
    pub version: String,
    /// The distribution's `name`, or its `id` as written when it has none.
    pub label: String,
}

impl Catalogue {
    /// `Sbom.isCatalogue`, then `Sbom.artifacts()` and `Sbom.distro()`.
    #[must_use]
    pub fn of(sbom: &Sbom) -> Option<Self> {
        let document = sbom.document();
        let Some(Value::Array(artifacts)) = document.get("artifacts") else {
            return None;
        };
        Some(Self {
            packages: artifacts.iter().map(Package::read).collect(),
            distro: Distro::read(document.get("distro")),
        })
    }
}

impl Package {
    fn read(artifact: &Value) -> Self {
        Self {
            name: text(artifact.get("name")),
            version: text(artifact.get("version")),
            purl: text(artifact.get("purl")),
            licenses: licenses(artifact.get("licenses")),
        }
    }
}

impl Distro {
    fn read(distro: Option<&Value>) -> Option<Self> {
        let distro = distro?;
        let raw = text(distro.get("id"))?;
        let version = text(distro.get("versionID"))?;
        let label = text(distro.get("name")).unwrap_or_else(|| raw.clone());
        Some(Self {
            // `toLowerCase(Locale.ROOT)`: the product's name in the finding's identifier — a fingerprint
            // input. Rust's full lower-case mapping, final sigma included, is Java's; the JVM's values
            // are in `tests/java_parity.rs`.
            id: raw.to_lowercase(),
            version,
            label,
        })
    }
}

/// `Sbom.licensesOf`: a string entry as it is — **not** trimmed, as Java adds `asText()` whole — an
/// object's `value`, else its `spdxExpression`, each trimmed. Anything else is skipped.
fn licenses(node: Option<&Value>) -> Vec<String> {
    let Some(Value::Array(entries)) = node else {
        return Vec::new();
    };
    entries
        .iter()
        .filter_map(|entry| match entry {
            Value::String(license) => Some(license.clone()),
            Value::Object(_) => {
                text(entry.get("value")).or_else(|| text(entry.get("spdxExpression")))
            }
            _ => None,
        })
        .collect()
}

/// `Sbom.text`: a JSON string, `String.trim()`med, `None` when empty — a number or an object is no value.
fn text(node: Option<&Value>) -> Option<String> {
    match node {
        Some(Value::String(text)) => Some(java_trim(text))
            .filter(|t| !t.is_empty())
            .map(str::to_owned),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan_artifacts::ScanArtifacts;

    fn catalogue(sbom: &str) -> Option<Catalogue> {
        let artifacts = ScanArtifacts::read(format!(r#"{{"sbom":{sbom}}}"#).as_bytes())
            .unwrap_or_else(|e| panic!("{}", e.reason()));
        Catalogue::of(artifacts.sbom.as_ref()?)
    }

    #[test]
    fn a_document_without_an_artifacts_array_is_no_catalogue() {
        assert_eq!(catalogue(r#"{"descriptor":{"name":"syft"}}"#), None);
        assert_eq!(catalogue(r#"{"artifacts":"unexpected"}"#), None);
        assert_eq!(catalogue(r#"{"artifacts":{}}"#), None);
        assert_eq!(catalogue("[]"), None);
        assert_eq!(
            catalogue(r#"{"artifacts":[]}"#),
            Some(Catalogue {
                packages: Vec::new(),
                distro: None
            })
        );
    }

    #[test]
    fn fields_are_trimmed_strings_and_blank_is_absent() {
        let read = catalogue(
            r#"{"artifacts":[{"name":"  lib-a ","version":"   ","purl":42},"not an object",{"name":{}}]}"#,
        )
        .unwrap();
        assert_eq!(read.packages[0].name.as_deref(), Some("lib-a"));
        assert_eq!(read.packages[0].version, None);
        assert_eq!(read.packages[0].purl, None, "a number is no purl");
        assert_eq!(
            read.packages.len(),
            3,
            "an unreadable entry is a package of nothing"
        );
        assert_eq!(read.packages[2].name, None);
    }

    #[test]
    fn both_licence_shapes_are_read_and_empty_entries_dropped() {
        let read = catalogue(
            r#"{"artifacts":[{"licenses":["MIT",{"value":" Apache-2.0 ","spdxExpression":"X"},{"spdxExpression":"BSD-3-Clause"},{},"",null,42," GPL "]}]}"#,
        )
        .unwrap();
        // A string entry is kept whole, the empty one included (Java's `addIfPresent` on `asText()`).
        assert_eq!(
            read.packages[0].licenses,
            ["MIT", "Apache-2.0", "BSD-3-Clause", "", " GPL "]
        );
    }

    #[test]
    fn the_distribution_needs_an_id_and_a_version_and_is_lower_cased() {
        let read = catalogue(
            r#"{"distro":{"id":"Debian","versionID":" 12 ","name":"Debian GNU/Linux"},"artifacts":[]}"#,
        )
        .unwrap();
        assert_eq!(
            read.distro,
            Some(Distro {
                id: "debian".into(),
                version: "12".into(),
                label: "Debian GNU/Linux".into()
            })
        );
        // No name: the label is the id as written, not lower-cased.
        let unnamed =
            catalogue(r#"{"distro":{"id":"RHEL","versionID":"9.7 (Plow)"},"artifacts":[]}"#)
                .unwrap();
        assert_eq!(unnamed.distro.unwrap().label, "RHEL");
        assert_eq!(
            catalogue(r#"{"distro":{"id":"alpine"},"artifacts":[]}"#)
                .unwrap()
                .distro,
            None
        );
        assert_eq!(
            catalogue(r#"{"distro":{"versionID":"3.20"},"artifacts":[]}"#)
                .unwrap()
                .distro,
            None
        );
    }
}
