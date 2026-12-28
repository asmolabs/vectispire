//! What an auditor takes away from the transparency screen: Vectispire's own components, read from the CycloneDX
//! SBOMs the image was built with, and the dossier that carries them with what the installation runs, in one
//! signed archive.
//!
//! **Why the image carries its own SBOMs.** An image scan reads the Debian packages and the files of an image, but
//! a Rust binary built without `cargo-auditable` lists none of its crates: the image's SBOM names the runtime and
//! not the code. `cargo cyclonedx` reads them from `Cargo.lock` when the image is built — the same command the
//! release signs its SBOMs with — and the control plane serves those files as they are, never one it composed.
//!
//! **Signed as the audit dossier is** (`audit_dossier`): `dossier.json` lists every other file with its SHA-256
//! and size, `dossier.json.sig` is its detached signature by the document key, and `VERIFY.txt` spells out the
//! two commands that check it offline.
use crate::audit_dossier::Part;
use crate::checklists::document_zip::{Entry, write};
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeMap;
use vectispire_contracts::api::{OwnComponent, OwnSbom, SbomFile, SbomPart};
use vectispire_kernel::instant::Instant;

pub const MANIFEST: &str = "dossier.json";
pub const SIGNATURE: &str = "dossier.json.sig";
pub const VERIFY: &str = "VERIFY.txt";
pub const SCHEMA: &str = "vectispire-transparency-dossier";
pub const SCHEMA_VERSION: &str = "1.0";

/// **What the dossier vouches for, and what it does not** (RC 1 review, S-3). Everything in it is read by the
/// control plane that signs it: its own build, its database, the scanner images and the container shape its own
/// executor applies. An agent scans on a host of its own, with its own settings, image overrides and version —
/// anything within the protocol range — and a report plugin is not a scanner and runs under its own rules; none of
/// that is read here. Said in the signed manifest itself, so an auditor holding the archive alone reads the limit
/// with the claims, and does not take "no network" for a property of every agent.
pub const SCOPE: &str = "This dossier describes the control plane that signed it: its build, its database, and the \
scanner images and container isolation its own executor applies. It does not describe the agents, which scan on \
their own hosts with their own settings, image overrides and versions within the agent protocol range stated, nor \
report plugins, which are not scanners and run under their own rules: none of their properties is read or vouched \
for here. Each scan's evidence bundle records what its executor actually ran.";

/// One component of an SBOM, as the screen lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    pub name: String,
    pub version: String,
    pub licence: Option<String>,
}

#[derive(Deserialize)]
struct Bom {
    #[serde(rename = "bomFormat")]
    format: String,
    #[serde(default)]
    components: Vec<BomComponent>,
}

#[derive(Deserialize)]
struct BomComponent {
    name: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    licenses: Vec<BomLicence>,
}

#[derive(Deserialize)]
struct BomLicence {
    #[serde(default)]
    expression: Option<String>,
    #[serde(default)]
    license: Option<BomLicenceId>,
}

#[derive(Deserialize)]
struct BomLicenceId {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

/// Why an SBOM was not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unreadable {
    NotJson(String),
    NotCycloneDx(String),
}

/// The components a CycloneDX JSON document lists. A licence is the expression it states, else the licences it
/// names joined by `AND` (CycloneDX lists every licence that applies), else none — never one guessed.
///
/// # Errors
/// The bytes are not JSON, or not a CycloneDX document.
pub fn components(bytes: &[u8]) -> Result<Vec<Component>, Unreadable> {
    let bom: Bom = serde_json::from_slice(bytes).map_err(|e| Unreadable::NotJson(e.to_string()))?;
    if bom.format != "CycloneDX" {
        return Err(Unreadable::NotCycloneDx(bom.format));
    }
    Ok(bom
        .components
        .into_iter()
        .map(|component| {
            let expression = component
                .licenses
                .iter()
                .find_map(|licence| licence.expression.clone());
            let named: Vec<String> = component
                .licenses
                .iter()
                .filter_map(|licence| licence.license.as_ref())
                .filter_map(|licence| licence.id.clone().or_else(|| licence.name.clone()))
                .collect();
            Component {
                name: component.name,
                version: component.version,
                licence: expression.or_else(|| (!named.is_empty()).then(|| named.join(" AND "))),
            }
        })
        .collect())
}

/// Every component once, by name then version, with the parts that use it; each part with its own count.
#[must_use]
pub fn own_sbom(parts: &[(SbomPart, Vec<Component>)]) -> OwnSbom {
    let mut merged: BTreeMap<(String, String), OwnComponent> = BTreeMap::new();
    for (part, components) in parts {
        for component in components {
            let entry = merged
                .entry((component.name.clone(), component.version.clone()))
                .or_insert_with(|| OwnComponent {
                    name: component.name.clone(),
                    version: component.version.clone(),
                    licence: component.licence.clone(),
                    parts: Vec::new(),
                });
            if !entry.parts.contains(part) {
                entry.parts.push(*part);
            }
        }
    }
    OwnSbom {
        parts: parts
            .iter()
            .map(|(part, components)| SbomFile {
                part: *part,
                components: u32::try_from(components.len()).unwrap_or(u32::MAX),
            })
            .collect(),
        components: merged.into_values().collect(),
    }
}

/// What the manifest states beside the files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Facts<'a> {
    pub generated_at: Instant,
    pub generated_by: &'a str,
    pub product_version: &'a str,
    pub commit: Option<&'a str>,
    pub signing_key_id: &'a str,
}

/// `dossier.json`.
///
/// # Errors
/// What serialization refuses.
pub fn manifest(facts: &Facts<'_>, parts: &[Part]) -> serde_json::Result<Vec<u8>> {
    let files: Vec<_> = parts
        .iter()
        .map(|part| {
            json!({
                "path": part.path,
                "sha256": part.sha256(),
                "bytes": part.bytes.len(),
                "description": part.description,
            })
        })
        .collect();
    vectispire_kernel::jackson_json::to_jackson_pretty_vec(&json!({
        "schema": SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "generated_at": facts.generated_at.java_string(),
        "generated_by": facts.generated_by,
        "generator": {
            "product": "Vectispire",
            "version": facts.product_version,
            "commit": facts.commit,
        },
        "signing_key_id": facts.signing_key_id,
        "scope": {
            "describes": "control-plane",
            "statement": SCOPE,
        },
        "files": files,
    }))
}

/// The archive's name: the day it was taken.
#[must_use]
pub fn file_name(taken: Instant) -> String {
    format!(
        "vectispire-transparency-{}.zip",
        taken.java_string().get(..10).unwrap_or("undated")
    )
}

/// The archive: the manifest, its signature, every part, then the commands an auditor runs.
#[must_use]
pub fn zip(manifest: &[u8], signature: &str, parts: &[Part]) -> Vec<u8> {
    let mut entries = vec![
        Entry::of(MANIFEST, manifest.to_vec()),
        Entry::of(SIGNATURE, signature.as_bytes().to_vec()),
    ];
    for part in parts {
        entries.push(Entry::of(part.path, part.bytes.clone()));
    }
    entries.push(Entry::of(VERIFY, verify(parts).into_bytes()));
    write(&entries)
}

/// The two commands an auditor runs, offline, where the zip was extracted.
#[must_use]
pub fn verify(parts: &[Part]) -> String {
    let mut text = String::from(
        "This archive says what one Vectispire installation runs, signed by that installation.

1. Check the manifest's signature with the installation's public key, obtained out of band
   (GET /api/v1/crypto/public-key.pub, or a copy pinned beforehand):

   cosign verify-blob --key public-key.pub --signature dossier.json.sig dossier.json

2. Check every other file against the SHA-256 the signed manifest lists for it (\"files\"):

   sha256sum --check <<'EOF'
",
    );
    for part in parts {
        text.push_str(&format!("   {}  {}\n", part.sha256(), part.path));
    }
    text.push_str(
        "   EOF

The digests above are copied from dossier.json for convenience; only those in the signed manifest
are vouched for. The SBOMs are those the image was built with (cargo cyclonedx, from Cargo.lock),
served as they are.

What it vouches for (\"scope\" in the signed manifest):
",
    );
    text.push_str(&wrap(SCOPE, 100));
    text.push('\n');
    text
}

/// `text` in lines of at most `width` characters, broken between words, each line ending in a newline.
fn wrap(text: &str, width: usize) -> String {
    let mut lines: Vec<String> = Vec::new();
    for word in text.split_whitespace() {
        match lines.last_mut() {
            Some(line) if line.len() + 1 + word.len() <= width => {
                line.push(' ');
                line.push_str(word);
            }
            _ => lines.push(word.to_owned()),
        }
    }
    lines.iter().map(|line| format!("{line}\n")).collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]
    use super::*;

    /// The manifest and the instructions both say the dossier is the control plane's, in the signed part first.
    #[test]
    fn the_scope_is_signed_with_the_claims_and_repeated_for_the_reader() {
        let facts = Facts {
            generated_at: Instant::utc(2026, 12, 21, 12, 0, 0).expect("instant"),
            generated_by: "reader",
            product_version: "2.0.0-rc.1",
            commit: None,
            signing_key_id: "k",
        };
        let manifest: serde_json::Value =
            serde_json::from_slice(&manifest(&facts, &[]).expect("manifest")).expect("json");
        assert_eq!(manifest["scope"]["describes"], "control-plane");
        assert_eq!(manifest["scope"]["statement"], SCOPE);
        let text = verify(&[]);
        assert!(
            text.lines().all(|line| line.chars().count() <= 100),
            "{text}"
        );
        assert!(
            text.split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .contains(SCOPE),
            "{text}"
        );
    }

    #[test]
    fn a_licence_is_the_expression_else_the_named_ones_never_guessed() {
        let bom = br#"{"bomFormat":"CycloneDX","components":[
            {"name":"serde","version":"1.0.228","licenses":[{"expression":"MIT OR Apache-2.0"}]},
            {"name":"ring","version":"0.17.14","licenses":[{"license":{"id":"ISC"}},{"license":{"name":"OpenSSL"}}]},
            {"name":"bare","version":"0.1.0"}
        ]}"#;
        let read = components(bom).expect("components");
        assert_eq!(read[0].licence.as_deref(), Some("MIT OR Apache-2.0"));
        assert_eq!(read[1].licence.as_deref(), Some("ISC AND OpenSSL"));
        assert_eq!(read[2].licence, None);
        assert!(matches!(
            components(br#"{"bomFormat":"SPDX"}"#),
            Err(Unreadable::NotCycloneDx(_))
        ));
        assert!(matches!(components(b"nope"), Err(Unreadable::NotJson(_))));
    }

    #[test]
    fn a_component_two_parts_use_is_listed_once_with_both() {
        let serde = Component {
            name: "serde".into(),
            version: "1.0.228".into(),
            licence: None,
        };
        let axum = Component {
            name: "axum".into(),
            version: "0.8.8".into(),
            licence: None,
        };
        let sbom = own_sbom(&[
            (SbomPart::ControlPlane, vec![serde.clone(), axum]),
            (SbomPart::Interface, vec![serde]),
        ]);
        assert_eq!(sbom.parts[0].components, 2);
        assert_eq!(sbom.parts[1].components, 1);
        let names: Vec<_> = sbom.components.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["axum", "serde"]);
        assert_eq!(
            sbom.components[1].parts,
            [SbomPart::ControlPlane, SbomPart::Interface]
        );
    }
}
