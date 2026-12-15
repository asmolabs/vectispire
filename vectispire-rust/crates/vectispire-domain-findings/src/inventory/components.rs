//! The components a scanner's SBOM lists — Java's `ComponentInventory.record`, before its rows are
//! written.
//!
//! **Stored values**: what is read here lands in `t_component`, which Java's screens, exports,
//! checklists and gate read, so every reading is Jackson's (`JsonNode.path(…)`, `asText(null)`,
//! `isTextual`) and every blank test is `String.isBlank`'s.

use crate::dependency_graph::{DependencyGraph, Directness};
use crate::scan_artifacts::Sbom;
use crate::scan_artifacts::jackson::as_text;
use serde_json::Value;
use vectispire_kernel::text::{java_strip, truncate_utf16};

/// `t_component`'s widths, applied here as Java applies them rather than discovered as a write
/// failure mid-scan — in UTF-16 units, as Java counts.
pub(crate) const NAME_WIDTH: usize = 255;
pub(crate) const VERSION_WIDTH: usize = 255;
pub(crate) const PURL_WIDTH: usize = 500;
pub(crate) const TYPE_WIDTH: usize = 50;

/// One package as the scanner listed it, its columns clipped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub name: String,
    pub version: Option<String>,
    pub purl: Option<String>,
    /// `t_component.type`: Syft's package type (`java-archive`, `npm`…).
    pub kind: Option<String>,
    /// Asked of the graph built from the same document — `Unknown` where the SBOM carries no edge,
    /// which is not "transitive".
    pub directness: Directness,
}

/// The packages `sbom` lists, in its order — `None` when it is no catalogue (no `artifacts` array),
/// in which case Java writes nothing and **deletes nothing**: the scan's inventory is left as it was.
///
/// An artifact without a name, or with a blank one, is skipped; every other one is kept, duplicates
/// included, as Java keeps them.
#[must_use]
pub fn listed(sbom: &Sbom, graph: &DependencyGraph) -> Option<Vec<Listed>> {
    let Some(Value::Array(artifacts)) = sbom.document().get("artifacts") else {
        return None;
    };
    Some(
        artifacts
            .iter()
            .filter_map(|artifact| {
                let name = as_text(artifact.get("name")).filter(|name| !is_blank(name))?;
                let version = text(artifact.get("version"));
                let purl = text(artifact.get("purl"));
                // Asked with the values as read, before any clipping: the graph was keyed by them.
                let directness = graph.of(purl.as_deref(), Some(&name), version.as_deref());
                Some(Listed {
                    name: clip(&name, NAME_WIDTH),
                    version: version.map(|v| clip(&v, VERSION_WIDTH)),
                    purl: purl.map(|p| clip(&p, PURL_WIDTH)),
                    kind: text(artifact.get("type")).map(|t| clip(&t, TYPE_WIDTH)),
                    directness,
                })
            })
            .collect(),
    )
}

/// `ComponentInventory.text`: a string node that is not blank, as it is — a number or a boolean is
/// no text here, unlike `asText`.
fn text(node: Option<&Value>) -> Option<String> {
    match node {
        Some(Value::String(text)) if !is_blank(text) => Some(text.clone()),
        _ => None,
    }
}

/// `String.isBlank`: nothing but `Character.isWhitespace`.
pub(crate) fn is_blank(value: &str) -> bool {
    java_strip(value).is_empty()
}

fn clip(value: &str, width: usize) -> String {
    truncate_utf16(value, width).to_owned()
}
