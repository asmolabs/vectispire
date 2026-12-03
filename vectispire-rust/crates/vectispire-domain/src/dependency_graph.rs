//! Which dependencies the project asked for — Java's `DependencyGraph` and `Directness`, read from the
//! SBOM Syft writes.
//!
//! Syft's `dependency-of` relationship names the dependency as the *parent* and what depends on it as
//! the *child*: a package that is never a parent is a root of the graph — declared by the project.
//! **With no edge at all, every answer is unknown**: some cataloguers emit none, and then every package
//! would look like a root, a whole image labelled "direct dependencies". A stored value
//! (`t_finding.is_direct_dependency`), so the reading is `JsonNode.path(…).asText(…)`'s, node for node.

use crate::scan_artifacts::{Sbom, jackson::as_text};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

/// Declared, dragged in, or not known — never a boolean that reads "not known" as "transitive".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Directness {
    /// In the project's own manifest: fixable this afternoon.
    Direct,
    /// Pulled in by something else.
    Transitive,
    /// The SBOM did not say.
    Unknown,
}

impl Directness {
    /// `t_finding.is_direct_dependency`: `NULL` for unknown, which is not `false`.
    #[must_use]
    pub const fn column(self) -> Option<bool> {
        match self {
            Self::Direct => Some(true),
            Self::Transitive => Some(false),
            Self::Unknown => None,
        }
    }

    /// The label exports and tickets print; empty rather than "unknown", which would read as a finding.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Transitive => "transitive",
            Self::Unknown => "",
        }
    }

    const fn of(direct: bool) -> Self {
        if direct {
            Self::Direct
        } else {
            Self::Transitive
        }
    }
}

/// One SBOM's answers, built once and asked per finding.
#[derive(Debug, Clone, Default)]
pub struct DependencyGraph {
    by_purl: HashMap<String, bool>,
    by_name_and_version: HashMap<String, bool>,
    available: bool,
}

const DEPENDENCY_OF: &str = "dependency-of";

impl DependencyGraph {
    /// From the scan's SBOM, if any. A document of another shape reads as no edge, which decides nothing.
    #[must_use]
    pub fn of_sbom(sbom: Option<&Sbom>) -> Self {
        sbom.map_or_else(Self::default, |sbom| Self::of_document(sbom.document()))
    }

    fn of_document(sbom: &Value) -> Self {
        let artifacts = match sbom.get("artifacts") {
            Some(Value::Array(artifacts)) if !artifacts.is_empty() => artifacts,
            _ => return Self::default(),
        };
        let depended_upon: HashSet<String> = match sbom.get("artifactRelationships") {
            Some(Value::Array(relationships)) => relationships
                .iter()
                .filter(|relation| as_text(relation.get("type")).as_deref() == Some(DEPENDENCY_OF))
                .filter_map(|relation| as_text(relation.get("parent")))
                .filter(|parent| !parent.is_empty())
                .collect(),
            _ => HashSet::new(),
        };
        if depended_upon.is_empty() {
            return Self::default();
        }

        let mut graph = Self {
            available: true,
            ..Self::default()
        };
        for artifact in artifacts {
            let direct = as_text(artifact.get("id")).is_some_and(|id| !depended_upon.contains(&id));
            // A purl carries the version, so two versions of one package keep distinct answers — one
            // may be declared and the other dragged in. Either declaration makes it direct.
            if let Some(purl) = as_text(artifact.get("purl")).filter(|p| !p.is_empty()) {
                *graph.by_purl.entry(purl).or_default() |= direct;
            }
            if let Some(name) = as_text(artifact.get("name")).filter(|n| !n.is_empty()) {
                let version = as_text(artifact.get("version")).unwrap_or_default();
                *graph
                    .by_name_and_version
                    .entry(key(&name, &version))
                    .or_default() |= direct;
            }
        }
        graph
    }

    /// Whether the SBOM carried any edge at all.
    #[must_use]
    pub const fn is_available(&self) -> bool {
        self.available
    }

    /// The answer for one package: by purl first, then by name **and** version — never by name
    /// alone, which is a coin toss between two versions of one package.
    #[must_use]
    pub fn of(&self, purl: Option<&str>, name: Option<&str>, version: Option<&str>) -> Directness {
        if !self.available {
            return Directness::Unknown;
        }
        purl.filter(|p| !p.is_empty())
            .and_then(|purl| self.by_purl.get(purl))
            .or_else(|| {
                name.filter(|n| !n.is_empty()).and_then(|name| {
                    self.by_name_and_version
                        .get(&key(name, version.unwrap_or_default()))
                })
            })
            .map_or(Directness::Unknown, |direct| Directness::of(*direct))
    }
}

fn key(name: &str, version: &str) -> String {
    format!("{name}@{version}")
}

#[cfg(test)]
mod tests {
    //! `DependencyGraphTest`, case for case.

    use super::*;

    fn graph(json: &str) -> DependencyGraph {
        DependencyGraph::of_document(&serde_json::from_str(json).unwrap())
    }

    /// `lib-a` is declared; `lib-b` is pulled in by it.
    const SBOM: &str = r#"{"artifacts": [
           {"id": "a1", "name": "lib-a", "version": "1.0", "purl": "pkg:npm/lib-a@1.0"},
           {"id": "b1", "name": "lib-b", "version": "2.0", "purl": "pkg:npm/lib-b@2.0"}],
         "artifactRelationships": [{"type": "dependency-of", "parent": "b1", "child": "a1"}]}"#;

    #[test]
    fn tells_a_root_of_the_graph_from_what_something_else_pulls_in() {
        let graph = graph(SBOM);
        assert_eq!(
            graph.of(Some("pkg:npm/lib-a@1.0"), None, None),
            Directness::Direct
        );
        assert_eq!(
            graph.of(Some("pkg:npm/lib-b@2.0"), None, None),
            Directness::Transitive
        );
    }

    #[test]
    fn answers_unknown_for_everything_when_the_sbom_carries_no_edge() {
        let graph = graph(
            r#"{"artifacts": [{"id": "a1", "name": "lib-a", "version": "1.0", "purl": "pkg:npm/lib-a@1.0"}]}"#,
        );
        assert!(!graph.is_available());
        assert_eq!(
            graph.of(Some("pkg:npm/lib-a@1.0"), None, None),
            Directness::Unknown
        );
    }

    #[test]
    fn answers_unknown_on_an_absent_or_empty_sbom() {
        assert_eq!(
            DependencyGraph::of_sbom(None).of(Some("pkg:npm/x@1"), None, None),
            Directness::Unknown
        );
        assert_eq!(
            graph(r#"{"artifacts": []}"#).of(Some("pkg:npm/x@1"), None, None),
            Directness::Unknown
        );
    }

    #[test]
    fn falls_back_to_name_and_version_when_the_cataloger_produced_no_purl() {
        let graph = graph(
            r#"{"artifacts": [{"id": "a1", "name": "lib-a", "version": "1.0"},
                              {"id": "b1", "name": "lib-b", "version": "2.0"}],
                "artifactRelationships": [{"type": "dependency-of", "parent": "b1", "child": "a1"}]}"#,
        );
        assert_eq!(
            graph.of(None, Some("lib-a"), Some("1.0")),
            Directness::Direct
        );
        assert_eq!(
            graph.of(None, Some("lib-b"), Some("2.0")),
            Directness::Transitive
        );
    }

    #[test]
    fn never_matches_on_the_name_alone() {
        let graph = graph(
            r#"{"artifacts": [{"id": "a1", "name": "lib", "version": "1.0"},
                              {"id": "a2", "name": "lib", "version": "2.0"}],
                "artifactRelationships": [{"type": "dependency-of", "parent": "a2", "child": "a1"}]}"#,
        );
        assert_eq!(graph.of(None, Some("lib"), Some("1.0")), Directness::Direct);
        assert_eq!(
            graph.of(None, Some("lib"), Some("2.0")),
            Directness::Transitive
        );
        assert_eq!(graph.of(None, Some("lib"), None), Directness::Unknown);
    }

    #[test]
    fn answers_unknown_for_a_package_the_sbom_does_not_contain() {
        assert_eq!(
            graph(SBOM).of(Some("pkg:npm/absent@9.9"), None, None),
            Directness::Unknown
        );
    }

    #[test]
    fn an_unknown_directness_prints_nothing_rather_than_the_word_unknown() {
        assert_eq!(Directness::Unknown.label(), "");
        assert_eq!(Directness::Direct.label(), "direct");
        assert_eq!(Directness::Transitive.label(), "transitive");
    }

    #[test]
    fn nodes_read_as_jackson_reads_them() {
        // `asText` on a number is its text, on a container the empty string; a missing version is "".
        let graph = graph(
            r#"{"artifacts": [{"id": 7, "name": "n", "version": 2.50},
                              {"id": {}, "name": "m"},
                              {"id": "p", "name": "lib", "purl": "pkg:x/lib@1"},
                              {"id": "q", "name": "lib", "purl": "pkg:x/lib@1"}],
                "artifactRelationships": [{"type": "dependency-of", "parent": 7},
                                          {"type": "dependency-of", "parent": "p"},
                                          "not an object", {"type": "other", "parent": "q"}]}"#,
        );
        assert_eq!(
            graph.of(None, Some("n"), Some("2.5")),
            Directness::Transitive
        );
        assert_eq!(graph.of(None, Some("m"), None), Directness::Direct);
        // Two artifacts with one purl: one declaration makes it direct.
        assert_eq!(
            graph.of(Some("pkg:x/lib@1"), None, None),
            Directness::Direct
        );
    }
}
