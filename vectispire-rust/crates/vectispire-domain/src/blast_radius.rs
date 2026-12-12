//! What a package or a CVE reaches across the estate the caller may see — Java's `BlastRadiusService` and
//! `BlastRadiusReport`.
//!
//! **Both answers name repositories, packages, versions and CVE identifiers — an inventory**, so the rows
//! are read narrowed to the caller's visibility in the statement; nothing here sees another estate.
//!
//! **A screen's route**: camelCase, the graph's nodes in the order the rows met them (Java's came from a
//! hash map), the exploration capped at [`MAX_FINDINGS`] rows and said so (Java read every finding of the
//! estate), and the top-impact list ordered by score then name, the limit 1 to 500.

use crate::component_search::SearchTerm;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use vectispire_kernel::wire_enum;

/// The findings one exploration reads, at most — a whole-estate graph is not a picture anybody reads.
pub const MAX_FINDINGS: usize = 5_000;

/// The query, parsed: a CVE identifier matched exactly, or a substring of a package name or purl.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GraphQuery {
    /// Blank: the whole graph.
    Everything,
    Cve(String),
    Package(SearchTerm),
}

impl GraphQuery {
    /// `q`, bounded like every list route's free text; blank is the whole graph.
    ///
    /// # Errors
    /// The term is longer than the search bound.
    pub fn parse(raw: Option<&str>) -> Result<Self, crate::component_search::InvalidSearch> {
        Ok(match SearchTerm::optional(raw, "q")? {
            None => Self::Everything,
            Some(term) if term.as_str().to_uppercase().starts_with("CVE-") => {
                Self::Cve(term.as_str().to_lowercase())
            }
            Some(term) => Self::Package(term),
        })
    }

    #[must_use]
    pub fn text(&self) -> String {
        match self {
            Self::Everything => String::new(),
            Self::Cve(id) => id.to_uppercase(),
            Self::Package(term) => term.as_str().to_owned(),
        }
    }
}

wire_enum! {
    pub enum QueryType {
        Package => "PACKAGE",
        Cve => "CVE",
    }
}

wire_enum! {
    pub enum TargetType {
        Repository => "REPOSITORY",
        Container => "CONTAINER",
    }
}

wire_enum! {
    #[cfg_attr(feature = "schema", schemars(rename = "BlastRadiusNodeType"))]
    pub enum NodeType {
        Target => "TARGET",
        Package => "PACKAGE",
        Cve => "CVE",
    }
}

wire_enum! {
    pub enum Relationship {
        DirectDependency => "DIRECT_DEPENDENCY",
        TransitiveDependency => "TRANSITIVE_DEPENDENCY",
        AffectedBy => "AFFECTED_BY",
    }
}

/// A finding with a package, and the scan it belongs to, as the store reads them.
#[derive(Debug, Clone, PartialEq)]
pub struct GraphRow {
    pub scan_id: i64,
    pub repository_id: Option<i64>,
    pub container_id: Option<i64>,
    pub branch: Option<String>,
    /// The image's tag, for an image's scan.
    pub tag: Option<String>,
    pub target_name: Option<String>,
    pub package_name: String,
    pub package_version: Option<String>,
    pub purl: Option<String>,
    pub identifier: Option<String>,
    pub file_path: Option<String>,
    pub direct: bool,
    pub cvss: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct TargetImpact {
    pub target_id: i64,
    pub target_kind: TargetType,
    pub target_name: String,
    /// The branch, or the image's tag.
    pub target_context: String,
    /// The manifest or binary path; the ecosystem when the finding names no file.
    pub source_file: String,
    pub purl: Option<String>,
    pub package_name: String,
    pub package_version: String,
    pub direct: bool,
    pub cves: Vec<String>,
    pub scan_id: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct GraphNode {
    pub id: String,
    pub label: String,
    #[serde(rename = "type")]
    pub kind: NodeType,
    pub version: Option<String>,
    pub ecosystem: Option<String>,
    pub risk_score: i32,
    pub direct: bool,
    pub cves: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct GraphEdge {
    pub source: String,
    pub target: String,
    pub relationship: Relationship,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct DependencyGraph {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct BlastRadiusReport {
    pub query: String,
    pub query_type: QueryType,
    pub total_targets_affected: usize,
    pub direct_usages: usize,
    pub transitive_usages: usize,
    pub total_associated_cves: usize,
    /// 0 to 100.
    pub blast_radius_score: i32,
    pub targets: Vec<TargetImpact>,
    pub graph: DependencyGraph,
    /// More findings matched than [`MAX_FINDINGS`]: the figures cover those read.
    pub truncated: bool,
}

/// `BlastRadiusReport.calculateScore`: reach up to 40, direct exposure up to 20, severity up to 40.
#[must_use]
#[allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
pub fn score(targets: usize, direct: usize, transitive: usize, _cves: usize, max_cvss: f64) -> i32 {
    if targets == 0 {
        return 0;
    }
    let dispersion = (targets as f64 * 8.0).min(40.0);
    let exposure = (direct as f64)
        .mul_add(10.0, transitive as f64 * 2.0)
        .min(20.0);
    let severity = max_cvss / 10.0 * 40.0;
    // `Math.round`: half up.
    ((dispersion + exposure + severity).min(100.0) + 0.5).floor() as i32
}

/// The ecosystem a purl names, as the screen labels it.
#[must_use]
pub fn ecosystem(purl: Option<&str>) -> &'static str {
    let Some(purl) = purl else { return "Generic" };
    [
        ("pkg:maven", "Maven"),
        ("pkg:npm", "npm"),
        ("pkg:pypi", "PyPI"),
        ("pkg:golang", "Go"),
        ("pkg:apk", "Alpine"),
        ("pkg:deb", "Debian"),
        ("pkg:docker", "OCI"),
        ("pkg:oci", "OCI"),
    ]
    .iter()
    .find(|(prefix, _)| purl.starts_with(prefix))
    .map_or("Generic", |(_, name)| name)
}

fn is_cve(identifier: Option<&str>) -> Option<&str> {
    identifier.filter(|id| id.to_uppercase().starts_with("CVE-"))
}

#[allow(clippy::cast_possible_truncation)]
fn tenfold(cvss: Option<f64>, absent: i32) -> i32 {
    cvss.map_or(absent, |score| (score * 10.0) as i32)
}

impl BlastRadiusReport {
    /// The report over the rows read — at most one past [`MAX_FINDINGS`], so a cut is known.
    #[must_use]
    pub fn of(query: &GraphQuery, mut rows: Vec<GraphRow>) -> Self {
        let truncated = rows.len() > MAX_FINDINGS;
        rows.truncate(MAX_FINDINGS);
        let mut targets = Vec::with_capacity(rows.len());
        let mut nodes: Vec<GraphNode> = Vec::new();
        let mut placed: HashMap<String, usize> = HashMap::new();
        let mut edges = Vec::new();
        let (mut direct, mut transitive, mut max_cvss) = (0, 0, 0.0_f64);
        let mut cves: HashSet<String> = HashSet::new();
        let mut add = |node: GraphNode| {
            if !placed.contains_key(&node.id) {
                placed.insert(node.id.clone(), nodes.len());
                nodes.push(node);
            }
        };
        for row in rows {
            let (kind, id) = match (row.repository_id, row.container_id) {
                (Some(id), _) => (TargetType::Repository, id),
                (None, Some(id)) => (TargetType::Container, id),
                (None, None) => continue,
            };
            let name = row
                .target_name
                .clone()
                .unwrap_or_else(|| format!("target-{id}"));
            let context = match kind {
                TargetType::Repository => row.branch.clone().unwrap_or_else(|| "main".to_owned()),
                TargetType::Container => row.tag.clone().unwrap_or_else(|| "latest".to_owned()),
            };
            if row.direct {
                direct += 1;
            } else {
                transitive += 1;
            }
            let cve = is_cve(row.identifier.as_deref()).map(str::to_owned);
            if let Some(cve) = &cve {
                cves.insert(cve.clone());
            }
            if let Some(score) = row.cvss
                && score > max_cvss
            {
                max_cvss = score;
            }
            let version = row
                .package_version
                .clone()
                .unwrap_or_else(|| "latest".to_owned());
            targets.push(TargetImpact {
                target_id: id,
                target_kind: kind,
                target_name: name.clone(),
                target_context: context,
                source_file: row
                    .file_path
                    .clone()
                    .filter(|f| !vectispire_kernel::text::java_strip(f).is_empty())
                    .unwrap_or_else(|| {
                        row.purl.as_deref().map_or_else(
                            || "manifest".to_owned(),
                            |p| ecosystem(Some(p)).to_owned(),
                        )
                    }),
                purl: row.purl.clone(),
                package_name: row.package_name.clone(),
                package_version: version.clone(),
                direct: row.direct,
                cves: cve.iter().cloned().collect(),
                scan_id: row.scan_id,
            });
            let target_node = format!("target-{}-{id}", kind.wire_name().to_lowercase());
            add(GraphNode {
                id: target_node.clone(),
                label: name,
                kind: NodeType::Target,
                version: Some(row.branch.clone().unwrap_or_else(|| "main".to_owned())),
                ecosystem: Some(kind.wire_name().to_owned()),
                risk_score: 0,
                direct: row.direct,
                cves: Vec::new(),
            });
            let package_node = format!("pkg-{}@{version}", row.package_name);
            add(GraphNode {
                id: package_node.clone(),
                label: row.package_name.clone(),
                kind: NodeType::Package,
                version: row.package_version.clone(),
                ecosystem: Some(ecosystem(row.purl.as_deref()).to_owned()),
                risk_score: tenfold(row.cvss, 0),
                direct: row.direct,
                cves: row.identifier.iter().cloned().collect(),
            });
            edges.push(GraphEdge {
                source: target_node,
                target: package_node.clone(),
                relationship: if row.direct {
                    Relationship::DirectDependency
                } else {
                    Relationship::TransitiveDependency
                },
            });
            if let Some(cve) = cve {
                let cve_node = format!("cve-{cve}");
                add(GraphNode {
                    id: cve_node.clone(),
                    label: cve.clone(),
                    kind: NodeType::Cve,
                    version: None,
                    ecosystem: None,
                    risk_score: tenfold(row.cvss, 50),
                    direct: row.direct,
                    cves: vec![cve],
                });
                edges.push(GraphEdge {
                    source: package_node,
                    target: cve_node,
                    relationship: Relationship::AffectedBy,
                });
            }
        }
        let reached: BTreeSet<(TargetType, i64)> = targets
            .iter()
            .map(|t| (t.target_kind, t.target_id))
            .collect();
        Self {
            query: query.text(),
            query_type: if matches!(query, GraphQuery::Cve(_)) {
                QueryType::Cve
            } else {
                QueryType::Package
            },
            total_targets_affected: reached.len(),
            direct_usages: direct,
            transitive_usages: transitive,
            total_associated_cves: cves.len(),
            blast_radius_score: score(reached.len(), direct, transitive, cves.len(), max_cvss),
            targets,
            graph: DependencyGraph { nodes, edges },
            truncated,
        }
    }
}

/// A package's reach, aggregated by the store over the findings the caller may see.
#[derive(Debug, Clone, PartialEq)]
pub struct PackageImpact {
    pub package_name: String,
    /// The smallest purl, read for its `pkg:` prefix only.
    pub any_purl: Option<String>,
    /// Repositories, plus images scanned with no repository.
    pub distinct_targets: usize,
    pub direct: usize,
    pub transitive: usize,
    pub distinct_cves: usize,
    pub max_cvss: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct TopImpactPackage {
    pub package_name: String,
    pub ecosystem: String,
    pub affected_targets_count: usize,
    pub direct_usages: usize,
    pub transitive_usages: usize,
    pub total_cves: usize,
    pub max_cvss: f64,
    pub blast_radius_score: i32,
}

impl From<PackageImpact> for TopImpactPackage {
    fn from(impact: PackageImpact) -> Self {
        // Absent is not zero in the aggregate, but it is in the score: a package nobody scored carries no
        // severity, as Java's `orElse(0.0)` read it.
        let max_cvss = impact.max_cvss.unwrap_or(0.0);
        Self {
            ecosystem: ecosystem(impact.any_purl.as_deref()).to_owned(),
            blast_radius_score: score(
                impact.distinct_targets,
                impact.direct,
                impact.transitive,
                impact.distinct_cves,
                max_cvss,
            ),
            package_name: impact.package_name,
            affected_targets_count: impact.distinct_targets,
            direct_usages: impact.direct,
            transitive_usages: impact.transitive,
            total_cves: impact.distinct_cves,
            max_cvss,
        }
    }
}

/// The packages that reach the most, by score then name, at most `limit`.
#[must_use]
pub fn top_impact(impacts: Vec<PackageImpact>, limit: usize) -> Vec<TopImpactPackage> {
    let mut ranked: Vec<TopImpactPackage> =
        impacts.into_iter().map(TopImpactPackage::from).collect();
    ranked.sort_by(|a, b| {
        b.blast_radius_score
            .cmp(&a.blast_radius_score)
            .then_with(|| a.package_name.cmp(&b.package_name))
    });
    ranked.truncate(limit);
    ranked
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(
        scan: i64,
        repository: Option<i64>,
        package: &str,
        cve: Option<&str>,
        direct: bool,
        cvss: Option<f64>,
    ) -> GraphRow {
        GraphRow {
            scan_id: scan,
            repository_id: repository,
            container_id: repository.is_none().then_some(9),
            branch: None,
            tag: Some("1.0".into()),
            target_name: repository.map(|_| "app".to_owned()),
            package_name: package.into(),
            package_version: Some("2.14.1".into()),
            purl: Some(format!("pkg:maven/x/{package}@2.14.1")),
            identifier: cve.map(str::to_owned),
            file_path: None,
            direct,
            cvss,
        }
    }

    #[test]
    fn the_score_is_capped_arithmetic_rounded_half_up() {
        assert_eq!(score(0, 5, 5, 5, 10.0), 0);
        assert_eq!(score(1, 0, 0, 0, 0.0), 8);
        // 8 + 2 + 0.5 → 10.5 → 11, as Math.round.
        assert_eq!(score(1, 0, 1, 0, 0.125), 11);
        assert_eq!(score(9, 9, 9, 9, 10.0), 100);
    }

    #[test]
    fn a_query_is_a_cve_or_a_package_and_blank_is_everything() {
        assert_eq!(
            GraphQuery::parse(Some("  ")).expect("q"),
            GraphQuery::Everything
        );
        assert_eq!(
            GraphQuery::parse(Some("cve-2021-44228")).expect("q"),
            GraphQuery::Cve("cve-2021-44228".into())
        );
        assert!(matches!(
            GraphQuery::parse(Some("log4j")).expect("q"),
            GraphQuery::Package(_)
        ));
        assert!(GraphQuery::parse(Some(&"x".repeat(501))).is_err());
    }

    #[test]
    fn the_graph_counts_targets_not_rows_and_names_the_gone() {
        let rows = vec![
            row(
                1,
                Some(1),
                "log4j-core",
                Some("CVE-2021-44228"),
                true,
                Some(10.0),
            ),
            row(
                2,
                Some(1),
                "log4j-core",
                Some("CVE-2021-44228"),
                false,
                Some(9.0),
            ),
            row(3, None, "log4j-core", Some("GHSA-1"), false, None),
        ];
        let report = BlastRadiusReport::of(&GraphQuery::Everything, rows);
        assert_eq!(report.total_targets_affected, 2);
        assert_eq!((report.direct_usages, report.transitive_usages), (1, 2));
        assert_eq!(report.total_associated_cves, 1);
        assert_eq!(report.targets[2].target_name, "target-9");
        assert_eq!(report.targets[2].target_context, "1.0");
        assert_eq!(report.targets[0].source_file, "Maven");
        let ids: Vec<&str> = report.graph.nodes.iter().map(|n| n.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "target-repository-1",
                "pkg-log4j-core@2.14.1",
                "cve-CVE-2021-44228",
                "target-container-9"
            ]
        );
        assert_eq!(report.graph.nodes[2].risk_score, 100);
        assert!(!report.truncated);
    }

    #[test]
    fn the_top_impact_is_ranked_then_cut() {
        let impact = |name: &str, targets, cvss| PackageImpact {
            package_name: name.into(),
            any_purl: Some("pkg:npm/x".into()),
            distinct_targets: targets,
            direct: 1,
            transitive: 0,
            distinct_cves: 1,
            max_cvss: cvss,
        };
        let top = top_impact(
            vec![
                impact("b", 1, None),
                impact("a", 1, None),
                impact("c", 5, Some(9.8)),
            ],
            2,
        );
        assert_eq!(
            top.iter()
                .map(|t| t.package_name.as_str())
                .collect::<Vec<_>>(),
            vec!["c", "a"]
        );
        assert_eq!(top[0].ecosystem, "npm");
        assert_eq!(top[1].max_cvss, 0.0);
    }
}
