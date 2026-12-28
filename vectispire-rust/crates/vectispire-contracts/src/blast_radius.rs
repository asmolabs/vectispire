//! The wire side of the domain's `blast_radius`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::blast_radius`.

use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::wire_enum;

/// The findings one exploration reads, at most — a whole-estate graph is not a picture anybody reads.
pub const MAX_FINDINGS: usize = 5_000;

wire_enum! {
    pub enum TargetType {
        Repository => "REPOSITORY",
        Container => "CONTAINER",
    }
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

wire_enum! {
    pub enum QueryType {
        Package => "PACKAGE",
        Cve => "CVE",
    }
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
