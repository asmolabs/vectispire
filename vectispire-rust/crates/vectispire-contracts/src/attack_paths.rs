//! The wire side of the domain's `attack_paths`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::attack_paths`.

use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeMap;
use vectispire_kernel::lenient::Lenient;
use vectispire_kernel::wire_enum;

wire_enum! {
    #[cfg_attr(feature = "schema", schemars(rename = "AttackPathNodeType"))]
    pub enum NodeType {
        InternetIngress => "INTERNET_INGRESS",
        ApiEndpoint => "API_ENDPOINT",
        VulnerableComponent => "VULNERABLE_COMPONENT",
        Secret => "SECRET",
        Database => "DATABASE",
    }
}

wire_enum! {
    /// What a node is, said as a token the screen words in its language.
    pub enum NodeNote {
        PublicIngress => "PUBLIC_INGRESS",
        UnauthenticatedRoute => "UNAUTHENTICATED_ROUTE",
        AuthenticatedPublicRoute => "AUTHENTICATED_PUBLIC_ROUTE",
        RceActivelyExploited => "RCE_ACTIVELY_EXPLOITED",
        RceExecutable => "RCE_EXECUTABLE",
        ActivelyExploited => "ACTIVELY_EXPLOITED",
        Executable => "EXECUTABLE",
        SensitiveDataStore => "SENSITIVE_DATA_STORE",
        HardcodedCredential => "HARDCODED_CREDENTIAL",
    }
}

wire_enum! {
    pub enum Scenario {
        /// An unauthenticated endpoint reaching a vulnerable component, reaching the data store.
        UnauthRceChain => "UNAUTH_RCE_CHAIN",
        PlaintextSecret => "PLAINTEXT_SECRET",
        /// Nothing chains together — stated rather than left as an empty list.
        NoCriticalPath => "NO_CRITICAL_PATH",
    }
}

/// An open, unsettled issue of the repository, as the graph reads it.
#[derive(Debug, Clone, PartialEq)]
pub struct OpenIssue {
    pub id: i64,
    pub kind: Lenient<crate::issue::FindingType>,
    pub severity: Option<Lenient<crate::issue::Severity>>,
    pub identifier: Option<String>,
    pub description: Option<String>,
    pub package_name: Option<String>,
    pub package_version: Option<String>,
    pub file_path: Option<String>,
    pub cvss: Option<f64>,
    pub epss: Option<f64>,
    pub kev: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Node {
    pub id: String,
    pub label: String,
    #[serde(rename = "type")]
    pub kind: NodeType,
    pub severity: String,
    pub exploitable: bool,
    pub note: NodeNote,
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AttackPath {
    pub id: String,
    pub scenario: Scenario,
    pub params: BTreeMap<String, String>,
    pub risk_level: String,
    pub directly_exploitable: bool,
    pub node_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AttackPathGraph {
    pub target_id: i64,
    pub target_name: String,
    pub total_paths: usize,
    pub critical_exploitable_paths: usize,
    pub risk_score: i32,
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
    pub attack_paths: Vec<AttackPath>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Edge {
    pub id: String,
    pub source: String,
    pub target: String,
    pub label: String,
    pub critical_path: bool,
}
