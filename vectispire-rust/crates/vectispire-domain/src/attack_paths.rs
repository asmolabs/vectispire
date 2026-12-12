//! A repository's attack paths — ingress, exposed endpoint, vulnerable component, secret, data store — as
//! Java's `AttackPathService` correlates them.
//!
//! **No hop is drawn on reachability**: nothing computes it. An exploitable hop is an unauthenticated route
//! in front of the component, which the API inventory does establish.
//!
//! **The graph is cut, the score is not**: at most [`NODES_PER_TARGET`] vulnerabilities and as many secrets
//! are drawn, worst first; the score counts everything the repository has.
//!
//! **A screen's route**: camelCase; an untriaged issue (no triage status at all) is unsettled in the
//! overview as on one repository's graph — Java's overview read it through `not in`, which leaves `NULL`
//! out.

use crate::api_inventory::EndpointView;
use crate::scan_artifacts::ApiVisibility;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use vectispire_kernel::wire_enum;

/// How many vulnerability nodes, and how many secret nodes, one repository contributes.
pub const NODES_PER_TARGET: usize = 10;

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
    pub kind: String,
    pub severity: Option<String>,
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
pub struct Edge {
    pub id: String,
    pub source: String,
    pub target: String,
    pub label: String,
    pub critical_path: bool,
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

const INGRESS: &str = "ingress-ext";
const SINK: &str = "sink-db";

fn severity_rank(severity: Option<&str>) -> u8 {
    match severity.map(str::to_uppercase).as_deref() {
        Some("CRITICAL") => 0,
        Some("HIGH") => 1,
        Some("MEDIUM") => 2,
        Some("LOW") => 3,
        _ => 4,
    }
}

/// Actively exploited first, then severity, then id — two runs of one estate draw the same picture.
fn worst_first(a: &OpenIssue, b: &OpenIssue) -> Ordering {
    (!a.kev, severity_rank(a.severity.as_deref()), a.id).cmp(&(
        !b.kev,
        severity_rank(b.severity.as_deref()),
        b.id,
    ))
}

/// `AttackPathService.isSensitive`: a path naming an administrative, authentication, user, payment or
/// upload concern.
fn is_sensitive(path: &str) -> bool {
    let lower = path.to_lowercase();
    [
        "admin", "auth", "login", "user", "payment", "checkout", "secret", "token", "upload",
    ]
    .iter()
    .any(|word| lower.contains(word))
}

/// Java's `String.valueOf(double)` for the figures a screen shows: `10.0`, not `10`.
fn decimal(value: f64) -> String {
    if value.fract() == 0.0 && value.is_finite() {
        format!("{value:.1}")
    } else {
        value.to_string()
    }
}

const fn note(rce: bool, exploited: bool) -> NodeNote {
    match (rce, exploited) {
        (true, true) => NodeNote::RceActivelyExploited,
        (true, false) => NodeNote::RceExecutable,
        (false, true) => NodeNote::ActivelyExploited,
        (false, false) => NodeNote::Executable,
    }
}

/// `calculateRiskScore`: on what the repository has, not on what the picture shows.
fn risk_score(
    critical_paths: usize,
    unauthenticated: usize,
    vulnerabilities: usize,
    secrets: usize,
) -> i32 {
    if critical_paths == 0 && vulnerabilities == 0 && secrets == 0 {
        return 10;
    }
    let base = critical_paths * 35
        + secrets * 25
        + vulnerabilities.min(3) * 10
        + unauthenticated.min(3) * 5;
    i32::try_from(base.clamp(15, 100)).unwrap_or(100)
}

impl AttackPathGraph {
    /// The graph of one repository, from its endpoints (deduplicated as the API inventory shows them) and
    /// its open, unsettled issues.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn of(
        repository_id: i64,
        name: String,
        endpoints: &[EndpointView],
        issues: Vec<OpenIssue>,
    ) -> Self {
        let mut nodes = vec![Node {
            id: INGRESS.to_owned(),
            label: "Internet Ingress (0.0.0.0/0)".to_owned(),
            kind: NodeType::InternetIngress,
            severity: "INFO".to_owned(),
            exploitable: true,
            note: NodeNote::PublicIngress,
            metadata: BTreeMap::from([
                ("exposure".to_owned(), "PUBLIC".to_owned()),
                ("protocol".to_owned(), "HTTPS / HTTP".to_owned()),
            ]),
        }];
        let mut edges = Vec::new();

        let exposed: Vec<&EndpointView> = endpoints
            .iter()
            // Java's `equalsIgnoreCase`: a stored `public` counts here, where the inventory's counts want it exact.
            .filter(|ep| {
                !ep.auth_required
                    || ep
                        .visibility
                        .as_str()
                        .eq_ignore_ascii_case(ApiVisibility::Public.wire_name())
            })
            .collect();
        let unauthenticated: Vec<&EndpointView> = exposed
            .iter()
            .copied()
            .filter(|ep| !ep.auth_required)
            .collect();
        for ep in &exposed {
            let open = !ep.auth_required;
            let id = format!("ep-{}", ep.id);
            let mut metadata = BTreeMap::from([
                ("method".to_owned(), ep.method.clone()),
                ("path".to_owned(), ep.path.clone()),
                ("authRequired".to_owned(), ep.auth_required.to_string()),
            ]);
            if let Some(file) = &ep.file_path {
                metadata.insert("filePath".to_owned(), file.clone());
            }
            if let Some(framework) = &ep.framework {
                metadata.insert("framework".to_owned(), framework.clone());
            }
            nodes.push(Node {
                id: id.clone(),
                label: format!("{} {}", ep.method, ep.path),
                kind: NodeType::ApiEndpoint,
                severity: match (open, is_sensitive(&ep.path)) {
                    (true, true) => "CRITICAL",
                    (true, false) => "HIGH",
                    (false, _) => "MEDIUM",
                }
                .to_owned(),
                exploitable: open,
                note: if open {
                    NodeNote::UnauthenticatedRoute
                } else {
                    NodeNote::AuthenticatedPublicRoute
                },
                metadata,
            });
            edges.push(Edge {
                id: format!("edge-ingress-{id}"),
                source: INGRESS.to_owned(),
                target: id,
                label: if open {
                    "EXPOSE_UNAUTHENTICATED"
                } else {
                    "EXPOSES_PUBLIC"
                }
                .to_owned(),
                critical_path: open,
            });
        }

        let (mut secrets, mut vulnerabilities): (Vec<OpenIssue>, Vec<OpenIssue>) =
            issues.into_iter().partition(|issue| {
                let kind = issue.kind.to_lowercase();
                kind.contains("secret") || kind.contains("gitleaks")
            });
        vulnerabilities.retain(|issue| issue.kev || severity_rank(issue.severity.as_deref()) <= 1);
        vulnerabilities.sort_by(worst_first);
        secrets.sort_by(worst_first);
        let (vulnerabilities_found, secrets_found) = (vulnerabilities.len(), secrets.len());
        vulnerabilities.truncate(NODES_PER_TARGET);
        secrets.truncate(NODES_PER_TARGET);

        let exploitable = !unauthenticated.is_empty();
        let is_rce = |v: &OpenIssue| {
            v.severity
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case("CRITICAL"))
                || v.kev
                || v.description
                    .as_deref()
                    .is_some_and(|d| d.to_lowercase().contains("remote code execution"))
        };
        for vulnerability in &vulnerabilities {
            let id = format!("vuln-{}", vulnerability.id);
            let rce = is_rce(vulnerability);
            let mut metadata = BTreeMap::new();
            let mut put = |key: &str, value: Option<String>| {
                if let Some(value) = value {
                    metadata.insert(key.to_owned(), value);
                }
            };
            put("cve", vulnerability.identifier.clone());
            put("package", vulnerability.package_name.clone());
            put("version", vulnerability.package_version.clone());
            put("cvss", vulnerability.cvss.map(decimal));
            put(
                "epss",
                vulnerability.epss.map(|e| format!("{:.2}%", e * 100.0)),
            );
            put("isKev", Some(vulnerability.kev.to_string()));
            put("filePath", vulnerability.file_path.clone());
            nodes.push(Node {
                id: id.clone(),
                label: format!(
                    "{}{}",
                    vulnerability.identifier.as_deref().unwrap_or("Vuln"),
                    vulnerability
                        .package_name
                        .as_ref()
                        .map(|p| format!(" ({p})"))
                        .unwrap_or_default()
                ),
                kind: NodeType::VulnerableComponent,
                severity: vulnerability
                    .severity
                    .as_deref()
                    .map_or_else(|| "HIGH".to_owned(), str::to_uppercase),
                exploitable,
                note: note(rce, vulnerability.kev),
                metadata,
            });
            if exposed.is_empty() {
                edges.push(Edge {
                    id: format!("edge-direct-{id}"),
                    source: INGRESS.to_owned(),
                    target: id,
                    label: "REACHES_COMPONENT".to_owned(),
                    critical_path: rce,
                });
            } else {
                for ep in &exposed {
                    let endpoint = format!("ep-{}", ep.id);
                    edges.push(Edge {
                        id: format!("edge-{endpoint}-{id}"),
                        source: endpoint,
                        target: id.clone(),
                        label: "INVOKES_DEPENDENCY".to_owned(),
                        critical_path: !ep.auth_required && rce,
                    });
                }
            }
        }

        nodes.push(Node {
            id: SINK.to_owned(),
            label: "Database / Production Data Sink".to_owned(),
            kind: NodeType::Database,
            severity: "CRITICAL".to_owned(),
            exploitable: !vulnerabilities.is_empty(),
            note: NodeNote::SensitiveDataStore,
            metadata: BTreeMap::from([
                ("asset".to_owned(), "PostgreSQL / MySQL Storage".to_owned()),
                (
                    "impact".to_owned(),
                    "Data Exfiltration & Integrity Loss".to_owned(),
                ),
            ]),
        });
        for vulnerability in &vulnerabilities {
            let id = format!("vuln-{}", vulnerability.id);
            edges.push(Edge {
                id: format!("edge-{id}-{SINK}"),
                source: id,
                target: SINK.to_owned(),
                label: "EXFILTRATES_DATA".to_owned(),
                critical_path: vulnerability.kev
                    || vulnerability
                        .severity
                        .as_deref()
                        .is_some_and(|s| s.eq_ignore_ascii_case("CRITICAL")),
            });
        }
        for secret in &secrets {
            let id = format!("secret-{}", secret.id);
            let mut metadata = BTreeMap::new();
            if let Some(file) = &secret.file_path {
                metadata.insert("filePath".to_owned(), file.clone());
            }
            if let Some(description) = &secret.description {
                metadata.insert("description".to_owned(), description.clone());
            }
            nodes.push(Node {
                id: id.clone(),
                label: secret
                    .identifier
                    .clone()
                    .unwrap_or_else(|| "Hardcoded Secret".to_owned()),
                kind: NodeType::Secret,
                severity: "CRITICAL".to_owned(),
                exploitable: true,
                note: NodeNote::HardcodedCredential,
                metadata,
            });
            edges.push(match vulnerabilities.first() {
                Some(first) => Edge {
                    id: format!("edge-vuln-{id}"),
                    source: format!("vuln-{}", first.id),
                    target: id,
                    label: "COMPROMISES_CREDENTIALS".to_owned(),
                    critical_path: true,
                },
                None => Edge {
                    id: format!("edge-ingress-{id}"),
                    source: INGRESS.to_owned(),
                    target: id,
                    label: "DIRECT_EXPOSURE".to_owned(),
                    critical_path: true,
                },
            });
        }

        let mut paths = Vec::new();
        if let (Some(endpoint), Some(top)) = (unauthenticated.first(), vulnerabilities.first()) {
            paths.push(AttackPath {
                id: "path-rce-exfil".to_owned(),
                scenario: Scenario::UnauthRceChain,
                params: BTreeMap::from([
                    ("method".to_owned(), endpoint.method.clone()),
                    ("path".to_owned(), endpoint.path.clone()),
                    (
                        "identifier".to_owned(),
                        top.identifier.clone().unwrap_or_default(),
                    ),
                    (
                        "package".to_owned(),
                        top.package_name.clone().unwrap_or_default(),
                    ),
                ]),
                risk_level: "CRITICAL".to_owned(),
                directly_exploitable: true,
                node_ids: vec![
                    INGRESS.to_owned(),
                    format!("ep-{}", endpoint.id),
                    format!("vuln-{}", top.id),
                    SINK.to_owned(),
                ],
            });
        }
        if let Some(first) = secrets.first() {
            paths.push(AttackPath {
                id: "path-secret-leak".to_owned(),
                scenario: Scenario::PlaintextSecret,
                params: BTreeMap::from([(
                    "file".to_owned(),
                    first.file_path.clone().unwrap_or_default(),
                )]),
                risk_level: "CRITICAL".to_owned(),
                directly_exploitable: true,
                node_ids: vec![
                    INGRESS.to_owned(),
                    format!("secret-{}", first.id),
                    SINK.to_owned(),
                ],
            });
        }
        let critical = paths.len();
        if paths.is_empty() {
            paths.push(AttackPath {
                id: "path-baseline".to_owned(),
                scenario: Scenario::NoCriticalPath,
                params: BTreeMap::new(),
                risk_level: "LOW".to_owned(),
                directly_exploitable: false,
                node_ids: vec![INGRESS.to_owned(), SINK.to_owned()],
            });
        }
        Self {
            target_id: repository_id,
            target_name: name,
            total_paths: paths.len(),
            critical_exploitable_paths: critical,
            risk_score: risk_score(
                critical,
                unauthenticated.len(),
                vulnerabilities_found,
                secrets_found,
            ),
            nodes,
            edges,
            attack_paths: paths,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api_inventory::ShadowStatus;
    use vectispire_kernel::instant::Instant;

    fn endpoint(id: i64, path: &str, auth: bool) -> EndpointView {
        EndpointView {
            id,
            scan_id: 1,
            repository_id: Some(1),
            method: "GET".into(),
            path: path.into(),
            auth_required: auth,
            auth_type: None,
            visibility: ApiVisibility::Internal.into(),
            file_path: None,
            line_number: None,
            framework: Some("spring".into()),
            operation_id: None,
            summary: None,
            tags: None,
            shadow_status: ShadowStatus::Undocumented,
            created_at: Instant::EPOCH,
        }
    }

    fn issue(id: i64, kind: &str, severity: &str, kev: bool) -> OpenIssue {
        OpenIssue {
            id,
            kind: kind.into(),
            severity: Some(severity.into()),
            identifier: Some(format!("CVE-{id}")),
            description: None,
            package_name: Some("lib".into()),
            package_version: None,
            file_path: Some("a.env".into()),
            cvss: Some(10.0),
            epss: Some(0.12345),
            kev,
        }
    }

    #[test]
    fn nothing_chains_and_the_baseline_is_said() {
        let graph = AttackPathGraph::of(
            1,
            "app".into(),
            &[endpoint(1, "/x", true)],
            vec![issue(1, "dependency", "low", false)],
        );
        assert_eq!(graph.attack_paths[0].scenario, Scenario::NoCriticalPath);
        assert_eq!(
            (
                graph.total_paths,
                graph.critical_exploitable_paths,
                graph.risk_score
            ),
            (1, 0, 10)
        );
        assert_eq!(graph.nodes.len(), 2);
    }

    #[test]
    fn an_open_route_and_a_critical_component_chain_to_the_data() {
        let issues = vec![
            issue(5, "dependency", "high", false),
            issue(3, "dependency", "critical", false),
            issue(9, "dependency", "medium", true),
            issue(7, "secret", "high", false),
        ];
        let graph = AttackPathGraph::of(
            1,
            "app".into(),
            &[endpoint(11, "/admin", false), endpoint(12, "/me", true)],
            issues,
        );
        assert_eq!(graph.attack_paths[0].scenario, Scenario::UnauthRceChain);
        assert_eq!(
            graph.attack_paths[0].node_ids,
            vec!["ingress-ext", "ep-11", "vuln-9", "sink-db"]
        );
        assert_eq!(graph.attack_paths[1].scenario, Scenario::PlaintextSecret);
        // 2×35 + 25 + 3×10 + 5 = 130 → 100.
        assert_eq!(graph.risk_score, 100);
        let critical = graph
            .nodes
            .iter()
            .find(|n| n.id == "ep-11")
            .expect("endpoint");
        assert_eq!(critical.severity, "CRITICAL");
        let kev = graph.nodes.iter().find(|n| n.id == "vuln-9").expect("kev");
        assert_eq!(kev.note, NodeNote::RceActivelyExploited);
        assert_eq!(kev.metadata["epss"], "12.35%");
        assert_eq!(kev.metadata["cvss"], "10.0");
        assert!(
            graph
                .edges
                .iter()
                .any(|e| e.id == "edge-vuln-secret-7" && e.source == "vuln-9")
        );
    }

    #[test]
    fn the_picture_is_cut_and_the_score_is_not() {
        let issues: Vec<OpenIssue> = (1..=15)
            .map(|i| issue(i, "dependency", "high", false))
            .collect();
        let graph = AttackPathGraph::of(1, "app".into(), &[], issues);
        let drawn = graph
            .nodes
            .iter()
            .filter(|n| n.kind == NodeType::VulnerableComponent)
            .count();
        assert_eq!(drawn, NODES_PER_TARGET);
        // No path: 0 + 0 + 3×10 + 0 = 30.
        assert_eq!(graph.risk_score, 30);
    }
}
