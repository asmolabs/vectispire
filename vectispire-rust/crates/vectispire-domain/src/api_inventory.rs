//! A repository's discovered API surface as the screens read it, and the OpenAPI document synthesized from
//! it — Java's `ApiInventoryService.forRepository` and `exportSynthesizedOpenApiJson`.
//!
//! **The document's bytes are Java's.** A pipeline that diffs the exported contract from one build to the
//! next sees a change in every line if the spelling moves: the paths in `String.compareTo`'s order (UTF-16
//! code units), each path item's operations in the specification's order, the operation names made unique
//! with Java's counter, and the whole written as Jackson's default pretty printer writes it (`" : "`, two
//! spaces a level, `{ }` for an empty object). Proven by values the JVM wrote (`parity/ApiInventory.java`).

use crate::exports::java::compare_utf16;
use crate::instant::Instant;
use crate::scan_artifacts::ApiVisibility;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};

/// A row of `t_api_endpoint`, as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredEndpoint {
    pub id: i64,
    pub scan_id: i64,
    pub repository_id: Option<i64>,
    pub http_method: String,
    pub path: String,
    pub auth_required: bool,
    pub auth_type: Option<String>,
    /// As stored — a value no `ApiVisibility` spells is kept as it is, and counted as neither.
    pub visibility: String,
    pub file_path: Option<String>,
    pub line_number: Option<i32>,
    pub framework: Option<String>,
    pub operation_id: Option<String>,
    pub summary: Option<String>,
    pub tags: Option<String>,
    pub created_at: Instant,
}

/// A row of `t_api_contract`, as a route answers it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContractView {
    pub id: i64,
    pub repository_id: i64,
    pub scan_id: Option<i64>,
    pub contract_path: String,
    pub format: Option<String>,
    pub title: Option<String>,
    pub version: Option<String>,
    pub endpoints_count: i32,
    pub created_at: Instant,
}

wire_enum! {
    /// Where an endpoint stands against the repository's declared contracts.
    pub enum ShadowStatus {
        /// Declared by a contract the repository holds.
        Documented => "DOCUMENTED",
        /// The repository declares contracts, and none of them this endpoint.
        ShadowApi => "SHADOW_API",
        /// The repository declares no contract at all.
        Undocumented => "UNDOCUMENTED",
    }
}

/// One endpoint as the screen shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EndpointView {
    pub id: i64,
    pub scan_id: i64,
    pub repository_id: Option<i64>,
    pub method: String,
    pub path: String,
    pub auth_required: bool,
    pub auth_type: Option<String>,
    pub visibility: String,
    pub file_path: Option<String>,
    pub line_number: Option<i32>,
    pub framework: Option<String>,
    pub operation_id: Option<String>,
    pub summary: Option<String>,
    pub tags: Option<String>,
    pub shadow_status: ShadowStatus,
    pub created_at: Instant,
}

/// `AttackSurfaceSummary`: the counts over the endpoints shown.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttackSurfaceSummary {
    pub total_endpoints: usize,
    pub public_endpoints: usize,
    pub internal_endpoints: usize,
    pub unauthenticated_endpoints: usize,
    pub shadow_endpoints: usize,
    pub sensitive_unprotected_endpoints: usize,
}

/// `RepositoryApisOverview`: the endpoints, the contracts and the counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepositoryApis {
    pub repository_id: i64,
    pub endpoints: Vec<EndpointView>,
    pub contracts: Vec<ContractView>,
    pub summary: AttackSurfaceSummary,
}

impl RepositoryApis {
    /// The overview of one repository.
    ///
    /// `endpoints` in the order the store reads them — by path, then id — and deduplicated here by method
    /// (case aside) and path, the later row of each pair kept: every scan's rows are kept until the next
    /// one replaces them, and an endpoint seen twice is one endpoint. `contracts` newest first.
    ///
    /// **Every endpoint of a repository that declares a contract is a shadow API.** A stored contract keeps
    /// its path, title and count, not the paths it declares (`t_api_contract` has no column for them), so
    /// Java's reconciliation (`ShadowApiDiff`) compares each endpoint with an empty set: nothing matches,
    /// and with a contract present every endpoint reads `SHADOW_API`; with none, `UNDOCUMENTED`. Written
    /// as what it amounts to rather than as a comparison with nothing.
    #[must_use]
    pub fn of(
        repository_id: i64,
        endpoints: &[StoredEndpoint],
        contracts: Vec<ContractView>,
    ) -> Self {
        let kept = latest_per_method_and_path(endpoints);
        let status = if contracts.is_empty() {
            ShadowStatus::Undocumented
        } else {
            ShadowStatus::ShadowApi
        };
        let summary = AttackSurfaceSummary {
            total_endpoints: kept.len(),
            public_endpoints: kept
                .iter()
                .filter(|e| e.visibility == ApiVisibility::Public.wire_name())
                .count(),
            internal_endpoints: kept
                .iter()
                .filter(|e| e.visibility == ApiVisibility::Internal.wire_name())
                .count(),
            unauthenticated_endpoints: kept.iter().filter(|e| !e.auth_required).count(),
            // Every endpoint is a shadow one, contracts or not: with none, every endpoint is undeclared.
            shadow_endpoints: kept.len(),
            sensitive_unprotected_endpoints: kept
                .iter()
                .filter(|e| !e.auth_required && is_sensitive(&e.path))
                .count(),
        };
        Self {
            repository_id,
            endpoints: kept
                .into_iter()
                .map(|e| EndpointView {
                    id: e.id,
                    scan_id: e.scan_id,
                    repository_id: e.repository_id,
                    method: e.http_method.clone(),
                    path: e.path.clone(),
                    auth_required: e.auth_required,
                    auth_type: e.auth_type.clone(),
                    visibility: e.visibility.clone(),
                    file_path: e.file_path.clone(),
                    line_number: e.line_number,
                    framework: e.framework.clone(),
                    operation_id: e.operation_id.clone(),
                    summary: e.summary.clone(),
                    tags: e.tags.clone(),
                    shadow_status: status,
                    created_at: e.created_at,
                })
                .collect(),
            contracts,
            summary,
        }
    }
}

/// `GlobalAttackSurface`: the counts over every repository the caller may see, the frameworks those
/// repositories' endpoints were written with, the endpoints exposed without authentication on a sensitive
/// or public path, and every endpoint.
///
/// **A screen's route**: each repository's endpoints deduplicated and judged against **its own** contracts,
/// as its overview judges them — Java compared the estate's endpoints with every repository's contracts at
/// once —, and the frameworks are those of the caller's repositories, where Java listed the whole
/// platform's to any reader.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GlobalAttackSurface {
    pub summary: AttackSurfaceSummary,
    pub frameworks: Vec<String>,
    pub high_risk_endpoints: Vec<EndpointView>,
    pub all_endpoints: Vec<EndpointView>,
}

impl GlobalAttackSurface {
    /// Over each repository's endpoints (in its overview's order) and contracts.
    #[must_use]
    pub fn of(repositories: Vec<(i64, Vec<StoredEndpoint>, Vec<ContractView>)>) -> Self {
        let mut summary = AttackSurfaceSummary::default();
        let mut frameworks = std::collections::BTreeSet::new();
        let mut all = Vec::new();
        for (id, endpoints, contracts) in repositories {
            let overview = RepositoryApis::of(id, &endpoints, contracts);
            summary.total_endpoints += overview.summary.total_endpoints;
            summary.public_endpoints += overview.summary.public_endpoints;
            summary.internal_endpoints += overview.summary.internal_endpoints;
            summary.unauthenticated_endpoints += overview.summary.unauthenticated_endpoints;
            summary.shadow_endpoints += overview.summary.shadow_endpoints;
            summary.sensitive_unprotected_endpoints +=
                overview.summary.sensitive_unprotected_endpoints;
            frameworks.extend(
                overview
                    .endpoints
                    .iter()
                    .filter_map(|e| e.framework.clone()),
            );
            all.extend(overview.endpoints);
        }
        let high_risk = all
            .iter()
            .filter(|e| {
                !e.auth_required
                    && (is_sensitive(&e.path) || e.visibility == ApiVisibility::Public.wire_name())
            })
            .cloned()
            .collect();
        Self {
            summary,
            frameworks: frameworks.into_iter().collect(),
            high_risk_endpoints: high_risk,
            all_endpoints: all,
        }
    }
}

/// `LinkedHashMap.put` keyed by `METHOD:path`: the order of each pair's first row, the values of its last.
fn latest_per_method_and_path(endpoints: &[StoredEndpoint]) -> Vec<&StoredEndpoint> {
    let mut kept: Vec<&StoredEndpoint> = Vec::with_capacity(endpoints.len());
    let mut index: HashMap<(String, &str), usize> = HashMap::with_capacity(endpoints.len());
    for endpoint in endpoints {
        let key = (endpoint.http_method.to_uppercase(), endpoint.path.as_str());
        match index.get(&key) {
            Some(&at) => kept[at] = endpoint,
            None => {
                index.insert(key, kept.len());
                kept.push(endpoint);
            }
        }
    }
    kept
}

/// `ApiEndpoint.isSensitivePath`, on the path as the endpoint's constructor normalised it.
fn is_sensitive(path: &str) -> bool {
    let rooted = if path.trim().is_empty() {
        "/".to_owned()
    } else if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    let lower = rooted.to_lowercase();
    [
        "/admin",
        "/actuator",
        "/debug",
        "/internal",
        "/metrics",
        "/env",
        "/health",
    ]
    .iter()
    .any(|segment| lower.contains(segment))
}

// ------------------------------------------------------------------------------------- the document

/// The operations a path item holds (OpenAPI 3.0.3, Path Item Object), in the specification's order.
const OPERATIONS: [&str; 8] = [
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

/// The method the discovery records for a handler of any method.
const ANY_METHOD: &str = "all";

/// The synthesized OpenAPI 3.0.3 document, as Java's mapper writes it.
///
/// One pass groups the rows by path and method, the latest row (by id) of each kept. **A handler for any
/// method is every operation a path item can hold** that the path does not declare on its own: OpenAPI has
/// no "any", and the inventory is of what answers. A method OpenAPI has no key for is left out.
#[must_use]
pub fn openapi_document(endpoints: &[StoredEndpoint]) -> String {
    let mut oldest_first: Vec<&StoredEndpoint> = endpoints.iter().collect();
    oldest_first.sort_by_key(|e| e.id);
    // `TreeMap<String, …>`: `String.compareTo`, UTF-16 code units — not the byte order a `BTreeMap` of
    // `String` would give a path past U+FFFF.
    let mut by_path: Vec<(&str, HashMap<String, &StoredEndpoint>)> = Vec::new();
    let mut positions: BTreeMap<&str, usize> = BTreeMap::new();
    for endpoint in oldest_first {
        let at = *positions.entry(endpoint.path.as_str()).or_insert_with(|| {
            by_path.push((endpoint.path.as_str(), HashMap::new()));
            by_path.len() - 1
        });
        by_path[at]
            .1
            .insert(endpoint.http_method.to_lowercase(), endpoint);
    }
    by_path.sort_by(|a, b| compare_utf16(a.0, b.0));

    let mut taken = OperationIds::default();
    let mut paths = Vec::new();
    for (path, by_method) in &by_path {
        let any = by_method.get(ANY_METHOD).copied();
        let mut item = Vec::new();
        for verb in OPERATIONS {
            let declared = by_method.get(verb).copied();
            let Some(endpoint) = declared.or(any) else {
                continue;
            };
            let summary = endpoint.summary.clone().unwrap_or_else(|| {
                // Java concatenates the field as it is: an absent file path is written "null".
                format!(
                    "Discovered in {}",
                    endpoint.file_path.as_deref().unwrap_or("null")
                )
            });
            let summary = if declared.is_some() {
                summary
            } else {
                format!("{summary} (any method)")
            };
            let base = match &endpoint.operation_id {
                Some(id) if declared.is_none() => format!("{id}_{verb}"),
                Some(id) => id.clone(),
                None => format!("{verb}_{}", identifier_of(path)),
            };
            item.push((
                verb.to_owned(),
                Node::Object(vec![
                    ("summary".to_owned(), Node::Text(summary)),
                    ("operationId".to_owned(), Node::Text(taken.claim(&base))),
                    (
                        "responses".to_owned(),
                        Node::Object(vec![(
                            "200".to_owned(),
                            Node::Object(vec![(
                                "description".to_owned(),
                                Node::Text("OK response".to_owned()),
                            )]),
                        )]),
                    ),
                ]),
            ));
        }
        if !item.is_empty() {
            paths.push(((*path).to_owned(), Node::Object(item)));
        }
    }
    let document = Node::Object(vec![
        ("openapi".to_owned(), Node::Text("3.0.3".to_owned())),
        (
            "info".to_owned(),
            Node::Object(vec![
                (
                    "title".to_owned(),
                    Node::Text("Vectispire Synthesized API Inventory".to_owned()),
                ),
                ("version".to_owned(), Node::Text("1.0.0".to_owned())),
                (
                    "description".to_owned(),
                    Node::Text(
                        "Automatically generated by Vectispire Attack Surface Discovery".to_owned(),
                    ),
                ),
            ]),
        ),
        ("paths".to_owned(), Node::Object(paths)),
    ]);
    let mut out = String::new();
    document.write_pretty(&mut out, 0);
    out
}

/// `path.replaceAll("[^a-zA-Z0-9]", "_")`: one `_` per code point outside the class.
fn identifier_of(path: &str) -> String {
    path.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}

/// The operation names a document has given, and for each base the next suffix worth trying — Java's
/// `OperationIds`: linear in the operations, the names identical to the walk from `_2` it replaced.
#[derive(Debug, Default)]
struct OperationIds {
    taken: HashSet<String>,
    next_suffix: HashMap<String, u64>,
}

impl OperationIds {
    fn claim(&mut self, base: &str) -> String {
        if self.taken.insert(base.to_owned()) {
            return base.to_owned();
        }
        let mut n = self.next_suffix.get(base).copied().unwrap_or(2);
        while !self.taken.insert(format!("{base}_{n}")) {
            n += 1;
        }
        self.next_suffix.insert(base.to_owned(), n + 1);
        format!("{base}_{n}")
    }
}

/// The document's tree: objects of strings, in insertion order.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Node {
    Text(String),
    Object(Vec<(String, Self)>),
}

impl Node {
    /// Jackson's `DefaultPrettyPrinter`: a line break and two spaces per level before each member,
    /// `" : "` between a name and its value, `{ }` for an object with no member, no final line break.
    fn write_pretty(&self, out: &mut String, level: usize) {
        match self {
            Self::Text(text) => write_string(out, text),
            Self::Object(members) if members.is_empty() => out.push_str("{ }"),
            Self::Object(members) => {
                out.push('{');
                for (i, (name, value)) in members.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push('\n');
                    out.push_str(&"  ".repeat(level + 1));
                    write_string(out, name);
                    out.push_str(" : ");
                    value.write_pretty(out, level + 1);
                }
                out.push('\n');
                out.push_str(&"  ".repeat(level));
                out.push('}');
            }
        }
    }
}

/// A JSON string as Jackson writes one: `"` and `\` escaped, the short escapes for `\b \t \n \f \r`,
/// every other control character as `\u00XX` in upper case, everything else — DEL and non-ASCII
/// included — as it is.
fn write_string(out: &mut String, text: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if u32::from(c) < 0x20 => {
                let byte = u32::from(c);
                out.push_str("\\u00");
                out.push(char::from(HEX[(byte >> 4) as usize]));
                out.push(char::from(HEX[(byte & 0xF) as usize]));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn endpoint(id: i64, method: &str, path: &str) -> StoredEndpoint {
        StoredEndpoint {
            id,
            scan_id: 1,
            repository_id: Some(7),
            http_method: method.to_owned(),
            path: path.to_owned(),
            auth_required: false,
            auth_type: None,
            visibility: "PUBLIC".to_owned(),
            file_path: Some("src/App.java".to_owned()),
            line_number: Some(3),
            framework: None,
            operation_id: None,
            summary: None,
            tags: None,
            created_at: Instant::utc(2026, 1, 1, 0, 0, 0).unwrap(),
        }
    }

    #[test]
    fn an_empty_inventory_is_an_empty_paths_object() {
        assert_eq!(
            openapi_document(&[]),
            "{\n  \"openapi\" : \"3.0.3\",\n  \"info\" : {\n    \"title\" : \"Vectispire Synthesized API Inventory\",\n    \"version\" : \"1.0.0\",\n    \"description\" : \"Automatically generated by Vectispire Attack Surface Discovery\"\n  },\n  \"paths\" : { }\n}"
        );
    }

    #[test]
    fn a_later_row_of_one_method_and_path_replaces_the_earlier() {
        let mut later = endpoint(9, "get", "/a");
        later.auth_required = true;
        let overview = RepositoryApis::of(7, &[endpoint(1, "GET", "/a"), later], Vec::new());
        assert_eq!(overview.endpoints.len(), 1);
        assert_eq!(overview.endpoints[0].id, 9);
        assert_eq!(overview.summary.unauthenticated_endpoints, 0);
        assert_eq!(
            overview.endpoints[0].shadow_status,
            ShadowStatus::Undocumented
        );
    }

    #[test]
    fn a_repeated_operation_name_takes_the_next_free_suffix() {
        let mut ids = OperationIds::default();
        assert_eq!(ids.claim("list"), "list");
        assert_eq!(ids.claim("list_2"), "list_2");
        assert_eq!(ids.claim("list"), "list_3");
        assert_eq!(ids.claim("list"), "list_4");
    }

    #[test]
    fn health_is_sensitive_for_the_counts() {
        assert!(is_sensitive("/actuator/health"));
        assert!(is_sensitive("health/../admin"));
        assert!(!is_sensitive("/users"));
    }
}
