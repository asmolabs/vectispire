//! Static discovery of API endpoints and declared contracts in a cloned tree — Java's
//! `ApiDiscoveryScanner`, rule for rule: which files are read, which patterns find a route, how its
//! path is assembled, how its authentication is guessed, the order endpoints are kept in and merged.
//! What it reports replaces the repository's API inventory, so a difference here is a different
//! inventory after the switch; it is proven against the JVM (`parity/Scanners.java`).
//!
//! **Absent, never empty** (decision 0007): a tree that cannot be walked, a walk past its deadline, more
//! endpoints than a repository may report — each fails the step, and the inventory keeps the previous
//! discovery's. A partial list would retire the endpoints the discovery did not reach.
//!
//! **No analysis budget.** Java counts every character its patterns read against a budget, because
//! `java.util.regex` backtracks and one committed file could pin a worker for minutes. The `regex` crate
//! runs in linear time, whatever the pattern and the text, so the bound holds by construction; the
//! possessive quantifiers and the one back-reference of Java's patterns are written as the equivalent
//! linear forms.

use super::container::StepFailure;
use super::source_files;
use regex::Regex;
use std::collections::HashSet;
use std::path::Path;
use std::sync::LazyLock;
use std::time::{Duration, Instant};
use vectispire_domain::inventory::apis::MAX_ENDPOINTS;
use vectispire_domain::json_tree::JsonNode;
use vectispire_domain::scan_artifacts::{ApiContract, ApiEndpoint, ApiVisibility};
use vectispire_kernel::text::java_trim;

/// How long the whole discovery may run before it is abandoned as failed.
pub const DEADLINE: Duration = Duration::from_secs(5 * 60);

const STEP: &str = "api discovery";

const IGNORED_DIRS: [&str; 16] = [
    ".git",
    "node_modules",
    "target",
    "build",
    ".gradle",
    "dist",
    "vendor",
    ".idea",
    ".vscode",
    "test",
    "tests",
    "__tests__",
    "spec",
    "specs",
    "fixtures",
    "testdata",
];

/// What a discovery found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Discovery {
    pub endpoints: Vec<ApiEndpoint>,
    pub contracts: Vec<ApiContract>,
}

/// The discovery of `root`, the directory the scan is limited to.
///
/// # Errors
/// The tree could not be walked, the deadline passed, or a repository reported more than
/// [`MAX_ENDPOINTS`] endpoints, or a contract declared more paths.
pub fn scan(root: &Path) -> Result<Discovery, StepFailure> {
    scan_bounded(root, Instant::now() + DEADLINE, DEADLINE, MAX_ENDPOINTS)
}

/// [`scan`] with its bounds given.
///
/// # Errors
/// See [`scan`].
pub fn scan_bounded(
    root: &Path,
    give_up_at: Instant,
    deadline: Duration,
    ceiling: usize,
) -> Result<Discovery, StepFailure> {
    if !root.is_dir() {
        return Err(StepFailure::of(
            STEP,
            format!("{}: no source tree to discover APIs in", root.display()),
        ));
    }
    let mut walk = Walk {
        root,
        give_up_at,
        deadline,
        ceiling,
        endpoints: Vec::new(),
        contracts: Vec::new(),
        ingress: HashSet::new(),
    };
    walk.directory(root)?;
    let Walk {
        endpoints,
        contracts,
        ingress,
        ..
    } = walk;

    if let Some(contract) = contracts
        .iter()
        .find(|contract| usize::try_from(contract.endpoints_count).unwrap_or(0) > ceiling)
    {
        return Err(too_many(
            &format!(
                "a contract declaring {} paths ({})",
                contract.endpoints_count,
                contract.contract_path.as_deref().unwrap_or("null")
            ),
            ceiling,
        ));
    }

    // The same endpoint from a contract and from the code is kept once, the first seen; an ingress path
    // that exposes it makes it public.
    let mut seen = HashSet::new();
    let mut adjusted = Vec::new();
    for endpoint in endpoints {
        require_time(give_up_at, deadline)?;
        let key = format!(
            "{}:{}",
            endpoint.method.as_deref().unwrap_or("null"),
            endpoint.path
        );
        if seen.insert(key) {
            let public = matches_any_ingress(&endpoint.path, &ingress);
            adjusted.push(if public {
                ApiEndpoint {
                    visibility: ApiVisibility::Public,
                    ..endpoint
                }
            } else {
                endpoint
            });
        }
    }
    if adjusted.len() > ceiling {
        return Err(too_many(&format!("{} endpoints", adjusted.len()), ceiling));
    }
    Ok(Discovery {
        endpoints: adjusted,
        contracts,
    })
}

/// Failed, not cut, past the ceiling: the inventory replaces what it had with what a discovery reports.
fn too_many(found: &str, ceiling: usize) -> StepFailure {
    StepFailure::of(
        STEP,
        format!(
            "The API discovery found {found}, more than the {ceiling} one repository may report; the previous inventory is kept. Narrow the scan to a sub-path, or leave generated or vendored specifications out of the tree."
        ),
    )
}

fn require_time(give_up_at: Instant, deadline: Duration) -> Result<(), StepFailure> {
    if Instant::now() > give_up_at {
        return Err(StepFailure::timed_out(STEP, deadline));
    }
    Ok(())
}

struct Walk<'a> {
    root: &'a Path,
    give_up_at: Instant,
    deadline: Duration,
    ceiling: usize,
    endpoints: Vec<ApiEndpoint>,
    contracts: Vec<ApiContract>,
    ingress: HashSet<String>,
}

impl Walk<'_> {
    /// Java's `walkFileTree`: the directory first judged as a whole (its own name included — a scan
    /// rooted at `test/` discovers nothing, as in Java), then its entries in the order the directory
    /// lists them. A directory that cannot be read fails the walk.
    fn directory(&mut self, directory: &Path) -> Result<(), StepFailure> {
        let name = directory
            .file_name()
            .map(|name| name.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        if IGNORED_DIRS.contains(&name.as_str()) {
            return Ok(());
        }
        let relative = directory
            .strip_prefix(self.root)
            .map(|path| path.to_string_lossy().replace('\\', "/").to_lowercase())
            .unwrap_or_default();
        if relative.starts_with("src/test")
            || relative.contains("/src/test/")
            || relative.starts_with("test")
            || relative.contains("/test/")
        {
            return Ok(());
        }
        let unwalkable = || {
            StepFailure::of(
                STEP,
                "The source tree could not be walked for API discovery.",
            )
        };
        for entry in std::fs::read_dir(directory).map_err(|_| unwalkable())? {
            let entry = entry.map_err(|_| unwalkable())?;
            let metadata = std::fs::symlink_metadata(entry.path()).map_err(|_| unwalkable())?;
            if metadata.is_dir() {
                self.directory(&entry.path())?;
            } else {
                self.file(&entry.path(), &metadata)?;
            }
        }
        Ok(())
    }

    fn file(&mut self, file: &Path, metadata: &std::fs::Metadata) -> Result<(), StepFailure> {
        require_time(self.give_up_at, self.deadline)?;
        // Before reading on: the list before merging is allowed twice the ceiling, and no more.
        if self.endpoints.len() > 2 * self.ceiling {
            return Err(too_many(
                &format!(
                    "{} endpoints, before duplicates are merged",
                    self.endpoints.len()
                ),
                self.ceiling,
            ));
        }
        // Links and oversized files are not read.
        if !source_files::is_readable(metadata) {
            return Ok(());
        }
        let file_name = file
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let name = file_name.to_lowercase();
        let relative = file
            .strip_prefix(self.root)
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default();
        if is_test_path(&relative) {
            return Ok(());
        }
        // A file that cannot be read is a property of the scanned code, not a failure of the scanner.
        let Ok(Some(content)) = source_files::read_text(file) else {
            return Ok(());
        };
        if is_open_api_or_swagger(&name)
            && let Some(contract) =
                parse_contract(&content, &file_name, &relative, &mut self.endpoints)
        {
            self.contracts.push(contract);
        }
        if name.ends_with(".yaml") || name.ends_with(".yml") {
            extract_ingress_paths(&content, &mut self.ingress);
        }
        if name.ends_with(".java") {
            extract_java_spring_endpoints(&content, &relative, &mut self.endpoints);
        } else if name.ends_with(".ts") || name.ends_with(".js") {
            extract_node_endpoints(&content, &relative, &mut self.endpoints);
        } else if name.ends_with(".py") {
            extract_python_endpoints(&content, &relative, &mut self.endpoints);
        } else if name.ends_with(".go") {
            extract_go_endpoints(&content, &relative, &mut self.endpoints);
        } else if name.ends_with(".rs") {
            extract_rust_endpoints(&content, &relative, &mut self.endpoints);
        } else if name.ends_with(".cs") {
            extract_csharp_endpoints(&content, &relative, &mut self.endpoints);
        }
        Ok(())
    }
}

fn is_open_api_or_swagger(name: &str) -> bool {
    name.contains("openapi")
        || name.contains("swagger")
        || name == "api-docs.json"
        || name == "api.json"
}

fn is_test_path(relative: &str) -> bool {
    let lower = relative.to_lowercase().replace('\\', "/");
    lower.contains("/src/test/")
        || lower.starts_with("src/test/")
        || lower.contains("/test/")
        || lower.starts_with("test/")
        || lower.contains("/tests/")
        || lower.starts_with("tests/")
        || lower.contains("/__tests__/")
        || lower.contains("/spec/")
        || lower.contains("/specs/")
        || lower.contains("/fixtures/")
        || lower.ends_with("test.java")
        || lower.ends_with("tests.java")
        || lower.ends_with("spec.java")
        || lower.ends_with(".test.ts")
        || lower.ends_with(".spec.ts")
        || lower.ends_with(".test.js")
        || lower.ends_with(".spec.js")
}

/// Java's patterns, `\s` and `\b` as `java.util.regex` reads them without flags: ASCII.
macro_rules! pattern {
    ($name:ident, $source:expr) => {
        static $name: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(&$source.replace(r"\s", r"[ \t\n\x0B\x0C\r]"))
                .unwrap_or_else(|_| unreachable!("a literal pattern"))
        });
    };
}

pattern!(OPENAPI_VERSION, r#"openapi:\s*["']?([0-9]+)"#);
pattern!(YAML_TITLE, r#"title:\s*["']?([^"'\r\n]+)["']?"#);
pattern!(YAML_VERSION, r#"version:\s*["']?([^"'\r\n]+)["']?"#);
pattern!(YAML_TOP_LEVEL_KEY, r"^[a-zA-Z0-9_-]+:");
pattern!(YAML_PATH, r"^\s{2}(/[^:]+):");
pattern!(
    YAML_METHOD,
    r"^\s{4}(get|post|put|delete|patch|options|head):"
);
pattern!(INGRESS_PATH, r"path:\s*([/a-zA-Z0-9_{}-]+)");
pattern!(
    CLASS_DECLARATION,
    r"(?-u:\b)(?:class|interface|record)\s+([A-Za-z0-9_]+)"
);
pattern!(
    CLASS_MAPPING,
    r"@(?:RequestMapping|Path)\s*(?:\(([^)]*)\))?"
);
pattern!(
    ROUTE_ANNOTATION,
    r"@(GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping|GET|POST|PUT|DELETE|PATCH)(?-u:\b)"
);
pattern!(QUOTED, r#"["']([^"']+)["']"#);
pattern!(
    EXPRESS_ROUTE,
    r#"(?:app|router)\.(get|post|put|delete|patch)\s*\(\s*['"`]([^'"`]+)['"`]"#
);
// `(['"`])([^'"`\r\n]*+)\2`: the literal opened and closed by the same quote, one alternative per quote.
pattern!(
    NEST_ROUTE,
    r#"@(Get|Post|Put|Delete|Patch)\s*\(\s*(?:'([^'"`\r\n]*)'|"([^'"`\r\n]*)"|`([^'"`\r\n]*)`)?\s*\)"#
);
pattern!(
    NEST_CONTROLLER,
    r#"@Controller\s*\(\s*(?:'([^'"`\r\n]*)'|"([^'"`\r\n]*)"|`([^'"`\r\n]*)`)?\s*\)"#
);
pattern!(
    FASTAPI_ROUTE,
    r#"@(?:app|router)\.(get|post|put|delete|patch)\s*\(\s*['"`]([^'"`]+)['"`]"#
);
pattern!(FLASK_ROUTE, r#"@app\.route\s*\(\s*['"`]([^'"`]+)['"`]"#);
pattern!(
    GIN_ROUTE,
    r#"(?:r|router|engine|group|api)\.(GET|POST|PUT|DELETE|PATCH)\s*\(\s*["']([^"']+)["']"#
);
pattern!(AXUM_ROUTE, r#"\.route\s*\(\s*"([^"]+)"\s*,\s*(.+)$"#);
pattern!(
    AXUM_METHOD,
    r"(?-u:\b)(get|post|put|delete|patch|options|head)\s*\("
);
pattern!(
    ACTIX_ROUTE,
    r#"#\[(get|post|put|delete|patch)\s*\(\s*"([^"]+)"\s*(?:,[^]]*)?\)\]"#
);
pattern!(
    CSHARP_CONTROLLER_ROUTE,
    r#"\[Route\s*\(\s*"([^"]*)"\s*\)\]"#
);
pattern!(
    CSHARP_HTTP_ATTR,
    r#"\[(Http(?:Get|Post|Put|Delete|Patch))\s*(?:\(\s*"([^"]*)"\s*\))?\]"#
);

const HTTP_METHODS: [&str; 7] = ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"];

#[expect(clippy::too_many_arguments)]
fn endpoint(
    method: &str,
    path: &str,
    auth: bool,
    auth_type: &str,
    file: &str,
    line: usize,
    framework: &str,
    operation_id: Option<&str>,
    summary: Option<&str>,
    tags: &str,
) -> ApiEndpoint {
    ApiEndpoint::new(
        Some(method),
        Some(path),
        auth,
        Some(auth_type),
        ApiVisibility::Unknown,
        Some(file),
        Some(i32::try_from(line).unwrap_or(i32::MAX)),
        Some(framework),
        operation_id,
        summary,
        Some(tags),
    )
}

/// An OpenAPI or Swagger document, as JSON or as the YAML subset the discovery reads without a parser.
/// A file that looked like a specification and did not parse is not inventoried.
fn parse_contract(
    content: &str,
    file_name: &str,
    relative: &str,
    endpoints: &mut Vec<ApiEndpoint>,
) -> Option<ApiContract> {
    if file_name.ends_with(".json") {
        let root = JsonNode::read(content).ok()?;
        let JsonNode::Object(_) = root else {
            return None;
        };
        let format = if root.has("openapi") {
            // `asText().charAt(0)`: an object's empty text throws, and the file is not inventoried.
            let first = root.path("openapi").text().encode_utf16().next()?;
            format!("OPENAPI_V{}", String::from_utf16_lossy(&[first]))
        } else if root.has("swagger") {
            "SWAGGER_V2".to_owned()
        } else {
            return None;
        };
        let info = root.path("info");
        let title = if info.has("title") {
            info.path("title").text()
        } else {
            "API Spec".to_owned()
        };
        let version = if info.has("version") {
            info.path("version").text()
        } else {
            "1.0.0".to_owned()
        };
        let global_security = root.has("security")
            || (root.has("components") && root.path("components").has("securitySchemes"))
            || root.has("securityDefinitions");
        let mut paths = Vec::new();
        if let JsonNode::Object(members) = root.path("paths") {
            for (path, operations) in members {
                paths.push(Some(path.clone()));
                let JsonNode::Object(methods) = operations else {
                    continue;
                };
                for (key, _) in methods {
                    let method = key.to_uppercase();
                    if !HTTP_METHODS.contains(&method.as_str()) {
                        continue;
                    }
                    // `pathObj.get(lower)`, else `get(UPPER)`: a key written `Get` finds neither.
                    let operation = [method.to_lowercase(), method.clone()]
                        .into_iter()
                        .map(|name| operations.path(&name))
                        .find(|node| !matches!(node, JsonNode::Missing));
                    let text = |name: &str| {
                        operation
                            .filter(|node| node.has(name))
                            .map(|node| node.path(name).text())
                    };
                    let security = operation.map(|node| node.path("security"));
                    let has_security = operation.is_some_and(|node| node.has("security"));
                    let explicit_public =
                        matches!(security, Some(JsonNode::Array(entries)) if entries.is_empty());
                    let auth = !explicit_public && (has_security || global_security);
                    endpoints.push(endpoint(
                        &method,
                        path,
                        auth,
                        if auth { "OPENAPI_SECURITY" } else { "NONE" },
                        relative,
                        1,
                        "OPENAPI_SPEC",
                        text("operationId").as_deref(),
                        text("summary").as_deref(),
                        "OpenAPI",
                    ));
                }
            }
        }
        return Some(contract(relative, &format, &title, &version, paths));
    }

    let format = if content.contains("openapi:") {
        OPENAPI_VERSION
            .captures(content)
            .and_then(|found| found.get(1))
            .map_or_else(
                || "OPENAPI_V3".to_owned(),
                |digits| format!("OPENAPI_V{}", digits.as_str()),
            )
    } else if content.contains("swagger:") {
        "SWAGGER_V2".to_owned()
    } else {
        return None;
    };
    let first = |pattern: &Regex, default: &str| {
        pattern
            .captures(content)
            .and_then(|found| found.get(1))
            .map_or_else(|| default.to_owned(), |m| java_trim(m.as_str()).to_owned())
    };
    let title = first(&YAML_TITLE, "API Spec");
    let version = first(&YAML_VERSION, "1.0.0");
    let global_security = [
        "security:",
        "securitySchemes:",
        "securityDefinitions:",
        "bearerAuth",
        "oauth2",
        "ApiKey",
        "jwt",
    ]
    .iter()
    .any(|marker| content.contains(marker));

    let mut paths = Vec::new();
    let mut in_paths = false;
    let mut current: Option<String> = None;
    for (index, line) in java_split_lines(content).into_iter().enumerate() {
        if line.starts_with("paths:") {
            in_paths = true;
            continue;
        }
        if !in_paths {
            continue;
        }
        if YAML_TOP_LEVEL_KEY.is_match(line) {
            in_paths = false;
            continue;
        }
        if let Some(path) = YAML_PATH.captures(line).and_then(|found| found.get(1)) {
            let path = java_trim(path.as_str()).to_owned();
            paths.push(Some(path.clone()));
            current = Some(path);
            continue;
        }
        if let Some(path) = &current
            && let Some(method) = YAML_METHOD.captures(line).and_then(|found| found.get(1))
        {
            let auth = global_security && !line.contains("security: []");
            endpoints.push(endpoint(
                &method.as_str().to_uppercase(),
                path,
                auth,
                if auth { "OPENAPI_SECURITY" } else { "NONE" },
                relative,
                index + 1,
                "OPENAPI_SPEC",
                None,
                None,
                "OpenAPI",
            ));
        }
    }
    Some(contract(relative, &format, &title, &version, paths))
}

fn contract(
    relative: &str,
    format: &str,
    title: &str,
    version: &str,
    paths: Vec<Option<String>>,
) -> ApiContract {
    ApiContract {
        contract_path: Some(relative.to_owned()),
        format: Some(format.to_owned()),
        title: Some(title.to_owned()),
        version: Some(version.to_owned()),
        endpoints_count: i32::try_from(paths.len()).unwrap_or(i32::MAX),
        declared_paths: paths,
    }
}

/// `content.split("\n")`: the trailing empty pieces dropped, as Java's `split` drops them.
fn java_split_lines(content: &str) -> Vec<&str> {
    let mut lines: Vec<&str> = content.split('\n').collect();
    while lines.len() > 1 && lines.last().is_some_and(|line| line.is_empty()) {
        lines.pop();
    }
    if lines.len() == 1 && lines[0].is_empty() && !content.is_empty() {
        lines.clear();
    }
    lines
}

fn extract_ingress_paths(content: &str, public: &mut HashSet<String>) {
    if !content.contains("kind: Ingress") && !content.contains("kind: \"Ingress\"") {
        return;
    }
    for found in INGRESS_PATH.captures_iter(content) {
        if let Some(path) = found.get(1) {
            public.insert(java_trim(path.as_str()).to_owned());
        }
    }
}

/// Whether an ingress path exposes the endpoint: the path itself, or one of its prefixes ending at a
/// `/`, written with the slash or without.
fn matches_any_ingress(path: &str, public: &HashSet<String>) -> bool {
    if public.contains(path) {
        return true;
    }
    path.match_indices('/').any(|(slash, _)| {
        public.contains(&path[..=slash]) || (slash > 0 && public.contains(&path[..slash]))
    })
}

/// Comments blanked out, strings and character literals kept, every line break kept — and **one space
/// per UTF-16 unit** of what is blanked, as Java writes one per `char`, so the offsets the guards are
/// read at stay Java's.
fn strip_comments(code: &str) -> String {
    let mut out = String::with_capacity(code.len());
    let mut chars = code.chars().peekable();
    let (mut in_block, mut in_line, mut in_string, mut in_char) = (false, false, false, false);
    let blank = |out: &mut String, c: char| {
        for _ in 0..c.len_utf16() {
            out.push(' ');
        }
    };
    while let Some(c) = chars.next() {
        let next = chars.peek().copied();
        if in_block {
            if c == '*' && next == Some('/') {
                in_block = false;
                out.push_str("  ");
                chars.next();
            } else if c == '\n' {
                out.push('\n');
            } else {
                blank(&mut out, c);
            }
        } else if in_line {
            if c == '\n' {
                in_line = false;
                out.push('\n');
            } else {
                blank(&mut out, c);
            }
        } else if in_string || in_char {
            out.push(c);
            if c == '\\' {
                if let Some(escaped) = chars.next() {
                    out.push(escaped);
                }
            } else if in_string && c == '"' {
                in_string = false;
            } else if in_char && c == '\'' {
                in_char = false;
            }
        } else if c == '/' && next == Some('*') {
            in_block = true;
            out.push_str("  ");
            chars.next();
        } else if c == '/' && next == Some('/') {
            in_line = true;
            out.push_str("  ");
            chars.next();
        } else {
            if c == '"' {
                in_string = true;
            } else if c == '\'' {
                in_char = true;
            }
            out.push(c);
        }
    }
    out
}

const AUTH_MARKERS: [&str; 7] = [
    "@PreAuthorize",
    "@Secured",
    "@RolesAllowed",
    "@RequiresAccount",
    "@RequiresAdministrator",
    "@RequiresAgentKey",
    "@RequiresSecurityLead",
];

/// Spring and JAX-RS controllers.
fn extract_java_spring_endpoints(raw: &str, relative: &str, endpoints: &mut Vec<ApiEndpoint>) {
    let content = strip_comments(raw);
    if !content.contains("@RestController")
        && !content.contains("@Controller")
        && !content.contains("@RequestMapping")
        && !content.contains("@Path")
    {
        return;
    }
    // Byte offsets throughout; the guards' windows are measured in UTF-16 units by `Neighbourhood`.
    let class_index = CLASS_DECLARATION
        .find(&content)
        .map(|found| found.start())
        .filter(|&start| start > 0);
    let class_prefix = class_index
        .and_then(|at| CLASS_MAPPING.captures(&content[..at]))
        .map(|found| path_of_params(found.get(1).map(|m| m.as_str())))
        .unwrap_or_default();
    let class_auth = class_index.is_some_and(|at| {
        AUTH_MARKERS
            .iter()
            .any(|marker| content[..at].contains(marker))
    });

    let mut around = Neighbourhood::new(&content);
    let mut from = 0;
    while from <= content.len() {
        let Some(found) = ROUTE_ANNOTATION.captures_at(&content, from) else {
            break;
        };
        let (Some(whole), Some(annotation)) = (found.get(0), found.get(1)) else {
            break;
        };
        let start = whole.start();
        let (params, end) = around.params(whole.end());
        from = end;
        if class_index.is_some_and(|at| start < at) {
            continue;
        }
        let sub_path = path_of_params(params);
        let method = match annotation.as_str() {
            "GetMapping" | "GET" => "GET",
            "PostMapping" | "POST" => "POST",
            "PutMapping" | "PUT" => "PUT",
            "DeleteMapping" | "DELETE" => "DELETE",
            "PatchMapping" | "PATCH" => "PATCH",
            _ => method_of_request_mapping(params),
        };
        let full_path = combine_paths(Some(&class_prefix), Some(&sub_path));
        let line = around.line_of(start);
        let context = &content
            [around.context_start(start, class_index.unwrap_or(0))..around.context_end(end)];
        let explicit_public = context.contains("@OpenToAnonymous")
            || context.contains("@PermitAll")
            || is_known_public_path(&full_path);
        let method_auth_marked = AUTH_MARKERS.iter().any(|marker| context.contains(marker))
            || context.contains("@AuthenticationPrincipal")
            || context.contains("Principal principal")
            || context.contains("VectispirePrincipal");
        let auth = !explicit_public && (class_auth || method_auth_marked);
        let auth_type = if !auth {
            "NONE"
        } else if context.contains("@RequiresAgentKey") || full_path.starts_with("/api/v1/agent") {
            "API_KEY"
        } else {
            "SPRING_SECURITY"
        };
        endpoints.push(endpoint(
            method,
            &full_path,
            auth,
            auth_type,
            relative,
            line,
            "SPRING_BOOT",
            None,
            None,
            "Java/Spring",
        ));
    }
}

fn is_known_public_path(path: &str) -> bool {
    path == "/api/v1/auth/login"
        || path == "/api/v1/auth/methods"
        || path == "/api/v1/auth/session/exchange"
        || path.starts_with("/actuator/health")
        || path == "/api/v1/crypto/public-key.pub"
        || (path.starts_with("/api/v1/scorecards/repositories/") && path.ends_with("/badge.svg"))
}

fn path_of_params(params: Option<&str>) -> String {
    params
        .filter(|params| !vectispire_kernel::text::java_strip(params).is_empty())
        .and_then(|params| QUOTED.captures(params))
        .and_then(|found| found.get(1))
        .map(|path| java_trim(path.as_str()).to_owned())
        .unwrap_or_default()
}

fn method_of_request_mapping(params: Option<&str>) -> &'static str {
    let Some(params) = params else {
        return "ALL";
    };
    [
        ("RequestMethod.GET", "GET"),
        ("RequestMethod.POST", "POST"),
        ("RequestMethod.PUT", "PUT"),
        ("RequestMethod.DELETE", "DELETE"),
        ("RequestMethod.PATCH", "PATCH"),
    ]
    .into_iter()
    .find(|(marker, _)| params.contains(marker))
    .map_or("ALL", |(_, method)| method)
}

/// What the Spring parser looks up around each route annotation — Java's `Neighbourhood`, each lookup
/// resuming where the previous stopped. Offsets are bytes of the stripped text; the windows before and
/// after an annotation are counted in UTF-16 units, as Java counts its `char`s.
struct Neighbourhood<'a> {
    content: &'a str,
    first_closing_brace: Option<usize>,
    last_opening_brace: Option<usize>,
    /// The next `)` at or after the last searched position: `Some(None)` once none is left.
    next_parenthesis: Option<Option<usize>>,
    counted_up_to: usize,
    line: usize,
}

/// How far back and forward a route's guards are read, in UTF-16 units.
const BEFORE: usize = 500;
const AFTER: usize = 200;

impl<'a> Neighbourhood<'a> {
    fn new(content: &'a str) -> Self {
        Self {
            content,
            first_closing_brace: content.find('}'),
            last_opening_brace: content.rfind('{'),
            next_parenthesis: None,
            counted_up_to: 0,
            line: 1,
        }
    }

    /// The parameters of the annotation ending at `annotation_end` — `\s*(…)` — or none, and where the
    /// annotation ends.
    fn params(&mut self, annotation_end: usize) -> (Option<&'a str>, usize) {
        let bytes = self.content.as_bytes();
        let mut cursor = annotation_end;
        while cursor < bytes.len()
            && matches!(bytes[cursor], b' ' | b'\t' | b'\n' | 0x0B | 0x0C | b'\r')
        {
            cursor += 1;
        }
        if bytes.get(cursor) != Some(&b'(') {
            return (None, annotation_end);
        }
        let next = match self.next_parenthesis {
            Some(None) => None,
            Some(Some(at)) if at > cursor => Some(at),
            _ => {
                let found = self.content[cursor + 1..]
                    .find(')')
                    .map(|at| at + cursor + 1);
                self.next_parenthesis = Some(found);
                found
            }
        };
        match next {
            Some(close) => (Some(&self.content[cursor + 1..close]), close + 1),
            None => (None, annotation_end),
        }
    }

    /// The 1-based line of an offset; offsets are asked in increasing order.
    fn line_of(&mut self, offset: usize) -> usize {
        let end = offset.min(self.content.len());
        if self.counted_up_to < end {
            self.line += self.content.as_bytes()[self.counted_up_to..end]
                .iter()
                .filter(|&&b| b == b'\n')
                .count();
            self.counted_up_to = end;
        }
        self.line
    }

    /// The last `}` within [`BEFORE`] units before the annotation, else that far back — or, when the file
    /// has no `}` before the annotation at all, the class declaration if that is nearer.
    ///
    /// Java tests the annotation's own position and each of the [`BEFORE`] units before it; a character
    /// covers the units `distance ..= distance + len - 1` back, and the window's floor is the one
    /// covering unit [`BEFORE`] — none when the file starts nearer, where Java's floor is negative.
    fn context_start(&self, annotation_start: usize, fallback: usize) -> usize {
        let mut distance = 0;
        let mut floor = None;
        for (at, c) in self.content[..=annotation_start].char_indices().rev() {
            if distance > BEFORE {
                break;
            }
            if c == '}' {
                return at;
            }
            if distance + c.len_utf16() > BEFORE {
                floor = Some(at);
            }
            distance += c.len_utf16();
        }
        let brace_earlier = self
            .first_closing_brace
            .is_some_and(|brace| brace < annotation_start);
        match floor {
            Some(floor) if brace_earlier => floor,
            Some(floor) => floor.max(fallback),
            None => fallback,
        }
    }

    /// The next `{` within [`AFTER`] units after the annotation, else that far on — or the annotation's
    /// end when the file has no `{` after that window.
    fn context_end(&self, annotation_end: usize) -> usize {
        let mut distance = 0;
        let mut ceiling = None;
        for (offset, c) in self.content[annotation_end..].char_indices() {
            if distance > AFTER {
                break;
            }
            let at = annotation_end + offset;
            if c == '{' {
                return at;
            }
            if distance + c.len_utf16() > AFTER {
                ceiling = Some(at);
            }
            distance += c.len_utf16();
        }
        match ceiling {
            Some(ceiling) if self.last_opening_brace.is_some_and(|brace| brace > ceiling) => {
                ceiling
            }
            _ => annotation_end,
        }
    }
}

fn combine_paths(prefix: Option<&str>, sub: Option<&str>) -> String {
    let prefix = java_trim(prefix.unwrap_or(""));
    let sub = java_trim(sub.unwrap_or(""));
    let prefix = prefix.strip_suffix('/').unwrap_or(prefix);
    let sub = sub.strip_prefix('/').unwrap_or(sub);
    let mut combined = format!("{prefix}/{sub}");
    if !combined.starts_with('/') {
        combined.insert(0, '/');
    }
    if combined.len() > 1 && combined.ends_with('/') {
        combined.pop();
    }
    if combined.is_empty() {
        "/".to_owned()
    } else {
        combined
    }
}

/// Express and NestJS, line by line.
fn extract_node_endpoints(content: &str, relative: &str, endpoints: &mut Vec<ApiEndpoint>) {
    let lines = java_split_lines(content);
    let nest_prefix = NEST_CONTROLLER
        .captures(content)
        .and_then(|found| {
            found
                .get(1)
                .or_else(|| found.get(2))
                .or_else(|| found.get(3))
        })
        .map(|prefix| prefix.as_str().to_owned());
    let file_uses_guards = content.contains("@UseGuards");
    for (index, line) in lines.iter().enumerate() {
        if let Some(found) = EXPRESS_ROUTE.captures(line)
            && let (Some(method), Some(path)) = (found.get(1), found.get(2))
        {
            let auth = ["auth", "jwt", "passport", "guard"]
                .iter()
                .any(|marker| line.contains(marker));
            endpoints.push(endpoint(
                &method.as_str().to_uppercase(),
                path.as_str(),
                auth,
                if auth { "JWT/MIDDLEWARE" } else { "NONE" },
                relative,
                index + 1,
                "EXPRESS",
                None,
                None,
                "Node/Express",
            ));
        }
        if let Some(found) = NEST_ROUTE.captures(line)
            && let Some(method) = found.get(1)
        {
            let path = found
                .get(2)
                .or_else(|| found.get(3))
                .or_else(|| found.get(4))
                .map(|path| path.as_str());
            let full_path = combine_paths(nest_prefix.as_deref(), path);
            let auth = file_uses_guards || line.contains("Guard");
            endpoints.push(endpoint(
                &method.as_str().to_uppercase(),
                &full_path,
                auth,
                if auth { "NEST_GUARD" } else { "NONE" },
                relative,
                index + 1,
                "NESTJS",
                None,
                None,
                "Node/NestJS",
            ));
        }
    }
}

/// FastAPI and Flask, line by line.
fn extract_python_endpoints(content: &str, relative: &str, endpoints: &mut Vec<ApiEndpoint>) {
    let lines = java_split_lines(content);
    for (index, line) in lines.iter().enumerate() {
        if let Some(found) = FASTAPI_ROUTE.captures(line)
            && let (Some(method), Some(path)) = (found.get(1), found.get(2))
        {
            let auth = ["Depends", "Security", "auth"]
                .iter()
                .any(|marker| line.contains(marker));
            endpoints.push(endpoint(
                &method.as_str().to_uppercase(),
                path.as_str(),
                auth,
                if auth { "FASTAPI_DEPENDS" } else { "NONE" },
                relative,
                index + 1,
                "FASTAPI",
                None,
                None,
                "Python/FastAPI",
            ));
        }
        if let Some(path) = FLASK_ROUTE.captures(line).and_then(|found| found.get(1)) {
            let neighbour = |at: Option<usize>| {
                at.and_then(|at| lines.get(at))
                    .is_some_and(|l| l.contains("login_required"))
            };
            let auth = neighbour(index.checked_sub(1)) || neighbour(Some(index + 1));
            endpoints.push(endpoint(
                "GET",
                path.as_str(),
                auth,
                if auth { "FLASK_LOGIN" } else { "NONE" },
                relative,
                index + 1,
                "FLASK",
                None,
                None,
                "Python/Flask",
            ));
        }
    }
}

/// Gin, line by line.
fn extract_go_endpoints(content: &str, relative: &str, endpoints: &mut Vec<ApiEndpoint>) {
    for (index, line) in java_split_lines(content).iter().enumerate() {
        if let Some(found) = GIN_ROUTE.captures(line)
            && let (Some(method), Some(path)) = (found.get(1), found.get(2))
        {
            let auth = ["Auth", "JWT", "Middleware"]
                .iter()
                .any(|marker| line.contains(marker));
            endpoints.push(endpoint(
                &method.as_str().to_uppercase(),
                path.as_str(),
                auth,
                if auth { "GIN_MIDDLEWARE" } else { "NONE" },
                relative,
                index + 1,
                "GIN",
                None,
                None,
                "Go/Gin",
            ));
        }
    }
}

/// Axum (`.route("/path", get(h).post(h))`) and Actix-web (`#[get("/path")]`), stopping at `#[cfg(test)]`.
fn extract_rust_endpoints(content: &str, relative: &str, endpoints: &mut Vec<ApiEndpoint>) {
    let lines = java_split_lines(content);
    let file_layer_auth = content.contains("route_layer(") && content.contains("auth");
    for (index, line) in lines.iter().enumerate() {
        let trimmed = java_trim(line);
        if trimmed.starts_with("#[cfg(test)]") {
            break;
        }
        if let Some(found) = AXUM_ROUTE.captures(line)
            && let (Some(path), Some(rest)) = (found.get(1), found.get(2))
        {
            let rest = rest.as_str();
            let calls: Vec<(usize, String)> = AXUM_METHOD
                .captures_iter(rest)
                .filter_map(|cap| {
                    let whole = cap.get(0)?;
                    let method = cap.get(1)?;
                    Some((whole.start(), method.as_str().to_uppercase()))
                })
                .collect();
            let auth_markers = ["auth", "Auth", "Caller", "Admin", "Claims", "Bearer"];
            if calls.is_empty() {
                let auth = file_layer_auth || auth_markers.iter().any(|m| rest.contains(m));
                endpoints.push(endpoint(
                    "ALL",
                    path.as_str(),
                    auth,
                    if auth { "AXUM_MIDDLEWARE" } else { "NONE" },
                    relative,
                    index + 1,
                    "AXUM",
                    None,
                    None,
                    "Rust/Axum",
                ));
            } else {
                for (pos, (start, method)) in calls.iter().enumerate() {
                    let end = calls.get(pos + 1).map_or(rest.len(), |(next, _)| *next);
                    let slice = &rest[*start..end];
                    let auth = file_layer_auth || auth_markers.iter().any(|m| slice.contains(m));
                    endpoints.push(endpoint(
                        method,
                        path.as_str(),
                        auth,
                        if auth { "AXUM_MIDDLEWARE" } else { "NONE" },
                        relative,
                        index + 1,
                        "AXUM",
                        None,
                        None,
                        "Rust/Axum",
                    ));
                }
            }
        }
        if let Some(found) = ACTIX_ROUTE.captures(line)
            && let (Some(method), Some(path)) = (found.get(1), found.get(2))
        {
            let window_end = (index + 6).min(lines.len());
            let handler_block = lines[index.saturating_sub(2)..window_end].join(" ");
            let auth = ["Auth", "Bearer", "Claims", "Identity", "wrap(", "from_fn"]
                .iter()
                .any(|marker| handler_block.contains(marker));
            endpoints.push(endpoint(
                &method.as_str().to_uppercase(),
                path.as_str(),
                auth,
                if auth { "ACTIX_GUARD" } else { "NONE" },
                relative,
                index + 1,
                "ACTIX_WEB",
                None,
                None,
                "Rust/Actix",
            ));
        }
    }
}

/// ASP.NET Core controllers (`[Route("...")]` + `[HttpGet("...")]` / `[Authorize]`).
fn extract_csharp_endpoints(content: &str, relative: &str, endpoints: &mut Vec<ApiEndpoint>) {
    let lines = java_split_lines(content);
    let prefix = CSHARP_CONTROLLER_ROUTE
        .captures(content)
        .and_then(|found| found.get(1))
        .map(|p| p.as_str().to_owned());
    let class_at = CLASS_DECLARATION.find(content).map_or(0, |m| m.start());
    let class_auth = content[..class_at].contains("[Authorize");
    for (index, line) in lines.iter().enumerate() {
        if let Some(found) = CSHARP_HTTP_ATTR.captures(line)
            && let Some(attr) = found.get(1)
        {
            let method = match attr.as_str() {
                "HttpGet" => "GET",
                "HttpPost" => "POST",
                "HttpPut" => "PUT",
                "HttpDelete" => "DELETE",
                "HttpPatch" => "PATCH",
                _ => "ALL",
            };
            let sub = found.get(2).map(|m| m.as_str());
            let full_path = combine_paths(prefix.as_deref(), sub);
            // Method attributes appear on or immediately above the action signature, never below it.
            let window_start = index.saturating_sub(3);
            let local = lines[window_start..=index].join(" ");
            let allow_anon = local.contains("[AllowAnonymous]");
            let auth = !allow_anon && (class_auth || local.contains("[Authorize"));
            endpoints.push(endpoint(
                method,
                &full_path,
                auth,
                if auth { "ASPNET_AUTHORIZE" } else { "NONE" },
                relative,
                index + 1,
                "ASPNET_CORE",
                None,
                None,
                "C#/ASP.NET",
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_combine_as_java_combines_them() {
        assert_eq!(combine_paths(Some("/api/"), Some("/users")), "/api/users");
        assert_eq!(combine_paths(Some(""), Some("")), "/");
        assert_eq!(combine_paths(None, Some("x/")), "/x");
        assert_eq!(combine_paths(Some("api"), None), "/api");
    }

    #[test]
    fn an_ingress_prefix_exposes_what_is_under_it() {
        let public: HashSet<String> = ["/api".to_owned()].into();
        assert!(matches_any_ingress("/api/users", &public));
        assert!(!matches_any_ingress("/apix/users", &public));
    }

    #[test]
    fn comments_are_blanked_one_space_per_utf16_unit() {
        assert_eq!(
            strip_comments("a // é😀\nb"),
            format!("a{}\nb", " ".repeat(7))
        );
        assert_eq!(
            strip_comments("\"//not\" /*x*/"),
            format!("\"//not\"{}", " ".repeat(6))
        );
    }

    #[test]
    fn discovers_rust_axum_actix_and_csharp_aspnet_endpoints() {
        let mut endpoints = Vec::new();
        extract_rust_endpoints(
            "Router::new()\n  .route(\"/api/v1/items\", get(list).post(create_auth_handler))\n#[get(\"/health\")]\nasync fn health() {}\n#[cfg(test)]\nmod tests {\n  #[get(\"/ignored\")] fn t() {}\n}\n",
            "src/routes.rs",
            &mut endpoints,
        );
        assert_eq!(endpoints.len(), 3);
        assert_eq!(
            (
                endpoints[0].method.as_deref(),
                endpoints[0].path.as_str(),
                endpoints[0].auth_required
            ),
            (Some("GET"), "/api/v1/items", false)
        );
        assert_eq!(
            (
                endpoints[1].method.as_deref(),
                endpoints[1].path.as_str(),
                endpoints[1].auth_required
            ),
            (Some("POST"), "/api/v1/items", true)
        );
        assert_eq!(
            (endpoints[2].path.as_str(), endpoints[2].auth_required),
            ("/health", false)
        );

        let mut csharp = Vec::new();
        extract_csharp_endpoints(
            "[ApiController]\n[Route(\"api/orders\")]\n[Authorize]\npublic class Orders {\n  [HttpGet(\"{id}\")]\n  public IActionResult Get() => Ok();\n  [AllowAnonymous]\n  [HttpPost]\n  public IActionResult Public() => Ok();\n}\n",
            "Controllers/Orders.cs",
            &mut csharp,
        );
        assert_eq!(csharp.len(), 2);
        assert_eq!(
            (csharp[0].path.as_str(), csharp[0].auth_required),
            ("/api/orders/{id}", true)
        );
        assert_eq!(
            (csharp[1].path.as_str(), csharp[1].auth_required),
            ("/api/orders", false)
        );
    }
}
