//! The API's contract (`vectispire_server::openapi`): the committed `contracts/openapi.json` is the document the
//! code generates, and the document covers every route the router serves.

use serde_json::Value;
use std::collections::BTreeSet;
use std::path::PathBuf;

const REGENERATE: &str = "VECTISPIRE_REGENERATE_CONTRACT";

fn committed_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../contracts/openapi.json")
}

const METHODS: [&str; 5] = ["get", "put", "post", "delete", "patch"];

fn operations(document: &Value) -> Vec<(String, String, &Value)> {
    let mut all = Vec::new();
    for (path, item) in document["paths"].as_object().into_iter().flatten() {
        for method in METHODS {
            if let Some(operation) = item.get(method) {
                all.push((method.to_uppercase(), path.clone(), operation));
            }
        }
    }
    all
}

/// The committed copy is the generated one. Regenerated on purpose only, never by the test that checks it: a
/// change of the contract is then a diff of that file in the review, and `api-compat` judges it.
#[test]
fn the_committed_contract_is_the_generated_one() {
    let generated = vectispire_server::openapi::rendered(&vectispire_server::routes::contract());
    let path = committed_path();
    if std::env::var_os(REGENERATE).is_some() {
        std::fs::write(&path, &generated).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        return;
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        committed == generated,
        "contracts/openapi.json is not the contract the code generates. Regenerate it and review the diff — \
         CI's api-compat then judges whether it breaks a client:\n\n    \
         {REGENERATE}=1 cargo test -p vectispire-server --test openapi\n"
    );
}

/// Every path the router serves is in the contract, and nothing else is — but the catch-all under `/api`,
/// which answers a 404 problem for every path no route serves.
#[test]
fn the_contract_lists_every_route_and_only_them() {
    let document = vectispire_server::routes::contract();
    let listed: BTreeSet<&str> = document["paths"]
        .as_object()
        .map(|paths| paths.keys().map(String::as_str).collect())
        .unwrap_or_default();
    let served: BTreeSet<&str> = vectispire_server::routes::route_paths()
        .into_iter()
        .filter(|path| *path != "/api/{*rest}")
        .collect();
    assert!(
        served.len() > 250,
        "the router declares {} paths",
        served.len()
    );
    assert_eq!(listed, served);
}

/// An operation without a security requirement is one whose handler names no credential — and those are
/// exactly the routes `routes::ANONYMOUS` admits. A credential extractor described as nothing would open a
/// route in the contract that the router keeps closed, or the other way round.
#[test]
fn the_anonymous_operations_are_the_anonymous_routes() {
    let document = vectispire_server::routes::contract();
    let open: BTreeSet<(String, String)> = operations(&document)
        .into_iter()
        .filter(|(_, _, operation)| operation["security"] == serde_json::json!([]))
        .map(|(method, path, _)| (method, path))
        .collect();
    let admitted: BTreeSet<(String, String)> = vectispire_server::routes::ANONYMOUS
        .iter()
        .map(|(method, path)| (method.as_str().to_owned(), (*path).to_owned()))
        .collect();
    assert_eq!(open, admitted);
    for (_, _, operation) in operations(&document) {
        let secured = operation["security"]
            .as_array()
            .is_some_and(|s| !s.is_empty());
        assert_eq!(secured, operation.get("x-vectispire-requirement").is_some());
    }
}

/// Every `$ref` names a schema the document carries.
#[test]
fn every_reference_resolves() {
    fn walk(value: &Value, schemas: &serde_json::Map<String, Value>, seen: &mut usize) {
        match value {
            Value::Object(members) => {
                if let Some(Value::String(target)) = members.get("$ref") {
                    let name = target
                        .strip_prefix("#/components/schemas/")
                        .unwrap_or_else(|| panic!("a reference outside the components: {target}"));
                    assert!(schemas.contains_key(name), "{target} does not resolve");
                    *seen += 1;
                }
                members.values().for_each(|v| walk(v, schemas, seen));
            }
            Value::Array(items) => items.iter().for_each(|v| walk(v, schemas, seen)),
            _ => {}
        }
    }
    let document = vectispire_server::routes::contract();
    let schemas = document["components"]["schemas"]
        .as_object()
        .cloned()
        .unwrap_or_default();
    let mut seen = 0;
    walk(&document, &schemas, &mut seen);
    assert!(seen > 500, "only {seen} references read");
}

/// Two wire types of one name are told apart by a name each is given (`#[schemars(rename)]`), not by the
/// number schemars appends to the second it meets: that number follows the order the routes are read in, so
/// a route added above another would swap two schemas' names — a break of both in `api-compat`, and of
/// nothing in the code.
#[test]
fn no_schema_is_named_by_the_order_it_was_met_in() {
    let document = vectispire_server::routes::contract();
    let names: BTreeSet<&str> = document["components"]["schemas"]
        .as_object()
        .map(|s| s.keys().map(String::as_str).collect())
        .unwrap_or_default();
    let numbered: Vec<&str> = names
        .iter()
        .copied()
        .filter(|name| {
            let base = name.trim_end_matches(|c: char| c.is_ascii_digit());
            base.len() < name.len() && names.contains(base)
        })
        .collect();
    assert!(numbered.is_empty(), "named by their order: {numbered:?}");
}

/// The answers the contract cannot type — a file, a document, a redirect the handler builds itself, marked
/// `x-vectispire-untyped`. Typing one (a `Json<T>` instead of a `Response`) removes it here; a new one has
/// to be added here, on purpose, in the review.
#[test]
fn the_untyped_answers_are_the_known_ones() {
    let document = vectispire_server::routes::contract();
    let untyped: Vec<String> = operations(&document)
        .into_iter()
        .filter(|(_, _, operation)| operation.get("x-vectispire-untyped").is_some())
        .map(|(method, path, _)| format!("{method} {path}"))
        .collect();
    let expected = [
        "GET /api/v1/agent/jobs",
        "GET /api/v1/audit-log/dossier.zip",
        "GET /api/v1/compliance/evidence-bundle.zip",
        "GET /api/v1/compliance/export.pdf",
        "GET /api/v1/crypto/public-key.pub",
        "GET /api/v1/crypto/public-keys/{file}",
        "GET /api/v1/csaf/aggregate.json",
        "GET /api/v1/csaf/scans/{scan_id}/csaf.json",
        "GET /api/v1/cyclonedx/aggregate.json",
        "GET /api/v1/cyclonedx/projects/{project_id}/cyclonedx-vex.json",
        "GET /api/v1/cyclonedx/scans/{scan_id}/cyclonedx-vex.json",
        "GET /api/v1/history/repositories/{id}/export.csv",
        "GET /api/v1/history/repositories/{id}/export.pdf",
        "GET /api/v1/owasp/coverage/export.csv",
        "GET /api/v1/projects/{id}/asvs/export.csv",
        "GET /api/v1/projects/{id}/checklists/{revision}/bundle",
        "GET /api/v1/projects/{id}/checklists/{revision}/document",
        "GET /api/v1/projects/{id}/checklists/{revision}/evidence/{evidence_id}/file",
        "GET /api/v1/projects/{id}/checklists/{revision}/suggestion-requests/{request_id}/exchange",
        "GET /api/v1/projects/{id}/export",
        "GET /api/v1/projects/{id}/reports/{run}/document",
        "GET /api/v1/repositories/{id}/apis/export/openapi",
        "GET /api/v1/repositories/{id}/owasp-review/export.pdf",
        "GET /api/v1/scan-coverage.csv",
        "GET /api/v1/scan-coverage/forges.csv",
        "GET /api/v1/scans/{id}/evidence",
        "GET /api/v1/scans/{id}/evidence/{tool}",
        "GET /api/v1/scans/{id}/sbom",
        "GET /api/v1/schemas/project-export/{major}",
        "GET /api/v1/scorecards/badges/{file}",
        "GET /api/v1/targets/{kind}/{id}/issues-complete.csv",
        "GET /api/v1/targets/{kind}/{id}/issues-report.pdf",
        "GET /api/v1/targets/{kind}/{id}/issues.csaf.json",
        "GET /api/v1/targets/{kind}/{id}/issues.csv",
        "GET /api/v1/targets/{kind}/{id}/issues.sarif",
        "GET /api/v1/targets/{kind}/{id}/posture.pdf",
        "GET /api/v1/targets/{kind}/{id}/vex",
        "GET /api/v1/transparency/dossier.zip",
        "GET /api/v1/transparency/sbom/{part}",
        "GET /api/v1/vex/aggregate.json",
        "GET /api/v1/vex/scans/{scan_id}/openvex.json",
        "GET /login/oauth2/code/oidc",
        "GET /oauth2/authorization/oidc",
    ];
    assert_eq!(untyped, expected);
}

/// What a client reads in the contract is what the handlers' types say: a few anchors, each a fact a
/// regression of the generator would lose — a query's members as parameters, a body's schema, a defaulted
/// member optional on the way in and present on the way out, an API key's scope, the problem on refusal.
#[test]
fn the_contract_says_what_the_handlers_types_say() {
    let document = vectispire_server::routes::contract();
    assert_eq!(document["openapi"], "3.1.0");
    assert_eq!(document["info"]["version"], env!("CARGO_PKG_VERSION"));

    let scan = &document["paths"]["/api/v1/scans/{id}"]["get"];
    assert_eq!(scan["operationId"], "scans_detail");
    assert_eq!(scan["parameters"][0]["name"], "id");
    assert_eq!(scan["parameters"][0]["in"], "path");
    assert_eq!(
        scan["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/ScanDetail"
    );
    assert_eq!(
        scan["responses"]["default"]["content"]["application/problem+json"]["schema"]["$ref"],
        "#/components/schemas/Problem"
    );
    assert_eq!(scan["x-vectispire-api-key-scope"], "read");
    assert_eq!(scan["x-vectispire-requirement"], "AnyAccount");

    let login = &document["paths"]["/api/v1/auth/login"]["post"];
    assert_eq!(login["requestBody"]["required"], true);
    assert!(login["requestBody"]["content"]["application/json"]["schema"]["$ref"].is_string());

    let agent = &document["paths"]["/api/v1/agent/hello"]["post"];
    assert_eq!(agent["security"], serde_json::json!([{ "agentKey": [] }]));

    let issues = &document["paths"]["/api/v1/issues"]["get"];
    let parameters: Vec<&str> = issues["parameters"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| p["in"] == "query")
        .filter_map(|p| p["name"].as_str())
        .collect();
    assert!(
        parameters.len() > 3,
        "the backlog's query read as {parameters:?}"
    );

    // A type a client sends and reads back, whose defaulted members it may leave out: two forms.
    let schemas = &document["components"]["schemas"];
    let written = &schemas["PluginManifest"];
    let read = &schemas["PluginManifest.Input"];
    assert!(written.is_object() && read.is_object());
    assert_ne!(written, read);
}
