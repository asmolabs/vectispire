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

/// The path parameters left as text: a slug, a CVE, a file's name, a plugin's id, a digest, a target's kind. Every
/// other is a number or a UUID, published as such (`http::segment`) — the first `v2.*` tag freezes them, and
/// an identifier published as a string then typed would count as a break. A new route whose identifier is
/// extracted as a `String` lands here and is reviewed: a row's id belongs in `segment::Id`.
#[test]
fn the_path_parameters_left_as_text_are_the_known_ones() {
    let document = vectispire_server::routes::contract();
    let mut text = Vec::new();
    for (method, path, operation) in operations(&document) {
        for parameter in operation["parameters"].as_array().into_iter().flatten() {
            if parameter["in"] == "path"
                && parameter["schema"] == serde_json::json!({ "type": "string" })
            {
                text.push(format!(
                    "{method} {path} {}",
                    parameter["name"].as_str().unwrap_or_default()
                ));
            }
        }
    }
    let mut expected = [
        "GET /api/v1/agent/plugins/{id}/{digest} id",
        "GET /api/v1/agent/plugins/{id}/{digest} digest",
        "GET /api/v1/agent/rules/{hash} hash",
        "POST /api/v1/ai-advisor/explain/cve/{cve} cve",
        "GET /api/v1/checklist-templates/{slug} slug",
        "POST /api/v1/checklist-templates/{slug}/versions slug",
        "GET /api/v1/checklist-templates/{slug}/versions/{ordinal} slug",
        "POST /api/v1/checklist-templates/{slug}/versions/{ordinal}/derive slug",
        "PUT /api/v1/checklist-templates/{slug}/versions/{ordinal}/evidence slug",
        "PUT /api/v1/checklist-templates/{slug}/versions/{ordinal}/layout slug",
        "PUT /api/v1/checklist-templates/{slug}/versions/{ordinal}/pairs slug",
        "GET /api/v1/checklist-templates/{slug}/versions/{ordinal}/preview slug",
        "POST /api/v1/checklist-templates/{slug}/versions/{ordinal}/publish slug",
        "POST /api/v1/checklist-templates/{slug}/versions/{ordinal}/retire slug",
        "PUT /api/v1/checklist-templates/{slug}/versions/{ordinal}/rules slug",
        "GET /api/v1/compliance/frameworks/{framework} framework",
        "GET /api/v1/compliance/soa/{framework} framework",
        "PUT /api/v1/compliance/soa/{framework}/{control} framework",
        "PUT /api/v1/compliance/soa/{framework}/{control} control",
        "GET /api/v1/crypto/public-keys/{file} file",
        "GET /api/v1/epss/cve/{cve} cve",
        "DELETE /api/v1/gate/policies/{kind}/{id} kind",
        "PUT /api/v1/gate/policies/{kind}/{id} kind",
        "PUT /api/v1/integrations/{key}/enabled key",
        "DELETE /api/v1/me/sessions/{id} id",
        "POST /api/v1/notifications/test/{channel} channel",
        "PUT /api/v1/owasp/coverage/{category}/declaration category",
        "GET /api/v1/plugins/{id} id",
        "PUT /api/v1/plugins/{id} id",
        "PUT /api/v1/plugins/{id}/enabled id",
        "GET /api/v1/plugins/{id}/projects id",
        "DELETE /api/v1/plugins/{id}/unsigned-waiver id",
        "PUT /api/v1/plugins/{id}/unsigned-waiver id",
        "PUT /api/v1/projects/{id}/asvs/requirements/{req_id} req_id",
        "DELETE /api/v1/projects/{id}/checklists/contacts/{profile} profile",
        "PUT /api/v1/projects/{id}/checklists/contacts/{profile} profile",
        "DELETE /api/v1/projects/{id}/plugins/{plugin_id} plugin_id",
        "PUT /api/v1/projects/{id}/plugins/{plugin_id} plugin_id",
        "DELETE /api/v1/projects/{id}/report-plugins/{plugin_id} plugin_id",
        "PUT /api/v1/projects/{id}/report-plugins/{plugin_id} plugin_id",
        "GET /api/v1/report-documents/{sha256} sha256",
        "GET /api/v1/report-plugins/{id} id",
        "PUT /api/v1/report-plugins/{id} id",
        "PUT /api/v1/report-plugins/{id}/enabled id",
        "POST /api/v1/report-plugins/{id}/manifests/{digest}/approval id",
        "POST /api/v1/report-plugins/{id}/manifests/{digest}/approval digest",
        "POST /api/v1/report-plugins/{id}/manifests/{digest}/withdrawal id",
        "POST /api/v1/report-plugins/{id}/manifests/{digest}/withdrawal digest",
        "GET /api/v1/scans/{id}/evidence/{tool} tool",
        "GET /api/v1/scorecards/badges/{file} file",
        "GET /api/v1/targets/{kind}/{id}/issues-complete.csv kind",
        "GET /api/v1/targets/{kind}/{id}/issues-report.pdf kind",
        "GET /api/v1/targets/{kind}/{id}/issues.csaf.json kind",
        "GET /api/v1/targets/{kind}/{id}/issues.csv kind",
        "GET /api/v1/targets/{kind}/{id}/issues.sarif kind",
        "GET /api/v1/targets/{kind}/{id}/posture.pdf kind",
        "GET /api/v1/targets/{kind}/{id}/release kind",
        "GET /api/v1/targets/{kind}/{id}/scan-coverage kind",
        "GET /api/v1/targets/{kind}/{id}/vex kind",
        "POST /api/v1/tickets/webhook/{provider} provider",
        "GET /api/v1/transparency/sbom/{part} part",
    ];
    text.sort_unstable();
    expected.sort_unstable();
    assert_eq!(text, expected);

    let scan = &document["paths"]["/api/v1/scans/{id}"]["get"]["parameters"][0]["schema"];
    assert_eq!(
        scan,
        &serde_json::json!({ "type": "integer", "format": "int64" })
    );
    let revision = &document["paths"]["/api/v1/projects/{id}/checklists/{revision}"]["get"]["parameters"]
        [1]["schema"];
    assert_eq!(
        revision,
        &serde_json::json!({ "type": "integer", "format": "int32" })
    );
    let agent =
        &document["paths"]["/api/v1/admin/agents/{id}"]["delete"]["parameters"][0]["schema"];
    assert_eq!(
        agent,
        &serde_json::json!({ "type": "string", "format": "uuid" })
    );
}

/// The one route every agent calls says what it answers: a task, or nothing before the wait ran out, each
/// with the number of scans the agent may run at once.
#[test]
fn the_agent_s_claim_is_typed() {
    let document = vectispire_server::routes::contract();
    let claim = &document["paths"]["/api/v1/agent/jobs"]["get"]["responses"];
    assert_eq!(
        claim["200"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/AgentTask"
    );
    assert!(claim["204"].is_object());
    for status in ["200", "204"] {
        assert!(
            claim[status]["headers"]["x-vectispire-max-concurrent"].is_object(),
            "{status}"
        );
    }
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

    // A state read back as its vocabulary or any other text (`Lenient`): a client learns the values the
    // server knows, without being told no other can come.
    assert_eq!(
        schemas["TriageRuleView"]["properties"]["state"]["anyOf"],
        serde_json::json!([{ "$ref": "#/components/schemas/TriageRuleState" }, { "type": "string" }])
    );
}
