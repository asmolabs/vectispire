//! The API's contract — an OpenAPI 3.1 document **generated from the code**, never written beside it.
//!
//! Every operation is read off its handler's signature, the way axum reads it to call the handler: each
//! argument is an extractor that says what it takes from the request ([`Extracts`]: a path parameter, the
//! query, a JSON body, a credential), and the return type says what comes back ([`Responds`]: a JSON body
//! of that type, a status, a problem). A handler whose argument or answer says nothing of itself does not
//! compile, so a route cannot be added outside the contract. The bodies' shapes are the JSON Schemas
//! `schemars` derives from the same serde attributes the wire uses — renames, defaults, flattening, tags —
//! once for what the server reads and once for what it writes, since a defaulted field is optional to a
//! client sending it and always present to one reading it.
//!
//! Why not `utoipa`'s `#[utoipa::path]`, the usual choice: the path, the method and the responses are written
//! in the attribute by hand, beside the router and the return type that decide them — a handler that changes
//! its answer keeps an annotation that still compiles and now lies (ARCHITECTURE.md, « Le contrat de l'API »).
//!
//! The committed copy is `contracts/openapi.json`; `tests/openapi.rs` fails when it and this document part,
//! and CI's `api-compat` compares it with the last `v2.*` release's.

use crate::routes::Routes;
use axum::http::Method;
use schemars::generate::{Contract, SchemaSettings};
use schemars::{JsonSchema, SchemaGenerator};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// Where the served document lives: springdoc's path, which Java served it at.
pub(crate) const PATH: &str = "/v3/api-docs";

/// A name OpenAPI accepts for a component (`^[a-zA-Z0-9.\-_]+$`).
fn component_name(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// The two schema generators: what the server reads (a defaulted field optional) and what it writes (a field
/// skipped when empty optional, every other one present).
#[derive(Debug)]
pub(crate) struct Generators {
    reads: SchemaGenerator,
    writes: SchemaGenerator,
    /// The inlined form of a parameter's type: the query's members are parameters, not a referenced object.
    inline: SchemaGenerator,
}

impl Default for Generators {
    fn default() -> Self {
        let settings = |contract: Contract, inline: bool| {
            SchemaSettings::draft2020_12()
                .with(|s| {
                    s.definitions_path = "/components/schemas".into();
                    s.meta_schema = None;
                    s.contract = contract;
                    s.inline_subschemas = inline;
                })
                .into_generator()
        };
        Self {
            reads: settings(Contract::Deserialize, false),
            writes: settings(Contract::Serialize, false),
            inline: settings(Contract::Deserialize, true),
        }
    }
}

impl Generators {
    /// `T` as a request carries it: a reference, or the schema itself for an inline type.
    pub(crate) fn read<T: JsonSchema>(&mut self) -> Value {
        self.reads.subschema_for::<T>().to_value()
    }

    /// `T` as a response carries it.
    pub(crate) fn written<T: JsonSchema>(&mut self) -> Value {
        self.writes.subschema_for::<T>().to_value()
    }

    /// `T` read, every subschema inlined: a parameter's type, whose members become parameters.
    pub(crate) fn inlined<T: JsonSchema>(&mut self) -> Value {
        self.inline.subschema_for::<T>().to_value()
    }
}

/// One operation, as its handler's signature describes it.
#[derive(Debug, Default)]
pub(crate) struct Operation {
    path: Option<Value>,
    query: Option<Value>,
    body: Option<Value>,
    responses: BTreeMap<String, Value>,
    security: Option<Value>,
    extensions: Map<String, Value>,
    scope: Scope,
}

/// What a handler's signature says of its caller's visibility — no part of the document: `tests/http.rs`
/// holds every route to it (`routes::visibility`), where it once read the handlers' source.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    /// The route reads a path parameter or a query: it may name something a visibility narrows.
    pub names_something: bool,
    /// Its caller may be one that does not see every target: a role without the global scope, or a key —
    /// whose restriction narrows whatever role its owner holds.
    pub restrictable: bool,
    /// The caller comes as [`crate::auth::Scoped`]: its visibility is resolved before the handler runs.
    pub resolved: bool,
}

impl Operation {
    /// The type the path's parameters are read as, inlined.
    pub(crate) fn path_parameters(&mut self, schema: Value) {
        self.scope.names_something = true;
        self.path = Some(schema);
    }

    /// The type the query string is read as, inlined: each member a parameter.
    pub(crate) fn query(&mut self, schema: Value) {
        self.scope.names_something = true;
        self.query = Some(schema);
    }

    /// The request body: its media type, its schema, and whether it may be absent.
    pub(crate) fn body(&mut self, media_type: &str, schema: Value, required: bool) {
        self.body = Some(json!({
            "required": required,
            "content": { media_type: { "schema": schema } },
        }));
    }

    /// An answer under `status` (`200`, `2XX`, `default`): its description and, when it has one, its body.
    pub(crate) fn respond(&mut self, status: &str, description: &str, body: Option<(&str, Value)>) {
        self.respond_in(status, description, body.into_iter().collect());
    }

    /// An answer whose body comes in one of several media types.
    pub(crate) fn respond_in(
        &mut self,
        status: &str,
        description: &str,
        bodies: Vec<(&str, Value)>,
    ) {
        let mut answer = json!({ "description": description });
        if !bodies.is_empty() {
            let content: Map<String, Value> = bodies
                .into_iter()
                .map(|(media_type, schema)| (media_type.to_owned(), json!({ "schema": schema })))
                .collect();
            answer["content"] = Value::Object(content);
        }
        self.responses.insert(status.to_owned(), answer);
    }

    /// A response header declared on `status`, when `status` exists.
    pub(crate) fn response_header(
        &mut self,
        status: &str,
        name: &str,
        description: &str,
        schema: Value,
    ) {
        if let Some(Value::Object(answer)) = self.responses.get_mut(status) {
            let headers = answer
                .entry("headers")
                .or_insert_with(|| Value::Object(Map::new()));
            if let Value::Object(map) = headers {
                map.insert(
                    name.to_owned(),
                    json!({
                        "description": description,
                        "schema": schema,
                    }),
                );
            }
        }
    }

    /// Who may call it: the security schemes accepted, one requirement each.
    pub(crate) fn security(&mut self, schemes: &[&str]) {
        let alternatives: Vec<Value> = schemes.iter().map(|s| json!({ *s: [] })).collect();
        self.security = Some(Value::Array(alternatives));
    }

    /// A fact the standard has no field for (`x-vectispire-…`): the role a route asks, an API key's scope.
    pub(crate) fn extension(&mut self, name: &str, value: Value) {
        self.extensions
            .insert(format!("x-vectispire-{name}"), value);
    }
}

/// What an extractor takes from the request.
pub(crate) trait Extracts {
    fn describe(operation: &mut Operation, schemas: &mut Generators);
}

/// What a handler's answer sends back.
pub(crate) trait Responds {
    fn describe(operation: &mut Operation, schemas: &mut Generators);
}

/// A handler, described by its signature: implemented below for every function whose arguments are
/// [`Extracts`] and whose future's output [`Responds`] — as axum implements `Handler`.
pub(crate) trait Described<Args> {
    fn describe(operation: &mut Operation, schemas: &mut Generators);
}

macro_rules! described {
    ($($arg:ident),*) => {
        impl<F, Fut, $($arg,)*> Described<($($arg,)*)> for F
        where
            F: FnOnce($($arg),*) -> Fut,
            Fut: Future,
            Fut::Output: Responds,
            $($arg: Extracts,)*
        {
            fn describe(operation: &mut Operation, schemas: &mut Generators) {
                $(<$arg as Extracts>::describe(operation, schemas);)*
                <Fut::Output as Responds>::describe(operation, schemas);
            }
        }
    };
}

described!();
described!(A1);
described!(A1, A2);
described!(A1, A2, A3);
described!(A1, A2, A3, A4);
described!(A1, A2, A3, A4, A5);
described!(A1, A2, A3, A4, A5, A6);
described!(A1, A2, A3, A4, A5, A6, A7);
described!(A1, A2, A3, A4, A5, A6, A7, A8);
described!(A1, A2, A3, A4, A5, A6, A7, A8, A9);
described!(A1, A2, A3, A4, A5, A6, A7, A8, A9, A10);

/// One method of one path, its description deferred: the router is built at every start, the document only
/// when asked.
#[derive(Clone)]
pub(crate) struct Entry {
    pub method: Method,
    /// The handler's Rust path (`vectispire_server::routes::scans::detail`): its operation id and tag.
    pub handler: &'static str,
    pub describe: fn(&mut Operation, &mut Generators),
}

impl std::fmt::Debug for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.method, self.handler)
    }
}

/// `routes::scans::detail` → (`scans_detail`, `scans`): the handler's module and name, the module its tag.
/// The id changes when the handler is renamed or moved — `api-compat` then reports the old one removed,
/// which a generated client calling it by name is.
fn operation_id(handler: &str) -> (String, String) {
    let plain = handler.split('<').next().unwrap_or(handler);
    let segments: Vec<&str> = plain.split("::").collect();
    match segments.as_slice() {
        [.., module, name] => ((*module).to_owned() + "_" + name, (*module).to_owned()),
        _ => (plain.to_owned(), plain.to_owned()),
    }
}

/// `{name}` in a path, in order.
fn template_names(path: &str) -> Vec<&str> {
    path.split('/')
        .filter_map(|segment| segment.strip_prefix('{')?.strip_suffix('}'))
        .collect()
}

/// The path's parameters, named by the template and typed by the extractor: a struct's member of that name, a
/// tuple's element at that place, or the one value of a single parameter.
fn path_parameters(path: &str, schema: Option<&Value>) -> Vec<Value> {
    let names = template_names(path);
    let single = names.len() == 1;
    names
        .iter()
        .enumerate()
        .map(|(i, name)| {
            let typed = schema.and_then(|s| {
                s.pointer(&format!("/properties/{name}"))
                    .or_else(|| s.pointer(&format!("/prefixItems/{i}")))
                    .or_else(|| {
                        (single && s.get("properties").is_none() && s.get("prefixItems").is_none())
                            .then_some(s)
                    })
            });
            json!({
                "name": name,
                "in": "path",
                "required": true,
                "schema": typed.cloned().unwrap_or_else(|| json!({ "type": "string" })),
            })
        })
        .collect()
}

/// The query's members, one parameter each, required as the type requires them.
fn query_parameters(schema: &Value) -> Vec<Value> {
    let required: BTreeSet<&str> = schema
        .get("required")
        .and_then(Value::as_array)
        .map(|r| r.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let Some(members) = schema.get("properties").and_then(Value::as_object) else {
        // A query read as a map or a free form: one parameter, exploded, whose members are the client's.
        return vec![json!({
            "name": "query",
            "in": "query",
            "style": "form",
            "explode": true,
            "schema": schema,
        })];
    };
    members
        .iter()
        .map(|(name, member)| {
            json!({
                "name": name,
                "in": "query",
                "required": required.contains(name.as_str()),
                "schema": member,
            })
        })
        .collect()
}

/// Every `$ref` under `value` naming one of `renamed`, pointed at its new name.
fn rewrite_refs(value: &mut Value, renamed: &BTreeMap<String, String>) {
    match value {
        Value::Object(members) => {
            if let Some(Value::String(target)) = members.get_mut("$ref")
                && let Some(name) = target.strip_prefix("#/components/schemas/")
                && let Some(new) = renamed.get(name)
            {
                *target = format!("#/components/schemas/{new}");
            }
            for member in members.values_mut() {
                rewrite_refs(member, renamed);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|i| rewrite_refs(i, renamed)),
        _ => {}
    }
}

/// The two contracts' schemas as one `components.schemas`: a type read and written alike is one schema; one
/// whose read form differs — a defaulted member, a member never written — keeps its written form under its
/// name and its read form as `<name>.Input`, the request side's references moved to it. A type differs when
/// its schema does or when a type it refers to does, so the comparison runs until nothing more moves.
fn merge_contracts(
    reads: Map<String, Value>,
    writes: Map<String, Value>,
    request_side: &mut [&mut Value],
) -> Map<String, Value> {
    let mut reads = reads;
    let mut renamed: BTreeMap<String, String> = BTreeMap::new();
    loop {
        let mut moved = false;
        for (name, schema) in &reads {
            if renamed.contains_key(name) {
                continue;
            }
            let mut pointed = schema.clone();
            rewrite_refs(&mut pointed, &renamed);
            if writes.get(name).is_some_and(|w| *w != pointed) {
                renamed.insert(name.clone(), format!("{name}.Input"));
                moved = true;
            }
        }
        if !moved {
            break;
        }
    }
    for schema in reads.values_mut() {
        rewrite_refs(schema, &renamed);
    }
    for value in request_side.iter_mut() {
        rewrite_refs(value, &renamed);
    }
    let mut all: BTreeMap<String, Value> = writes.into_iter().collect();
    for (name, schema) in reads {
        let key = renamed.get(&name).cloned().unwrap_or(name);
        all.entry(key).or_insert(schema);
    }
    all.into_iter().collect()
}

/// The document, for every route `routes` declares.
#[must_use]
pub(crate) fn document(routes: &Routes) -> Value {
    let mut schemas = Generators::default();
    let mut ids: BTreeSet<String> = BTreeSet::new();
    let mut paths: BTreeMap<&str, Map<String, Value>> = BTreeMap::new();
    let mut operations: Vec<(&str, &Entry)> = operations(routes).collect();
    operations.sort_by(|a, b| (a.0, a.1.method.as_str()).cmp(&(b.0, b.1.method.as_str())));
    for (path, entry) in operations {
        let mut operation = Operation::default();
        (entry.describe)(&mut operation, &mut schemas);
        let (mut id, tag) = operation_id(entry.handler);
        // One handler on two paths: the second keeps its name with the method and a number, in path order.
        let mut n = 2;
        while !ids.insert(id.clone()) {
            id = format!("{}_{n}", operation_id(entry.handler).0);
            n += 1;
        }
        let mut parameters = path_parameters(path, operation.path.as_ref());
        if let Some(query) = &operation.query {
            parameters.extend(query_parameters(query));
        }
        let mut described = Map::new();
        described.insert("operationId".into(), json!(id));
        described.insert("tags".into(), json!([tag]));
        if !parameters.is_empty() {
            described.insert("parameters".into(), Value::Array(parameters));
        }
        if let Some(body) = operation.body.take() {
            described.insert("requestBody".into(), body);
        }
        if operation.responses.is_empty() {
            operation.respond("2XX", "Answered.", None);
        }
        described.insert(
            "responses".into(),
            Value::Object(operation.responses.into_iter().collect()),
        );
        described.insert(
            "security".into(),
            operation.security.unwrap_or_else(|| json!([])),
        );
        described.extend(operation.extensions);
        let method = entry.method.as_str().to_ascii_lowercase();
        paths
            .entry(path)
            .or_default()
            .insert(method, Value::Object(described));
    }

    let reads = schemas.reads.take_definitions(true);
    let writes = schemas.writes.take_definitions(true);
    // The request side of each operation — its parameters and body — points at the read forms.
    let mut paths_value: Map<String, Value> = paths
        .into_iter()
        .map(|(p, ops)| (p.to_owned(), Value::Object(ops)))
        .collect();
    let mut request_parts: Vec<&mut Value> = Vec::new();
    for item in paths_value.values_mut() {
        if let Value::Object(ops) = item {
            for op in ops.values_mut() {
                if let Value::Object(op) = op {
                    for (key, value) in op.iter_mut() {
                        if key == "parameters" || key == "requestBody" {
                            request_parts.push(value);
                        }
                    }
                }
            }
        }
    }
    let components = merge_contracts(reads, writes, &mut request_parts);

    // A generated name OpenAPI refuses (a generic's `<…>`) is spelled with `_`, its references with it.
    let renamed: BTreeMap<String, String> = components
        .keys()
        .filter(|k| component_name(k) != **k)
        .map(|k| (k.clone(), component_name(k)))
        .collect();
    let mut document = json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Vectispire Control Plane REST API",
            "version": env!("CARGO_PKG_VERSION"),
            "license": { "name": "Apache-2.0", "identifier": "Apache-2.0" },
        },
        "servers": [{ "url": "/", "description": "This Vectispire instance" }],
        "paths": paths_value,
        "components": {
            "schemas": components
                .into_iter()
                .map(|(k, v)| (renamed.get(&k).cloned().unwrap_or(k), v))
                .collect::<BTreeMap<_, _>>(),
            "securitySchemes": {
                "session": {
                    "type": "http",
                    "scheme": "bearer",
                    "description": "A session token, from /api/v1/auth/login.",
                },
                "apiKey": {
                    "type": "http",
                    "scheme": "bearer",
                    "description": "An integration API key (zsk_…), acting for the account that issued it, \
                                    on the routes that accept one; the scope it needs is the operation's \
                                    x-vectispire-api-key-scope. Also read from X-API-Key.",
                },
                "agentKey": {
                    "type": "http",
                    "scheme": "bearer",
                    "description": "An enrolled agent's key, on the agent protocol's routes. Also read from X-API-Key.",
                },
                "scimToken": {
                    "type": "http",
                    "scheme": "bearer",
                    "description": "The SCIM provisioning token.",
                },
                "metricsToken": {
                    "type": "http",
                    "scheme": "bearer",
                    "description": "The metrics scrape token (VECTISPIRE_METRICS_SCRAPE_TOKEN), on /actuator/prometheus only.",
                },
            },
        },
    });
    rewrite_refs(&mut document, &renamed);
    document
}

/// `GET /v3/api-docs`: the contract, to any signed-in account. Java served it only when
/// `VECTISPIRE_API_DOCS_ENABLED` was set, and anonymously only under `VECTISPIRE_ANONYMOUS_API_DOCS`; here it is
/// always served, since it is the committed `contracts/openapi.json` this release publishes anyway, but never
/// anonymously — a catalogue of the instance's routes and its version is still reconnaissance for whoever
/// has no account on it. Generated once, on the first request.
pub(crate) async fn serve(
    _caller: crate::auth::Caller<crate::auth::AnyAccount>,
) -> axum::Json<&'static Value> {
    static DOCUMENT: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    axum::Json(DOCUMENT.get_or_init(crate::routes::contract))
}

/// The committed copy's bytes: two-space indentation, a final newline — what `scripts/openapi.sh` writes.
#[must_use]
pub fn rendered(document: &Value) -> String {
    let mut text = serde_json::to_string_pretty(document).unwrap_or_default();
    text.push('\n');
    text
}

// ---- the extractors

impl<T: JsonSchema> Extracts for axum::extract::Path<T> {
    fn describe(operation: &mut Operation, schemas: &mut Generators) {
        operation.path_parameters(schemas.inlined::<T>());
    }
}

impl<T: JsonSchema> Extracts for crate::extract::Params<T> {
    fn describe(operation: &mut Operation, schemas: &mut Generators) {
        operation.query(schemas.inlined::<T>());
    }
}

impl<T: JsonSchema> Extracts for crate::extract::ListParams<T> {
    fn describe(operation: &mut Operation, schemas: &mut Generators) {
        operation.query(schemas.inlined::<T>());
    }
}

impl<T: JsonSchema> Extracts for crate::extract::Body<T> {
    fn describe(operation: &mut Operation, schemas: &mut Generators) {
        operation.body("application/json", schemas.read::<T>(), true);
        operation.scope.names_something = true;
    }
}

impl<T: JsonSchema> Extracts for crate::extract::OptionalBody<T> {
    fn describe(operation: &mut Operation, schemas: &mut Generators) {
        operation.body("application/json", schemas.read::<T>(), false);
        operation.scope.names_something = true;
    }
}

/// Bytes the route reads itself (an import's report, a SARIF file): their media type is the route's to check.
impl<const LIMIT: usize> Extracts for crate::extract::RawBody<LIMIT> {
    fn describe(operation: &mut Operation, _: &mut Generators) {
        operation.body(
            "*/*",
            json!({ "contentMediaType": "application/octet-stream" }),
            true,
        );
        operation.extension("max-body-bytes", json!(LIMIT));
    }
}

/// The same bytes, written to a file as they arrive: the contract does not say where a body is held.
impl<const LIMIT: usize> Extracts for crate::extract::SpooledBody<LIMIT> {
    fn describe(operation: &mut Operation, schemas: &mut Generators) {
        <crate::extract::RawBody<LIMIT> as Extracts>::describe(operation, schemas);
    }
}

/// What reads nothing a client sends in the contract's terms: the state, the client's address, the headers
/// a route inspects itself, the raw query a route parses itself.
macro_rules! silent {
    ($($ty:ty),+ $(,)?) => {
        $(impl Extracts for $ty {
            fn describe(_: &mut Operation, _: &mut Generators) {}
        })+
    };
}

impl<S> Extracts for axum::extract::State<S> {
    fn describe(_: &mut Operation, _: &mut Generators) {}
}

impl Extracts for axum::extract::Request {
    fn describe(operation: &mut Operation, _: &mut Generators) {
        operation.scope.names_something = true;
    }
}

impl Extracts for axum::extract::RawQuery {
    fn describe(operation: &mut Operation, _: &mut Generators) {
        operation.scope.names_something = true;
    }
}

silent!(
    axum::http::HeaderMap,
    crate::auth::Client,
    // The load permit the shedding hands a waiting poll: the pipeline's, not the client's.
    Option<axum::Extension<crate::pipeline::Hold>>,
);

impl<R: crate::auth::Requirement, A: crate::auth::Admission> Extracts
    for crate::auth::Scoped<R, A>
{
    fn describe(operation: &mut Operation, schemas: &mut Generators) {
        <crate::auth::Caller<R, A> as Extracts>::describe(operation, schemas);
        operation.scope.resolved = true;
    }
}

impl<R: crate::auth::Requirement, A: crate::auth::Admission> Extracts
    for crate::auth::Caller<R, A>
{
    fn describe(operation: &mut Operation, _: &mut Generators) {
        // A key narrowed to one target keeps its owner's role: an administrator's restricted key once
        // triggered a scan of every repository through a route "for administrators".
        operation.scope.restrictable = A::SCOPE.is_some()
            || vectispire_domain::role::Role::ALL
                .iter()
                .any(|role| R::admits(*role) && !role.has_global_security_scope());
        operation.extension("requirement", json!(R::NAME));
        match A::SCOPE {
            None => operation.security(&["session"]),
            Some(scope) => {
                operation.security(&["session", "apiKey"]);
                operation.extension("api-key-scope", json!(scope.wire_name()));
            }
        }
    }
}

impl Extracts for crate::agent_auth::AgentCaller {
    fn describe(operation: &mut Operation, _: &mut Generators) {
        operation.security(&["agentKey"]);
        operation.extension("requirement", json!("Agent"));
    }
}

impl Extracts for crate::metrics::Scraper {
    fn describe(operation: &mut Operation, _: &mut Generators) {
        operation.security(&["metricsToken"]);
        operation.extension("requirement", json!("MetricsScraper"));
    }
}

impl Extracts for crate::scim_auth::ScimClient {
    fn describe(operation: &mut Operation, _: &mut Generators) {
        operation.security(&["scimToken"]);
        operation.extension("requirement", json!("ScimClient"));
    }
}

// ---- the answers

impl<T: JsonSchema> Responds for axum::Json<T> {
    fn describe(operation: &mut Operation, schemas: &mut Generators) {
        operation.respond(
            "200",
            "OK.",
            Some(("application/json", schemas.written::<T>())),
        );
    }
}

/// A status chosen at run time (`201` or `204`, an accepted request): a success without a body.
impl Responds for axum::http::StatusCode {
    fn describe(operation: &mut Operation, _: &mut Generators) {
        operation.respond("2XX", "Done, without a body.", None);
    }
}

impl<T: JsonSchema> Responds for (axum::http::StatusCode, axum::Json<T>) {
    fn describe(operation: &mut Operation, schemas: &mut Generators) {
        operation.respond(
            "2XX",
            "Done.",
            Some(("application/json", schemas.written::<T>())),
        );
    }
}

/// A `202 Accepted` JSON response, typed in the OpenAPI contract as `202` rather than `2XX`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Accepted<T>(pub T);

impl<T: serde::Serialize> axum::response::IntoResponse for Accepted<T> {
    fn into_response(self) -> axum::response::Response {
        (axum::http::StatusCode::ACCEPTED, axum::Json(self.0)).into_response()
    }
}

impl<T: JsonSchema> Responds for Accepted<T> {
    fn describe(operation: &mut Operation, schemas: &mut Generators) {
        operation.respond(
            "202",
            "Accepted.",
            Some(("application/json", schemas.written::<T>())),
        );
    }
}

/// A response that attaches a `Set-Cookie` header when present, keeping the inner type's OpenAPI
/// description while declaring the `Set-Cookie` response header on its `200` answer.
#[derive(Debug)]
pub(crate) struct WithCookie<T> {
    cookie: Option<axum::http::HeaderValue>,
    inner: T,
}

impl<T> WithCookie<T> {
    /// Attach `cookie` as a `Set-Cookie` response header.
    pub(crate) fn new(cookie: axum::http::HeaderValue, inner: T) -> Self {
        Self {
            cookie: Some(cookie),
            inner,
        }
    }

    /// Answer without adding a `Set-Cookie` header.
    pub(crate) fn none(inner: T) -> Self {
        Self {
            cookie: None,
            inner,
        }
    }
}

impl<T: axum::response::IntoResponse> axum::response::IntoResponse for WithCookie<T> {
    fn into_response(self) -> axum::response::Response {
        match self.cookie {
            Some(cookie) => {
                ([(axum::http::header::SET_COOKIE, cookie)], self.inner).into_response()
            }
            None => self.inner.into_response(),
        }
    }
}

impl<T: Responds> Responds for WithCookie<T> {
    fn describe(operation: &mut Operation, schemas: &mut Generators) {
        T::describe(operation, schemas);
        operation.response_header(
            "200",
            "Set-Cookie",
            "Session or hand-off cookie update.",
            json!({ "type": "string" }),
        );
    }
}

impl Responds for crate::metrics::Exposition {
    fn describe(operation: &mut Operation, _: &mut Generators) {
        operation.respond(
            "200",
            "The metrics, in Prometheus' text exposition format.",
            Some((crate::metrics::CONTENT_TYPE, json!({ "type": "string" }))),
        );
    }
}

impl Responds for () {
    fn describe(operation: &mut Operation, _: &mut Generators) {
        operation.respond("200", "Done, without a body.", None);
    }
}

/// A response the handler builds itself — a file, a document, a redirect: its shape is not in its type, and
/// the contract says so (`x-vectispire-untyped`) rather than guess. The ones left are listed by
/// `tests/openapi.rs`, so the count can only be lowered on purpose.
impl Responds for axum::response::Response {
    fn describe(operation: &mut Operation, _: &mut Generators) {
        operation.respond(
            "2XX",
            "A body the handler builds itself.",
            Some(("*/*", json!({}))),
        );
        operation.extension("untyped", json!(true));
    }
}

impl<T: Responds> Responds for crate::error::ApiResult<T> {
    fn describe(operation: &mut Operation, schemas: &mut Generators) {
        T::describe(operation, schemas);
        operation.refusals(schemas);
    }
}

impl Operation {
    /// The refusals every fallible route answers: an RFC 9457 problem carrying its code.
    pub(crate) fn refusals(&mut self, schemas: &mut Generators) {
        let problem = schemas.written::<vectispire_domain::problem::Problem>();
        self.respond(
            "default",
            "A refusal, as an RFC 9457 problem carrying its code.",
            Some(("application/problem+json", problem)),
        );
    }
}

/// Each operation `routes` serves with what its signature says of its caller's visibility:
/// (method, path, handler, scope).
#[must_use]
pub(crate) fn scopes(routes: &Routes) -> Vec<(Method, &'static str, &'static str, Scope)> {
    let mut schemas = Generators::default();
    operations(routes)
        .map(|(path, entry)| {
            let mut operation = Operation::default();
            (entry.describe)(&mut operation, &mut schemas);
            (entry.method.clone(), path, entry.handler, operation.scope)
        })
        .collect()
}

/// Everything a [`Routes`] serves, in declaration order: (path, entry).
fn operations(routes: &Routes) -> impl Iterator<Item = (&'static str, &Entry)> {
    routes
        .entries()
        .flat_map(|(path, entries)| entries.iter().map(move |e| (path, e)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_operation_is_named_by_its_module_and_handler() {
        assert_eq!(
            operation_id("vectispire_server::routes::scans::detail"),
            ("scans_detail".to_owned(), "scans".to_owned())
        );
    }

    #[test]
    fn path_parameters_are_named_by_the_template_and_typed_by_the_extractor() {
        let tuple = json!({ "prefixItems": [{ "type": "integer" }, { "type": "string" }] });
        let named = path_parameters("/a/{id}/b/{digest}", Some(&tuple));
        assert_eq!(named[0]["name"], "id");
        assert_eq!(named[0]["schema"], json!({ "type": "integer" }));
        assert_eq!(named[1]["name"], "digest");
        assert_eq!(named[1]["schema"], json!({ "type": "string" }));

        let single = path_parameters("/a/{id}", Some(&json!({ "type": "integer" })));
        assert_eq!(single[0]["schema"], json!({ "type": "integer" }));

        let by_name = json!({ "properties": { "hash": { "type": "string", "pattern": "x" } } });
        let named = path_parameters("/r/{hash}", Some(&by_name));
        assert_eq!(named[0]["schema"]["pattern"], "x");

        let untyped = path_parameters("/a/{id}", None);
        assert_eq!(untyped[0]["schema"], json!({ "type": "string" }));
        assert_eq!(untyped[0]["required"], true);
    }

    #[test]
    fn a_query_member_is_required_only_when_its_type_requires_it() {
        let schema = json!({
            "properties": { "page": { "type": "integer" }, "q": { "type": "string" } },
            "required": ["q"],
        });
        let parameters = query_parameters(&schema);
        assert_eq!(parameters.len(), 2);
        assert_eq!(parameters[0]["name"], "page");
        assert_eq!(parameters[0]["required"], false);
        assert_eq!(parameters[1]["name"], "q");
        assert_eq!(parameters[1]["required"], true);
        assert_eq!(parameters[1]["in"], "query");
    }

    #[test]
    fn a_type_read_otherwise_than_written_keeps_both_forms() {
        let reads: Map<String, Value> = serde_json::from_value(json!({
            "Same": { "type": "string" },
            // `Outer` met before `Inner`: it differs only once `Inner` has, on the second pass.
            "Outer": { "properties": { "inner": { "$ref": "#/components/schemas/Inner" } } },
            "Inner": { "properties": { "a": {} } },
        }))
        .unwrap();
        let writes: Map<String, Value> = serde_json::from_value(json!({
            "Same": { "type": "string" },
            "Inner": { "properties": { "a": {} }, "required": ["a"] },
            "Outer": { "properties": { "inner": { "$ref": "#/components/schemas/Inner" } } },
        }))
        .unwrap();
        let mut body = json!({ "$ref": "#/components/schemas/Outer" });
        let mut same = json!({ "$ref": "#/components/schemas/Same" });
        let all = merge_contracts(reads, writes, &mut [&mut body, &mut same]);
        // `Inner` differs, so `Outer`, which only points at it, differs too.
        assert_eq!(body["$ref"], "#/components/schemas/Outer.Input");
        assert_eq!(same["$ref"], "#/components/schemas/Same");
        assert_eq!(
            all["Outer.Input"]["properties"]["inner"]["$ref"],
            "#/components/schemas/Inner.Input"
        );
        assert_eq!(
            all["Outer"]["properties"]["inner"]["$ref"],
            "#/components/schemas/Inner"
        );
        assert_eq!(all["Inner"]["required"], json!(["a"]));
        assert!(all["Inner.Input"].get("required").is_none());
        assert!(!all.contains_key("Same.Input"));
    }

    #[test]
    fn a_component_name_outside_openapis_alphabet_is_spelled_with_underscores() {
        assert_eq!(component_name("Page<IssueView>"), "Page_IssueView_");
        assert_eq!(component_name("Outer.Input"), "Outer.Input");
    }
}
