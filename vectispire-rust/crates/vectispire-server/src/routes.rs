//! The router: every route, its requirement carried by its handler's `Caller<R>`.

mod assessment;
mod delivery;
mod findings;
mod platform;

pub(crate) use delivery::project_checklists;
pub(crate) use platform::{agent_activity, auth};
use {assessment::*, delivery::*, findings::*, platform::*};

use crate::error::ApiError;
use crate::state::AppState;
use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::MethodRouter;
use std::path::Path;
use tower_http::services::{ServeDir, ServeFile};

pub use crate::auth::ANONYMOUS;
/// The longest an agent's claim waits for work: every deadline must exceed it.
pub(crate) use agent::MAX_WAIT_SECONDS as AGENT_LONG_POLL_SECONDS;
/// The compliance summary over a scope, for the project export.
pub(crate) use compliance::estate as compliance_estate;

/// The ceiling on every request body a route does not set its own for (ASVS 13.1): counted as it
/// is read, whatever its declared length.
pub const DEFAULT_BODY_LIMIT: usize = 1024 * 1024;

/// The routes as they are declared, each path recorded as it is added: the anonymous-route test reads this
/// list from the router itself, so a handler added without its `Caller<R>` cannot be missed by a list written
/// beside it, and the API's contract (`crate::openapi`) is read from the same declarations, each method with
/// its handler. The only way into the router is [`Routes::route`] and [`Routes::merge`]; it needs no state,
/// so the contract is generated without a database.
#[derive(Debug)]
pub struct Routes {
    endpoints: Vec<(&'static str, Endpoint)>,
}

impl Routes {
    fn new() -> Self {
        Self {
            endpoints: Vec::new(),
        }
    }

    fn route(mut self, path: &'static str, endpoint: Endpoint) -> Self {
        self.endpoints.push((path, endpoint));
        self
    }

    fn merge(mut self, other: Self) -> Self {
        self.endpoints.extend(other.endpoints);
        self
    }

    /// Each path with the operations it documents.
    pub(crate) fn entries(&self) -> impl Iterator<Item = (&'static str, &[crate::openapi::Entry])> {
        self.endpoints
            .iter()
            .map(|(path, endpoint)| (*path, endpoint.operations.as_slice()))
    }

    /// The router, every sign-in door behind its per-address bucket.
    fn into_router(self, state: &AppState) -> Router<AppState> {
        self.endpoints
            .into_iter()
            .fold(Router::new(), |router, (path, endpoint)| {
                let method = if endpoint.bucketed {
                    // Java's `LoginRateLimitFilter`, on the doors that verify a secret: per address, before
                    // anything runs.
                    endpoint
                        .router
                        .route_layer(axum::middleware::from_fn_with_state(
                            state.clone(),
                            crate::sign_in_bucket::sign_in_bucket,
                        ))
                } else {
                    endpoint.router
                };
                router.route(path, method)
            })
    }
}

/// One path's methods: axum's `MethodRouter`, and for each method the handler that describes it in the
/// contract. Built by [`get`], [`post`], [`put`], [`patch`] and [`delete`], which take the handler itself — a
/// handler whose signature does not describe itself (`crate::openapi::Described`) does not compile.
pub struct Endpoint {
    router: MethodRouter<AppState>,
    operations: Vec<crate::openapi::Entry>,
    bucketed: bool,
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Endpoint")
            .field("operations", &self.operations)
            .field("bucketed", &self.bucketed)
            .finish_non_exhaustive()
    }
}

fn entry<H, D>(method: axum::http::Method) -> crate::openapi::Entry
where
    H: crate::openapi::Described<D>,
{
    crate::openapi::Entry {
        method,
        handler: std::any::type_name::<H>(),
        describe: <H as crate::openapi::Described<D>>::describe,
    }
}

macro_rules! endpoint_methods {
    ($($name:ident => $method:ident),+ $(,)?) => {
        $(
            /// The handler for this method, and its description.
            pub(crate) fn $name<H, T, D>(handler: H) -> Endpoint
            where
                H: axum::handler::Handler<T, AppState> + crate::openapi::Described<D>,
                T: 'static,
            {
                Endpoint {
                    router: axum::routing::$name(handler),
                    operations: vec![entry::<H, D>(axum::http::Method::$method)],
                    bucketed: false,
                }
            }
        )+

        impl Endpoint {
            $(
                /// Another method on the same path.
                #[must_use]
                pub(crate) fn $name<H, T, D>(mut self, handler: H) -> Self
                where
                    H: axum::handler::Handler<T, AppState> + crate::openapi::Described<D>,
                    T: 'static,
                {
                    self.router = self.router.$name(handler);
                    self.operations.push(entry::<H, D>(axum::http::Method::$method));
                    self
                }
            )+
        }
    };
}

endpoint_methods!(get => GET, post => POST, put => PUT, patch => PATCH, delete => DELETE);

impl Endpoint {
    /// A route the contract does not list: only the catch-all under `/api`, which answers every method of
    /// every path no other route serves with a 404 problem. `tests/openapi.rs` holds it to that one.
    fn unlisted(router: MethodRouter<AppState>) -> Self {
        Self {
            router,
            operations: Vec::new(),
            bucketed: false,
        }
    }

    /// Behind the per-address sign-in bucket ([`crate::sign_in_bucket`]): a door that verifies a secret.
    #[must_use]
    fn bucketed(mut self) -> Self {
        self.bucketed = true;
        self
    }

    /// A layer on every method of the path (a body ceiling of its own).
    #[must_use]
    pub(crate) fn layer<L>(mut self, layer: L) -> Self
    where
        L: tower::Layer<axum::routing::Route> + Clone + Send + Sync + 'static,
        L::Service: tower::Service<axum::extract::Request, Error = std::convert::Infallible>
            + Clone
            + Send
            + Sync
            + 'static,
        <L::Service as tower::Service<axum::extract::Request>>::Response:
            axum::response::IntoResponse + 'static,
        <L::Service as tower::Service<axum::extract::Request>>::Future: Send + 'static,
    {
        self.router = self.router.layer(layer);
        self
    }

    /// Another path's methods on this one, each layered as it was.
    #[must_use]
    pub(crate) fn merge(mut self, other: Self) -> Self {
        self.router = self.router.merge(other.router);
        self.operations.extend(other.operations);
        self.bucketed |= other.bucketed;
        self
    }
}

/// Every path the router serves, as `router` declares it — methods are the router's to say (a 405 is a method
/// it does not serve on that path).
#[must_use]
pub fn route_paths() -> Vec<&'static str> {
    api().endpoints.iter().map(|(path, _)| *path).collect()
}

/// The API's contract, as the routes declare it (`crate::openapi`).
#[must_use]
pub fn contract() -> serde_json::Value {
    crate::openapi::document(&api())
}

pub fn router(state: AppState, ui_dir: Option<&Path>) -> Router {
    let ceiling = state.clone();
    let resolver = state.clone();
    let api = api().into_router(&state).with_state(state);
    let app = match ui_dir {
        // The interface's routes are the client's: an unknown path under `/` is the page, which
        // routes it; an unknown path under `/api` is a 404 problem (`api`'s last route). A file's `.br` or `.gz`,
        // written beside it at build time (scripts/precompress-ui.sh), is served to a client that accepts it — the
        // module is a quarter of its size in brotli — and the raw file otherwise. Nothing is compressed per request,
        // and no API answer is: their bodies carry secrets beside attacker-chosen text (BREACH).
        Some(dir) => api.fallback_service(
            tower::ServiceBuilder::new()
                .layer(axum::middleware::from_fn(ui_cache_control))
                .service(
                    ServeDir::new(dir)
                        .precompressed_br()
                        .precompressed_gzip()
                        .fallback(
                            ServeFile::new(dir.join("index.html"))
                                .precompressed_br()
                                .precompressed_gzip(),
                        ),
                ),
        ),
        None => api.fallback(no_such_route),
    };
    let pipeline = resolver.access.pipeline.clone();
    // The order is `crate::pipeline`'s: the request id, the trace, the security headers and the panic catcher
    // outermost; then the client resolved once from the trusted proxies, before anything counts or records it
    // (Java's `ClientAddressFilter`, at the head of the chain), and the bearer ceiling on every route, the
    // interface's files included, as Java's chain filter sees every request; then the load bound, the
    // deadline, and the detachment of a change from its client.
    // A detached change stopped at its bound is recorded in the audit trail (`pipeline::Cut`).
    let witness: std::sync::Arc<dyn crate::pipeline::Witness> =
        std::sync::Arc::new(resolver.clone());
    crate::pipeline::layered(
        app.layer(DefaultBodyLimit::max(DEFAULT_BODY_LIMIT)),
        &pipeline,
        witness,
        |router| {
            router
                .layer(axum::middleware::from_fn_with_state(
                    ceiling,
                    crate::bearer_ceiling::bearer_ceiling,
                ))
                .layer(axum::middleware::from_fn_with_state(
                    resolver,
                    crate::client_address::resolve,
                ))
        },
    )
}

/// How long a browser keeps a file of the interface. dx names what it builds under `/assets/` by its content's
/// hash, so those never change under their name and are kept a year; everything else — `index.html`, which
/// names the current hashes, and the stylesheet, whose name has none — is revalidated on every load, so an
/// upgrade is seen at once rather than after a freshness the browser guessed from `Last-Modified`. The page
/// answered for an unknown path is the page, even under `/assets/`: kept a year, a mistyped asset would
/// stay the page after the asset exists.
#[must_use]
pub fn ui_cache_policy(path: &str, answered_the_page: bool) -> &'static str {
    if path.starts_with("/assets/") && !answered_the_page {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    }
}

async fn ui_cache_control(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let path = request.uri().path().to_owned();
    let mut response = next.run(request).await;
    // The same path answers brotli, gzip or the raw bytes by the request's `Accept-Encoding` (the build's
    // `.br`/`.gz`, scripts/precompress-ui.sh), and tower-http's `ServeDir` does not say so: a shared cache that
    // kept the brotli answer would hand it to a client that cannot read it.
    response.headers_mut().append(
        axum::http::header::VARY,
        axum::http::HeaderValue::from_static("accept-encoding"),
    );
    if response.status().is_success() {
        let page = response
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("text/html"));
        response.headers_mut().insert(
            axum::http::header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static(ui_cache_policy(&path, page)),
        );
    }
    response
}

/// Every route, unbound to a state.
#[allow(clippy::too_many_lines)]
fn api() -> Routes {
    Routes::new()
        .route("/api/v1/auth/login", post(auth::login).bucketed())
        .route("/api/v1/auth/methods", get(auth::methods))
        .route("/api/v1/auth/me", get(auth::me))
        .route("/api/v1/auth/me/view", put(auth::choose_view))
        .route("/api/v1/auth/me/language", put(auth::choose_language))
        // Which build this is, for the footer of every screen: any signed-in account, never the anonymous.
        .route("/api/v1/build", get(build::identity))
        // What it runs, with what, isolated how — for an auditor: any signed-in account, never the anonymous.
        .route("/api/v1/transparency", get(transparency::describe))
        .route("/api/v1/transparency/sbom/{part}", get(transparency::sbom))
        .route(
            "/api/v1/transparency/dossier.zip",
            get(transparency::export),
        )
        .route("/api/v1/auth/session", delete(auth::logout))
        // A person's own sessions (ASVS V7.5.2): listed, one ended, or every other one.
        .route(
            "/api/v1/me/sessions",
            get(sessions::list).delete(sessions::end_others),
        )
        .route("/api/v1/me/sessions/{id}", delete(sessions::end))
        // The simplified view's home and its "who to ask": about the caller alone, no account in the path.
        .route("/api/v1/me/checklist-lines", get(my_work::checklist_lines))
        .route("/api/v1/me/who-to-ask", get(my_work::who_to_ask))
        .route("/api/v1/adoption", get(adoption::adoption))
        .route(
            "/api/v1/auth/change-password",
            post(auth::change_password).bucketed(),
        )
        .route("/api/v1/auth/mfa/setup", post(mfa::setup))
        .route("/api/v1/auth/mfa/enable", post(mfa::enable))
        .route("/api/v1/auth/mfa/disable", post(mfa::disable).bucketed())
        // One's own factor replaced on proof of the current one: a code is checked here, so bucketed.
        .route("/api/v1/auth/mfa/replace", post(mfa::replace).bucketed())
        .route("/api/v1/auth/mfa/verify", post(mfa::verify).bucketed())
        .route(
            "/api/v1/auth/session/exchange",
            post(auth::exchange).bucketed(),
        )
        // Single sign-on's browser routes, on Spring Security's paths: every realm lists the callback. Bucketed
        // as the other doors: the start is anonymous and holds a request in memory, the callback trades a code.
        .route(
            "/oauth2/authorization/oidc",
            get(single_sign_on::start).bucketed(),
        )
        .route(
            "/login/oauth2/code/oidc",
            get(single_sign_on::callback).bucketed(),
        )
        .route("/api/v1/audit-log", get(audit::page))
        .route(
            "/api/v1/audit-log/operation-types",
            get(audit::operation_types),
        )
        .route("/api/v1/audit-log/verify", get(audit::verify))
        .route("/api/v1/audit-log/anchors", get(audit::anchors))
        .route("/api/v1/audit-log/dossier.zip", get(audit_dossier::export))
        .route(
            "/api/v1/repositories",
            get(repositories::list).post(target_admin::create_repository),
        )
        .route(
            "/api/v1/repositories/credentials",
            get(target_admin::credentials),
        )
        .route(
            "/api/v1/repositories/{id}",
            patch(target_admin::change_repository).delete(target_admin::delete_repository),
        )
        .route(
            "/api/v1/repositories/{id}/scan",
            post(repositories::trigger_scan),
        )
        .route(
            "/api/v1/repositories/duplicates",
            get(repositories::duplicates),
        )
        .route(
            "/api/v1/repositories/{id}/apis",
            get(api_inventory::overview).delete(api_inventory::clear),
        )
        .route(
            "/api/v1/repositories/{id}/apis/export/openapi",
            get(api_inventory::export_openapi),
        )
        .route(
            "/api/v1/containers",
            get(containers::list).post(target_admin::create_container),
        )
        .route(
            "/api/v1/containers/{id}",
            patch(target_admin::change_container).delete(target_admin::delete_container),
        )
        .route(
            "/api/v1/containers/{id}/scan",
            post(containers::trigger_scan),
        )
        .route("/api/v1/compliance/summary", get(compliance::summary))
        .route("/api/v1/compliance/export.pdf", get(compliance::export_pdf))
        .route(
            "/api/v1/compliance/frameworks/{framework}",
            get(compliance::framework),
        )
        .route("/api/v1/scan-coverage", get(scan_coverage::report))
        .route("/api/v1/scan-coverage.csv", get(scan_coverage::report_csv))
        .route("/api/v1/scan-coverage/forges", get(scan_coverage::forges))
        .route(
            "/api/v1/scan-coverage/forges.csv",
            get(scan_coverage::forges_csv),
        )
        .route(
            "/api/v1/targets/{kind}/{id}/scan-coverage",
            get(scan_coverage::target),
        )
        .route("/api/v1/compliance/scope", get(compliance::certified_scope))
        .route(
            "/api/v1/compliance/scope/repositories/{id}",
            put(compliance::scope_repository),
        )
        .route(
            "/api/v1/compliance/scope/containers/{id}",
            put(compliance::scope_container),
        )
        .route("/api/v1/owasp/coverage", get(owasp::coverage))
        .route(
            "/api/v1/owasp/coverage/export.csv",
            get(owasp::coverage_csv),
        )
        .route("/api/v1/owasp/coverage/weekly", get(owasp::weekly_coverage))
        .route(
            "/api/v1/owasp/coverage/{category}/declaration",
            put(owasp::declare),
        )
        .route(
            "/api/v1/repositories/{id}/owasp-review",
            get(owasp::latest_review).post(owasp::request_review),
        )
        .route(
            "/api/v1/repositories/{id}/owasp-review/export.pdf",
            get(owasp::review_pdf),
        )
        .route("/api/v1/compliance/soa", get(compliance::statements))
        .route(
            "/api/v1/compliance/soa/reviews/overdue",
            get(compliance::reviews_overdue),
        )
        .route(
            "/api/v1/compliance/soa/{framework}",
            get(compliance::statement),
        )
        .route(
            "/api/v1/compliance/soa/{framework}/{control}",
            put(compliance::declare),
        )
        .route("/api/v1/scans", get(scans::history))
        .route("/api/v1/scans/{id}", get(scans::detail))
        .route("/api/v1/scans/{id}/sbom", get(scans::sbom))
        .route(
            "/api/v1/repositories/{id}/sbom/latest",
            get(scans::latest_sbom),
        )
        .route(
            "/api/v1/containers/{id}/sbom/latest",
            get(scans::container_latest_sbom),
        )
        .route("/api/v1/scans/{id}/provenance", get(scans::provenance))
        .route("/api/v1/scans/{id}/evidence", get(scans::evidence))
        .route(
            "/api/v1/scans/{id}/evidence/{tool}",
            get(scans::tool_evidence),
        )
        .route("/api/v1/issues", get(issues::list))
        .route("/api/v1/issues/tools", get(issues::tools))
        .route("/api/v1/issues/{id}", get(issues::detail))
        .route("/api/v1/issues/{id}/triage", post(triage::decide))
        .route("/api/v1/issues/triage", post(triage::decide_many))
        .route(
            "/api/v1/triage-rules",
            get(triage_rules::list).post(triage_rules::propose),
        )
        .route("/api/v1/triage-rules/{id}", get(triage_rules::get_one))
        .route(
            "/api/v1/triage-rules/{id}/matches",
            get(triage_rules::matches),
        )
        .route(
            "/api/v1/triage-rules/{id}/approve",
            post(triage_rules::approve),
        )
        .route(
            "/api/v1/triage-rules/{id}/refuse",
            post(triage_rules::refuse),
        )
        .route(
            "/api/v1/triage-rules/{id}/retire",
            post(triage_rules::retire),
        )
        .route(
            "/api/v1/triage-rules/{id}/revoke",
            post(triage_rules::revoke),
        )
        .route(
            "/api/v1/issues/{id}/tickets",
            get(issue_tickets::list).post(issue_tickets::link),
        )
        .route("/api/v1/issues/{id}/ticket", put(issue_tickets::attach))
        .route(
            "/api/v1/repositories/{id}/sarif-imports",
            imports::bounded::<{ imports::SARIF_LIMIT }>(post(imports::import_sarif))
                .get(imports::sarif_history),
        )
        .route(
            "/api/v1/repositories/{id}/coverage-imports",
            imports::bounded::<{ imports::COVERAGE_LIMIT }>(post(imports::import_coverage))
                .get(imports::coverage_history),
        )
        .route(
            "/api/v1/repositories/{id}/test-report-imports",
            imports::bounded::<{ imports::TEST_REPORT_LIMIT }>(post(imports::import_test_report))
                .get(imports::test_report_history),
        )
        .route(
            "/api/v1/repositories/{id}/build-sbom-imports",
            imports::bounded::<{ imports::SBOM_LIMIT }>(post(imports::import_build_sbom))
                .get(imports::build_sbom_history),
        )
        .route("/api/v1/agent/hello", post(agent::hello))
        .route("/api/v1/agent/jobs", get(agent::claim_job))
        .route(
            "/api/v1/agent/jobs/{scan_id}/result",
            post(agent::submit_result).layer(DefaultBodyLimit::max(agent::AGENT_RESULT_LIMIT)),
        )
        .route(
            "/api/v1/agent/plugins/{id}/{digest}",
            get(agent_plugins::manifest),
        )
        .route("/api/v1/agent/rules/{hash}", get(agent::rule_set))
        .route(
            "/api/v1/agent/sealing-key",
            post(agent::announce_sealing_key),
        )
        .route("/api/v1/agent/executors", put(agent::report_executors))
        .route(
            "/api/v1/agent/jobs/{scan_id}/heartbeat",
            post(agent::heartbeat),
        )
        .route(
            "/api/v1/agent/jobs/{scan_id}/failure",
            post(agent::report_failure),
        )
        .route(
            "/api/v1/admin/agents",
            get(agents_admin::list).post(agents_admin::declare),
        )
        .route(
            "/api/v1/admin/agents/{id}",
            patch(agents_admin::change).delete(agents_admin::remove),
        )
        .route(
            "/api/v1/admin/agents/{id}/signing-key",
            put(agents_admin::pin_signing_key),
        )
        .route(
            "/api/v1/admin/agents/{id}/sealing-key",
            delete(agents_admin::reset_sealing_key),
        )
        .route("/api/v1/gate", post(gate::evaluate))
        .route("/api/v1/gate/policies", get(gate::policies))
        .route("/api/v1/gate/policies/global", put(gate::store_global))
        .route(
            "/api/v1/gate/policies/{kind}/{id}",
            put(gate::store_for_target).delete(gate::clear),
        )
        .route("/api/v1/gate/verdicts", get(verdicts::register))
        .route(
            "/api/v1/targets/{kind}/{id}/issues.sarif",
            get(exports::target_sarif),
        )
        .route(
            "/api/v1/targets/{kind}/{id}/issues.csv",
            get(exports::target_csv),
        )
        .route(
            "/api/v1/targets/{kind}/{id}/posture.pdf",
            get(exports::target_posture_pdf),
        )
        .route(
            "/api/v1/targets/{kind}/{id}/issues-complete.csv",
            get(issue_reports::csv),
        )
        .route(
            "/api/v1/targets/{kind}/{id}/issues-report.pdf",
            get(issue_reports::pdf),
        )
        .route(
            "/api/v1/targets/{kind}/{id}/issues.csaf.json",
            get(exports::target_csaf),
        )
        .route("/api/v1/targets/{kind}/{id}/vex", get(exports::target_vex))
        .route(
            "/api/v1/csaf/scans/{scan_id}/csaf.json",
            get(exports::scan_csaf),
        )
        .route("/api/v1/csaf/aggregate.json", get(exports::aggregate_csaf))
        .route(
            "/api/v1/vex/scans/{scan_id}/openvex.json",
            get(exports::scan_openvex),
        )
        .route(
            "/api/v1/vex/aggregate.json",
            get(exports::aggregate_openvex),
        )
        .route(
            "/api/v1/cyclonedx/scans/{scan_id}/cyclonedx-vex.json",
            get(exports::scan_cyclonedx),
        )
        .route(
            "/api/v1/cyclonedx/projects/{project_id}/cyclonedx-vex.json",
            get(exports::project_cyclonedx),
        )
        .route(
            "/api/v1/cyclonedx/aggregate.json",
            get(exports::aggregate_cyclonedx),
        )
        .route(
            "/api/v1/settings",
            get(settings::catalogue).put(settings::update),
        )
        .route(
            "/api/v1/settings/ticket-token",
            get(settings::ticket_token).put(settings::set_ticket_token),
        )
        .route(
            "/api/v1/settings/webhook-secret",
            get(settings::webhook_secret).put(settings::set_webhook_secret),
        )
        .route(
            "/api/v1/settings/ai-openai-key",
            get(settings::openai_key).put(settings::set_openai_key),
        )
        .route(
            "/api/v1/settings/ticket-webhook-secret",
            get(settings::ticket_webhook_secret).put(settings::set_ticket_webhook_secret),
        )
        .route("/api/v1/settings/ticket-ca", get(settings::ticket_ca))
        .route(
            "/api/v1/settings/ollama-test",
            post(settings::test_model_endpoint),
        )
        .route(
            "/api/v1/rule-sets",
            get(rule_sets::list).merge(imports::bounded::<
                { vectispire_domain::rule_set::BODY_LIMIT },
            >(post(rule_sets::upload))),
        )
        .route("/api/v1/rule-sets/coverage", get(rule_sets::coverage))
        .route(
            "/api/v1/rule-sets/catalogue",
            get(rule_sets::catalogue).post(rule_sets::import_catalogue),
        )
        .route("/api/v1/rule-sets/{id}/impact", get(rule_sets::impact))
        .route("/api/v1/rule-sets/{id}/activate", post(rule_sets::activate))
        .route(
            "/api/v1/rule-sets/deactivate/impact",
            get(rule_sets::deactivation_impact),
        )
        .route("/api/v1/rule-sets/deactivate", post(rule_sets::deactivate))
        .route(
            "/api/v1/plugins",
            get(plugins::list).post(plugins::register),
        )
        .route(
            "/api/v1/plugins/{id}",
            get(plugins::get).put(plugins::update),
        )
        .route("/api/v1/plugins/{id}/enabled", put(plugins::set_enabled))
        .route(
            "/api/v1/plugins/{id}/unsigned-waiver",
            put(plugins::waive_signature).delete(plugins::revoke_signature_waiver),
        )
        .route("/api/v1/plugins/{id}/projects", get(plugins::projects))
        .route(
            "/api/v1/report-plugins",
            get(report_plugins::list).post(report_plugins::register),
        )
        .route(
            "/api/v1/report-plugins/{id}",
            get(report_plugins::get).put(report_plugins::update),
        )
        .route(
            "/api/v1/report-plugins/{id}/enabled",
            put(report_plugins::set_enabled),
        )
        .route(
            "/api/v1/report-plugins/{id}/manifests/{digest}/approval",
            post(report_plugins::approve),
        )
        .route(
            "/api/v1/report-plugins/{id}/manifests/{digest}/withdrawal",
            post(report_plugins::withdraw),
        )
        // The exploration and threat screens (`routes::exploration`, `history`, `exceptions`, `threat_intel`,
        // `advisor`, `notification_center`, `agent_activity`).
        .route("/api/v1/inventory/summary", get(exploration::summary))
        .route("/api/v1/inventory/search", get(exploration::search))
        .route("/api/v1/inventory/versions", get(exploration::versions))
        .route("/api/v1/sbom/diff", get(exploration::diff))
        .route("/api/v1/sbom/diff/latest", get(exploration::diff_latest))
        .route(
            "/api/v1/attack-surface",
            get(exploration::attack_surface).delete(exploration::clear_attack_surface),
        )
        .route(
            "/api/v1/attack-paths/overview",
            get(exploration::attack_paths_overview),
        )
        .route(
            "/api/v1/attack-paths/repositories/{id}",
            get(exploration::attack_path),
        )
        .route("/api/v1/blast-radius/explore", get(exploration::explore))
        .route("/api/v1/blast-radius/top-impact", get(exploration::top))
        .route("/api/v1/history/repositories", get(history::repositories))
        .route("/api/v1/history/repositories/{id}", get(history::dossier))
        .route(
            "/api/v1/history/repositories/{id}/export.csv",
            get(history::csv),
        )
        .route(
            "/api/v1/history/repositories/{id}/export.pdf",
            get(history::pdf),
        )
        .route("/api/v1/epss/cve/{cve}", get(threat_intel::lookup))
        .route("/api/v1/epss/priorities", get(threat_intel::priorities))
        .route("/api/v1/epss/sync", post(threat_intel::sync_from_epss))
        .route("/api/v1/threat-intel/status", get(threat_intel::status))
        .route("/api/v1/threat-intel/sync", post(threat_intel::sync))
        .route("/api/v1/exceptions", get(exceptions::register))
        .route("/api/v1/exceptions/{id}/reviews", post(exceptions::review))
        .route("/api/v1/exceptions/pending", get(exceptions::pending))
        .route("/api/v1/exceptions/{id}/approve", post(exceptions::approve))
        .route("/api/v1/exceptions/{id}/refuse", post(exceptions::refuse))
        .route(
            "/api/v1/vex/ingest",
            imports::bounded::<{ vectispire_domain::vex_ingest::BODY_LIMIT }>(post(
                exceptions::ingest_vex,
            )),
        )
        .route(
            "/api/v1/notifications/channels",
            get(notification_center::channels),
        )
        .route(
            "/api/v1/notifications/test/{channel}",
            post(notification_center::test),
        )
        .route(
            "/api/v1/admin/agents/activity",
            get(agent_activity::activity),
        )
        .route(
            "/api/v1/admin/agents/built-in-worker",
            get(agent_activity::built_in_worker),
        )
        .route(
            "/api/v1/admin/agents/credentialed-backlog",
            get(agent_activity::credentialed_backlog),
        )
        .route(
            "/api/v1/admin/agents/non-routables",
            get(agent_activity::non_routables),
        )
        .route("/api/v1/ai-advisor/status", get(advisor::status))
        .route(
            "/api/v1/ai-advisor/explain/issue/{id}",
            post(advisor::explain_issue),
        )
        .route(
            "/api/v1/ai-advisor/explain/cve/{cve}",
            post(advisor::explain_cve),
        )
        .route("/api/v1/licenses/inventory", get(licenses::inventory))
        .route("/api/v1/licenses/summary", get(licenses::summary))
        .route("/api/v1/licenses/conflicts", get(licenses::conflicts))
        .route("/api/v1/licenses/matrix", get(licenses::matrix))
        .route(
            "/api/v1/licenses/policy",
            get(licenses::policy).put(licenses::update_policy),
        )
        .route(
            "/api/v1/projects/{id}/plugins",
            get(plugins::project_plugins),
        )
        .route(
            "/api/v1/projects/{id}/plugins/{plugin_id}",
            put(plugins::activate_for_project).delete(plugins::deactivate_for_project),
        )
        .route(
            "/api/v1/projects/{id}/report-plugins",
            get(report_plugins::project_plugins),
        )
        .route(
            "/api/v1/projects/{id}/report-plugins/{plugin_id}",
            put(report_plugins::activate_for_project)
                .delete(report_plugins::deactivate_for_project),
        )
        .route("/api/v1/siem/config", get(siem::config).put(siem::save))
        .route("/api/v1/integrations", get(integrations::list))
        .route(
            "/api/v1/forge-connections",
            get(forges::list).post(forges::create),
        )
        .route(
            "/api/v1/forge-connections/{id}",
            get(forges::get_one)
                .patch(forges::update)
                .delete(forges::remove),
        )
        .route(
            "/api/v1/forge-connections/{id}/token",
            put(forges::replace_token),
        )
        .route(
            "/api/v1/forge-connections/{id}/discoveries",
            get(forges::discoveries).post(forges::request_discovery),
        )
        .route(
            "/api/v1/forge-connections/{id}/discoveries/{discovery_id}",
            get(forges::discovery),
        )
        .route(
            "/api/v1/forge-connections/{id}/discoveries/{discovery_id}/repositories",
            get(forges::repositories),
        )
        .route(
            "/api/v1/forge-connections/{id}/discoveries/{discovery_id}/selection",
            get(forges::candidates).post(forges::select),
        )
        .route(
            "/api/v1/forge-connections/{id}/imports/preview",
            post(forges::preview),
        )
        .route(
            "/api/v1/forge-connections/{id}/imports",
            post(forges::import),
        )
        .route(
            "/api/v1/integrations/{key}/enabled",
            put(integrations::set_enabled),
        )
        .route("/api/v1/siem/test", post(siem::test))
        .route("/api/v1/users", get(accounts::list).post(accounts::create))
        .route(
            "/api/v1/users/{id}",
            patch(accounts::update).delete(accounts::remove),
        )
        .route(
            "/api/v1/users/{id}/password-change-requirement",
            delete(accounts::lift_password_requirement),
        )
        .route(
            "/api/v1/users/{id}/second-factor",
            delete(accounts::reset_second_factor),
        )
        .route(
            "/api/v1/users/{id}/targets",
            get(accounts::grants).put(accounts::replace_grants),
        )
        .route("/api/v1/account-requests", get(account_requests::list))
        .route(
            "/api/v1/account-requests/{id}/approve",
            post(account_requests::approve),
        )
        .route(
            "/api/v1/account-requests/{id}/reject",
            post(account_requests::reject),
        )
        .route("/api/v1/teams", get(teams::list).post(teams::create))
        .route("/api/v1/teams/{id}/webhook", put(teams::set_webhook))
        .route(
            "/api/v1/teams/{id}",
            patch(teams::change).delete(teams::remove),
        )
        .route(
            "/api/v1/teams/{id}/members",
            get(teams::members).put(teams::replace_members),
        )
        .route(
            "/api/v1/teams/{id}/targets",
            get(teams::grants).put(teams::replace_grants),
        )
        .route(
            "/api/v1/api-keys",
            get(api_keys::list).post(api_keys::issue),
        )
        .route(
            "/api/v1/api-keys/targets",
            get(api_keys::restriction_targets),
        )
        .route("/api/v1/api-keys/{id}", delete(api_keys::revoke))
        .route(
            "/api/v1/ssh-keys",
            get(credentials::list_ssh_keys).post(credentials::add_ssh_key),
        )
        .route("/api/v1/ssh-keys/{id}", delete(credentials::remove_ssh_key))
        .route(
            "/api/v1/git-tokens",
            get(credentials::list_git_tokens).post(credentials::add_git_token),
        )
        .route(
            "/api/v1/git-tokens/{id}",
            delete(credentials::remove_git_token),
        )
        .route("/api/v1/projects", get(projects::list))
        // Every route under a project names its variable `{id}`: the router refuses two names at one
        // place of the path.
        .route(
            "/api/v1/projects/{id}",
            get(projects::get_one)
                .patch(projects::update)
                .delete(projects::remove),
        )
        .route(
            "/api/v1/projects/{id}/components",
            get(projects::components),
        )
        .route(
            "/api/v1/solutions",
            get(solutions::tree).post(solutions::create),
        )
        .route(
            "/api/v1/solutions/{id}",
            patch(solutions::update).delete(solutions::remove),
        )
        .route(
            "/api/v1/solutions/{id}/projects",
            post(solutions::create_project),
        )
        .route(
            "/api/v1/projects/{id}/repositories/{repository_id}",
            put(projects::file_repository).delete(projects::unfile_repository),
        )
        .route(
            "/api/v1/projects/{id}/containers/{container_id}",
            put(projects::file_container).delete(projects::unfile_container),
        )
        .route(
            "/api/v1/sarif-sources",
            get(sarif_sources::list).post(sarif_sources::declare),
        )
        .route("/api/v1/sarif-sources/{id}", delete(sarif_sources::remove))
        .route(
            "/api/v1/sarif-sources/{id}/enabled",
            put(sarif_sources::set_enabled),
        )
        .route(
            "/api/v1/tickets/webhook/{provider}",
            imports::bounded::<{ vectispire_domain::tickets::BODY_LIMIT }>(post(tickets::webhook)),
        )
        .route("/api/v1/scorecards/badges/{file}", get(badges::published))
        .route(
            "/api/v1/scorecards/repositories/{id}/badge",
            get(badges::state_of)
                .post(badges::publish)
                .delete(badges::revoke),
        )
        .route(
            "/scim/v2/Users",
            get(scim::list_users).post(scim::create_user),
        )
        .route(
            "/scim/v2/Users/{id}",
            get(scim::get_user)
                .put(scim::replace_user)
                .patch(scim::patch_user)
                .delete(scim::delete_user),
        )
        .route(
            "/scim/v2/Groups",
            get(scim::list_groups).post(scim::create_group),
        )
        .route(
            "/scim/v2/Groups/{id}",
            get(scim::get_group)
                .put(scim::replace_group)
                .patch(scim::patch_group)
                .delete(scim::delete_group),
        )
        .route(
            "/api/v1/checklist-templates",
            get(checklist_templates::list),
        )
        .route(
            "/api/v1/checklist-templates/{slug}",
            get(checklist_templates::get_one),
        )
        .route(
            "/api/v1/checklist-templates/{slug}/versions",
            imports::bounded::<{ vectispire_domain::checklists::template::WORKBOOK_LIMIT }>(post(
                checklist_templates::import,
            )),
        )
        .route(
            "/api/v1/checklist-templates/{slug}/versions/{ordinal}",
            get(checklist_templates::version),
        )
        .route(
            "/api/v1/checklist-templates/{slug}/versions/{ordinal}/preview",
            get(checklist_templates::preview),
        )
        .route(
            "/api/v1/checklist-templates/{slug}/versions/{ordinal}/layout",
            put(checklist_templates::confirm_layout),
        )
        .route(
            "/api/v1/checklist-templates/{slug}/versions/{ordinal}/pairs",
            put(checklist_templates::pair_items),
        )
        .route(
            "/api/v1/checklist-templates/{slug}/versions/{ordinal}/evidence",
            put(checklist_templates::set_evidence),
        )
        .route(
            "/api/v1/checklist-templates/{slug}/versions/{ordinal}/rules",
            put(checklist_templates::bind_rules),
        )
        .route(
            "/api/v1/checklist-templates/{slug}/versions/{ordinal}/derive",
            post(checklist_templates::derive),
        )
        .route(
            "/api/v1/checklist-templates/{slug}/versions/{ordinal}/publish",
            post(checklist_templates::publish),
        )
        .route(
            "/api/v1/checklist-templates/{slug}/versions/{ordinal}/retire",
            post(checklist_templates::retire),
        )
        .route(
            "/api/v1/projects/{id}/checklists",
            get(project_checklists::list).post(project_checklists::open),
        )
        .route(
            "/api/v1/projects/{id}/checklists/contacts",
            get(project_checklists::contacts),
        )
        .route(
            "/api/v1/projects/{id}/checklists/contacts/candidates",
            get(project_checklists::contact_candidates),
        )
        .route(
            "/api/v1/projects/{id}/checklists/contacts/{profile}",
            put(project_checklists::link_contact).delete(project_checklists::unlink_contact),
        )
        .route("/api/v1/asvs", get(asvs::overview))
        .route("/api/v1/projects/{id}/asvs", get(asvs::project_view))
        .route("/api/v1/projects/{id}/asvs/level", put(asvs::set_level))
        .route(
            "/api/v1/projects/{id}/asvs/requirements/{req_id}",
            put(asvs::save_entry),
        )
        .route(
            "/api/v1/projects/{id}/asvs/export.csv",
            get(asvs::export_csv),
        )
        .route(
            "/api/v1/projects/{id}/asvs/export.json",
            get(asvs::export_json),
        )
        .route(
            "/api/v1/projects/{id}/checklists/context",
            get(project_checklists::context),
        )
        .route(
            "/api/v1/projects/{id}/checklists/offered",
            get(project_checklists::offered),
        )
        .route(
            "/api/v1/projects/{id}/checklists/progress",
            get(project_checklists::progress),
        )
        .route(
            "/api/v1/projects/{id}/checklists/excerpts",
            get(project_checklists::excerpts).put(project_checklists::set_excerpts),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/suggestions",
            get(project_checklists::suggestions_of),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/suggestion-requests",
            post(project_checklists::request_suggestions),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/suggestions/{suggestion_id}/dismissal",
            post(project_checklists::dismiss_suggestion),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/suggestion-requests/{request_id}/exchange",
            get(project_checklists::suggestion_exchange),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/bundle",
            get(project_checklists::bundle),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}",
            get(project_checklists::read),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/items/{item_id}/history",
            get(project_checklists::history),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/measurements",
            get(project_checklists::measurements),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/items/{item_id}/answers",
            post(project_checklists::answer),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/answers/as-measured",
            post(project_checklists::answer_as_measured),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/items/{item_id}/confirmation",
            post(project_checklists::confirm),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/items/{item_id}/evidence/links",
            post(project_checklists::attach_link),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/items/{item_id}/evidence/files",
            imports::bounded::<{ project_checklists::EVIDENCE_LIMIT }>(post(
                project_checklists::attach_file,
            )),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/evidence/{evidence_id}/file",
            get(project_checklists::download),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/evidence/{evidence_id}/withdrawal",
            post(project_checklists::withdraw),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/submission",
            post(project_checklists::submit),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/return",
            post(project_checklists::return_to_authors),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/sign-off",
            post(project_checklists::sign_off),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/reopen",
            post(project_checklists::reopen),
        )
        .route(
            "/api/v1/attestations/scans/{scan_id}",
            get(attestations::scan),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/document",
            get(project_documents::checklist_document),
        )
        .route(
            "/api/v1/projects/{id}/reports",
            get(project_reports::list).post(project_reports::request),
        )
        .route(
            "/api/v1/projects/{id}/reports/{run}",
            get(project_reports::read),
        )
        .route(
            "/api/v1/projects/{id}/reports/{run}/document",
            get(project_reports::document),
        )
        .route(
            "/api/v1/report-documents/{sha256}",
            get(project_reports::status),
        )
        .route(
            "/api/v1/projects/{id}/export",
            get(project_documents::export),
        )
        .route(
            "/api/v1/schemas/project-export/{major}",
            get(project_documents::schema),
        )
        .route("/api/v1/crypto/public-key.pub", get(crypto::public_key))
        .route("/api/v1/crypto/public-keys", get(crypto::public_keys))
        .route(
            "/api/v1/crypto/public-keys/{file}",
            get(crypto::public_key_by_id),
        )
        .route("/api/v1/crypto/verify", post(crypto::verify))
        .route(
            "/api/v1/crypto/cosign-cli-helper",
            get(crypto::cosign_cli_helper),
        )
        .merge(posture::routes())
        .route(crate::openapi::PATH, get(crate::openapi::serve))
        .route("/actuator/health", get(health::health))
        .route("/actuator/health/liveness", get(health::liveness))
        .route("/actuator/health/readiness", get(health::readiness))
        // The metrics token's own route ([`crate::metrics`]): no session, no key, refused like any route without one.
        .route(crate::metrics::PATH, get(crate::metrics::scrape))
        .route("/actuator/encryption", get(health::encryption))
        // An unmapped API path, in Vectispire's words: deny by default.
        .route(
            "/api/{*rest}",
            Endpoint::unlisted(axum::routing::any(no_such_route)),
        )
}

async fn no_such_route() -> ApiError {
    ApiError::no_such_route()
}

#[cfg(test)]
mod ui_cache_tests {
    use super::ui_cache_policy;

    #[test]
    fn only_a_hashed_asset_is_kept_and_the_page_never_is() {
        assert_eq!(
            ui_cache_policy("/assets/vectispire-ui-dxh1c62baa4ec32a9.js", false),
            "public, max-age=31536000, immutable"
        );
        assert_eq!(ui_cache_policy("/assets/missing.js", true), "no-cache");
        assert_eq!(ui_cache_policy("/", true), "no-cache");
        assert_eq!(ui_cache_policy("/issues/12", true), "no-cache");
        assert_eq!(ui_cache_policy("/vectispire.css", false), "no-cache");
    }
}

#[cfg(test)]
mod endpoint_tests {
    /// The sign-in bucket is laid on a whole path (`Endpoint::bucketed`): a door that shared its path with
    /// another method would put that method behind the bucket too. Every bucketed path is one method.
    #[test]
    fn a_bucketed_path_serves_one_method() {
        let routes = super::api();
        let bucketed: Vec<_> = routes
            .endpoints
            .iter()
            .filter(|(_, endpoint)| endpoint.bucketed)
            .collect();
        assert!(bucketed.len() >= 8, "{} doors bucketed", bucketed.len());
        for (path, endpoint) in bucketed {
            assert_eq!(endpoint.operations.len(), 1, "{path}");
        }
    }
}
