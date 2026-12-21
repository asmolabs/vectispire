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

/// What each route's signature says of its caller's visibility, as the router declares it
/// ([`crate::openapi::Scope`]): (method, path, handler, scope).
#[must_use]
pub fn visibility() -> Vec<(
    axum::http::Method,
    &'static str,
    &'static str,
    crate::openapi::Scope,
)> {
    crate::openapi::scopes(&api())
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

/// Every route, unbound to a state: each area's (`routes::{platform, findings, assessment, delivery}::routes`,
/// one function per module), then the routes that belong to no module.
fn api() -> Routes {
    Routes::new()
        .merge(platform::routes())
        .merge(findings::routes())
        .merge(assessment::routes())
        .merge(delivery::routes())
        .route(crate::openapi::PATH, get(crate::openapi::serve))
        // The metrics token's own route ([`crate::metrics`]): no session, no key, refused like any route without one.
        .route(crate::metrics::PATH, get(crate::metrics::scrape))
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
