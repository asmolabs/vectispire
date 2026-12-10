//! What every request crosses before its route, and in what order: its id, its trace, its deadline, the
//! bound on how many run at once, the panic that must not reach the connection, and the detachment that
//! keeps a change from being cut between its commit and its audit entry.
//!
//! From the outside in ([`layered`]):
//!
//! 1. **The request id** (`x-request-id`): the client's when it is a plain token of at most 64 characters,
//!    a new UUID otherwise; echoed on the answer, the field `request_id` of the request's span, and the
//!    `correlationId` of a 500 problem ([`current_request_id`], read by [`ApiError::internal`]) — so the
//!    reference a user quotes is the one the log carries.
//! 2. **The trace**: one span a request — method, matched route (never the raw path of an unmatched one),
//!    request id, the caller once its credential is resolved (`crate::auth`), status and latency.
//! 3. The security headers (`crate::headers`), on every answer below — a panic's and a deadline's included.
//! 4. **A panic** is answered as a 500 problem with its correlation id; the cause goes to the log.
//! 5. The client address and the bearer ceiling (`crate::client_address`, `crate::bearer_ceiling`).
//! 6. **Load shedding**: at most [`PipelineSettings::max_in_flight`] requests at once; past it, 503 with
//!    `Retry-After` at once rather than a queue that grows until every request times out. The health probe
//!    is never shed: an overloaded instance is still alive.
//! 7. **The deadline**: [`PipelineSettings::deadline`], or [`PipelineSettings::long_deadline`] for the
//!    routes of [`LONG_ROUTES`] — documents rendered, uploads read. The agent's long poll waits 30 s at most
//!    and fits the standard one.
//! 8. **Detachment**: a request that may change something (any method but `GET`, `HEAD`, `OPTIONS`,
//!    `TRACE`) runs in a task of its own, which a client going away or the deadline expiring does not
//!    cancel. Its handler commits and then writes its audit entry, in two transactions: dropped between the
//!    two — a client disconnect was enough — the change stood with no entry and nothing in the log. One
//!    mechanism for every handler, rather than an edit in each of the hundred and seventy that audit.

use crate::error::ApiError;
use axum::Router;
use axum::extract::{MatchedPath, Request, State};
use axum::http::{HeaderName, Method, StatusCode};
use axum::middleware::{Next, from_fn, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer};
use tower_http::trace::TraceLayer;
use tracing::Instrument as _;
use vectispire_domain::problem::ProblemCode;

/// The header a request's id travels in, both ways.
pub const REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
/// The longest client-supplied id kept.
const REQUEST_ID_MAX: usize = 64;

/// The routes given [`PipelineSettings::long_deadline`]: the documents rendered on request, and the uploads
/// whose body may take a slow link a while. Each path is checked against the router by a test.
pub const LONG_ROUTES: &[(Method, &str)] = &[
    (Method::GET, "/api/v1/repositories/{id}/apis/export/openapi"),
    (Method::GET, "/api/v1/compliance/export.pdf"),
    (Method::GET, "/api/v1/compliance/evidence-bundle.zip"),
    (Method::GET, "/api/v1/owasp/coverage/export.csv"),
    (
        Method::GET,
        "/api/v1/repositories/{id}/owasp-review/export.pdf",
    ),
    (Method::GET, "/api/v1/scans/{id}/sbom"),
    (Method::GET, "/api/v1/targets/{kind}/{id}/issues.sarif"),
    (Method::GET, "/api/v1/targets/{kind}/{id}/issues.csv"),
    (Method::GET, "/api/v1/targets/{kind}/{id}/posture.pdf"),
    (Method::GET, "/api/v1/targets/{kind}/{id}/issues.csaf.json"),
    (Method::GET, "/api/v1/targets/{kind}/{id}/vex"),
    (Method::GET, "/api/v1/csaf/scans/{scan_id}/csaf.json"),
    (Method::GET, "/api/v1/csaf/aggregate.json"),
    (Method::GET, "/api/v1/vex/scans/{scan_id}/openvex.json"),
    (Method::GET, "/api/v1/vex/aggregate.json"),
    (
        Method::GET,
        "/api/v1/cyclonedx/scans/{scan_id}/cyclonedx-vex.json",
    ),
    (
        Method::GET,
        "/api/v1/cyclonedx/projects/{project_id}/cyclonedx-vex.json",
    ),
    (Method::GET, "/api/v1/cyclonedx/aggregate.json"),
    (Method::GET, "/api/v1/history/repositories/{id}/export.csv"),
    (Method::GET, "/api/v1/history/repositories/{id}/export.pdf"),
    (
        Method::GET,
        "/api/v1/projects/{id}/checklists/{revision}/document",
    ),
    (Method::GET, "/api/v1/projects/{id}/reports/{run}/document"),
    (Method::GET, "/api/v1/projects/{id}/export"),
    (Method::POST, "/api/v1/repositories/{id}/sarif-imports"),
    (Method::POST, "/api/v1/repositories/{id}/coverage-imports"),
    (
        Method::POST,
        "/api/v1/repositories/{id}/test-report-imports",
    ),
    (Method::POST, "/api/v1/repositories/{id}/build-sbom-imports"),
    (Method::POST, "/api/v1/agent/jobs/{scan_id}/result"),
    (Method::POST, "/api/v1/vex/ingest"),
    (
        Method::POST,
        "/api/v1/projects/{id}/checklists/{revision}/items/{item_id}/evidence/files",
    ),
    (Method::POST, "/api/v1/forge-connections/{id}/imports"),
    (Method::POST, "/api/v1/ai-advisor/explain/issue/{id}"),
    (Method::POST, "/api/v1/ai-advisor/explain/cve/{cve}"),
];

/// The pipeline's bounds, from the deployment (`crate::config`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PipelineSettings {
    /// `VECTISPIRE_REQUEST_TIMEOUT`: the most any request may take, its body read included.
    pub deadline: Duration,
    /// `VECTISPIRE_LONG_REQUEST_TIMEOUT`: the same for [`LONG_ROUTES`].
    pub long_deadline: Duration,
    /// `VECTISPIRE_MAX_CONCURRENT_REQUESTS`: requests served at once before the next is shed.
    pub max_in_flight: usize,
}

impl Default for PipelineSettings {
    fn default() -> Self {
        Self {
            deadline: Duration::from_secs(60),
            long_deadline: Duration::from_secs(600),
            max_in_flight: 1_024,
        }
    }
}

/// The settings and the permits of the requests in flight. Cheap to clone.
#[derive(Debug, Clone)]
pub struct Pipeline {
    settings: PipelineSettings,
    in_flight: Arc<Semaphore>,
}

impl Default for Pipeline {
    fn default() -> Self {
        Self::new(PipelineSettings::default())
    }
}

impl Pipeline {
    #[must_use]
    pub fn new(settings: PipelineSettings) -> Self {
        Self {
            settings,
            in_flight: Arc::new(Semaphore::new(settings.max_in_flight.max(1))),
        }
    }

    #[must_use]
    pub const fn settings(&self) -> PipelineSettings {
        self.settings
    }

    /// The deadline of a request to `route` (its matched path) by `method`.
    #[must_use]
    pub fn deadline_of(&self, method: &Method, route: Option<&str>) -> Duration {
        let long = route.is_some_and(|route| {
            LONG_ROUTES
                .iter()
                .any(|(m, path)| m == method && *path == route)
        });
        if long {
            self.settings.long_deadline
        } else {
            self.settings.deadline
        }
    }
}

/// The pipeline around `router`, `guards` — the client address, the bearer ceiling — placed between the
/// panic catcher and the load shedding, so their refusals cost no permit and their panics are caught.
pub fn layered(
    router: Router,
    pipeline: &Pipeline,
    guards: impl FnOnce(Router) -> Router,
) -> Router {
    let router = router
        .layer(from_fn(detach))
        .layer(from_fn_with_state(pipeline.clone(), deadline))
        .layer(from_fn_with_state(pipeline.clone(), shed));
    guards(router)
        .layer(CatchPanicLayer::custom(panic_response))
        .layer(from_fn(crate::headers::security_headers))
        .layer(from_fn(scope_request_id))
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(span_of)
                .on_request(())
                .on_response(on_response)
                .on_failure(()),
        )
        .layer(PropagateRequestIdLayer::new(REQUEST_ID))
        .layer(SetRequestIdLayer::new(REQUEST_ID, MakeRequestUuid))
        .layer(from_fn(sanitize_request_id))
}

tokio::task_local! {
    static CURRENT_REQUEST: String;
}

/// The id of the request this task serves, when it serves one.
#[must_use]
pub fn current_request_id() -> Option<String> {
    CURRENT_REQUEST.try_with(Clone::clone).ok()
}

/// A client's id is kept only when it is a plain token: anything else would be written into every log
/// line of the request, and is replaced.
fn acceptable(id: &str) -> bool {
    (1..=REQUEST_ID_MAX).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

async fn sanitize_request_id(mut request: Request, next: Next) -> Response {
    let refused = request
        .headers()
        .get(&REQUEST_ID)
        .is_some_and(|value| !value.to_str().is_ok_and(acceptable));
    if refused {
        request.headers_mut().remove(&REQUEST_ID);
    }
    next.run(request).await
}

fn request_id_of<B>(request: &axum::http::Request<B>) -> String {
    request
        .headers()
        .get(&REQUEST_ID)
        .and_then(|value| value.to_str().ok())
        .map_or_else(|| uuid::Uuid::new_v4().to_string(), str::to_owned)
}

async fn scope_request_id(request: Request, next: Next) -> Response {
    let id = request_id_of(&request);
    CURRENT_REQUEST.scope(id, next.run(request)).await
}

fn span_of<B>(request: &axum::http::Request<B>) -> tracing::Span {
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or("<unmatched>", MatchedPath::as_str);
    tracing::info_span!(
        "request",
        method = %request.method(),
        route,
        request_id = %request_id_of(request),
        caller = tracing::field::Empty,
        status = tracing::field::Empty,
        latency_ms = tracing::field::Empty,
    )
}

fn on_response<B>(response: &axum::http::Response<B>, latency: Duration, span: &tracing::Span) {
    let status = response.status().as_u16();
    span.record("status", status);
    span.record(
        "latency_ms",
        u64::try_from(latency.as_millis()).unwrap_or(u64::MAX),
    );
    if response.status().is_server_error() {
        tracing::warn!("answered");
    } else {
        tracing::info!("answered");
    }
}

/// Records who is calling on the request's span, once the credential is resolved.
pub fn record_caller(caller: &dyn std::fmt::Display) {
    tracing::Span::current().record("caller", tracing::field::display(caller));
}

/// A panic, answered as any unexpected failure: a 500 problem quoting the request's id.
fn panic_response(payload: Box<dyn std::any::Any + Send + 'static>) -> Response {
    let message = payload
        .downcast_ref::<&str>()
        .map(|text| (*text).to_owned())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "a panic without a message".to_owned());
    ApiError::internal(&format_args!("the handler panicked: {message}")).into_response()
}

async fn shed(State(pipeline): State<Pipeline>, request: Request, next: Next) -> Response {
    if request.uri().path() == "/actuator/health" {
        return next.run(request).await;
    }
    let Ok(_permit) = Arc::clone(&pipeline.in_flight).try_acquire_owned() else {
        tracing::warn!(
            limit = pipeline.settings.max_in_flight,
            "a request was shed: the instance is at its limit"
        );
        return ApiError {
            retry_after_seconds: Some(1),
            ..ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                ProblemCode::Unavailable,
                "The service is at capacity. Try again in a moment.",
            )
        }
        .into_response();
    };
    next.run(request).await
}

async fn deadline(State(pipeline): State<Pipeline>, request: Request, next: Next) -> Response {
    let limit = pipeline.deadline_of(
        request.method(),
        request
            .extensions()
            .get::<MatchedPath>()
            .map(MatchedPath::as_str),
    );
    let changes = !request.method().is_safe();
    if let Ok(response) = tokio::time::timeout(limit, next.run(request)).await {
        return response;
    }
    let spoken = spoken(limit);
    tracing::warn!(deadline = %spoken, "a request ran past its deadline");
    let detail = if changes {
        // Detached: the change goes on to its end, audit entry included. Said, so that it is read again
        // before being asked twice.
        format!(
            "The request took longer than {spoken} and its answer was abandoned; the change it asked for may still complete. Check before repeating it."
        )
    } else {
        format!("The request took longer than {spoken} and was stopped.")
    };
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        ProblemCode::Unavailable,
        detail,
    )
    .into_response()
}

/// `60 seconds`, `1 second`, `250 milliseconds`.
fn spoken(limit: Duration) -> String {
    match (limit.as_secs(), limit.subsec_millis()) {
        (1, 0) => "1 second".to_owned(),
        (seconds, 0) => format!("{seconds} seconds"),
        _ => format!("{} milliseconds", limit.as_millis()),
    }
}

/// Runs a request that may change something in a task of its own; see the module's eighth point. A panic in
/// it is resumed here, so the catcher above answers it as any other.
async fn detach(request: Request, next: Next) -> Response {
    if request.method().is_safe() {
        return next.run(request).await;
    }
    let handled = next.run(request).instrument(tracing::Span::current());
    let task = match current_request_id() {
        Some(id) => tokio::spawn(CURRENT_REQUEST.scope(id, handled)),
        None => tokio::spawn(handled),
    };
    match task.await {
        Ok(response) => response,
        Err(failure) if failure.is_panic() => std::panic::resume_unwind(failure.into_panic()),
        Err(failure) => ApiError::internal(&failure).into_response(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

    use super::*;
    use axum::body::Body;
    use axum::routing::{get, post};
    use http_body_util::BodyExt as _;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tower::ServiceExt as _;

    fn quick() -> Pipeline {
        Pipeline::new(PipelineSettings {
            deadline: Duration::from_millis(100),
            long_deadline: Duration::from_secs(5),
            max_in_flight: 1,
        })
    }

    async fn panics() -> &'static str {
        panic!("a defect")
    }

    fn app(pipeline: &Pipeline, done: Arc<AtomicBool>) -> Router {
        let routes = Router::new()
            .route("/api/v1/fine", get(|| async { "fine" }))
            .route(
                "/api/v1/broken",
                get(|| async { ApiError::internal(&"a storage failure") }),
            )
            .route("/api/v1/panics", get(panics))
            .route(
                "/api/v1/slow",
                get(|| async {
                    tokio::time::sleep(Duration::from_millis(400)).await;
                    "late"
                }),
            )
            // The long class, by its matched path.
            .route(
                "/api/v1/compliance/export.pdf",
                get(|| async {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    "rendered"
                }),
            )
            .route(
                "/api/v1/change",
                post(move || {
                    let done = Arc::clone(&done);
                    async move {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        done.store(true, Ordering::SeqCst);
                        "changed"
                    }
                }),
            );
        layered(routes, pipeline, |router| router)
    }

    async fn call(router: &Router, method: Method, path: &str, id: Option<&str>) -> Response {
        let mut request = axum::http::Request::builder().method(method).uri(path);
        if let Some(id) = id {
            request = request.header(&REQUEST_ID, id);
        }
        router
            .clone()
            .oneshot(request.body(Body::empty()).expect("request"))
            .await
            .expect("answer")
    }

    async fn problem(response: Response) -> serde_json::Value {
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        serde_json::from_slice(&bytes).expect("a problem")
    }

    fn header(response: &Response, name: &str) -> Option<String> {
        response
            .headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    }

    #[tokio::test]
    async fn the_request_id_is_echoed_and_kept_only_when_plain() {
        let router = app(&Pipeline::default(), Arc::default());
        let kept = call(&router, Method::GET, "/api/v1/fine", Some("ci-run.42_a")).await;
        assert_eq!(
            header(&kept, "x-request-id").as_deref(),
            Some("ci-run.42_a")
        );
        let made = call(&router, Method::GET, "/api/v1/fine", None).await;
        let id = header(&made, "x-request-id").expect("an id is made");
        assert!(uuid::Uuid::parse_str(&id).is_ok(), "{id}");
        let replaced = call(&router, Method::GET, "/api/v1/fine", Some("a b\"c")).await;
        let id = header(&replaced, "x-request-id").expect("an id");
        assert!(uuid::Uuid::parse_str(&id).is_ok(), "{id}");
        let long = "x".repeat(65);
        let replaced = call(&router, Method::GET, "/api/v1/fine", Some(&long)).await;
        assert_ne!(header(&replaced, "x-request-id"), Some(long));
    }

    #[tokio::test]
    async fn a_failure_quotes_the_request_id_as_its_correlation_id() {
        let router = app(&Pipeline::default(), Arc::default());
        let answer = call(&router, Method::GET, "/api/v1/broken", Some("req-500")).await;
        assert_eq!(answer.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(header(&answer, "x-request-id").as_deref(), Some("req-500"));
        let body = problem(answer).await;
        assert_eq!(body["correlationId"], "req-500");
        assert_eq!(
            body["detail"],
            "An unexpected error occurred. Reference: req-500."
        );
    }

    #[tokio::test]
    async fn a_panic_is_a_500_problem_with_its_headers() {
        let router = app(&Pipeline::default(), Arc::default());
        let answer = call(&router, Method::GET, "/api/v1/panics", Some("req-panic")).await;
        assert_eq!(answer.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            header(&answer, "content-type").as_deref(),
            Some("application/problem+json")
        );
        assert_eq!(
            header(&answer, "x-request-id").as_deref(),
            Some("req-panic")
        );
        assert!(header(&answer, "content-security-policy").is_some());
        let body = problem(answer).await;
        assert_eq!(body["code"], "unexpected-failure");
        assert_eq!(body["correlationId"], "req-panic");
    }

    #[tokio::test]
    async fn a_request_past_its_deadline_is_stopped_and_a_document_has_longer() {
        let router = app(&quick(), Arc::default());
        let answer = call(&router, Method::GET, "/api/v1/slow", None).await;
        assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = problem(answer).await;
        assert_eq!(body["code"], "unavailable");
        assert_eq!(
            body["detail"],
            "The request took longer than 100 milliseconds and was stopped."
        );
        let rendered = call(&router, Method::GET, "/api/v1/compliance/export.pdf", None).await;
        assert_eq!(rendered.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn past_the_limit_a_request_is_shed_at_once() {
        let pipeline = quick();
        let router = app(&pipeline, Arc::default());
        let held = tokio::spawn({
            let router = router.clone();
            async move { call(&router, Method::GET, "/api/v1/compliance/export.pdf", None).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let shed = call(&router, Method::GET, "/api/v1/fine", None).await;
        assert_eq!(shed.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(header(&shed, "retry-after").as_deref(), Some("1"));
        assert_eq!(problem(shed).await["code"], "unavailable");
        assert_eq!(held.await.expect("held").status(), StatusCode::OK);
        // The permit came back.
        assert_eq!(
            call(&router, Method::GET, "/api/v1/fine", None)
                .await
                .status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn a_method_the_route_does_not_serve_is_still_405() {
        let router = app(&Pipeline::default(), Arc::default());
        let answer = call(&router, Method::DELETE, "/api/v1/fine", None).await;
        assert_eq!(answer.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert!(header(&answer, "allow").is_some_and(|allow| allow.contains("GET")));
        assert!(header(&answer, "x-request-id").is_some());
    }

    #[tokio::test]
    async fn a_change_whose_client_went_away_is_carried_out() {
        let done = Arc::new(AtomicBool::new(false));
        let router = app(&Pipeline::default(), Arc::clone(&done));
        let request = axum::http::Request::builder()
            .method(Method::POST)
            .uri("/api/v1/change")
            .body(Body::empty())
            .expect("request");
        // Polled once — the handler is under way — then dropped, as a disconnect drops it.
        let mut answer = Box::pin(router.oneshot(request));
        tokio::select! {
            biased;
            _ = &mut answer => panic!("the handler cannot have finished yet"),
            () = std::future::ready(()) => {}
        }
        drop(answer);
        for _ in 0..100 {
            if done.load(Ordering::SeqCst) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the change was cancelled with its client");
    }

    #[test]
    fn the_long_class_is_by_method_and_matched_path() {
        let pipeline = Pipeline::default();
        assert_eq!(
            pipeline.deadline_of(&Method::GET, Some("/api/v1/compliance/export.pdf")),
            Duration::from_secs(600)
        );
        assert_eq!(
            pipeline.deadline_of(&Method::POST, Some("/api/v1/compliance/export.pdf")),
            Duration::from_secs(60)
        );
        assert_eq!(
            pipeline.deadline_of(&Method::GET, None),
            Duration::from_secs(60)
        );
    }
}
