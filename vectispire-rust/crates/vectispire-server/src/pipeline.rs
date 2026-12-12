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
//! 4. **The count** (`crate::metrics`): the request by method, route template and status, and its latency —
//!    around everything below that may answer in the route's stead. Then **a panic**, answered as a 500 problem
//!    with its correlation id; the cause goes to the log.
//! 5. The client address and the bearer ceiling (`crate::client_address`, `crate::bearer_ceiling`).
//! 6. **Load shedding**: at most [`PipelineSettings::max_in_flight`] requests at once; past it, 503 with
//!    `Retry-After` at once rather than a queue that grows until every request times out. The health probe
//!    and the metrics (`crate::metrics`) are never shed: an overloaded instance is still alive, and its numbers
//!    are wanted most then. **The permit is the work's, not the answer's**: a
//!    detached change takes it into its task (8.), so a client that posts and disconnects, again and again,
//!    is shed like any other once its abandoned changes fill the bound — before, the permit came back with
//!    the dropped answer and the changes piled up behind it, unbounded.
//! 7. **The deadline**: [`PipelineSettings::deadline`], or [`PipelineSettings::long_deadline`] for the
//!    routes of [`LONG_ROUTES`] — documents rendered, uploads read. The agent's long poll waits 30 s at most
//!    and fits the standard one. **The body is read against it too** ([`ReadBy`]): past it, the next read
//!    fails, whoever reads — a detached handler included, which the deadline's answer does not stop.
//! 8. **Detachment**: a request that may change something (any method but `GET`, `HEAD`, `OPTIONS`,
//!    `TRACE`) runs in a task of its own, which a client going away or the deadline expiring does not
//!    cancel. Its handler commits and then writes its audit entry, in two transactions: dropped between the
//!    two — a client disconnect was enough — the change stood with no entry and nothing in the log. One
//!    mechanism for every handler, rather than an edit in each of the hundred and seventy that audit. The
//!    task holds its load permit, runs under the process's [`TaskTracker`] — the shutdown waits for it,
//!    bounded — and is **itself bounded**, at [`DETACHED_FACTOR`] times its route's deadline (see
//!    [`Cut`] for why stopping it there is acceptable, and what keeps the audit trail honest when it is).

use crate::error::ApiError;
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{MatchedPath, Request, State};
use axum::http::{HeaderName, Method, StatusCode};
use axum::middleware::{Next, from_fn, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::task::TaskTracker;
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
    (
        Method::GET,
        "/api/v1/targets/{kind}/{id}/issues-complete.csv",
    ),
    (Method::GET, "/api/v1/targets/{kind}/{id}/issues-report.pdf"),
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
    // Up to 64 MiB and 8,000 files, each scanned by the antivirus: an upload as the imports are.
    (Method::POST, "/api/v1/rule-sets"),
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

/// A detached change is stopped at this many times its route's deadline ([`Cut`]). Twice: past the first, its
/// client has had its 503; past the second, nothing it waits on — a statement (`VECTISPIRE_DB_STATEMENT_TIMEOUT`,
/// at most the deadline by default), an outbound call, a body read against the deadline — explains it but a
/// defect, and the permit it holds is one fewer for every other caller.
pub const DETACHED_FACTOR: u32 = 2;

/// The settings, the permits of the requests in flight and the tracker of the detached tasks. Cheap to clone.
#[derive(Debug, Clone)]
pub struct Pipeline {
    settings: PipelineSettings,
    in_flight: Arc<Semaphore>,
    tasks: TaskTracker,
    /// The requests answered, for the metrics endpoint ([`crate::metrics`]).
    requests: Arc<crate::metrics::Requests>,
}

impl Default for Pipeline {
    fn default() -> Self {
        Self::new(PipelineSettings::default())
    }
}

impl Pipeline {
    /// A pipeline with a tracker of its own — a test's.
    #[must_use]
    pub fn new(settings: PipelineSettings) -> Self {
        Self::tracked(settings, TaskTracker::new())
    }

    /// A pipeline whose detached tasks run under `tasks`, the process's: what its shutdown waits for.
    #[must_use]
    pub fn tracked(settings: PipelineSettings, tasks: TaskTracker) -> Self {
        Self {
            settings,
            in_flight: Arc::new(Semaphore::new(settings.max_in_flight.max(1))),
            tasks,
            requests: Arc::default(),
        }
    }

    /// The tracker of the detached tasks.
    #[must_use]
    pub const fn tasks(&self) -> &TaskTracker {
        &self.tasks
    }

    /// The bound of a detached change to `route` by `method`: [`DETACHED_FACTOR`] times its deadline.
    #[must_use]
    pub fn detached_bound(&self, method: &Method, route: Option<&str>) -> Duration {
        self.deadline_of(method, route)
            .saturating_mul(DETACHED_FACTOR)
    }

    /// The requests answered since start, by route template and status.
    #[must_use]
    pub fn requests(&self) -> &crate::metrics::Requests {
        &self.requests
    }

    /// The requests holding a load permit now — detached changes still running included.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.settings
            .max_in_flight
            .max(1)
            .saturating_sub(self.in_flight.available_permits())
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
/// `witness` records a detached change stopped at its bound ([`Cut`]).
pub fn layered(
    router: Router,
    pipeline: &Pipeline,
    witness: Arc<dyn Witness>,
    guards: impl FnOnce(Router) -> Router,
) -> Router {
    let router = router
        .layer(from_fn_with_state(
            Detacher {
                pipeline: pipeline.clone(),
                witness,
            },
            detach,
        ))
        .layer(from_fn_with_state(pipeline.clone(), deadline))
        .layer(from_fn_with_state(pipeline.clone(), shed));
    guards(router)
        .layer(CatchPanicLayer::custom(panic_response))
        // Outside the panic catcher, the load bound and the deadline: a request answered by any of them is counted
        // with the status it was answered.
        .layer(from_fn_with_state(
            Arc::clone(&pipeline.requests),
            crate::metrics::count,
        ))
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
    /// Who a detached change is made by, once its credential is resolved ([`record_caller`]): what the record of
    /// a cut names.
    static CURRENT_CALLER: Arc<OnceLock<String>>;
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

/// Records who is calling on the request's span, once the credential is resolved — and, in a detached change,
/// for the record of its cut.
pub fn record_caller(caller: &dyn std::fmt::Display) {
    tracing::Span::current().record("caller", tracing::field::display(caller));
    let _ = CURRENT_CALLER.try_with(|slot| slot.set(caller.to_string()));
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

/// A request's load permit, shared between the answer and — for a detached change — the task that carries it
/// out: it returns to the bound when the last of the two ends.
#[derive(Debug, Clone)]
struct InFlight(#[allow(dead_code)] Arc<OwnedSemaphorePermit>);

async fn shed(State(pipeline): State<Pipeline>, mut request: Request, next: Next) -> Response {
    // The probes and the metrics are never shed: an instance at its limit is busy, not down — a shed probe would
    // have it killed — and its numbers are wanted most when it is at its limit.
    if matches!(
        request.uri().path(),
        "/actuator/health"
            | "/actuator/health/liveness"
            | "/actuator/health/readiness"
            | crate::metrics::PATH
    ) {
        return next.run(request).await;
    }
    let Ok(permit) = Arc::clone(&pipeline.in_flight).try_acquire_owned() else {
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
    // The answer holds one share for as long as it is awaited; `detach` takes the request's own share into the
    // task of a change, which keeps the permit after the answer is dropped.
    let held = InFlight(Arc::new(permit));
    request.extensions_mut().insert(held.clone());
    let response = next.run(request).await;
    drop(held);
    response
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
    let request = request.map(|body| Body::new(ReadBy::new(body, limit)));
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

/// The body of a request, failing its next read once `limit` from the start of the request has passed — not an
/// idle timeout (tower-http's `TimeoutBody` restarts its clock at every frame, so a byte a minute keeps it
/// open for ever): a whole body owed by a moment.
#[derive(Debug)]
pub struct ReadBy {
    body: Body,
    by: Pin<Box<tokio::time::Sleep>>,
    limit: Duration,
}

impl ReadBy {
    #[must_use]
    pub fn new(body: Body, limit: Duration) -> Self {
        Self {
            body,
            by: Box::pin(tokio::time::sleep(limit)),
            limit,
        }
    }
}

/// Why a body read stopped: the request's deadline passed before the body was whole.
#[derive(Debug, thiserror::Error)]
#[error("the request body was not received within {}", spoken(*.0))]
pub struct BodyTooSlow(Duration);

impl http_body::Body for ReadBy {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, axum::Error>>> {
        if self.by.as_mut().poll(cx).is_ready() {
            let limit = self.limit;
            return Poll::Ready(Some(Err(axum::Error::new(BodyTooSlow(limit)))));
        }
        Pin::new(&mut self.body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.body.size_hint()
    }
}

/// A detached change stopped at its bound ([`Pipeline::detached_bound`]).
///
/// **Stopping it is acceptable, and is what makes the bound a bound.** Its future is dropped at the await it is
/// in: a transaction open there rolls back; an audit append already begun finishes, in a task of its own
/// (`vectispire_storage::audit`); what is left is a change committed whose entry was not yet begun — the very
/// window detachment closes for a client's disconnect. Waiting instead would let a hung handler hold its
/// permit and its connection for the life of the process, which is the bound's reason. So the window is
/// **written down rather than left silent**: the cut itself is recorded — an error in the log, and an audit
/// entry `REQUEST_CUT` naming the route, the request id and the caller — so the trail says "a change may have
/// been applied here without its own entry" where it would otherwise say nothing. Reaching the bound is a
/// defect (every wait below it is bounded shorter), never a load.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cut {
    pub method: Method,
    /// The matched route, never the raw path.
    pub route: Option<String>,
    pub request_id: Option<String>,
    /// `account:<id>`, `agent:<id>`, when the credential was resolved before the cut.
    pub caller: Option<String>,
    pub bound: Duration,
}

impl Cut {
    /// The audit entry's sentence.
    #[must_use]
    pub fn described(&self) -> String {
        format!(
            "A {} {} request (id {}) by {} ran past its bound of {} and was stopped: the change it asked for may be partly applied, and its own audit entry may be missing.",
            self.method,
            self.route.as_deref().unwrap_or("<unmatched>"),
            self.request_id.as_deref().unwrap_or("unknown"),
            self.caller.as_deref().unwrap_or("an unidentified caller"),
            spoken(self.bound)
        )
    }
}

/// Who records a [`Cut`]: the state's audit trail in the process (`impl Witness for AppState`), a test's
/// recorder in a test.
pub trait Witness: Send + Sync + 'static {
    fn cut(&self, cut: Cut) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
}

/// No witness: the log line alone.
impl Witness for () {
    fn cut(&self, _: Cut) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(std::future::ready(()))
    }
}

impl Witness for crate::state::AppState {
    fn cut(&self, cut: Cut) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            self.audit(
                vectispire_storage::audit::Record::new(
                    vectispire_domain::audit::AuditOperation::RequestCut,
                    cut.request_id.clone().unwrap_or_default(),
                    cut.described(),
                )
                .by("system"),
            )
            .await;
        })
    }
}

/// What [`detach`] needs: the pipeline's bounds and tracker, and who records a cut.
#[derive(Clone)]
struct Detacher {
    pipeline: Pipeline,
    witness: Arc<dyn Witness>,
}

/// Runs a request that may change something in a task of its own; see the module's eighth point. The task holds
/// the request's load permit, runs under the pipeline's tracker and is stopped — and recorded — at its bound. A
/// panic in it is resumed here, so the catcher above answers it as any other.
async fn detach(State(detacher): State<Detacher>, mut request: Request, next: Next) -> Response {
    if request.method().is_safe() {
        return next.run(request).await;
    }
    let permit = request.extensions_mut().remove::<InFlight>();
    let method = request.method().clone();
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map(|path| path.as_str().to_owned());
    let bound = detacher.pipeline.detached_bound(&method, route.as_deref());
    let request_id = current_request_id();
    let caller = Arc::new(OnceLock::new());
    let handled = CURRENT_CALLER.scope(Arc::clone(&caller), next.run(request));
    let witness = Arc::clone(&detacher.witness);
    let carried = async move {
        let outcome = tokio::time::timeout(bound, handled).await;
        let response = match outcome {
            Ok(response) => response,
            Err(_) => {
                let cut = Cut {
                    method,
                    route,
                    request_id: current_request_id(),
                    caller: caller.get().cloned(),
                    bound,
                };
                tracing::error!(
                    method = %cut.method,
                    route = cut.route.as_deref().unwrap_or("<unmatched>"),
                    caller = cut.caller.as_deref().unwrap_or(""),
                    bound = %spoken(bound),
                    "a detached change ran past its bound and was stopped: it may be partly applied without its audit entry"
                );
                let detail = format!(
                    "The request ran past {} and was stopped; the change it asked for may be partly applied.",
                    spoken(bound)
                );
                witness.cut(cut).await;
                ApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    ProblemCode::Unavailable,
                    detail,
                )
                .into_response()
            }
        };
        // The permit returns once the work is over, not when its answer was abandoned.
        drop(permit);
        response
    }
    .instrument(tracing::Span::current());
    let tasks = detacher.pipeline.tasks();
    let task = match request_id {
        Some(id) => tasks.spawn(CURRENT_REQUEST.scope(id, carried)),
        None => tasks.spawn(carried),
    };
    match task.await {
        Ok(response) => response,
        Err(failure) if failure.is_panic() => std::panic::resume_unwind(failure.into_panic()),
        Err(failure) => ApiError::internal(&failure).into_response(),
    }
}

/// Waits for the detached changes and the audit appends still running once the process stops serving, at most
/// `within`; `true` when every one finished. `tasks` is closed: nothing is waited for that starts after.
pub async fn drain(tasks: &TaskTracker, within: Duration) -> bool {
    tasks.close();
    let finished = tokio::time::timeout(within, tasks.wait()).await.is_ok();
    if !finished {
        tracing::warn!(
            still_running = tasks.len(),
            "detached changes or audit entries still running at the end of the shutdown's grace: dropped"
        );
    }
    finished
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

    /// Records each cut it is told of.
    #[derive(Default)]
    struct Recorder(std::sync::Mutex<Vec<Cut>>);

    impl Witness for Recorder {
        fn cut(&self, cut: Cut) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(cut);
            Box::pin(std::future::ready(()))
        }
    }

    fn app(pipeline: &Pipeline, done: Arc<AtomicBool>) -> Router {
        app_witnessed(pipeline, done, Arc::new(()))
    }

    fn app_witnessed(
        pipeline: &Pipeline,
        done: Arc<AtomicBool>,
        witness: Arc<dyn Witness>,
    ) -> Router {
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
            )
            // A change that takes 300 ms: past the quick deadline, within its detached bound.
            .route(
                "/api/v1/slow-change",
                post(|| async {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    "changed"
                }),
            )
            // A change hung on an await, its caller recorded first as the credential's extractor records it.
            .route(
                "/api/v1/hung-change",
                post(|| async {
                    record_caller(&"account:7");
                    std::future::pending::<()>().await;
                    "never"
                }),
            )
            // Reads its whole body.
            .route(
                "/api/v1/upload",
                post(|body: axum::body::Bytes| async move { body.len().to_string() }),
            );
        layered(routes, pipeline, witness, |router| router)
    }

    /// Polled once — the handler under way — then dropped, as a disconnect drops it.
    async fn post_and_leave(router: &Router, path: &str) {
        let request = axum::http::Request::builder()
            .method(Method::POST)
            .uri(path)
            .body(Body::empty())
            .expect("request");
        let mut answer = Box::pin(router.clone().oneshot(request));
        tokio::select! {
            biased;
            _ = &mut answer => panic!("the handler cannot have finished yet"),
            () = std::future::ready(()) => {}
        }
        // Let the detached task start before its answer goes.
        tokio::time::sleep(Duration::from_millis(10)).await;
        drop(answer);
    }

    #[tokio::test]
    async fn a_change_whose_client_left_keeps_its_permit_until_it_is_done() {
        let pipeline = Pipeline::new(PipelineSettings {
            deadline: Duration::from_secs(5),
            long_deadline: Duration::from_secs(5),
            max_in_flight: 1,
        });
        let router = app(&pipeline, Arc::default());
        post_and_leave(&router, "/api/v1/slow-change").await;
        // The client is gone, the change is not: the one permit is still its.
        let shed = call(&router, Method::GET, "/api/v1/fine", None).await;
        assert_eq!(shed.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(header(&shed, "retry-after").as_deref(), Some("1"));
        // Done, the permit came back.
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(
            call(&router, Method::GET, "/api/v1/fine", None)
                .await
                .status(),
            StatusCode::OK
        );
        assert!(pipeline.tasks().is_empty(), "the change's task is over");
    }

    #[tokio::test]
    async fn a_change_past_its_bound_is_stopped_recorded_and_gives_its_permit_back() {
        let pipeline = Pipeline::new(PipelineSettings {
            deadline: Duration::from_millis(100),
            long_deadline: Duration::from_millis(100),
            max_in_flight: 1,
        });
        let recorder = Arc::new(Recorder::default());
        let router = app_witnessed(
            &pipeline,
            Arc::default(),
            Arc::clone(&recorder) as Arc<dyn Witness>,
        );
        let answer = call(
            &router,
            Method::POST,
            "/api/v1/hung-change",
            Some("req-hung"),
        )
        .await;
        // The deadline answers the client first.
        assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
        // The task outlives it, holding the permit, until its bound — twice the deadline.
        let shed = call(&router, Method::GET, "/api/v1/fine", None).await;
        assert_eq!(shed.status(), StatusCode::SERVICE_UNAVAILABLE);
        tokio::time::sleep(Duration::from_millis(250)).await;
        let cuts = recorder
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        assert_eq!(
            cuts,
            vec![Cut {
                method: Method::POST,
                route: Some("/api/v1/hung-change".to_owned()),
                request_id: Some("req-hung".to_owned()),
                caller: Some("account:7".to_owned()),
                bound: Duration::from_millis(200),
            }]
        );
        assert_eq!(
            cuts[0].described(),
            "A POST /api/v1/hung-change request (id req-hung) by account:7 ran past its bound of 200 milliseconds and was stopped: the change it asked for may be partly applied, and its own audit entry may be missing."
        );
        assert_eq!(
            call(&router, Method::GET, "/api/v1/fine", None)
                .await
                .status(),
            StatusCode::OK,
            "the permit came back with the cut"
        );
        assert!(pipeline.tasks().is_empty());
    }

    #[tokio::test]
    async fn a_body_not_received_within_the_deadline_fails_its_read() {
        let pipeline = Pipeline::new(PipelineSettings {
            deadline: Duration::from_millis(150),
            long_deadline: Duration::from_millis(150),
            max_in_flight: 4,
        });
        let router = app(&pipeline, Arc::default());
        let request = axum::http::Request::builder()
            .method(Method::POST)
            .uri("/api/v1/upload")
            .body(Body::new(Trickle(false)))
            .expect("request");
        let answer = router.clone().oneshot(request).await.expect("answer");
        assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
        // The detached handler's read failed at the deadline: its task is over well before its bound.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            pipeline.tasks().is_empty(),
            "the read was cut at the deadline"
        );
    }

    /// One frame, then nothing, for ever: a client that stopped sending its body.
    struct Trickle(bool);

    impl http_body::Body for Trickle {
        type Data = Bytes;
        type Error = std::io::Error;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<http_body::Frame<Bytes>, std::io::Error>>> {
            if self.0 {
                return Poll::Pending;
            }
            self.0 = true;
            Poll::Ready(Some(Ok(http_body::Frame::data(Bytes::from_static(
                b"first",
            )))))
        }
    }

    #[tokio::test]
    async fn the_shutdown_waits_for_a_change_whose_client_left_and_bounds_the_wait() {
        let done = Arc::new(AtomicBool::new(false));
        let pipeline = Pipeline::new(PipelineSettings::default());
        let router = app(&pipeline, Arc::clone(&done));
        post_and_leave(&router, "/api/v1/change").await;
        assert!(!done.load(Ordering::SeqCst));
        assert!(drain(pipeline.tasks(), Duration::from_secs(5)).await);
        assert!(done.load(Ordering::SeqCst), "the drain waited for it");

        let pipeline = Pipeline::new(PipelineSettings::default());
        let router = app(&pipeline, Arc::default());
        post_and_leave(&router, "/api/v1/hung-change").await;
        let started = std::time::Instant::now();
        assert!(!drain(pipeline.tasks(), Duration::from_millis(100)).await);
        assert!(started.elapsed() < Duration::from_secs(2), "bounded");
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
