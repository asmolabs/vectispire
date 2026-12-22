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
//!    `Retry-After` at once rather than a queue that grows until every request times out. **The bound follows
//!    the database pool** ([`PipelineSettings::for_pool`], [`REQUESTS_PER_CONNECTION`] per connection): a bound
//!    of 1,024 over a pool of 16 was never reached — the load test held 356 requests waiting ten seconds and
//!    more for a connection, and shed none. What each request crosses is decided by [`admission_of`]:
//!    - the health probe and the metrics (`crate::metrics`) are never shed: an overloaded instance is still
//!      alive, and its numbers are wanted most then;
//!    - **the sign-in** ([`SIGN_IN_ROUTES`]) has a bound of its own ([`reserved_bound`]), beside the general
//!      one: a backlog read by every account cannot keep a person from signing in, and a flood of sign-ins —
//!      each a password derivation — cannot take the instance;
//!    - **the agent's long poll** ([`WAITING_ROUTES`]) has a bound of its own too, and holds a permit of it only
//!      while it works — its arrival, each look at the queue — never while it waits ([`Hold`]): fifty idle
//!      agents held fifty general permits for thirty seconds each, and were shed with the people once the bound
//!      was lowered to fit the pool; admitted on the general bound but waiting without it, 83 % of the polls
//!      arriving during a saturation by people were still refused (the load test of 13/12/2026). A queue whose
//!      agents cannot reach it is an outage of the scans; people saturating the interface must not cause one.
//!      A look its bound refuses is skipped, not answered 503 — its arrival's first look included: the poll waits
//!      on, and the queue is asked again a second later. Only past [`waiting_cap`] polls at once is one shed;
//!    - everything else shares the general bound.
//!
//!    Every refusal is counted by class ([`Shedding`], `vectispire_http_requests_shed_total`). **The permit is
//!    the work's, not the answer's**: a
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
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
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
pub(crate) const REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
/// The longest client-supplied id kept.
const REQUEST_ID_MAX: usize = 64;

/// The routes given [`PipelineSettings::long_deadline`]: the documents rendered on request, and the uploads
/// whose body may take a slow link a while. Each path is checked against the router by a test.
pub const LONG_ROUTES: &[(Method, &str)] = &[
    (Method::GET, "/api/v1/repositories/{id}/apis/export/openapi"),
    (Method::GET, "/api/v1/compliance/export.pdf"),
    (Method::GET, "/api/v1/compliance/evidence-bundle.zip"),
    // Verifies the whole audit chain and reads a period's decisions and entries (lot I §4).
    (Method::GET, "/api/v1/audit-log/dossier.zip"),
    (Method::GET, "/api/v1/owasp/coverage/export.csv"),
    (Method::GET, "/api/v1/scan-coverage.csv"),
    (Method::GET, "/api/v1/scan-coverage/forges.csv"),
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
    (Method::POST, "/api/v1/repositories/{id}/owasp-review"),
    (Method::POST, "/api/v1/checklist-templates/{slug}/versions"),
    (Method::POST, "/api/v1/checklist-packages"),
    (Method::POST, "/api/v1/rule-sets/catalogue"),
    (Method::POST, "/api/v1/threat-intel/sync"),
    (Method::POST, "/api/v1/epss/sync"),
];

/// The pipeline's bounds, from the deployment (`crate::config`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PipelineSettings {
    /// `VECTISPIRE_REQUEST_TIMEOUT`: the most any request may take, its body read included.
    pub deadline: Duration,
    /// `VECTISPIRE_LONG_REQUEST_TIMEOUT`: the same for [`LONG_ROUTES`].
    pub long_deadline: Duration,
    /// `VECTISPIRE_MAX_CONCURRENT_REQUESTS`: requests served at once before the next is shed;
    /// [`REQUESTS_PER_CONNECTION`] times the pool when unset ([`PipelineSettings::for_pool`]).
    pub max_in_flight: usize,
}

/// The general bound's default, per connection of the serving pool. A request holds its connection for part of
/// its life only — its credential looked up, a few statements, then the answer serialized without it — so a few
/// requests per connection keep the pool busy; past that they only queue for it, and the pool's acquire wait
/// (ten seconds) is what each of them then pays before its 503. Four is what the load test measured
/// (`docs/en/LOAD_TEST_RUST.md` §3.4): under a saturation of 300 users, 1,024 let every list climb to 10–17 s and
/// refused nothing; 64 kept the lists served at 2–3 s and refused the rest at once; 32 (two per connection) served
/// them at 1–2 s but refused 98 % of the requests. At a nominal load none of the three is reached.
pub(crate) const REQUESTS_PER_CONNECTION: usize = 4;

/// The sign-in's and the agents' polls' bounds are each this share of the general one, and never under
/// [`RESERVED_FLOOR`].
const RESERVED_SHARE: usize = 8;
/// A small instance still lets a handful of people sign in, and of agents look at the queue, at once.
const RESERVED_FLOOR: usize = 4;

/// Agents' polls waiting at once, per general permit.
const WAITING_PER_PERMIT: usize = 16;

/// The most agents' long polls waiting at once — sixteen per general permit, 1,024 by default, the constant the
/// general bound used to be. A waiting poll costs a timer and a socket, not a connection, so the cap is wide: it
/// bounds a holder of an agent's key opening polls by the thousand, not a fleet. Past it, a poll is shed on arrival.
#[must_use]
pub(crate) const fn waiting_cap(max_in_flight: usize) -> usize {
    let cap = max_in_flight.saturating_mul(WAITING_PER_PERMIT);
    if cap < WAITING_PER_PERMIT {
        WAITING_PER_PERMIT
    } else {
        cap
    }
}

/// The bound of each reserved class — the sign-in, the agents' long polls — beside a general bound of
/// `max_in_flight`: an eighth of it, at least four. Small on purpose: a sign-in derives a password hash, the
/// costliest thing a request does on the processor; a poll's look is one claim, a few milliseconds, so fifty agents
/// looking once a second keep a handful busy at most.
#[must_use]
pub(crate) const fn reserved_bound(max_in_flight: usize) -> usize {
    let share = max_in_flight / RESERVED_SHARE;
    if share < RESERVED_FLOOR {
        RESERVED_FLOOR
    } else {
        share
    }
}

impl PipelineSettings {
    /// The defaults for a serving pool of `connections`: the general bound at [`REQUESTS_PER_CONNECTION`] each.
    #[must_use]
    pub(crate) const fn for_pool(connections: u32) -> Self {
        Self {
            deadline: Duration::from_secs(60),
            long_deadline: Duration::from_secs(600),
            max_in_flight: (connections as usize).saturating_mul(REQUESTS_PER_CONNECTION),
        }
    }
}

impl Default for PipelineSettings {
    fn default() -> Self {
        Self::for_pool(crate::config::DEFAULT_POOL_SIZE)
    }
}

/// The routes of the sign-in, given a bound of their own ([`reserved_bound`]): what a person crosses to obtain a
/// session — the password, the second factor, single sign-on's start, callback and hand-off — and the methods
/// screen that comes first. Each is checked against the router by a test.
pub(crate) const SIGN_IN_ROUTES: &[(Method, &str)] = &[
    (Method::GET, "/api/v1/auth/methods"),
    (Method::POST, "/api/v1/auth/login"),
    (Method::POST, "/api/v1/auth/mfa/verify"),
    (Method::POST, "/api/v1/auth/session/exchange"),
    (Method::GET, "/oauth2/authorization/oidc"),
    (Method::GET, "/login/oauth2/code/oidc"),
];

/// The routes that wait for something to happen rather than work: the agent's long poll. Each takes its permit
/// only while it works ([`Hold`]).
pub(crate) const WAITING_ROUTES: &[(Method, &str)] = &[(Method::GET, "/api/v1/agent/jobs")];

/// The paths never shed: the probes and the metrics.
const NEVER_SHED: &[&str] = &[
    "/actuator/health",
    "/actuator/health/liveness",
    "/actuator/health/readiness",
    crate::metrics::PATH,
];

/// What bounds a request, by its path, its method and its matched route ([`admission_of`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Admission {
    /// The probes and the metrics: never shed.
    Always,
    /// The sign-in's own bound.
    SignIn,
    /// Its own bound while it works, none while it waits.
    Waits,
    /// The general bound.
    General,
}

impl Admission {
    /// The label of its refusals in the metrics.
    #[must_use]
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Always => "never",
            Self::SignIn => "sign_in",
            Self::Waits => "agent_poll",
            Self::General => "general",
        }
    }
}

/// The decision: which bound `method` on `path` (matched as `route`) answers to. The probes are matched on the
/// path, so that one the router did not match is still never shed; the rest on the route template.
#[must_use]
pub(crate) fn admission_of(method: &Method, path: &str, route: Option<&str>) -> Admission {
    let listed = |routes: &[(Method, &str)]| {
        route.is_some_and(|route| routes.iter().any(|(m, r)| m == method && *r == route))
    };
    if NEVER_SHED.contains(&path) {
        Admission::Always
    } else if listed(SIGN_IN_ROUTES) {
        Admission::SignIn
    } else if listed(WAITING_ROUTES) {
        Admission::Waits
    } else {
        Admission::General
    }
}

/// What the shedding did since the start, for the metrics: the refusals by class, the waiting requests' looks
/// skipped for want of a permit, and those waiting now without one.
#[derive(Debug, Default)]
pub(crate) struct Shedding {
    general: AtomicU64,
    sign_in: AtomicU64,
    agent_poll: AtomicU64,
    skipped_checks: AtomicU64,
    waiting: AtomicUsize,
}

/// A reading of [`Shedding`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SheddingCounts {
    /// Requests answered 503 by the general bound.
    pub general: u64,
    /// Sign-ins answered 503 by their own bound.
    pub sign_in: u64,
    /// Agent polls answered 503 on arrival, past the cap of waiting polls ([`waiting_cap`]).
    pub agent_poll: u64,
    /// Looks at the queue a waiting poll skipped, its bound full.
    pub skipped_checks: u64,
    /// Polls waiting now, holding no permit.
    pub waiting: usize,
}

impl Shedding {
    fn refused(&self, admission: Admission) {
        let counter = match admission {
            Admission::SignIn => &self.sign_in,
            Admission::Waits => &self.agent_poll,
            Admission::General | Admission::Always => &self.general,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    #[must_use]
    pub(crate) fn counts(&self) -> SheddingCounts {
        SheddingCounts {
            general: self.general.load(Ordering::Relaxed),
            sign_in: self.sign_in.load(Ordering::Relaxed),
            agent_poll: self.agent_poll.load(Ordering::Relaxed),
            skipped_checks: self.skipped_checks.load(Ordering::Relaxed),
            waiting: self.waiting.load(Ordering::Relaxed),
        }
    }
}

/// The load permit of a waiting request — the agent's long poll —, put in its extensions by the shedding: given
/// back for the wait ([`Hold::release`]), taken again for each look ([`Hold::retake`]). A handler reached outside
/// the pipeline finds none and simply works.
#[derive(Debug, Clone)]
pub(crate) struct Hold(Arc<Mutex<Held>>);

#[derive(Debug)]
struct Held {
    permit: Option<OwnedSemaphorePermit>,
    bound: Arc<Semaphore>,
    shedding: Arc<Shedding>,
    /// Its place among the waiting polls ([`waiting_cap`]), for its whole life.
    _place: OwnedSemaphorePermit,
}

impl Held {
    fn set_waiting(&mut self, permit: Option<OwnedSemaphorePermit>) {
        let was = self.permit.is_none();
        let is = permit.is_none();
        self.permit = permit;
        match (was, is) {
            (false, true) => {
                self.shedding.waiting.fetch_add(1, Ordering::Relaxed);
            }
            (true, false) => {
                self.shedding.waiting.fetch_sub(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        // A poll that ends, or is dropped, mid-wait is no longer waiting.
        if self.permit.is_none() {
            self.shedding.waiting.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

impl Hold {
    /// A poll admitted to its place among the waiting ones, with a permit to work when one was free — without,
    /// it starts waiting, and looks once one is.
    fn admitted(
        place: OwnedSemaphorePermit,
        permit: Option<OwnedSemaphorePermit>,
        bound: Arc<Semaphore>,
        shedding: Arc<Shedding>,
    ) -> Self {
        if permit.is_none() {
            shedding.waiting.fetch_add(1, Ordering::Relaxed);
        }
        Self(Arc::new(Mutex::new(Held {
            permit,
            bound,
            shedding,
            _place: place,
        })))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Held> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The wait begins: the permit goes back to the bound.
    pub(crate) fn release(&self) {
        self.lock().set_waiting(None);
    }

    /// The wait pauses for a look at the queue: `true` with a permit held, `false` — counted — when none came free
    /// `within`, and the look is to be skipped. **It waits for one, in turn, rather than trying once**: fifty agents
    /// started together look at the same instant every second, and tried once against a bound of eight, half their
    /// looks were skipped at a nominal load (4,384 in three minutes) though each permit came back within
    /// milliseconds. The semaphore serves in arrival order, and the wait holds no connection; `within` bounds it to
    /// the poll's own interval.
    pub(crate) async fn retake(&self, within: Duration) -> bool {
        let bound = {
            let held = self.lock();
            if held.permit.is_some() {
                return true;
            }
            Arc::clone(&held.bound)
        };
        if let Ok(Ok(permit)) = tokio::time::timeout(within, bound.acquire_owned()).await {
            self.lock().set_waiting(Some(permit));
            true
        } else {
            self.lock()
                .shedding
                .skipped_checks
                .fetch_add(1, Ordering::Relaxed);
            false
        }
    }
}

/// A detached change is stopped at this many times its route's deadline ([`Cut`]). Twice: past the first, its
/// client has had its 503; past the second, nothing it waits on — a statement (`VECTISPIRE_DB_STATEMENT_TIMEOUT`,
/// at most the deadline by default), an outbound call, a body read against the deadline — explains it but a
/// defect, and the permit it holds is one fewer for every other caller.
pub(crate) const DETACHED_FACTOR: u32 = 2;

/// The settings, the permits of the requests in flight and the tracker of the detached tasks. Cheap to clone.
#[derive(Debug, Clone)]
pub struct Pipeline {
    settings: PipelineSettings,
    in_flight: Arc<Semaphore>,
    /// The sign-in's own bound ([`reserved_bound`]).
    sign_ins: Arc<Semaphore>,
    /// The agents' long polls' own bound ([`reserved_bound`]): held while they work, never while they wait.
    agent_polls: Arc<Semaphore>,
    /// The agents' long polls admitted at once, working or waiting ([`waiting_cap`]).
    waiting: Arc<Semaphore>,
    tasks: TaskTracker,
    /// The requests answered, for the metrics endpoint ([`crate::metrics`]).
    requests: Arc<crate::metrics::Requests>,
    /// The requests refused, and the polls waiting ([`crate::metrics`]).
    shedding: Arc<Shedding>,
}

impl Default for Pipeline {
    fn default() -> Self {
        Self::new(PipelineSettings::default())
    }
}

impl Pipeline {
    /// A pipeline with a tracker of its own — a test's.
    #[must_use]
    pub(crate) fn new(settings: PipelineSettings) -> Self {
        Self::tracked(settings, TaskTracker::new())
    }

    /// A pipeline whose detached tasks run under `tasks`, the process's: what its shutdown waits for.
    #[must_use]
    pub(crate) fn tracked(settings: PipelineSettings, tasks: TaskTracker) -> Self {
        Self {
            settings,
            in_flight: Arc::new(Semaphore::new(settings.max_in_flight.max(1))),
            sign_ins: Arc::new(Semaphore::new(reserved_bound(settings.max_in_flight))),
            agent_polls: Arc::new(Semaphore::new(reserved_bound(settings.max_in_flight))),
            waiting: Arc::new(Semaphore::new(waiting_cap(settings.max_in_flight))),
            tasks,
            requests: Arc::default(),
            shedding: Arc::default(),
        }
    }

    /// The tracker of the detached tasks.
    #[must_use]
    pub(crate) const fn tasks(&self) -> &TaskTracker {
        &self.tasks
    }

    /// The bound of a detached change to `route` by `method`: [`DETACHED_FACTOR`] times its deadline.
    #[must_use]
    pub(crate) fn detached_bound(&self, method: &Method, route: Option<&str>) -> Duration {
        self.deadline_of(method, route)
            .saturating_mul(DETACHED_FACTOR)
    }

    /// The requests answered since start, by route template and status.
    #[must_use]
    pub(crate) fn requests(&self) -> &crate::metrics::Requests {
        &self.requests
    }

    /// What the shedding refused since the start, and the polls waiting now.
    #[must_use]
    pub fn shedding(&self) -> SheddingCounts {
        self.shedding.counts()
    }

    /// The sign-ins in flight now, and their bound.
    #[must_use]
    pub(crate) fn sign_ins(&self) -> (usize, usize) {
        let bound = reserved_bound(self.settings.max_in_flight);
        (
            bound.saturating_sub(self.sign_ins.available_permits()),
            bound,
        )
    }

    /// The agents' polls working now — arriving, or looking at the queue —, and their bound.
    #[must_use]
    pub fn agent_polls(&self) -> (usize, usize) {
        let bound = reserved_bound(self.settings.max_in_flight);
        (
            bound.saturating_sub(self.agent_polls.available_permits()),
            bound,
        )
    }

    /// The most agents' polls admitted at once, working or waiting ([`waiting_cap`]).
    #[must_use]
    pub(crate) const fn max_waiting(&self) -> usize {
        waiting_cap(self.settings.max_in_flight)
    }

    /// Every permit of the agents' polls' bound, held until the guard is dropped; `None` when one is in use. For a
    /// test of the instance with its agents' bound full, which no number of agents makes reliably.
    #[doc(hidden)]
    #[must_use]
    pub fn hold_agent_polls(&self) -> Option<OwnedSemaphorePermit> {
        let bound = u32::try_from(reserved_bound(self.settings.max_in_flight)).ok()?;
        Arc::clone(&self.agent_polls)
            .try_acquire_many_owned(bound)
            .ok()
    }

    /// The requests holding a general load permit now — detached changes still running included, agents' polls
    /// and sign-ins not.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.settings
            .max_in_flight
            .max(1)
            .saturating_sub(self.in_flight.available_permits())
    }

    #[must_use]
    pub(crate) const fn settings(&self) -> PipelineSettings {
        self.settings
    }

    /// The deadline of a request to `route` (its matched path) by `method`.
    #[must_use]
    pub(crate) fn deadline_of(&self, method: &Method, route: Option<&str>) -> Duration {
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
pub(crate) fn layered(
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
pub(crate) fn current_request_id() -> Option<String> {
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
pub(crate) fn record_caller(caller: &dyn std::fmt::Display) {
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
struct InFlight(#[expect(dead_code)] Arc<OwnedSemaphorePermit>);

async fn shed(State(pipeline): State<Pipeline>, mut request: Request, next: Next) -> Response {
    let admission = admission_of(
        request.method(),
        request.uri().path(),
        request
            .extensions()
            .get::<MatchedPath>()
            .map(MatchedPath::as_str),
    );
    let bound = match admission {
        // An instance at its limit is busy, not down — a shed probe would have it killed — and its numbers are
        // wanted most when it is at its limit.
        Admission::Always => return next.run(request).await,
        Admission::SignIn => &pipeline.sign_ins,
        // A poll is admitted to wait, not to work: its permit to work is taken when one is free, now or at a later
        // look. Refused on arrival only past the cap of waiting polls.
        Admission::Waits => &pipeline.waiting,
        Admission::General => &pipeline.in_flight,
    };
    let Ok(permit) = Arc::clone(bound).try_acquire_owned() else {
        pipeline.shedding.refused(admission);
        tracing::warn!(
            limit = pipeline.settings.max_in_flight,
            class = admission.label(),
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
    if admission == Admission::Waits {
        // A `GET`, never detached: the handler alone holds the permit, and gives it back while it waits. Measured
        // under a saturation by people, the agents' bound full at an arrival refused 84 % of the polls with a 503
        // and a back-off — the agents away from the queue for that long. Admitted to wait instead, the poll looks
        // as soon as a permit is free, and answers 204 at its deadline if none ever is: what an empty queue says.
        let working = Arc::clone(&pipeline.agent_polls).try_acquire_owned().ok();
        request.extensions_mut().insert(Hold::admitted(
            permit,
            working,
            Arc::clone(&pipeline.agent_polls),
            Arc::clone(&pipeline.shedding),
        ));
        return next.run(request).await;
    }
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
pub(crate) struct ReadBy {
    body: Body,
    by: Pin<Box<tokio::time::Sleep>>,
    limit: Duration,
}

impl ReadBy {
    #[must_use]
    pub(crate) fn new(body: Body, limit: Duration) -> Self {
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
pub(crate) struct BodyTooSlow(Duration);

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
pub(crate) struct Cut {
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
    pub(crate) fn described(&self) -> String {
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
pub(crate) trait Witness: Send + Sync + 'static {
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

/// Runs a future that may change something in a task of its own on `tasks`, bounded by `bound`,
/// recording a [`Cut`] via `witness` if it exceeds `bound`.
///
/// Used when a `GET` route (such as the OIDC callback, which commits account linking and a handoff
/// on `GET`) is skipped by [`detach`] because `Method::GET.is_safe()`. Dropping the outer future
/// drops only the `JoinHandle`, so a client disconnect after commit cannot drop the audit entry.
pub(crate) async fn detach_future<F, T>(
    tasks: &TaskTracker,
    witness: Arc<dyn Witness>,
    method: Method,
    route: Option<&str>,
    bound: Duration,
    future: F,
) -> Result<T, ApiError>
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let route = route.map(str::to_owned);
    let request_id = current_request_id();
    let carried = async move {
        match tokio::time::timeout(bound, future).await {
            Ok(value) => Ok(value),
            Err(_) => {
                let cut = Cut {
                    method,
                    route,
                    request_id: current_request_id(),
                    caller: None,
                    bound,
                };
                tracing::error!(
                    method = %cut.method,
                    route = cut.route.as_deref().unwrap_or("<unmatched>"),
                    bound = %spoken(bound),
                    "a detached change ran past its bound and was stopped: it may be partly applied without its audit entry"
                );
                witness.cut(cut).await;
                Err(ApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    ProblemCode::Unavailable,
                    format!(
                        "The request ran past {} and was stopped; the change it asked for may be partly applied.",
                        spoken(bound)
                    ),
                ))
            }
        }
    }
    .instrument(tracing::Span::current());
    let task = match request_id {
        Some(id) => tasks.spawn(CURRENT_REQUEST.scope(id, carried)),
        None => tasks.spawn(carried),
    };
    match task.await {
        Ok(outcome) => outcome,
        Err(failure) if failure.is_panic() => std::panic::resume_unwind(failure.into_panic()),
        Err(failure) => Err(ApiError::internal(&failure)),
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
            )
            .route("/actuator/health", get(|| async { "up" }))
            // A sign-in that takes 200 ms, as a password derivation may.
            .route(
                "/api/v1/auth/login",
                post(|| async {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    "signed in"
                }),
            )
            // A long poll as the agent's: gives its permit back, waits 300 ms, waits 100 ms at most for one to look.
            .route(
                "/api/v1/agent/jobs",
                get(|hold: Option<axum::Extension<Hold>>| async move {
                    let Some(axum::Extension(hold)) = hold else {
                        return "no hold";
                    };
                    hold.release();
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    if hold.retake(Duration::from_millis(100)).await {
                        "looked"
                    } else {
                        "skipped"
                    }
                }),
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

    /// A pipeline of one general permit whose deadline lets the slow routes finish.
    fn patient() -> Pipeline {
        Pipeline::new(PipelineSettings {
            deadline: Duration::from_secs(5),
            long_deadline: Duration::from_secs(5),
            max_in_flight: 1,
        })
    }

    async fn text(response: Response) -> String {
        String::from_utf8(
            response
                .into_body()
                .collect()
                .await
                .expect("body")
                .to_bytes()
                .to_vec(),
        )
        .expect("utf-8")
    }

    #[test]
    fn each_request_answers_to_the_bound_of_its_class() {
        let of =
            |method: Method, path: &str, route: Option<&str>| admission_of(&method, path, route);
        // The probes and the metrics, matched or not: never shed.
        for path in [
            "/actuator/health",
            "/actuator/health/readiness",
            crate::metrics::PATH,
        ] {
            assert_eq!(of(Method::GET, path, None), Admission::Always, "{path}");
        }
        // The sign-in, by method and template.
        for (method, route) in SIGN_IN_ROUTES {
            assert_eq!(
                of(method.clone(), route, Some(route)),
                Admission::SignIn,
                "{route}"
            );
        }
        // Signed in, an account's own routes share the general bound — `me` and the sign-out included.
        assert_eq!(
            of(Method::GET, "/api/v1/auth/me", Some("/api/v1/auth/me")),
            Admission::General
        );
        assert_eq!(
            of(
                Method::DELETE,
                "/api/v1/auth/session",
                Some("/api/v1/auth/session")
            ),
            Admission::General
        );
        // Another method on a sign-in path is not the sign-in.
        assert_eq!(
            of(
                Method::GET,
                "/api/v1/auth/login",
                Some("/api/v1/auth/login")
            ),
            Admission::General
        );
        // The long poll waits; the agent's other calls work.
        assert_eq!(
            of(
                Method::GET,
                "/api/v1/agent/jobs",
                Some("/api/v1/agent/jobs")
            ),
            Admission::Waits
        );
        assert_eq!(
            of(
                Method::POST,
                "/api/v1/agent/jobs/7/result",
                Some("/api/v1/agent/jobs/{scan_id}/result")
            ),
            Admission::General
        );
        // A path no route matched — the interface's files — is general, never exempt.
        assert_eq!(of(Method::GET, "/index.html", None), Admission::General);
        assert_eq!(
            of(Method::GET, "/api/v1/agent/jobs", None),
            Admission::General
        );
    }

    #[test]
    fn the_bounds_follow_the_pool() {
        assert_eq!(PipelineSettings::default().max_in_flight, 64);
        assert_eq!(PipelineSettings::for_pool(16).max_in_flight, 64);
        assert_eq!(PipelineSettings::for_pool(50).max_in_flight, 200);
        assert_eq!(reserved_bound(1), 4);
        assert_eq!(reserved_bound(39), 4);
        assert_eq!(reserved_bound(64), 8);
        assert_eq!(reserved_bound(1_024), 128);
        assert_eq!(patient().sign_ins(), (0, 4));
        assert_eq!(patient().agent_polls(), (0, 4));
        assert_eq!(waiting_cap(1), 16);
        assert_eq!(waiting_cap(64), 1_024);
    }

    #[test]
    fn the_routes_given_a_class_are_served() {
        let served = crate::routes::route_paths();
        for (method, path) in SIGN_IN_ROUTES.iter().chain(WAITING_ROUTES) {
            assert!(
                served.contains(path),
                "{method} {path} is given a class and not served"
            );
        }
    }

    /// The general bound full, the sign-in, the agent's poll and the probe are still served; the rest is refused at
    /// once, 503 with `Retry-After`, and counted by class.
    #[tokio::test]
    async fn the_general_bound_full_the_sign_in_and_the_probe_are_still_served() {
        let pipeline = patient();
        let router = app(&pipeline, Arc::default());
        let held = tokio::spawn({
            let router = router.clone();
            async move { call(&router, Method::GET, "/api/v1/slow", None).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(pipeline.in_flight(), 1);

        let shed = call(&router, Method::GET, "/api/v1/fine", None).await;
        assert_eq!(shed.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(header(&shed, "retry-after").as_deref(), Some("1"));
        // People saturating the instance do not keep its agents from the queue: the poll is admitted, and looks.
        let poll = call(&router, Method::GET, "/api/v1/agent/jobs", None).await;
        assert_eq!(poll.status(), StatusCode::OK);
        assert_eq!(text(poll).await, "looked");
        let signed_in = call(&router, Method::POST, "/api/v1/auth/login", None).await;
        assert_eq!(signed_in.status(), StatusCode::OK);
        let probe = call(&router, Method::GET, "/actuator/health", None).await;
        assert_eq!(probe.status(), StatusCode::OK);
        assert_eq!(
            pipeline.shedding(),
            SheddingCounts {
                general: 1,
                ..SheddingCounts::default()
            }
        );

        assert_eq!(held.await.expect("held").status(), StatusCode::OK);
        assert_eq!(
            call(&router, Method::GET, "/api/v1/fine", None)
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(pipeline.in_flight(), 0);
    }

    /// The sign-in has a bound of its own: a flood of sign-ins is refused there, and takes nothing from the rest.
    #[tokio::test]
    async fn a_flood_of_sign_ins_is_held_to_its_own_bound() {
        let pipeline = patient();
        let router = app(&pipeline, Arc::default());
        let (_, bound) = pipeline.sign_ins();
        let signing_in: Vec<_> = (0..bound)
            .map(|_| {
                let router = router.clone();
                tokio::spawn(async move {
                    call(&router, Method::POST, "/api/v1/auth/login", None).await
                })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(pipeline.sign_ins(), (bound, bound));
        let refused = call(&router, Method::POST, "/api/v1/auth/login", None).await;
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(header(&refused, "retry-after").as_deref(), Some("1"));
        assert_eq!(pipeline.shedding().sign_in, 1);
        // The general bound is untouched by them.
        assert_eq!(
            call(&router, Method::GET, "/api/v1/fine", None)
                .await
                .status(),
            StatusCode::OK
        );
        for answer in signing_in {
            assert_eq!(answer.await.expect("sign-in").status(), StatusCode::OK);
        }
        assert_eq!(pipeline.sign_ins(), (0, bound));
    }

    /// A long poll holds no permit while it waits — of its own bound or the general one. Its look, its bound full,
    /// is skipped and counted, not answered 503 — at its arrival too; the bound free, it looks.
    #[tokio::test]
    async fn a_waiting_poll_holds_no_permit_and_skips_a_look_the_bound_refuses() {
        let pipeline = patient();
        let router = app(&pipeline, Arc::default());
        let poll = |router: &Router| {
            let router = router.clone();
            tokio::spawn(
                async move { call(&router, Method::GET, "/api/v1/agent/jobs", None).await },
            )
        };

        let waiting = poll(&router);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            pipeline.in_flight(),
            0,
            "a waiting poll holds no general permit"
        );
        assert_eq!(pipeline.agent_polls().0, 0, "nor one of its own");
        assert_eq!(pipeline.shedding().waiting, 1);
        // Its bound full past the poll's look: the look is skipped, and a poll arriving is refused.
        let full = pipeline.hold_agent_polls().expect("every permit free");
        let arriving = call(&router, Method::GET, "/api/v1/agent/jobs", None).await;
        assert_eq!(
            arriving.status(),
            StatusCode::OK,
            "admitted to wait, not shed"
        );
        assert_eq!(text(arriving).await, "skipped");
        let answer = waiting.await.expect("poll");
        assert_eq!(
            answer.status(),
            StatusCode::OK,
            "a skipped look is not a 503"
        );
        assert_eq!(text(answer).await, "skipped");
        drop(full);
        let counts = pipeline.shedding();
        assert_eq!(
            (counts.skipped_checks, counts.waiting, counts.agent_poll),
            (2, 0, 0)
        );

        let free = poll(&router).await.expect("poll");
        assert_eq!(text(free).await, "looked");
        assert_eq!(pipeline.shedding().skipped_checks, 2);
        assert_eq!(pipeline.agent_polls().0, 0);
    }

    /// A look waits its turn for a permit: one freed within its window is taken, the look is not skipped.
    #[tokio::test]
    async fn a_look_takes_a_permit_freed_while_it_waits_for_one() {
        let pipeline = patient();
        let router = app(&pipeline, Arc::default());
        let full = pipeline.hold_agent_polls().expect("every permit free");
        let polling = tokio::spawn({
            let router = router.clone();
            async move { call(&router, Method::GET, "/api/v1/agent/jobs", None).await }
        });
        // The poll looks at 300 ms and waits up to 100 ms: the bound comes free in the middle of that.
        tokio::time::sleep(Duration::from_millis(350)).await;
        drop(full);
        assert_eq!(text(polling.await.expect("poll")).await, "looked");
        assert_eq!(pipeline.shedding().skipped_checks, 0);
    }

    /// Past the cap of waiting polls, a poll is shed on arrival — 503, `Retry-After`, counted —, and the general
    /// bound is untouched by the ones waiting.
    #[tokio::test]
    async fn past_the_cap_of_waiting_polls_one_is_shed() {
        let pipeline = patient();
        let router = app(&pipeline, Arc::default());
        let waiting: Vec<_> = (0..waiting_cap(1))
            .map(|_| {
                let router = router.clone();
                tokio::spawn(
                    async move { call(&router, Method::GET, "/api/v1/agent/jobs", None).await },
                )
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let shed = call(&router, Method::GET, "/api/v1/agent/jobs", None).await;
        assert_eq!(shed.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(header(&shed, "retry-after").as_deref(), Some("1"));
        assert_eq!(pipeline.shedding().agent_poll, 1);
        assert_eq!(
            call(&router, Method::GET, "/api/v1/fine", None)
                .await
                .status(),
            StatusCode::OK
        );
        for poll in waiting {
            assert_eq!(poll.await.expect("poll").status(), StatusCode::OK);
        }
        assert_eq!(
            call(&router, Method::GET, "/api/v1/agent/jobs", None)
                .await
                .status(),
            StatusCode::OK
        );
    }

    /// A poll dropped mid-wait — its agent hung up — is no longer counted waiting.
    #[tokio::test]
    async fn a_poll_dropped_mid_wait_is_no_longer_waiting() {
        let pipeline = patient();
        let router = app(&pipeline, Arc::default());
        let waiting = tokio::spawn({
            let router = router.clone();
            async move { call(&router, Method::GET, "/api/v1/agent/jobs", None).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(pipeline.shedding().waiting, 1);
        waiting.abort();
        let _ = waiting.await;
        assert_eq!(pipeline.shedding().waiting, 0);
        assert_eq!(pipeline.in_flight(), 0);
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

    #[tokio::test]
    async fn detach_future_survives_caller_drop() {
        let tasks = TaskTracker::new();
        let witness = Arc::new(Recorder::default());
        let done = Arc::new(AtomicBool::new(false));
        let done_in_task = Arc::clone(&done);
        let mut fut = Box::pin(detach_future(
            &tasks,
            witness,
            Method::GET,
            Some("/login/oauth2/code/oidc"),
            Duration::from_secs(5),
            async move {
                tokio::time::sleep(Duration::from_millis(30)).await;
                done_in_task.store(true, Ordering::SeqCst);
            },
        ));
        tokio::select! {
            biased;
            _ = &mut fut => panic!("the future cannot have finished yet"),
            () = std::future::ready(()) => {}
        }
        drop(fut);
        assert!(drain(&tasks, Duration::from_secs(2)).await);
        assert!(done.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn detach_future_records_cut_past_bound() {
        let tasks = TaskTracker::new();
        let recorder = Arc::new(Recorder::default());
        let witness: Arc<dyn Witness> = Arc::clone(&recorder) as Arc<dyn Witness>;
        let outcome = detach_future(
            &tasks,
            witness,
            Method::GET,
            Some("/login/oauth2/code/oidc"),
            Duration::from_millis(20),
            async move {
                tokio::time::sleep(Duration::from_millis(200)).await;
            },
        )
        .await;
        assert!(outcome.is_err());
        let recorded = recorder
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].method, Method::GET);
        assert_eq!(
            recorded[0].route.as_deref(),
            Some("/login/oauth2/code/oidc")
        );
    }
}
