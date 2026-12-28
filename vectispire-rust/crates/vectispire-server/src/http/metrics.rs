//! The metrics endpoint, `GET /actuator/prometheus`: Prometheus' text format (0.0.4) — the requests by route and
//! status, their latencies, the requests in flight, the scan queue, the agents and the database pool.
//!
//! **Who reads it: the holder of `VECTISPIRE_METRICS_SCRAPE_TOKEN`, sent as a bearer token, and nobody else** — neither a
//! session, nor an API key, nor an agent's key; without the variable, nobody (`ARCHITECTURE.md`, "Metrics"). A
//! refusal is the 401 every route answers without a credential, whether a token is configured or not: a prober
//! learns nothing of the deployment from it. A refused token counts against the bearer ceiling like any other.
//!
//! **What it never says**: anything an account owns. Every label is a route *template* as the router declares it
//! (`/api/v1/repositories/{id}`, never `/api/v1/repositories/42`), one of a fixed set of methods, a status code, or
//! a scan status; the gauges are counts over the whole installation. A raw path would leak identifiers into the
//! monitoring stack and grow a series per id until the scraper falls over — the template bounds both.
//!
//! **Never shed**: like the health probe, a scrape passes the load bound (`crate::pipeline`). The instance at its
//! limit is exactly when its numbers are wanted, and a monitoring gap there would read as "no traffic".

use crate::bearer_ceiling;
use crate::error::ApiError;
use crate::pipeline::SheddingCounts;
use crate::state::AppState;
use axum::extract::{FromRequestParts, MatchedPath, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use vectispire_kernel::secret::Secret;
use vectispire_storage::PoolState;
use vectispire_storage::metrics::{AgentCounts, ScanQueue};

/// The endpoint's path, on the instance's one port.
pub const PATH: &str = "/actuator/prometheus";

/// What the text format is served as.
pub const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// The route label of a request no route matched — the interface's files, a path served by nothing.
pub(crate) const UNMATCHED: &str = "<unmatched>";

/// The shortest metrics token accepted, as the SCIM token: a static secret compared on every scrape, held by a
/// third system (the monitoring stack), whose throttle is per address — its length is what makes guessing it
/// pointless.
pub const MIN_TOKEN_LENGTH: usize = 32;

/// How long a scrape waits for the database's two counts. Under Prometheus' default scrape timeout (10 s), and short
/// of the pool's acquire wait: with every connection taken, the scrape still answers — the pool's own numbers, read
/// without a connection, are then the ones that matter.
const DATABASE_READ_BOUND: Duration = Duration::from_secs(2);

/// The latency histogram's upper bounds, in microseconds, with their `le` label. Up to the long deadline: the
/// agent's long poll sits at 30 s, the documents and uploads may take up to ten minutes.
const BUCKETS: [(u64, &str); 16] = [
    (5_000, "0.005"),
    (10_000, "0.01"),
    (25_000, "0.025"),
    (50_000, "0.05"),
    (100_000, "0.1"),
    (250_000, "0.25"),
    (500_000, "0.5"),
    (1_000_000, "1"),
    (2_500_000, "2.5"),
    (5_000_000, "5"),
    (10_000_000, "10"),
    (30_000_000, "30"),
    (60_000_000, "60"),
    (120_000_000, "120"),
    (300_000_000, "300"),
    (600_000_000, "600"),
];

/// The metrics token. `Debug` never shows it (its [`Secret`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricsToken(Secret);

/// A token too short to be left in a deployment: the start stops, naming the length.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "The metrics token is {0} characters long; at least {MIN_TOKEN_LENGTH} are required. Generate one with `openssl rand -base64 32`."
)]
pub struct ShortToken(pub usize);

impl MetricsToken {
    /// # Errors
    /// Shorter than [`MIN_TOKEN_LENGTH`] characters.
    pub fn new(token: String) -> Result<Self, ShortToken> {
        let length = token.chars().count();
        if length < MIN_TOKEN_LENGTH {
            Err(ShortToken(length))
        } else {
            Ok(Self(Secret::new(token)))
        }
    }

    /// In constant time, as every other static secret here.
    #[must_use]
    pub(crate) fn matches(&self, presented: &str) -> bool {
        vectispire_crypto::secret_equals(self.0.expose(), presented)
    }
}

/// Whether `headers` carry the configured token as a bearer token. No token configured admits nobody: a
/// deployment that never set one has no metrics reader, rather than an anonymous one.
#[must_use]
pub(crate) fn admitted(token: Option<&MetricsToken>, headers: &HeaderMap) -> bool {
    let presented = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(vectispire_domain::session::bearer_token);
    matches!((token, presented), (Some(token), Some(presented)) if token.matches(presented))
}

/// The scraper, authenticated by the metrics token. Taken only by [`scrape`]: no other route compares the token,
/// so it opens nothing else, and no other credential opens this.
#[derive(Debug)]
pub(crate) struct Scraper;

impl FromRequestParts<AppState> for Scraper {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let admitted = admitted(state.access.metrics_token.as_ref(), &parts.headers);
        // Said to the ceiling here, or it would resolve the bearer as a session or a key after the route — a
        // database read per scrape, and a correct metrics token counted as a refused credential.
        bearer_ceiling::resolved(parts, admitted);
        if admitted {
            Ok(Self)
        } else {
            Err(ApiError::unauthorized(
                "Authentication required: this route reads the metrics token, sent as a bearer token.",
            ))
        }
    }
}

/// The method label: the standard methods by name, anything else `other` — a method is a client's free text, and
/// each new one would otherwise be a new series.
#[must_use]
pub(crate) fn method_label(method: &Method) -> &'static str {
    match *method {
        Method::GET => "GET",
        Method::HEAD => "HEAD",
        Method::POST => "POST",
        Method::PUT => "PUT",
        Method::PATCH => "PATCH",
        Method::DELETE => "DELETE",
        Method::OPTIONS => "OPTIONS",
        _ => "other",
    }
}

/// One method and route template's counts.
#[derive(Debug, Clone, Default)]
struct Series {
    statuses: BTreeMap<u16, u64>,
    /// Per bucket, not cumulated: the cumulation is the rendering's.
    buckets: [u64; BUCKETS.len()],
    count: u64,
    sum_micros: u64,
}

/// The requests answered since start, by method and route template. Per process, as Prometheus expects of a
/// counter: a restart resets them, and `rate()` reads the reset as one.
#[derive(Debug, Default)]
pub(crate) struct Requests {
    series: Mutex<BTreeMap<&'static str, BTreeMap<Box<str>, Series>>>,
}

impl Requests {
    /// One request answered. `route`: its matched path, `None` when no route matched — never the raw path.
    pub(crate) fn observe(
        &self,
        method: &Method,
        route: Option<&str>,
        status: StatusCode,
        latency: Duration,
    ) {
        let route = route.unwrap_or(UNMATCHED);
        let micros = u64::try_from(latency.as_micros()).unwrap_or(u64::MAX);
        let mut series = self.series.lock().unwrap_or_else(PoisonError::into_inner);
        let routes = series.entry(method_label(method)).or_default();
        // Looked up before it is allocated: a known route — every request but a route's first — costs no
        // allocation.
        if !routes.contains_key(route) {
            routes.insert(route.into(), Series::default());
        }
        let Some(entry) = routes.get_mut(route) else {
            return;
        };
        *entry.statuses.entry(status.as_u16()).or_default() += 1;
        // Past the last bound, only `+Inf` — the count — holds it.
        if let Some(slot) = BUCKETS
            .iter()
            .position(|(bound, _)| micros <= *bound)
            .and_then(|bucket| entry.buckets.get_mut(bucket))
        {
            *slot += 1;
        }
        entry.count += 1;
        entry.sum_micros = entry.sum_micros.saturating_add(micros);
    }

    fn render(&self, out: &mut String) {
        let series = self
            .series
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        header(
            out,
            "vectispire_http_requests_total",
            "counter",
            "Requests answered, by method, route template and status.",
        );
        for (method, routes) in &series {
            for (route, entry) in routes {
                for (status, count) in &entry.statuses {
                    let _ = writeln!(
                        out,
                        "vectispire_http_requests_total{{method=\"{method}\",route=\"{}\",status=\"{status}\"}} {count}",
                        escaped(route)
                    );
                }
            }
        }
        header(
            out,
            "vectispire_http_request_duration_seconds",
            "histogram",
            "Time from a request's arrival to its answer's head, by method and route template.",
        );
        for (method, routes) in &series {
            for (route, entry) in routes {
                let labels = format!("method=\"{method}\",route=\"{}\"", escaped(route));
                let mut cumulated = 0;
                for ((_, le), count) in BUCKETS.iter().zip(entry.buckets) {
                    cumulated += count;
                    let _ = writeln!(
                        out,
                        "vectispire_http_request_duration_seconds_bucket{{{labels},le=\"{le}\"}} {cumulated}"
                    );
                }
                let _ = writeln!(
                    out,
                    "vectispire_http_request_duration_seconds_bucket{{{labels},le=\"+Inf\"}} {}",
                    entry.count
                );
                let _ = writeln!(
                    out,
                    "vectispire_http_request_duration_seconds_sum{{{labels}}} {}",
                    seconds(entry.sum_micros)
                );
                let _ = writeln!(
                    out,
                    "vectispire_http_request_duration_seconds_count{{{labels}}} {}",
                    entry.count
                );
            }
        }
    }
}

/// Counts every request into `requests` once answered: outside the load bound and the deadline, so a request shed
/// or cut is counted with the 503 it was answered.
pub(crate) async fn count(
    State(requests): State<Arc<Requests>>,
    request: Request,
    next: Next,
) -> Response {
    let started = std::time::Instant::now();
    let method = request.method().clone();
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map(|path| Arc::<str>::from(path.as_str()));
    let response = next.run(request).await;
    requests.observe(
        &method,
        route.as_deref(),
        response.status(),
        started.elapsed(),
    );
    response
}

/// What a scrape reads besides the requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Gauges {
    /// Requests holding a load permit now, and the bound (`VECTISPIRE_MAX_CONCURRENT_REQUESTS`).
    pub in_flight: usize,
    pub max_in_flight: usize,
    /// Sign-ins in flight now, and their own bound (`crate::pipeline::reserved_bound`).
    pub sign_ins: (usize, usize),
    /// Agents' polls working now — arriving or looking at the queue —, and their own bound.
    pub agent_polls: (usize, usize),
    /// The most agents' polls admitted at once, working or waiting.
    pub max_waiting: usize,
    /// What the shedding refused since the start, and the agents' polls waiting without a permit.
    pub shedding: SheddingCounts,
    pub pool: PoolState,
    /// The queue and the agents; `None` when the database did not answer in time — **absent, never zero**: a
    /// queue said empty because it could not be read would silence the alert on a backed-up queue.
    pub database: Option<(ScanQueue, AgentCounts)>,
}

/// The whole page.
#[must_use]
pub(crate) fn render(requests: &Requests, gauges: &Gauges) -> String {
    let mut out = String::new();
    header(
        &mut out,
        "vectispire_build_info",
        "gauge",
        "The running version, as a label; always 1.",
    );
    let _ = writeln!(
        out,
        "vectispire_build_info{{version=\"{}\"}} 1",
        env!("CARGO_PKG_VERSION")
    );
    requests.render(&mut out);
    gauge(
        &mut out,
        "vectispire_http_requests_in_flight",
        "Requests holding a load permit now.",
        gauges.in_flight,
    );
    gauge(
        &mut out,
        "vectispire_http_max_in_flight",
        "Requests served at once before the next is shed (VECTISPIRE_MAX_CONCURRENT_REQUESTS).",
        gauges.max_in_flight,
    );
    gauge(
        &mut out,
        "vectispire_http_sign_ins_in_flight",
        "Sign-ins holding a permit of their own bound now.",
        gauges.sign_ins.0,
    );
    gauge(
        &mut out,
        "vectispire_http_max_sign_ins_in_flight",
        "Sign-ins served at once before the next is shed: an eighth of the general bound, at least four.",
        gauges.sign_ins.1,
    );
    gauge(
        &mut out,
        "vectispire_agent_polls_working",
        "Agent long polls arriving or looking at the queue now, holding a permit of their own bound.",
        gauges.agent_polls.0,
    );
    gauge(
        &mut out,
        "vectispire_agent_polls_max_working",
        "Agent long polls working at once before the next skips its look: an eighth of the general bound, at least four.",
        gauges.agent_polls.1,
    );
    // A counter by class, every class written from the start: a series that appears only with its first refusal
    // cannot be told from a scrape that lost it, and `rate()` misses its first increase.
    header(
        &mut out,
        "vectispire_http_requests_shed_total",
        "counter",
        "Requests answered 503 at once because their bound was full, by bound: general, sign_in, agent_poll (past the cap of waiting polls).",
    );
    for (class, value) in [
        ("general", gauges.shedding.general),
        ("sign_in", gauges.shedding.sign_in),
        ("agent_poll", gauges.shedding.agent_poll),
    ] {
        let _ = writeln!(
            out,
            "vectispire_http_requests_shed_total{{class=\"{class}\"}} {value}"
        );
    }
    header(
        &mut out,
        "vectispire_agent_poll_checks_skipped_total",
        "counter",
        "Looks at the queue a waiting agent poll skipped because its own bound was full; the poll waits on.",
    );
    let _ = writeln!(
        out,
        "vectispire_agent_poll_checks_skipped_total {}",
        gauges.shedding.skipped_checks
    );
    gauge(
        &mut out,
        "vectispire_agent_polls_waiting",
        "Agent long polls waiting now, holding no load permit.",
        gauges.shedding.waiting,
    );
    gauge(
        &mut out,
        "vectispire_agent_polls_max_waiting",
        "Agent long polls admitted at once, working or waiting, before the next is shed on arrival: sixteen per general permit.",
        gauges.max_waiting,
    );
    gauge(
        &mut out,
        "vectispire_db_pool_open_connections",
        "The database pool's open connections, in use or idle.",
        gauges.pool.open,
    );
    gauge(
        &mut out,
        "vectispire_db_pool_idle_connections",
        "The database pool's open connections that are free.",
        gauges.pool.idle,
    );
    gauge(
        &mut out,
        "vectispire_db_pool_max_connections",
        "The most connections the database pool opens.",
        gauges.pool.max,
    );
    gauge(
        &mut out,
        "vectispire_database_counts_up",
        "1 when the scan queue and the agents were read for this scrape, 0 when the database did not answer in time (their series are then absent).",
        u8::from(gauges.database.is_some()),
    );
    // Java 1.0's names where the measure is the same, so that its alerts keep reading after a switch.
    if let Some((queue, agents)) = gauges.database {
        gauge(
            &mut out,
            "vectispire_scans_queued",
            "Scans waiting for a worker (status pending), those waiting out a retry delay included.",
            queue.pending,
        );
        gauge(
            &mut out,
            "vectispire_scans_running",
            "Scans a worker holds (status scanning).",
            queue.scanning,
        );
        gauge(
            &mut out,
            "vectispire_agents_known",
            "Agents declared.",
            agents.known,
        );
        gauge(
            &mut out,
            "vectispire_agents_enabled",
            "Agents an administrator has enabled.",
            agents.enabled,
        );
        gauge(
            &mut out,
            "vectispire_agents_online",
            "Enabled agents heard from within the administration screen's online window (two minutes).",
            agents.online,
        );
    }
    out
}

/// `GET /actuator/prometheus`.
pub(crate) async fn scrape(State(state): State<AppState>, _scraper: Scraper) -> Exposition {
    let pipeline = &state.access.pipeline;
    let database = read_counts(&state).await;
    let gauges = Gauges {
        in_flight: pipeline.in_flight(),
        max_in_flight: pipeline.settings().max_in_flight.max(1),
        sign_ins: pipeline.sign_ins(),
        agent_polls: pipeline.agent_polls(),
        max_waiting: pipeline.max_waiting(),
        shedding: pipeline.shedding(),
        pool: state.db.pool_state(),
        database,
    };
    Exposition(render(pipeline.requests(), &gauges))
}

/// The page in Prometheus' text exposition format: a type of its own, so the API contract publishes its media
/// type ([`CONTENT_TYPE`]) instead of an untyped body.
#[derive(Debug)]
pub(crate) struct Exposition(pub String);

impl IntoResponse for Exposition {
    fn into_response(self) -> Response {
        let mut response = self.0.into_response();
        response
            .headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static(CONTENT_TYPE));
        response
    }
}

async fn read_counts(state: &AppState) -> Option<(ScanQueue, AgentCounts)> {
    let online_since = state.clock.now() - vectispire_domain::agent_admin::ONLINE_TTL;
    let read = async {
        tokio::try_join!(
            vectispire_storage::metrics::scan_queue(&state.db),
            vectispire_storage::metrics::agent_counts(&state.db, online_since),
        )
    };
    match tokio::time::timeout(DATABASE_READ_BOUND, read).await {
        Ok(Ok(counts)) => Some(counts),
        Ok(Err(error)) => {
            tracing::warn!(%error, "metrics: the scan queue and the agents could not be read");
            None
        }
        Err(_) => {
            tracing::warn!(
                bound = ?DATABASE_READ_BOUND,
                "metrics: the database did not answer in time"
            );
            None
        }
    }
}

fn header(out: &mut String, name: &str, kind: &str, help: &str) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} {kind}");
}

fn gauge(out: &mut String, name: &str, help: &str, value: impl std::fmt::Display) {
    header(out, name, "gauge", help);
    let _ = writeln!(out, "{name} {value}");
}

/// A label value as the text format reads one: a backslash, a double quote and a line feed escaped. A route
/// template holds none today; one that did must not end the label early and forge another.
fn escaped(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out
}

/// Microseconds as seconds, exactly: `1.5`, `0.000250`, `0`.
fn seconds(micros: u64) -> String {
    format!("{}.{:06}", micros / 1_000_000, micros % 1_000_000)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::body::Body;
    use axum::routing::get;
    use tower::ServiceExt as _;

    fn lines_of(page: &str, name: &str) -> Vec<String> {
        page.lines()
            .filter(|line| line.starts_with(name))
            .map(str::to_owned)
            .collect()
    }

    fn no_database() -> Gauges {
        Gauges {
            in_flight: 0,
            max_in_flight: 1,
            sign_ins: (0, 4),
            agent_polls: (0, 4),
            max_waiting: 16,
            shedding: SheddingCounts::default(),
            pool: PoolState::default(),
            database: None,
        }
    }

    /// The label is the template the router matched, through the very middleware the pipeline installs: the
    /// identifier in the path never reaches the page, and a path no route matches is one series whatever it is.
    #[tokio::test]
    async fn a_request_is_counted_under_its_route_template_never_its_path() {
        let requests = Arc::new(Requests::default());
        let app = Router::new()
            .route("/api/v1/repositories/{id}", get(|| async { "ok" }))
            .fallback(|| async { StatusCode::NOT_FOUND })
            .layer(axum::middleware::from_fn_with_state(
                Arc::clone(&requests),
                count,
            ));
        for path in [
            "/api/v1/repositories/4242",
            "/api/v1/repositories/secret-team-repo",
            "/nothing/acme-corp",
            "/nothing/globex",
        ] {
            let request = Request::builder()
                .uri(path)
                .body(Body::empty())
                .expect("request");
            app.clone().oneshot(request).await.expect("answer");
        }
        let page = render(&requests, &no_database());
        assert_eq!(
            lines_of(&page, "vectispire_http_requests_total{"),
            [
                "vectispire_http_requests_total{method=\"GET\",route=\"/api/v1/repositories/{id}\",status=\"200\"} 2",
                "vectispire_http_requests_total{method=\"GET\",route=\"<unmatched>\",status=\"404\"} 2",
            ]
        );
        for leaked in ["4242", "secret-team-repo", "acme-corp", "globex"] {
            assert!(!page.contains(leaked), "{leaked} reached the page");
        }
    }

    #[test]
    fn a_method_outside_the_standard_set_is_one_series() {
        let requests = Requests::default();
        for method in ["PROPFIND", "X-ANYTHING", "BREW"] {
            let method = Method::from_bytes(method.as_bytes()).expect("method");
            requests.observe(&method, None, StatusCode::NOT_FOUND, Duration::ZERO);
        }
        requests.observe(&Method::DELETE, Some("/a"), StatusCode::OK, Duration::ZERO);
        let page = render(&requests, &no_database());
        assert_eq!(
            lines_of(&page, "vectispire_http_requests_total{"),
            [
                "vectispire_http_requests_total{method=\"DELETE\",route=\"/a\",status=\"200\"} 1",
                "vectispire_http_requests_total{method=\"other\",route=\"<unmatched>\",status=\"404\"} 3",
            ]
        );
    }

    /// Prometheus reads a histogram's buckets as cumulative, `+Inf` equal to the count: a bucket holding only its
    /// own slice would make every quantile wrong.
    #[test]
    fn the_histogram_is_cumulative_with_its_sum_and_count() {
        let requests = Requests::default();
        for millis in [3, 7, 7, 400, 700_000] {
            requests.observe(
                &Method::GET,
                Some("/r"),
                StatusCode::OK,
                Duration::from_millis(millis),
            );
        }
        let page = render(&requests, &no_database());
        let bucket = |le: &str| {
            let prefix = format!(
                "vectispire_http_request_duration_seconds_bucket{{method=\"GET\",route=\"/r\",le=\"{le}\"}} "
            );
            page.lines()
                .find_map(|line| line.strip_prefix(&prefix))
                .map(str::to_owned)
        };
        assert_eq!(bucket("0.005").as_deref(), Some("1"));
        assert_eq!(bucket("0.01").as_deref(), Some("3"));
        assert_eq!(bucket("0.25").as_deref(), Some("3"));
        assert_eq!(bucket("0.5").as_deref(), Some("4"));
        assert_eq!(bucket("600").as_deref(), Some("4"));
        assert_eq!(bucket("+Inf").as_deref(), Some("5"));
        assert!(page.contains(
            "vectispire_http_request_duration_seconds_sum{method=\"GET\",route=\"/r\"} 700.417000\n"
        ));
        assert!(page.contains(
            "vectispire_http_request_duration_seconds_count{method=\"GET\",route=\"/r\"} 5\n"
        ));
        assert!(page.contains("# TYPE vectispire_http_request_duration_seconds histogram\n"));
    }

    /// The database's counts, when read, as gauges; when not, absent — and said absent — rather than zero.
    #[test]
    fn the_gauges_are_written_and_an_unread_queue_is_absent_not_empty() {
        let read = Gauges {
            in_flight: 3,
            max_in_flight: 1024,
            sign_ins: (1, 128),
            agent_polls: (2, 128),
            max_waiting: 16_384,
            shedding: SheddingCounts {
                general: 9,
                sign_in: 2,
                agent_poll: 1,
                skipped_checks: 5,
                waiting: 6,
            },
            pool: PoolState {
                open: 7,
                idle: 2,
                max: 16,
            },
            database: Some((
                ScanQueue {
                    pending: 12,
                    scanning: 4,
                },
                AgentCounts {
                    known: 5,
                    enabled: 4,
                    online: 3,
                },
            )),
        };
        let page = render(&Requests::default(), &read);
        for line in [
            "vectispire_http_requests_in_flight 3",
            "vectispire_http_max_in_flight 1024",
            "vectispire_http_sign_ins_in_flight 1",
            "vectispire_http_max_sign_ins_in_flight 128",
            "vectispire_agent_polls_working 2",
            "vectispire_agent_polls_max_working 128",
            "vectispire_agent_polls_max_waiting 16384",
            "vectispire_http_requests_shed_total{class=\"general\"} 9",
            "vectispire_http_requests_shed_total{class=\"sign_in\"} 2",
            "vectispire_http_requests_shed_total{class=\"agent_poll\"} 1",
            "vectispire_agent_poll_checks_skipped_total 5",
            "vectispire_agent_polls_waiting 6",
            "vectispire_db_pool_open_connections 7",
            "vectispire_db_pool_idle_connections 2",
            "vectispire_db_pool_max_connections 16",
            "vectispire_database_counts_up 1",
            "vectispire_scans_queued 12",
            "vectispire_scans_running 4",
            "vectispire_agents_known 5",
            "vectispire_agents_enabled 4",
            "vectispire_agents_online 3",
        ] {
            assert!(page.lines().any(|l| l == line), "{line} missing:\n{page}");
        }
        let unread = render(&Requests::default(), &no_database());
        assert!(
            unread
                .lines()
                .any(|l| l == "vectispire_database_counts_up 0")
        );
        for absent in ["vectispire_scans_", "vectispire_agents_"] {
            assert!(!unread.contains(absent), "{absent} written without a read");
        }
        // Every series is announced by its type, once.
        for page in [&page, &unread] {
            let samples: std::collections::BTreeSet<&str> = page
                .lines()
                .filter(|l| !l.starts_with('#'))
                .filter_map(|l| l.split(['{', ' ']).next())
                .map(|name| {
                    name.trim_end_matches("_bucket")
                        .trim_end_matches("_sum")
                        .trim_end_matches("_count")
                })
                .collect();
            for name in samples {
                let typed = format!("# TYPE {name} ");
                assert_eq!(page.matches(&typed).count(), 1, "{name}");
            }
        }
    }

    #[test]
    fn a_label_value_cannot_close_its_quotes() {
        assert_eq!(escaped(r#"/a"} 1\b"#), r#"/a\"} 1\\b"#);
        assert_eq!(escaped("a\nb"), "a\\nb");
    }

    #[test]
    fn seconds_are_exact() {
        assert_eq!(seconds(0), "0.000000");
        assert_eq!(seconds(250), "0.000250");
        assert_eq!(seconds(1_500_000), "1.500000");
    }

    #[test]
    fn only_the_configured_token_as_a_bearer_is_admitted() {
        let token = MetricsToken::new("m".repeat(MIN_TOKEN_LENGTH)).expect("token");
        let with = |value: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::AUTHORIZATION,
                HeaderValue::from_str(value).expect("header"),
            );
            headers
        };
        let right = format!("Bearer {}", "m".repeat(MIN_TOKEN_LENGTH));
        assert!(admitted(Some(&token), &with(&right)));
        assert!(!admitted(Some(&token), &with(&format!("{right}x"))));
        assert!(!admitted(Some(&token), &with("Bearer zsk_someapikey")));
        assert!(!admitted(
            Some(&token),
            &with(&format!("Basic {}", "m".repeat(MIN_TOKEN_LENGTH)))
        ));
        assert!(!admitted(Some(&token), &HeaderMap::new()));
        // No token configured: nothing opens it, the empty bearer included.
        assert!(!admitted(None, &with(&right)));
        assert!(!admitted(None, &with("Bearer ")));
    }

    #[test]
    fn a_short_token_is_refused() {
        assert_eq!(
            MetricsToken::new("m".repeat(MIN_TOKEN_LENGTH - 1)),
            Err(ShortToken(MIN_TOKEN_LENGTH - 1))
        );
        assert!(MetricsToken::new("m".repeat(MIN_TOKEN_LENGTH)).is_ok());
    }

    /// Never shown: the configuration's `Debug` is logged at every start.
    #[test]
    fn the_token_is_never_shown() {
        let token = MetricsToken::new("s".repeat(40)).expect("token");
        assert!(!format!("{token:?}").contains("ssss"));
    }
}
