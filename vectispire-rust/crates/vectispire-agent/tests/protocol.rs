//! The agent against a fake control plane: what it sends on each route, and what it decides from each
//! answer — Java's `AgentProtocolTest`, `AgentLoopTest`, `AgentLoopConcurrencyTest` and
//! `ExecutorWatchTest`, case by case. The same agent against the real server, on a real database, is
//! `vectispire-server/tests/agent_e2e.rs`.

#![expect(clippy::expect_used, clippy::unwrap_used)]

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use std::collections::{BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use vectispire_agent::agent::Agent;
use vectispire_agent::config::AgentConfig;
use vectispire_agent::protocol::ProtocolError;
use vectispire_crypto::attestation::{self, Report};
use vectispire_domain::agent::ExecutorTarget;
use vectispire_domain::plugins::PluginManifestExt;
use vectispire_domain::scan_artifacts::{ScanArtifacts, ScanDuration};
use vectispire_domain::task::{
    AgentTask, ImageReference, RepositoryTarget, ScanTask, Step, Target,
};
use vectispire_kernel::ids::AgentId;
use vectispire_scanning::executor::{
    Assignment, ExecutionError, Executor, Probe, Scripted, Supplies, SupplyError,
};

const SEED: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
const TOKEN: &str = "zsk_agent-key-0123456789";
const AGENT: &str = "6f1c1a52-6a0e-4a35-9a43-0d3c2b1a0001";

/// One answer the fake gives a poll.
struct Reply {
    status: StatusCode,
    body: Option<Value>,
    limit: Option<&'static str>,
}

/// A request as the fake received it.
#[derive(Clone, Debug)]
struct Seen {
    method: Method,
    path: String,
    headers: HeaderMap,
    body: Bytes,
}

impl Seen {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
}

struct Plane {
    hello: Mutex<(StatusCode, Value)>,
    sealing: Mutex<StatusCode>,
    claims: Mutex<VecDeque<Reply>>,
    heartbeat: Mutex<StatusCode>,
    failure: Mutex<(StatusCode, Value)>,
    seen: Mutex<Vec<Seen>>,
}

impl Plane {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            hello: Mutex::new((StatusCode::OK, hello_answer("local", 1))),
            sealing: Mutex::new(StatusCode::NO_CONTENT),
            claims: Mutex::default(),
            heartbeat: Mutex::new(StatusCode::NO_CONTENT),
            failure: Mutex::new((
                StatusCode::OK,
                json!({"retried": false, "attempt": 1, "maxAttempts": 3, "permanent": true, "retryAt": null}),
            )),
            seen: Mutex::default(),
        })
    }

    fn queue(&self, reply: Reply) {
        self.claims.lock().unwrap().push_back(reply);
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    fn calls(&self, method: &Method, suffix: &str) -> Vec<Seen> {
        self.seen()
            .into_iter()
            .filter(|s| s.method == *method && s.path.ends_with(suffix))
            .collect()
    }

    fn count(&self, method: &Method, suffix: &str) -> usize {
        self.calls(method, suffix).len()
    }
}

fn hello_answer(mode: &str, max_concurrent: i32) -> Value {
    json!({"id": AGENT, "name": "edge-1", "contractVersion": "1", "maxConcurrent": max_concurrent, "credentialsMode": mode})
}

async fn answer(
    State(plane): State<Arc<Plane>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = uri.path().to_owned();
    plane.seen.lock().unwrap().push(Seen {
        method: method.clone(),
        path: path.clone(),
        headers,
        body,
    });
    let json = |status: StatusCode, value: Value| (status, axum::Json(value)).into_response();
    match (method, path.as_str()) {
        (Method::POST, "/api/v1/agent/hello") => {
            let (status, value) = plane.hello.lock().unwrap().clone();
            json(status, value)
        }
        (Method::POST, "/api/v1/agent/sealing-key") => {
            (*plane.sealing.lock().unwrap()).into_response()
        }
        (Method::PUT, "/api/v1/agent/executors") => StatusCode::NO_CONTENT.into_response(),
        (Method::GET, "/api/v1/agent/jobs") => {
            let reply = plane.claims.lock().unwrap().pop_front();
            let Some(reply) = reply else {
                // Nothing queued: the long wait, shortened.
                tokio::time::sleep(Duration::from_millis(20)).await;
                return StatusCode::NO_CONTENT.into_response();
            };
            let mut response = match reply.body {
                Some(body) => json(reply.status, body),
                None => reply.status.into_response(),
            };
            if let Some(limit) = reply.limit {
                response
                    .headers_mut()
                    .insert("x-vectispire-max-concurrent", limit.parse().unwrap());
            }
            response
        }
        (Method::GET, path) if path.starts_with("/api/v1/agent/plugins/") => {
            json(StatusCode::OK, manifest())
        }
        (Method::GET, path) if path.starts_with("/api/v1/agent/rules/") => json(
            StatusCode::OK,
            json!({"contentHash": "abc123", "files": [{"path": "rule-0001.yaml", "originalName": "java/sqli.yaml", "content": "rules: []"}]}),
        ),
        (Method::POST, path) if path.ends_with("/heartbeat") => {
            (*plane.heartbeat.lock().unwrap()).into_response()
        }
        (Method::POST, path) if path.ends_with("/result") => {
            json(StatusCode::OK, json!({"accepted": true}))
        }
        (Method::POST, path) if path.ends_with("/failure") => {
            let (status, value) = plane.failure.lock().unwrap().clone();
            json(status, value)
        }
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn start(plane: &Arc<Plane>) -> String {
    let app = axum::Router::new()
        .fallback(answer)
        .with_state(plane.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
    format!("http://{address}")
}

fn config(url: &str, signing_key: Option<&str>) -> AgentConfig {
    let mut vars = vec![
        ("VECTISPIRE_AGENT_URL", url.to_owned()),
        ("VECTISPIRE_AGENT_TOKEN", TOKEN.to_owned()),
    ];
    if let Some(key) = signing_key {
        vars.push(("VECTISPIRE_AGENT_SIGNING_KEY", key.to_owned()));
    }
    let mut config = AgentConfig::from_lookup(
        &|n| vars.iter().find(|(k, _)| *k == n).map(|(_, v)| v.clone()),
        &|_| None,
    )
    .expect("config");
    // The floors protect an operator's configuration; a test runs the loop at its own pace.
    config.timing.claim_wait = Duration::from_secs(1);
    config.timing.retry_delay = Duration::from_millis(200);
    config.timing.heartbeat = Duration::from_millis(50);
    config
}

fn image_task(scan_id: i64, attempt: i32) -> Value {
    let task = AgentTask {
        scan_id,
        attempt,
        task: ScanTask::image(
            ImageReference {
                registry: None,
                image_name: "team/api".into(),
                tag: "1.0".into(),
            },
            None,
        ),
    };
    serde_json::to_value(task).unwrap()
}

fn repository_task(scan_id: i64, private_key: Option<&str>, rules: Option<&str>) -> Value {
    let task = AgentTask {
        scan_id,
        attempt: 1,
        task: ScanTask {
            asvs_excerpts: false,
            target: Target::Repository(RepositoryTarget {
                url: "https://git.example/team/api.git".into(),
                branch: "main".into(),
                sub_path: String::new(),
                private_key: private_key.map(Into::into),
                https: None,
            }),
            rules_hash: rules.map(str::to_owned),
            steps: [Step::Dependencies, Step::Sast].into(),
            plugins: Vec::new(),
        },
    };
    serde_json::to_value(task).unwrap()
}

fn task(body: Value, limit: Option<&'static str>) -> Reply {
    Reply {
        status: StatusCode::OK,
        body: Some(body),
        limit,
    }
}

/// The manifest the fake serves for any plugin.
fn manifest() -> Value {
    json!({"id": "licences", "name": "Licences", "image": "registry.example/licences@sha256:00", "languages": ["java"],
           "arguments": [], "output": "report.sarif", "exit_codes": [0], "network": false, "schema_version": "1"})
}

fn found_nothing() -> ScanArtifacts {
    ScanArtifacts {
        asvs_excerpts: None,
        sbom: None,
        project: None,
        languages: None,
        dependencies: Some(Vec::new()),
        secrets: None,
        iac: None,
        sast: None,
        api_endpoints: None,
        api_contracts: None,
        plugins: Vec::new(),
        failures: Vec::new(),
        duration: Some(ScanDuration::from_millis(1_234)),
        evidence: None,
    }
}

/// Completes once `until` holds of the plane — the agent's stop, in these tests.
async fn once(plane: Arc<Plane>, until: impl Fn(&Plane) -> bool) {
    while !until(&plane) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn serve<E: Executor>(
    agent: &Agent<E>,
    plane: &Arc<Plane>,
    until: impl Fn(&Plane) -> bool,
) -> Result<vectispire_agent::agent::Served, ProtocolError> {
    tokio::time::timeout(
        Duration::from_secs(20),
        agent.serve(once(plane.clone(), until)),
    )
    .await
    .expect("the agent stops")
}

fn pinned() -> String {
    attestation::public_key(SEED).expect("public key")
}

// ---- The hello and the sealing key. ----

#[tokio::test]
async fn the_hello_carries_the_contract_the_key_and_the_executors_then_the_signed_sealing_key() {
    let plane = Plane::new();
    *plane.hello.lock().unwrap() = (StatusCode::OK, hello_answer("delegated", 2));
    let url = start(&plane).await;
    let agent = Agent::new(
        &config(&url, Some(SEED)),
        Scripted::answering(Ok(found_nothing())),
        1_790_380_800_000,
    )
    .expect("agent");

    assert_eq!(agent.executor().adopted(), None);
    let identity = agent
        .announce("host-1", "linux", "1.0.0")
        .await
        .expect("announced");
    assert_eq!(identity.max_concurrent, 2);
    assert_eq!(agent.concurrency(), 2, "the row's limit, from the hello");
    // Told who it serves before any claim: Docker labels its containers with the id and sweeps what a
    // previous run of this agent left.
    assert_eq!(
        agent.executor().adopted(),
        Some(AgentId(AGENT.parse().unwrap()))
    );

    let hello = &plane.calls(&Method::POST, "/hello")[0];
    assert_eq!(hello.headers["authorization"], format!("Bearer {TOKEN}"));
    let body = hello.json();
    assert_eq!(body["contract_version"], "1");
    assert_eq!(body["scanner_engine"], "docker");
    assert_eq!(
        body["executors"],
        json!([{"kind": "docker", "available": true, "targets": ["repository", "container"], "detail": null}])
    );
    let sealing_key = body["sealing_public_key"]
        .as_str()
        .expect("the unsigned key, for an older control plane");
    assert!(vectispire_crypto::sealing::is_usable_public_key(
        sealing_key
    ));

    // Delegated: the same key, announced signed by the pinned seed for this agent and generation.
    let announced = plane.calls(&Method::POST, "/sealing-key");
    assert_eq!(announced.len(), 1);
    let announced = announced[0].json();
    assert_eq!(announced["public_key"], sealing_key);
    assert_eq!(announced["generation"], 1_790_380_800_000_i64);
    assert!(vectispire_crypto::sealing::verify_announcement(
        &pinned(),
        AgentId(AGENT.parse().unwrap()),
        1_790_380_800_000,
        sealing_key,
        announced["signature"].as_str()
    ));
}

#[tokio::test]
async fn a_local_agent_announces_no_sealing_key_and_a_mismatch_or_a_refused_key_is_named() {
    let plane = Plane::new();
    let url = start(&plane).await;
    let agent = Agent::new(
        &config(&url, Some(SEED)),
        Scripted::answering(Ok(found_nothing())),
        1,
    )
    .expect("agent");
    agent.announce("h", "linux", "1").await.expect("announced");
    assert_eq!(
        plane.count(&Method::POST, "/sealing-key"),
        0,
        "local: no credential, nothing to seal for"
    );

    *plane.hello.lock().unwrap() = (StatusCode::CONFLICT, json!({"detail": "Update the agent."}));
    let refused = agent.announce("h", "linux", "1").await;
    assert!(
        matches!(refused, Err(ProtocolError::ContractMismatch(ref d)) if d == "Update the agent."),
        "{refused:?}"
    );
    *plane.hello.lock().unwrap() = (StatusCode::UNAUTHORIZED, json!({}));
    assert!(matches!(
        agent.announce("h", "linux", "1").await,
        Err(ProtocolError::Unauthorized(_))
    ));
}

#[tokio::test]
async fn a_withheld_credential_announces_the_key_again_only_after_an_acceptance() {
    let withheld = || Reply {
        status: StatusCode::PRECONDITION_FAILED,
        body: Some(json!({"code": "credential-withheld", "detail": "withheld"})),
        limit: None,
    };
    for (sealing, announcements) in [
        (StatusCode::NO_CONTENT, 2),
        (StatusCode::PRECONDITION_FAILED, 1),
    ] {
        let plane = Plane::new();
        *plane.hello.lock().unwrap() = (StatusCode::OK, hello_answer("delegated", 1));
        *plane.sealing.lock().unwrap() = sealing;
        plane.queue(withheld());
        let url = start(&plane).await;
        let agent = Agent::new(
            &config(&url, Some(SEED)),
            Scripted::answering(Ok(found_nothing())),
            1,
        )
        .expect("agent");
        agent.announce("h", "linux", "1").await.expect("announced");
        serve(&agent, &plane, |p| p.count(&Method::GET, "/jobs") >= 2)
            .await
            .expect("served");
        assert_eq!(
            plane.count(&Method::POST, "/sealing-key"),
            announcements,
            "after a {sealing} announcement"
        );
    }
}

// ---- A scan, from the claim to the result. ----

#[tokio::test]
async fn a_claimed_scan_is_run_and_its_result_handed_back_signed_over_the_bytes_sent() {
    let plane = Plane::new();
    plane.queue(task(image_task(7, 1), Some("3")));
    let url = start(&plane).await;
    let agent = Agent::new(
        &config(&url, Some(SEED)),
        Scripted::answering(Ok(found_nothing())),
        1,
    )
    .expect("agent");

    let served = serve(&agent, &plane, |p| p.count(&Method::POST, "/result") == 1)
        .await
        .expect("served");

    assert_eq!(served.completed, 1);
    assert_eq!(
        agent.concurrency(),
        3,
        "the limit the claim's answer carried"
    );
    let result = &plane.calls(&Method::POST, "/result")[0];
    assert_eq!(result.path, "/api/v1/agent/jobs/7/result");
    assert_eq!(&result.body[..], found_nothing().to_body().as_bytes());
    assert_eq!(
        result.json()["dependencies"],
        json!([]),
        "ran, found nothing"
    );
    assert_eq!(result.json()["secrets"], Value::Null, "did not look");
    let signature = result.headers[attestation::HEADER].to_str().ok();
    assert!(attestation::verify(
        Report::Result,
        &pinned(),
        7,
        &result.body,
        signature
    ));
    assert_eq!(agent.executor().seen()[0].scan_id, 7);
}

#[tokio::test]
async fn an_agent_without_a_signing_key_sends_no_attestation() {
    let plane = Plane::new();
    plane.queue(task(image_task(7, 1), None));
    let url = start(&plane).await;
    let agent = Agent::new(
        &config(&url, None),
        Scripted::answering(Ok(found_nothing())),
        1,
    )
    .expect("agent");
    serve(&agent, &plane, |p| p.count(&Method::POST, "/result") == 1)
        .await
        .expect("served");
    assert!(
        !plane.calls(&Method::POST, "/result")[0]
            .headers
            .contains_key(attestation::HEADER)
    );
}

#[tokio::test]
async fn a_failed_run_is_reported_signed_scrubbed_and_with_its_kind_and_no_result_is_posted() {
    let plane = Plane::new();
    plane.queue(task(image_task(9, 2), None));
    let url = start(&plane).await;
    let failure = ExecutionError::permanent(format!(
        "the registry refused Bearer abc.def with the key {TOKEN}: manifest unknown"
    ));
    let agent = Agent::new(
        &config(&url, Some(SEED)),
        Scripted::answering(Err(failure)),
        1,
    )
    .expect("agent");

    let served = serve(&agent, &plane, |p| p.count(&Method::POST, "/failure") == 1)
        .await
        .expect("served");

    assert_eq!(served.failed, 1);
    assert_eq!(
        plane.count(&Method::POST, "/result"),
        0,
        "a failed run hands back no result"
    );
    let report = &plane.calls(&Method::POST, "/failure")[0];
    assert_eq!(report.path, "/api/v1/agent/jobs/9/failure");
    let body = report.json();
    assert_eq!(
        (&body["attempt"], &body["kind"]),
        (&json!(2), &json!("permanent"))
    );
    let reason = body["reason"].as_str().expect("reason");
    assert!(
        !reason.contains(TOKEN) && !reason.contains("abc.def"),
        "{reason}"
    );
    assert!(reason.ends_with("manifest unknown"), "{reason}");
    let signature = report.headers[attestation::HEADER].to_str().ok();
    assert!(attestation::verify(
        Report::Failure,
        &pinned(),
        9,
        &report.body,
        signature
    ));
    assert!(!attestation::verify(
        Report::Result,
        &pinned(),
        9,
        &report.body,
        signature
    ));
}

#[tokio::test]
async fn a_lost_lease_aborts_the_running_scan_and_hands_nothing_back() {
    let plane = Plane::new();
    *plane.heartbeat.lock().unwrap() = StatusCode::CONFLICT;
    plane.queue(task(image_task(11, 1), None));
    let url = start(&plane).await;
    let agent = Agent::new(
        &config(&url, None),
        Scripted::answering(Ok(found_nothing())).after(Duration::from_secs(60)),
        1,
    )
    .expect("agent");

    let started = std::time::Instant::now();
    let served = serve(&agent, &plane, |p| {
        p.count(&Method::POST, "/heartbeat") >= 1
    })
    .await
    .expect("served");

    assert_eq!(served.abandoned, 1);
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "aborted, not run to its end"
    );
    assert_eq!(plane.count(&Method::POST, "/result"), 0);
    assert_eq!(
        plane.count(&Method::POST, "/failure"),
        0,
        "a lost lease is not this agent's failure to report"
    );
}

#[tokio::test]
async fn a_missed_heartbeat_is_not_a_lost_lease() {
    let plane = Plane::new();
    *plane.heartbeat.lock().unwrap() = StatusCode::BAD_GATEWAY;
    plane.queue(task(image_task(12, 1), None));
    let url = start(&plane).await;
    let agent = Agent::new(
        &config(&url, None),
        Scripted::answering(Ok(found_nothing())).after(Duration::from_millis(400)),
        1,
    )
    .expect("agent");
    let served = serve(&agent, &plane, |p| p.count(&Method::POST, "/result") == 1)
        .await
        .expect("served");
    assert!(
        plane.count(&Method::POST, "/heartbeat") >= 2,
        "it kept beating"
    );
    assert_eq!(served.completed, 1);
}

#[tokio::test]
async fn a_credential_in_the_clear_is_refused_as_permanent_and_never_run() {
    let plane = Plane::new();
    plane.queue(task(
        repository_task(
            13,
            Some("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----"),
            None,
        ),
        None,
    ));
    let url = start(&plane).await;
    let agent = Agent::new(
        &config(&url, Some(SEED)),
        Scripted::answering(Ok(found_nothing())),
        1,
    )
    .expect("agent");
    serve(&agent, &plane, |p| p.count(&Method::POST, "/failure") == 1)
        .await
        .expect("served");
    let body = plane.calls(&Method::POST, "/failure")[0].json();
    assert_eq!(body["kind"], "permanent");
    assert!(
        body["reason"]
            .as_str()
            .unwrap()
            .starts_with("A deployment key arrived unsealed"),
        "{body}"
    );
    assert!(!body["reason"].as_str().unwrap().contains("AAAA"));
    assert!(
        agent.executor().seen().is_empty(),
        "never handed to the executor"
    );
}

#[tokio::test]
async fn a_rule_set_is_fetched_once_for_every_scan_that_names_its_hash() {
    let plane = Plane::new();
    plane.queue(task(repository_task(14, None, Some("abc123")), None));
    plane.queue(task(repository_task(15, None, Some("abc123")), None));
    let url = start(&plane).await;
    let agent = Agent::new(
        &config(&url, None),
        Scripted::answering(Ok(found_nothing())).fetching_rules(),
        1,
    )
    .expect("agent");
    serve(&agent, &plane, |p| p.count(&Method::POST, "/result") == 2)
        .await
        .expect("served");
    assert_eq!(plane.count(&Method::GET, "/rules/abc123"), 1);
    let seen = agent.executor().seen();
    assert_eq!(
        seen.iter().map(|s| s.rule_files).collect::<Vec<_>>(),
        [Some(1), Some(1)]
    );
}

#[tokio::test]
async fn a_failed_claim_waits_before_the_next() {
    let plane = Plane::new();
    plane.queue(Reply {
        status: StatusCode::INTERNAL_SERVER_ERROR,
        body: Some(json!({"detail": "boom"})),
        limit: None,
    });
    plane.queue(task(image_task(16, 1), None));
    let url = start(&plane).await;
    let agent = Agent::new(
        &config(&url, None),
        Scripted::answering(Ok(found_nothing())),
        1,
    )
    .expect("agent");
    let started = std::time::Instant::now();
    serve(&agent, &plane, |p| p.count(&Method::POST, "/result") == 1)
        .await
        .expect("served");
    assert!(
        started.elapsed() >= Duration::from_millis(200),
        "the retry delay was waited"
    );
}

#[tokio::test]
async fn failed_claims_in_a_row_wait_longer_each_time() {
    let plane = Plane::new();
    for _ in 0..2 {
        plane.queue(Reply {
            status: StatusCode::SERVICE_UNAVAILABLE,
            body: Some(json!({"detail": "down"})),
            limit: None,
        });
    }
    plane.queue(task(image_task(21, 1), None));
    let url = start(&plane).await;
    let agent = Agent::new(
        &config(&url, None),
        Scripted::answering(Ok(found_nothing())),
        1,
    )
    .expect("agent");
    let started = std::time::Instant::now();
    serve(&agent, &plane, |p| p.count(&Method::POST, "/result") == 1)
        .await
        .expect("served");
    // 200 ms after the first failure, at least 400 after the second: a fixed delay would take 400 in all.
    assert!(
        started.elapsed() >= Duration::from_millis(600),
        "the second wait doubled: {:?}",
        started.elapsed()
    );
}

// ---- Stopping. ----

#[tokio::test]
async fn a_stop_waits_for_the_running_scan_to_be_handed_back() {
    let plane = Plane::new();
    plane.queue(task(image_task(17, 1), None));
    let url = start(&plane).await;
    let agent = Agent::new(
        &config(&url, None),
        Scripted::answering(Ok(found_nothing())).after(Duration::from_millis(500)),
        1,
    )
    .expect("agent");
    // Stopped as soon as the claim is answered: the scan is this agent's, and is run to its end.
    let served = serve(&agent, &plane, |p| p.count(&Method::GET, "/jobs") >= 1)
        .await
        .expect("served");
    assert_eq!(served.completed, 1);
    assert_eq!(plane.count(&Method::POST, "/result"), 1);
}

#[tokio::test]
async fn a_scan_still_running_at_the_drain_deadline_is_interrupted_and_reported_transient() {
    let plane = Plane::new();
    *plane.failure.lock().unwrap() = (
        StatusCode::OK,
        json!({"retried": true, "attempt": 2, "maxAttempts": 3, "permanent": false, "retryAt": null}),
    );
    plane.queue(task(image_task(19, 2), None));
    let url = start(&plane).await;
    let mut config = config(&url, Some(SEED));
    config.timing.drain = Duration::from_millis(300);
    // A step that would run for an hour: only the deadline ends it.
    let agent = Agent::new(
        &config,
        Scripted::answering(Ok(found_nothing())).after(Duration::from_secs(3600)),
        1,
    )
    .expect("agent");
    let started = std::time::Instant::now();
    // Stopped as soon as the claim is answered; the scan is then waited for, then interrupted.
    let served = serve(&agent, &plane, |p| p.count(&Method::GET, "/jobs") >= 1)
        .await
        .expect("served");
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "the stop is bounded by the deadline, not by the scan: {:?}",
        started.elapsed()
    );
    assert!(
        started.elapsed() >= Duration::from_millis(300),
        "the deadline was waited first"
    );
    assert_eq!(served.failed, 1, "{served:?}");
    assert_eq!(plane.count(&Method::POST, "/result"), 0, "no result");
    let reports = plane.calls(&Method::POST, "/failure");
    assert_eq!(
        reports.len(),
        1,
        "reported, so the control plane requeues it now"
    );
    assert_eq!(reports[0].path, "/api/v1/agent/jobs/19/failure");
    let body = reports[0].json();
    assert_eq!(
        (&body["attempt"], &body["kind"]),
        (&json!(2), &json!("transient"))
    );
    assert!(
        body["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("goes back to the queue")),
        "{body}"
    );
    assert!(attestation::verify(
        Report::Failure,
        &pinned(),
        19,
        &reports[0].body,
        reports[0].headers[attestation::HEADER].to_str().ok()
    ));
}

#[tokio::test]
async fn a_scan_that_ends_within_the_drain_deadline_is_handed_back_not_interrupted() {
    let plane = Plane::new();
    plane.queue(task(image_task(20, 1), None));
    let url = start(&plane).await;
    let mut config = config(&url, None);
    config.timing.drain = Duration::from_secs(5);
    let agent = Agent::new(
        &config,
        Scripted::answering(Ok(found_nothing())).after(Duration::from_millis(300)),
        1,
    )
    .expect("agent");
    let served = serve(&agent, &plane, |p| p.count(&Method::GET, "/jobs") >= 1)
        .await
        .expect("served");
    assert_eq!(served.completed, 1, "{served:?}");
    assert_eq!(plane.count(&Method::POST, "/failure"), 0);
    assert_eq!(plane.count(&Method::POST, "/result"), 1);
}

#[tokio::test]
async fn a_refused_key_stops_the_agent_once_its_running_scans_are_handed_back() {
    let plane = Plane::new();
    plane.queue(task(image_task(18, 1), Some("2")));
    plane.queue(Reply {
        status: StatusCode::UNAUTHORIZED,
        body: Some(json!({"detail": "This key was revoked."})),
        limit: None,
    });
    let url = start(&plane).await;
    let agent = Agent::new(
        &config(&url, None),
        Scripted::answering(Ok(found_nothing())).after(Duration::from_millis(300)),
        1,
    )
    .expect("agent");
    let stopped = serve(&agent, &plane, |_| false).await;
    assert!(
        matches!(stopped, Err(ProtocolError::Unauthorized(ref d)) if d == "This key was revoked."),
        "{stopped:?}"
    );
    assert_eq!(
        plane.count(&Method::POST, "/result"),
        1,
        "the running scan was handed back first"
    );
}

#[tokio::test]
async fn a_contract_no_longer_served_at_a_claim_stops_the_agent_rather_than_polling_for_ever() {
    let plane = Plane::new();
    let detail = "This agent last announced contract \"1\" and Vectispire serves contract 2 to 3, so no work is \
                  handed to it. Update the agent.";
    plane.queue(Reply {
        status: StatusCode::CONFLICT,
        body: Some(json!({"detail": detail})),
        limit: None,
    });
    let url = start(&plane).await;
    let agent = Agent::new(
        &config(&url, None),
        Scripted::answering(Ok(found_nothing())),
        1,
    )
    .expect("agent");
    let stopped = serve(&agent, &plane, |_| false).await;
    assert!(
        matches!(stopped, Err(ProtocolError::ContractMismatch(ref d)) if d == detail),
        "{stopped:?}"
    );
    assert_eq!(
        plane.count(&Method::GET, "/api/v1/agent/jobs"),
        1,
        "refused once, never polled again"
    );
}

// ---- The executors' reports. ----

/// An executor whose availability a test switches.
struct Switch(Arc<AtomicBool>);

impl Executor for Switch {
    fn kind(&self) -> &'static str {
        "docker"
    }

    async fn probe(&self) -> Probe {
        Probe {
            targets: BTreeSet::from([ExecutorTarget::Repository]),
            unavailable: (!self.0.load(Ordering::SeqCst))
                .then(|| "the daemon does not answer".to_owned()),
        }
    }

    async fn run(&self, _: &Assignment, _: &Supplies) -> Result<ScanArtifacts, ExecutionError> {
        Err(ExecutionError::transient("not run here"))
    }
}

#[tokio::test]
async fn the_executors_are_reported_when_what_they_can_run_changes_and_only_then() {
    let plane = Plane::new();
    let url = start(&plane).await;
    let mut config = config(&url, None);
    config.timing.executor_probe = Duration::from_millis(30);
    let available = Arc::new(AtomicBool::new(true));
    let agent = Agent::new(&config, Switch(available.clone()), 1).expect("agent");
    agent.announce("h", "linux", "1").await.expect("announced");

    // Several probes while nothing changes, then the daemon goes away.
    let switched = tokio::spawn({
        let plane = plane.clone();
        async move {
            once(plane.clone(), |p| p.count(&Method::GET, "/jobs") >= 4).await;
            let before = plane.count(&Method::PUT, "/executors");
            available.store(false, Ordering::SeqCst);
            before
        }
    });
    serve(&agent, &plane, |p| {
        p.count(&Method::PUT, "/executors") >= 1 && p.count(&Method::GET, "/jobs") >= 12
    })
    .await
    .expect("served");
    assert_eq!(
        switched.await.expect("joined"),
        0,
        "unchanged since the hello: nothing to say"
    );
    let reports = plane.calls(&Method::PUT, "/executors");
    assert_eq!(reports.len(), 1, "reported once, on the change");
    assert_eq!(
        reports[0].json(),
        json!({"executors": [{"kind": "docker", "available": false, "targets": ["repository"], "detail": "the daemon does not answer"}]})
    );
}

// ---- What an executor fetches. ----

/// The protocol's own refusal of what was served, carried through the scanning library's error whole.
fn mismatch<T>(fetched: &Result<T, SupplyError>) -> bool {
    matches!(
        fetched,
        Err(SupplyError::Source(error))
            if matches!(error.downcast_ref::<ProtocolError>(), Some(ProtocolError::Mismatch(_)))
    )
}

#[tokio::test]
async fn a_plugin_manifest_is_taken_only_when_it_hashes_to_the_digest_its_task_named() {
    use vectispire_domain::plugins::PluginManifest;
    use vectispire_domain::task::PluginRef;
    let plane = Plane::new();
    let url = start(&plane).await;
    let client =
        Arc::new(vectispire_agent::protocol::Client::new(&config(&url, None)).expect("client"));
    let supplies = Supplies::from_source(client);
    let served: PluginManifest = serde_json::from_value(manifest()).expect("a manifest");
    let named = |digest: &str| PluginRef {
        id: "licences".into(),
        digest: digest.to_owned(),
        runs_unsigned: false,
    };

    let digest = served.digest().to_string();
    let fetched = supplies
        .plugin(&named(&digest))
        .await
        .expect("the manifest named");
    assert_eq!(*fetched, served);
    supplies.plugin(&named(&digest)).await.expect("cached");
    assert_eq!(
        plane.count(&Method::GET, &format!("/plugins/licences/{digest}")),
        1,
        "fetched once"
    );

    let other = "f".repeat(64);
    let refused = supplies.plugin(&named(&other)).await;
    assert!(mismatch(&refused), "{refused:?}");
    // And a reference a path cannot carry is never sent.
    let before = plane.seen().len();
    assert!(mismatch(&supplies.plugin(&named("../../hello")).await));
    assert!(mismatch(&supplies.rules("../hello").await));
    assert_eq!(plane.seen().len(), before);
}
