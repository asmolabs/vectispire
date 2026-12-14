//! **The audit chain's head, stamped by a time-stamping authority and held against the log offline** — against a
//! real server (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL; fails without it) and an RFC 3161 authority made
//! in the test: its CA generated here, its replies signed here, served over HTTP on this machine.
//!
//! The control plane sends the head's statement through the pinned door, keeps the token only once it carries
//! the nonce sent and verifies against the pinned certificate, asks nothing while the head has not moved, and
//! serves the anchors to the audit log's readers. The offline verifier then holds an exported log against them:
//! intact, it verifies; with its newest entry deleted in the database, the anchor says so.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::too_many_lines)]

use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tower::ServiceExt as _;
use vectispire_crypto::timestamp::authority::Authority;
use vectispire_crypto::timestamp::der;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::evidence_bundle::{AuditLine, audit_lines};
use vectispire_domain::outbound::Policy;
use vectispire_domain::role::Role;
use vectispire_kernel::instant::Instant;
use vectispire_server::audit_anchoring::{AnchorSettings, Outcome, anchor_once, document};
use vectispire_server::clock::Clock;
use vectispire_server::{AppState, router};
use vectispire_storage::audit::Record;
use vectispire_storage::{Database, audit, fixtures, users};
use vectispire_verify::{AnchorStatus, Inputs, Kind, Verdict};

const GEN_TIME: &str = "20260601120000Z";

fn now() -> Instant {
    Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant")
}

async fn database(name: &str) -> Database {
    let url = std::env::var("VECTISPIRE_TEST_DB_URL").expect(
        "VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one",
    );
    fixtures::migrated_database(&url, &format!("vectispire_rust_anchor_{name}"))
        .await
        .expect("a fresh database")
}

/// A TSA on this machine: each POST's body handed to `answer`, its bytes sent back as a time-stamp reply.
struct Tsa {
    url: String,
    asked: Arc<AtomicUsize>,
}

impl Tsa {
    async fn start(answer: impl Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a port");
        let url = format!("http://{}/tsa", listener.local_addr().expect("address"));
        let asked = Arc::new(AtomicUsize::new(0));
        let (counter, answer) = (Arc::clone(&asked), Arc::new(answer));
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let (counter, answer) = (Arc::clone(&counter), Arc::clone(&answer));
                tokio::spawn(async move {
                    let mut read = Vec::new();
                    let mut buffer = [0_u8; 4096];
                    let (head_end, length) = loop {
                        let n = socket.read(&mut buffer).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        read.extend_from_slice(&buffer[..n]);
                        if let Some(end) = read.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&read[..end]).to_ascii_lowercase();
                            let length = head
                                .lines()
                                .find_map(|l| l.strip_prefix("content-length:"))
                                .and_then(|v| v.trim().parse::<usize>().ok())
                                .unwrap_or(0);
                            break (end + 4, length);
                        }
                    };
                    while read.len() < head_end + length {
                        let n = socket.read(&mut buffer).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        read.extend_from_slice(&buffer[..n]);
                    }
                    counter.fetch_add(1, Ordering::SeqCst);
                    let body = answer(&read[head_end..head_end + length]);
                    let head = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/timestamp-reply\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = socket.write_all(head.as_bytes()).await;
                    let _ = socket.write_all(&body).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        Self { url, asked }
    }

    fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }
}

/// An authority whose replies are honest.
async fn honest(authority: &Arc<Authority>) -> Tsa {
    let authority = Arc::clone(authority);
    Tsa::start(move |request| authority.reply(request, GEN_TIME).expect("a request")).await
}

fn settings(tsa: &Tsa, pinned: &Authority, policy: Policy) -> AnchorSettings {
    AnchorSettings {
        url: tsa.url.clone(),
        trusted: vec![pinned.ca_certificate().to_vec()],
        policy,
        interval: std::time::Duration::from_secs(60),
    }
}

fn instance(db: &Database, settings: Option<AnchorSettings>) -> AppState {
    AppState::builder(db.clone(), Clock::fixed(now()), Vec::new())
        .audit_anchoring(settings)
        .build()
        .expect("state")
}

async fn write(state: &AppState, what: &str) {
    state
        .audit(Record::new(
            AuditOperation::SettingUpdated,
            "settings",
            what,
        ))
        .await;
}

/// The log as the evidence bundle's section 02 writes it.
async fn exported(db: &Database) -> Vec<u8> {
    let lines: Vec<AuditLine> = audit::all_in_chain_order(db)
        .await
        .expect("log")
        .into_iter()
        .map(|e| AuditLine {
            id: e.uuid().expect("uuid"),
            description: e.description,
            operation_type: e.operation_type,
            resource_id: e.resource_id,
            timestamp: e.timestamp,
            user_id: e.user_id,
            ip_address: e.ip_address,
            user_agent: e.user_agent,
            previous_hash: e.previous_hash,
            entry_hash: e.entry_hash,
            erased_by: e.erased_by,
        })
        .collect();
    audit_lines(&lines).expect("lines")
}

async fn anchors_stored(db: &Database) -> i64 {
    fixtures::scalar(db, "select count(*) from t_audit_anchor")
        .await
        .expect("count")
}

#[tokio::test]
async fn the_head_is_stamped_verified_served_and_held_against_the_log() {
    let db = database("stamped").await;
    let authority = Arc::new(Authority::new("Anchoring").expect("authority"));
    let tsa = honest(&authority).await;
    let settings = settings(&tsa, &authority, Policy::InternalAllowed);
    let state = instance(&db, Some(settings.clone()));

    for n in 1..=3 {
        write(&state, &format!("setting {n} changed")).await;
    }
    let first = anchor_once(&state, &settings).await.expect("stamped");
    assert!(
        matches!(&first, Outcome::Anchored(stamp) if stamp.gen_time == "2026-06-01T12:00:00Z"),
        "{first:?}"
    );
    assert_eq!(tsa.asked(), 1);
    // Nothing moved: nothing asked.
    assert_eq!(anchor_once(&state, &settings).await, Ok(Outcome::Unchanged));
    assert_eq!(tsa.asked(), 1);
    write(&state, "setting 4 changed").await;
    assert!(matches!(
        anchor_once(&state, &settings).await,
        Ok(Outcome::Anchored(_))
    ));
    assert_eq!((tsa.asked(), anchors_stored(&db).await), (2, 2));

    // ---- served to the audit log's readers, refused to others.
    let router =
        router(state.clone(), None).layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))));
    let call = |token: Option<String>| {
        let router = router.clone();
        async move {
            let mut request = Request::builder()
                .method(Method::GET)
                .uri("/api/v1/audit-log/anchors");
            if let Some(token) = token {
                request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
            }
            let response = router
                .oneshot(request.body(Body::empty()).expect("request"))
                .await
                .expect("answer");
            let status = response.status();
            let bytes = response
                .into_body()
                .collect()
                .await
                .expect("body")
                .to_bytes();
            (status, bytes.to_vec())
        }
    };
    let auditor = signed_in(&router, &db, "auditor", Role::AuditReader).await;
    let user = signed_in(&router, &db, "user", Role::User).await;
    let (status, body) = call(Some(auditor)).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let served: Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(served["schema"], "vectispire-audit-anchors");
    assert_eq!(served["anchors"].as_array().map(Vec::len), Some(2));
    assert_eq!(served["anchors"][0]["chainedEntries"], 3);
    assert_eq!(served["anchors"][0]["genTime"], "2026-06-01T12:00:00Z");
    assert_eq!(call(Some(user)).await.0, StatusCode::FORBIDDEN);
    assert_eq!(call(None).await.0, StatusCode::UNAUTHORIZED);

    // ---- the log exported and its anchors verified offline, as an auditor does.
    let anchors = serde_json::to_vec(&document(&db).await.expect("anchors")).expect("json");
    let inputs = Inputs {
        tsa_certificates: vec![authority.ca_certificate().to_vec()],
        anchors: Some(anchors.clone()),
        ..Inputs::default()
    };
    let report = vectispire_verify::verify("audit.jsonl", &exported(&db).await, &inputs);
    assert_eq!(
        (report.kind, report.verdict),
        (Kind::AuditLog, Verdict::Valid),
        "{report:#?}"
    );
    assert!(
        report
            .anchors
            .iter()
            .all(|a| a.status == AnchorStatus::Verified),
        "{report:#?}"
    );

    // ---- someone with the database deletes the newest entries — the fourth setting and the sign-ins written
    // after it — so that what remains is a whole chain: it still holds, the second anchor does not.
    let log = audit::all_in_chain_order(&db).await.expect("log");
    let fourth = log
        .iter()
        .position(|e| e.description == "setting 4 changed")
        .expect("fourth");
    let mut deleted = 0;
    for entry in &log[fourth..] {
        deleted +=
            fixtures::execute_bound(&db, "delete from t_audit_log where id = ?", &[&entry.id])
                .await
                .expect("deleted");
    }
    assert!(deleted >= 1);
    let report = vectispire_verify::verify("audit.jsonl", &exported(&db).await, &inputs);
    assert!(report.first_broken_link.is_none(), "{report:#?}");
    assert_eq!(report.verdict, Verdict::Invalid, "{report:#?}");
    assert_eq!(
        report.anchors.iter().map(|a| a.status).collect::<Vec<_>>(),
        vec![AnchorStatus::Verified, AnchorStatus::Failed]
    );
}

async fn signed_in(router: &axum::Router, db: &Database, name: &str, role: Role) -> String {
    const PASSWORD: &str = "a long enough passphrase";
    let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
    users::insert(db, name, None, role, &hash, false, now())
        .await
        .expect("account");
    let request = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"username": name, "password": PASSWORD}).to_string(),
        ))
        .expect("request");
    let response = router.clone().oneshot(request).await.expect("answer");
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    fixtures::second_factor_proved(db, name)
        .await
        .expect("the second factor proved");
    serde_json::from_slice::<Value>(&bytes).expect("json")["token"]
        .as_str()
        .expect("token")
        .to_owned()
}

#[tokio::test]
async fn nothing_unverified_is_stored() {
    let db = database("refused").await;
    let pinned = Arc::new(Authority::new("Pinned").expect("authority"));
    let state = instance(&db, None);
    write(&state, "something happened").await;

    // An authority nobody pinned.
    let impostor = Arc::new(Authority::new("Pinned").expect("impostor"));
    let tsa = honest(&impostor).await;
    let failure = anchor_once(&state, &settings(&tsa, &pinned, Policy::InternalAllowed))
        .await
        .expect_err("refused");
    assert!(
        failure
            .0
            .contains("does not verify against the pinned certificate"),
        "{failure}"
    );

    // A token without the nonce sent: replayed, or meant for someone else.
    let replaying = Arc::clone(&pinned);
    let tsa = Tsa::start(move |request| {
        let fields = der::Tlv::whole(request)
            .and_then(|t| t.children())
            .expect("a request");
        let imprint = fields[1].children().expect("imprint")[1].value.to_vec();
        let token = replaying.stamp(&imprint, None, GEN_TIME);
        // Granted (status 0), the token beside it.
        der::sequence(&[&der::sequence(&[&der::small_integer(0)]), &token])
    })
    .await;
    let failure = anchor_once(&state, &settings(&tsa, &pinned, Policy::InternalAllowed))
        .await
        .expect_err("refused");
    assert!(failure.0.contains("nonce"), "{failure}");

    // A refusal, said with the TSA's words.
    let tsa = Tsa::start(|_| Authority::rejection("unaccepted policy")).await;
    let failure = anchor_once(&state, &settings(&tsa, &pinned, Policy::InternalAllowed))
        .await
        .expect_err("refused");
    assert!(failure.0.contains("unaccepted policy"), "{failure}");

    // The guard decides before anything is sent: a TSA on this machine under the public-only policy.
    let tsa = honest(&pinned).await;
    let failure = anchor_once(&state, &settings(&tsa, &pinned, Policy::PublicOnly))
        .await
        .expect_err("refused");
    assert_eq!(tsa.asked(), 0, "{failure}");

    assert_eq!(anchors_stored(&db).await, 0);
}

#[tokio::test]
async fn the_maintenance_the_binary_starts_anchors_the_chain() {
    let db = database("composition").await;
    let authority = Arc::new(Authority::new("Composed").expect("authority"));
    let tsa = honest(&authority).await;
    let state = instance(
        &db,
        Some(settings(&tsa, &authority, Policy::InternalAllowed)),
    );
    write(&state, "something happened").await;
    let jobs = vectispire_server::maintenance::spawn(&state);
    let mut stored = 0;
    for _ in 0..200 {
        stored = anchors_stored(&db).await;
        if stored > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    for job in jobs {
        job.handle.abort();
    }
    assert_eq!(
        stored, 1,
        "the started maintenance never anchored the chain"
    );
}
