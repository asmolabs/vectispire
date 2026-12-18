//! What a deployment sets beside the defaults, against a real server (`VECTISPIRE_TEST_DB_URL`, MySQL or
//! PostgreSQL): the trusted proxies (Java's `ClientAddressRoutesTest`), each integration key's budget, the
//! password throttle counted in the database by every instance and the clients known to an account (Java's
//! `AuthService.login`), the audit mirror (`AuditMirrorTest`) and the encryption census
//! (`EncryptionCensusRoutesTest`). Fails without the URL: a suite that skips itself reports green having
//! checked nothing.

#![allow(clippy::expect_used, clippy::too_many_lines)]

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use base64::Engine as _;
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::net::SocketAddr;
use tower::ServiceExt as _;
use vectispire_crypto::totp::code_at;
use vectispire_crypto::{Context, EncryptionKey};
use vectispire_domain::client_address::TrustedProxies;
use vectispire_domain::login_throttle::SignInLimits;
use vectispire_domain::role::Role;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_server::audit_mirror::FileMirror;
use vectispire_server::clock::Clock;
use vectispire_server::controls::Controls;
use vectispire_server::{AppState, router};
use vectispire_storage::fixtures::{self, OwnedKey};
use vectispire_storage::{Database, users};

const PASSWORD: &str = "a long enough passphrase";
/// The balancer in front of the control plane, as the tests' peer.
const BALANCER: [u8; 4] = [10, 0, 0, 1];

fn now() -> Instant {
    Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant")
}

fn key(seed: u8) -> EncryptionKey {
    EncryptionKey::derive(&base64::engine::general_purpose::STANDARD.encode([seed; 32]))
        .expect("key")
}

struct Reply {
    status: StatusCode,
    body: Value,
    text: String,
}

impl Reply {
    fn code(&self) -> &str {
        self.body["code"].as_str().unwrap_or("")
    }
}

#[derive(Clone)]
struct App {
    router: Router,
    db: Database,
}

async fn database(name: &str) -> Database {
    let url = std::env::var("VECTISPIRE_TEST_DB_URL")
        .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
    fixtures::migrated_database(&url, &format!("vectispire_rust_controls_{name}"))
        .await
        .expect("a fresh database")
}

impl App {
    /// An instance on `db` with `controls`, its peer the balancer — and the sign-in doors' per-address bucket
    /// opened wide, so that what is tested is the throttle behind it.
    fn on(db: &Database, keys: Vec<EncryptionKey>, controls: Controls) -> Self {
        let state = AppState::builder(db.clone(), Clock::fixed(now()), keys)
            .sign_in_bucket(vectispire_server::sign_in_bucket::SignInBucket::new(
                10_000,
                Duration::minutes(1),
            ))
            .controls(controls)
            .build()
            .expect("state");
        let router = router(state, None).layer(MockConnectInfo(SocketAddr::from((BALANCER, 4242))));
        Self {
            router,
            db: db.clone(),
        }
    }

    async fn account(&self, name: &str, role: Role) -> i64 {
        let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
        users::insert(&self.db, name, None, role, &hash, false, now())
            .await
            .expect("account")
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        forwarded: &[&str],
        body: Option<Value>,
    ) -> Reply {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::USER_AGENT, "controls-test");
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        for line in forwarded {
            request = request.header("X-Forwarded-For", *line);
        }
        let request = match body {
            Some(body) => request
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string())),
            None => request.body(Body::empty()),
        }
        .expect("request");
        let response = self
            .router
            .clone()
            .oneshot(request)
            .await
            .expect("response");
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        Reply {
            status,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            text: String::from_utf8_lossy(&bytes).into_owned(),
        }
    }

    async fn login(&self, name: &str, password: &str, client: &str) -> Reply {
        self.login_with(name, password, client, None).await
    }

    async fn login_with(
        &self,
        name: &str,
        password: &str,
        client: &str,
        code: Option<&str>,
    ) -> Reply {
        let mut body = json!({"username": name, "password": password});
        if let Some(code) = code {
            body["mfa_code"] = json!(code);
        }
        self.send(
            Method::POST,
            "/api/v1/auth/login",
            None,
            &[client],
            Some(body),
        )
        .await
    }

    async fn token(&self, name: &str, client: &str) -> String {
        let reply = self.login(name, PASSWORD, client).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
        // An administrator administers only on a session that proved a second factor (ASVS V6.3.3).
        vectispire_storage::fixtures::second_factor_proved(&self.db, name)
            .await
            .expect("the second factor proved");
        reply.body["token"].as_str().expect("token").to_owned()
    }

    async fn addresses(&self, operation: &str) -> Vec<String> {
        fixtures::texts(
            &self.db,
            &format!(
                "select coalesce(ip_address, '-') from t_audit_log where operation_type = '{operation}' order by `timestamp`, id"
            ),
        )
        .await
        .expect("addresses")
    }

    async fn descriptions(&self, operation: &str) -> Vec<String> {
        fixtures::texts(
            &self.db,
            &format!(
                "select description from t_audit_log where operation_type = '{operation}' order by `timestamp`, id"
            ),
        )
        .await
        .expect("descriptions")
    }
}

fn trusting(setting: &str) -> Controls {
    Controls {
        trusted_proxies: TrustedProxies::parse(setting).expect("a setting"),
        ..Controls::default()
    }
}

// ---- trusted proxies ------------------------------------------------------------------------------------

/// The audit trail behind a proxy names the client, not the proxy — Java's `ClientAddressRoutesTest`: an
/// action, a refusal the chain audits, and a proxy that appends its hop as a line of its own with the
/// client's port after a line the client wrote.
#[tokio::test]
async fn behind_a_trusted_proxy_the_audit_names_the_client() {
    let db = database("proxied").await;
    let app = App::on(&db, vec![key(1)], trusting("10.0.0.0/8"));
    app.account("reader", Role::User).await;
    let token = app.token("reader", "203.0.113.50").await;
    assert_eq!(app.addresses("LOGIN_SUCCESS").await, ["203.0.113.50"]);

    let refused = app
        .send(
            Method::GET,
            "/api/v1/users",
            Some(&token),
            &["203.0.113.50"],
            None,
        )
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.text);
    let second_line = app
        .send(
            Method::GET,
            "/api/v1/users",
            Some(&token),
            &["198.51.100.66", "203.0.113.51:51234"],
            None,
        )
        .await;
    assert_eq!(second_line.status, StatusCode::FORBIDDEN);
    assert_eq!(
        app.addresses("ACCESS_DENIED").await,
        ["203.0.113.50", "203.0.113.51"],
        "the hop the trusted proxy wrote, its port dropped — never the line the client wrote first"
    );
}

/// With no proxy trusted — the shipped default — the header is anybody's, and the peer is the client.
#[tokio::test]
async fn without_a_trusted_proxy_the_header_chooses_nothing() {
    let db = database("unproxied").await;
    let app = App::on(&db, vec![key(1)], Controls::default());
    app.account("reader", Role::User).await;
    app.token("reader", "203.0.113.50").await;
    assert_eq!(app.addresses("LOGIN_SUCCESS").await, ["10.0.0.1"]);

    // And a proxy trusted is believed only as far as it is trusted: a peer outside the range is the client.
    let elsewhere = App::on(&db, vec![key(1)], trusting("192.168.0.0/16"));
    elsewhere.token("reader", "203.0.113.77").await;
    assert_eq!(
        app.addresses("LOGIN_SUCCESS").await,
        ["10.0.0.1", "10.0.0.1"]
    );
}

/// The sign-in doors' bucket counts the client the proxy names: ten a minute each, and a client's flood
/// does not shut the next one out — behind the balancer, everyone used to share one bucket.
#[tokio::test]
async fn behind_a_trusted_proxy_each_client_has_its_own_bucket() {
    let db = database("bucket").await;
    let state = AppState::builder(db.clone(), Clock::fixed(now()), vec![key(1)])
        .controls(trusting("10.0.0.0/8"))
        .build()
        .expect("state");
    let app = App {
        router: router(state, None).layer(MockConnectInfo(SocketAddr::from((BALANCER, 4242)))),
        db: db.clone(),
    };
    // A name each time: the password throttle's five a name from one client stays out of the way.
    for attempt in 0..10 {
        let refused = app
            .login(&format!("nobody{attempt}"), "wrong", "203.0.113.60")
            .await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{}", refused.text);
    }
    let flooded = app.login("nobody10", "wrong", "203.0.113.60").await;
    assert_eq!(
        flooded.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        flooded.text
    );
    assert!(
        flooded.body["detail"]
            .as_str()
            .is_some_and(|d| d.contains("Too many login attempts")),
        "the bucket's refusal: {}",
        flooded.text
    );
    let next = app.login("nobody11", "wrong", "203.0.113.61").await;
    assert_eq!(
        next.status,
        StatusCode::UNAUTHORIZED,
        "another client: {}",
        next.text
    );
}

// ---- each integration key's budget ------------------------------------------------------------------------

/// `VECTISPIRE_API_KEY_REQUESTS_PER_MINUTE`: the budget is the deployment's, not a constant.
#[tokio::test]
async fn an_api_key_is_held_to_the_configured_budget() {
    let db = database("key_budget").await;
    let app = App::on(
        &db,
        vec![key(1)],
        Controls {
            api_key_requests_per_minute: 3,
            ..Controls::default()
        },
    );
    let owner = app.account("pipeline", Role::User).await;
    let secret = format!("zsk_{:x<43}", "budget");
    let hash = vectispire_crypto::hash_password_with(&secret, 64, 1, 1).expect("hash");
    fixtures::owned_key(
        &db,
        &OwnedKey {
            id: &uuid::Uuid::new_v4().to_string(),
            name: "budget",
            prefix: &secret[..12],
            hash: &hash,
            scopes: "read",
            owner: Some(owner),
            target: None,
            expires_at: None,
        },
        now(),
    )
    .await
    .expect("key");
    for _ in 0..3 {
        let read = app
            .send(Method::GET, "/api/v1/containers", Some(&secret), &[], None)
            .await;
        assert_eq!(read.status, StatusCode::OK, "{}", read.text);
    }
    let refused = app
        .send(Method::GET, "/api/v1/containers", Some(&secret), &[], None)
        .await;
    assert_eq!(
        refused.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        refused.text
    );
    assert_eq!(refused.code(), "rate-limited");
}

// ---- the password throttle, in the database --------------------------------------------------------------

/// Two instances behind one balancer count the same failures: five from one client, spread across both,
/// and the sixth is refused by either — counted in each process, it was admitted.
#[tokio::test]
async fn two_instances_count_the_same_failures() {
    let db = database("shared_throttle").await;
    let first = App::on(&db, vec![key(1)], trusting("10.0.0.0/8"));
    let second = App::on(&db, vec![key(1)], trusting("10.0.0.0/8"));
    first.account("alice", Role::User).await;
    for attempt in 0..5 {
        let instance = if attempt % 2 == 0 { &first } else { &second };
        let refused = instance.login("alice", "wrong", "203.0.113.9").await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{}", refused.text);
    }
    for instance in [&first, &second] {
        let throttled = instance.login("alice", PASSWORD, "203.0.113.9").await;
        assert_eq!(
            throttled.status,
            StatusCode::TOO_MANY_REQUESTS,
            "{}",
            throttled.text
        );
        assert_eq!(throttled.code(), "rate-limited");
    }
    // Another client is not locked out of the account by this one's mistakes.
    let elsewhere = second.login("alice", PASSWORD, "203.0.113.10").await;
    assert_eq!(elsewhere.status, StatusCode::OK, "{}", elsewhere.text);
    assert_eq!(
        fixtures::scalar(
            &db,
            "select count(*) from t_login_attempt where counter_key like 'login:account:%'"
        )
        .await
        .expect("count"),
        5,
        "the five failures stay in the account's budget across clients; the success counted none"
    );
}

/// The account's budget across clients is spent by guesses from many addresses; a client the owner signed
/// in from goes on to the password, any other is refused `account-throttled` before any derivation — its
/// right password included, since the answer must not tell right from wrong.
#[tokio::test]
async fn past_the_budget_only_a_known_client_reaches_the_password() {
    let db = database("known_clients").await;
    let limits = Controls {
        sign_in: SignInLimits::new(5, 3, 20, None),
        ..trusting("10.0.0.0/8")
    };
    let app = App::on(&db, vec![key(1)], limits);
    app.account("owner", Role::User).await;
    app.token("owner", "198.51.100.1").await;

    for guesser in ["203.0.113.1", "203.0.113.2", "203.0.113.3"] {
        let wrong = app.login("owner", "guess", guesser).await;
        assert_eq!(wrong.status, StatusCode::UNAUTHORIZED, "{}", wrong.text);
    }
    let spent = app.login("owner", "guess", "203.0.113.4").await;
    assert_eq!(
        spent.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        spent.text
    );
    assert_eq!(spent.code(), "account-throttled");
    let right_elsewhere = app.login("owner", PASSWORD, "203.0.113.5").await;
    assert_eq!(
        right_elsewhere.code(),
        "account-throttled",
        "{}",
        right_elsewhere.text
    );

    let at_home = app.login("owner", PASSWORD, "198.51.100.1").await;
    assert_eq!(
        at_home.status,
        StatusCode::OK,
        "the owner's usual client: {}",
        at_home.text
    );
    // Two clients refused for one account, one entry: the clients are as many as the guesser has, and the
    // trail is chained and never purged.
    let blocked = app.descriptions("LOGIN_BLOCKED").await;
    assert_eq!(blocked.len(), 1, "{blocked:?}");
    assert!(
        blocked[0]
            .starts_with("Attempt refused: the account's sign-in budget across clients is spent (")
            && blocked[0].ends_with(
                "s to wait) (first in 10 min from any client for this account; more are counted, not recorded)"
            ),
        "{blocked:?}"
    );

    // A name no account holds meets the same budget, and no client is known to it.
    for guesser in ["203.0.113.1", "203.0.113.2", "203.0.113.3"] {
        app.login("ghost", "guess", guesser).await;
    }
    assert_eq!(
        app.login("ghost", "guess", "198.51.100.1").await.code(),
        "account-throttled"
    );
}

/// Past the budget, the second factor sent with the password opens the way from anywhere — and a wrong code
/// is the same refusal as a wrong password, at the same deadline.
#[tokio::test]
async fn past_the_budget_the_second_factor_opens_the_way() {
    let db = database("code_with_password").await;
    let limits = Controls {
        sign_in: SignInLimits::new(5, 3, 20, None),
        ..trusting("10.0.0.0/8")
    };
    let app = App::on(&db, vec![key(1)], limits);
    let owner = app.account("owner", Role::User).await;
    let secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    let sealed = vectispire_crypto::Keyring::from(key(1))
        .seal(secret, &Context::totp_secret(owner))
        .expect("seal");
    let codes = vectispire_crypto::Keyring::from(key(1))
        .seal("12345678", &Context::mfa_backup_codes(owner))
        .expect("seal");
    assert!(
        vectispire_storage::mfa::enable(
            &db,
            vectispire_kernel::ids::UserId(owner),
            &sealed,
            &codes,
            0,
            now()
        )
        .await
        .expect("enable")
    );
    for guesser in ["203.0.113.1", "203.0.113.2", "203.0.113.3"] {
        app.login("owner", "guess", guesser).await;
    }

    let started = std::time::Instant::now();
    let wrong_code = app
        .login_with("owner", PASSWORD, "203.0.113.9", Some("000000"))
        .await;
    assert_eq!(
        wrong_code.code(),
        "account-throttled",
        "{}",
        wrong_code.text
    );
    assert!(
        started.elapsed() >= std::time::Duration::from_secs(1),
        "at the deadline"
    );
    assert!(
        app.descriptions("LOGIN_FAILURE")
            .await
            .contains(&"Invalid MFA verification code sent with the password".to_owned())
    );

    let code = code_at(secret, now()).expect("code");
    let opened = app
        .login_with("owner", PASSWORD, "203.0.113.9", Some(&code))
        .await;
    assert_eq!(opened.status, StatusCode::OK, "{}", opened.text);
    assert!(
        opened.body["token"].is_string(),
        "a session, no second challenge: {}",
        opened.text
    );
    assert!(
        app.descriptions("LOGIN_SUCCESS").await.contains(
            &"Login succeeded with password and second factor, past the account's spent budget"
                .to_owned()
        )
    );
}

// ---- the audit mirror ------------------------------------------------------------------------------------

/// Every entry is appended to the mirror, and the deletion the chain cannot see — the newest entry, which
/// nobody descends from — is one subtraction; an entry inserted into the table alone is reported too.
#[tokio::test]
async fn the_mirror_sees_the_deletion_the_chain_cannot() {
    let db = database("mirror").await;
    let directory =
        std::env::temp_dir().join(format!("vectispire-mirror-{}", uuid::Uuid::new_v4()));
    let path = directory.join("nested").join("audit.ndjson");
    let mirrored = App::on(
        &db,
        vec![key(1)],
        Controls {
            audit_mirror: FileMirror::configured(path.to_str()),
            ..Controls::default()
        },
    );
    mirrored.account("auditor", Role::Auditor).await;
    let token = mirrored.token("auditor", "-").await;
    mirrored.login("auditor", "wrong", "-").await;

    let lines = std::fs::read_to_string(&path).expect("the mirror, in a directory it created");
    assert_eq!(lines.lines().count(), 2, "{lines}");
    let first: Value = serde_json::from_str(lines.lines().next().expect("a line")).expect("json");
    assert_eq!(first["operation"], "LOGIN_SUCCESS");
    assert_eq!(first["userId"], "auditor");
    assert_eq!(first["ipAddress"], "10.0.0.1");

    let verify = |app: &App| {
        let app = app.clone();
        let token = token.clone();
        async move {
            app.send(
                Method::GET,
                "/api/v1/audit-log/verify",
                Some(&token),
                &[],
                None,
            )
            .await
        }
    };
    let whole = verify(&mirrored).await;
    assert_eq!(whole.status, StatusCode::OK, "{}", whole.text);
    assert_eq!(
        (
            &whole.body["intact"],
            &whole.body["mirrored"],
            &whole.body["missingFromTable"],
            &whole.body["missingFromMirror"]
        ),
        (&json!(true), &json!(true), &json!(0), &json!(0)),
        "{}",
        whole.text
    );

    let newest = fixtures::texts(
        &db,
        "select id from t_audit_log order by `timestamp` desc, id desc",
    )
    .await
    .expect("ids");
    fixtures::execute_bound(
        &db,
        "delete from t_audit_log where id = ?",
        &[newest[0].trim()],
    )
    .await
    .expect("delete");
    let deleted = verify(&mirrored).await;
    assert_eq!(
        (
            &deleted.body["intact"],
            &deleted.body["broken"],
            &deleted.body["missingFromTable"]
        ),
        (&json!(false), &Value::Null, &json!(1)),
        "the chain alone still holds; the mirror knows: {}",
        deleted.text
    );
    // Without a mirror the comparison is not made — and says so.
    let plain = App::on(&db, vec![key(1)], Controls::default());
    let unmirrored = verify(&plain).await;
    assert_eq!(
        (&unmirrored.body["mirrored"], &unmirrored.body["intact"]),
        (&json!(false), &json!(true)),
        "{}",
        unmirrored.text
    );
    std::fs::remove_dir_all(&directory).ok();
}

// ---- the encryption census -------------------------------------------------------------------------------

/// Every sealed store is listed, to an administrator's session only, and a value still under a previous key
/// keeps the rotation open.
#[tokio::test]
async fn the_census_lists_every_store_and_a_rotation_in_progress() {
    let db = database("census").await;
    let before = App::on(&db, vec![key(1)], Controls::default());
    let carol = before.account("carol", Role::User).await;
    before.account("admin", Role::Admin).await;
    before.account("reader", Role::Auditor).await;
    // Carol's second factor sealed under the key about to be rotated.
    let sealed = vectispire_crypto::Keyring::from(key(1))
        .seal("JBSWY3DPEHPK3PXP", &Context::totp_secret(carol))
        .expect("seal");
    let codes = vectispire_crypto::Keyring::from(key(1))
        .seal("12345678", &Context::mfa_backup_codes(carol))
        .expect("seal");
    vectispire_storage::mfa::enable(
        &db,
        vectispire_kernel::ids::UserId(carol),
        &sealed,
        &codes,
        0,
        now(),
    )
    .await
    .expect("enable");

    let rotated = App::on(&db, vec![key(2), key(1)], Controls::default());
    let admin = rotated.token("admin", "-").await;
    let report = rotated
        .send(Method::GET, "/actuator/encryption", Some(&admin), &[], None)
        .await;
    assert_eq!(report.status, StatusCode::OK, "{}", report.text);
    let stores: Vec<&str> = report.body["stores"]
        .as_array()
        .expect("stores")
        .iter()
        .map(|s| s["store"].as_str().expect("name"))
        .collect();
    assert_eq!(
        stores,
        [
            "ASVS excerpts of scans",
            "Checklist suggestion exchanges",
            "Document signing key",
            "Forge connection tokens",
            "HTTPS clone tokens",
            "Inbound tracker webhook secret",
            "Notification webhook signing secret",
            "OpenAI API key",
            "Published document signing keys",
            "SIEM authorization header",
            "SSH deploy keys",
            "TOTP backup codes",
            "TOTP secrets",
            "Tracker access token",
        ]
    );
    assert_eq!(report.body["rotationFinished"], false);
    let totp = report.body["stores"]
        .as_array()
        .expect("stores")
        .iter()
        .find(|s| s["store"] == "TOTP secrets")
        .expect("TOTP secrets");
    assert_eq!(
        (&totp["previousKey"], &totp["current"], &totp["unreadable"]),
        (&json!(1), &json!(0), &json!(0))
    );

    // With the old key gone, the same value is unreadable — what the census exists to prevent.
    let removed = App::on(&db, vec![key(2)], Controls::default());
    let gone = removed
        .send(Method::GET, "/actuator/encryption", Some(&admin), &[], None)
        .await;
    let totp = gone.body["stores"]
        .as_array()
        .expect("stores")
        .iter()
        .find(|s| s["store"] == "TOTP secrets")
        .expect("TOTP secrets")
        .clone();
    assert_eq!(
        (&totp["unreadable"], &gone.body["rotationFinished"]),
        (&json!(1), &json!(true))
    );

    let reader = rotated.token("reader", "-").await;
    let refused = rotated
        .send(
            Method::GET,
            "/actuator/encryption",
            Some(&reader),
            &[],
            None,
        )
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.text);
    let anonymous = rotated
        .send(Method::GET, "/actuator/encryption", None, &[], None)
        .await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
}

/// Attempts sent together each write their failure before counting: however many arrive at once, at most
/// the ceiling are admitted (Java's `AuthService.reserve` — a check then a count let them all through).
#[tokio::test]
async fn attempts_sent_together_never_exceed_the_ceiling() {
    use vectispire_domain::login_throttle::{Ceilings, MAX_SECOND_FACTOR_FAILURES};
    let db = database("reservation_race").await;
    let throttle = std::sync::Arc::new(vectispire_server::throttle::LoginThrottle::default());
    let attempts: Vec<_> = (0..16)
        .map(|_| {
            let (db, throttle) = (db.clone(), std::sync::Arc::clone(&throttle));
            tokio::spawn(async move {
                throttle
                    .reserve(&db, &Ceilings::second_factor(7), now())
                    .await
                    .expect("reserved")
                    .admitted()
            })
        })
        .collect();
    let mut admitted = 0;
    for attempt in attempts {
        admitted += u32::from(attempt.await.expect("joined"));
    }
    assert!(
        admitted <= MAX_SECOND_FACTOR_FAILURES,
        "{admitted} admitted"
    );
    assert_eq!(
        fixtures::scalar(&db, "select count(*) from t_login_attempt")
            .await
            .expect("count"),
        // One row per counter the budget reads: the quarter of an hour's and the day's.
        i64::from(admitted) * 2,
        "every refused attempt took its rows back"
    );
}

/// Two sign-ins remembering one client at once are one record — the second insert's refusal by the primary
/// key is not an error — and a later sign-in refreshes it.
#[tokio::test]
async fn a_client_remembered_twice_at_once_is_one_record() {
    use vectispire_storage::login_attempts::{is_known_client, remember_client};
    let db = database("remember_race").await;
    let (first, second) = tokio::join!(
        remember_client(&db, "a-client-key", 7, now()),
        remember_client(&db, "a-client-key", 7, now()),
    );
    first.expect("first");
    second.expect("second");
    remember_client(&db, "a-client-key", 7, now() + Duration::days(20))
        .await
        .expect("refreshed");
    assert_eq!(
        fixtures::scalar(&db, "select count(*) from t_sign_in_client")
            .await
            .expect("count"),
        1
    );
    assert!(
        is_known_client(&db, "a-client-key", now() + Duration::days(10))
            .await
            .expect("known"),
        "refreshed past the first sign-in"
    );
    assert!(
        !is_known_client(&db, "a-client-key", now() + Duration::days(20))
            .await
            .expect("known"),
        "known only after `after`, strictly"
    );
}
