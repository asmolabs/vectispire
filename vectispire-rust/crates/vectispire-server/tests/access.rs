//! The second factor, the single sign-on hand-off, the account requests of four-eyes and a team's own
//! channel, against a real server (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL) — Java's
//! `MfaRoutesTest`, `MfaVerificationRoutesTest`, `MfaChallengeIsSharedTest`, `SessionExchangeRoutesTest`,
//! `AccountRequestsRoutesTest` and `TeamAdministrationService.setWebhook`'s refusals, carried. Fails
//! without the URL: a suite that skips itself reports green having checked nothing.

#![expect(clippy::expect_used, clippy::too_many_lines)]

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use base64::Engine as _;
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::net::SocketAddr;
use tower::ServiceExt as _;
use vectispire_crypto::totp::code_at;
use vectispire_crypto::{Context, EncryptionKey, open};
use vectispire_domain::account_admin;
use vectispire_domain::role::Role;
use vectispire_domain::session::Assurance;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_server::clock::Clock;
use vectispire_server::{AppState, router};
use vectispire_storage::fixtures;
use vectispire_storage::sessions::{self, Origin, Session};
use vectispire_storage::{Database, mfa, settings, users};

const PASSWORD: &str = "a long enough passphrase";

fn now() -> Instant {
    Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant")
}

fn key() -> EncryptionKey {
    EncryptionKey::derive(&base64::engine::general_purpose::STANDARD.encode([3_u8; 32]))
        .expect("key")
}

struct App {
    router: Router,
    db: Database,
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
    text: String,
}

impl Reply {
    fn detail(&self) -> &str {
        self.body["detail"].as_str().unwrap_or("")
    }

    fn code(&self) -> &str {
        self.body["code"].as_str().unwrap_or("")
    }
}

impl App {
    async fn new(name: &str, keys: Vec<EncryptionKey>) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_access_{name}"))
            .await
            .expect("a fresh database");
        Self::over(db, keys)
    }

    /// A control plane on `db` with `keys` — another instance of the same installation, or the same one after
    /// its key custody changed.
    fn over(db: Database, keys: Vec<EncryptionKey>) -> Self {
        let state = AppState::builder(db.clone(), Clock::fixed(now()), keys)
            // The per-address bucket (ten a minute, `tests/single_sign_on.rs`) would refuse the eleventh code
            // these cases send from one address in one instant: what they test is the account's and the
            // challenge's own budget behind it — Java's suite resets its limiter for the same reason.
            .sign_in_bucket(vectispire_server::sign_in_bucket::SignInBucket::new(
                10_000,
                vectispire_kernel::instant::Duration::minutes(1),
            ))
            .build()
            .expect("state");
        let router =
            router(state, None).layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 9], 4242))));
        Self { router, db }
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
        body: Option<Value>,
        cookie: Option<&str>,
    ) -> Reply {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::USER_AGENT, "access-test");
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        if let Some(cookie) = cookie {
            request = request.header(header::COOKIE, cookie);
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
        let headers = response.headers().clone();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        Reply {
            status,
            headers,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            text: String::from_utf8_lossy(&bytes).into_owned(),
        }
    }

    async fn post(&self, path: &str, token: Option<&str>, body: Value) -> Reply {
        self.send(Method::POST, path, token, Some(body), None).await
    }

    async fn get(&self, path: &str, token: &str) -> Reply {
        self.send(Method::GET, path, Some(token), None, None).await
    }

    async fn login(&self, name: &str) -> Reply {
        self.post(
            "/api/v1/auth/login",
            None,
            json!({"username": name, "password": PASSWORD}),
        )
        .await
    }

    async fn token(&self, name: &str) -> String {
        let reply = self.login(name).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
        // An administrator administers only on a session that proved a second factor (ASVS V6.3.3).
        vectispire_storage::fixtures::second_factor_proved(&self.db, name)
            .await
            .expect("the second factor proved");
        reply.body["token"].as_str().expect("token").to_owned()
    }

    /// The password step of an account with a factor: its challenge's token.
    async fn challenge(&self, name: &str) -> String {
        let reply = self.login(name).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
        assert_eq!(reply.body["mfa_required"], true, "{}", reply.text);
        assert_eq!(reply.body["token"], Value::Null);
        reply.body["mfa_token"]
            .as_str()
            .expect("mfa_token")
            .to_owned()
    }

    async fn verify(&self, challenge: &str, code: &str) -> Reply {
        self.post(
            "/api/v1/auth/mfa/verify",
            None,
            json!({"mfa_token": challenge, "code": code}),
        )
        .await
    }

    /// Enrols `name` through the routes: its secret, its backup codes, and the session it enrolled from.
    async fn enrol(&self, name: &str) -> (String, Vec<String>, String) {
        let token = self.token(name).await;
        let setup = self
            .post("/api/v1/auth/mfa/setup", Some(&token), json!({}))
            .await;
        let secret = setup.body["secret"].as_str().expect("secret").to_owned();
        let enabled = self
            .post(
                "/api/v1/auth/mfa/enable",
                Some(&token),
                json!({"password": PASSWORD, "secret": secret, "code": code_at(&secret, now()).expect("code")}),
            )
            .await;
        assert_eq!(enabled.status, StatusCode::OK, "{}", enabled.text);
        let codes = enabled.body["backupCodes"]
            .as_array()
            .expect("codes")
            .iter()
            .map(|c| c.as_str().expect("code").to_owned())
            .collect();
        (secret, codes, token)
    }

    async fn count(&self, sql: &str) -> i64 {
        fixtures::scalar(&self.db, sql).await.expect("count")
    }

    async fn audited(&self, operation: &str) -> Vec<(String, String)> {
        fixtures::pairs(
            &self.db,
            &format!(
                "select coalesce(resource_id, ''), description from t_audit_log where operation_type = '{operation}'
                  order by `timestamp`, id"
            ),
        )
        .await
        .expect("audit")
    }

    async fn descriptions(&self, operation: &str) -> Vec<String> {
        self.audited(operation)
            .await
            .into_iter()
            .map(|(_, d)| d)
            .collect()
    }
}

fn code(secret: &str, offset_seconds: i64) -> String {
    code_at(secret, now() + Duration::seconds(offset_seconds)).expect("code")
}

/// Enrolment asks for the password and a first code, seals what Java seals under Java's contexts, and the
/// code that proved it opens nothing after; the sign-in becomes two steps — the password opens no session
/// — a code opens one session and not two, a backup code once; disabling takes a current code.
#[tokio::test]
async fn enrolment_then_a_sign_in_in_two_steps() {
    let app = App::new("lifecycle", vec![key()]).await;
    let alice = app.account("alice", Role::User).await;
    let token = app.token("alice").await;

    let setup = app
        .post("/api/v1/auth/mfa/setup", Some(&token), json!({}))
        .await;
    assert_eq!(setup.status, StatusCode::OK, "{}", setup.text);
    let secret = setup.body["secret"].as_str().expect("secret").to_owned();
    assert_eq!(secret.len(), 32);
    assert_eq!(
        setup.body["qrCodeUri"],
        format!(
            "otpauth://totp/Vectispire:alice?secret={secret}&issuer=Vectispire&algorithm=SHA1&digits=6&period=30"
        )
    );
    assert_eq!(setup.body["issuer"], "Vectispire");
    let first = code(&secret, 0);

    // The password first, in Java's order and words.
    let missing = app
        .post(
            "/api/v1/auth/mfa/enable",
            Some(&token),
            json!({"secret": secret, "code": first}),
        )
        .await;
    assert_eq!(
        (missing.status, missing.detail()),
        (
            StatusCode::BAD_REQUEST,
            "The current password is required to enable MFA."
        )
    );
    let incomplete = app
        .post(
            "/api/v1/auth/mfa/enable",
            Some(&token),
            json!({"password": PASSWORD, "secret": secret}),
        )
        .await;
    assert_eq!(
        incomplete.detail(),
        "Secret and verification code are required."
    );
    let wrong = app
        .post(
            "/api/v1/auth/mfa/enable",
            Some(&token),
            json!({"password": "not the password", "secret": secret, "code": first}),
        )
        .await;
    assert_eq!(
        (wrong.status, wrong.detail()),
        (StatusCode::UNAUTHORIZED, "Current password is incorrect.")
    );
    assert!(
        app.descriptions("LOGIN_FAILURE")
            .await
            .contains(&"MFA enrolment refused: the current password was wrong".to_owned())
    );
    let bad_code = app
        .post(
            "/api/v1/auth/mfa/enable",
            Some(&token),
            json!({"password": PASSWORD, "secret": secret, "code": "000000"}),
        )
        .await;
    assert_eq!(
        (bad_code.status, bad_code.detail()),
        (StatusCode::BAD_REQUEST, "Invalid TOTP verification code.")
    );
    let no_key = app
        .post(
            "/api/v1/auth/mfa/enable",
            Some(&token),
            json!({"password": PASSWORD, "secret": "!!!", "code": first}),
        )
        .await;
    assert_eq!(no_key.detail(), "Invalid TOTP verification code.");
    let weak = app
        .post(
            "/api/v1/auth/mfa/enable",
            Some(&token),
            json!({"password": PASSWORD, "secret": "JBSWY3DPEHPK3PXP", "code": code("JBSWY3DPEHPK3PXP", 0)}),
        )
        .await;
    assert_eq!(
        (weak.status, weak.detail()),
        (
            StatusCode::BAD_REQUEST,
            "The secret is shorter than 128 bits: enrol with the one /mfa/setup handed out."
        )
    );

    let enabled = app
        .post(
            "/api/v1/auth/mfa/enable",
            Some(&token),
            json!({"password": PASSWORD, "secret": secret, "code": first}),
        )
        .await;
    assert_eq!(enabled.status, StatusCode::OK, "{}", enabled.text);
    assert_eq!(enabled.body["success"], true);
    let backups: Vec<String> = enabled.body["backupCodes"]
        .as_array()
        .expect("codes")
        .iter()
        .map(|c| c.as_str().expect("code").to_owned())
        .collect();
    assert_eq!(backups.len(), 8);
    assert!(
        app.descriptions("USER_UPDATED")
            .await
            .contains(&"MFA / TOTP enabled for user: alice".to_owned())
    );
    // Sealed as Java seals them, under the account's own contexts.
    let stored = mfa::factor(&app.db, vectispire_kernel::ids::UserId(alice))
        .await
        .expect("read")
        .expect("row");
    assert!(stored.enabled);
    let sealed_secret = stored.secret.expect("secret");
    assert!(sealed_secret.starts_with("v2:"));
    assert_eq!(
        open(&key(), &sealed_secret, &Context::totp_secret(alice))
            .as_ref()
            .map(vectispire_kernel::secret::Secret::expose),
        Some(secret.as_str())
    );
    assert_eq!(
        open(&key(), &sealed_secret, &Context::totp_secret(alice + 1)),
        None
    );
    assert_eq!(
        open(
            &key(),
            &stored.backup_codes.expect("codes"),
            &Context::mfa_backup_codes(alice)
        ),
        Some(vectispire_kernel::secret::Secret::new(backups.join(",")))
    );
    let again = app
        .post(
            "/api/v1/auth/mfa/enable",
            Some(&token),
            json!({"password": PASSWORD, "secret": secret, "code": code(&secret, 30)}),
        )
        .await;
    assert_eq!(
        again.detail(),
        "MFA is already enabled. Disable it with a current code before enrolling a new device."
    );
    let me = app.get("/api/v1/auth/me", &token).await;
    assert_eq!(me.body["mfaEnabled"], true);

    // The password step: a challenge, no session.
    let sessions_before = app
        .count(&format!(
            "select count(*) from t_session where user_id = {alice}"
        ))
        .await;
    let challenge = app.challenge("alice").await;
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_session where user_id = {alice}"
        ))
        .await,
        sessions_before,
        "the password alone opens no session"
    );
    assert!(
        app.descriptions("LOGIN_SUCCESS")
            .await
            .contains(&"Password accepted, second factor required".to_owned())
    );
    // The challenge is no bearer token.
    assert_eq!(
        app.get("/api/v1/auth/me", &challenge).await.status,
        StatusCode::UNAUTHORIZED
    );
    // The enrolment's code was seen: it opens nothing.
    let replayed = app.verify(&challenge, &first).await;
    assert_eq!(
        (replayed.status, replayed.detail()),
        (StatusCode::UNAUTHORIZED, "Invalid verification code.")
    );
    let next = code(&secret, 30);
    let verified = app.verify(&challenge, &format!(" {next} ")).await;
    assert_eq!(verified.status, StatusCode::OK, "{}", verified.text);
    assert_eq!(verified.body["mfa_required"], false);
    assert_eq!(verified.body["user"]["username"], "alice");
    let session = verified.body["token"].as_str().expect("token").to_owned();
    assert_eq!(
        app.get("/api/v1/auth/me", &session).await.status,
        StatusCode::OK
    );
    assert!(
        app.descriptions("LOGIN_SUCCESS")
            .await
            .contains(&"Signed in with MFA / TOTP: alice".to_owned())
    );
    // The challenge is spent, and the code too: a second sign-in cannot reuse it.
    assert_eq!(
        app.verify(&challenge, &next).await.detail(),
        "MFA challenge has expired or is invalid. Please sign in again."
    );
    let second = app.challenge("alice").await;
    assert_eq!(
        app.verify(&second, &next).await.status,
        StatusCode::UNAUTHORIZED,
        "a code opens one session, not two"
    );
    // A backup code opens one, once.
    let recovered = app.verify(&second, &backups[3]).await;
    assert_eq!(recovered.status, StatusCode::OK, "{}", recovered.text);
    assert!(
        app.descriptions("USER_UPDATED")
            .await
            .contains(&"Emergency backup recovery code used by: alice".to_owned())
    );
    let third = app.challenge("alice").await;
    assert_eq!(
        app.verify(&third, &backups[3]).await.status,
        StatusCode::UNAUTHORIZED
    );
    let left = open(
        &key(),
        &mfa::factor(&app.db, vectispire_kernel::ids::UserId(alice))
            .await
            .expect("read")
            .expect("row")
            .backup_codes
            .expect("codes"),
        &Context::mfa_backup_codes(alice),
    )
    .expect("open");
    assert_eq!(left.expose().split(',').count(), 7);
    assert!(!left.expose().contains(backups[3].as_str()));

    // Disabling asks for a code.
    let refused = app
        .post(
            "/api/v1/auth/mfa/disable",
            Some(&session),
            json!({"code": "123456"}),
        )
        .await;
    assert_eq!(
        (refused.status, refused.detail()),
        (
            StatusCode::BAD_REQUEST,
            "Invalid code or backup code. MFA could not be disabled."
        )
    );
    let disable_failures = app.audited("LOGIN_FAILURE").await;
    assert!(
        disable_failures
            .iter()
            .any(|(resource, _)| resource == &alice.to_string()),
        "refused mfa/disable was not audited: {disable_failures:?}"
    );
    let no_code = app
        .post("/api/v1/auth/mfa/disable", Some(&session), json!({}))
        .await;
    assert_eq!(
        no_code.detail(),
        "Verification code is required to disable MFA."
    );
    let disabled = app
        .post(
            "/api/v1/auth/mfa/disable",
            Some(&session),
            json!({"code": backups[0]}),
        )
        .await;
    assert_eq!(disabled.status, StatusCode::OK, "{}", disabled.text);
    assert_eq!(disabled.body, json!({"mfaEnabled": false}));
    let after = mfa::factor(&app.db, vectispire_kernel::ids::UserId(alice))
        .await
        .expect("read")
        .expect("row");
    assert!(!after.enabled && after.secret.is_none() && after.backup_codes.is_none());
    assert_eq!(
        app.login("alice").await.body["mfa_required"],
        false,
        "a password signs in again"
    );
}

/// A challenge dies after three codes; the account's budget of wrong codes — five, across challenges,
/// cleared by no password — then locks the second factor: the right code waits, and the password step
/// issues no challenge.
#[tokio::test]
async fn three_codes_a_challenge_five_an_account() {
    let app = App::new("budget", vec![key()]).await;
    app.account("bob", Role::User).await;
    let (secret, _, session) = app.enrol("bob").await;
    let right = code(&secret, 30);

    let first = app.challenge("bob").await;
    for wrong in ["000001", "000002", "000003"] {
        assert_eq!(
            app.verify(&first, wrong).await.detail(),
            "Invalid verification code.",
            "the same sentence whether or not the code destroyed the challenge"
        );
    }
    assert_eq!(
        app.count("select count(*) from t_mfa_challenge").await,
        0,
        "the third wrong code destroys the challenge"
    );
    assert_eq!(
        app.verify(&first, &right).await.detail(),
        "MFA challenge has expired or is invalid. Please sign in again.",
        "a fourth code has nothing to guess against"
    );
    let failures = app.descriptions("LOGIN_FAILURE").await;
    assert_eq!(
        failures.last().map(String::as_str),
        Some("MFA challenge destroyed after 3 invalid verification codes")
    );

    let second = app.challenge("bob").await;
    assert_eq!(
        app.verify(&second, "000004").await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.verify(&second, "000005").await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.descriptions("LOGIN_FAILURE")
            .await
            .last()
            .map(String::as_str),
        Some("Invalid MFA verification code attempt; second factor locked for this account")
    );
    let locked = app.verify(&second, &right).await;
    assert_eq!(
        locked.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        locked.text
    );
    assert!(locked.headers.contains_key(header::RETRY_AFTER));
    assert_eq!(
        app.verify(&second, &right).await.detail(),
        "MFA challenge has expired or is invalid. Please sign in again.",
        "the lockout takes the challenge with it"
    );
    let password = app.login("bob").await;
    assert_eq!(
        password.status,
        StatusCode::TOO_MANY_REQUESTS,
        "a locked second factor issues no challenge: {}",
        password.text
    );
    // Disabling spends the same budget: locked, even the right code waits.
    let disable = app
        .post(
            "/api/v1/auth/mfa/disable",
            Some(&session),
            json!({"code": code(&secret, 30)}),
        )
        .await;
    assert_eq!(
        disable.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        disable.text
    );
}

/// **Wrong codes are counted over a day too.** Five a quarter of an hour, for ever, is a few chances in a hundred
/// a month for whoever holds the password; twenty a day is the ceiling on that. The day's counter is not what a
/// right code clears — the owner signing in would hand the guesser a fresh day — and goes with the factor when an
/// administrator resets it, which is what an owner locked out by someone's guesses asks for.
#[tokio::test]
async fn wrong_codes_are_counted_over_a_day_and_a_right_one_does_not_clear_them() {
    use vectispire_domain::login_throttle::{
        MAX_SECOND_FACTOR_FAILURES_PER_LONG_WINDOW, second_factor_long_key,
    };
    use vectispire_storage::login_attempts;

    let app = App::new("long_budget", vec![key()]).await;
    let bob = app.account("bob", Role::User).await;
    let (secret, _, _) = app.enrol("bob").await;
    let long = "select count(*) from t_login_attempt where counter_key like 'login:mfa-long:%'";
    // All but two of the day's wrong codes, spread over hours: none is in the quarter of an hour's window.
    let earlier = i64::from(MAX_SECOND_FACTOR_FAILURES_PER_LONG_WINDOW) - 2;
    for hour in 1..=earlier {
        login_attempts::reserve(
            &app.db,
            &[second_factor_long_key(bob)],
            now() - Duration::minutes(55 * hour),
        )
        .await
        .expect("an earlier wrong code");
    }

    // A right code opens the session and leaves the day's count as it was.
    let challenge = app.challenge("bob").await;
    // The step after the one the enrolment spent: a code opens one thing, once.
    let opened = app.verify(&challenge, &code(&secret, 30)).await;
    assert_eq!(opened.status, StatusCode::OK, "{}", opened.text);
    assert_eq!(
        app.count(long).await,
        earlier,
        "a right code is no failure, and clears no day"
    );

    // Two more wrong ones reach the ceiling: the second factor is locked, said once in the trail and signalled.
    let challenge = app.challenge("bob").await;
    for wrong in ["000001", "000002"] {
        assert_eq!(
            app.verify(&challenge, wrong).await.status,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        app.descriptions("LOGIN_FAILURE")
            .await
            .last()
            .map(String::as_str),
        Some("Invalid MFA verification code attempt; second factor locked for this account")
    );
    let locked = app.verify(&challenge, &code(&secret, 60)).await;
    assert_eq!(
        locked.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        locked.text
    );
    let wait: i64 = locked.headers[header::RETRY_AFTER]
        .to_str()
        .expect("header")
        .parse()
        .expect("seconds");
    assert!(
        wait > 15 * 60,
        "the wait is the day's — until its oldest failure leaves it — not the quarter of an hour's: {wait}s"
    );
    assert_eq!(
        app.login("bob").await.status,
        StatusCode::TOO_MANY_REQUESTS,
        "a locked second factor issues no challenge"
    );

    // The reset takes the count with the factor.
    vectispire_storage::accounts::reset_second_factor(&app.db, bob, None, now(), &[])
        .await
        .expect("reset");
    assert_eq!(
        app.count("select count(*) from t_login_attempt where counter_key like 'login:mfa%'")
            .await,
        0
    );
    let reply = app.login("bob").await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
}

/// **A factor the key custody cannot open is an outage, never a wrong code**: the key that sealed it gone (as Vault
/// paused is, for a `vault:` value), every door that checks a code — the sign-in's second step, the removal, the
/// replacement — answers 503 naming the custody, counts nothing against the account or the challenge, records no
/// `LOGIN_FAILURE` and so signals no `MFA_FAILURE_CEILING`; and once the key is back, the same challenge opens
/// with the same code. Read as wrong codes, the outage locked the account out and told the SOC of a brute force.
#[tokio::test]
async fn an_unopenable_factor_is_an_outage_never_a_wrong_code() {
    let app = App::new("custody", vec![key()]).await;
    let alice = app.account("alice", Role::User).await;
    let (secret, backups, session) = app.enrol("alice").await;
    let challenge = app.challenge("alice").await;
    let before = stored_factor(&app, alice).await;
    let failures = app.descriptions("LOGIN_FAILURE").await.len();
    // Alice is the only account: every row is hers.
    const ATTEMPTS: &str = "select count(*) from t_login_attempt";
    let counted = app.count(ATTEMPTS).await;
    // The same installation, its key gone.
    let other =
        EncryptionKey::derive(&base64::engine::general_purpose::STANDARD.encode([4_u8; 32]))
            .expect("key");
    let outage = App::over(app.db.clone(), vec![other]);
    let custody = |reply: &Reply| {
        assert_eq!(
            reply.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            reply.text
        );
        assert_eq!(reply.code(), "unavailable");
        assert!(reply.detail().contains("key custody"), "{}", reply.text);
    };

    // More than the challenge's three tries and the account's five wrong codes: none of them counts.
    for _ in 0..6 {
        custody(&outage.verify(&challenge, &code(&secret, 30)).await);
    }
    custody(
        &outage
            .post(
                "/api/v1/auth/mfa/disable",
                Some(&session),
                json!({"code": code(&secret, 30)}),
            )
            .await,
    );
    let setup = outage
        .post("/api/v1/auth/mfa/setup", Some(&session), json!({}))
        .await;
    let new_secret = setup.body["secret"].as_str().expect("secret").to_owned();
    custody(
        &outage
            .post(
                "/api/v1/auth/mfa/replace",
                Some(&session),
                json!({"password": PASSWORD, "secret": new_secret, "code": code(&new_secret, 0), "currentCode": backups[0]}),
            )
            .await,
    );
    assert_eq!(
        stored_factor(&app, alice).await,
        before,
        "nothing removed, replaced or spent"
    );
    assert_eq!(
        app.descriptions("LOGIN_FAILURE").await.len(),
        failures,
        "no failure recorded"
    );
    assert_eq!(
        app.count("select count(*) from t_audit_log where description like '%locked%'")
            .await,
        0
    );
    assert_eq!(
        app.count(ATTEMPTS).await,
        counted,
        "nothing counted against the account"
    );
    assert_eq!(
        (
            app.count("select count(*) from t_mfa_challenge").await,
            app.count("select count(*) from t_mfa_challenge where attempts > 0")
                .await
        ),
        (1, 0),
        "the challenge alive, its tries given back"
    );

    // The key back: the same challenge, a code of the next step (the enrolment's own opens nothing), signed in.
    let signed_in = app.verify(&challenge, &code(&secret, 30)).await;
    assert_eq!(signed_in.status, StatusCode::OK, "{}", signed_in.text);
}

/// Disabling counts wrong codes against the account (Java's `disablingIsThrottledLikeSignIn`).
#[tokio::test]
async fn disabling_is_throttled_like_sign_in() {
    let app = App::new("disable", vec![key()]).await;
    app.account("kim", Role::User).await;
    let (secret, _, session) = app.enrol("kim").await;
    for attempt in 0..5 {
        let wrong = app
            .post(
                "/api/v1/auth/mfa/disable",
                Some(&session),
                json!({"code": format!("00000{attempt}")}),
            )
            .await;
        assert_eq!(wrong.status, StatusCode::BAD_REQUEST, "{}", wrong.text);
    }
    let locked = app
        .post(
            "/api/v1/auth/mfa/disable",
            Some(&session),
            json!({"code": code(&secret, 30)}),
        )
        .await;
    assert_eq!(
        locked.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        locked.text
    );
    assert_eq!(
        app.count("select count(*) from t_user where username = 'kim' and mfa_enabled = true")
            .await,
        1
    );
}

/// A session of `user` opened by the password alone, as one opened before the factor was enrolled is: its
/// bearer token.
async fn password_only_session(app: &App, user: i64) -> String {
    let issued = vectispire_crypto::issue_session_token().expect("token");
    sessions::insert(
        &app.db,
        &Session {
            token_hash: issued.hash.clone(),
            id: vectispire_crypto::issue_session_id().expect("id"),
            user_id: user,
            created_at: now(),
            last_seen_at: now(),
            expires_at: now() + Duration::hours(1),
            assurance: Assurance::Password,
        },
        Origin {
            user_agent: None,
            ip_address: None,
        },
    )
    .await
    .expect("session");
    issued.token.expose().to_owned()
}

/// The sealed factor as stored: what a refused replacement must leave untouched.
async fn stored_factor(app: &App, user: i64) -> (Option<String>, Option<String>) {
    let factor = mfa::factor(&app.db, vectispire_kernel::ids::UserId(user))
        .await
        .expect("read")
        .expect("row");
    assert!(factor.enabled);
    (factor.secret, factor.backup_codes)
}

/// One's own factor replaced on proof of the current one (beyond Java): from a session that proved it, with
/// the password, a code of the new secret and a backup code — which it spends —; a wrong current code, a
/// wrong new code, a wrong password, another account's codes and a password-only session change nothing.
/// Then the old secret and every old backup code open nothing, the new ones do, the other sessions are
/// ended, this one stays, and `USER_UPDATED` says so.
#[tokio::test]
async fn a_factor_is_replaced_on_proof_of_the_current_one() {
    let app = App::new("replace", vec![key()]).await;
    let alice = app.account("alice", Role::User).await;
    app.account("bob", Role::User).await;
    let (old_secret, old_backups, session) = app.enrol("alice").await;
    let (_, _, bob_session) = app.enrol("bob").await;
    // A second session of hers, opened with a backup code; and one the password alone opened.
    let challenge = app.challenge("alice").await;
    let elsewhere = app.verify(&challenge, &old_backups[7]).await;
    assert_eq!(elsewhere.status, StatusCode::OK, "{}", elsewhere.text);
    let elsewhere = elsewhere.body["token"].as_str().expect("token").to_owned();
    let password_only = password_only_session(&app, alice).await;
    // A challenge waiting for a code of the old factor.
    let waiting = app.challenge("alice").await;

    let setup = app
        .post("/api/v1/auth/mfa/setup", Some(&session), json!({}))
        .await;
    let new_secret = setup.body["secret"].as_str().expect("secret").to_owned();
    let before = stored_factor(&app, alice).await;
    let replace = |token: String, body: Value| {
        let app = &app;
        async move {
            app.post("/api/v1/auth/mfa/replace", Some(&token), body)
                .await
        }
    };
    let body = |current: &str, new_code: &str, password: &str| json!({"password": password, "secret": new_secret, "code": new_code, "currentCode": current});
    let new_code = code(&new_secret, 0);

    // A wrong code of the current factor: refused, counted, recorded, nothing changed.
    let wrong_current = replace(session.clone(), body("000000", &new_code, PASSWORD)).await;
    assert_eq!(
        (wrong_current.status, wrong_current.detail()),
        (
            StatusCode::BAD_REQUEST,
            "Invalid code or backup code for the current second factor: nothing was replaced, it stays as it was."
        )
    );
    assert_eq!(stored_factor(&app, alice).await, before);
    assert_eq!(
        app.descriptions("LOGIN_FAILURE")
            .await
            .last()
            .map(String::as_str),
        Some("MFA replacement refused: the current code or backup code was wrong")
    );
    // A wrong code of the new secret: refused before the current proof — the backup code is not spent.
    let wrong_new = replace(session.clone(), body(&old_backups[0], "000000", PASSWORD)).await;
    assert_eq!(
        (wrong_new.status, wrong_new.detail()),
        (
            StatusCode::BAD_REQUEST,
            "Invalid code for the new secret: nothing was replaced."
        )
    );
    assert_eq!(
        stored_factor(&app, alice).await,
        before,
        "the backup code was not spent on a refused replacement"
    );
    // A wrong password.
    let wrong_password = replace(
        session.clone(),
        body(&old_backups[0], &new_code, "not the password at all"),
    )
    .await;
    assert_eq!(
        wrong_password.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        wrong_password.text
    );
    assert_eq!(stored_factor(&app, alice).await, before);
    // Another account's session, with her backup code: it proves nothing about bob's factor.
    let unrelated = replace(
        bob_session.clone(),
        body(&old_backups[0], &new_code, PASSWORD),
    )
    .await;
    assert_eq!(
        unrelated.status,
        StatusCode::BAD_REQUEST,
        "{}",
        unrelated.text
    );
    assert_eq!(stored_factor(&app, alice).await, before);
    // Her own session, opened by the password alone: refused whatever the body proves.
    let unproved = replace(
        password_only.clone(),
        body(&old_backups[0], &new_code, PASSWORD),
    )
    .await;
    assert_eq!(
        (unproved.status, unproved.code()),
        (StatusCode::FORBIDDEN, "second-factor-required"),
        "{}",
        unproved.text
    );
    assert_eq!(stored_factor(&app, alice).await, before);
    // An incomplete body.
    let incomplete = replace(
        session.clone(),
        json!({"password": PASSWORD, "secret": new_secret, "code": new_code}),
    )
    .await;
    assert_eq!(
        incomplete.detail(),
        "The new secret, a code from it, and a code of the current second factor or a backup code are required."
    );

    // The replacement, proved by a backup code.
    let replaced = replace(session.clone(), body(&old_backups[0], &new_code, PASSWORD)).await;
    assert_eq!(replaced.status, StatusCode::OK, "{}", replaced.text);
    assert_eq!(replaced.body["sessionsEnded"], 2, "{}", replaced.text);
    let new_backups: Vec<String> = replaced.body["backupCodes"]
        .as_array()
        .expect("codes")
        .iter()
        .map(|c| c.as_str().expect("code").to_owned())
        .collect();
    assert_eq!(new_backups.len(), 8);
    assert!(new_backups.iter().all(|c| !old_backups.contains(c)));
    assert!(
        app.descriptions("USER_UPDATED")
            .await
            .contains(&"Emergency backup recovery code used by: alice".to_owned()),
        "the backup code that proved it was spent as at a sign-in"
    );
    assert_eq!(
        app.descriptions("USER_UPDATED")
            .await
            .last()
            .map(String::as_str),
        Some(
            "MFA / TOTP second factor replaced by user: alice; new backup codes issued, the old ones void; 2 other sessions ended"
        )
    );
    // Stored sealed under her contexts, the new secret's.
    let after = mfa::factor(&app.db, vectispire_kernel::ids::UserId(alice))
        .await
        .expect("read")
        .expect("row");
    assert!(after.enabled);
    assert_eq!(
        open(
            &key(),
            &after.secret.expect("secret"),
            &Context::totp_secret(alice)
        )
        .expect("open")
        .expose(),
        new_secret
    );
    // This session stays; the others, the password-only one included, are over; the waiting challenge too.
    assert_eq!(
        app.get("/api/v1/auth/me", &session).await.status,
        StatusCode::OK
    );
    assert_eq!(
        app.get("/api/v1/auth/me", &elsewhere).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.get("/api/v1/auth/me", &password_only).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.verify(&waiting, &code(&old_secret, 30)).await.detail(),
        "MFA challenge has expired or is invalid. Please sign in again."
    );
    assert_eq!(
        app.get("/api/v1/auth/me", &bob_session).await.status,
        StatusCode::OK,
        "another account's sessions are not hers"
    );

    // The old factor opens nothing: its code, its backup codes — the unspent ones too.
    let next = app.challenge("alice").await;
    assert_eq!(
        app.verify(&next, &code(&old_secret, 30)).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.verify(&next, &old_backups[1]).await.status,
        StatusCode::UNAUTHORIZED
    );
    let next = app.challenge("alice").await;
    // The new secret's code that proved the replacement opens no sign-in after; the next one does.
    assert_eq!(
        app.verify(&next, &new_code).await.status,
        StatusCode::UNAUTHORIZED,
        "the code that proved the new secret is used"
    );
    let signed_in = app.verify(&next, &code(&new_secret, 30)).await;
    assert_eq!(signed_in.status, StatusCode::OK, "{}", signed_in.text);
    let next = app.challenge("alice").await;
    assert_eq!(
        app.verify(&next, &new_backups[2]).await.status,
        StatusCode::OK
    );
    // Nothing to replace without a factor.
    let none = app.account("carol", Role::User).await;
    let carol = password_only_session(&app, none).await;
    assert_eq!(
        replace(carol, body("000000", &new_code, PASSWORD))
            .await
            .detail(),
        "There is no second factor to replace: turn one on instead."
    );
}

/// The motivating case: an administrator alone, who may not remove its own factor, moves it to a new phone
/// with a code of the old one — no other administrator needed.
#[tokio::test]
async fn a_lone_administrator_replaces_its_own_factor() {
    let app = App::new("replace_admin", vec![key()]).await;
    let root = app.account("root", Role::Superuser).await;
    let (old_secret, _, session) = app.enrol("root").await;
    let removal = app
        .post(
            "/api/v1/auth/mfa/disable",
            Some(&session),
            json!({"code": code(&old_secret, 30)}),
        )
        .await;
    assert_eq!(removal.status, StatusCode::FORBIDDEN, "{}", removal.text);
    let setup = app
        .post("/api/v1/auth/mfa/setup", Some(&session), json!({}))
        .await;
    let new_secret = setup.body["secret"].as_str().expect("secret").to_owned();
    let replaced = app
        .post(
            "/api/v1/auth/mfa/replace",
            Some(&session),
            json!({"password": PASSWORD, "secret": new_secret, "code": code(&new_secret, 0),
                   "currentCode": code(&old_secret, 30)}),
        )
        .await;
    assert_eq!(replaced.status, StatusCode::OK, "{}", replaced.text);
    assert_eq!(replaced.body["sessionsEnded"], 0);
    // Still an administrator's full session: it proved the old factor and the new.
    assert_eq!(
        app.get("/api/v1/users", &session).await.status,
        StatusCode::OK
    );
    let stored = mfa::factor(&app.db, vectispire_kernel::ids::UserId(root))
        .await
        .expect("read")
        .expect("row");
    assert_eq!(
        open(
            &key(),
            &stored.secret.expect("secret"),
            &Context::totp_secret(root)
        )
        .expect("open")
        .expose(),
        new_secret
    );
}

/// Replacing spends the sign-in's budget of wrong codes: five wrong current codes lock the factor, and the
/// right one then waits — the factor unchanged.
#[tokio::test]
async fn replacing_is_throttled_like_sign_in() {
    let app = App::new("replace_budget", vec![key()]).await;
    let lee = app.account("lee", Role::User).await;
    let (secret, _, session) = app.enrol("lee").await;
    let before = stored_factor(&app, lee).await;
    let setup = app
        .post("/api/v1/auth/mfa/setup", Some(&session), json!({}))
        .await;
    let new_secret = setup.body["secret"].as_str().expect("secret").to_owned();
    let attempt = |current: String| {
        let app = &app;
        let session = session.clone();
        let new_secret = new_secret.clone();
        async move {
            app.post(
                "/api/v1/auth/mfa/replace",
                Some(&session),
                json!({"password": PASSWORD, "secret": new_secret, "code": code(&new_secret, 0),
                       "currentCode": current}),
            )
            .await
        }
    };
    for n in 0..5 {
        let wrong = attempt(format!("00000{n}")).await;
        assert_eq!(wrong.status, StatusCode::BAD_REQUEST, "{}", wrong.text);
    }
    assert_eq!(
        app.descriptions("LOGIN_FAILURE")
            .await
            .last()
            .map(String::as_str),
        Some(
            "MFA replacement refused: the current code or backup code was wrong; second factor locked for this account"
        )
    );
    let locked = attempt(code(&secret, 30)).await;
    assert_eq!(
        locked.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        locked.text
    );
    assert!(locked.headers.contains_key(header::RETRY_AFTER));
    assert_eq!(stored_factor(&app, lee).await, before);
}

/// A code that arrives after the account was deactivated, or after the challenge's five minutes, opens
/// nothing; an unknown token is refused like an expired one; an incomplete body is a 400.
#[tokio::test]
async fn a_challenge_is_honoured_only_while_it_and_its_account_last() {
    let app = App::new("challenge", vec![key()]).await;
    let carol = app.account("carol", Role::User).await;
    let (secret, _, _) = app.enrol("carol").await;

    let expired = app.challenge("carol").await;
    sessions_expire_challenges(&app).await;
    assert_eq!(
        app.verify(&expired, &code(&secret, 30)).await.detail(),
        "MFA challenge has expired or is invalid. Please sign in again."
    );
    assert_eq!(
        app.count("select count(*) from t_mfa_challenge").await,
        0,
        "an expired challenge is deleted when presented"
    );

    let pending = app.challenge("carol").await;
    fixtures::execute(
        &app.db,
        &format!("update t_user set is_active = false where id = {carol}"),
    )
    .await
    .expect("deactivate");
    assert_eq!(
        app.verify(&pending, &code(&secret, 30)).await.detail(),
        "Account not found."
    );
    assert_eq!(
        app.verify("no such challenge", "123456").await.detail(),
        "MFA challenge has expired or is invalid. Please sign in again."
    );
    let incomplete = app
        .post("/api/v1/auth/mfa/verify", None, json!({"mfa_token": "x"}))
        .await;
    assert_eq!(
        (incomplete.status, incomplete.detail()),
        (
            StatusCode::BAD_REQUEST,
            "MFA token and verification code are required."
        )
    );
}

async fn sessions_expire_challenges(app: &App) {
    let past = now() - Duration::seconds(1);
    let text = past.java_string();
    let literal = text.trim_end_matches('Z').replace('T', " ");
    fixtures::execute(
        &app.db,
        &format!("update t_mfa_challenge set expires_at = '{literal}'"),
    )
    .await
    .expect("expire");
}

/// An enrolment's secret is sealed with the configured key: with none, nothing is stored (412).
#[tokio::test]
async fn no_key_no_enrolment() {
    let app = App::new("nokey", Vec::new()).await;
    app.account("dora", Role::User).await;
    let token = app.token("dora").await;
    let setup = app
        .post("/api/v1/auth/mfa/setup", Some(&token), json!({}))
        .await;
    let secret = setup.body["secret"].as_str().expect("secret").to_owned();
    let refused = app
        .post(
            "/api/v1/auth/mfa/enable",
            Some(&token),
            json!({"password": PASSWORD, "secret": secret, "code": code(&secret, 0)}),
        )
        .await;
    assert_eq!(
        (refused.status, refused.code()),
        (StatusCode::PRECONDITION_FAILED, "encryption-key-missing")
    );
    assert_eq!(
        app.count("select count(*) from t_user where mfa_enabled = true")
            .await,
        0
    );
}

/// The view an account reads the interface in: its role's until it chooses, then its own — kept with the
/// account, so a second sign-in finds it — and one account's choice is nobody else's.
#[tokio::test]
async fn an_account_opens_on_its_roles_view_until_it_chooses_one_which_is_kept() {
    let app = App::new("view", Vec::new()).await;
    app.account("dora", Role::User).await;
    app.account("dev", Role::Developer).await;
    app.account("carl", Role::Ciso).await;
    let view = async |token: &str| {
        app.get("/api/v1/auth/me", token).await.body["view"]
            .as_str()
            .expect("view")
            .to_owned()
    };
    let (dora, dev, carl) = (
        app.token("dora").await,
        app.token("dev").await,
        app.token("carl").await,
    );
    assert_eq!(
        (view(&dora).await, view(&dev).await, view(&carl).await),
        (
            "simplified".to_owned(),
            "simplified".to_owned(),
            "normal".to_owned()
        ),
        "nobody chose yet: the plain account and the developer start simplified, a CISO on everything"
    );
    assert_eq!(
        app.count("select count(*) from t_user where view_mode is not null")
            .await,
        0,
        "a role's default is never written: the account would stop following its role"
    );

    // SCIM answers `updated_at` as the account's last modification: choosing a view must not move it.
    let modified = || {
        vectispire_storage::fixtures::texts(
            &app.db,
            "select cast(updated_at as char(40)) from t_user where username = 'dora'",
        )
    };
    let before = modified().await.expect("updated_at");
    let chosen = app
        .send(
            Method::PUT,
            "/api/v1/auth/me/view",
            Some(&dora),
            Some(json!({"view": "normal"})),
            None,
        )
        .await;
    assert_eq!(chosen.status, StatusCode::OK, "{}", chosen.text);
    assert_eq!(chosen.body["view"], "normal");
    assert_eq!(chosen.body["username"], "dora");
    assert_eq!(modified().await.expect("updated_at"), before);
    // Kept with the account: another session of hers reads it, and nobody else's view moved.
    let elsewhere = app.token("dora").await;
    assert_eq!(view(&elsewhere).await, "normal");
    assert_eq!(view(&dev).await, "simplified");
    assert_eq!(
        app.login("dora").await.body["user"]["view"],
        "normal",
        "the sign-in's own answer carries it, so the first screen is drawn in the right view"
    );

    // A CISO may prefer the short view, and that changes nothing it is allowed: the role is what it was.
    let short = app
        .send(
            Method::PUT,
            "/api/v1/auth/me/view",
            Some(&carl),
            Some(json!({"view": "simplified"})),
            None,
        )
        .await;
    assert_eq!(
        (short.body["view"].as_str(), short.body["role"].as_str()),
        (Some("simplified"), Some("CISO"))
    );

    // A view nobody defined is refused, and nothing is stored; signed out, there is no account to choose for.
    let unknown = app
        .send(
            Method::PUT,
            "/api/v1/auth/me/view",
            Some(&dev),
            Some(json!({"view": "expert"})),
            None,
        )
        .await;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST, "{}", unknown.text);
    assert_eq!(view(&dev).await, "simplified");
    let anonymous = app
        .send(
            Method::PUT,
            "/api/v1/auth/me/view",
            None,
            Some(json!({"view": "normal"})),
            None,
        )
        .await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);

    // A view this version cannot name — a later version's, met after a rollback — is a menu preference, not a
    // reason to refuse the account everything: it reads as never chosen, and the role's view is shown.
    vectispire_storage::fixtures::execute(
        &app.db,
        "update t_user set view_mode = 'expert' where username = 'dev'",
    )
    .await
    .expect("a later version's view");
    assert_eq!(view(&dev).await, "simplified");
    assert_eq!(app.login("dev").await.status, StatusCode::OK);

    // A CISO's session opened by the password alone owes its second factor: it enrols and signs out, and may
    // not write this either — what the account chose on a proved session stands.
    let unproved = app.login("carl").await.body["token"]
        .as_str()
        .expect("token")
        .to_owned();
    let restricted = app
        .send(
            Method::PUT,
            "/api/v1/auth/me/view",
            Some(&unproved),
            Some(json!({"view": "normal"})),
            None,
        )
        .await;
    assert_eq!(
        restricted.status,
        StatusCode::FORBIDDEN,
        "{}",
        restricted.text
    );
    assert_eq!(view(&carl).await, "simplified");

    // The audit reader has two screens and no switch: the route is answered to it as one that does not exist,
    // like every route outside the trail and its own account.
    app.account("rita", Role::AuditReader).await;
    let rita = app.token("rita").await;
    let confined = app
        .send(
            Method::PUT,
            "/api/v1/auth/me/view",
            Some(&rita),
            Some(json!({"view": "simplified"})),
            None,
        )
        .await;
    assert_eq!(confined.status, StatusCode::NOT_FOUND, "{}", confined.text);
    assert_eq!(view(&rita).await, "normal");
}

/// The language an account reads the interface in: none until it chooses — the installation's default then
/// applies, in the interface — then its own, kept with the account so another browser finds it.
#[tokio::test]
async fn an_account_keeps_the_language_it_chose() {
    let app = App::new("language", Vec::new()).await;
    app.account("dora", Role::User).await;
    app.account("dev", Role::Developer).await;
    app.account("rita", Role::AuditReader).await;
    let language =
        async |token: &str| app.get("/api/v1/auth/me", token).await.body["language"].clone();
    let (dora, dev, rita) = (
        app.token("dora").await,
        app.token("dev").await,
        app.token("rita").await,
    );
    assert_eq!(language(&dora).await, Value::Null, "nobody chose yet");
    let choose = async |token: Option<&str>, body: Value| {
        app.send(
            Method::PUT,
            "/api/v1/auth/me/language",
            token,
            Some(body),
            None,
        )
        .await
    };

    // SCIM answers `updated_at` as the account's last modification: choosing a language must not move it.
    let modified = || {
        vectispire_storage::fixtures::texts(
            &app.db,
            "select cast(updated_at as char(40)) from t_user where username = 'dora'",
        )
    };
    let before = modified().await.expect("updated_at");
    let chosen = choose(Some(&dora), json!({"language": "fr"})).await;
    assert_eq!(chosen.status, StatusCode::OK, "{}", chosen.text);
    assert_eq!(
        (
            chosen.body["language"].as_str(),
            chosen.body["username"].as_str()
        ),
        (Some("fr"), Some("dora"))
    );
    assert_eq!(modified().await.expect("updated_at"), before);
    let elsewhere = app.token("dora").await;
    assert_eq!(language(&elsewhere).await, json!("fr"));
    assert_eq!(
        language(&dev).await,
        Value::Null,
        "one account's choice is nobody else's"
    );
    assert_eq!(
        app.login("dora").await.body["user"]["language"],
        "fr",
        "the sign-in's own answer carries it, so the first screen is drawn in it"
    );

    // The audit reader reads its two screens in a language too: the route is its own account's.
    let reader = choose(Some(&rita), json!({"language": "fr"})).await;
    assert_eq!(reader.status, StatusCode::OK, "{}", reader.text);

    // A language the interface does not know is refused and nothing stored; signed out, there is no account.
    let unknown = choose(Some(&dev), json!({"language": "de"})).await;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST, "{}", unknown.text);
    assert_eq!(language(&dev).await, Value::Null);
    let anonymous = choose(None, json!({"language": "fr"})).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);

    // A language this version cannot name — a later version's, after a rollback — reads as never chosen, and
    // the account still signs in.
    vectispire_storage::fixtures::execute(
        &app.db,
        "update t_user set interface_language = 'de' where username = 'dev'",
    )
    .await
    .expect("a later version's language");
    assert_eq!(language(&dev).await, Value::Null);
    assert_eq!(app.login("dev").await.status, StatusCode::OK);
}

/// The challenges' cap: past it, the password step stores nothing and answers that it is saturated.
#[tokio::test]
async fn the_challenges_are_capped() {
    let app = App::new("cap", vec![key()]).await;
    let erin = app.account("erin", Role::User).await;
    let origin = mfa::ChallengeOrigin {
        user_agent: Some(&"x".repeat(400)),
        ip_address: Some("10.0.0.9"),
    };
    let later = now() + Duration::seconds(300);
    for hash in ["a", "b"] {
        assert!(
            mfa::remember_challenge(&app.db, hash, erin, later, origin, 2, now())
                .await
                .expect("stored")
        );
    }
    assert!(
        !mfa::remember_challenge(&app.db, "c", erin, later, origin, 2, now())
            .await
            .expect("refused"),
        "the third is refused"
    );
    // The expired ones are swept first: they do not count.
    sessions_expire_challenges(&app).await;
    assert!(
        mfa::remember_challenge(&app.db, "d", erin, later, origin, 2, now())
            .await
            .expect("stored")
    );
    assert_eq!(app.count("select count(*) from t_mfa_challenge").await, 1);
}

/// A step is used once: a code already used, or one older than a code used since, is the replay.
#[tokio::test]
async fn a_step_advances_only_forward() {
    let app = App::new("steps", vec![key()]).await;
    let fred = app.account("fred", Role::User).await;
    assert!(
        mfa::advance_step(&app.db, vectispire_kernel::ids::UserId(fred), 10)
            .await
            .expect("first")
    );
    assert!(
        !mfa::advance_step(&app.db, vectispire_kernel::ids::UserId(fred), 10)
            .await
            .expect("same")
    );
    assert!(
        !mfa::advance_step(&app.db, vectispire_kernel::ids::UserId(fred), 9)
            .await
            .expect("older")
    );
    assert!(
        mfa::advance_step(&app.db, vectispire_kernel::ids::UserId(fred), 11)
            .await
            .expect("newer")
    );
    assert!(
        !mfa::replace_backup_codes(
            &app.db,
            vectispire_kernel::ids::UserId(fred),
            "not what is stored",
            "x",
            now()
        )
        .await
        .expect("conditional"),
        "a backup code is spent only over the codes read"
    );
    // An enrolment lands only over an account with none: of two at once, one.
    assert!(
        mfa::enable(
            &app.db,
            vectispire_kernel::ids::UserId(fred),
            "v2:a",
            "v2:b",
            12,
            now()
        )
        .await
        .expect("enable")
    );
    assert!(
        !mfa::enable(
            &app.db,
            vectispire_kernel::ids::UserId(fred),
            "v2:c",
            "v2:d",
            13,
            now()
        )
        .await
        .expect("second")
    );
    // A challenge's tries are counted by the database, and a destroyed one counts nothing.
    let origin = mfa::ChallengeOrigin {
        user_agent: None,
        ip_address: None,
    };
    let later = now() + Duration::seconds(300);
    assert!(
        mfa::remember_challenge(&app.db, "h", fred, later, origin, 10, now())
            .await
            .expect("stored")
    );
    for expected in 1..=4 {
        assert_eq!(
            mfa::count_attempt(&app.db, "h").await.expect("count"),
            Some(expected)
        );
    }
    mfa::discard(&app.db, "h").await.expect("discard");
    assert_eq!(mfa::count_attempt(&app.db, "h").await.expect("count"), None);
    // A hand-off is consumed once.
    let handoff = Session {
        token_hash: "handoff:row".to_owned(),
        id: vectispire_crypto::issue_session_id().expect("id"),
        user_id: fred,
        created_at: now(),
        last_seen_at: now(),
        expires_at: later,
        assurance: Assurance::Password,
    };
    sessions::insert(
        &app.db,
        &handoff,
        Origin {
            user_agent: None,
            ip_address: None,
        },
    )
    .await
    .expect("row");
    assert!(
        sessions::consume(&app.db, "handoff:row")
            .await
            .expect("first")
    );
    assert!(
        !sessions::consume(&app.db, "handoff:row")
            .await
            .expect("second")
    );
}

/// The single sign-on hand-off is traded once for a session of its own; it is no bearer token; it lives
/// sixty seconds; its cookie is cleared whatever the outcome.
#[tokio::test]
async fn the_hand_off_is_exchanged_once() {
    let app = App::new("handoff", vec![key()]).await;
    let gina = app.account("gina", Role::User).await;
    let handoff = |token: &str, created_at: Instant| Session {
        token_hash: vectispire_crypto::handoff_hash_of(token),
        id: vectispire_crypto::issue_session_id().expect("id"),
        user_id: gina,
        created_at,
        last_seen_at: created_at,
        expires_at: created_at + Duration::seconds(60),
        assurance: Assurance::Password,
    };
    let origin = Origin {
        user_agent: Some("browser"),
        ip_address: Some("10.1.1.1"),
    };
    sessions::insert(&app.db, &handoff("fresh", now()), origin)
        .await
        .expect("handoff");

    let none = app
        .send(
            Method::POST,
            "/api/v1/auth/session/exchange",
            None,
            None,
            None,
        )
        .await;
    assert_eq!(
        (none.status, none.detail()),
        (StatusCode::UNAUTHORIZED, "No sign-on to complete.")
    );
    assert_eq!(
        app.get("/api/v1/auth/me", "fresh").await.status,
        StatusCode::UNAUTHORIZED,
        "a hand-off is no bearer token"
    );
    // Nor under the prefix its stored key once hashed: `handoff:<code>` presented as a bearer token hashed to
    // the very row the exchange reads.
    assert_eq!(
        app.get("/api/v1/auth/me", "handoff:fresh").await.status,
        StatusCode::UNAUTHORIZED,
        "a hand-off is no bearer token under its prefix either"
    );
    let exchanged = app
        .send(
            Method::POST,
            "/api/v1/auth/session/exchange",
            None,
            None,
            Some("other=1; zs_handoff=fresh"),
        )
        .await;
    assert_eq!(exchanged.status, StatusCode::OK, "{}", exchanged.text);
    assert!(
        exchanged
            .headers
            .get(header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("zs_handoff=;") && v.contains("Max-Age=0"))
    );
    assert_eq!(exchanged.body["user"]["username"], "gina");
    let session = exchanged.body["token"].as_str().expect("token");
    assert_ne!(session, "fresh");
    assert_eq!(
        app.get("/api/v1/auth/me", session).await.status,
        StatusCode::OK
    );
    let twice = app
        .send(
            Method::POST,
            "/api/v1/auth/session/exchange",
            None,
            None,
            Some("zs_handoff=fresh"),
        )
        .await;
    assert_eq!(
        (twice.status, twice.detail()),
        (StatusCode::UNAUTHORIZED, "This sign-on has expired.")
    );
    assert!(twice.headers.contains_key(header::SET_COOKIE));

    sessions::insert(
        &app.db,
        &handoff("stale", now() - Duration::seconds(61)),
        origin,
    )
    .await
    .expect("handoff");
    let stale = app
        .send(
            Method::POST,
            "/api/v1/auth/session/exchange",
            None,
            None,
            Some("zs_handoff=stale"),
        )
        .await;
    assert_eq!(stale.detail(), "This sign-on has expired.");
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_session where token_hash = '{}'",
            vectispire_crypto::handoff_hash_of("stale")
        ))
        .await,
        0
    );
    sessions::insert(&app.db, &handoff("deactivated", now()), origin)
        .await
        .expect("handoff");
    fixtures::execute(
        &app.db,
        &format!("update t_user set is_active = false where id = {gina}"),
    )
    .await
    .expect("deactivate");
    let gone = app
        .send(
            Method::POST,
            "/api/v1/auth/session/exchange",
            None,
            None,
            Some("zs_handoff=deactivated"),
        )
        .await;
    assert_eq!(gone.detail(), "Account not found.");
}

/// Four-eyes files what makes an approver; a second administrator decides it, and is refused when they
/// filed it, when the request was decided, when the account moved since, when the requester stopped
/// administering — and the audit log tells each step as Java does.
#[tokio::test]
async fn account_requests_are_filed_and_decided_by_another_administrator() {
    let app = App::new("requests", vec![key()]).await;
    app.account("root", Role::Superuser).await;
    let second = app.account("second", Role::Admin).await;
    let dave = app.account("dave", Role::Auditor).await;
    let eve = app.account("eve", Role::User).await;
    app.account("plain", Role::User).await;
    let root = app.token("root").await;
    let other = app.token("second").await;

    // A creation with an approving role is filed, not applied.
    let filed = app
        .post(
            "/api/v1/users",
            Some(&root),
            json!({"username": "carol", "password": PASSWORD, "role": "CISO", "email": "carol@example.org"}),
        )
        .await;
    assert_eq!(filed.status, StatusCode::ACCEPTED, "{}", filed.text);
    let request = filed.body["id"].as_i64().expect("id");
    assert_eq!(filed.body["kind"], "create");
    assert_eq!(filed.body["requestedRole"], "CISO");
    assert_eq!(filed.body["passwordReset"], true);
    assert_eq!(filed.body["requestedBy"], "root");
    assert_eq!(filed.body["accountId"], Value::Null);
    assert!(!filed.text.contains("argon2"), "never the hash");
    assert_eq!(
        app.count("select count(*) from t_user where username = 'carol'")
            .await,
        0
    );
    assert_eq!(
        app.descriptions("ACCOUNT_REQUEST_FILED").await,
        vec![format!(
            "Account creation requested: carol (CISO) — four-eyes: waiting for another administrator (account request #{request})"
        )]
    );
    let twice = app
        .post(
            "/api/v1/users",
            Some(&root),
            json!({"username": "carol", "password": PASSWORD, "role": "CISO"}),
        )
        .await;
    assert_eq!(
        (twice.status, twice.detail()),
        (
            StatusCode::CONFLICT,
            "An account named \"carol\" is already waiting for approval."
        )
    );

    let listing = app.get("/api/v1/account-requests", &other).await;
    assert_eq!(listing.status, StatusCode::OK, "{}", listing.text);
    assert_eq!(listing.body["total"], 1);
    assert_eq!(listing.body["requests"][0]["username"], "carol");
    assert_eq!(
        app.get("/api/v1/account-requests?limit=0", &other)
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
    let plain = app.token("plain").await;
    assert_eq!(
        app.get("/api/v1/account-requests", &plain).await.status,
        StatusCode::FORBIDDEN
    );

    let own = app
        .post(
            &format!("/api/v1/account-requests/{request}/approve"),
            Some(&root),
            json!({}),
        )
        .await;
    assert_eq!(
        (own.status, own.code()),
        (StatusCode::CONFLICT, "own-account-request")
    );
    assert_eq!(
        own.detail(),
        "You filed this request: four-eyes needs another administrator to approve it."
    );
    let approved = app
        .post(
            &format!("/api/v1/account-requests/{request}/approve"),
            Some(&other),
            json!({}),
        )
        .await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.text);
    assert_eq!(approved.body["username"], "carol");
    assert_eq!(approved.body["role"], "CISO");
    assert_eq!(approved.body["mustChangePassword"], true);
    let carol = approved.body["id"].as_i64().expect("id");
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_account_administration where account_id = {carol} and gesture = 'created'"
        ))
        .await,
        2,
        "both administrators made it"
    );
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_account_request where id = {request} and status = 'approved' and password_hash is null and decided_by = 'second'"
        ))
        .await,
        1,
        "decided, and the hash it carried dropped"
    );
    assert_eq!(
        app.descriptions("ACCOUNT_REQUEST_APPROVED").await,
        vec![format!("Account request #{request} by root approved")]
    );
    assert!(app.descriptions("USER_UPDATED").await.contains(&format!(
        "Account created: carol (CISO), requested by root and approved by second (account request #{request})"
    )));
    // The password the requester typed is the account's now.
    assert_eq!(
        app.post(
            "/api/v1/auth/login",
            None,
            json!({"username": "carol", "password": PASSWORD})
        )
        .await
        .status,
        StatusCode::OK
    );
    let decided = app
        .post(
            &format!("/api/v1/account-requests/{request}/approve"),
            Some(&other),
            json!({}),
        )
        .await;
    assert_eq!(
        (decided.status, decided.detail()),
        (
            StatusCode::CONFLICT,
            "This request was already approved by second."
        )
    );
    assert_eq!(
        app.post(
            "/api/v1/account-requests/99999/approve",
            Some(&other),
            json!({})
        )
        .await
        .detail(),
        "Account request not found."
    );
    assert_eq!(
        app.post(
            "/api/v1/account-requests/abc/reject",
            Some(&other),
            json!({})
        )
        .await
        .status,
        StatusCode::BAD_REQUEST
    );

    // A raise is filed; a reset beside it waits; the deactivation a change carries applies at once.
    let raise = app
        .send(
            Method::PATCH,
            &format!("/api/v1/users/{dave}"),
            Some(&root),
            Some(json!({"role": "SECURITY_CHAMPION"})),
            None,
        )
        .await;
    assert_eq!(raise.status, StatusCode::ACCEPTED, "{}", raise.text);
    assert_eq!(raise.body["heldRole"], "AUDITOR");
    assert_eq!(raise.body["requestedRole"], "SECURITY_CHAMPION");
    assert_eq!(raise.body["passwordReset"], false);
    let raise_id = raise.body["id"].as_i64().expect("id");
    assert!(app.descriptions("ACCOUNT_REQUEST_FILED").await.contains(&format!(
        "Account change requested for dave: role AUDITOR → SECURITY_CHAMPION — four-eyes: waiting for another administrator (account request #{raise_id})"
    )));
    let raised_twice = app
        .send(
            Method::PATCH,
            &format!("/api/v1/users/{dave}"),
            Some(&other),
            Some(json!({"role": "CISO"})),
            None,
        )
        .await;
    assert_eq!(
        (raised_twice.status, raised_twice.detail()),
        (
            StatusCode::CONFLICT,
            "A change to dave is already waiting for approval: have it approved or rejected first."
        ),
        "one request waits per account"
    );
    let reset = app
        .send(
            Method::PATCH,
            &format!("/api/v1/users/{dave}"),
            Some(&root),
            Some(json!({"password": "yet another passphrase"})),
            None,
        )
        .await;
    assert_eq!(
        (reset.status, reset.detail()),
        (
            StatusCode::CONFLICT,
            "A change to dave is already waiting for approval: have it approved or rejected first."
        )
    );
    let with_stop = app
        .send(
            Method::PATCH,
            &format!("/api/v1/users/{eve}"),
            Some(&root),
            Some(json!({"role": "CISO", "active": false})),
            None,
        )
        .await;
    assert_eq!(with_stop.status, StatusCode::ACCEPTED, "{}", with_stop.text);
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_user where id = {eve} and is_active = false and role = 'USER'"
        ))
        .await,
        1,
        "the stop applied, the raise waits"
    );
    assert!(
        app.descriptions("USER_UPDATED")
            .await
            .contains(&"Account eve: deactivated".to_owned())
    );
    let eve_request = with_stop.body["id"].as_i64().expect("id");
    // Withdrawn by its requester, rejected by another.
    let withdrawn = app
        .post(
            &format!("/api/v1/account-requests/{eve_request}/reject"),
            Some(&root),
            json!({}),
        )
        .await;
    assert_eq!(withdrawn.status, StatusCode::NO_CONTENT);
    assert!(
        app.descriptions("ACCOUNT_REQUEST_REJECTED")
            .await
            .contains(&format!("Account request #{eve_request} by root withdrawn"))
    );

    // The role moved since the filing: the request is stale.
    let lowered = app
        .send(
            Method::PATCH,
            &format!("/api/v1/users/{dave}"),
            Some(&root),
            Some(json!({"role": "USER"})),
            None,
        )
        .await;
    assert_eq!(lowered.status, StatusCode::OK, "{}", lowered.text);
    let stale = app
        .post(
            &format!("/api/v1/account-requests/{raise_id}/approve"),
            Some(&other),
            json!({}),
        )
        .await;
    assert_eq!(
        (stale.status, stale.detail()),
        (
            StatusCode::CONFLICT,
            "The role of dave changed since this request was filed: reject it, and file the change again if it is still wanted."
        )
    );
    let rejected = app
        .post(
            &format!("/api/v1/account-requests/{raise_id}/reject"),
            Some(&other),
            json!({}),
        )
        .await;
    assert_eq!(rejected.status, StatusCode::NO_CONTENT);
    assert!(
        app.descriptions("ACCOUNT_REQUEST_REJECTED")
            .await
            .contains(&format!("Account request #{raise_id} by root rejected"))
    );

    // A requester who stopped administering has nobody behind the request.
    let by_second = app
        .send(
            Method::PATCH,
            &format!("/api/v1/users/{dave}"),
            Some(&other),
            Some(json!({"role": "CISO"})),
            None,
        )
        .await;
    assert_eq!(by_second.status, StatusCode::ACCEPTED, "{}", by_second.text);
    let by_second = by_second.body["id"].as_i64().expect("id");
    let demoted = app
        .send(
            Method::PATCH,
            &format!("/api/v1/users/{second}"),
            Some(&root),
            Some(json!({"role": "USER"})),
            None,
        )
        .await;
    assert_eq!(demoted.status, StatusCode::OK, "{}", demoted.text);
    let gone = app
        .post(
            &format!("/api/v1/account-requests/{by_second}/approve"),
            Some(&root),
            json!({}),
        )
        .await;
    assert_eq!(
        (gone.status, gone.detail()),
        (
            StatusCode::CONFLICT,
            "second is no longer an active administrator: reject this request, and file the change again if it is still wanted."
        )
    );
}

/// Two identities are not two people: an approver the requester administered — or who administered the
/// requester — within the window is refused, both ways; a raise whose requester set the account's
/// password is refused at its filing. With four-eyes off, nothing is filed.
#[tokio::test]
async fn an_approver_must_be_independent_of_the_requester() {
    let app = App::new("independence", vec![key()]).await;
    let root = app.account("root", Role::Superuser).await;
    let made = app.account("made", Role::Admin).await;
    let maker = app.account("maker", Role::Admin).await;
    let henry = app.account("henry", Role::Auditor).await;
    let root_token = app.token("root").await;

    // root created `made`'s account: `made` cannot approve what root asks.
    fixtures::account_gesture(&app.db, made, root, "created", now() - Duration::days(3))
        .await
        .expect("gesture");
    let filed = app
        .send(
            Method::PATCH,
            &format!("/api/v1/users/{henry}"),
            Some(&root_token),
            Some(json!({"role": "CISO"})),
            None,
        )
        .await;
    assert_eq!(filed.status, StatusCode::ACCEPTED, "{}", filed.text);
    let request = filed.body["id"].as_i64().expect("id");
    let made_token = app.token("made").await;
    let refused = app
        .post(
            &format!("/api/v1/account-requests/{request}/approve"),
            Some(&made_token),
            json!({}),
        )
        .await;
    assert_eq!(
        (refused.status, refused.code()),
        (StatusCode::CONFLICT, "approver-not-independent"),
        "{}",
        refused.text
    );
    assert_eq!(refused.body["gesture"], "created");
    assert_eq!(refused.body["windowDays"], 30);
    assert_eq!(
        refused.detail(),
        "root created your account within the last 30 days, so you cannot approve what root asked for: four-eyes needs an approver root did not administer. Somebody else has to approve it."
    );
    // The other way round: `maker` reset root's password; `maker` cannot approve root's requests.
    fixtures::account_gesture(
        &app.db,
        root,
        maker,
        "password_reset",
        now() - Duration::days(1),
    )
    .await
    .expect("gesture");
    let maker_token = app.token("maker").await;
    let reverse = app
        .post(
            &format!("/api/v1/account-requests/{request}/approve"),
            Some(&maker_token),
            json!({}),
        )
        .await;
    assert_eq!(reverse.code(), "approver-not-independent");
    assert!(
        reverse
            .detail()
            .starts_with("You reset the password of root's account within the last 30 days"),
        "{}",
        reverse.detail()
    );
    // Nobody approves a change to their own account.
    let own_reset = app
        .send(
            Method::PATCH,
            &format!("/api/v1/users/{maker}"),
            Some(&root_token),
            Some(json!({"password": "a password for maker"})),
            None,
        )
        .await;
    assert_eq!(own_reset.status, StatusCode::ACCEPTED, "{}", own_reset.text);
    let own_id = own_reset.body["id"].as_i64().expect("id");
    let own = app
        .post(
            &format!("/api/v1/account-requests/{own_id}/approve"),
            Some(&maker_token),
            json!({}),
        )
        .await;
    assert_eq!(
        (own.status, own.detail()),
        (
            StatusCode::BAD_REQUEST,
            "You cannot approve a change to your own account."
        )
    );
    assert_eq!(
        app.post(
            &format!("/api/v1/account-requests/{own_id}/reject"),
            Some(&maker_token),
            json!({})
        )
        .await
        .status,
        StatusCode::NO_CONTENT
    );
    // Out of the window, independent again.
    settings::put(&app.db, "four_eyes_independence_days", "0")
        .await
        .expect("window");
    let approved = app
        .post(
            &format!("/api/v1/account-requests/{request}/approve"),
            Some(&maker_token),
            json!({}),
        )
        .await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.text);
    assert_eq!(approved.body["role"], "CISO");
    settings::put(&app.db, "four_eyes_independence_days", "30")
        .await
        .expect("window");

    // Lower, reset, raise: the requester who typed the password cannot file the raise.
    let ivan = app.account("ivan", Role::User).await;
    let reset = app
        .send(
            Method::PATCH,
            &format!("/api/v1/users/{ivan}"),
            Some(&root_token),
            Some(json!({"password": "a password root typed"})),
            None,
        )
        .await;
    assert_eq!(reset.status, StatusCode::OK, "{}", reset.text);
    let raise = app
        .send(
            Method::PATCH,
            &format!("/api/v1/users/{ivan}"),
            Some(&root_token),
            Some(json!({"role": "SECURITY_CHAMPION"})),
            None,
        )
        .await;
    assert_eq!(
        (raise.status, raise.code()),
        (StatusCode::CONFLICT, "password-known-to-administrator"),
        "{}",
        raise.text
    );
    assert_eq!(raise.body["gesture"], "password_reset");
    assert_eq!(
        app.count("select count(*) from t_account_request where username = 'ivan'")
            .await,
        0
    );

    // Four-eyes off: applied at once.
    settings::put(&app.db, account_admin::FOUR_EYES_SETTING, "false")
        .await
        .expect("setting");
    let applied = app
        .post(
            "/api/v1/users",
            Some(&root_token),
            json!({"username": "judy", "password": PASSWORD, "role": "ADMIN"}),
        )
        .await;
    assert_eq!(applied.status, StatusCode::CREATED, "{}", applied.text);
}

/// A team's own channel: refused while the governor has the webhook channel off, removable whatever the
/// switch, held to the outbound guard's rule for the global webhook, never written into the audit log.
#[tokio::test]
async fn a_team_channel_is_guarded_and_write_only() {
    let app = App::new("channel", vec![key()]).await;
    app.account("root", Role::Superuser).await;
    app.account("plain", Role::User).await;
    let token = app.token("root").await;
    let team = fixtures::team(&app.db, "Backend", now())
        .await
        .expect("team");
    let path = format!("/api/v1/teams/{team}/webhook");
    let put = |body: Value| {
        let path = path.clone();
        let token = token.clone();
        let app = &app;
        async move {
            app.send(Method::PUT, &path, Some(&token), Some(body), None)
                .await
        }
    };
    let switch = |on: bool| {
        let app = &app;
        async move {
            fixtures::execute(
                &app.db,
                &format!(
                    "update t_integration set enabled = {on} where integration_key = 'notification.webhook'"
                ),
            )
            .await
            .expect("switch");
        }
    };

    switch(false).await;
    let off = put(json!({"url": "https://93.184.216.34/hooks/backend"})).await;
    assert_eq!(
        (off.status, off.code()),
        (StatusCode::CONFLICT, "integration-disabled"),
        "{}",
        off.text
    );
    assert_eq!(off.body["integration"], "notification.webhook");
    let off_and_long =
        put(json!({"url": format!("https://93.184.216.34/{}", "a".repeat(500))})).await;
    assert_eq!(
        off_and_long.code(),
        "integration-disabled",
        "the switch is asked before the URL's length, as Java asks it"
    );
    assert_eq!(
        vectispire_storage::teams::set_webhook(&app.db, team, "https://93.184.216.34/x")
            .await
            .expect("write"),
        vectispire_storage::teams::ChannelWrite::ChannelOff,
        "the write itself holds the switch"
    );
    let cleared = put(json!({"url": "  "})).await;
    assert_eq!(cleared.status, StatusCode::OK, "{}", cleared.text);
    assert_eq!(cleared.body["notified"], false);

    switch(true).await;
    let private = put(json!({"url": "http://127.0.0.1/hook"})).await;
    assert_eq!(
        (private.status, private.code()),
        (StatusCode::UNPROCESSABLE_ENTITY, "unsafe-url"),
        "{}",
        private.text
    );
    assert!(
        private.detail().starts_with("team webhook URL"),
        "{}",
        private.detail()
    );
    let long = put(json!({"url": format!("https://93.184.216.34/{}", "a".repeat(500))})).await;
    assert_eq!(
        (long.status, long.detail()),
        (
            StatusCode::BAD_REQUEST,
            "The webhook URL is longer than 500 characters."
        )
    );
    let set = put(json!({"url": " https://93.184.216.34/hooks/secret-path "})).await;
    assert_eq!(set.status, StatusCode::OK, "{}", set.text);
    assert_eq!(set.body["notified"], true);
    assert!(
        !set.text.contains("secret-path"),
        "the answer never names it"
    );
    assert_eq!(
        fixtures::texts(
            &app.db,
            &format!("select url from t_team_webhook where team_id = {team}")
        )
        .await
        .expect("url"),
        vec!["https://93.184.216.34/hooks/secret-path".to_owned()]
    );
    let entries = app.audited("TEAM_ACCESS_CHANGED").await;
    assert!(entries.contains(&(team.to_string(), "Webhook set on Backend".to_owned())));
    assert!(entries.contains(&(team.to_string(), "Webhook removed from Backend".to_owned())));
    assert!(entries.iter().all(|(_, d)| !d.contains("secret-path")));

    // A private destination once the operator allowed it.
    settings::put(&app.db, "notification_allow_private_url", "true")
        .await
        .expect("setting");
    assert_eq!(
        put(json!({"url": "http://127.0.0.1/hook"})).await.status,
        StatusCode::OK
    );
    let absent = app
        .send(
            Method::PUT,
            "/api/v1/teams/99999/webhook",
            Some(&token),
            Some(json!({"url": ""})),
            None,
        )
        .await;
    assert_eq!(
        (absent.status, absent.detail()),
        (StatusCode::NOT_FOUND, "Team not found.")
    );
    let plain = app.token("plain").await;
    assert_eq!(
        app.send(
            Method::PUT,
            &path,
            Some(&plain),
            Some(json!({"url": ""})),
            None
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn federated_accounts_cannot_verify_stale_local_passwords() {
    let app = App::new("federated_pw", vec![key()]).await;
    let fed = app.account("fed", Role::User).await;
    let session = app.token("fed").await;
    fixtures::execute(
        &app.db,
        &format!("update t_user set keycloak_id = 'sub-fed' where id = {fed}"),
    )
    .await
    .expect("bind oidc");

    let changed = app
        .post(
            "/api/v1/auth/change-password",
            Some(&session),
            json!({
                "currentPassword": PASSWORD,
                "newPassword": "another long enough passphrase"
            }),
        )
        .await;
    assert_eq!(changed.status, StatusCode::UNAUTHORIZED, "{}", changed.text);

    let setup = app
        .post("/api/v1/auth/mfa/setup", Some(&session), json!({}))
        .await;
    assert_eq!(setup.status, StatusCode::OK, "{}", setup.text);
    let secret = setup.body["secret"].as_str().expect("secret");
    let code = vectispire_crypto::totp::code_at(secret, now()).expect("code");
    let enabled = app
        .post(
            "/api/v1/auth/mfa/enable",
            Some(&session),
            json!({
                "password": PASSWORD,
                "secret": secret,
                "code": code
            }),
        )
        .await;
    assert_eq!(enabled.status, StatusCode::UNAUTHORIZED, "{}", enabled.text);
}
