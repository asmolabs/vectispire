//! Single sign-on end to end against a real server (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL) and a fake
//! OpenID Connect provider on 127.0.0.1 — discovery, the key set, the token endpoint and the user info, its ID
//! tokens signed with throwaway RSA keys (`vectispire-crypto/tests/fixtures/oidc`). The test plays the
//! browser: the start, the provider's redirect back with a code, the hand-off cookie, the exchange, and a call
//! with the session that came out. Java's `SingleSignOnIntegrationTest`, `FederatedSignInTest`,
//! `ExternalIdentityServiceTest`, `OidcGroupSyncTest`, `SignOnReturnTest`, `SessionExchangeRoutesTest` and
//! `SignInMethodPolicyTest`, carried through HTTP; and what Spring Security checked for them — state, nonce,
//! PKCE, the signature and the claims — refused case by case. Fails without the URL: a suite that skips itself
//! reports green having checked nothing.

#![expect(clippy::expect_used, clippy::too_many_lines)]

mod common;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use common::{Answer, FakeServer, Seen};
use http_body_util::BodyExt as _;
use ring::rand::SystemRandom;
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tower::ServiceExt as _;
use vectispire_domain::oidc::{LinkClaim, LinkRules, SecondFactorPolicy};
use vectispire_domain::role::Role;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_server::clock::Clock;
use vectispire_server::sign_in_bucket::SignInBucket;
use vectispire_server::single_sign_on::{
    ClientSecret, ProviderSettings, PublicOrigin, SignOnSettings, client_secret_basic,
};
use vectispire_server::{AppState, router};
use vectispire_storage::{Database, fixtures, users};

const KEY_A: &str = include_str!("../../vectispire-crypto/tests/fixtures/oidc/provider-a.pem");
const KEY_B: &str = include_str!("../../vectispire-crypto/tests/fixtures/oidc/provider-b.pem");
const PASSWORD: &str = "a long enough passphrase";
const REALM: &str = "/realms/vectispire";
const CLIENT_ID: &str = "vectispire";
const CLIENT_SECRET: &str = "test-secret";
const PUBLIC_URL: &str = "https://vectispire.example";

fn now() -> Instant {
    Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant")
}

// ---- the fake provider ---------------------------------------------------------------------------

fn pair(pem: &str) -> RsaKeyPair {
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    RsaKeyPair::from_pkcs8(&STANDARD.decode(body).expect("base64")).expect("an RSA key")
}

fn jwk(pem: &str, kid: &str) -> Value {
    let public = ring::rsa::PublicKeyComponents::<Vec<u8>>::from(pair(pem).public());
    json!({
        "kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
        "n": URL_SAFE_NO_PAD.encode(&public.n), "e": URL_SAFE_NO_PAD.encode(&public.e),
    })
}

fn signed(pem: &str, header: &Value, claims: &Value) -> String {
    let key = pair(pem);
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let mut signature = vec![0; key.public().modulus_len()];
    key.sign(
        &RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        input.as_bytes(),
        &mut signature,
    )
    .expect("signed");
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

fn s256(value: &str) -> String {
    URL_SAFE_NO_PAD.encode(ring::digest::digest(
        &ring::digest::SHA256,
        value.as_bytes(),
    ))
}

/// A change to the provider's behaviour, one forged or misdirected token each.
type Forgery = Box<dyn Fn(&mut Script)>;

/// What the authorization request asked, as the provider would remember it against the code it issued.
#[derive(Debug, Clone)]
struct Grant {
    nonce: String,
    challenge: String,
    redirect_uri: String,
}

/// How the provider behaves: what it signs with, what it publishes, and what the ID token says.
struct Script {
    codes: HashMap<String, Grant>,
    /// Merged over the ID token's claims; a `null` removes one.
    claims: Value,
    /// The key that signs, and the `kid` its header names.
    signer: (&'static str, String),
    /// The header, when a test writes its own.
    header: Option<Value>,
    published: Vec<(&'static str, &'static str)>,
    /// The user info answered, or none (and no endpoint in the discovery document).
    user_info: Option<Value>,
    /// What the token endpoint answers instead of tokens.
    refuse_exchange: Option<u16>,
    /// The issuer the discovery document names, when not its own.
    announced_issuer: Option<String>,
    /// The control plane's clock, when a test moves it: the provider dates its tokens by it.
    clock: Option<Clock>,
}

impl Default for Script {
    fn default() -> Self {
        Self {
            codes: HashMap::new(),
            claims: json!({}),
            signer: (KEY_A, "a".to_owned()),
            header: None,
            published: vec![(KEY_A, "a")],
            user_info: None,
            refuse_exchange: None,
            announced_issuer: None,
            clock: None,
        }
    }
}

struct Provider {
    server: FakeServer,
    script: Arc<Mutex<Script>>,
    tls: bool,
}

fn form(body: &str) -> HashMap<String, String> {
    reqwest::Url::parse(&format!("http://form.invalid/?{body}"))
        .expect("form")
        .query_pairs()
        .into_owned()
        .collect()
}

impl Provider {
    async fn start() -> Self {
        Self::serving(false).await
    }

    /// A realm over TLS, its certificate issued by the test authority (`common::CA`) — a private CA.
    async fn start_tls() -> Self {
        Self::serving(true).await
    }

    async fn serving(tls: bool) -> Self {
        let script = Arc::new(Mutex::new(Script::default()));
        let held = Arc::clone(&script);
        let scheme = if tls { "https" } else { "http" };
        let route = move |seen: &Seen| {
            let mut script = held.lock().expect("script");
            let origin = format!("{scheme}://{}", seen.header("host").unwrap_or_default());
            let issuer = format!("{origin}{REALM}");
            let path = seen.target.split('?').next().unwrap_or_default();
            match path.strip_prefix(REALM).unwrap_or_default() {
                "/.well-known/openid-configuration" => {
                    let mut document = json!({
                        "issuer": script.announced_issuer.clone().unwrap_or(issuer.clone()),
                        "authorization_endpoint": format!("{issuer}/protocol/openid-connect/auth"),
                        "token_endpoint": format!("{issuer}/protocol/openid-connect/token"),
                        "jwks_uri": format!("{issuer}/protocol/openid-connect/certs"),
                        "response_types_supported": ["code"],
                        "subject_types_supported": ["public"],
                        "id_token_signing_alg_values_supported": ["RS256"],
                    });
                    if script.user_info.is_some() {
                        document["userinfo_endpoint"] =
                            json!(format!("{issuer}/protocol/openid-connect/userinfo"));
                    }
                    Answer::json(200, document)
                }
                "/protocol/openid-connect/certs" => Answer::json(
                    200,
                    json!({ "keys": script.published.iter().map(|(pem, kid)| jwk(pem, kid)).collect::<Vec<_>>() }),
                ),
                "/protocol/openid-connect/userinfo" => {
                    Answer::json(200, script.user_info.clone().unwrap_or(json!({})))
                }
                "/protocol/openid-connect/token" => {
                    if let Some(status) = script.refuse_exchange {
                        return Answer::json(status, json!({"error": "invalid_grant"}));
                    }
                    let form = form(&seen.body);
                    // The code is single-use at the provider, and held to what the request asked.
                    let Some(grant) = form.get("code").and_then(|code| script.codes.remove(code))
                    else {
                        return Answer::json(400, json!({"error": "invalid_grant"}));
                    };
                    let verifier_holds = form
                        .get("code_verifier")
                        .is_some_and(|verifier| s256(verifier) == grant.challenge);
                    if form.get("grant_type").map(String::as_str) != Some("authorization_code")
                        || form.get("redirect_uri") != Some(&grant.redirect_uri)
                        || !verifier_holds
                    {
                        return Answer::json(400, json!({"error": "invalid_grant"}));
                    }
                    let at = script
                        .clock
                        .as_ref()
                        .map_or_else(now, Clock::now)
                        .unix_millis()
                        / 1000;
                    let mut claims = json!({
                        "iss": issuer, "sub": "subject-alice", "aud": CLIENT_ID, "azp": CLIENT_ID,
                        "iat": at, "exp": at + 300, "nonce": grant.nonce,
                        "preferred_username": "alice", "amr": ["pwd", "otp"],
                    });
                    for (name, value) in script.claims.as_object().cloned().unwrap_or_default() {
                        if value.is_null() {
                            claims.as_object_mut().expect("claims").remove(&name);
                        } else {
                            claims[name] = value;
                        }
                    }
                    let header = script.header.clone().unwrap_or_else(
                        || json!({"alg": "RS256", "kid": script.signer.1, "typ": "JWT"}),
                    );
                    let id_token = signed(script.signer.0, &header, &claims);
                    Answer::json(
                        200,
                        json!({
                            "access_token": "access-token-for-alice", "token_type": "Bearer",
                            "expires_in": 300, "id_token": id_token, "scope": "openid profile email",
                        }),
                    )
                }
                _ => Answer::json(404, json!({})),
            }
        };
        let server = if tls {
            FakeServer::start_tls(route).await
        } else {
            FakeServer::start(route).await
        };
        Self {
            server,
            script,
            tls,
        }
    }

    fn issuer(&self) -> String {
        let origin = if self.tls {
            self.server.secure_origin()
        } else {
            self.server.origin()
        };
        format!("{origin}{REALM}")
    }

    fn script(&self) -> std::sync::MutexGuard<'_, Script> {
        self.script.lock().expect("script")
    }

    fn requests_to(&self, suffix: &str) -> Vec<Seen> {
        self.server
            .requests()
            .into_iter()
            .filter(|seen| {
                seen.target
                    .split('?')
                    .next()
                    .is_some_and(|p| p.ends_with(suffix))
            })
            .collect()
    }
}

// ---- the control plane ---------------------------------------------------------------------------

struct App {
    router: Router,
    db: Database,
    clock: Clock,
}

/// A provider whose realm controls usernames, as most cases here read `preferred_username`: the default —
/// a verified email only — has cases of its own.
fn settings(provider: &Provider) -> SignOnSettings {
    SignOnSettings {
        provider: Some(ProviderSettings {
            issuer: provider.issuer(),
            client_id: CLIENT_ID.to_owned(),
            client_secret: ClientSecret::new(CLIENT_SECRET),
            name: "Keycloak".to_owned(),
            public_url: PublicOrigin::parse(PUBLIC_URL).expect("https"),
            ca: None,
        }),
        link: LinkRules {
            claim: LinkClaim::Username,
            ..LinkRules::default()
        },
        ..SignOnSettings::default()
    }
}

/// What a callback came to, as the browser sees it.
#[derive(Debug)]
struct Landing {
    status: StatusCode,
    location: String,
    cookies: Vec<String>,
}

impl Landing {
    fn handoff(&self) -> Option<String> {
        cookie_value(&self.cookies, "zs_handoff")
    }
}

fn cookie_value(cookies: &[String], name: &str) -> Option<String> {
    cookies
        .iter()
        .filter_map(|c| c.split(';').next())
        .filter_map(|pair| pair.split_once('='))
        .find(|(n, v)| *n == name && !v.is_empty())
        .map(|(_, v)| v.to_owned())
}

/// What the start handed the browser: the provider's URL, read, and the binding cookie.
#[derive(Debug)]
struct Started {
    query: HashMap<String, String>,
    location: String,
    binding: String,
    cookie: String,
}

impl App {
    /// A sign-in bucket no case here reaches but the bucket's own: the clock is fixed, so it never refills,
    /// and a case signs on many times from one address.
    async fn new(name: &str, sign_on: SignOnSettings) -> Self {
        Self::bucketed(
            name,
            sign_on,
            SignInBucket::new(10_000, Duration::minutes(1)),
        )
        .await
    }

    async fn bucketed(name: &str, sign_on: SignOnSettings, bucket: SignInBucket) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_sso_{name}"))
            .await
            .expect("a fresh database");
        let clock = Clock::fixed(now());
        let state = AppState::builder(db.clone(), clock.clone(), Vec::new())
            .sign_on(sign_on)
            .sign_in_bucket(bucket)
            .build()
            .expect("state");
        let router = router(state, None);
        Self { router, db, clock }
    }

    async fn account(&self, name: &str, role: Role) -> i64 {
        let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
        users::insert(&self.db, name, None, role, &hash, false, self.clock.now())
            .await
            .expect("account")
    }

    async fn send(&self, request: Request<Body>) -> (StatusCode, HeaderMap, Value) {
        // The peer address, as the server's listener hands it: what the audit and the sessions record.
        self.send_from(SocketAddr::from(([10, 0, 0, 7], 4242)), request)
            .await
    }

    async fn send_from(
        &self,
        peer: SocketAddr,
        mut request: Request<Body>,
    ) -> (StatusCode, HeaderMap, Value) {
        request.extensions_mut().insert(ConnectInfo(peer));
        let response = self
            .router
            .clone()
            .oneshot(request)
            .await
            .expect("response");
        let (status, headers) = (response.status(), response.headers().clone());
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        (
            status,
            headers,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn get(
        &self,
        path: &str,
        cookie: Option<&str>,
        token: Option<&str>,
    ) -> (StatusCode, HeaderMap, Value) {
        let mut request = Request::builder()
            .method(Method::GET)
            .uri(path)
            .header(header::HOST, "vectispire.internal:3180")
            .header(header::USER_AGENT, "sso-test");
        if let Some(cookie) = cookie {
            request = request.header(header::COOKIE, cookie);
        }
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        self.send(request.body(Body::empty()).expect("request"))
            .await
    }

    async fn post(
        &self,
        path: &str,
        cookie: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, HeaderMap, Value) {
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(header::USER_AGENT, "sso-test");
        if let Some(cookie) = cookie {
            request = request.header(header::COOKIE, cookie);
        }
        let request = match body {
            Some(body) => request
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string())),
            None => request.body(Body::empty()),
        };
        self.send(request.expect("request")).await
    }

    /// `GET /oauth2/authorization/oidc[?returnUrl=…]`.
    async fn start(&self, return_url: Option<&str>) -> Started {
        let path = match return_url {
            Some(url) => format!("/oauth2/authorization/oidc?returnUrl={url}"),
            None => "/oauth2/authorization/oidc".to_owned(),
        };
        let (status, headers, _) = self.get(&path, None, None).await;
        assert_eq!(status, StatusCode::FOUND);
        let location = headers[header::LOCATION]
            .to_str()
            .expect("location")
            .to_owned();
        let cookie = headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|c| c.starts_with("zs_sso="))
            .expect("a binding cookie")
            .to_owned();
        let binding = cookie_value(std::slice::from_ref(&cookie), "zs_sso").expect("a binding");
        let query = reqwest::Url::parse(&location)
            .expect("the provider's URL")
            .query_pairs()
            .into_owned()
            .collect();
        Started {
            query,
            location,
            binding,
            cookie,
        }
    }

    /// The provider's redirect back, with `query`, from a browser holding `binding`.
    async fn land(&self, query: &str, binding: Option<&str>) -> Landing {
        let cookie = binding.map(|b| format!("zs_sso={b}"));
        let (status, headers, _) = self
            .get(
                &format!("/login/oauth2/code/oidc?{query}"),
                cookie.as_deref(),
                None,
            )
            .await;
        Landing {
            status,
            location: headers
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_owned(),
            cookies: headers
                .get_all(header::SET_COOKIE)
                .iter()
                .filter_map(|v| v.to_str().ok().map(str::to_owned))
                .collect(),
        }
    }

    /// A whole sign-on: started, signed in at the provider (who issues `code-n`), and back.
    async fn sign_on(&self, provider: &Provider, return_url: Option<&str>) -> Landing {
        static CODES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let started = self.start(return_url).await;
        let code = format!(
            "code-{}",
            CODES.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        provider.script().codes.insert(
            code.clone(),
            Grant {
                nonce: started.query["nonce"].clone(),
                challenge: started.query["code_challenge"].clone(),
                redirect_uri: started.query["redirect_uri"].clone(),
            },
        );
        self.land(
            &format!("code={code}&state={}", started.query["state"]),
            Some(&started.binding),
        )
        .await
    }

    async fn exchange(&self, handoff: &str) -> (StatusCode, Value) {
        let (status, _, body) = self
            .post(
                "/api/v1/auth/session/exchange",
                Some(&format!("zs_handoff={handoff}")),
                None,
            )
            .await;
        (status, body)
    }

    async fn texts(&self, sql: &str) -> Vec<String> {
        fixtures::texts(&self.db, sql).await.expect("rows")
    }

    async fn bound_subject(&self, name: &str) -> Vec<String> {
        self.texts(&format!(
            "select coalesce(keycloak_id, '-') from t_user where username = '{name}'"
        ))
        .await
    }

    async fn audited(&self, operation: &str) -> Vec<String> {
        self.texts(&format!(
            "select concat(resource_id, ' | ', coalesce(user_id, '-'), ' | ', coalesce(ip_address, '-'), ' | ', description)
               from t_audit_log where operation_type = '{operation}' order by `timestamp`, id"
        ))
        .await
    }

    async fn sessions(&self) -> i64 {
        fixtures::scalar(&self.db, "select count(*) from t_session")
            .await
            .expect("count")
    }
}

const REFUSED_NO_ACCOUNT: &str = "Single sign-on refused: No Vectispire account matches this identity. An administrator has to create it first.";

// ---- the doors -----------------------------------------------------------------------------------

/// `SignInMethodPolicyTest` through `GET /auth/methods`, the routes that are absent without a provider, and
/// the password door closed behind one.
#[tokio::test]
async fn the_methods_say_which_doors_are_open() {
    let off = App::new("methods_off", SignOnSettings::default()).await;
    let (status, _, methods) = off.get("/api/v1/auth/methods", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        (
            methods["configured"].clone(),
            methods["password"].clone(),
            methods["label"].clone()
        ),
        (json!(false), json!(true), Value::Null)
    );
    for path in [
        "/oauth2/authorization/oidc",
        "/login/oauth2/code/oidc?code=c&state=s",
    ] {
        let (status, _, problem) = off.get(path, None, None).await;
        assert_eq!(
            (status, problem["code"].as_str()),
            (StatusCode::NOT_FOUND, Some("no-such-route")),
            "{path}"
        );
    }
    // Closing the only door is refused rather than honoured.
    let alone = App::new(
        "methods_alone",
        SignOnSettings {
            password_requested: false,
            ..SignOnSettings::default()
        },
    )
    .await;
    assert_eq!(
        alone.get("/api/v1/auth/methods", None, None).await.2["password"],
        json!(true)
    );

    let provider = Provider::start().await;
    let on = App::new("methods_on", settings(&provider)).await;
    let (_, _, methods) = on.get("/api/v1/auth/methods", None, None).await;
    assert_eq!(
        (
            methods["configured"].clone(),
            methods["password"].clone(),
            methods["label"].clone()
        ),
        (json!(true), json!(true), json!("Keycloak"))
    );

    let closed = App::new(
        "methods_closed",
        SignOnSettings {
            password_requested: false,
            ..settings(&provider)
        },
    )
    .await;
    closed.account("alice", Role::User).await;
    let (_, _, methods) = closed.get("/api/v1/auth/methods", None, None).await;
    assert_eq!(
        (methods["configured"].clone(), methods["password"].clone()),
        (json!(true), json!(false))
    );
    let (status, _, problem) = closed
        .post(
            "/api/v1/auth/login",
            None,
            Some(json!({"username": "alice", "password": PASSWORD})),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{problem}");
    assert_eq!(
        problem["detail"],
        "Password sign-in is disabled here. Use single sign-on."
    );
    assert_eq!(closed.sessions().await, 0);
    assert_eq!(
        closed.audited("LOGIN_BLOCKED").await,
        [
            "alice | alice | 10.0.0.7 | Password sign-in is disabled on this deployment (first in 10 min from this client; more are counted, not recorded)"
        ]
    );
}

// ---- the whole flow ------------------------------------------------------------------------------

/// An account bound to the provider signs in through the provider only. Its password, left where it was by
/// the binding, opened a session the realm's second factor never saw, and went on opening one after the
/// provider had disabled the person. Answered as a wrong password, and audited as one.
#[tokio::test]
async fn a_bound_account_no_longer_signs_in_with_its_password() {
    let provider = Provider::start().await;
    let app = App::new("bound_password", settings(&provider)).await;
    app.account("alice", Role::User).await;
    app.account("bob", Role::User).await;
    let login = async |name: &str| {
        app.post(
            "/api/v1/auth/login",
            None,
            Some(json!({"username": name, "password": PASSWORD})),
        )
        .await
    };

    // Not bound yet: the password is the account's door.
    let (status, _, body) = login("alice").await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let landing = app.sign_on(&provider, None).await;
    let (status, _) = app.exchange(&landing.handoff().expect("a hand-off")).await;
    assert_eq!(status, StatusCode::OK);
    assert_ne!(app.bound_subject("alice").await, ["-"], "bound");

    let sessions = app.sessions().await;
    let (status, _, problem) = login("alice").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{problem}");
    assert_eq!(problem["detail"], "Invalid credentials.");
    assert_eq!(app.sessions().await, sessions, "no session opened");
    assert_eq!(app.audited("LOGIN_FAILURE").await.len(), 1);

    // An account nobody bound keeps its password, beside the provider.
    let (status, _, body) = login("bob").await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// `SingleSignOnIntegrationTest.theWholeFlow` and `SessionExchangeRoutesTest`, with what Spring sent the
/// provider pinned: the authorization request, PKCE S256, the redirect URI, `client_secret_basic`.
#[tokio::test]
async fn a_prepared_account_signs_on_and_trades_its_handoff_once() {
    let provider = Provider::start().await;
    let app = App::new("flow", settings(&provider)).await;
    let alice = app.account("alice", Role::User).await;

    let started = app.start(Some("%2Fissues%3Fseverity%3DHIGH")).await;
    assert!(
        started.location.starts_with(&format!(
            "{}/protocol/openid-connect/auth?",
            provider.issuer()
        )),
        "{}",
        started.location
    );
    let q = &started.query;
    assert_eq!(q["response_type"], "code");
    assert_eq!(q["client_id"], CLIENT_ID);
    assert_eq!(q["scope"], "openid profile email");
    assert_eq!(
        q["redirect_uri"],
        format!("{PUBLIC_URL}/login/oauth2/code/oidc")
    );
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(q["code_challenge"].len(), 43);
    assert_eq!(
        q["nonce"].len(),
        43,
        "the nonce's hash is sent, never the nonce"
    );
    assert!(q["state"].len() >= 43);
    // Bound to the browser: only the callback's path receives it, never a script, and over HTTPS only since
    // the public URL is.
    for attribute in [
        "Path=/login/oauth2/code",
        "HttpOnly",
        "SameSite=Lax",
        "Secure",
        "Max-Age=600",
    ] {
        assert!(
            started.cookie.contains(attribute),
            "{}: {attribute}",
            started.cookie
        );
    }

    provider.script().codes.insert(
        "code-1".to_owned(),
        Grant {
            nonce: q["nonce"].clone(),
            challenge: q["code_challenge"].clone(),
            redirect_uri: q["redirect_uri"].clone(),
        },
    );
    let landing = app
        .land(
            &format!("code=code-1&state={}&returnUrl=%2Fscans%2F666", q["state"]),
            Some(&started.binding),
        )
        .await;
    assert_eq!(landing.status, StatusCode::FOUND);
    // The page remembered at the start, never the one the callback carries.
    assert_eq!(
        landing.location,
        "/login?sso=complete&returnUrl=%2Fissues%3Fseverity%3DHIGH"
    );
    let handoff = landing.handoff().expect("a hand-off cookie");
    let set = landing
        .cookies
        .iter()
        .find(|c| c.starts_with("zs_handoff="))
        .expect("set");
    for attribute in ["Path=/", "HttpOnly", "SameSite=Lax", "Max-Age=60", "Secure"] {
        assert!(set.contains(attribute), "{set}: {attribute}");
    }
    assert!(
        landing
            .cookies
            .iter()
            .any(|c| c.starts_with("zs_sso=;") && c.contains("Max-Age=0")),
        "the binding is cleared: {:?}",
        landing.cookies
    );

    // What the token endpoint was sent: the JVM's `client_secret_basic` (`parity/Oidc.java`), the code, the
    // same redirect URI and the verifier the challenge was made of (the fake provider refuses otherwise).
    let token_requests = provider.requests_to("/token");
    assert_eq!(token_requests.len(), 1);
    assert_eq!(
        token_requests[0].header("authorization"),
        Some("Basic dmVjdGlzcGlyZTp0ZXN0LXNlY3JldA==")
    );
    let sent = form(&token_requests[0].body);
    assert_eq!(
        sent.get("client_id"),
        None,
        "a confidential client authenticates in the header"
    );
    assert_eq!(s256(&sent["code_verifier"]), q["code_challenge"]);
    assert_eq!(sent["code_verifier"].len(), 128);

    // The hand-off is no bearer token, and the refusal spends nothing.
    assert_eq!(
        app.get("/api/v1/auth/me", None, Some(&handoff)).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (status, exchanged) = app.exchange(&handoff).await;
    assert_eq!(status, StatusCode::OK, "{exchanged}");
    assert_eq!(exchanged["user"]["username"], "alice");
    let session = exchanged["token"].as_str().expect("a session").to_owned();
    assert_ne!(session, handoff);
    let (status, _, me) = app.get("/api/v1/auth/me", None, Some(&session)).await;
    assert_eq!(
        (status, me["username"].as_str()),
        (StatusCode::OK, Some("alice"))
    );
    // Once.
    assert_eq!(app.exchange(&handoff).await.0, StatusCode::UNAUTHORIZED);

    assert_eq!(app.bound_subject("alice").await, ["subject-alice"]);
    assert_eq!(
        app.audited("LOGIN_SUCCESS").await,
        [format!(
            "alice | alice | 10.0.0.7 | Signed in through {}, second factor stated by the provider (amr=pwd,otp)",
            provider.issuer()
        )]
    );
    assert_eq!(
        app.texts(&format!(
            "select coalesce(user_agent, '-') from t_session where user_id = {alice}"
        ))
        .await,
        ["sso-test"],
        "the session is recorded as opened from where the sign-on came"
    );

    // The callback replayed — same browser, same state, same code: nothing waits for it any more.
    let replayed = app
        .land(
            &format!("code=code-1&state={}", q["state"]),
            Some(&started.binding),
        )
        .await;
    assert_eq!(replayed.location, "/login?sso=failed");
    assert_eq!(replayed.handoff(), None);
    assert_eq!(
        provider.requests_to("/token").len(),
        1,
        "a spent request reaches no provider"
    );

    // A second sign-on of the bound identity: the subject decides, the name no longer matters.
    provider.script().claims = json!({"preferred_username": "someone-else"});
    let again = app.sign_on(&provider, None).await;
    assert_eq!(again.location, "/login?sso=complete");
    assert_eq!(
        app.exchange(&again.handoff().expect("hand-off")).await.1["user"]["username"],
        "alice"
    );
}

/// `SingleSignOnIntegrationTest.anUnpreparedIdentityIsRefused`: signing on is not authorization.
#[tokio::test]
async fn an_identity_without_an_account_is_refused_and_audited() {
    let provider = Provider::start().await;
    let app = App::new("no_account", settings(&provider)).await;
    let landing = app.sign_on(&provider, Some("%2Fissues")).await;
    assert_eq!(
        landing.location,
        "/login?sso=refused&reason=no_account&returnUrl=%2Fissues"
    );
    assert_eq!(landing.handoff(), None);
    assert_eq!(app.sessions().await, 0);
    assert_eq!(
        app.audited("LOGIN_FAILURE").await,
        [format!(
            "subject-alice | - | 10.0.0.7 | {REFUSED_NO_ACCOUNT}"
        )]
    );
}

// ---- who is bound --------------------------------------------------------------------------------

async fn refused_with(app: &App, provider: &Provider, reason: &str) {
    let landing = app.sign_on(provider, None).await;
    assert_eq!(
        landing.location,
        format!("/login?sso=refused&reason={reason}")
    );
    assert_eq!(landing.handoff(), None, "{reason}");
}

/// `ExternalIdentityServiceTest` and `FederatedSignInTest`, at the callback: each first binding the rules
/// refuse binds nothing and opens nothing, and is audited.
#[tokio::test]
async fn the_binding_rules_hold_at_the_callback() {
    let provider = Provider::start().await;
    let app = App::new("rules", settings(&provider)).await;

    // Every role but a plain account's is held back from a claim.
    let admin = app.account("alice", Role::Admin).await;
    refused_with(&app, &provider, "privileged").await;
    assert_eq!(app.bound_subject("alice").await, ["-"]);
    fixtures::execute(
        &app.db,
        &format!("update t_user set role = 'USER', scim_lowered_from = 'CISO' where id = {admin}"),
    )
    .await
    .expect("lowered");
    refused_with(&app, &provider, "privileged").await;
    // A local second factor is never traded for a claim.
    fixtures::execute(
        &app.db,
        &format!(
            "update t_user set scim_lowered_from = null, mfa_enabled = true where id = {admin}"
        ),
    )
    .await
    .expect("mfa");
    refused_with(&app, &provider, "local_mfa").await;
    // Bound to somebody else: a link is never moved.
    fixtures::execute(&app.db, &format!("update t_user set mfa_enabled = false, keycloak_id = 'subject-mallory' where id = {admin}"))
        .await
        .expect("bound");
    refused_with(&app, &provider, "already_linked").await;
    assert_eq!(app.bound_subject("alice").await, ["subject-mallory"]);
    // The collation may find `alice` for `álice`; the name must agree.
    fixtures::execute(
        &app.db,
        &format!("update t_user set keycloak_id = null where id = {admin}"),
    )
    .await
    .expect("unbound");
    provider.script().claims = json!({"preferred_username": "\u{e1}lice"});
    refused_with(&app, &provider, "no_account").await;
    // No username, and an address the provider has not verified.
    provider.script().claims =
        json!({"preferred_username": null, "email": "alice", "email_verified": false});
    refused_with(&app, &provider, "unverified_email").await;
    provider.script().claims = json!({"preferred_username": null});
    refused_with(&app, &provider, "no_username").await;
    assert_eq!(app.bound_subject("alice").await, ["-"]);
    // A verified address is a name.
    provider.script().claims =
        json!({"preferred_username": null, "email": "ALICE", "email_verified": "true"});
    assert_eq!(
        app.sign_on(&provider, None).await.location,
        "/login?sso=complete"
    );
    assert_eq!(app.bound_subject("alice").await, ["subject-alice"]);
    // Deactivated, a bound account stays out whatever the realm says.
    fixtures::execute(
        &app.db,
        &format!("update t_user set is_active = false where id = {admin}"),
    )
    .await
    .expect("deactivated");
    refused_with(&app, &provider, "deactivated").await;
    assert_eq!(
        app.sessions().await,
        1,
        "only the hand-off of the one sign-on that succeeded"
    );
    let refusals = app.audited("LOGIN_FAILURE").await;
    assert_eq!(refusals.len(), 8, "{refusals:?}");
    assert!(
        refusals
            .iter()
            .all(|r| r.starts_with("subject-alice | - | 10.0.0.7 | Single sign-on refused: ")),
        "{refusals:?}"
    );
    assert!(refusals[0].ends_with("This account holds a privileged role, so it is not linked by name. Sign in with its password; to sign on through the provider, an administrator grants the role to an account the provider is linked to."));
}

/// The operator's switches: privileged linking allowed, linking by claim off — and the federated second
/// factor required (`FederatedSignInTest.theSecondFactorComesFirst`).
#[tokio::test]
async fn the_operators_switches_decide_the_binding() {
    let provider = Provider::start().await;
    let trusting = App::new(
        "trusting",
        SignOnSettings {
            link: LinkRules {
                by_claim: true,
                claim: LinkClaim::Username,
                privileged: true,
            },
            ..settings(&provider)
        },
    )
    .await;
    trusting.account("alice", Role::Superuser).await;
    assert_eq!(
        trusting.sign_on(&provider, None).await.location,
        "/login?sso=complete"
    );
    assert_eq!(trusting.bound_subject("alice").await, ["subject-alice"]);

    let strict = App::new(
        "strict",
        SignOnSettings {
            link: LinkRules {
                by_claim: false,
                claim: LinkClaim::Username,
                privileged: false,
            },
            ..settings(&provider)
        },
    )
    .await;
    let provisioned = strict.account("alice", Role::User).await;
    refused_with(&strict, &provider, "no_account").await;
    assert_eq!(
        strict.audited("LOGIN_FAILURE").await,
        [
            "subject-alice | - | 10.0.0.7 | Single sign-on refused: No account is linked to this identity, and linking by name is switched off (vectispire.oidc.link-by-claim). Only an account provisioning bound to it signs in."
        ]
    );
    // A subject provisioning bound still signs in.
    fixtures::execute(
        &strict.db,
        &format!("update t_user set keycloak_id = 'subject-alice' where id = {provisioned}"),
    )
    .await
    .expect("provisioned");
    assert_eq!(
        strict.sign_on(&provider, None).await.location,
        "/login?sso=complete"
    );

    let demanding = App::new(
        "demanding",
        SignOnSettings {
            second_factor: SecondFactorPolicy::new(true, "mfa,otp,hwk,fido", "gold"),
            ..settings(&provider)
        },
    )
    .await;
    demanding.account("alice", Role::User).await;
    provider.script().claims = json!({"amr": ["pwd"]});
    refused_with(&demanding, &provider, "mfa_required").await;
    assert_eq!(
        demanding.bound_subject("alice").await,
        ["-"],
        "refused before anything is bound"
    );
    assert_eq!(
        demanding.audited("LOGIN_FAILURE").await,
        [
            "subject-alice | - | 10.0.0.7 | Single sign-on refused: The identity provider stated no second factor for this sign-on, and this deployment requires one."
        ]
    );
    provider.script().claims = json!({"amr": ["pwd"], "acr": "GOLD"});
    assert_eq!(
        demanding.sign_on(&provider, None).await.location,
        "/login?sso=complete"
    );
    assert!(
        demanding.audited("LOGIN_SUCCESS").await[0]
            .ends_with("second factor stated by the provider (acr=GOLD)")
    );
}

/// An administrator signs on with the provider's second factor, or not at all (ASVS V6.3.3): a sign-on never
/// asks for the local code, so a local factor could not stand in for it. Refused before anything is bound,
/// audited in its own words, said to the screen as `mfa_required`; stated, the session it opens administers.
#[tokio::test]
async fn an_administrator_signs_on_only_with_the_providers_second_factor() {
    let provider = Provider::start().await;
    let app = App::new(
        "administrator",
        SignOnSettings {
            link: LinkRules {
                by_claim: true,
                claim: LinkClaim::Username,
                privileged: true,
            },
            ..settings(&provider)
        },
    )
    .await;
    app.account("alice", Role::Admin).await;
    provider.script().claims = json!({"amr": ["pwd"]});
    refused_with(&app, &provider, "mfa_required").await;
    assert_eq!(app.bound_subject("alice").await, ["-"], "nothing bound");
    assert_eq!(app.sessions().await, 0, "no hand-off");
    assert_eq!(
        app.audited("LOGIN_FAILURE").await,
        [
            "subject-alice | - | 10.0.0.7 | Single sign-on refused: This account is an administrator's, and an administrator signs in with a second factor: the identity provider stated none for this sign-on."
        ]
    );

    provider.script().claims = json!({"amr": ["pwd", "otp"]});
    let landing = app.sign_on(&provider, None).await;
    assert_eq!(landing.location, "/login?sso=complete");
    let (status, exchanged) = app.exchange(&landing.handoff().expect("hand-off")).await;
    assert_eq!(status, StatusCode::OK, "{exchanged}");
    assert_eq!(exchanged["user"]["secondFactorRequired"], false);
    let session = exchanged["token"].as_str().expect("a session").to_owned();
    assert_eq!(
        app.get("/api/v1/users", None, Some(&session)).await.0,
        StatusCode::OK,
        "the provider's second factor is the session's"
    );
}

// ---- the callback is this browser's --------------------------------------------------------------

/// Spring's `OAuth2LoginAuthenticationFilter`: the state, bound to the session that started the request, and
/// single-use; an error from the provider; a request past its lifetime.
#[tokio::test]
async fn a_callback_not_this_browsers_completes_nothing() {
    let provider = Provider::start().await;
    let app = App::new("binding", settings(&provider)).await;
    app.account("alice", Role::User).await;
    provider.script().clock = Some(app.clock.clone());

    // Another browser's callback: no binding cookie, or one that started nothing.
    let started = app.start(Some("%2Fissues")).await;
    let query = format!("code=c&state={}", started.query["state"]);
    assert_eq!(app.land(&query, None).await.location, "/login?sso=failed");
    assert_eq!(
        app.land(&query, Some("forged-binding")).await.location,
        "/login?sso=failed"
    );
    // The right browser, another state: refused, and the request is spent with it.
    let wrong = app
        .land("code=c&state=forged", Some(&started.binding))
        .await;
    assert_eq!(wrong.location, "/login?sso=failed&returnUrl=%2Fissues");
    assert_eq!(
        app.land(&query, Some(&started.binding)).await.location,
        "/login?sso=failed"
    );
    // The provider's own refusal.
    let refused = app.start(None).await;
    let landing = app
        .land(
            &format!("error=access_denied&state={}", refused.query["state"]),
            Some(&refused.binding),
        )
        .await;
    assert_eq!(landing.location, "/login?sso=failed");
    // Ten minutes is the request's whole life.
    let late = app.start(None).await;
    app.clock.advance(Duration::minutes(10));
    assert_eq!(
        app.land(
            &format!("code=c&state={}", late.query["state"]),
            Some(&late.binding)
        )
        .await
        .location,
        "/login?sso=failed"
    );
    assert!(
        provider.requests_to("/token").is_empty(),
        "no code was exchanged"
    );
    assert_eq!(app.sessions().await, 0);
    assert!(app.audited("LOGIN_SUCCESS").await.is_empty());

    // A hostile page is not remembered (`SignOnReturnTest.fallsBack`).
    for hostile in [
        "%2F%2Fevil.example",
        "https%3A%2F%2Fevil.example",
        "%2Flogin",
        "%2F%255C%255Cevil",
    ] {
        let landing = app.sign_on(&provider, Some(hostile)).await;
        assert_eq!(landing.location, "/login?sso=complete", "{hostile}");
    }
}

// ---- the token -----------------------------------------------------------------------------------

/// What Spring's ID token decoder and validators refuse: each forged or misdirected token completes nothing,
/// binds nothing and is not audited as a sign-in.
#[tokio::test]
async fn the_id_token_is_held_to_its_signature_and_claims() {
    let provider = Provider::start().await;
    let app = App::new("token", settings(&provider)).await;
    app.account("alice", Role::User).await;
    let at = now().unix_millis() / 1000;
    let cases: Vec<(&str, Forgery)> = vec![
        (
            "another nonce",
            Box::new(|s| s.claims = json!({"nonce": "replayed-from-elsewhere"})),
        ),
        ("no nonce", Box::new(|s| s.claims = json!({"nonce": null}))),
        (
            "another audience",
            Box::new(|s| s.claims = json!({"aud": "another-client", "azp": null})),
        ),
        (
            "another party",
            Box::new(|s| s.claims = json!({"azp": "another-client"})),
        ),
        (
            "two audiences, no party",
            Box::new(|s| s.claims = json!({"aud": [CLIENT_ID, "x"], "azp": null})),
        ),
        (
            "another issuer",
            Box::new(|s| s.claims = json!({"iss": "https://evil.example/realms/vectispire"})),
        ),
        (
            "expired",
            Box::new(move |s| s.claims = json!({"exp": at - 61})),
        ),
        (
            "from the future",
            Box::new(move |s| s.claims = json!({"iat": at + 61})),
        ),
        (
            "not yet valid",
            Box::new(move |s| s.claims = json!({"nbf": at + 61})),
        ),
        ("no subject", Box::new(|s| s.claims = json!({"sub": null}))),
        (
            "signed by another key under the provider's kid",
            Box::new(|s| s.signer = (KEY_B, "a".to_owned())),
        ),
        (
            "unsigned",
            Box::new(|s| s.header = Some(json!({"alg": "none"}))),
        ),
        (
            "the public key as an HMAC secret",
            Box::new(|s| s.header = Some(json!({"alg": "HS256", "kid": "a"}))),
        ),
        (
            "a key carried in its own header",
            Box::new(|s| {
                s.signer = (KEY_B, "a".to_owned());
                s.header = Some(json!({"alg": "RS256", "kid": "a", "jwk": jwk(KEY_B, "a")}));
            }),
        ),
        (
            "a refused exchange",
            Box::new(|s| s.refuse_exchange = Some(401)),
        ),
    ];
    for (case, script) in cases {
        {
            let mut held = provider.script();
            *held = Script::default();
            held.codes.clear();
            script(&mut held);
        }
        let landing = app.sign_on(&provider, None).await;
        assert_eq!(landing.location, "/login?sso=failed", "{case}");
        assert_eq!(landing.handoff(), None, "{case}");
    }
    assert_eq!(app.bound_subject("alice").await, ["-"]);
    assert_eq!(app.sessions().await, 0);
    assert!(app.audited("LOGIN_SUCCESS").await.is_empty());
    assert!(
        app.audited("LOGIN_FAILURE").await.is_empty(),
        "a failure is logged, not audited, as Java's"
    );

    // And the same flow with an honest token signs in: the cases failed on their own defect.
    *provider.script() = Script::default();
    assert_eq!(
        app.sign_on(&provider, None).await.location,
        "/login?sso=complete"
    );
}

/// The key set: cached, fetched again when a token names a key it does not hold — at most once per floor —
/// so a rotation at the provider is followed and a stream of forged `kid`s is not.
#[tokio::test]
async fn a_rotated_key_is_fetched_again_and_a_forged_one_is_not() {
    let provider = Provider::start().await;
    let app = App::new("rotation", settings(&provider)).await;
    app.account("alice", Role::User).await;
    assert_eq!(
        app.sign_on(&provider, None).await.location,
        "/login?sso=complete"
    );
    assert_eq!(
        app.sign_on(&provider, None).await.location,
        "/login?sso=complete"
    );
    assert_eq!(
        provider.requests_to("/certs").len(),
        1,
        "the keys are cached"
    );
    assert_eq!(
        provider
            .requests_to("/.well-known/openid-configuration")
            .len(),
        1,
        "and the description"
    );

    // A forged kid, twice within the floor: one fetch.
    provider.script().signer = (KEY_B, "forged".to_owned());
    app.clock.advance(Duration::seconds(31));
    assert_eq!(
        app.sign_on(&provider, None).await.location,
        "/login?sso=failed"
    );
    assert_eq!(
        app.sign_on(&provider, None).await.location,
        "/login?sso=failed"
    );
    assert_eq!(provider.requests_to("/certs").len(), 2);

    // The provider rotates to key b: past the floor, its new kid is fetched and accepted.
    {
        let mut script = provider.script();
        script.published = vec![(KEY_A, "a"), (KEY_B, "b")];
        script.signer = (KEY_B, "b".to_owned());
    }
    app.clock.advance(Duration::seconds(31));
    assert_eq!(
        app.sign_on(&provider, None).await.location,
        "/login?sso=complete"
    );
    assert_eq!(provider.requests_to("/certs").len(), 3);
}

// ---- teams ---------------------------------------------------------------------------------------

/// `OidcGroupSyncTest`: a claimed team is joined as the directory's; leaving the group leaves the team; an
/// administrator's and SCIM's memberships survive; an absent or empty claim revokes nothing; an unknown group
/// is no error. In the sign-on's transaction.
#[tokio::test]
async fn the_teams_follow_the_groups_claim() {
    let provider = Provider::start().await;
    let app = App::new("groups", settings(&provider)).await;
    let alice = app.account("alice", Role::User).await;
    let red = fixtures::team(&app.db, "AppSec", now())
        .await
        .expect("team");
    let green = fixtures::team(&app.db, "Green", now()).await.expect("team");
    let blue = fixtures::team(&app.db, "Blue", now()).await.expect("team");
    let scim = fixtures::team(&app.db, "Directory", now())
        .await
        .expect("team");
    fixtures::member(&app.db, blue, alice)
        .await
        .expect("by hand");
    fixtures::member(&app.db, scim, alice)
        .await
        .expect("by SCIM");
    fixtures::execute(
        &app.db,
        &format!("update t_team_member set origin = 'scim' where team_id = {scim}"),
    )
    .await
    .expect("scim");
    let query = format!(
        "select concat(t.name, ':', m.origin) from t_team_member m join t_team t on t.id = m.team_id
          where m.user_id = {alice} order by t.name"
    );
    let memberships = || app.texts(&query);

    provider.script().claims = json!({"groups": [" appsec ", "Comptabilité", "Blue"]});
    assert_eq!(
        app.sign_on(&provider, None).await.location,
        "/login?sso=complete"
    );
    assert_eq!(
        memberships().await,
        ["AppSec:oidc", "Blue:manual", "Directory:scim"]
    );

    provider.script().claims = json!({"groups": ["Green"]});
    app.sign_on(&provider, None).await;
    assert_eq!(
        memberships().await,
        ["Blue:manual", "Directory:scim", "Green:oidc"]
    );
    let _ = (red, green);

    for absent in [json!({"groups": null}), json!({"groups": []})] {
        provider.script().claims = absent;
        app.sign_on(&provider, None).await;
        assert_eq!(
            memberships().await,
            ["Blue:manual", "Directory:scim", "Green:oidc"]
        );
    }
}

// ---- the user info -------------------------------------------------------------------------------

/// Spring's `OidcUserService`: the user info fills what the ID token leaves out, and must name its subject.
#[tokio::test]
async fn the_user_info_fills_what_the_token_leaves_out() {
    let provider = Provider::start().await;
    let app = App::new("user_info", settings(&provider)).await;
    app.account("alice", Role::User).await;
    {
        let mut script = provider.script();
        script.claims = json!({"preferred_username": null, "groups": null});
        script.user_info = Some(json!({"sub": "subject-alice", "preferred_username": "alice"}));
    }
    assert_eq!(
        app.sign_on(&provider, None).await.location,
        "/login?sso=complete"
    );
    let user_info = provider.requests_to("/userinfo");
    assert_eq!(user_info.len(), 1);
    assert_eq!(
        user_info[0].header("authorization"),
        Some("Bearer access-token-for-alice")
    );

    provider.script().user_info =
        Some(json!({"sub": "subject-mallory", "preferred_username": "alice"}));
    assert_eq!(
        app.sign_on(&provider, None).await.location,
        "/login?sso=failed"
    );
}

/// A public client: no secret, its id in the body, PKCE its only proof. On a developer's machine — a plain
/// HTTP public URL on loopback, the only plain one accepted — the cookies go without `Secure`; and the
/// redirect URI is the configured origin's, never the `Host` the request named (Java followed it).
#[tokio::test]
async fn a_public_client_on_a_developers_machine() {
    let provider = Provider::start().await;
    let mut public = settings(&provider);
    if let Some(p) = public.provider.as_mut() {
        p.client_secret = None;
        p.public_url = PublicOrigin::parse("http://localhost:3180").expect("loopback");
    }
    let app = App::new("public_client", public).await;
    app.account("alice", Role::User).await;
    let started = app.start(None).await;
    assert_eq!(
        started.query["redirect_uri"], "http://localhost:3180/login/oauth2/code/oidc",
        "the request's Host was vectispire.internal:3180"
    );
    assert!(!started.cookie.contains("Secure"), "{}", started.cookie);
    let landing = app.sign_on(&provider, None).await;
    assert_eq!(landing.location, "/login?sso=complete");
    assert!(
        landing.cookies.iter().all(|c| !c.contains("Secure")),
        "{:?}",
        landing.cookies
    );
    let token = provider.requests_to("/token");
    assert_eq!(token[0].header("authorization"), None);
    assert_eq!(
        form(&token[0].body).get("client_id").map(String::as_str),
        Some(CLIENT_ID)
    );
}

/// The provider is reached through the outbound guard: a description naming another issuer is refused, as is an
/// issuer on the metadata range — nothing is sent there.
#[tokio::test]
async fn the_provider_is_held_to_its_issuer_and_to_the_guard() {
    let provider = Provider::start().await;
    provider.script().announced_issuer = Some("https://evil.example/realms/vectispire".to_owned());
    let app = App::new("issuer", settings(&provider)).await;
    let (status, headers, _) = app
        .get("/oauth2/authorization/oidc?returnUrl=%2Fissues", None, None)
        .await;
    assert_eq!(
        (status, headers[header::LOCATION].to_str().ok()),
        (
            StatusCode::FOUND,
            Some("/login?sso=failed&returnUrl=%2Fissues")
        )
    );
    assert!(headers.get(header::SET_COOKIE).is_none());

    let mut metadata = settings(&provider);
    if let Some(p) = metadata.provider.as_mut() {
        p.issuer = "http://169.254.169.254/realms/vectispire".to_owned();
    }
    let guarded = App::new("guarded", metadata).await;
    let (status, headers, _) = guarded.get("/oauth2/authorization/oidc", None, None).await;
    assert_eq!(
        (status, headers[header::LOCATION].to_str().ok()),
        (StatusCode::FOUND, Some("/login?sso=failed"))
    );
}

/// The JVM's `client_secret_basic` headers (`parity/Oidc.java`'s `basic()`): each half form-encoded as
/// `URLEncoder` encodes it before Base64.
#[test]
fn the_client_secret_basic_header_is_the_jvms() {
    for (id, secret, header) in [
        (
            "vectispire",
            "test-secret",
            "Basic dmVjdGlzcGlyZTp0ZXN0LXNlY3JldA==",
        ),
        (
            "vectispire-ui",
            "s3cr:t \u{e9}+/ =&",
            "Basic dmVjdGlzcGlyZS11aTpzM2NyJTNBdCslQzMlQTklMkIlMkYrJTNEJTI2",
        ),
        ("client:id", "p%ss", "Basic Y2xpZW50JTNBaWQ6cCUyNXNz"),
        ("a*b~c", "~*", "Basic YSpiJTdFYzolN0Uq"),
    ] {
        let secret = ClientSecret::new(secret).expect("a secret");
        assert_eq!(client_secret_basic(id, &secret), header);
    }
}

/// Java's `LoginRateLimitFilter`: ten attempts a minute per address on the doors that verify a secret, single
/// sign-on's exchange among them — the eleventh refused before anything runs, with Java's sentence and both
/// headers; another address, or another route, untouched; an IPv6 client's whole /64 one bucket; refilled
/// continuously.
#[tokio::test]
async fn the_sign_in_doors_are_bucketed_per_address() {
    let app = App::bucketed("bucket", SignOnSettings::default(), SignInBucket::default()).await;
    // A name per attempt: the account throttle behind (five per account from a client) is not this case's.
    let tried = std::sync::atomic::AtomicUsize::new(0);
    let attempt = |peer: SocketAddr, path: &'static str| {
        let name = format!(
            "nobody{}",
            tried.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let request = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"username": name, "password": "wrong"}).to_string(),
            ))
            .expect("request");
        app.send_from(peer, request)
    };
    let office = SocketAddr::from(([10, 0, 0, 7], 4242));
    for _ in 0..10 {
        assert_eq!(
            attempt(office, "/api/v1/auth/login").await.0,
            StatusCode::UNAUTHORIZED
        );
    }
    let (status, headers, problem) = attempt(office, "/api/v1/auth/login").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{problem}");
    assert_eq!(
        problem["detail"],
        "Rate limit exceeded. Too many login attempts. Please try again in 6 seconds."
    );
    assert_eq!(problem["retryAfterSeconds"], 6);
    assert_eq!(headers[header::RETRY_AFTER], "6");
    assert_eq!(headers["x-rate-limit-retry-after-seconds"], "6");
    // The doors share the address's bucket; a route that is no door does not.
    assert_eq!(
        attempt(office, "/api/v1/auth/session/exchange").await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        attempt(office, "/api/v1/auth/mfa/verify").await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        app.get("/api/v1/auth/methods", None, None).await.0,
        StatusCode::OK
    );
    assert_eq!(
        attempt(
            SocketAddr::from(([10, 0, 0, 8], 4242)),
            "/api/v1/auth/login"
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    // Six seconds refill one attempt.
    app.clock.advance(Duration::seconds(6));
    assert_eq!(
        attempt(office, "/api/v1/auth/login").await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        attempt(office, "/api/v1/auth/login").await.0,
        StatusCode::TOO_MANY_REQUESTS
    );

    // An IPv6 client rotating its addresses within its /64 spends one bucket.
    for host in 1..=10_u16 {
        let peer = SocketAddr::from((
            std::net::Ipv6Addr::new(0x2001, 0xdb8, 7, 9, 0, 0, 0, host),
            4242,
        ));
        assert_eq!(
            attempt(peer, "/api/v1/auth/login").await.0,
            StatusCode::UNAUTHORIZED
        );
    }
    let rotated = SocketAddr::from((
        std::net::Ipv6Addr::new(0x2001, 0xdb8, 7, 9, 0xdead, 0xbeef, 0, 1),
        4242,
    ));
    assert_eq!(
        attempt(rotated, "/api/v1/auth/login").await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
}

/// Single sign-on's two browser routes are doors too: the start is anonymous and holds a request in memory
/// until its callback, so a loop on it from one address is stopped at the eleventh request of the minute —
/// the callback with it — while another address starts as usual.
#[tokio::test]
async fn the_single_sign_on_routes_are_bucketed_per_address() {
    let provider = Provider::start().await;
    let app = App::bucketed("sso_bucket", settings(&provider), SignInBucket::default()).await;
    let start = |peer: SocketAddr, path: &'static str| {
        let request = Request::builder()
            .method(Method::GET)
            .uri(path)
            .body(Body::empty())
            .expect("request");
        app.send_from(peer, request)
    };
    let looping = SocketAddr::from(([10, 0, 0, 66], 4242));
    for n in 0..10 {
        assert_eq!(
            start(looping, "/oauth2/authorization/oidc").await.0,
            StatusCode::FOUND,
            "start {n}"
        );
    }
    let (status, _, problem) = start(looping, "/oauth2/authorization/oidc").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{problem}");
    assert_eq!(problem["code"], "rate-limited");
    assert_eq!(
        start(looping, "/login/oauth2/code/oidc?code=x&state=y")
            .await
            .0,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        start(
            SocketAddr::from(([10, 0, 0, 8], 4242)),
            "/oauth2/authorization/oidc"
        )
        .await
        .0,
        StatusCode::FOUND,
        "another address is untouched"
    );
}

/// By default a first sign-on links an account by an email address the provider verified, and by nothing
/// else: a `preferred_username` is whatever the realm lets a person choose — `admin` included, in a realm
/// with self-registration. Java linked by it first.
#[tokio::test]
async fn by_default_only_a_verified_email_links_an_account() {
    let provider = Provider::start().await;
    let mut defaults = settings(&provider);
    defaults.link = LinkRules::default();
    let app = App::new("verified_email", defaults).await;
    app.account("alice", Role::User).await;
    // The realm's claims say `preferred_username: alice` and nothing of an address.
    refused_with(&app, &provider, "no_verified_email").await;
    provider.script().claims = json!({"email": "alice", "email_verified": false});
    refused_with(&app, &provider, "no_verified_email").await;
    assert_eq!(app.bound_subject("alice").await, ["-"]);
    assert_eq!(
        app.audited("LOGIN_FAILURE").await[0],
        "subject-alice | - | 10.0.0.7 | Single sign-on refused: The identity provider returned no email address it has verified, and an account is linked by a verified email only unless the realm controls usernames (vectispire.oidc.realm-controls-usernames)."
    );
    // A verified address names the account, whatever username comes beside it.
    provider.script().claims =
        json!({"preferred_username": "someone-else", "email": "Alice", "email_verified": true});
    assert_eq!(
        app.sign_on(&provider, None).await.location,
        "/login?sso=complete"
    );
    assert_eq!(app.bound_subject("alice").await, ["subject-alice"]);
}

/// A realm behind a private CA (`VECTISPIRE_OIDC_CA`): reached through that CA alone, for the discovery, the
/// keys, the token and the user info — never through the public roots, nor through another CA pinned in its
/// place, which leave the sign-on failed before a byte of HTTP reached the provider.
#[tokio::test]
async fn a_realm_behind_a_private_ca_is_reached_through_its_pinned_ca_alone() {
    use vectispire_domain::pinned_ca::{PinnedCa, Subject};
    let provider = Provider::start_tls().await;
    provider.script().user_info =
        Some(json!({"sub": "subject-alice", "preferred_username": "alice"}));
    // After the test authority's first valid day: a pinned CA is held current at every call.
    let later = now() + Duration::days(191);
    let pinned = |pem: Option<&str>| {
        let mut sign_on = settings(&provider);
        if let Some(provider) = sign_on.provider.as_mut() {
            provider.ca = pem
                .map(|pem| PinnedCa::parse(pem, later, Subject::IDENTITY_PROVIDER).expect("a CA"));
        }
        sign_on
    };
    for (name, pem) in [
        ("public_roots", None),
        ("another_ca", Some(common::OTHER_CA)),
    ] {
        let app = App::new(name, pinned(pem)).await;
        app.clock.advance(Duration::days(191));
        let (status, headers, _) = app.get("/oauth2/authorization/oidc", None, None).await;
        assert_eq!(status, StatusCode::FOUND);
        assert_eq!(headers[header::LOCATION], "/login?sso=failed", "{name}");
        assert!(
            provider.server.requests().is_empty(),
            "{name}: the handshake failed, nothing was sent"
        );
    }

    let app = App::new("own_ca", pinned(Some(common::CA))).await;
    app.clock.advance(Duration::days(191));
    provider.script().clock = Some(app.clock.clone());
    app.account("alice", Role::User).await;
    let landing = app.sign_on(&provider, None).await;
    assert_eq!(landing.location, "/login?sso=complete");
    assert_eq!(app.bound_subject("alice").await, ["subject-alice"]);
    for path in ["/openid-configuration", "/certs", "/token", "/userinfo"] {
        assert_eq!(
            provider.requests_to(path).len(),
            1,
            "{path}, through the pinned CA"
        );
    }
}

/// `VECTISPIRE_OIDC_CA[_FILE]` read at the start: a CA pinned, and a bundle that is no CA or has lapsed stopping
/// the start in `PinnedCa`'s words, naming the setting.
#[test]
fn the_provider_s_ca_is_read_at_the_start_and_refused_in_its_words() {
    let config = |extra: &[(&str, &str)]| {
        let mut vars = vec![
            (
                "VECTISPIRE_OIDC_ISSUER",
                "https://keycloak.internal/realms/v",
            ),
            ("VECTISPIRE_OIDC_CLIENT_ID", "vectispire"),
            ("VECTISPIRE_PUBLIC_URL", "https://vectispire.example"),
            // Required since a start refuses to guess its database or to serve without a key that seals; the
            // provider's CA is what is read here.
            ("VECTISPIRE_DB_URL", "jdbc:mysql://db:3306/vectispire"),
            (
                "ENCRYPTION_KEY",
                "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=",
            ),
        ];
        vars.extend_from_slice(extra);
        vectispire_server::config::Config::from_lookup(
            &|name| {
                vars.iter()
                    .find(|(n, _)| *n == name)
                    .map(|(_, v)| (*v).to_owned())
            },
            &|path| (path == "/etc/vectispire/oidc-ca.pem").then(|| common::CA.to_owned()),
        )
    };
    let pinned = config(&[("VECTISPIRE_OIDC_CA_FILE", "/etc/vectispire/oidc-ca.pem")])
        .expect("a CA from its file");
    let ca = pinned.sign_on.provider.and_then(|p| p.ca).expect("pinned");
    assert_eq!(ca.subject(), "CN=Vectispire test collector CA");
    assert!(
        config(&[])
            .expect("none")
            .sign_on
            .provider
            .is_some_and(|p| p.ca.is_none())
    );
    let refused = |pem: &str| match config(&[("VECTISPIRE_OIDC_CA", pem)]) {
        Err(error) => error.to_string(),
        Ok(_) => String::new(),
    };
    // A leaf pasted in place of its issuer, and what is not a certificate: refused in `PinnedCa`'s words. (Its
    // dates are read against the wall clock here, the configuration's: no fixed instant would stay valid.)
    assert_eq!(
        refused(common::LEAF),
        "VECTISPIRE_OIDC_CA: \"CN=localhost\" is not a certificate authority (its basic constraints do not say CA): pin the CA that issued the identity provider's certificate, not the identity provider's own."
    );
    assert_eq!(
        refused("not a certificate"),
        "VECTISPIRE_OIDC_CA: The identity provider's CA holds no certificate. Paste it in PEM form, -----BEGIN CERTIFICATE----- included."
    );
}
