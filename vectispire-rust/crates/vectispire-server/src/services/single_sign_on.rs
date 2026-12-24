//! Single sign-on through an OpenID Connect provider — Java's `OidcConfiguration`, `SignOnReturn` and
//! `AuthenticationFlowService.completeFederatedSignIn`, with what Spring Security's OAuth2 client did for
//! them written out: discovery, the authorization request, the code exchange, the ID token's signature and
//! claims, the user info.
//!
//! **The provider authenticates; Vectispire still issues the session.** The callback ends in a hand-off
//! session whose token travels in a one-time cookie (`zs_handoff`), which the sign-in screen trades for a
//! session of its own (`POST /api/v1/auth/session/exchange`). Not the URL fragment: a token in the address
//! bar reaches the history and every extension reading it.
//!
//! **Present only when configured.** Without `VECTISPIRE_OIDC_ISSUER` there is no provider, no button,
//! and the two routes answer what an unknown route answers.
//!
//! **An authorization request is bound to the browser that started it**: its state, nonce and PKCE
//! verifier are held here, in memory, under the hash of a random cookie (`zs_sso`) only the callback's path
//! receives — Java held them in a servlet session. The callback takes the request out, so it is used once
//! whatever it comes to; a callback from another browser, a replayed one or one past ten minutes finds
//! nothing. Per process, as Java's sessions were: several instances need the callback routed to the one that
//! started it.
//!
//! **The start is anonymous, so its memory is shared fairly**: the sign-in bucket is in front of it and of the
//! callback (ten a minute per address), each client address keeps at most [`PENDING_PER_ADDRESS`] requests —
//! a new one drops its own oldest — and past [`MAX_PENDING`] in all the oldest anywhere is dropped. Java's
//! sessions had no bound; the first Rust bound refused every new start once full, which anyone could fill.
//!
//! **Where browsers reach this instance is configured, never read from the request**: `VECTISPIRE_PUBLIC_URL`
//! is required with a provider, `https` unless it names this machine ([`PublicOrigin`]). It is the redirect
//! URI, and its scheme decides `Secure` on both cookies; Java followed the `Host` header over plain HTTP.
//!
//! **Every request to the provider goes through the outbound door** ([`crate::pinned::OutboundHttp`]): the
//! guard asked at every call — private and loopback addresses accepted, as a realm usually sits on the
//! internal network, never the metadata ranges nor Vectispire's own endpoints —, the connection pinned to the
//! checked addresses, no redirect, bounded. Java's client reached the provider directly.

use crate::auth::Client;
use crate::pinned::{Call, Method};
use crate::state::AppState;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use vectispire_crypto::oidc::{AuthorizationSecrets, JwsError, KeySet, s256};
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::oidc::id_token::{
    Expected, FederatedIdentity, InvalidIdToken, ProviderMetadata, UnusableMetadata, same_subject,
    validate,
};
use vectispire_domain::oidc::{
    LinkRules, Refusal, SecondFactorPolicy, SignInMethods, SignOnRefused, Subject, claimed_groups,
    signed_in_through,
};
use vectispire_domain::outbound::Policy;
use vectispire_domain::pinned_ca::{self, PinnedCa};
use vectispire_domain::return_path::{ReturnPath, form_encoded};
use vectispire_domain::session::HANDOFF_LIFETIME;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_kernel::secret::Secret;
use vectispire_storage::audit::Record;
use vectispire_storage::sessions::Origin;
use vectispire_storage::sign_on::{self, NewHandoff, SignOn};

/// The one-time cookie that carries the hand-off's token from the callback to the sign-in screen
/// (Java's `OidcConfiguration.HANDOFF_COOKIE`).
pub(crate) const HANDOFF_COOKIE: &str = "zs_handoff";

/// The cookie binding an authorization request to the browser that started it.
pub(crate) const BINDING_COOKIE: &str = "zs_sso";

/// Where the provider sends the browser back — the path Spring's `oauth2Login` listens on, which every
/// realm configured for the Java control plane lists as its redirect URI. Kept, or each realm would refuse
/// the switch with "invalid redirect_uri".
pub(crate) const CALLBACK_PATH: &str = "/login/oauth2/code/oidc";

/// What a provider is asked for: who, their profile, their address — Java's registration.
const SCOPES: &str = "openid profile email";

/// The scopes whose claims the user-info endpoint returns: one granted, the user info is read (Spring's
/// `OidcUserService.shouldRetrieveUserInfo`).
const USER_INFO_SCOPES: [&str; 4] = ["profile", "email", "address", "phone"];

/// How long an authorization request waits for its callback: long enough for a person to sign in at the
/// provider, short enough that an abandoned one does not linger.
const PENDING_LIFETIME: Duration = Duration::minutes(10);

/// The authorization requests held at once. The start is anonymous: without a bound, a loop on it would be
/// a way to fill the process's memory. Reached, the oldest is dropped — **never a new start refused**, or one
/// client filling the map would close single sign-on to everybody.
pub(crate) const MAX_PENDING: usize = 10_000;

/// The requests one client address (its /64 in IPv6) keeps waiting: a ninth drops its own oldest. A person
/// opening sign-on in a few tabs is far below it; a loop from one address only ever replaces its own.
pub(crate) const PENDING_PER_ADDRESS: usize = 8;

/// How long the provider's keys are trusted before they are fetched again (Nimbus's default cache).
const KEYS_LIFETIME: Duration = Duration::minutes(5);

/// A token naming a key the set does not hold fetches the set again — at most this often, so a stream of
/// forged `kid`s cannot make this process hammer the provider.
const KEYS_REFETCH_FLOOR: Duration = Duration::seconds(30);

/// The client's secret. `Debug` never shows it (its [`Secret`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientSecret(Secret);

impl ClientSecret {
    /// `None` for a blank secret — a public client, as Java's registration reads one.
    #[must_use]
    pub fn new(secret: &str) -> Option<Self> {
        (!secret.trim().is_empty()).then(|| Self(Secret::new(secret)))
    }
}

/// The provider, from `VECTISPIRE_OIDC_*`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderSettings {
    /// The realm's issuer — the one whose `/.well-known/openid-configuration` describes the rest.
    pub issuer: String,
    pub client_id: String,
    /// `None`: a public client, authenticated by nothing but PKCE.
    pub client_secret: Option<ClientSecret>,
    /// The button's label (`VECTISPIRE_OIDC_NAME`, "Single sign-on").
    pub name: String,
    /// Where browsers reach this instance (`VECTISPIRE_PUBLIC_URL`), required with a provider: the redirect URI
    /// is built on it, and its scheme decides `Secure` on the cookies.
    pub public_url: PublicOrigin,
    /// `VECTISPIRE_OIDC_CA[_FILE]`: a realm behind a private CA, trusted for the provider's calls alone — the
    /// discovery, the keys, the token and the user info — **in place of** the public CAs, and checked current
    /// at every call. `None`: the webpki roots.
    pub ca: Option<PinnedCa>,
}

/// `VECTISPIRE_PUBLIC_URL` as single sign-on reads it: an `https` origin, or `http` on this machine only — a
/// developer's realm on `localhost`, where browsers treat the origin as secure anyway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicOrigin {
    url: String,
    secure: bool,
}

/// Why `VECTISPIRE_PUBLIC_URL` cannot be single sign-on's origin.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UnusableOrigin {
    #[error(
        "single sign-on needs it: the address people reach Vectispire at, https://… — the provider sends the browser back there"
    )]
    Missing,
    #[error("{0:?} is not an http(s) URL with a host")]
    NotAUrl(String),
    #[error(
        "{0:?} is plain HTTP on another host than this machine: single sign-on's cookies would travel unprotected; give the https:// address"
    )]
    PlainHttp(String),
    #[error(
        "{0:?} carries a query or a fragment: give the origin, with a path if Vectispire is served under one"
    )]
    Extra(String),
}

impl PublicOrigin {
    /// # Errors
    /// Not an http(s) URL, plain HTTP on another host than loopback, or with a query or a fragment.
    pub fn parse(raw: &str) -> Result<Self, UnusableOrigin> {
        let trimmed = raw.trim();
        let url = reqwest::Url::parse(trimmed)
            .ok()
            .filter(|url| matches!(url.scheme(), "http" | "https") && url.has_host())
            .ok_or_else(|| UnusableOrigin::NotAUrl(trimmed.to_owned()))?;
        if url.query().is_some() || url.fragment().is_some() {
            return Err(UnusableOrigin::Extra(trimmed.to_owned()));
        }
        let secure = url.scheme() == "https";
        let host = url
            .host_str()
            .unwrap_or_default()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        let loopback = host == "localhost"
            || host.ends_with(".localhost")
            || host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|address| address.is_loopback());
        if !secure && !loopback {
            return Err(UnusableOrigin::PlainHttp(trimmed.to_owned()));
        }
        Ok(Self {
            url: trimmed.trim_end_matches('/').to_owned(),
            secure,
        })
    }

    /// The origin, without a trailing slash.
    #[must_use]
    pub(crate) fn as_str(&self) -> &str {
        &self.url
    }

    /// Whether browsers reach it over HTTPS — `Secure` on the cookies.
    #[must_use]
    pub(crate) const fn secure(&self) -> bool {
        self.secure
    }
}

/// Everything single sign-on reads from the configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignOnSettings {
    pub provider: Option<ProviderSettings>,
    /// `VECTISPIRE_PASSWORD_LOGIN` as asked — honoured only behind a provider ([`SignInMethods`]).
    pub password_requested: bool,
    pub link: LinkRules,
    pub second_factor: SecondFactorPolicy,
}

impl Default for SignOnSettings {
    fn default() -> Self {
        Self {
            provider: None,
            password_requested: true,
            link: LinkRules::default(),
            second_factor: SecondFactorPolicy::default(),
        }
    }
}

impl SignOnSettings {
    #[must_use]
    pub const fn methods(&self) -> SignInMethods {
        SignInMethods::new(self.provider.is_some(), self.password_requested)
    }
}

/// Single sign-on as the process runs it: the settings, and — with a provider — what it learnt of it and
/// the authorization requests waiting for their callback.
#[derive(Debug, Default)]
pub struct SingleSignOn {
    settings: SignOnSettings,
    provider: Option<Provider>,
}

#[derive(Debug)]
struct Provider {
    settings: ProviderSettings,
    /// Read once, and kept for the process's life as Java's registration was.
    metadata: tokio::sync::Mutex<Option<Arc<ProviderMetadata>>>,
    /// Held across a fetch: two callbacks needing the keys fetch them once.
    keys: tokio::sync::Mutex<Option<(Arc<KeySet>, Instant)>>,
    pending: Mutex<HashMap<String, Pending>>,
}

/// An authorization request waiting for its callback. The three values the callback must match are
/// [`Secret`]s: none of them is printed.
#[derive(Debug)]
struct Pending {
    state: Secret,
    nonce: Secret,
    code_verifier: Secret,
    redirect_uri: String,
    return_path: Option<ReturnPath>,
    /// The client address's bucket (`client_bucket`): what [`PENDING_PER_ADDRESS`] counts.
    address: String,
    started_at: Instant,
}

/// Why a sign-on did not complete — the provider refused the exchange, answered something unusable, or the
/// callback was not this browser's. Logged, and the browser sent back with `sso=failed`; never audited, as
/// Java's failure handler only logged. The sentences carry no token, code or claim value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Failure {
    #[error("no authorization request of this browser is waiting for this callback")]
    NoRequest,
    #[error("the callback's state is not the one this browser was sent with")]
    State,
    #[error("the provider answered the authorization with an error")]
    ProviderError,
    #[error("the callback carries no authorization code")]
    NoCode,
    #[error("the provider could not be reached: {0}")]
    Unreachable(String),
    #[error("{0}")]
    Metadata(#[from] UnusableMetadata),
    #[error("the provider's authorization endpoint is not an http(s) URL")]
    AuthorizationEndpoint,
    #[error("the provider refused the code exchange (HTTP {0})")]
    Exchange(u16),
    #[error("the provider's token response is unusable: {0}")]
    TokenResponse(&'static str),
    #[error("{0}")]
    Signature(#[from] JwsError),
    #[error("{0}")]
    Claims(#[from] InvalidIdToken),
    #[error("the provider's user info is unusable: {0}")]
    UserInfo(&'static str),
    #[error("the random source failed")]
    Random,
    #[error("the sign-on could not be recorded: {0}")]
    Storage(String),
}

/// How a callback ends for the browser.
#[derive(Debug)]
pub(crate) enum Ending {
    /// Signed in: the hand-off's token, its only copy — the row holds its hash.
    SignedIn {
        handoff: Secret,
        return_path: Option<ReturnPath>,
    },
    Refused {
        refusal: Refusal,
        return_path: Option<ReturnPath>,
    },
    Failed {
        failure: Failure,
        return_path: Option<ReturnPath>,
    },
}

impl SingleSignOn {
    #[must_use]
    pub(crate) fn new(settings: SignOnSettings) -> Self {
        let provider = settings.provider.clone().map(|settings| Provider {
            settings,
            metadata: tokio::sync::Mutex::new(None),
            keys: tokio::sync::Mutex::new(None),
            pending: Mutex::new(HashMap::new()),
        });
        Self { settings, provider }
    }

    #[must_use]
    pub(crate) const fn methods(&self) -> SignInMethods {
        self.settings.methods()
    }

    /// Whether `VECTISPIRE_PUBLIC_URL` uses HTTPS (decides `Secure` on cookies cleared or set).
    #[must_use]
    pub(crate) fn secure(&self) -> bool {
        self.provider.as_ref().is_some_and(Provider::secure)
    }

    /// The button's label, with a provider.
    #[must_use]
    pub(crate) fn label(&self) -> Option<&str> {
        self.provider.as_ref().map(|p| p.settings.name.as_str())
    }

    #[must_use]
    pub const fn configured(&self) -> bool {
        self.provider.is_some()
    }

    /// Reads the provider's description now, so a misconfigured issuer is said at start — without stopping
    /// it: password sign-in is the way in while the realm is unreachable.
    ///
    /// # Errors
    /// What reading it came to.
    pub async fn warm_up(&self, state: &AppState) -> Result<(), Failure> {
        match &self.provider {
            Some(provider) => provider.metadata(state).await.map(|_| ()),
            None => Ok(()),
        }
    }

    /// `GET /oauth2/authorization/oidc`: the browser handed to the provider, the request remembered under a
    /// fresh binding cookie. `None` without a provider.
    pub(crate) async fn start(
        &self,
        state: &AppState,
        client: &Client,
        return_url: Option<&str>,
    ) -> Option<Response> {
        let provider = self.provider.as_ref()?;
        // **Remembered at the start, never read from the callback**: a `returnUrl` on the callback is the
        // provider's URL plus whatever an attacker appended. A start without one forgets any earlier one —
        // the earlier request is not this browser's any more.
        let return_path = return_url.and_then(ReturnPath::parse);
        Some(
            match provider.begin(state, client, return_path.clone()).await {
                Ok((location, binding, secure)) => {
                    redirect(&location, &[binding_cookie(&binding, secure)])
                }
                Err(failure) => {
                    tracing::warn!(%failure, "Single sign-on failed");
                    redirect(
                        &ReturnPath::login_redirect(return_path.as_ref(), "sso=failed"),
                        &[],
                    )
                }
            },
        )
    }

    /// `GET /login/oauth2/code/oidc`: the provider's answer, exchanged and checked, and the sign-in made.
    /// `None` without a provider.
    pub(crate) async fn callback(
        &self,
        state: &AppState,
        headers: &HeaderMap,
        query: &[(String, String)],
        client: &Client,
    ) -> Option<Response> {
        let provider = self.provider.as_ref()?;
        let ending = provider
            .finish(state, &self.settings, headers, query, client)
            .await;
        // The binding is spent whatever happened: cleared in the browser too.
        let cleared = format!(
            "{BINDING_COOKIE}=; Path={CALLBACK_PATH}; Max-Age=0; HttpOnly; SameSite=Lax{}",
            if provider.secure() { "; Secure" } else { "" }
        );
        Some(match ending {
            Ending::SignedIn {
                handoff,
                return_path,
            } => {
                // The client's leg decides `Secure`: the public URL's scheme, which is what the browser used.
                let secure = provider.secure();
                let handoff = format!(
                    "{HANDOFF_COOKIE}={}; Path=/; Max-Age={}; HttpOnly; SameSite=Lax{}",
                    handoff.expose(),
                    HANDOFF_LIFETIME.whole_seconds(),
                    if secure { "; Secure" } else { "" }
                );
                // Back to the sign-in screen, which completes it: the token is not in the page's memory
                // yet, and naming the case saves the page an exchange on every visit.
                redirect(
                    &ReturnPath::login_redirect(return_path.as_ref(), "sso=complete"),
                    &[cleared, handoff],
                )
            }
            // A code, never a sentence: the screen shows its own words.
            Ending::Refused {
                refusal,
                return_path,
            } => redirect(
                &ReturnPath::login_redirect(
                    return_path.as_ref(),
                    &format!("sso=refused&reason={}", refusal.wire_name()),
                ),
                &[cleared],
            ),
            Ending::Failed {
                failure,
                return_path,
            } => {
                tracing::warn!(%failure, "Single sign-on failed");
                redirect(
                    &ReturnPath::login_redirect(return_path.as_ref(), "sso=failed"),
                    &[cleared],
                )
            }
        })
    }
}

/// Room for one more request from `address`: the expired ones dropped, then the address's own oldest past
/// `per_address`, then the oldest anywhere past `capacity`. Never a refusal — the start is anonymous, and a map
/// that refuses once full is closed by whoever fills it.
fn make_room(
    pending: &mut HashMap<String, Pending>,
    address: &str,
    now: Instant,
    per_address: usize,
    capacity: usize,
) {
    pending.retain(|_, request| now - request.started_at < PENDING_LIFETIME);
    let oldest = |pending: &HashMap<String, Pending>, only: Option<&str>| {
        pending
            .iter()
            .filter(|(_, request)| only.is_none_or(|a| request.address == a))
            .min_by_key(|(_, request)| request.started_at)
            .map(|(key, _)| key.clone())
    };
    while pending.values().filter(|r| r.address == address).count() >= per_address.max(1) {
        match oldest(pending, Some(address)) {
            Some(key) => pending.remove(&key),
            None => break,
        };
    }
    while pending.len() >= capacity.max(1) {
        match oldest(pending, None) {
            Some(key) => pending.remove(&key),
            None => break,
        };
    }
}

/// A `302` to a page of this origin, never stored by a cache: it carries cookies.
fn redirect(location: &str, cookies: &[String]) -> Response {
    let mut response = StatusCode::FOUND.into_response();
    let headers = response.headers_mut();
    if let Ok(value) = HeaderValue::from_str(location) {
        headers.insert(header::LOCATION, value);
    }
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-store, max-age=0, must-revalidate"),
    );
    for cookie in cookies {
        if let Ok(value) = HeaderValue::from_str(cookie) {
            headers.append(header::SET_COOKIE, value);
        }
    }
    response
}

fn binding_cookie(binding: &str, secure: bool) -> String {
    format!(
        "{BINDING_COOKIE}={binding}; Path={CALLBACK_PATH}; Max-Age={}; HttpOnly; SameSite=Lax{}",
        PENDING_LIFETIME.whole_seconds(),
        if secure { "; Secure" } else { "" }
    )
}

/// A cookie's value from the request, when it carries a non-blank one.
#[must_use]
pub(crate) fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|line| line.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(found, value)| *found == name && !value.trim().is_empty())
        .map(|(_, value)| value)
}

/// The first value of each parameter of a query string, decoded.
#[must_use]
pub(crate) fn query_pairs(query: Option<&str>) -> Vec<(String, String)> {
    let Some(query) = query else {
        return Vec::new();
    };
    reqwest::Url::parse(&format!("http://query.invalid/?{query}"))
        .map(|url| url.query_pairs().into_owned().collect())
        .unwrap_or_default()
}

fn first<'a>(query: &'a [(String, String)], name: &str) -> Option<&'a str> {
    query
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct TokenResponse {
    #[serde(default)]
    access_token: Option<Secret>,
    #[serde(default)]
    token_type: Option<String>,
    #[serde(default)]
    id_token: Option<Secret>,
    #[serde(default)]
    scope: Option<String>,
}

const LABEL: &str = "Identity provider";

impl Provider {
    /// The provider's pinned CA, when one is configured — refused once it lapsed, as every pinned CA is at
    /// each use: the TLS stack does not read an anchor's own dates.
    fn trust(&self, state: &AppState) -> Result<Option<&PinnedCa>, Failure> {
        let Some(ca) = &self.settings.ca else {
            return Ok(None);
        };
        let now = state.clock.now();
        ca.clone()
            .require_current(now, pinned_ca::Subject::IDENTITY_PROVIDER)
            .map(|_| Some(ca))
            .map_err(|lapsed| Failure::Unreachable(lapsed.0))
    }

    /// Whether the browser reaches this instance over HTTPS: the configured public URL's scheme.
    const fn secure(&self) -> bool {
        self.settings.public_url.secure()
    }

    /// The provider's description, read once.
    async fn metadata(&self, state: &AppState) -> Result<Arc<ProviderMetadata>, Failure> {
        let mut held = self.metadata.lock().await;
        if let Some(metadata) = held.as_ref() {
            return Ok(Arc::clone(metadata));
        }
        let url = format!(
            "{}/.well-known/openid-configuration",
            self.settings.issuer.trim_end_matches('/')
        );
        let document = get_json(state, &url, &[], self.trust(state)?).await?;
        let metadata = Arc::new(ProviderMetadata::read(&document, &self.settings.issuer)?);
        *held = Some(Arc::clone(&metadata));
        Ok(metadata)
    }

    /// The provider's keys, fetched again past their lifetime, or when a token names a key they do not
    /// hold and the last fetch is older than the floor.
    async fn keys(
        &self,
        state: &AppState,
        metadata: &ProviderMetadata,
        kid: Option<&str>,
    ) -> Result<Arc<KeySet>, Failure> {
        let mut held = self.keys.lock().await;
        let now = state.clock.now();
        if let Some((keys, fetched_at)) = held.as_ref() {
            let age = now - *fetched_at;
            if age < KEYS_LIFETIME && (keys.knows(kid) || age < KEYS_REFETCH_FLOOR) {
                return Ok(Arc::clone(keys));
            }
        }
        let document = get_json(state, &metadata.jwks_uri, &[], self.trust(state)?).await?;
        let keys = Arc::new(KeySet::parse(&document.to_string())?);
        *held = Some((Arc::clone(&keys), now));
        Ok(keys)
    }

    /// The configured origin and the callback's path — never the request's `Host`.
    fn redirect_uri(&self) -> String {
        format!("{}{CALLBACK_PATH}", self.settings.public_url.as_str())
    }

    async fn begin(
        &self,
        state: &AppState,
        client: &Client,
        return_path: Option<ReturnPath>,
    ) -> Result<(String, String, bool), Failure> {
        let metadata = self.metadata(state).await?;
        let redirect_uri = self.redirect_uri();
        let secrets = AuthorizationSecrets::generate().map_err(|_| Failure::Random)?;
        let binding = vectispire_crypto::random_bytes(32)
            .map(|bytes| URL_SAFE_NO_PAD.encode(bytes))
            .map_err(|_| Failure::Random)?;

        let mut location = reqwest::Url::parse(&metadata.authorization_endpoint)
            .ok()
            .filter(|url| matches!(url.scheme(), "https" | "http"))
            .ok_or(Failure::AuthorizationEndpoint)?;
        location
            .query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.settings.client_id)
            .append_pair("scope", SCOPES)
            .append_pair("state", secrets.state.expose())
            .append_pair("redirect_uri", &redirect_uri)
            // The provider is sent the nonce's hash and puts it in the ID token; the nonce itself stays here.
            .append_pair("nonce", &s256(secrets.nonce.expose()))
            .append_pair("code_challenge", &s256(secrets.code_verifier.expose()))
            .append_pair("code_challenge_method", "S256");

        let now = state.clock.now();
        let mut pending = self
            .pending
            .lock()
            .map_err(|_| Failure::Storage("the pending sign-ons' lock is poisoned".to_owned()))?;
        let address = vectispire_domain::tickets::client_bucket(&client.address);
        make_room(
            &mut pending,
            &address,
            now,
            PENDING_PER_ADDRESS,
            MAX_PENDING,
        );
        // Held under the binding's hash: this map holds no value a browser could present.
        pending.insert(
            vectispire_crypto::session_hash_of(&binding),
            Pending {
                state: secrets.state,
                nonce: secrets.nonce,
                code_verifier: secrets.code_verifier,
                redirect_uri,
                return_path,
                address,
                started_at: now,
            },
        );
        Ok((location.into(), binding, self.secure()))
    }

    /// The request this browser started, taken out: used once whatever the callback comes to.
    fn take(&self, headers: &HeaderMap, now: Instant) -> Option<Pending> {
        let binding = cookie(headers, BINDING_COOKIE)?;
        let mut pending = self.pending.lock().ok()?;
        pending
            .remove(&vectispire_crypto::session_hash_of(binding))
            .filter(|request| now - request.started_at < PENDING_LIFETIME)
    }

    async fn finish(
        &self,
        state: &AppState,
        settings: &SignOnSettings,
        headers: &HeaderMap,
        query: &[(String, String)],
        client: &Client,
    ) -> Ending {
        let Some(request) = self.take(headers, state.clock.now()) else {
            return Ending::Failed {
                failure: Failure::NoRequest,
                return_path: None,
            };
        };
        let return_path = request.return_path.clone();
        let identity = match self.identity(state, query, &request).await {
            Ok(identity) => identity,
            Err(failure) => {
                return Ending::Failed {
                    failure,
                    return_path,
                };
            }
        };
        // `GET /login/oauth2/code/oidc` is skipped by `pipeline::detach` because `GET.is_safe()`, yet
        // `sign_in` commits account creation/linking, team grants, and `t_sso_handoff` before writing
        // the `LoginSuccess` / `LoginFailure` audit entry. Detach it onto `state.work.tasks` with a
        // `Cut` deadline so a client disconnect or 60s timeout after DB commit never drops the audit.
        let detached_state = state.clone();
        let detached_settings = settings.clone();
        let detached_identity = identity.clone();
        let detached_client = client.clone();
        let bound = state
            .access
            .pipeline
            .detached_bound(&axum::http::Method::GET, Some(CALLBACK_PATH));
        let witness: Arc<dyn crate::pipeline::Witness> = Arc::new(state.clone());
        let outcome = match crate::pipeline::detach_future(
            &state.work.tasks,
            witness,
            axum::http::Method::GET,
            Some(CALLBACK_PATH),
            bound,
            async move {
                sign_in(
                    &detached_state,
                    &detached_settings,
                    &detached_identity,
                    &detached_client,
                )
                .await
            },
        )
        .await
        {
            Ok(result) => result,
            Err(_) => {
                return Ending::Failed {
                    failure: Failure::Storage("sign-on exceeded its detached bound".to_owned()),
                    return_path,
                };
            }
        };
        match outcome {
            Ok(Ok(handoff)) => Ending::SignedIn {
                handoff,
                return_path,
            },
            Ok(Err(refused)) => Ending::Refused {
                refusal: refused.code(),
                return_path,
            },
            Err(failure) => Ending::Failed {
                failure,
                return_path,
            },
        }
    }

    /// Who the provider says this is: the callback held to the request, the code exchanged, the ID token's
    /// signature and claims checked, the user info read where Spring read it.
    async fn identity(
        &self,
        state: &AppState,
        query: &[(String, String)],
        request: &Pending,
    ) -> Result<FederatedIdentity, Failure> {
        let returned_state = first(query, "state").unwrap_or_default();
        if !vectispire_crypto::secret_equals(returned_state, request.state.expose()) {
            return Err(Failure::State);
        }
        if first(query, "error").is_some() {
            return Err(Failure::ProviderError);
        }
        let code = first(query, "code")
            .filter(|c| !c.is_empty())
            .ok_or(Failure::NoCode)?;
        let metadata = self.metadata(state).await?;
        let tokens = self.exchange(state, &metadata, code, request).await?;
        let id_token = tokens
            .id_token
            .as_ref()
            .ok_or(Failure::TokenResponse("it carries no ID token"))?;
        let access_token = tokens
            .access_token
            .as_ref()
            .filter(|t| !t.is_empty())
            .ok_or(Failure::TokenResponse("it carries no access token"))?;
        if !tokens
            .token_type
            .as_deref()
            .is_some_and(|t| t.eq_ignore_ascii_case("Bearer"))
        {
            return Err(Failure::TokenResponse("its token type is not Bearer"));
        }

        let unverified = vectispire_crypto::oidc::read(id_token.expose())?;
        let keys = self
            .keys(state, &metadata, unverified.kid.as_deref())
            .await?;
        let payload = unverified.verify(&keys)?;
        let claims: Map<String, Value> = serde_json::from_slice(&payload)
            .map_err(|_| Failure::TokenResponse("the ID token's payload is not a JSON object"))?;
        validate(
            &claims,
            Expected {
                issuer: &metadata.issuer,
                client_id: &self.settings.client_id,
                nonce: &s256(request.nonce.expose()),
                now: state.clock.now(),
            },
        )?;

        let user_info = match &metadata.userinfo_endpoint {
            Some(endpoint) if reads_user_info(tokens.scope.as_deref()) => {
                let mut auth_header = [(
                    "Authorization".to_owned(),
                    format!("Bearer {}", access_token.expose()),
                )];
                let fetched = get_json(state, endpoint, &auth_header, self.trust(state)?).await;
                zeroize::Zeroize::zeroize(&mut auth_header[0].1);
                let answer = fetched.map_err(|_| {
                    Failure::UserInfo("the endpoint did not answer a JSON document")
                })?;
                let Value::Object(info) = answer else {
                    return Err(Failure::UserInfo("it is not a JSON object"));
                };
                if !same_subject(&claims, &info) {
                    return Err(Failure::UserInfo("it names another subject"));
                }
                Some(info)
            }
            _ => None,
        };
        Ok(FederatedIdentity::of(&claims, user_info.as_ref()))
    }

    /// The authorization code for tokens, at the token endpoint: the same redirect URI, the PKCE verifier,
    /// and the client's secret as `client_secret_basic` — each half form-encoded before Base64, as Spring
    /// sends it (JVM values in `tests/single_sign_on.rs`).
    async fn exchange(
        &self,
        state: &AppState,
        metadata: &ProviderMetadata,
        code: &str,
        request: &Pending,
    ) -> Result<TokenResponse, Failure> {
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", request.redirect_uri.as_str()),
            ("code_verifier", request.code_verifier.expose()),
        ];
        let mut headers = vec![
            (
                "Content-Type".to_owned(),
                "application/x-www-form-urlencoded;charset=UTF-8".to_owned(),
            ),
            ("Accept".to_owned(), "application/json".to_owned()),
        ];
        match &self.settings.client_secret {
            Some(secret) => headers.push((
                "Authorization".to_owned(),
                client_secret_basic(&self.settings.client_id, secret),
            )),
            None => form.push(("client_id", self.settings.client_id.as_str())),
        }
        let body = form
            .iter()
            .map(|(name, value)| format!("{name}={}", form_encoded(value)))
            .collect::<Vec<_>>()
            .join("&");
        let mut answer = state
            .egress
            .calls
            .call(Call {
                method: Method::Post,
                url: &metadata.token_endpoint,
                policy: Policy::InternalAllowed,
                label: LABEL,
                headers: &headers,
                body: Some(&body),
                trust: self.trust(state)?,
            })
            .await
            .map_err(|e| Failure::Unreachable(e.to_string()))?;
        if !(200..300).contains(&answer.status) {
            zeroize::Zeroize::zeroize(&mut answer.body);
            return Err(Failure::Exchange(answer.status));
        }
        let parsed = serde_json::from_str(&answer.body)
            .map_err(|_| Failure::TokenResponse("it is not a JSON token response"));
        zeroize::Zeroize::zeroize(&mut answer.body);
        parsed
    }
}

/// `Basic base64(urlencode(client_id) ":" urlencode(secret))` — RFC 6749 §2.3.1, as Spring encodes it.
#[must_use]
pub fn client_secret_basic(client_id: &str, secret: &ClientSecret) -> String {
    format!(
        "Basic {}",
        STANDARD.encode(format!(
            "{}:{}",
            form_encoded(client_id),
            form_encoded(secret.0.expose())
        ))
    )
}

/// Spring's rule: the user info is read when the token response grants one of the scopes it serves, or
/// names no scope at all (the requested ones were granted).
fn reads_user_info(granted: Option<&str>) -> bool {
    granted.is_none_or(|scopes| {
        scopes
            .split_whitespace()
            .any(|scope| USER_INFO_SCOPES.contains(&scope))
    })
}

async fn get_json(
    state: &AppState,
    url: &str,
    extra: &[(String, String)],
    trust: Option<&PinnedCa>,
) -> Result<Value, Failure> {
    let mut headers = vec![("Accept".to_owned(), "application/json".to_owned())];
    headers.extend_from_slice(extra);
    let answer = state
        .egress
        .calls
        .call(Call {
            method: Method::Get,
            url,
            policy: Policy::InternalAllowed,
            label: LABEL,
            headers: &headers,
            body: None,
            trust,
        })
        .await
        .map_err(|e| Failure::Unreachable(e.to_string()))?;
    if !(200..300).contains(&answer.status) {
        return Err(Failure::Unreachable(format!(
            "{LABEL}: HTTP {}.",
            answer.status
        )));
    }
    serde_json::from_str(&answer.body)
        .map_err(|_| Failure::Unreachable(format!("{LABEL}: the answer is not JSON.")))
}

/// Signs somebody in on a provider's word — the second factor it states, the account it binds to, the
/// teams its groups claim and the hand-off, then the audit entry. **The second factor is checked before
/// the account is resolved**: a refused sign-on must not bind a subject on its way out. **The audit entry
/// follows the commit**, a refusal's included.
async fn sign_in(
    state: &AppState,
    settings: &SignOnSettings,
    identity: &FederatedIdentity,
    client: &Client,
) -> Result<Result<Secret, SignOnRefused>, Failure> {
    let issuer = identity.issuer.as_deref().unwrap_or_default();
    let subject_text = identity.subject.clone().unwrap_or_default();
    let refused = |refusal: SignOnRefused| {
        Record::new(
            AuditOperation::LoginFailure,
            subject_text.clone(),
            refusal.audited(),
        )
        .from_client(Some(client.address.clone()), client.user_agent.clone())
    };
    let decided = settings
        .second_factor
        .require(identity.amr.as_deref(), identity.acr.as_deref())
        .and_then(|second_factor| {
            Subject::parse(identity.subject.as_deref(), identity.issuer.as_deref())
                .map(|subject| (second_factor, subject))
        });
    let (second_factor, subject) = match decided {
        Ok(decided) => decided,
        Err(refusal) => {
            // Audited like any refused sign-in: a token from the realm that maps to no account is exactly
            // the attempt somebody should be able to find afterwards.
            state.audit(refused(refusal)).await;
            return Ok(Err(refusal));
        }
    };
    let now = state.clock.now();
    let issued = vectispire_crypto::issue_session_token().map_err(|_| Failure::Random)?;
    let handoff = NewHandoff {
        token_hash: vectispire_crypto::handoff_hash_of(issued.token.expose()),
        id: vectispire_crypto::issue_session_id().map_err(|_| Failure::Random)?,
        opened_at: now,
        expires_at: now + HANDOFF_LIFETIME,
        assurance: settings
            .second_factor
            .assurance(identity.amr.as_deref(), identity.acr.as_deref()),
    };
    let groups = claimed_groups(identity.groups.as_deref());
    let outcome = sign_on::sign_on(
        &state.db,
        SignOn {
            subject: &subject,
            claimed: &identity.claimed,
            rules: settings.link,
            groups: groups.as_deref(),
            handoff: &handoff,
            origin: Origin {
                user_agent: client.user_agent.as_deref(),
                ip_address: Some(&client.address),
            },
        },
    )
    .await
    .map_err(|e| Failure::Storage(e.to_string()))?;
    match outcome {
        Ok(account) => {
            state
                .audit(
                    Record::new(
                        AuditOperation::LoginSuccess,
                        account.username.clone(),
                        signed_in_through(issuer, &second_factor),
                    )
                    .by(account.username.clone())
                    .from_client(Some(client.address.clone()), client.user_agent.clone()),
                )
                .await;
            Ok(Ok(issued.token))
        }
        Err(refusal) => {
            state.audit(refused(refusal)).await;
            Ok(Err(refusal))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(address: &str, started_at: Instant) -> Pending {
        Pending {
            state: Secret::new("state"),
            nonce: Secret::new("nonce"),
            code_verifier: Secret::new("verifier"),
            redirect_uri: String::new(),
            return_path: None,
            address: address.to_owned(),
            started_at,
        }
    }

    fn start() -> Instant {
        Instant::utc(2026, 6, 1, 12, 0, 0).unwrap_or(Instant::EPOCH)
    }

    /// A loop from one address replaces only its own requests: another address's request is still there for
    /// its callback. The first bound refused every start once full — one client closed sign-on to all.
    #[test]
    fn one_address_cannot_deny_another() {
        let mut pending = HashMap::new();
        make_room(&mut pending, "10.0.0.2", start(), 3, 100);
        pending.insert("victim".to_owned(), request("10.0.0.2", start()));
        for n in 0..50_i64 {
            let at = start() + Duration::seconds(n + 1);
            make_room(&mut pending, "10.0.0.66", at, 3, 100);
            pending.insert(format!("loop-{n}"), request("10.0.0.66", at));
        }
        assert!(pending.contains_key("victim"));
        let mut kept: Vec<&str> = pending.keys().map(String::as_str).collect();
        kept.sort_unstable();
        assert_eq!(
            kept,
            ["loop-47", "loop-48", "loop-49", "victim"],
            "the loop's newest three"
        );
    }

    /// Full, the oldest anywhere is dropped — a new start is never refused; ten minutes on, abandoned ones go.
    #[test]
    fn the_requests_waiting_are_bounded_and_expire() {
        let mut pending = HashMap::new();
        for n in 0..3_i64 {
            let at = start() + Duration::seconds(n);
            make_room(&mut pending, &format!("10.0.0.{n}"), at, 8, 3);
            pending.insert(n.to_string(), request(&format!("10.0.0.{n}"), at));
        }
        make_room(
            &mut pending,
            "10.0.0.9",
            start() + Duration::seconds(5),
            8,
            3,
        );
        let mut kept: Vec<&str> = pending.keys().map(String::as_str).collect();
        kept.sort_unstable();
        assert_eq!(kept, ["1", "2"], "the oldest made room");
        make_room(
            &mut pending,
            "10.0.0.9",
            start() + PENDING_LIFETIME + Duration::seconds(2),
            8,
            3,
        );
        assert!(pending.is_empty());
    }

    /// `VECTISPIRE_PUBLIC_URL`: https anywhere, plain HTTP on this machine only; the scheme decides `Secure`.
    #[test]
    fn the_public_origin_is_https_or_this_machine() {
        let origin = PublicOrigin::parse(" https://vectispire.example/ ").expect("https");
        assert_eq!(
            (origin.as_str(), origin.secure()),
            ("https://vectispire.example", true)
        );
        let local = PublicOrigin::parse("http://localhost:3180").expect("loopback");
        assert!(!local.secure());
        assert!(PublicOrigin::parse("http://127.0.0.1:3180/").is_ok());
        assert!(PublicOrigin::parse("http://[::1]:3180").is_ok());
        assert_eq!(
            PublicOrigin::parse("http://vectispire.internal:3180"),
            Err(UnusableOrigin::PlainHttp(
                "http://vectispire.internal:3180".to_owned()
            ))
        );
        assert!(PublicOrigin::parse("vectispire.example").is_err());
        assert!(PublicOrigin::parse("https://vectispire.example/?x=1").is_err());
        assert!(PublicOrigin::parse("ftp://vectispire.example").is_err());
        assert!(
            PublicOrigin::parse("https://v.example/sub")
                .is_ok_and(|o| o.as_str() == "https://v.example/sub")
        );
    }

    #[test]
    fn the_user_info_is_read_where_spring_reads_it() {
        assert!(reads_user_info(None));
        assert!(reads_user_info(Some("openid profile")));
        assert!(reads_user_info(Some("openid phone")));
        assert!(!reads_user_info(Some("openid")));
        assert!(!reads_user_info(Some("")));
    }

    #[test]
    fn a_cookie_is_read_by_its_name_only() {
        let mut headers = HeaderMap::new();
        headers.append(
            header::COOKIE,
            HeaderValue::from_static("a=1; zs_sso=; zs_ssox=2"),
        );
        headers.append(header::COOKIE, HeaderValue::from_static("zs_sso=bound"));
        assert_eq!(cookie(&headers, "zs_sso"), Some("bound"));
        assert_eq!(cookie(&headers, "zs_handoff"), None);
    }

    #[test]
    fn the_secret_never_prints() {
        let secret = ClientSecret::new("s3cret").map(|s| format!("{s:?}"));
        assert_eq!(secret.as_deref(), Some("ClientSecret(<redacted>)"));
        assert_eq!(ClientSecret::new("  "), None);

        let tokens: TokenResponse = serde_json::from_str(
            r#"{"access_token":"idp-access-secret","token_type":"Bearer","id_token":"eyJhbGciOiJSUzI1NiJ9.secret","scope":"openid profile"}"#,
        )
        .expect("token response");
        vectispire_kernel::secret::assert_redacted(&tokens, "idp-access-secret");
        vectispire_kernel::secret::assert_redacted(&tokens, "eyJhbGciOiJSUzI1NiJ9.secret");
        assert_eq!(
            tokens.access_token.as_ref().map(Secret::expose),
            Some("idp-access-secret")
        );
        assert_eq!(
            tokens.id_token.as_ref().map(Secret::expose),
            Some("eyJhbGciOiJSUzI1NiJ9.secret")
        );
    }

    #[test]
    fn the_query_is_read_once_per_name() {
        let pairs = query_pairs(Some("returnUrl=%2Fissues&returnUrl=%2Fother&x"));
        assert_eq!(first(&pairs, "returnUrl"), Some("/issues"));
        assert_eq!(first(&pairs, "x"), Some(""));
        assert!(query_pairs(None).is_empty());
    }
}
