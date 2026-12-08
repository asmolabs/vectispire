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
use std::fmt;
use std::sync::{Arc, Mutex};
use vectispire_crypto::oidc::{AuthorizationSecrets, JwsError, KeySet, s256};
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::instant::{Duration, Instant};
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
use vectispire_storage::audit::Record;
use vectispire_storage::sessions::Origin;
use vectispire_storage::sign_on::{self, NewHandoff, SignOn};

/// The one-time cookie that carries the hand-off's token from the callback to the sign-in screen
/// (Java's `OidcConfiguration.HANDOFF_COOKIE`).
pub const HANDOFF_COOKIE: &str = "zs_handoff";

/// The cookie binding an authorization request to the browser that started it.
pub const BINDING_COOKIE: &str = "zs_sso";

/// Where the provider sends the browser back — the path Spring's `oauth2Login` listens on, which every
/// realm configured for the Java control plane lists as its redirect URI. Kept, or each realm would refuse
/// the switch with "invalid redirect_uri".
pub const CALLBACK_PATH: &str = "/login/oauth2/code/oidc";

/// What a provider is asked for: who, their profile, their address — Java's registration.
const SCOPES: &str = "openid profile email";

/// The scopes whose claims the user-info endpoint returns: one granted, the user info is read (Spring's
/// `OidcUserService.shouldRetrieveUserInfo`).
const USER_INFO_SCOPES: [&str; 4] = ["profile", "email", "address", "phone"];

/// How long an authorization request waits for its callback: long enough for a person to sign in at the
/// provider, short enough that an abandoned one does not linger.
const PENDING_LIFETIME: Duration = Duration::minutes(10);

/// The authorization requests held at once. The start is anonymous: without a bound, a loop on it would be
/// a way to fill the process's memory. Reached, a new start is refused until the oldest expire.
const MAX_PENDING: usize = 10_000;

/// How long the provider's keys are trusted before they are fetched again (Nimbus's default cache).
const KEYS_LIFETIME: Duration = Duration::minutes(5);

/// A token naming a key the set does not hold fetches the set again — at most this often, so a stream of
/// forged `kid`s cannot make this process hammer the provider.
const KEYS_REFETCH_FLOOR: Duration = Duration::seconds(30);

/// The client's secret. `Debug` never shows it.
#[derive(Clone, PartialEq, Eq)]
pub struct ClientSecret(String);

impl ClientSecret {
    /// `None` for a blank secret — a public client, as Java's registration reads one.
    #[must_use]
    pub fn new(secret: &str) -> Option<Self> {
        (!secret.trim().is_empty()).then(|| Self(secret.to_owned()))
    }
}

impl fmt::Debug for ClientSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientSecret(<redacted>)")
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
    /// The origin the provider sends the browser back to (`VECTISPIRE_PUBLIC_URL`); `None`, the request's
    /// `Host` over plain HTTP, as Java's client built it without a forwarded-headers strategy.
    pub public_url: Option<String>,
    /// `VECTISPIRE_OIDC_CA[_FILE]`: a realm behind a private CA, trusted for the provider's calls alone — the
    /// discovery, the keys, the token and the user info — **in place of** the public CAs, and checked current
    /// at every call. `None`: the webpki roots.
    pub ca: Option<PinnedCa>,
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

/// An authorization request waiting for its callback.
struct Pending {
    state: String,
    nonce: String,
    code_verifier: String,
    redirect_uri: String,
    return_path: Option<ReturnPath>,
    started_at: Instant,
}

impl fmt::Debug for Pending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pending")
            .field("started_at", &self.started_at)
            .finish_non_exhaustive()
    }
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
    #[error("too many sign-ons are waiting for their provider; try again in a few minutes")]
    Saturated,
    #[error("the request names no host to be sent back to")]
    NoHost,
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
pub enum Ending {
    /// Signed in: the hand-off's token, its only copy — the row holds its hash.
    SignedIn {
        handoff: String,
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
    pub fn new(settings: SignOnSettings) -> Self {
        let provider = settings.provider.clone().map(|settings| Provider {
            settings,
            metadata: tokio::sync::Mutex::new(None),
            keys: tokio::sync::Mutex::new(None),
            pending: Mutex::new(HashMap::new()),
        });
        Self { settings, provider }
    }

    #[must_use]
    pub const fn methods(&self) -> SignInMethods {
        self.settings.methods()
    }

    /// The button's label, with a provider.
    #[must_use]
    pub fn label(&self) -> Option<&str> {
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
    pub async fn start(
        &self,
        state: &AppState,
        headers: &HeaderMap,
        return_url: Option<&str>,
    ) -> Option<Response> {
        let provider = self.provider.as_ref()?;
        // **Remembered at the start, never read from the callback**: a `returnUrl` on the callback is the
        // provider's URL plus whatever an attacker appended. A start without one forgets any earlier one —
        // the earlier request is not this browser's any more.
        let return_path = return_url.and_then(ReturnPath::parse);
        Some(
            match provider.begin(state, headers, return_path.clone()).await {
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
    pub async fn callback(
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
        let cleared =
            format!("{BINDING_COOKIE}=; Path={CALLBACK_PATH}; Max-Age=0; HttpOnly; SameSite=Lax");
        Some(match ending {
            Ending::SignedIn {
                handoff,
                return_path,
            } => {
                // The client's leg decides `Secure`: the public URL's scheme, which is what the browser used.
                let secure = provider.secure();
                let handoff = format!(
                    "{HANDOFF_COOKIE}={handoff}; Path=/; Max-Age={}; HttpOnly; SameSite=Lax{}",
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

/// The expired requests dropped, and room for one more — or [`Failure::Saturated`] while `capacity` are
/// waiting: the start is anonymous, and a loop on it must not grow this map without end.
fn make_room(
    pending: &mut HashMap<String, Pending>,
    now: Instant,
    capacity: usize,
) -> Result<(), Failure> {
    pending.retain(|_, request| now - request.started_at < PENDING_LIFETIME);
    if pending.len() >= capacity {
        return Err(Failure::Saturated);
    }
    Ok(())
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
pub fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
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
pub fn query_pairs(query: Option<&str>) -> Vec<(String, String)> {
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

#[derive(Deserialize)]
struct TokenResponse {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    token_type: Option<String>,
    #[serde(default)]
    id_token: Option<String>,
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

    /// Whether the browser reaches this instance over HTTPS, as far as this process can know: the public
    /// URL's scheme. Without one, the scheme is the TLS proxy's and unknown here: no `Secure`.
    fn secure(&self) -> bool {
        self.settings
            .public_url
            .as_deref()
            .is_some_and(|url| url.to_ascii_lowercase().starts_with("https://"))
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

    fn redirect_uri(&self, headers: &HeaderMap) -> Result<String, Failure> {
        if let Some(public) = &self.settings.public_url {
            return Ok(format!("{}{CALLBACK_PATH}", public.trim_end_matches('/')));
        }
        // The `Host` the browser used, held to an authority's shape: the redirect URI is compared with the
        // realm's list by the provider, and a value that is no authority has no business in it.
        let host = headers
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
            .filter(|h| !h.is_empty() && !h.contains(['/', '@', '?', '#', '\\', ' ']))
            .ok_or(Failure::NoHost)?;
        reqwest::Url::parse(&format!("http://{host}/")).map_err(|_| Failure::NoHost)?;
        Ok(format!("http://{host}{CALLBACK_PATH}"))
    }

    async fn begin(
        &self,
        state: &AppState,
        headers: &HeaderMap,
        return_path: Option<ReturnPath>,
    ) -> Result<(String, String, bool), Failure> {
        let metadata = self.metadata(state).await?;
        let redirect_uri = self.redirect_uri(headers)?;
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
            .append_pair("state", &secrets.state)
            .append_pair("redirect_uri", &redirect_uri)
            // The provider is sent the nonce's hash and puts it in the ID token; the nonce itself stays here.
            .append_pair("nonce", &s256(&secrets.nonce))
            .append_pair("code_challenge", &s256(&secrets.code_verifier))
            .append_pair("code_challenge_method", "S256");

        let now = state.clock.now();
        let mut pending = self
            .pending
            .lock()
            .map_err(|_| Failure::Storage("the pending sign-ons' lock is poisoned".to_owned()))?;
        make_room(&mut pending, now, MAX_PENDING)?;
        // Held under the binding's hash: this map holds no value a browser could present.
        pending.insert(
            vectispire_crypto::session_hash_of(&binding),
            Pending {
                state: secrets.state,
                nonce: secrets.nonce,
                code_verifier: secrets.code_verifier,
                redirect_uri,
                return_path,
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
        match sign_in(state, settings, &identity, client).await {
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
        if !vectispire_crypto::secret_equals(returned_state, &request.state) {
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
            .as_deref()
            .ok_or(Failure::TokenResponse("it carries no ID token"))?;
        let access_token = tokens
            .access_token
            .as_deref()
            .filter(|t| !t.is_empty())
            .ok_or(Failure::TokenResponse("it carries no access token"))?;
        if !tokens
            .token_type
            .as_deref()
            .is_some_and(|t| t.eq_ignore_ascii_case("Bearer"))
        {
            return Err(Failure::TokenResponse("its token type is not Bearer"));
        }

        let unverified = vectispire_crypto::oidc::read(id_token)?;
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
                nonce: &s256(&request.nonce),
                now: state.clock.now(),
            },
        )?;

        let user_info = match &metadata.userinfo_endpoint {
            Some(endpoint) if reads_user_info(tokens.scope.as_deref()) => {
                let answer = get_json(
                    state,
                    endpoint,
                    &[("Authorization".to_owned(), format!("Bearer {access_token}"))],
                    self.trust(state)?,
                )
                .await
                .map_err(|_| Failure::UserInfo("the endpoint did not answer a JSON document"))?;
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
            ("code_verifier", request.code_verifier.as_str()),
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
        let answer = state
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
            return Err(Failure::Exchange(answer.status));
        }
        serde_json::from_str(&answer.body)
            .map_err(|_| Failure::TokenResponse("it is not a JSON token response"))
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
            form_encoded(&secret.0)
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
) -> Result<Result<String, SignOnRefused>, Failure> {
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
        token_hash: vectispire_crypto::handoff_hash_of(&issued.token),
        opened_at: now,
        expires_at: now + HANDOFF_LIFETIME,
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

    #[test]
    fn the_requests_waiting_are_bounded_and_expire() {
        let start = Instant::utc(2026, 6, 1, 12, 0, 0).unwrap_or(Instant::EPOCH);
        let request = |started_at| Pending {
            state: String::new(),
            nonce: String::new(),
            code_verifier: String::new(),
            redirect_uri: String::new(),
            return_path: None,
            started_at,
        };
        let mut pending = HashMap::new();
        for n in 0..3 {
            assert_eq!(make_room(&mut pending, start, 3), Ok(()));
            pending.insert(n.to_string(), request(start));
        }
        assert_eq!(make_room(&mut pending, start, 3), Err(Failure::Saturated));
        assert_eq!(
            make_room(
                &mut pending,
                start + PENDING_LIFETIME - Duration::seconds(1),
                3
            ),
            Err(Failure::Saturated)
        );
        // Ten minutes on, the abandoned ones are gone and the start admitted again.
        assert_eq!(make_room(&mut pending, start + PENDING_LIFETIME, 3), Ok(()));
        assert!(pending.is_empty());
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
    }

    #[test]
    fn the_query_is_read_once_per_name() {
        let pairs = query_pairs(Some("returnUrl=%2Fissues&returnUrl=%2Fother&x"));
        assert_eq!(first(&pairs, "returnUrl"), Some("/issues"));
        assert_eq!(first(&pairs, "x"), Some(""));
        assert!(query_pairs(None).is_empty());
    }
}
