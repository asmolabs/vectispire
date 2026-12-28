//! Who is calling, and whether the route admits them.
//!
//! **The requirement is a type, and so is the credential a route accepts.** A handler takes
//! `Caller<Administrator>` — a session only — or `Caller<AnyAccount, ReadScope>` — a session, or an
//! integration API key holding the `read` scope (decision 0024). The extractor refuses before the
//! handler runs, so a handler cannot forget its check — only its parameter, and then it is anonymous
//! and must be listed in `routes::ANONYMOUS`, which a test holds against the router. Where Java needed
//! `@AcceptsApiKey` and an interceptor reading it, a key reaches exactly the routes whose signature
//! names a scope; nothing administrative names one.
//!
//! **A key acts for its account, never beyond it**: the account's role still decides what the key
//! may do on the routes it reaches, and the key's restriction is intersected with the account's
//! visibility ([`Caller::allowance`]).
//!
//! **A role is not authorization over data.** `Caller` says who is calling and what role they hold;
//! which targets they may see is [`Caller::allowance`], resolved per request and passed to the query.
//! A target outside it is answered 404.

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use axum::extract::FromRequestParts;
use axum::http::{HeaderMap, Method, StatusCode, header, request::Parts};
use std::collections::HashMap;
use std::marker::PhantomData;
use std::sync::Mutex;
use vectispire_domain::api_key::{ApiKeyScope, java_attribution};
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::role::Role;
use vectispire_domain::session::{Assurance, SessionState, Standing, bearer_token};
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::ids::SessionId;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_storage::api_keys::{self, StoredKey};
use vectispire_storage::audit::Record;
use vectispire_storage::users::Account;
use vectispire_storage::{agents, sessions, users, visibility};

/// What a caller may see, as [`Scoped`] hands it to a handler: named here so that a route's helper can take
/// the allowance its extractor resolved without reaching for the storage crate (`tests/layering.rs`).
pub(crate) use vectispire_storage::visibility::Allowance;

pub(crate) const UNAUTHENTICATED: &str =
    "Authentication required: sign in, or send a valid credential as a bearer token.";
pub(crate) const FORBIDDEN: &str = "This credential is not allowed to call this route.";
const PASSWORD_CHANGE: &str = "A password change is required before any other action.";
const SECOND_FACTOR_ENROLMENT: &str = "An administrator signs in with a second factor: enrol one, then sign in again with its code, before any other action.";
const NO_AGENT_KEY: &str = "This route does not accept an agent key.";
const NO_API_KEY: &str = "This route does not accept an API key.";

/// `zsk_` and eight characters: what a key is looked up by before its hash is checked.
const KEY_PREFIX_LENGTH: usize = 12;
/// The alias the contract has always announced, for clients that cannot set `Authorization`. A key
/// only: a session token presented there is not looked at.
const API_KEY_HEADER: &str = "x-api-key";

/// What a route requires of its caller's role.
pub(crate) trait Requirement: Send + Sync + 'static {
    /// Its name in the API's contract (`x-vectispire-requirement`): a route's requirement changed is a change
    /// of who may call it, and the contract's diff shows it.
    const NAME: &'static str;
    fn admits(role: Role) -> bool;
    /// Whether an account that owes a password change may call it — Java's `@PasswordChangeGate`:
    /// who am I, sign out, change the password. Nothing else.
    const DURING_PASSWORD_CHANGE: bool = false;
    /// Whether an administrator's session opened without a second factor may call it
    /// ([`Standing::EnrolmentRequired`], ASVS V6.3.3): who am I, sign out, change the password, and enrol
    /// the factor. Nothing else.
    const DURING_SECOND_FACTOR_ENROLMENT: bool = false;
    /// Whether the audit reader may call it ([`Role::is_confined_to_audit_log`]): the audit trail, and its
    /// own account. Everywhere else it is answered as a path no route serves.
    const OPEN_TO_THE_AUDIT_READER: bool = false;
}

macro_rules! requirement {
    ($(#[$doc:meta])* $name:ident, |$role:ident| $admits:expr
        $(, during_password_change = $during:literal)?
        $(, during_enrolment = $enrolling:literal)?
        $(, audit_reader = $reader:literal)?) => {
        $(#[$doc])*
        #[derive(Debug)]
        pub(crate) struct $name;
        impl Requirement for $name {
            const NAME: &'static str = stringify!($name);
            fn admits($role: Role) -> bool { $admits }
            $(const DURING_PASSWORD_CHANGE: bool = $during;)?
            $(const DURING_SECOND_FACTOR_ENROLMENT: bool = $enrolling;)?
            $(const OPEN_TO_THE_AUDIT_READER: bool = $reader;)?
        }
    };
}

requirement!(
    /// `@RequiresAccount`: any signed-in account but the audit reader, confined to the trail.
    AnyAccount, |_role| true
);
requirement!(
    /// Any account, on what is its own alone — its sessions, its second factor: the audit reader included.
    Personal, |_role| true, audit_reader = true
);
requirement!(
    /// `@RequiresAccount @PasswordChangeGate`: any account, including one that owes a password change or an
    /// administrator's second factor.
    OwnAccount, |_role| true, during_password_change = true, during_enrolment = true, audit_reader = true
);
requirement!(
    /// The second factor's enrolment: any account, including an administrator's session that owes it —
    /// the one thing that session is for. Not before a password change owed: that comes first.
    Enrolling, |_role| true, during_enrolment = true, audit_reader = true
);
requirement!(
    /// The audit trail and its verification: the governance readers, and the audit reader.
    AuditLogReader, |role| role.can_read_audit_log(), audit_reader = true
);
requirement!(
    /// The scan coverage report (lot I §2): any account, on the targets it sees — and the audit reader, on every
    /// target, since the completeness of the perimeter is the question it is there to answer. Dates and names
    /// only: the report says nothing of any finding.
    CoverageReader, |_role| true, audit_reader = true
);
requirement!(
    /// The forges' inventory against the targets: what an imported forge holds that no target files. The roles
    /// that see every target, and the audit reader — a list of repositories nobody was granted is the estate's.
    EstateInventoryReader, |role| role.has_global_security_scope() || role.is_confined_to_audit_log(), audit_reader = true
);
requirement!(
    /// What the installation runs — versions, scanner images, their isolation, the algorithms (`/transparency`):
    /// any account, and the audit reader, whose question it is. Nothing of a target, nothing of a finding.
    InstallationReader, |_role| true, audit_reader = true
);
requirement!(
    /// `@RequiresAdministrator`.
    Administrator, |role| role.is_administrative()
);
requirement!(
    /// `@RequiresGovernanceRead`: the governance readers, the auditor among them.
    GovernanceReader, |role| role.can_read_governance()
);
requirement!(
    /// `@RequiresSecurityLead`: may change governance.
    SecurityLead, |role| role.can_write_governance()
);
requirement!(
    /// `@RequiresWriteAccount`: may cause effects. Not the auditor, not the governor.
    Writer, |role| role.can_cause_effects()
);
requirement!(
    /// A project checklist's gestures — open, answer, prove, confirm, submit: whoever causes effects, and the
    /// plain account, which writes nothing else ([`Role::can_fill_checklists`]).
    ChecklistWriter, |role| role.can_fill_checklists()
);
requirement!(
    /// `@RequiresPlatformGovernor`.
    PlatformGovernor, |role| role.governs_platform()
);

/// A signed-in browser's session: the stored hash of the token it came with, the id its owner names it
/// by, and what its sign-in proved.
#[derive(Debug, Clone)]
pub(crate) struct Session {
    pub hash: String,
    pub id: SessionId,
    pub assurance: Assurance,
    /// When its sign-in happened: a recent one stands as the re-authentication some gestures ask for.
    pub opened_at: Instant,
}

impl Session {
    /// Where this session stands with `account`.
    #[must_use]
    pub(crate) const fn standing(&self, account: &Account) -> Standing {
        Standing::of(account.role, account.mfa_enabled, self.assurance)
    }
}

/// An integration API key, acting for its account.
#[derive(Debug, Clone)]
pub(crate) struct IntegrationKey {
    pub id: String,
    pub name: String,
    restriction: Visibility,
}

/// The credential a request came with, on a route that accepts a key beside a session.
#[derive(Debug, Clone)]
pub(crate) enum Credential {
    Session(Session),
    Key(IntegrationKey),
}

/// What a held credential says about the request beyond its account.
pub(crate) trait Held: Send + Sync + std::fmt::Debug + 'static {
    /// The narrowing the credential itself carries: everything for a session, the key's target for a
    /// restricted key.
    fn restriction(&self) -> Visibility;
    /// The key's name, when the request came with one: its writes are recorded under it.
    fn key_name(&self) -> Option<&str>;
}

impl Held for Session {
    fn restriction(&self) -> Visibility {
        Visibility::Everything
    }
    fn key_name(&self) -> Option<&str> {
        None
    }
}

impl Held for Credential {
    fn restriction(&self) -> Visibility {
        match self {
            Self::Session(session) => session.restriction(),
            Self::Key(key) => key.restriction.clone(),
        }
    }
    fn key_name(&self) -> Option<&str> {
        match self {
            Self::Session(_) => None,
            Self::Key(key) => Some(&key.name),
        }
    }
}

/// Which credentials a route accepts besides a session: none ([`SessionOnly`], the default), or an
/// integration key holding one scope.
pub(crate) trait Admission: Send + Sync + 'static {
    type Credential: Held;
    /// The scope a key must hold here; `None`: no key at all.
    const SCOPE: Option<ApiKeyScope>;
    fn session(session: Session) -> Self::Credential;
    /// Called only with a key whose scope [`Self::SCOPE`] is.
    fn key(key: IntegrationKey) -> Option<Self::Credential>;
}

/// A session and nothing else: the screens', the administration's.
#[derive(Debug)]
pub(crate) struct SessionOnly;

impl Admission for SessionOnly {
    type Credential = Session;
    const SCOPE: Option<ApiKeyScope> = None;
    fn session(session: Session) -> Session {
        session
    }
    fn key(_: IntegrationKey) -> Option<Session> {
        None
    }
}

macro_rules! key_scope {
    ($(#[$doc:meta])* $name:ident => $scope:expr) => {
        $(#[$doc])*
        #[derive(Debug)]
        pub(crate) struct $name;
        impl Admission for $name {
            type Credential = Credential;
            const SCOPE: Option<ApiKeyScope> = Some($scope);
            fn session(session: Session) -> Credential {
                Credential::Session(session)
            }
            fn key(key: IntegrationKey) -> Option<Credential> {
                Some(Credential::Key(key))
            }
        }
    };
}

key_scope!(
    /// `@AcceptsApiKey(READ)`: the backlog, the inventory, the scan history.
    ReadScope => ApiKeyScope::Read
);
key_scope!(
    /// `@AcceptsApiKey(SCAN)`: a scan requested, a gate verdict recorded.
    ScanScope => ApiKeyScope::Scan
);
key_scope!(
    /// `@AcceptsApiKey(EXPORT)`: the exports.
    ExportScope => ApiKeyScope::Export
);

/// Where a request came from: the client the trusted proxies resolved at the head of the chain
/// ([`crate::client_address`]) — the peer itself when no proxy is trusted, since believing
/// `X-Forwarded-For` from anyone would let a client choose its throttle key and its audit address.
#[derive(Debug, Clone)]
pub struct Client {
    pub address: String,
    pub user_agent: Option<String>,
}

impl<S: Send + Sync> FromRequestParts<S> for Client {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(client_of(parts))
    }
}

impl Client {
    #[must_use]
    pub(crate) fn from_parts(parts: &Parts) -> Self {
        client_of(parts)
    }
}

fn client_of(parts: &Parts) -> Client {
    Client {
        // A request that never crossed the resolving layer has only its peer — what Java's
        // `resolvedClientAddress` answers.
        address: parts
            .extensions
            .get::<crate::client_address::ResolvedClient>()
            .map_or_else(
                || crate::client_address::peer_of(&parts.extensions),
                |resolved| resolved.0.clone(),
            ),
        user_agent: parts
            .headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned),
    }
}

/// A caller the route admits: an account, and the credential it came with.
#[derive(Debug)]
pub(crate) struct Caller<R: Requirement, A: Admission = SessionOnly> {
    pub account: Account,
    pub credential: A::Credential,
    pub client: Client,
    requirement: PhantomData<(R, A)>,
}

impl<R: Requirement, A: Admission> Caller<R, A> {
    /// What this caller may see: the account's grants — its own, its teams', its projects' —
    /// **intersected** with the credential's restriction. A key narrowed to a target reveals no
    /// project through its account's grants.
    pub(crate) async fn allowance(&self, state: &AppState) -> ApiResult<visibility::Allowance> {
        Ok(allowance_of(
            &state.db,
            self.account.id,
            self.account.role,
            self.credential.restriction(),
        )
        .await?)
    }

    /// Who this caller's actions are recorded under: the account, with the key beside it when one was
    /// used — `alice (API key ci)`.
    #[must_use]
    pub(crate) fn actor(&self) -> String {
        actor_name(&self.account.username, self.credential.key_name())
    }

    /// The audit record of something this caller did, from where they did it.
    #[must_use]
    pub(crate) fn record(
        &self,
        operation: AuditOperation,
        resource_id: impl Into<String>,
        description: impl Into<String>,
    ) -> Record {
        Record::new(operation, resource_id, description)
            .by(self.actor())
            .from_client(
                Some(self.client.address.clone()),
                self.client.user_agent.clone(),
            )
    }
}

/// A caller and **what it may see**, resolved as the request is admitted — the extractor of every route that
/// names something a visibility narrows (a path's id, a query's) and admits a caller who may not see every
/// target (A-6).
///
/// The proof that such a route resolves the visibility used to be a reading of its source: a handler passed
/// as soon as its caller's name appeared in its body, an audit entry included, and an identifier taken from
/// the query was not looked at. Here it is the signature: `routes::visibility` reads each route's extractors
/// from the router, and `tests/http.rs` refuses a route that names something to a restrictable caller without
/// taking it as `Scoped`. Destructured (`Scoped { caller, allowance }`), an allowance the handler never
/// hands on is an unused variable, which the build refuses.
///
/// Resolving reads the grants and refuses nothing: a target outside the allowance is the handler's 404, in
/// its own words.
#[derive(Debug)]
pub(crate) struct Scoped<R: Requirement, A: Admission = SessionOnly> {
    pub caller: Caller<R, A>,
    pub allowance: visibility::Allowance,
}

impl<R: Requirement, A: Admission> FromRequestParts<AppState> for Scoped<R, A> {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let caller = Caller::<R, A>::from_request_parts(parts, state).await?;
        let allowance = caller.allowance(state).await?;
        Ok(Self { caller, allowance })
    }
}

/// An account's grants intersected with what its credential narrows them to: a key narrowed to a target
/// reveals no project through its account's grants.
pub(crate) async fn allowance_of(
    db: &vectispire_storage::Database,
    account: i64,
    role: Role,
    restriction: Visibility,
) -> vectispire_storage::Result<visibility::Allowance> {
    let granted = visibility::allowance(db, account, role).await?;
    if restriction == Visibility::Everything {
        return Ok(granted);
    }
    Ok(visibility::Allowance {
        visibility: granted.visibility.and(restriction),
        granted_projects: std::collections::BTreeSet::new(),
    })
}

/// The caller as the application layer knows it: the account, what its credential narrows it to, and the
/// name and client its acts are recorded under — no request, no extractor, so a service can be called and
/// tested without HTTP.
#[derive(Debug, Clone)]
pub struct Actor {
    pub id: i64,
    pub username: String,
    pub role: Role,
    /// The credential's own narrowing: everything for a session.
    pub restriction: Visibility,
    /// `alice`, or `alice (API key ci)`.
    pub recorded_as: String,
    pub client: Client,
}

impl<R: Requirement, A: Admission> From<&Caller<R, A>> for Actor {
    fn from(caller: &Caller<R, A>) -> Self {
        Self {
            id: caller.account.id,
            username: caller.account.username.clone(),
            role: caller.account.role,
            restriction: caller.credential.restriction(),
            recorded_as: caller.actor(),
            client: caller.client.clone(),
        }
    }
}

impl Actor {
    /// What this actor may see ([`allowance_of`]).
    pub async fn allowance(
        &self,
        db: &vectispire_storage::Database,
    ) -> vectispire_storage::Result<visibility::Allowance> {
        allowance_of(db, self.id, self.role, self.restriction.clone()).await
    }

    /// Whether the credential narrows the account's grants.
    #[must_use]
    pub(crate) fn narrowed_by_credential(&self) -> bool {
        self.restriction != Visibility::Everything
    }

    /// The audit record of something this actor did, from where it did it — [`Caller::record`]'s.
    #[must_use]
    pub(crate) fn record(
        &self,
        operation: AuditOperation,
        resource_id: impl Into<String>,
        description: impl Into<String>,
    ) -> Record {
        Record::new(operation, resource_id, description)
            .by(self.recorded_as.clone())
            .from_client(
                Some(self.client.address.clone()),
                self.client.user_agent.clone(),
            )
    }
}

pub(crate) fn actor_name(username: &str, key_name: Option<&str>) -> String {
    key_name.map_or_else(
        || username.to_owned(),
        |name| java_attribution(username, name),
    )
}

/// Who a request's credential turned out to be, before the route has a say.
pub(crate) enum Presented {
    Session(Account, Session),
    /// An integration key whose account is active.
    Key(Account, IntegrationKey, vectispire_domain::api_key::Scopes),
    /// An agent's key, by its agent's name: authenticated, and kept on the agent protocol.
    Agent(String),
    /// The SCIM token — looked for only by `scim_auth::ScimClient`, the SCIM routes' extractor.
    Scim,
}

impl<R: Requirement, A: Admission> FromRequestParts<AppState> for Caller<R, A> {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let client = client_of(parts);
        let presented = present(&parts.headers, state, None).await?;
        crate::bearer_ceiling::resolved(parts, presented.is_some());
        let presented = presented.ok_or_else(|| ApiError::unauthorized(UNAUTHENTICATED))?;

        // Java's order: the password change (an interceptor), then the credential's confinement (an
        // interceptor), then the role (method security, at the handler).
        let (account, credential, key_scopes) = match presented {
            Presented::Agent(_) => return Err(not_accepted(NO_AGENT_KEY)),
            // Never: no SCIM token was handed to `present`, so none was looked for.
            Presented::Scim => return Err(ApiError::unauthorized(UNAUTHENTICATED)),
            Presented::Session(account, session) => (account, Admitted::Session(session), None),
            Presented::Key(account, key, scopes) => (account, Admitted::Key(key), Some(scopes)),
        };
        crate::pipeline::record_caller(&format_args!("account:{}", account.id));
        if account.must_change_password && !R::DURING_PASSWORD_CHANGE {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                ProblemCode::PasswordChangeRequired,
                PASSWORD_CHANGE,
            ));
        }
        // **An administrator's session that proved no second factor enrols one, and does nothing else**
        // (ASVS V6.3.3) — here, once, for every route: a handler cannot forget it. A key is no session and is
        // not concerned: no administrative route names a scope.
        if let Admitted::Session(session) = &credential
            && session.standing(&account) == Standing::EnrolmentRequired
            && !R::DURING_SECOND_FACTOR_ENROLMENT
        {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                ProblemCode::SecondFactorRequired,
                SECOND_FACTOR_ENROLMENT,
            ));
        }
        let credential = match credential {
            Admitted::Session(session) => A::session(session),
            Admitted::Key(key) => {
                let Some(scope) = A::SCOPE else {
                    return Err(not_accepted(NO_API_KEY));
                };
                if !key_scopes.is_some_and(|scopes| scopes.contains(scope)) {
                    return Err(not_accepted(format!(
                        "This API key lacks the {scope} scope."
                    )));
                }
                state.access.key_budget.spend(&key.id, state.clock.now())?;
                A::key(key).ok_or_else(|| not_accepted(NO_API_KEY))?
            }
        };
        // **The audit reader learns nothing of what else exists**: outside the trail and its own account, a
        // route answers it what a path no route serves answers — recorded as any refusal is.
        let confined = account.role.is_confined_to_audit_log() && !R::OPEN_TO_THE_AUDIT_READER;
        if confined || !R::admits(account.role) {
            state
                .audit(
                    Record::new(
                        AuditOperation::AccessDenied,
                        parts.uri.path(),
                        "Access denied: Access Denied",
                    )
                    .by(actor_name(&account.username, credential.key_name()))
                    .from_client(Some(client.address.clone()), client.user_agent.clone()),
                )
                .await;
            return Err(if confined {
                ApiError::no_such_route()
            } else {
                ApiError::forbidden(FORBIDDEN)
            });
        }
        Ok(Self {
            account,
            credential,
            client,
            requirement: PhantomData,
        })
    }
}

enum Admitted {
    Session(Session),
    Key(IntegrationKey),
}

fn not_accepted(detail: impl Into<String>) -> ApiError {
    ApiError::new(
        StatusCode::FORBIDDEN,
        ProblemCode::CredentialNotAccepted,
        detail,
    )
}

/// The one reading of the request's credential (`BearerAuthenticationFilter`): `Authorization: Bearer`
/// is a session if one has that token, a key otherwise; with no `Authorization` header at all,
/// `X-API-Key` is a key. `None`: nobody — the route answers 401.
///
/// `scim`: the SCIM token, handed in by the SCIM routes' extractor alone — compared after the session, before
/// any key, as Java's filter does on `/scim`; every other route passes `None`, so the token is nobody there.
pub(crate) async fn present(
    headers: &HeaderMap,
    state: &AppState,
    scim: Option<&crate::scim_auth::ScimToken>,
) -> ApiResult<Option<Presented>> {
    let header_value = |name: header::HeaderName| headers.get(name).and_then(|v| v.to_str().ok());
    let key_token = match headers.get(header::AUTHORIZATION) {
        Some(value) => {
            let Some(token) = value.to_str().ok().and_then(bearer_token) else {
                return Ok(None);
            };
            if let Some(session) = session(state, token).await? {
                return Ok(Some(session));
            }
            if scim.is_some_and(|expected| expected.matches(token)) {
                return Ok(Some(Presented::Scim));
            }
            token
        }
        None => match header_value(header::HeaderName::from_static(API_KEY_HEADER))
            .filter(|v| !v.trim().is_empty())
        {
            Some(token) => token,
            None => return Ok(None),
        },
    };
    let Some(key) = resolve_key(state, key_token).await? else {
        return Ok(None);
    };
    if key.scopes.contains(ApiKeyScope::Agent) {
        // An agent's key is its agent's, never an account's; without an agent it is nobody.
        return Ok(agents::agent_for_key(&state.db, &key.id)
            .await?
            .map(|agent| Presented::Agent(agent.name)));
    }
    // A key issued before keys had an owner, or whose account is gone or deactivated, is nobody: a key
    // must not outlive the account whose authority it borrows.
    let Some(owner) = key.owner_user_id else {
        return Ok(None);
    };
    let Some(account) = users::find_by_id(&state.db, vectispire_kernel::ids::UserId(owner))
        .await?
        .filter(|a| a.active)
    else {
        return Ok(None);
    };
    let restriction = key.restriction();
    Ok(Some(Presented::Key(
        account,
        IntegrationKey {
            id: key.id,
            name: key.name,
            restriction,
        },
        key.scopes,
    )))
}

/// The session a token opens, if it is current; an expired one is deleted on the way.
async fn session(state: &AppState, token: &str) -> ApiResult<Option<Presented>> {
    let hash = vectispire_crypto::session_hash_of(token);
    let db = &state.db;
    let Some(session) = sessions::find(db, &hash).await? else {
        return Ok(None);
    };
    let now = state.clock.now();
    let lapsed = now >= session.expires_at
        || state
            .access
            .sessions
            .state_of(session.created_at, session.last_seen_at, now)
            != SessionState::Active;
    if lapsed {
        // An expired session is gone, not merely refused: the row has no further use.
        sessions::delete(db, &hash).await?;
        return Ok(None);
    }
    if state
        .access
        .sessions
        .should_record_activity(session.last_seen_at, now)
    {
        sessions::touch(db, &hash, now).await?;
    }
    let Some(account) = users::find_by_id(db, vectispire_kernel::ids::UserId(session.user_id))
        .await?
        .filter(|a| a.active)
    else {
        return Ok(None);
    };
    let session = Session {
        hash,
        id: session.id,
        assurance: session.assurance,
        opened_at: session.created_at,
    };
    // An administrator with a factor, on a session that never proved it, has nothing left to do with it:
    // the session is over, as an expired one — signing in again asks for the code.
    if session.standing(&account) == Standing::Lapsed {
        sessions::delete(db, &session.hash).await?;
        return Ok(None);
    }
    Ok(Some(Presented::Session(account, session)))
}

/// The key a presented token is, verified against its Argon2id hash under the derivation bound;
/// `None` for anything else, an expired key included. It never says *why*: telling "unknown" from
/// "expired" tells whoever is probing which half of a guess was right.
///
/// **The row is read on every request; the derivation is not.** A token this process verified against the
/// same row's hash less than a minute ago ([`crate::key_cache`]) skips Argon2 — the cost that, paid on
/// every CI call behind the four permits sign-ins share, capped the API's throughput and turned a burst of
/// pipeline calls into 503s at the sign-in screen. What the row says — gone, expired — is still decided
/// here, from the row, every time.
pub(crate) async fn resolve_key(state: &AppState, presented: &str) -> ApiResult<Option<StoredKey>> {
    let token = vectispire_kernel::text::java_trim(presented);
    let Some(prefix) = token
        .get(..KEY_PREFIX_LENGTH)
        .filter(|_| token.len() > KEY_PREFIX_LENGTH)
    else {
        return Ok(None);
    };
    let now = state.clock.now();
    let digest = crate::key_cache::digest_of(token);
    for candidate in api_keys::candidates(&state.db, prefix).await? {
        let remembered =
            state
                .access
                .verified_keys
                .holds(&digest, &candidate.id, &candidate.key_hash, now);
        if !remembered {
            if !state
                .verify_password(token.into(), Some(candidate.key_hash.clone()))
                .await?
            {
                continue;
            }
            // Trusted for the TTL after this derivation, not after each use: a key in constant use is
            // derived again once a minute.
            state
                .access
                .verified_keys
                .remember(digest, &candidate.id, &candidate.key_hash, now);
        }
        if candidate.expires_at.is_some_and(|expiry| expiry <= now) {
            return Ok(None);
        }
        // The trace of use, written at most once a minute a key — as a session's activity is: a write on
        // every request would make each CI read a write.
        if candidate
            .last_used_at
            .is_none_or(|last| now >= last + KEY_USE_GRAIN)
        {
            api_keys::mark_used(&state.db, &candidate.id, now).await?;
        }
        return Ok(Some(candidate));
    }
    Ok(None)
}

/// How finely a key's last use is recorded.
const KEY_USE_GRAIN: Duration = Duration::seconds(60);

/// Budgets remembered at once; the least recently used is forgotten past it.
const TRACKED_KEYS: usize = 10_000;

/// One bucket per integration key, refilled greedily — `CredentialConfinement`'s, its size
/// `VECTISPIRE_API_KEY_REQUESTS_PER_MINUTE`. Per process, as Java's is.
#[derive(Debug)]
pub struct KeyBudget {
    per_minute: f64,
    buckets: Mutex<HashMap<String, Bucket>>,
}

impl Default for KeyBudget {
    fn default() -> Self {
        Self::new(crate::controls::API_KEY_REQUESTS_PER_MINUTE)
    }
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    refilled_at: Instant,
}

impl KeyBudget {
    /// A budget of `per_minute` requests a key, refilled over a minute; zero is the shipped 600, as Java
    /// reads a zero.
    #[must_use]
    pub(crate) fn new(per_minute: u32) -> Self {
        let per_minute = if per_minute == 0 {
            crate::controls::API_KEY_REQUESTS_PER_MINUTE
        } else {
            per_minute
        };
        Self {
            per_minute: f64::from(per_minute),
            buckets: Mutex::default(),
        }
    }

    /// Takes one request from the key's budget, or refuses with how long to wait.
    fn spend(&self, key_id: &str, now: Instant) -> ApiResult<()> {
        let per_second = self.per_minute / 60.0;
        let mut buckets = self
            .buckets
            .lock()
            .map_err(|_| ApiError::internal(&"the key budget's lock is poisoned"))?;
        if !buckets.contains_key(key_id) && buckets.len() >= TRACKED_KEYS {
            let oldest = buckets
                .iter()
                .min_by_key(|(_, bucket)| bucket.refilled_at)
                .map(|(id, _)| id.clone());
            if let Some(oldest) = oldest {
                buckets.remove(&oldest);
            }
        }
        let bucket = buckets.entry(key_id.to_owned()).or_insert(Bucket {
            tokens: self.per_minute,
            refilled_at: now,
        });
        let elapsed = (now - bucket.refilled_at).as_seconds_f64().max(0.0);
        bucket.tokens = (bucket.tokens + elapsed * per_second).min(self.per_minute);
        bucket.refilled_at = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            return Ok(());
        }
        let wait = Duration::seconds_f64((1.0 - bucket.tokens) / per_second);
        // `Math.max(1, retryAfter.toSeconds())`: whole seconds, truncated, at least one.
        let seconds = u64::try_from(wait.whole_seconds()).unwrap_or(0).max(1);
        Err(ApiError {
            retry_after_seconds: Some(seconds),
            ..ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                ProblemCode::RateLimited,
                format!("This API key has made too many requests. Try again in {seconds} seconds."),
            )
        })
    }
}

/// Every route reachable without a credential, with its method. The router test fails on a route
/// that answers an anonymous request with anything but 401 and is not here.
pub const ANONYMOUS: &[(Method, &str)] = &[
    (Method::GET, "/actuator/health"),
    // Kubernetes' two probes, as anonymous as the first: a probe holds no session.
    (Method::GET, "/actuator/health/liveness"),
    (Method::GET, "/actuator/health/readiness"),
    // A tracker calling back holds no session: the webhook secret is its whole authentication.
    (Method::POST, "/api/v1/tickets/webhook/{provider}"),
    // A README's image is fetched by a browser with no session: the token is the reader's allowance.
    (Method::GET, "/api/v1/scorecards/badges/{file}"),
    (Method::POST, "/api/v1/auth/login"),
    (Method::GET, "/api/v1/auth/methods"),
    // The second step of a sign-in holds no session: it is what issues one, on the challenge's token.
    (Method::POST, "/api/v1/auth/mfa/verify"),
    // The single sign-on hand-off is traded for a session: its cookie is the whole credential.
    (Method::POST, "/api/v1/auth/session/exchange"),
    // Single sign-on's start and callback: a browser on its way to a session, carrying none yet. The
    // callback's credential is the provider's answer, bound to the browser by its own cookie.
    (Method::GET, "/oauth2/authorization/oidc"),
    (Method::GET, "/login/oauth2/code/oidc"),
    // The published signing keys: a consumer verifying a Vectispire document has no account to ask with.
    (Method::GET, "/api/v1/crypto/public-key.pub"),
    (Method::GET, "/api/v1/crypto/public-keys"),
    (Method::GET, "/api/v1/crypto/public-keys/{file}"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_spends_its_minute_and_waits_for_the_refill() {
        let budget = KeyBudget::default();
        let start = Instant::utc(2026, 6, 1, 12, 0, 0).unwrap_or(Instant::EPOCH);
        for _ in 0..600 {
            assert!(budget.spend("k", start).is_ok());
        }
        let refused = budget
            .spend("k", start)
            .err()
            .map(|e| (e.status, e.code, e.detail, e.retry_after_seconds));
        assert_eq!(
            refused,
            Some((
                StatusCode::TOO_MANY_REQUESTS,
                "rate-limited".to_owned(),
                "This API key has made too many requests. Try again in 1 seconds.".to_owned(),
                Some(1)
            ))
        );
        // Another key has its own budget; a tenth of a second refills one request.
        assert!(budget.spend("other", start).is_ok());
        assert!(
            budget
                .spend("k", start + Duration::milliseconds(100))
                .is_ok()
        );
        assert!(
            budget
                .spend("k", start + Duration::milliseconds(100))
                .is_err()
        );
    }
}
