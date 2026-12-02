//! Who is calling, and whether the route admits them.
//!
//! **The requirement is a type.** A handler takes `Caller<Administrator>` or
//! `Caller<GovernanceReader>`; the extractor refuses before the handler runs, so a handler cannot
//! forget its check — only its parameter, and then it is anonymous and must be listed in
//! `routes::ANONYMOUS`, which a test holds against the router.
//!
//! **A role is not authorization over data.** `Caller` says who is signed in and what role they
//! hold; which targets they may see is [`Caller::allowance`], resolved per request and passed to
//! the query. A target outside it is answered 404.

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::{Method, header, request::Parts};
use std::marker::PhantomData;
use std::net::SocketAddr;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::role::Role;
use vectispire_domain::session::{SessionState, bearer_token};
use vectispire_storage::audit::Record;
use vectispire_storage::users::Account;
use vectispire_storage::{sessions, users, visibility};

const UNAUTHENTICATED: &str =
    "Authentication required: sign in, or send a valid credential as a bearer token.";
const FORBIDDEN: &str = "This credential is not allowed to call this route.";
const PASSWORD_CHANGE: &str = "A password change is required before any other action.";

/// What a route requires of its caller.
pub trait Requirement: Send + Sync + 'static {
    fn admits(role: Role) -> bool;
    /// Whether an account that owes a password change may call it — Java's `@PasswordChangeGate`:
    /// who am I, sign out, change the password. Nothing else.
    const DURING_PASSWORD_CHANGE: bool = false;
}

macro_rules! requirement {
    ($(#[$doc:meta])* $name:ident, |$role:ident| $admits:expr $(, during_password_change = $during:literal)?) => {
        $(#[$doc])*
        #[derive(Debug)]
        pub struct $name;
        impl Requirement for $name {
            fn admits($role: Role) -> bool { $admits }
            $(const DURING_PASSWORD_CHANGE: bool = $during;)?
        }
    };
}

requirement!(
    /// `@RequiresAccount`: any signed-in account.
    AnyAccount, |_role| true
);
requirement!(
    /// `@RequiresAccount @PasswordChangeGate`: any account, including one that owes a password change.
    OwnAccount, |_role| true, during_password_change = true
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
    /// `@RequiresPlatformGovernor`.
    PlatformGovernor, |role| role.governs_platform()
);

/// Where a request came from. The peer address: `X-Forwarded-For` is not read until trusted
/// proxies are configurable — believing it from anyone would let a client choose its throttle key.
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
    pub fn from_parts(parts: &Parts) -> Self {
        client_of(parts)
    }
}

fn client_of(parts: &Parts) -> Client {
    Client {
        address: parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map_or_else(
                || "unknown".to_owned(),
                |ConnectInfo(peer)| peer.ip().to_string(),
            ),
        user_agent: parts
            .headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned),
    }
}

/// A signed-in caller the route admits.
#[derive(Debug)]
pub struct Caller<R: Requirement> {
    pub account: Account,
    /// The stored hash of the session the request came with.
    pub session_hash: String,
    pub client: Client,
    requirement: PhantomData<R>,
}

impl<R: Requirement> Caller<R> {
    /// What this caller may see — the account's grants, its teams', its projects'.
    pub async fn allowance(&self, state: &AppState) -> ApiResult<visibility::Allowance> {
        Ok(visibility::allowance(&state.db, self.account.id, self.account.role).await?)
    }

    /// The audit record of something this caller did, from where they did it.
    #[must_use]
    pub fn record(
        &self,
        operation: AuditOperation,
        resource_id: impl Into<String>,
        description: impl Into<String>,
    ) -> Record {
        Record::new(operation, resource_id, description)
            .by(self.account.username.clone())
            .from_client(
                Some(self.client.address.clone()),
                self.client.user_agent.clone(),
            )
    }
}

impl<R: Requirement> FromRequestParts<AppState> for Caller<R> {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let client = client_of(parts);
        let token = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(bearer_token)
            .ok_or_else(|| ApiError::unauthorized(UNAUTHENTICATED))?;
        let session_hash = vectispire_crypto::session_hash_of(token);
        let db = &state.db;
        let session = sessions::find(db, &session_hash)
            .await?
            .ok_or_else(|| ApiError::unauthorized(UNAUTHENTICATED))?;

        let now = state.clock.now();
        let lapsed = now >= session.expires_at
            || state
                .sessions
                .state_of(session.created_at, session.last_seen_at, now)
                != SessionState::Active;
        if lapsed {
            // An expired session is gone, not merely refused: the row has no further use.
            sessions::delete(db, &session_hash).await?;
            return Err(ApiError::unauthorized(UNAUTHENTICATED));
        }
        if state
            .sessions
            .should_record_activity(session.last_seen_at, now)
        {
            sessions::touch(db, &session_hash, now).await?;
        }

        let account = users::find_by_id(db, session.user_id)
            .await?
            .filter(|a| a.active)
            .ok_or_else(|| ApiError::unauthorized(UNAUTHENTICATED))?;

        if !R::admits(account.role) {
            state
                .audit(
                    Record::new(
                        AuditOperation::AccessDenied,
                        parts.uri.path(),
                        "Access denied: Access Denied",
                    )
                    .by(account.username.clone())
                    .from_client(Some(client.address.clone()), client.user_agent.clone()),
                )
                .await;
            return Err(ApiError::forbidden(FORBIDDEN));
        }
        if account.must_change_password && !R::DURING_PASSWORD_CHANGE {
            return Err(ApiError::new(
                axum::http::StatusCode::FORBIDDEN,
                ProblemCode::PasswordChangeRequired,
                PASSWORD_CHANGE,
            ));
        }
        Ok(Self {
            account,
            session_hash,
            client,
            requirement: PhantomData,
        })
    }
}

/// Every route reachable without a credential, with its method. The router test fails on a route
/// that answers an anonymous request with anything but 401 and is not here.
pub const ANONYMOUS: &[(Method, &str)] = &[
    (Method::GET, "/actuator/health"),
    (Method::POST, "/api/v1/auth/login"),
    (Method::GET, "/api/v1/auth/methods"),
];
