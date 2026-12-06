//! Who may call `/scim`: the identity provider, by the SCIM token — and nobody else.
//!
//! **The SCIM token is a principal on `/scim` and nowhere else, and only it opens `/scim`.** It sits in the
//! identity provider's configuration — a third system, with its own operators and its own breaches. In Java
//! it once authenticated as an unrestricted administrator on every route (the credential that exists to
//! create and deactivate accounts could read the audit log and rewrite the gate policy), and an
//! administrator's session once provisioned through `/scim` with the directory's powers and none of the
//! account screens' rules. Here the rule is the type: the token is compared only by [`ScimClient`], which
//! only the SCIM routes take; every other route's `Caller` never looks at it. A session, an integration key
//! or an agent's key on `/scim` is somebody — answered 403 and audited `ACCESS_DENIED` under its name, as
//! Spring Security's denied handler does — and no credential at all is a 401.
//!
//! The token is configuration, not a stored row (`VECTISPIRE_SCIM_TOKEN`, or `VECTISPIRE_SCIM_TOKEN_FILE`):
//! compared in constant time with Java's `SecretCipher.secretEquals`, refused at start when shorter than 32
//! characters, and honoured only while `VECTISPIRE_SCIM_ENABLED` is on.

use crate::auth::{self, Client, Presented};
use crate::bearer_ceiling;
use crate::error::ApiError;
use crate::state::AppState;
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use vectispire_domain::audit::AuditOperation;
use vectispire_storage::audit::Record;

/// The shortest SCIM token accepted, in UTF-16 units (`ScimProperties.MIN_TOKEN_LENGTH`): a static secret
/// held by a third system and compared on every request, whose throttle is per address — its length is what
/// makes guessing it pointless. Thirty-two is what `openssl rand -base64 24` prints.
pub const MIN_TOKEN_LENGTH: usize = 32;

/// The SCIM token. `Debug` never shows it.
#[derive(Clone, PartialEq, Eq)]
pub struct ScimToken(String);

impl std::fmt::Debug for ScimToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ScimToken(<redacted>)")
    }
}

/// A token too short to be left in a deployment: the start stops, naming the length — refused at start,
/// not at the first request, since an installation accepting it is one nobody hears about until the
/// directory has been provisioning through it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "The SCIM token is {0} characters long; at least {MIN_TOKEN_LENGTH} are required. Generate one with `openssl rand -base64 32`."
)]
pub struct ShortToken(pub usize);

impl ScimToken {
    pub fn new(token: String) -> Result<Self, ShortToken> {
        let length = token.encode_utf16().count();
        if length < MIN_TOKEN_LENGTH {
            Err(ShortToken(length))
        } else {
            Ok(Self(token))
        }
    }

    /// `SecretCipher.secretEquals`: the UTF-8 bytes, in constant time.
    #[must_use]
    pub fn matches(&self, presented: &str) -> bool {
        vectispire_crypto::secret_equals(&self.0, presented)
    }
}

/// What provisioning is configured with. `token`: `None` while SCIM is switched off — a token left in the
/// environment of an installation that switched SCIM off authenticates nobody — or enabled with none.
#[derive(Debug, Clone, Default)]
pub struct ScimSettings {
    pub token: Option<ScimToken>,
    /// `vectispire.oidc.link-privileged-accounts`: whether the directory may bind an existing privileged
    /// account to a subject. Off by default; a local second factor is never bound whatever this says.
    pub link_privileged_accounts: bool,
}

/// The identity provider, authenticated by the SCIM token.
#[derive(Debug)]
pub struct ScimClient {
    pub client: Client,
}

impl ScimClient {
    /// The audit record of something the directory did: the directory is the actor, the account or team the
    /// resource, from where the request came.
    #[must_use]
    pub fn record(
        &self,
        operation: AuditOperation,
        resource_id: impl Into<String>,
        description: impl Into<String>,
    ) -> Record {
        Record::new(operation, resource_id, description)
            .by(vectispire_domain::scim::ACTOR)
            .from_client(
                Some(self.client.address.clone()),
                self.client.user_agent.clone(),
            )
    }
}

impl FromRequestParts<AppState> for ScimClient {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let client = Client::from_parts(parts);
        let presented = auth::present(&parts.headers, state, state.scim.token.as_ref()).await?;
        bearer_ceiling::resolved(parts, presented.is_some());
        let who = match presented {
            None => return Err(ApiError::unauthorized(auth::UNAUTHENTICATED)),
            Some(Presented::Scim) => return Ok(Self { client }),
            Some(Presented::Session(account, _)) => account.username,
            Some(Presented::Key(account, key, _)) => {
                auth::actor_name(&account.username, Some(&key.name))
            }
            Some(Presented::Agent(name)) => format!("agent:{name}"),
        };
        state
            .audit(
                Record::new(
                    AuditOperation::AccessDenied,
                    parts.uri.path(),
                    "Access denied: Access Denied",
                )
                .by(who)
                .from_client(Some(client.address.clone()), client.user_agent.clone()),
            )
            .await;
        Err(ApiError::forbidden(auth::FORBIDDEN))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_token_is_refused_and_a_long_one_compared_whole() {
        assert_eq!(
            ScimToken::new("x".repeat(31)).err().map(|e| e.to_string()),
            Some(
                "The SCIM token is 31 characters long; at least 32 are required. Generate one with `openssl rand -base64 32`."
                    .to_owned()
            )
        );
        // Counted in UTF-16 units, as `String.length`.
        assert_eq!(ScimToken::new("😀".repeat(15)).err(), Some(ShortToken(30)));
        let token = ScimToken::new("x".repeat(32)).expect("long enough");
        assert!(token.matches(&"x".repeat(32)));
        assert!(!token.matches(&"x".repeat(33)));
        assert!(!token.matches(&"x".repeat(31)));
        assert_eq!(format!("{token:?}"), "ScimToken(<redacted>)");
    }
}
