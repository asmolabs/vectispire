//! The provider's description and the ID token's claims — what Spring Security's OIDC client checks
//! once the signature holds (`OidcIdTokenValidator`, `JwtTimestampValidator`, the nonce of
//! `OidcAuthorizationCodeAuthenticationProvider`), and what the sign-in reads out of them (`OidcUser`).
//!
//! The signature is `vectispire-crypto`'s ([`crate`] stays pure); this module receives the payload the
//! signature covered, as a JSON object.

use super::Claimed;
use serde::Deserialize;
use serde_json::{Map, Value};
use vectispire_kernel::instant::{Duration, Instant};

/// Spring's `clockSkew`, for the expiry, the issue time and `nbf`: sixty seconds either way.
pub const CLOCK_SKEW: Duration = Duration::seconds(60);

/// The provider as its `/.well-known/openid-configuration` describes it — the four endpoints this client
/// uses. Read once, and only if it names the issuer it was asked for.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ProviderMetadata {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    #[serde(default)]
    pub userinfo_endpoint: Option<String>,
}

/// Why a discovery document is not taken.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UnusableMetadata {
    #[error("the discovery document is not a provider description ({0})")]
    Unreadable(String),
    /// Spring's `ClientRegistrations.fromIssuerLocation`: the document must name the issuer it was
    /// fetched for, exactly — or every ID token would be checked against somebody else's.
    #[error(
        "The Issuer \"{found}\" provided in the configuration metadata did not match the requested issuer \"{requested}\""
    )]
    IssuerMismatch { found: String, requested: String },
}

impl ProviderMetadata {
    /// The document, held to the issuer it was fetched for.
    ///
    /// # Errors
    /// [`UnusableMetadata`].
    pub fn read(document: &Value, requested_issuer: &str) -> Result<Self, UnusableMetadata> {
        let metadata =
            Self::deserialize(document).map_err(|e| UnusableMetadata::Unreadable(e.to_string()))?;
        if metadata.issuer != requested_issuer {
            return Err(UnusableMetadata::IssuerMismatch {
                found: metadata.issuer,
                requested: requested_issuer.to_owned(),
            });
        }
        Ok(metadata)
    }
}

/// What the ID token must say for this sign-on.
#[derive(Debug, Clone, Copy)]
pub struct Expected<'a> {
    /// The issuer the discovery document named, which is the one configured.
    pub issuer: &'a str,
    pub client_id: &'a str,
    /// The nonce sent with this sign-on's authorization request, as sent (its hash).
    pub nonce: &'a str,
    pub now: Instant,
}

/// An ID token whose claims do not hold. The sentences name the claim, never its value: they reach the
/// log, and a token's values are a person's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InvalidIdToken {
    #[error("the ID token carries no {0} claim")]
    Missing(&'static str),
    #[error("the ID token was not issued by the configured provider")]
    Issuer,
    #[error("the ID token is not addressed to this client")]
    Audience,
    #[error("the ID token names another authorized party")]
    AuthorizedParty,
    #[error("the ID token has expired")]
    Expired,
    #[error("the ID token is issued in the future")]
    IssuedInTheFuture,
    #[error("the ID token is not valid yet")]
    NotYetValid,
    #[error("the ID token's nonce is not this sign-on's")]
    Nonce,
}

/// The claims of an ID token whose signature held, checked as Spring checks them.
///
/// # Errors
/// [`InvalidIdToken`] for the first claim that does not hold.
pub fn validate(claims: &Map<String, Value>, expected: Expected<'_>) -> Result<(), InvalidIdToken> {
    for required in ["iss", "sub", "aud", "iat", "exp"] {
        if claims.get(required).is_none_or(Value::is_null) {
            return Err(InvalidIdToken::Missing(required));
        }
    }
    if string(claims.get("iss")).as_deref() != Some(expected.issuer) {
        return Err(InvalidIdToken::Issuer);
    }
    let audience = strings(claims.get("aud")).unwrap_or_default();
    if !audience.iter().any(|a| a == expected.client_id) {
        return Err(InvalidIdToken::Audience);
    }
    let authorized_party = string(claims.get("azp"));
    if audience.len() > 1 && authorized_party.is_none() {
        return Err(InvalidIdToken::AuthorizedParty);
    }
    if authorized_party.is_some_and(|azp| azp != expected.client_id) {
        return Err(InvalidIdToken::AuthorizedParty);
    }
    let expires = time(claims.get("exp")).ok_or(InvalidIdToken::Missing("exp"))?;
    if expected.now - CLOCK_SKEW > expires {
        return Err(InvalidIdToken::Expired);
    }
    let issued = time(claims.get("iat")).ok_or(InvalidIdToken::Missing("iat"))?;
    if expected.now + CLOCK_SKEW < issued {
        return Err(InvalidIdToken::IssuedInTheFuture);
    }
    if time(claims.get("nbf")).is_some_and(|not_before| expected.now + CLOCK_SKEW < not_before) {
        return Err(InvalidIdToken::NotYetValid);
    }
    // **The nonce is required**: it was sent, so a token without it was not minted for this sign-on.
    if string(claims.get("nonce")).as_deref() != Some(expected.nonce) {
        return Err(InvalidIdToken::Nonce);
    }
    Ok(())
}

/// What an identity provider vouched for, as far as a sign-in goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FederatedIdentity {
    pub subject: Option<String>,
    /// As the token spells it — the configured issuer, since the claims were validated.
    pub issuer: Option<String>,
    pub claimed: Claimed,
    /// `amr`, `None` when absent.
    pub amr: Option<Vec<String>>,
    /// `acr`, `None` when absent.
    pub acr: Option<String>,
    /// `groups`, `None` when absent — and absent or empty revokes nothing.
    pub groups: Option<Vec<String>>,
}

impl FederatedIdentity {
    /// Spring's `OidcUser`: the ID token's claims over the user-info endpoint's — **the ID token wins**
    /// where both say something (`OidcUserAuthority.collectClaims`), the user info filling only what the
    /// token left out.
    #[must_use]
    pub fn of(id_token: &Map<String, Value>, user_info: Option<&Map<String, Value>>) -> Self {
        let claim = |name: &str| {
            id_token.get(name).filter(|v| !v.is_null()).or_else(|| {
                user_info
                    .and_then(|info| info.get(name))
                    .filter(|v| !v.is_null())
            })
        };
        Self {
            subject: string(claim("sub")),
            issuer: string(claim("iss")),
            claimed: Claimed {
                username: string(claim("preferred_username")),
                email: string(claim("email")),
                email_verified: claim("email_verified").is_some_and(truthy),
            },
            amr: strings(claim("amr")),
            acr: string(claim("acr")),
            groups: strings(claim("groups")),
        }
    }
}

/// Whether the user info names the same person as the ID token — Spring refuses a sign-on whose
/// `invalid_user_info_response` says otherwise.
#[must_use]
pub fn same_subject(id_token: &Map<String, Value>, user_info: &Map<String, Value>) -> bool {
    let subject = string(id_token.get("sub"));
    subject.is_some() && subject == string(user_info.get("sub"))
}

/// `getClaimAsString`: the value's `toString()` — a text as itself, a number or a boolean as its JSON
/// spelling. A list or an object reads as its JSON text: Java prints them otherwise (`[a, b]`), and
/// neither form is anybody's username.
fn string(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::Null => None,
        Value::String(text) => Some(text.clone()),
        other => Some(other.to_string()),
    }
}

/// `getClaimAsStringList`: a list's elements as [`string`] reads each, nulls dropped; a single value as a
/// list of one.
fn strings(value: Option<&Value>) -> Option<Vec<String>> {
    match value? {
        Value::Null => None,
        Value::Array(items) => Some(items.iter().filter_map(|v| string(Some(v))).collect()),
        single => string(Some(single)).map(|s| vec![s]),
    }
}

/// `getClaimAsBoolean`: a boolean, or a text Java's `Boolean.valueOf` reads as true — `true`, any case.
fn truthy(value: &Value) -> bool {
    match value {
        Value::Bool(flag) => *flag,
        Value::String(text) => text.eq_ignore_ascii_case("true"),
        _ => false,
    }
}

/// A NumericDate, read as Nimbus reads one: whole seconds, a fraction dropped.
#[expect(
    clippy::cast_possible_truncation,
    reason = "bounded below `i64::MAX` before the cast"
)]
fn time(value: Option<&Value>) -> Option<Instant> {
    let seconds = match value? {
        Value::Number(n) => n
            .as_i64()
            // Truncation, as `Number.longValue()` truncates; a value past `i64` is no date.
            .or_else(|| {
                n.as_f64()
                    .filter(|f| f.is_finite() && f.abs() < 9.2e18)
                    .map(|f| f.trunc() as i64)
            })?,
        _ => return None,
    };
    Instant::from_unix_millis(seconds.checked_mul(1000)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ISSUER: &str = "https://idp.example/realms/vectispire";

    fn now() -> Instant {
        Instant::utc(2026, 6, 1, 12, 0, 0).unwrap_or(Instant::EPOCH)
    }

    fn token(overrides: Value) -> Map<String, Value> {
        let at = now().unix_millis() / 1000;
        let mut claims = json!({
            "iss": ISSUER, "sub": "sub-1", "aud": "vectispire", "iat": at, "exp": at + 300,
            "nonce": "n0nce",
        });
        if let (Some(base), Some(extra)) = (claims.as_object_mut(), overrides.as_object()) {
            for (k, v) in extra {
                base.insert(k.clone(), v.clone());
            }
        }
        claims.as_object().cloned().unwrap_or_default()
    }

    fn check(claims: &Map<String, Value>) -> Result<(), InvalidIdToken> {
        validate(
            claims,
            Expected {
                issuer: ISSUER,
                client_id: "vectispire",
                nonce: "n0nce",
                now: now(),
            },
        )
    }

    #[test]
    fn every_claim_is_held_as_spring_holds_it() {
        let at = now().unix_millis() / 1000;
        assert_eq!(check(&token(json!({}))), Ok(()));
        assert_eq!(
            check(&token(json!({"iss": "https://idp.example/realms/other"}))),
            Err(InvalidIdToken::Issuer)
        );
        assert_eq!(
            check(&token(json!({"iss": format!("{ISSUER}/")}))),
            Err(InvalidIdToken::Issuer)
        );
        assert_eq!(
            check(&token(json!({"aud": "someone-else"}))),
            Err(InvalidIdToken::Audience)
        );
        assert_eq!(
            check(&token(json!({"aud": ["vectispire", "x"]}))),
            Err(InvalidIdToken::AuthorizedParty)
        );
        assert_eq!(
            check(&token(
                json!({"aud": ["vectispire", "x"], "azp": "vectispire"})
            )),
            Ok(())
        );
        assert_eq!(
            check(&token(json!({"azp": "x"}))),
            Err(InvalidIdToken::AuthorizedParty)
        );
        // Sixty seconds of skew either way, and not one more.
        assert_eq!(check(&token(json!({"exp": at - 60}))), Ok(()));
        assert_eq!(
            check(&token(json!({"exp": at - 61}))),
            Err(InvalidIdToken::Expired)
        );
        assert_eq!(check(&token(json!({"iat": at + 60}))), Ok(()));
        assert_eq!(
            check(&token(json!({"iat": at + 61}))),
            Err(InvalidIdToken::IssuedInTheFuture)
        );
        assert_eq!(
            check(&token(json!({"nbf": at + 61}))),
            Err(InvalidIdToken::NotYetValid)
        );
        assert_eq!(
            check(&token(json!({"nonce": "replayed"}))),
            Err(InvalidIdToken::Nonce)
        );
        let mut without = token(json!({}));
        without.remove("nonce");
        assert_eq!(check(&without), Err(InvalidIdToken::Nonce));
        for claim in ["iss", "sub", "aud", "iat", "exp"] {
            let mut missing = token(json!({}));
            missing.remove(claim);
            assert_eq!(
                check(&missing),
                Err(InvalidIdToken::Missing(claim)),
                "{claim}"
            );
        }
        assert_eq!(
            check(&token(json!({"exp": "tomorrow"}))),
            Err(InvalidIdToken::Missing("exp"))
        );
    }

    #[test]
    fn the_id_token_wins_over_the_user_info() {
        let id = token(
            json!({"preferred_username": "alice", "amr": ["pwd", "otp"], "email_verified": "TRUE"}),
        );
        let info = json!({"sub": "sub-1", "preferred_username": "mallory", "email": "a@example.com", "groups": "red"});
        let identity = FederatedIdentity::of(&id, info.as_object());
        assert_eq!(identity.claimed.username.as_deref(), Some("alice"));
        assert_eq!(identity.claimed.email.as_deref(), Some("a@example.com"));
        assert!(identity.claimed.email_verified);
        assert_eq!(identity.amr, Some(vec!["pwd".to_owned(), "otp".to_owned()]));
        assert_eq!(identity.groups, Some(vec!["red".to_owned()]));
        assert_eq!(identity.acr, None);
        assert!(same_subject(&id, info.as_object().unwrap_or(&Map::new())));
        assert!(!same_subject(
            &id,
            json!({"sub": "sub-2"}).as_object().unwrap_or(&Map::new())
        ));
    }

    #[test]
    fn the_discovery_document_names_its_issuer() {
        let document = json!({
            "issuer": ISSUER, "authorization_endpoint": "https://idp.example/auth",
            "token_endpoint": "https://idp.example/token", "jwks_uri": "https://idp.example/certs",
        });
        assert!(ProviderMetadata::read(&document, ISSUER).is_ok());
        assert!(matches!(
            ProviderMetadata::read(&document, "https://idp.example/realms/other"),
            Err(UnusableMetadata::IssuerMismatch { .. })
        ));
        assert!(matches!(
            ProviderMetadata::read(&json!({"issuer": ISSUER}), ISSUER),
            Err(UnusableMetadata::Unreadable(_))
        ));
    }
}
