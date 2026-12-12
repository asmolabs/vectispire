//! Session lifetimes, the bearer header, what a sign-in proved and the id a person names a session by —
//! Java's `Sessions`, minus the randomness, which is `vectispire-crypto`'s.

use crate::role::Role;
use serde::{Deserialize, Serialize};
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_kernel::text::java_trim;

/// How long a session lives: an absolute bound from sign-in, and an idle bound from last use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionPolicy {
    pub absolute_lifetime: Duration,
    pub idle_lifetime: Duration,
}

impl Default for SessionPolicy {
    /// Twelve hours, sixty minutes idle — ASVS 7.3's bounds for a level-2 application.
    fn default() -> Self {
        Self {
            absolute_lifetime: Duration::hours(12),
            idle_lifetime: Duration::minutes(60),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Active,
    Expired,
    Idle,
}

impl SessionPolicy {
    /// The bound is exclusive: at exactly `created + absolute` the session is over.
    #[must_use]
    pub fn state_of(
        &self,
        created_at: Instant,
        last_seen_at: Instant,
        now: Instant,
    ) -> SessionState {
        if now >= created_at + self.absolute_lifetime {
            SessionState::Expired
        } else if now >= last_seen_at + self.idle_lifetime {
            SessionState::Idle
        } else {
            SessionState::Active
        }
    }

    /// Whether to write `last_seen_at` on this request. A sixtieth of the idle bound, at least a
    /// second: writing on every request would make each read a write, and the idle bound is not
    /// measured more finely than that anyway.
    #[must_use]
    pub fn should_record_activity(&self, last_seen_at: Instant, now: Instant) -> bool {
        let grain = (self.idle_lifetime / 60_i32).max(Duration::seconds(1));
        now >= last_seen_at + grain
    }
}

/// What the sign-in that opened a session proved — `t_session.second_factor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Assurance {
    /// The password alone, or a provider that stated no second factor.
    Password,
    /// A code of the account's own second factor, a backup code, or a provider's stated second factor
    /// (`amr`/`acr`, [`crate::oidc::SecondFactorPolicy`]).
    SecondFactor,
}

impl Assurance {
    /// The column's reading.
    #[must_use]
    pub const fn from_flag(second_factor: bool) -> Self {
        if second_factor {
            Self::SecondFactor
        } else {
            Self::Password
        }
    }

    /// The column's value.
    #[must_use]
    pub const fn second_factor(self) -> bool {
        matches!(self, Self::SecondFactor)
    }
}

/// Where a session stands with its account, on each request — ASVS V6.3.3.
///
/// **An administrator's session is opened with a second factor, or it administers nothing.** Decided by
/// the session, not by the account: an account promoted, or whose factor was reset, holds sessions its
/// sign-in never proved a factor for, and "the account has a factor" would let them through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// Every route the account's role admits.
    Full,
    /// An administrator with no second factor, signed in with the password: it may enrol one and sign out,
    /// nothing else — as an account owing a password change may only change it.
    EnrolmentRequired,
    /// An administrator with a second factor, on a session that never proved it (opened before the factor
    /// was enrolled, or before the switch): nothing it may do here, so the session is over.
    Lapsed,
}

impl Standing {
    #[must_use]
    pub const fn of(role: Role, second_factor_enrolled: bool, assurance: Assurance) -> Self {
        match (role.is_administrative(), assurance, second_factor_enrolled) {
            (false, _, _) | (true, Assurance::SecondFactor, _) => Self::Full,
            (true, Assurance::Password, false) => Self::EnrolmentRequired,
            (true, Assurance::Password, true) => Self::Lapsed,
        }
    }
}

/// How recent a sign-in must be to end another of one's sessions (ASVS V7.5.2: "having authenticated again
/// with at least one factor"). **A fresh sign-in is the re-authentication**, whatever its factors — the
/// password and the code, or the provider's —, so the rule is one for every way in: a token stolen from a
/// browser an hour ago cannot shut its owner out of the other sessions.
pub const REAUTHENTICATION_WINDOW: Duration = Duration::minutes(5);

/// Whether a session opened at `opened_at` is recent enough, at `now`, to end another one.
#[must_use]
pub fn recently_signed_in(opened_at: Instant, now: Instant) -> bool {
    now < opened_at + REAUTHENTICATION_WINDOW
}

/// The refusal of a gesture that asks for a recent sign-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "Ending another session asks for a recent sign-in: this session began more than five minutes ago. Sign in again, then end it."
)]
pub struct ReauthenticationRequired;

use vectispire_kernel::ids::SessionId;

/// One of an account's live sessions, as the screen lists it — nothing that opens it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveSession {
    pub id: SessionId,
    pub created_at: Instant,
    pub last_seen_at: Instant,
    pub expires_at: Instant,
    pub client_address: Option<String>,
    pub user_agent: Option<String>,
}

/// `GET /api/v1/me/sessions`: a live session, and whether it is the one asking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SessionView {
    pub id: SessionId,
    pub created_at: Instant,
    pub last_seen_at: Instant,
    pub expires_at: Instant,
    pub client_address: Option<String>,
    pub user_agent: Option<String>,
    pub current: bool,
}

impl SessionView {
    #[must_use]
    pub fn of(session: LiveSession, current: &SessionId) -> Self {
        Self {
            current: session.id == *current,
            id: session.id,
            created_at: session.created_at,
            last_seen_at: session.last_seen_at,
            expires_at: session.expires_at,
            client_address: session.client_address,
            user_agent: session.user_agent,
        }
    }
}

/// `DELETE /api/v1/me/sessions?others=true`: which sessions — `others` must be said, so that a bare
/// `DELETE` of the collection is not read as "every one, this one too".
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EndSessionsQuery {
    #[serde(default)]
    pub others: Option<bool>,
}

/// The refusal of a bare `DELETE /api/v1/me/sessions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("Say which sessions to end: others=true ends every session but this one.")]
pub struct OthersNotSaid;

impl EndSessionsQuery {
    /// # Errors
    /// [`OthersNotSaid`] unless `others=true`.
    pub const fn others(self) -> Result<(), OthersNotSaid> {
        match self.others {
            Some(true) => Ok(()),
            _ => Err(OthersNotSaid),
        }
    }
}

/// `DELETE /api/v1/me/sessions?others=true`'s answer: how many were ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SessionsEnded {
    pub ended: u64,
}

/// How long the one-time code handing a session from the sign-in redirect to the page lives.
pub const HANDOFF_LIFETIME: Duration = Duration::seconds(60);

/// The token of `Authorization: Bearer <token>`, scheme case-insensitive, or `None`.
///
/// Java's pattern `^bearer\s+(\S+)$` on the trimmed header: `\s` being ASCII whitespace there,
/// a token containing any other character — a no-break space included — is kept whole.
#[must_use]
pub fn bearer_token(header: &str) -> Option<&str> {
    const fn is_regex_space(c: char) -> bool {
        matches!(c, ' ' | '\t' | '\n' | '\u{000B}' | '\u{000C}' | '\r')
    }
    let header = java_trim(header);
    let scheme = header.get(..6)?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let rest = &header[6..];
    let token = rest.trim_start_matches(is_regex_space);
    (token.len() < rest.len() && !token.is_empty() && !token.contains(is_regex_space))
        .then_some(token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vectispire_kernel::ids::InvalidSessionId;

    #[test]
    fn bearer_parsing_follows_the_java_pattern() {
        assert_eq!(bearer_token("Bearer abc"), Some("abc"));
        assert_eq!(bearer_token("  bEaReR \t abc  "), Some("abc"));
        assert_eq!(bearer_token("Bearerabc"), None);
        assert_eq!(bearer_token("Bearer a b"), None);
        assert_eq!(bearer_token("Bearer "), None);
        assert_eq!(bearer_token("Basic abc"), None);
        assert_eq!(bearer_token("Béarer abc"), None);
    }

    #[test]
    fn an_administrator_session_without_a_second_factor_only_enrols() {
        use Assurance::{Password, SecondFactor};
        assert_eq!(Standing::of(Role::User, false, Password), Standing::Full);
        assert_eq!(Standing::of(Role::Ciso, false, Password), Standing::Full);
        assert_eq!(
            Standing::of(Role::Admin, false, SecondFactor),
            Standing::Full
        );
        assert_eq!(
            Standing::of(Role::Admin, true, SecondFactor),
            Standing::Full
        );
        assert_eq!(
            Standing::of(Role::Admin, false, Password),
            Standing::EnrolmentRequired
        );
        assert_eq!(
            Standing::of(Role::Superuser, false, Password),
            Standing::EnrolmentRequired
        );
        assert_eq!(Standing::of(Role::Admin, true, Password), Standing::Lapsed);
    }

    #[test]
    fn another_session_is_ended_only_after_a_recent_sign_in() {
        let start = Instant::utc(2026, 1, 1, 0, 0, 0).expect("valid");
        assert!(recently_signed_in(start, start));
        assert!(recently_signed_in(start, start + Duration::seconds(299)));
        assert!(!recently_signed_in(start, start + Duration::minutes(5)));
    }

    #[test]
    fn a_session_id_is_32_lower_hex() {
        let id = SessionId::from_random([0xab; 16]);
        assert_eq!(id.as_str(), "ab".repeat(16));
        assert_eq!(SessionId::parse(id.as_str()), Ok(id));
        assert_eq!(SessionId::parse(&"AB".repeat(16)), Err(InvalidSessionId));
        assert_eq!(SessionId::parse(&"a".repeat(31)), Err(InvalidSessionId));
        assert_eq!(SessionId::parse(&"a".repeat(64)), Err(InvalidSessionId));
        assert_eq!(SessionId::parse(&"g".repeat(32)), Err(InvalidSessionId));
    }

    #[test]
    fn lifetimes_are_exclusive_bounds() {
        let policy = SessionPolicy::default();
        let start = Instant::utc(2026, 1, 1, 0, 0, 0).expect("valid");
        assert_eq!(
            policy.state_of(start, start, start + Duration::minutes(59)),
            SessionState::Active
        );
        assert_eq!(
            policy.state_of(start, start, start + Duration::minutes(60)),
            SessionState::Idle
        );
        let recent = start + Duration::hours(12) - Duration::minutes(1);
        assert_eq!(
            policy.state_of(start, recent, start + Duration::hours(12)),
            SessionState::Expired
        );
        assert!(!policy.should_record_activity(start, start + Duration::seconds(59)));
        assert!(policy.should_record_activity(start, start + Duration::seconds(60)));
    }
}
