//! Session lifetimes and the bearer header — Java's `Sessions`, minus the randomness, which is
//! `vectispire-crypto`'s.

use crate::text::java_trim;
use chrono::{DateTime, TimeDelta, Utc};

/// How long a session lives: an absolute bound from sign-in, and an idle bound from last use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionPolicy {
    pub absolute_lifetime: TimeDelta,
    pub idle_lifetime: TimeDelta,
}

impl Default for SessionPolicy {
    /// Twelve hours, sixty minutes idle — ASVS 7.3's bounds for a level-2 application.
    fn default() -> Self {
        Self {
            absolute_lifetime: TimeDelta::hours(12),
            idle_lifetime: TimeDelta::minutes(60),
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
        created_at: DateTime<Utc>,
        last_seen_at: DateTime<Utc>,
        now: DateTime<Utc>,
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
    pub fn should_record_activity(&self, last_seen_at: DateTime<Utc>, now: DateTime<Utc>) -> bool {
        let grain = (self.idle_lifetime / 60).max(TimeDelta::seconds(1));
        now >= last_seen_at + grain
    }
}

/// How long the one-time code handing a session from the sign-in redirect to the page lives.
pub const HANDOFF_LIFETIME: TimeDelta = TimeDelta::seconds(60);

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
    use chrono::TimeZone;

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
    fn lifetimes_are_exclusive_bounds() {
        let policy = SessionPolicy::default();
        let start = Utc
            .with_ymd_and_hms(2026, 1, 1, 0, 0, 0)
            .single()
            .expect("valid");
        assert_eq!(
            policy.state_of(start, start, start + TimeDelta::minutes(59)),
            SessionState::Active
        );
        assert_eq!(
            policy.state_of(start, start, start + TimeDelta::minutes(60)),
            SessionState::Idle
        );
        let recent = start + TimeDelta::hours(12) - TimeDelta::minutes(1);
        assert_eq!(
            policy.state_of(start, recent, start + TimeDelta::hours(12)),
            SessionState::Expired
        );
        assert!(!policy.should_record_activity(start, start + TimeDelta::seconds(59)));
        assert!(policy.should_record_activity(start, start + TimeDelta::seconds(60)));
    }
}
