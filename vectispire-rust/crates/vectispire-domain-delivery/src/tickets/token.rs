//! What is known of the tracker token's life and what is said about it — Java's `TrackerTokenState`,
//! `TokenExpiry` and `TokenAlert` (decision 0037 §2's fourteen days, applied to the tracker).
//!
//! **Announced once per change, not once per hour.** The standing last announced is kept in its own row
//! (`ticket_token_announced`); a change — entering the notice window, expiring, being refused, working again —
//! is announced when it happens, by a conditional update of that row, so of two instances noticing the same
//! change one announces it. The announcement is an outbox message (`token_alert_audit`) queued in the same
//! transaction, which the relay turns into the audit entry — and through its operation the SIEM event.
//!
//! **No secret, by construction**: the alert names the tracker by its kind alone — never its address, which is
//! a secret setting, nor the token.

use crate::audit::AuditOperation;
use crate::settings::TicketTokenState;
use serde::{Deserialize, Serialize};
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_kernel::wire_enum;

/// The row the standing last announced is kept in.
pub const ANNOUNCED: &str = "ticket_token_announced";

/// The prefix of the row holding what was last said of a forge connection's token, the connection's id after
/// it — `ForgeTokenWatch.ANNOUNCED`. A data contract: it must not move.
pub const FORGE_ANNOUNCED: &str = "forge_token_announced:";

/// What `TokenAlert.reference` names for the tracker: its token's setting.
pub const REFERENCE: &str = "ticket_token";

/// `TokenExpiry.NOTICE`: how long before an expiry it is announced.
pub const NOTICE: Duration = Duration::days(14);

/// Where an expiry stands at a moment — `TokenExpiry.Standing`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    Unknown,
    Valid,
    Soon,
    Expired,
}

impl Standing {
    #[must_use]
    pub fn of(expires_at: Option<Instant>, now: Instant) -> Self {
        match expires_at {
            None => Self::Unknown,
            Some(at) if now >= at => Self::Expired,
            Some(at) if at - now <= NOTICE => Self::Soon,
            Some(_) => Self::Valid,
        }
    }
}

wire_enum! {
    /// What there is to say about a token — `TokenAlert.Notice`. The spelling is stored as what was last
    /// said: it does not move.
    pub enum Notice {
        None => "none",
        ExpiresSoon => "expires_soon",
        Expired => "expired",
        Refused => "refused",
    }
}

impl Notice {
    /// What a stored value says; absent, blank or unknown is [`Notice::None`].
    #[must_use]
    pub fn read(stored: Option<&str>) -> Self {
        stored
            .map(str::trim)
            .and_then(Self::from_wire)
            .unwrap_or(Self::None)
    }

    /// The refusal first: a refused token's date no longer matters.
    #[must_use]
    pub const fn of(refused: bool, standing: Standing) -> Self {
        if refused {
            return Self::Refused;
        }
        match standing {
            Standing::Soon => Self::ExpiresSoon,
            Standing::Expired => Self::Expired,
            Standing::Unknown | Standing::Valid => Self::None,
        }
    }

    /// The Java constant's name, which the outbox payload carries.
    #[must_use]
    pub const fn constant(self) -> &'static str {
        match self {
            Self::None => "NONE",
            Self::ExpiresSoon => "EXPIRES_SOON",
            Self::Expired => "EXPIRED",
            Self::Refused => "REFUSED",
        }
    }

    /// What there is to say about the token as `state` describes it, at `now`.
    #[must_use]
    pub fn of_state(state: &TicketTokenState, now: Instant) -> Self {
        Self::of(
            state.refused_status.is_some(),
            Standing::of(state.expires_at, now),
        )
    }
}

/// `TokenExpiry.ofGithubHeader`: GitHub's `github-authentication-token-expiration`, `YYYY-MM-DD HH:MM:SS`
/// and a zone written as a name (`UTC`, `GMT`) or an offset (`+0000`); `None` when absent or unreadable.
#[must_use]
pub fn github_expiry(value: &str) -> Option<Instant> {
    let value = value.trim();
    let (date_time, zone) = value.rsplit_once(' ')?;
    let offset_seconds: i64 = match zone {
        "UTC" | "GMT" | "Z" | "UT" => 0,
        offset => {
            let (sign, digits) = match offset.as_bytes().first()? {
                b'+' => (1, &offset[1..]),
                b'-' => (-1, &offset[1..]),
                _ => return None,
            };
            let digits = digits.replace(':', "");
            if digits.len() != 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let hours: i64 = digits[..2].parse().ok()?;
            let minutes: i64 = digits[2..].parse().ok()?;
            sign * (hours * 3600 + minutes * 60)
        }
    };
    let (date, time) = date_time.split_once(' ')?;
    let local = Instant::parse(&format!("{date}T{time}Z")).ok()?;
    Some(local - Duration::seconds(offset_seconds))
}

/// Whose token an alert is about — `TokenAlert.Credential`, by its constant's name in the payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum Credential {
    #[serde(rename = "TRACKER_TOKEN")]
    TrackerToken,
    #[serde(rename = "FORGE_CONNECTION")]
    ForgeConnection,
}

impl Credential {
    /// `wireName`: the constant's name in lower case, which the generic webhook carries.
    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::TrackerToken => "tracker_token",
            Self::ForgeConnection => "forge_connection",
        }
    }

    /// The interface's page where the token is replaced, relative to the deployment's public address.
    #[must_use]
    pub const fn screen(self) -> &'static str {
        match self {
            Self::TrackerToken => "/settings",
            Self::ForgeConnection => "/forge-connections",
        }
    }

    const fn consequence(self) -> &'static str {
        match self {
            Self::TrackerToken => "no ticket is opened or closed",
            Self::ForgeConnection => {
                "the connection can neither discover repositories nor read change reviews"
            }
        }
    }
}

/// `TokenAlert`: a token's change of state, said once. **The outbox payload is Java's**: the record's
/// components in order, the enums by their constants' names, the instants as `Instant.toString`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenAlert {
    pub credential: Credential,
    pub reference: String,
    pub name: String,
    #[serde(rename = "where")]
    pub where_: String,
    #[serde(with = "notice_constant")]
    pub notice: Notice,
    #[serde(with = "notice_constant")]
    pub previous: Notice,
    pub expires_at: Option<Instant>,
    pub refused_status: Option<i32>,
    pub refused_since: Option<Instant>,
    pub observed_at: Instant,
}

/// The payload's spelling of a notice: the constant's name.
mod notice_constant {
    use super::Notice;
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(
        notice: &Notice,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(notice.constant())
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Notice, D::Error> {
        let text = String::deserialize(deserializer)?;
        Notice::ALL
            .iter()
            .copied()
            .find(|notice| notice.constant() == text)
            .ok_or_else(|| serde::de::Error::custom(format!("unknown notice {text}")))
    }
}

/// The outbox `message_type` the alert's audit entry is queued under. Stored on every row: it must not move.
pub const ALERT_AUDIT_TYPE: &str = "token_alert_audit";

impl TokenAlert {
    /// The tracker token's alert: named by its tracker's kind alone (`GitLab`), the address being a secret
    /// setting the alert's readers — the audit trail, the SIEM — are not shown.
    #[must_use]
    pub fn tracker(
        tracker: &str,
        notice: Notice,
        previous: Notice,
        state: &TicketTokenState,
        now: Instant,
    ) -> Self {
        Self {
            credential: Credential::TrackerToken,
            reference: REFERENCE.to_owned(),
            name: tracker.to_owned(),
            where_: tracker.to_owned(),
            notice,
            previous,
            expires_at: state.expires_at,
            refused_status: state.refused_status,
            refused_since: state.refused_since,
            observed_at: now,
        }
    }

    /// A forge connection's alert — `ForgeTokenWatch`: named by the connection's name and its server (the edition
    /// and the address an administrator typed), never its token. Only the expiry is watched: a token the forge
    /// refuses fails the discovery that meets it, which says so on the list.
    #[must_use]
    pub fn forge(
        connection: &str,
        name: &str,
        where_: &str,
        notice: Notice,
        previous: Notice,
        expires_at: Option<Instant>,
        now: Instant,
    ) -> Self {
        Self {
            credential: Credential::ForgeConnection,
            reference: connection.to_owned(),
            name: name.to_owned(),
            where_: where_.to_owned(),
            notice,
            previous,
            expires_at,
            refused_status: None,
            refused_since: None,
            observed_at: now,
        }
    }

    /// One operation per event, so that the audit log's hook signals each.
    #[must_use]
    pub const fn operation(&self) -> AuditOperation {
        match self.notice {
            Notice::ExpiresSoon => AuditOperation::IntegrationTokenExpiring,
            Notice::Expired | Notice::Refused => AuditOperation::IntegrationTokenStopped,
            Notice::None => AuditOperation::IntegrationTokenRestored,
        }
    }

    /// The SIEM event the audit entry stands for — its signature id is in the generic webhook's body.
    #[must_use]
    pub const fn signal(&self) -> crate::siem::SecurityEventType {
        use crate::siem::SecurityEventType as Event;
        match self.notice {
            Notice::ExpiresSoon => Event::IntegrationTokenExpiring,
            Notice::Expired | Notice::Refused => Event::IntegrationTokenStopped,
            Notice::None => Event::IntegrationTokenRestored,
        }
    }

    /// What happened, in a few words — a mail's subject, a card's title.
    #[must_use]
    pub fn headline(&self) -> String {
        self.headline_of(&match self.credential {
            Credential::TrackerToken => "tracker token".to_owned(),
            Credential::ForgeConnection => {
                format!("forge connection \"{}\"", one_line(&self.name))
            }
        })
    }

    /// The headline without the connection's name, for a place where an administrator's text cannot be made
    /// inert — Slack's header, a `plain_text` object, has no escape of its own.
    #[must_use]
    pub fn anonymous_headline(&self) -> String {
        self.headline_of(match self.credential {
            Credential::TrackerToken => "tracker token",
            Credential::ForgeConnection => "forge connection",
        })
    }

    fn headline_of(&self, who: &str) -> String {
        let what = match self.notice {
            Notice::ExpiresSoon => "token expires soon",
            Notice::Expired => "token expired",
            Notice::Refused => "token refused",
            Notice::None if self.previous == Notice::ExpiresSoon => {
                "token no longer about to expire"
            }
            Notice::None => "token working again",
        };
        format!("Vectispire · {who} · {what}")
    }

    fn subject(&self) -> String {
        match self.credential {
            Credential::TrackerToken => format!("The tracker token ({})", one_line(&self.where_)),
            Credential::ForgeConnection => format!(
                "The token of forge connection \"{}\" ({})",
                one_line(&self.name),
                one_line(&self.where_)
            ),
        }
    }

    /// The sentence every message carries, and the audit entry's description.
    #[must_use]
    pub fn sentence(&self) -> String {
        let date = |at: Option<Instant>| {
            at.map_or_else(|| "an unknown date".to_owned(), Instant::java_string)
        };
        let consequence = self.credential.consequence();
        let subject = self.subject();
        match self.notice {
            Notice::ExpiresSoon => format!(
                "{subject} expires on {}: replace it before then, or {consequence}.",
                date(self.expires_at)
            ),
            Notice::Expired => format!(
                "{subject} expired on {}: {consequence} until it is replaced.",
                date(self.expires_at)
            ),
            Notice::Refused => format!(
                "{subject} is refused by the server{} since {}: it is expired, revoked or lacks a permission, and {consequence} until it is replaced.",
                self.refused_status
                    .map(|status| format!(" (HTTP {status})"))
                    .unwrap_or_default(),
                date(self.refused_since)
            ),
            Notice::None if self.previous == Notice::ExpiresSoon => {
                format!("{subject} is no longer about to expire.")
            }
            Notice::None => format!("{subject} works again."),
        }
    }

    /// The audit entry the relay writes: the sentence and the delivery it came from.
    #[must_use]
    pub fn audit_description(&self, message_id: &str) -> String {
        format!("{} Delivery {message_id}.", self.sentence())
    }
}

/// `TokenAlert.oneLine`: an administrator's text on one line, every control character a space — a mail
/// subject is a header, and a line break in it would start another.
pub(crate) fn one_line(value: &str) -> String {
    let line: String = value
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    // `String.trim`, not `str::trim`: a name opening with a no-break space keeps it, as Java's does.
    vectispire_kernel::text::java_trim(&line).to_owned()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn at(text: &str) -> Instant {
        Instant::parse(text).unwrap()
    }

    #[test]
    fn an_expiry_stands_soon_within_fourteen_days_and_expired_on_its_instant() {
        let now = at("2026-12-01T00:00:00Z");
        assert_eq!(Standing::of(None, now), Standing::Unknown);
        assert_eq!(
            Standing::of(Some(at("2026-12-15T00:00:00Z")), now),
            Standing::Soon
        );
        assert_eq!(
            Standing::of(Some(at("2026-12-15T00:00:01Z")), now),
            Standing::Valid
        );
        assert_eq!(Standing::of(Some(now), now), Standing::Expired);
        assert_eq!(Notice::of(true, Standing::Valid), Notice::Refused);
        assert_eq!(Notice::read(Some(" expired ")), Notice::Expired);
        assert_eq!(Notice::read(Some("bogus")), Notice::None);
    }

    #[test]
    fn githubs_header_is_read_with_a_name_or_an_offset() {
        assert_eq!(
            github_expiry("2027-01-31 00:00:00 UTC"),
            Some(at("2027-01-31T00:00:00Z"))
        );
        assert_eq!(
            github_expiry("2027-01-31 02:00:00 +0200"),
            Some(at("2027-01-31T00:00:00Z"))
        );
        assert_eq!(github_expiry("31/01/2027"), None);
    }

    #[test]
    fn the_payload_is_the_records_as_jackson_writes_it() {
        let alert = TokenAlert {
            credential: Credential::TrackerToken,
            reference: REFERENCE.to_owned(),
            name: "GitLab".to_owned(),
            where_: "GitLab".to_owned(),
            notice: Notice::Refused,
            previous: Notice::None,
            expires_at: None,
            refused_status: Some(401),
            refused_since: Some(at("2026-12-01T10:00:00Z")),
            observed_at: at("2026-12-01T10:00:00.5Z"),
        };
        assert_eq!(
            serde_json::to_string(&alert).unwrap(),
            r#"{"credential":"TRACKER_TOKEN","reference":"ticket_token","name":"GitLab","where":"GitLab","notice":"REFUSED","previous":"NONE","expiresAt":null,"refusedStatus":401,"refusedSince":"2026-12-01T10:00:00Z","observedAt":"2026-12-01T10:00:00.500Z"}"#
        );
        assert_eq!(
            alert.sentence(),
            "The tracker token (GitLab) is refused by the server (HTTP 401) since 2026-12-01T10:00:00Z: it is expired, revoked or lacks a permission, and no ticket is opened or closed until it is replaced."
        );
        assert_eq!(alert.operation(), AuditOperation::IntegrationTokenStopped);
    }
}
