//! A scan's notifications — Java's `notifications` module: what a scan changed, whether anybody listens,
//! and what each channel is sent.
//!
//! **Two contracts live here.** The stored payload ([`Payload`]) is a data contract: during a switch, a
//! message Java queued is delivered by this control plane and the reverse, so its field names, its `null`s
//! and its order are Jackson's. The webhook's signature ([`signature`]) is a contract with receivers outside
//! this repository, which reimplement it from the documentation. Both are proven against the JVM
//! (`parity/Notifications.java`, `tests/java_parity_notifications.rs`).
//!
//! **Routing is decided before anything is built** ([`Listeners::route`]): a channel with no destination, or
//! whose integration the governor switched off (decision 0040), is queued nothing — a row for it would wait
//! in the outbox for as long as the switch stays off. Then one row per listening channel, and one webhook
//! copy per owning team with a channel of its own: a partial failure must be representable, and a team's
//! findings must not be announced only where everybody reads.
//!
//! **Mail is a channel only where a relay is configured** (`VECTISPIRE_MAIL_HOST`, [`MailRelay`]): Java's
//! "both halves, because either alone sends nothing" — a relay with no recipient, or recipients with no relay,
//! would queue messages that can never leave. Without one, no `scan_delta_mail` row is queued.

mod chat_text;
mod discord;
pub mod mail;
mod payload;
pub mod posture_digest;
pub mod signature;
mod slack;
mod teams;
#[cfg(test)]
mod tests;
pub mod token_alert;

pub use chat_text::{discord_text, slack_text, teams_text};
pub use discord::embed as discord_embed;
pub use payload::{
    DEFAULT_MIN_SEVERITY, Delta, Detail, MAX_DETAILED_ISSUES, NotifiableIssue, Payload, Selection,
};
pub use slack::blocks as slack_blocks;
pub use teams::card as teams_card;

use crate::issue::Severity;
use crate::outbox::Outgoing;
use crate::text::{java_trim, non_blank};
use std::collections::BTreeSet;

wire_enum! {
    /// Where a scan's delta can be announced — Java's `NotificationChannelKind`. The wire name is the
    /// integration's name in the registry (`notification.<name>`); the outbox type is stored.
    pub enum ChannelKind {
        /// The generic JSON POST, global or per team.
        Webhook => "webhook",
        Teams => "teams",
        Slack => "slack",
        Discord => "discord",
        Mail => "mail",
    }
}

impl ChannelKind {
    /// The outbox `message_type` a delivery to this channel is queued under. **Stored: it does not move**
    /// — the webhook keeps the legacy `scan_delta`, which rows queued before the other channels carry.
    #[must_use]
    pub const fn outbox_type(self) -> &'static str {
        match self {
            Self::Webhook => "scan_delta",
            Self::Teams => "scan_delta_teams",
            Self::Slack => "scan_delta_slack",
            Self::Discord => "scan_delta_discord",
            Self::Mail => "scan_delta_mail",
        }
    }

    /// The channel an outbox row of this type is for; `None` for a type no channel carries.
    #[must_use]
    pub fn by_outbox_type(message_type: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|kind| kind.outbox_type() == message_type)
    }

    /// `notification.<name>`: the row of `t_integration` that switches it (decision 0040).
    #[must_use]
    pub const fn integration_key(self) -> &'static str {
        match self {
            Self::Webhook => "notification.webhook",
            Self::Teams => "notification.teams",
            Self::Slack => "notification.slack",
            Self::Discord => "notification.discord",
            Self::Mail => "notification.mail",
        }
    }

    /// Java's `HeldDeliveryException` sentence: a message for a channel switched off waits, uncounted.
    #[must_use]
    pub fn held_reason(self) -> String {
        format!(
            "the notification channel \"{}\" is disabled on this installation: the message waits until the platform governor enables it",
            self.integration_key()
        )
    }

    /// The destination's name in a refusal and a log line — Java's labels, which the guard's sentences
    /// begin with (`Slack webhook URL: …`).
    #[must_use]
    pub const fn label(self, team: bool) -> &'static str {
        match self {
            Self::Webhook if team => "team webhook URL",
            Self::Webhook => "webhook URL",
            Self::Teams => "Teams webhook URL",
            Self::Slack => "Slack webhook URL",
            Self::Discord => "Discord webhook URL",
            Self::Mail => "mail",
        }
    }
}

/// The message types this control plane delivers — every channel; mail when a relay is configured.
pub const DELIVERED: [ChannelKind; 5] = [
    ChannelKind::Webhook,
    ChannelKind::Teams,
    ChannelKind::Slack,
    ChannelKind::Discord,
    ChannelKind::Mail,
];

/// Whether this deployment has a mail relay (`VECTISPIRE_MAIL_HOST`) — the half of the mail channel that is
/// infrastructure; the recipients are a setting. Fixed at start, like Java's conditional bean.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MailRelay {
    /// No relay: no sender, no channel, nothing queued.
    #[default]
    Absent,
    Configured,
}

/// A setting of the catalogue (Java's `Setting`): its key in `t_setting`, and the value an absent row reads as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Setting {
    pub key: &'static str,
    pub default: &'static str,
}

/// The settings a notification reads, with Java's keys and defaults.
pub mod setting {
    use super::Setting;

    pub const WEBHOOK_URL: Setting = Setting {
        key: "notification_webhook_url",
        default: "",
    };
    pub const TEAMS_ENABLED: Setting = Setting {
        key: "notification_teams_enabled",
        default: "true",
    };
    pub const TEAMS_WEBHOOK_URL: Setting = Setting {
        key: "notification_teams_url",
        default: "",
    };
    pub const SLACK_WEBHOOK_URL: Setting = Setting {
        key: "notification_slack_url",
        default: "",
    };
    pub const DISCORD_WEBHOOK_URL: Setting = Setting {
        key: "notification_discord_url",
        default: "",
    };
    /// Sealed at rest (`SecretCipher`, context `setting:notification_webhook_secret`).
    pub const WEBHOOK_SIGNING_SECRET: Setting = Setting {
        key: "notification_webhook_secret",
        default: "",
    };
    pub const MAIL_RECIPIENTS: Setting = Setting {
        key: "notification_mail_to",
        default: "",
    };
    pub const MIN_SEVERITY: Setting = Setting {
        key: "notification_min_severity",
        default: "high",
    };
    pub const NOTIFY_ON_KEV: Setting = Setting {
        key: "notification_always_on_kev",
        default: "true",
    };
    pub const ALLOW_PRIVATE_URL: Setting = Setting {
        key: "notification_allow_private_url",
        default: "false",
    };

    /// Every one, for a reader that fetches them together.
    pub const ALL: [Setting; 10] = [
        WEBHOOK_URL,
        TEAMS_ENABLED,
        TEAMS_WEBHOOK_URL,
        SLACK_WEBHOOK_URL,
        DISCORD_WEBHOOK_URL,
        WEBHOOK_SIGNING_SECRET,
        MAIL_RECIPIENTS,
        MIN_SEVERITY,
        NOTIFY_ON_KEV,
        ALLOW_PRIVATE_URL,
    ];
}

/// The notification settings as Java's `SettingsService` answers them: a row's value — `""` when it was
/// cleared, which is not the default — or the catalogue's default when there is no row. URLs are
/// `String.trim`med as Java reads them; a switch is on only when its value is exactly `true`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationSettings {
    pub webhook_url: String,
    /// As stored, trimmed: a `v2:` ciphertext, or empty for "unsigned".
    pub signing_secret: String,
    pub teams_enabled: bool,
    pub teams_url: String,
    pub slack_url: String,
    pub discord_url: String,
    pub mail_recipients: String,
    pub min_severity: Severity,
    pub always_on_kev: bool,
    pub allow_private_url: bool,
    /// Not a setting: the deployment's — [`Absent`](MailRelay::Absent) as read, set by the server that knows.
    pub mail_relay: MailRelay,
}

impl NotificationSettings {
    /// Reads each setting through `stored`: `None` when its key has no row, `Some("")` for a row cleared.
    pub fn read(stored: impl Fn(&'static str) -> Option<String>) -> Self {
        let value =
            |setting: Setting| stored(setting.key).unwrap_or_else(|| setting.default.to_owned());
        let trimmed = |setting: Setting| java_trim(&value(setting)).to_owned();
        let enabled = |setting: Setting| value(setting) == "true";
        Self {
            webhook_url: trimmed(setting::WEBHOOK_URL),
            signing_secret: trimmed(setting::WEBHOOK_SIGNING_SECRET),
            teams_enabled: enabled(setting::TEAMS_ENABLED),
            teams_url: trimmed(setting::TEAMS_WEBHOOK_URL),
            slack_url: trimmed(setting::SLACK_WEBHOOK_URL),
            discord_url: trimmed(setting::DISCORD_WEBHOOK_URL),
            mail_recipients: value(setting::MAIL_RECIPIENTS),
            min_severity: min_severity(&value(setting::MIN_SEVERITY)),
            always_on_kev: enabled(setting::NOTIFY_ON_KEV),
            allow_private_url: enabled(setting::ALLOW_PRIVATE_URL),
            mail_relay: MailRelay::Absent,
        }
    }

    /// The settings with what this deployment knows of its mail relay.
    #[must_use]
    pub fn with_mail_relay(mut self, relay: MailRelay) -> Self {
        self.mail_relay = relay;
        self
    }

    /// `MailNotificationChannel.recipients`: the comma-separated addresses, each `String.trim`med, the empty
    /// ones dropped.
    #[must_use]
    pub fn mail_recipients(&self) -> Vec<String> {
        self.mail_recipients
            .split(',')
            .map(java_trim)
            .filter(|address| !address.is_empty())
            .map(str::to_owned)
            .collect()
    }

    /// Whether the channel has somewhere to send — Java's `isConfigured`. Mail needs both halves: a relay
    /// and a recipient.
    #[must_use]
    pub fn is_configured(&self, kind: ChannelKind) -> bool {
        let set = |url: &str| non_blank(Some(url)).is_some();
        match kind {
            ChannelKind::Webhook => set(&self.webhook_url),
            ChannelKind::Teams => self.teams_enabled && set(&self.teams_url),
            ChannelKind::Slack => set(&self.slack_url),
            ChannelKind::Discord => set(&self.discord_url),
            ChannelKind::Mail => {
                self.mail_relay == MailRelay::Configured && !self.mail_recipients().is_empty()
            }
        }
    }

    /// The URL a global channel posts to, read at delivery. `None` for mail.
    #[must_use]
    pub fn url_of(&self, kind: ChannelKind) -> Option<&str> {
        match kind {
            ChannelKind::Webhook => Some(&self.webhook_url),
            ChannelKind::Teams => Some(&self.teams_url),
            ChannelKind::Slack => Some(&self.slack_url),
            ChannelKind::Discord => Some(&self.discord_url),
            ChannelKind::Mail => None,
        }
    }

    #[must_use]
    pub const fn selection(&self) -> Selection {
        Selection {
            min_severity: self.min_severity,
            always_on_kev: self.always_on_kev,
        }
    }
}

/// The threshold a stored value names — Java's `NotificationService.minSeverity`: an unreadable one is the
/// default, never `unknown`, which ranks last and would let everything through.
#[must_use]
pub fn min_severity(stored: &str) -> Severity {
    match Severity::lenient(Some(stored)) {
        Severity::Unknown => DEFAULT_MIN_SEVERITY,
        threshold => threshold,
    }
}

/// Who may be told about one target's scan, read inside the scan's transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listeners {
    pub settings: NotificationSettings,
    /// The notification channels whose integration is on. A channel without a row is off (decision 0040 §5).
    pub switched_on: BTreeSet<ChannelKind>,
    /// Whether any team has a webhook of its own — notifications are on when one does.
    pub any_team_channel: bool,
    /// The teams that own the target — granted it, or its project — **and** have a webhook of their own.
    pub teams: Vec<i64>,
    /// The target's name, or `deleted target`.
    pub target_name: String,
}

/// One message to queue, and the team whose channel it is for (`None`: the global destination).
#[derive(Debug, Clone, PartialEq)]
pub struct Addressed {
    pub message: Outgoing,
    pub team_id: Option<i64>,
}

/// What a scan changed — Java's `ScanDelta`.
#[derive(Debug, Clone, PartialEq)]
pub struct ScanDelta {
    pub scan_id: i64,
    pub new_issues: Vec<NotifiableIssue>,
    pub reopened_issues: Vec<NotifiableIssue>,
    pub resolved: i32,
}

impl Listeners {
    /// The listeners with what this deployment knows of its mail relay — read in a transaction that cannot.
    #[must_use]
    pub fn with_mail_relay(mut self, relay: MailRelay) -> Self {
        self.settings.mail_relay = relay;
        self
    }

    /// The global channels configured and switched on, in a fixed order.
    #[must_use]
    pub fn channels(&self) -> Vec<ChannelKind> {
        ChannelKind::ALL
            .iter()
            .copied()
            .filter(|kind| self.settings.is_configured(*kind) && self.switched_on.contains(kind))
            .collect()
    }

    /// Whether a team's own webhook may be sent to: the webhook channel on, and a team with one.
    #[must_use]
    pub fn teams_may_listen(&self) -> bool {
        self.switched_on.contains(&ChannelKind::Webhook) && self.any_team_channel
    }

    /// The messages a scan's delta queues — Java's `ScanDeltaNotifier.enqueue`: nothing when nobody listens
    /// or nothing clears the threshold; otherwise one per listening channel, then one webhook copy per owning
    /// team with a channel of its own.
    ///
    /// # Errors
    /// The payload does not serialize — never, for these types.
    pub fn route(&self, delta: &ScanDelta) -> serde_json::Result<Vec<Addressed>> {
        let channels = self.channels();
        let teams: &[i64] = if self.teams_may_listen() {
            &self.teams
        } else {
            &[]
        };
        if channels.is_empty() && teams.is_empty() {
            return Ok(Vec::new());
        }
        let Some(payload) = Payload::of_delta(
            &self.target_name,
            delta.scan_id,
            &delta.new_issues,
            &delta.reopened_issues,
            delta.resolved,
            self.settings.selection(),
        ) else {
            return Ok(Vec::new());
        };
        let global = channels.iter().map(|kind| (*kind, None));
        let owned = teams.iter().map(|team| (ChannelKind::Webhook, Some(*team)));
        global
            .chain(owned)
            .map(|(kind, team_id)| {
                Ok(Addressed {
                    message: Outgoing::new(kind.outbox_type(), &payload)?,
                    team_id,
                })
            })
            .collect()
    }
}

/// A value written as Jackson writes it — the escapes and `Double.toString` — so the bytes posted, and
/// signed, are the bytes Java's `ObjectMapper` would have posted.
#[must_use]
pub fn jackson_json(value: &serde_json::Value) -> String {
    let mut out = String::new();
    crate::scan_artifacts::jackson::write_value(&mut out, value);
    out
}

/// The backlog's address every chat card links to: the public URL as configured, its trailing slashes
/// dropped, `/issues` added; `None` when the deployment does not know its address — an unreachable link is
/// worse than none.
fn issues_link(public_url: Option<&str>) -> Option<String> {
    public_url
        .filter(|url| non_blank(Some(url)).is_some())
        .map(|url| format!("{}/issues", url.trim_end_matches('/')))
}
