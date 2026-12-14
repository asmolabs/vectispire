//! The wire side of the domain's `notification_channel`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::notification_channel`.

use vectispire_kernel::wire_enum;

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
