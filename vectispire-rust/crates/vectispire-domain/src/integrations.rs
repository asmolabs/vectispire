//! The integrations' registry (decision 0040): which outside systems this installation may talk to — the
//! forge kinds, the SIEM transports, the AI providers, the notification channels and the trackers — and the
//! refusals that go with it. Java's `Integration`, `Integrations`, `IntegrationAdministrationService`,
//! `IntegrationDisabledException` and `IntegrationInUseException`.
//!
//! **The key is a contract**: `<family>.<name>`, the stored row's identity (`t_integration.integration_key`),
//! the route's path and what an audit entry and a refusal name. Renaming one would silently turn an
//! integration a governor enabled into a new one that reads disabled. **A key without a row is disabled**:
//! V94 seeded every integration of its day, enabled; one added later reads off until a governor enables it,
//! so an upgrade never widens what an installation reaches.

use crate::settings::{Setting, Snapshot};
use crate::siem::SiemProtocol;
use serde::{Deserialize, Serialize};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::wire_enum;

wire_enum! {
    /// What kind of system an integration is: its key's first segment.
    pub enum Family {
        Forge => "forge",
        Siem => "siem",
        Ai => "ai",
        Notification => "notification",
        Tracker => "tracker",
    }
}

wire_enum! {
    /// Every integration this version knows, in Java's `Integration.all()` order — by family, then by each
    /// adapter enum's order. The spelling is the key.
    pub enum Integration {
        ForgeGithub => "forge.github",
        ForgeGitlab => "forge.gitlab",
        SiemWebhook => "siem.webhook",
        SiemSyslogUdp => "siem.syslog_udp",
        SiemSyslogTcp => "siem.syslog_tcp",
        SiemSyslogTls => "siem.syslog_tls",
        AiOllama => "ai.ollama",
        AiOpenai => "ai.openai",
        NotificationWebhook => "notification.webhook",
        NotificationTeams => "notification.teams",
        NotificationSlack => "notification.slack",
        NotificationDiscord => "notification.discord",
        NotificationMail => "notification.mail",
        TrackerGitlab => "tracker.gitlab",
        TrackerGithub => "tracker.github",
        TrackerJira => "tracker.jira",
        TrackerServicenow => "tracker.servicenow",
    }
}

impl Integration {
    /// `<family>.<name>`.
    #[must_use]
    pub const fn key(self) -> &'static str {
        self.wire_name()
    }

    /// The key's first segment.
    #[must_use]
    pub const fn family(self) -> Family {
        match self {
            Self::ForgeGithub | Self::ForgeGitlab => Family::Forge,
            Self::SiemWebhook | Self::SiemSyslogUdp | Self::SiemSyslogTcp | Self::SiemSyslogTls => {
                Family::Siem
            }
            Self::AiOllama | Self::AiOpenai => Family::Ai,
            Self::NotificationWebhook
            | Self::NotificationTeams
            | Self::NotificationSlack
            | Self::NotificationDiscord
            | Self::NotificationMail => Family::Notification,
            Self::TrackerGitlab
            | Self::TrackerGithub
            | Self::TrackerJira
            | Self::TrackerServicenow => Family::Tracker,
        }
    }

    /// The adapter within its family — the key's second segment.
    #[must_use]
    pub fn name(self) -> &'static str {
        self.key()
            .split_once('.')
            .map_or(self.key(), |(_, name)| name)
    }

    /// The integration a key names, exactly — no trimming, no case folding: a key is an identifier.
    #[must_use]
    pub fn by_key(key: &str) -> Option<Self> {
        Self::from_wire(key)
    }

    /// The SIEM transport's integration.
    #[must_use]
    pub const fn of_siem(protocol: SiemProtocol) -> Self {
        match protocol {
            SiemProtocol::Webhook => Self::SiemWebhook,
            SiemProtocol::SyslogUdp => Self::SiemSyslogUdp,
            SiemProtocol::SyslogTcp => Self::SiemSyslogTcp,
            SiemProtocol::SyslogTls => Self::SiemSyslogTls,
        }
    }
}

/// One integration as the registry answers it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct IntegrationView {
    pub key: String,
    pub family: Family,
    pub name: String,
    pub enabled: bool,
    /// When a governor last switched it; `null` while nobody has.
    pub updated_at: Option<Instant>,
    /// Who did; `null` while nobody has, and for a reader who does not read governance.
    pub updated_by: Option<String>,
}

/// A row of `t_integration`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrationRow {
    pub key: String,
    pub enabled: bool,
    pub updated_at: Option<Instant>,
    pub updated_by: Option<String>,
}

impl IntegrationView {
    /// The integration with its row, or disabled with none.
    #[must_use]
    pub fn of(integration: Integration, row: Option<&IntegrationRow>) -> Self {
        Self {
            key: integration.key().to_owned(),
            family: integration.family(),
            name: integration.name().to_owned(),
            enabled: row.is_some_and(|r| r.enabled),
            updated_at: row.and_then(|r| r.updated_at),
            updated_by: row.and_then(|r| r.updated_by.clone()),
        }
    }

    /// Every integration this version knows, in order, with what the rows say; a row whose key no
    /// integration has any more is ignored.
    #[must_use]
    pub fn registry(rows: &[IntegrationRow], reads_governance: bool) -> Vec<Self> {
        Integration::ALL
            .iter()
            .map(|&integration| {
                let view = Self::of(
                    integration,
                    rows.iter().find(|row| row.key == integration.key()),
                );
                if reads_governance {
                    view
                } else {
                    // An ordinary account learns what is on, not which administrator decided.
                    Self {
                        updated_by: None,
                        ..view
                    }
                }
            })
            .collect()
    }
}

/// `PUT /api/v1/integrations/{key}/enabled`'s body: `enabled` is required, never read as off.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct IntegrationEnabled {
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// The state a switch asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("Say whether the integration is enabled.")]
pub struct NoState;

impl IntegrationEnabled {
    /// The state wanted.
    ///
    /// # Errors
    /// [`NoState`] without one.
    pub const fn wanted(self) -> Result<bool, NoState> {
        match self.enabled {
            Some(enabled) => Ok(enabled),
            None => Err(NoState),
        }
    }
}

/// A gesture refused because the integration it needs is off: 409 `integration-disabled`, the key in the
/// member `integration` — a conflict, not a 403: the caller may well be allowed, and the same request
/// succeeds once a governor enables it. The sentence names the route that does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "The integration \"{}\" is disabled on this installation; a platform governor enables it with PUT /api/v1/integrations/{}/enabled.",
    .0.key(),
    .0.key()
)]
pub struct IntegrationDisabled(pub Integration);

/// A governor's switch refused because what the integration carries would be lost with it: 409
/// `integration-in-use`, the key in the member `integration`. Its own cause: the gesture that resolves it
/// is another one — whoever owns the configuration points it elsewhere first.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("The integration \"{}\" is in use and cannot be disabled: {use_}", integration.key())]
pub struct IntegrationInUse {
    pub integration: Integration,
    /// What uses it and what to change first, as the sentence the refusal ends with.
    pub use_: String,
}

/// What the switch asks the configurations that may use an integration, read in its transaction once the
/// integration's row is locked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Uses<'a> {
    /// The SIEM export's transport, when the export is on.
    pub siem_transport: Option<SiemProtocol>,
    /// The settings as they apply.
    pub settings: &'a Snapshot,
    /// How many teams have a webhook of their own.
    pub teams_with_webhook: i64,
}

impl Uses<'_> {
    /// Why switching `integration` off is refused — `SiemTransportInUse` and `NotificationChannelInUse`; `None`
    /// when nothing uses it. Only switching off asks: enabling widens nothing a configuration holds.
    #[must_use]
    pub fn refusal(&self, integration: Integration) -> Option<IntegrationInUse> {
        let use_ = match integration.family() {
            Family::Siem => self
                .siem_transport
                .filter(|&protocol| Integration::of_siem(protocol) == integration)
                .map(|_| {
                    "it is the transport the SIEM export sends over. Change the SIEM configuration first — \
                     another transport, or the export switched off: the security events queued in the outbox \
                     would otherwise have nowhere to go, and be lost in silence."
                        .to_owned()
                }),
            Family::Notification => {
                let uses = self.notification_uses(integration);
                (!uses.is_empty()).then(|| {
                    format!(
                        "it is a channel the alerts are sent to — {}. Empty it first, in the notification settings \
                         or on the team: the alerts queued for it would otherwise have nowhere to go, and be lost \
                         in silence.",
                        uses.join(", ")
                    )
                })
            }
            Family::Forge | Family::Ai | Family::Tracker => None,
        }?;
        Some(IntegrationInUse { integration, use_ })
    }

    /// `NotificationDestinations.uses`: each configuration that sends on the channel, in words.
    fn notification_uses(&self, integration: Integration) -> Vec<String> {
        let set = |setting: Setting| !self.settings.value(setting).trim().is_empty();
        let on = |setting: Setting| self.settings.value(setting) == "true";
        let mut uses = Vec::new();
        match integration {
            Integration::NotificationWebhook => {
                if set(Setting::NotificationWebhookUrl) {
                    uses.push("the global webhook URL is set".to_owned());
                }
                match self.teams_with_webhook {
                    n if n <= 0 => {}
                    1 => uses.push("a team has a webhook of its own".to_owned()),
                    n => uses.push(format!("{n} teams have a webhook of their own")),
                }
            }
            Integration::NotificationTeams => {
                if on(Setting::NotificationTeamsEnabled) && set(Setting::NotificationTeamsUrl) {
                    uses.push("the Microsoft Teams URL is set".to_owned());
                }
            }
            Integration::NotificationSlack => {
                if set(Setting::NotificationSlackUrl) {
                    uses.push("the Slack URL is set".to_owned());
                }
            }
            Integration::NotificationDiscord => {
                if set(Setting::NotificationDiscordUrl) {
                    uses.push("the Discord URL is set".to_owned());
                }
            }
            Integration::NotificationMail => {
                if set(Setting::NotificationMailTo) {
                    uses.push("e-mail recipients are set".to_owned());
                }
                if on(Setting::ChecklistRemindersEnabled) {
                    uses.push("the weekly checklist reminders are on".to_owned());
                }
            }
            _ => {}
        }
        uses
    }
}

/// The audit entry's sentence for a switch that changed something.
#[must_use]
pub fn switched_sentence(integration: Integration, enabled: bool) -> String {
    format!(
        "Integration \"{}\" {}",
        integration.key(),
        if enabled {
            "enabled: the installation may talk to it again."
        } else {
            "disabled: the installation no longer talks to it; what uses it is kept."
        }
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notification_channel::ChannelKind;

    #[test]
    fn the_registry_names_each_adapters_own_key() {
        for protocol in SiemProtocol::ALL {
            assert_eq!(
                Integration::of_siem(*protocol).key(),
                protocol.integration_key()
            );
        }
        for channel in ChannelKind::ALL {
            assert!(Integration::by_key(channel.integration_key()).is_some());
        }
        assert_eq!(Integration::ALL.len(), 17);
        assert_eq!(Integration::TrackerServicenow.name(), "servicenow");
        assert_eq!(Integration::SiemSyslogTls.family(), Family::Siem);
        assert_eq!(Integration::by_key("Forge.github"), None);
    }

    #[test]
    fn a_channel_with_a_destination_is_in_use_and_said_so() {
        let mut snapshot = Snapshot::default();
        snapshot
            .stored
            .insert("notification_slack_url".into(), "https://hooks".into());
        let uses = Uses {
            siem_transport: Some(SiemProtocol::SyslogTcp),
            settings: &snapshot,
            teams_with_webhook: 2,
        };
        assert!(uses.refusal(Integration::NotificationSlack).is_some());
        assert_eq!(
            uses.refusal(Integration::NotificationWebhook)
                .map(|r| r.use_),
            Some("it is a channel the alerts are sent to — 2 teams have a webhook of their own. Empty it first, in the notification settings or on the team: the alerts queued for it would otherwise have nowhere to go, and be lost in silence.".to_owned())
        );
        assert!(uses.refusal(Integration::NotificationDiscord).is_none());
        assert!(uses.refusal(Integration::SiemSyslogTcp).is_some());
        assert!(uses.refusal(Integration::SiemSyslogUdp).is_none());
        assert!(uses.refusal(Integration::ForgeGitlab).is_none());
    }
}
