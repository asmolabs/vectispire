//! The wire side of the domain's `integrations`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::integrations`.

use serde::Deserialize;
use serde::Serialize;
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
