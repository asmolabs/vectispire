//! The wire side of the domain's `settings`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::settings`.

pub mod catalogue;

pub use crate::settings::catalogue::Section;
pub use crate::settings::catalogue::Setting;
pub use crate::settings::catalogue::SettingType;
use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::text::java_trim;
use vectispire_kernel::wire_enum;

use crate::role::Role;

/// What the server reads before a save or a catalogue: the rows as stored, the accounts able to
/// approve, and which integrations are switched on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// Every row of `t_setting`, a `NULL` value read as `""` (Java's `stored()`).
    pub stored: BTreeMap<String, String>,
    /// Active accounts whose role approves a triage (`TriageApprovers.APPROVER_ROLES`).
    pub approvers: u64,
    /// Active accounts that approve whatever `four_eyes_champion_approves` says: the administrators and
    /// the CISOs — the approvers that are not security champions.
    pub senior_approvers: u64,
    /// Active accounts whose role writes governance (`TriageApprovers.PUBLISHER_ROLES`).
    pub publishers: u64,
    /// The `t_integration` keys switched on; a key without a row is off (decision 0040 §5).
    pub enabled_integrations: BTreeSet<String>,
}

impl Snapshot {
    /// `SettingsService.get`: the stored value, even empty — a cleared field stays cleared — or the
    /// catalogue's default when there is no row.
    #[must_use]
    pub fn value(&self, setting: Setting) -> &str {
        self.stored
            .get(setting.key())
            .map_or(setting.default_value(), String::as_str)
    }

    #[must_use]
    pub fn is_stored(&self, setting: Setting) -> bool {
        self.stored.contains_key(setting.key())
    }

    #[must_use]
    pub fn integration_on(&self, key: &str) -> bool {
        self.enabled_integrations.contains(key)
    }
}

/// One catalogue entry as its reader may see it — a screen's type: the words are the interface's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SettingView {
    pub key: Setting,
    #[serde(rename = "type")]
    pub setting_type: SettingType,
    pub section: Section,
    #[serde(rename = "default")]
    pub default_value: String,
    /// The effective value, default included; `None` when it may not leave — a credential for
    /// anybody, a secret for a non-administrator.
    pub value: Option<String>,
    /// Whether the key has a row of its own: "never set" and "set to the default" read differently.
    pub configured: bool,
    pub governor_only: bool,
    pub administrator_only: bool,
}

wire_enum! {
    /// The four credentials written by routes of their own, sealed under their setting's context.
    pub enum Credential {
        TicketToken => "ticket_token",
        WebhookSigningSecret => "notification_webhook_secret",
        OpenaiKey => "ai_review_openai_key",
        TicketWebhookSecret => "ticket_webhook_secret",
    }
}

impl Credential {
    #[must_use]
    pub const fn setting(self) -> Setting {
        match self {
            Self::TicketToken => Setting::TicketToken,
            Self::WebhookSigningSecret => Setting::NotificationWebhookSecret,
            Self::OpenaiKey => Setting::AiReviewOpenaiKey,
            Self::TicketWebhookSecret => Setting::TicketWebhookSecret,
        }
    }

    /// What the oversize refusal names.
    pub const fn what(self) -> &'static str {
        match self {
            Self::TicketToken => "The tracker token",
            Self::WebhookSigningSecret => "The webhook signing secret",
            Self::OpenaiKey => "The API key",
            Self::TicketWebhookSecret => "The inbound webhook secret",
        }
    }

    /// The audit entry's description, which never carries the value.
    #[must_use]
    pub const fn audit_description(self, cleared: bool) -> &'static str {
        match (self, cleared) {
            (Self::TicketToken, true) => "Tracker token cleared.",
            (Self::TicketToken, false) => "Tracker token stored.",
            (Self::WebhookSigningSecret, true) => {
                "Webhook signing secret cleared — messages are sent unsigned."
            }
            (Self::WebhookSigningSecret, false) => {
                "Webhook signing secret stored — messages are signed."
            }
            (Self::OpenaiKey, true) => "AI provider API key cleared.",
            (Self::OpenaiKey, false) => "AI provider API key stored.",
            (Self::TicketWebhookSecret, true) => {
                "Inbound webhook secret cleared — the webhook route accepts anonymous callers again."
            }
            (Self::TicketWebhookSecret, false) => {
                "Inbound webhook secret stored — the webhook route authenticates its caller."
            }
        }
    }
}

/// Whether a credential is configured — never the credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CredentialState {
    pub configured: bool,
}

/// `PUT /api/v1/settings`'s answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Updated {
    pub updated: usize,
}

wire_enum! {
    /// `TrackerState`: the chosen tracker, switched on or off by the governor.
    pub enum TrackerState {
        Active => "active",
        Suspended => "suspended",
    }
}

/// `GET`/`PUT /api/v1/settings/ticket-token` — the token's state, never the token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct TicketTokenState {
    pub configured: bool,
    pub expires_at: Option<Instant>,
    pub expiry_source: ExpirySource,
    pub refused_status: Option<i32>,
    pub refused_since: Option<Instant>,
    pub checked_at: Option<Instant>,
    pub state: Option<TrackerState>,
    pub integration: Option<String>,
}

/// `GET /api/v1/settings/ticket-ca`: whether a CA is pinned, its first certificate's subject and the
/// bundle's earliest expiry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct TicketCaState {
    pub pinned: bool,
    pub subject: Option<String>,
    pub not_after: Option<Instant>,
}

/// `AiReview.DEFAULT_OLLAMA_URL`.
pub const DEFAULT_OLLAMA_URL: &str = "http://localhost:11434";

/// `AiReview.DEFAULT_OPENAI_URL`.
pub const DEFAULT_OPENAI_URL: &str = "https://api.openai.com/v1";

wire_enum! {
    /// `AiProvider`: where the model review sends what it sends.
    pub enum AiProvider {
        Ollama => "ollama",
        Openai => "openai",
    }
}

impl AiProvider {
    /// `AiProvider.of`: trimmed, lower-cased, anything else Ollama.
    #[must_use]
    pub fn of(value: &str) -> Self {
        Self::from_wire(&java_trim(value).to_lowercase()).unwrap_or(Self::Ollama)
    }

    /// `ai.<provider>`: its row in `t_integration`.
    #[must_use]
    pub fn integration_key(self) -> String {
        format!("ai.{}", self.wire_name())
    }

    /// What the guard's sentence begins with: `Ollama URL`, `OpenAI URL`.
    #[must_use]
    pub const fn url_label(self) -> &'static str {
        match self {
            Self::Ollama => "Ollama URL",
            Self::Openai => "OpenAI URL",
        }
    }
}

wire_enum! {
    /// Where the known expiry comes from.
    pub enum ExpirySource {
        Reported => "reported",
        Declared => "declared",
        Unknown => "unknown",
    }
}

/// `GET /api/v1/settings`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Catalogue {
    pub settings: Vec<SettingView>,
}

impl Catalogue {
    /// `SettingsAdministrationService.catalog`: every setting, in the catalogue's order. **A
    /// credential's value leaves for nobody**, an administrator included — a ciphertext in a browser
    /// tab is of no use to a form that cannot re-submit it — and a secret's only for an administrator.
    #[must_use]
    pub fn for_reader(snapshot: &Snapshot, reader: Role) -> Self {
        let administrative = reader.is_administrative();
        Self {
            settings: Setting::ALL
                .iter()
                .map(|&setting| SettingView {
                    key: setting,
                    setting_type: setting.setting_type(),
                    section: setting.section(),
                    default_value: setting.default_value().to_owned(),
                    value: (!setting.is_encrypted() && (administrative || !setting.is_secret()))
                        .then(|| snapshot.value(setting).to_owned()),
                    configured: snapshot.is_stored(setting),
                    governor_only: setting.governor_only(),
                    administrator_only: setting.administrator_only(),
                })
                .collect(),
        }
    }
}
