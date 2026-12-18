//! The settings an operator may change, and the rules of a save — Java's `Setting`, `SettingType`,
//! `SettingsAdministrationService.update` and its four credential routes.
//!
//! **The catalogue decides everything.** A key that is not in it is refused on write, so `t_setting`
//! cannot fill with keys no service reads — the state that makes an operator believe they configured
//! something. A row whose key the catalogue no longer names is not an error: a retired setting.
//!
//! **What is stored is a contract** (until the schema step, Java reads the same rows): the keys, the
//! values trimmed as `String.trim` trims them, the credentials sealed under their setting's context,
//! the acknowledgement's instant as `Instant.toString()` writes it. The catalogue's *view* is the
//! screen's own: the words — labels, help, section titles — are the interface's, in both languages
//! (`vectispire-ui`'s setting words), and the server answers keys, types and values.
//!
//! Pure: the stored values, the approvers' counts and the integrations' switches are a [`Snapshot`]
//! the server reads first; what the save then needs — a destination to resolve, channels to hold, rows
//! to write — is a [`Plan`].

mod catalogue;
pub use catalogue::{SettingExt, SettingTypeExt};

/// What [`TicketTokenState`] is built from or answers with this crate's own types: its methods that read the
/// domain, kept here when the view moved to `vectispire_contracts`.
pub trait TicketTokenStateExt: Sized {
    /// The state from what is stored: the reported expiry first, else the declared one; the refusal as
    /// `<status> <instant>`; the tracker's standing when one is chosen.
    #[must_use]
    fn read(configured: bool, rows: &TokenRows, snapshot: &Snapshot) -> Self;
}

impl TicketTokenStateExt for TicketTokenState {
    fn read(configured: bool, rows: &TokenRows, snapshot: &Snapshot) -> Self {
        let instant = |value: &str| {
            let value = java_trim(value);
            (!value.is_empty())
                .then(|| Instant::parse(value).ok())
                .flatten()
        };
        let reported = instant(&rows.reported_expiry);
        let declared = token_expiry(snapshot.value(Setting::TicketTokenExpiresOn));
        let expiry_source = match (reported, declared) {
            (Some(_), _) => ExpirySource::Reported,
            (None, Some(_)) => ExpirySource::Declared,
            (None, None) => ExpirySource::Unknown,
        };
        let refusal = java_trim(&rows.refused)
            .split_once(' ')
            .and_then(|(status, since)| Some((status.parse::<i32>().ok()?, instant(since)?)));
        let standing = TicketProvider::lenient(snapshot.value(Setting::TicketProvider))
            .and_then(TicketProvider::integration_key)
            .map(|key| {
                let state = if snapshot.integration_on(&key) {
                    TrackerState::Active
                } else {
                    TrackerState::Suspended
                };
                (state, key)
            });
        Self {
            configured,
            expires_at: reported.or(declared),
            expiry_source,
            refused_status: refusal.map(|(status, _)| status),
            refused_since: refusal.map(|(_, since)| since),
            checked_at: instant(&rows.checked_at),
            state: standing.as_ref().map(|(state, _)| *state),
            integration: standing.map(|(_, key)| key),
        }
    }
}

#[cfg(test)]
mod tests;

pub use catalogue::{Section, Sensitivity, Setting, SettingType};

use crate::notification_channel::ChannelKind;
use crate::role::Role;
use crate::ticket_provider::TicketProvider;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::secret::Secret;
use vectispire_kernel::text::java_trim;

/// `MAX_INDEPENDENCE_DAYS`: ten years, longer than any account's independence is worth waiting for.
pub const MAX_INDEPENDENCE_DAYS: i64 = 3650;

/// `BoundedText.TEXT_MAX`: the ceiling every stored `text` shares.
pub const TEXT_MAX: usize = 16_000;

/// `SettingsAdministrationService.MAX_SECRET_LENGTH`: a credential longer than this is a paste of the
/// wrong thing, said at the form rather than as a 500.
pub const MAX_SECRET_LENGTH: usize = 8_192;

/// Java's switch for Semgrep, retired: the key a save names to turn code analysis off, which Rust refuses.
pub const RETIRED_SAST_KEY: &str = "sast_enabled";

/// The refusal of [`RETIRED_SAST_KEY`].
pub const SAST_ALWAYS_ON: &str = "Semgrep runs on every scan; it cannot be switched off.";

pub use vectispire_contracts::settings::AiProvider;
pub use vectispire_contracts::settings::ExpirySource;
pub use vectispire_contracts::settings::{DEFAULT_OLLAMA_URL, DEFAULT_OPENAI_URL};

pub use vectispire_contracts::settings::{Credential, TrackerState};
pub use vectispire_contracts::settings::{
    CredentialState, SettingView, Snapshot, TicketCaState, TicketTokenState, Updated,
};

pub use vectispire_contracts::settings::Catalogue;

/// Why a save was refused. Nothing is written for any of them.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SaveRefusal {
    /// 400.
    #[error("{0}")]
    Invalid(String),
    /// 403: the setting is someone else's to change.
    #[error("{0}")]
    Forbidden(String),
    /// 409 `integration-disabled`: the save would start using an integration that is off.
    #[error(
        "The integration \"{0}\" is disabled on this installation; a platform governor enables it with PUT /api/v1/integrations/{0}/enabled."
    )]
    IntegrationDisabled(String),
}

/// What a save turns the public-endpoint acknowledgement into.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Acknowledgement {
    /// Stamped by the server: whoever turned the switch on, and when.
    Recorded,
    /// Erased: the switch went back off.
    Cleared,
}

/// A save, decided: what to check outside, what to hold, what to write and what to say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The changes, in the order the request named them.
    pub changes: Vec<(Setting, String)>,
    /// The notification channels this save starts sending to, in the enum's order: held in the write's
    /// transaction (`Integrations.holdEnabled`) and refused when off.
    pub channels: Vec<ChannelKind>,
    /// The model endpoint to hold to an internal address, with its provider — `None` when a public one
    /// is acknowledged, or when this save withdraws the acknowledgement.
    pub internal_destination: Option<(AiProvider, String)>,
    pub acknowledgement: Option<Acknowledgement>,
}

/// The values a save writes for the acknowledgement: who and when, or nothing.
#[must_use]
pub fn acknowledgement_rows(
    acknowledgement: &Acknowledgement,
    username: &str,
    at: Instant,
) -> [(Setting, String); 2] {
    match acknowledgement {
        Acknowledgement::Recorded => [
            (
                Setting::AiReviewRiskAcknowledgedBy,
                java_trim(username).to_owned(),
            ),
            (Setting::AiReviewRiskAcknowledgedAt, at.java_string()),
        ],
        Acknowledgement::Cleared => [
            (Setting::AiReviewRiskAcknowledgedBy, String::new()),
            (Setting::AiReviewRiskAcknowledgedAt, String::new()),
        ],
    }
}

/// `isTruthy`: what switching four-eyes on is recognised by.
fn truthy(value: &str) -> bool {
    value.eq_ignore_ascii_case("true") || value == "1"
}

/// The settings a notification channel reads (`NotificationDestinations.SETTINGS`).
const fn channel_settings(kind: ChannelKind) -> &'static [Setting] {
    match kind {
        ChannelKind::Webhook => &[Setting::NotificationWebhookUrl],
        ChannelKind::Teams => &[
            Setting::NotificationTeamsEnabled,
            Setting::NotificationTeamsUrl,
        ],
        ChannelKind::Slack => &[Setting::NotificationSlackUrl],
        ChannelKind::Discord => &[Setting::NotificationDiscordUrl],
        ChannelKind::Mail => &[
            Setting::NotificationMailTo,
            Setting::ChecklistRemindersEnabled,
        ],
    }
}

/// The refusal of a change only an administrator may make, in the setting's own words.
fn administrator_refusal(setting: Setting) -> String {
    let label = setting.label();
    if let Some(credential) = setting.directs_credential() {
        return format!(
            "{label} decides where {} is sent, and only an administrator — who alone may set that credential — may change it.",
            credential.label().to_lowercase()
        );
    }
    match setting {
        Setting::TicketTokenExpiresOn => format!(
            "{label} describes the tracker token, which only an administrator sets, and only an administrator may change it."
        ),
        Setting::AiReviewOllamaUrl => format!(
            "{label} decides which host receives the findings sent for review, and only an administrator may change it."
        ),
        _ => format!(
            "{label} decides how far a channel configured by a security lead may reach, and only an administrator may change it."
        ),
    }
}

/// `Tickets.githubRepositoryPath`: `owner/repository`, letters, digits and hyphens for the owner;
/// letters, digits, dots, underscores and hyphens for the repository, never `.` nor `..`.
#[must_use]
pub fn is_github_repository(project: &str) -> bool {
    let Some((owner, repository)) = java_trim(project).split_once('/') else {
        return false;
    };
    let owner_ok = !owner.is_empty()
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-');
    let repository_ok = !repository.is_empty()
        && repository
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && repository != "."
        && repository != "..";
    owner_ok && repository_ok
}

/// Decides a save — `SettingsAdministrationService.update` up to its writes. Every change is
/// validated before any is written: a partial write would leave the configuration half-way between
/// two intended states.
///
/// `body`: the request's members in their order, a `null` read as `""`.
///
/// # Errors
/// The first refusal, in Java's order: per member — unknown key, the server's acknowledgement, the
/// governor's rules, the administrator's settings, four-eyes with nobody to honour it, a credential,
/// the value's own rule, a pinned CA, a tracker switched off, the token's date — then the AI
/// provider switched off and the GitHub repository's shape.
pub fn plan(
    body: &[(String, Option<String>)],
    writer: Role,
    snapshot: &Snapshot,
    now: vectispire_kernel::instant::Instant,
) -> Result<Plan, SaveRefusal> {
    if body.is_empty() {
        return Err(SaveRefusal::Invalid("No setting supplied.".to_owned()));
    }
    let mut changes: Vec<(Setting, String)> = Vec::with_capacity(body.len());
    for (key, raw) in body {
        // Not "unknown setting": an operator who remembers Java's switch, or a script written against it, is
        // told the analysis is always on, rather than left to think the key was misspelt. Off, a repository's
        // code was never read — the backlog said nothing of it and a checklist line on code analysis passed
        // on no evidence — and off was Java's default.
        if key == RETIRED_SAST_KEY {
            return Err(SaveRefusal::Invalid(SAST_ALWAYS_ON.to_owned()));
        }
        let setting = Setting::from_wire(key)
            .ok_or_else(|| SaveRefusal::Invalid(format!("Unknown setting: \"{key}\".")))?;
        let value = java_trim(raw.as_deref().unwrap_or_default()).to_owned();
        let label = setting.label();
        // The acceptance record is written by this server or not at all.
        if matches!(
            setting,
            Setting::AiReviewRiskAcknowledgedBy | Setting::AiReviewRiskAcknowledgedAt
        ) {
            return Err(SaveRefusal::Invalid(format!(
                "{label} is recorded by the server when the public endpoint is turned on, and cannot be set here."
            )));
        }
        // The one role that can lift a rule is the one that cannot act under it.
        if setting.governor_only() && !writer.governs_platform() {
            return Err(SaveRefusal::Forbidden(format!(
                "{label} decides a rule rather than a setting: only a platform governor may change it, because it is the one role that cannot act under it."
            )));
        }
        // Only on a change — but never for a secret one: "unchanged is accepted" would answer whether a
        // guess of a withheld value was right.
        if setting.administrator_only()
            && (setting.is_secret() || value != snapshot.value(setting))
            && !writer.is_administrative()
        {
            return Err(SaveRefusal::Forbidden(administrator_refusal(setting)));
        }
        if setting == Setting::TriageFourEyesRequired && truthy(&value) {
            if snapshot.approvers == 0 {
                return Err(SaveRefusal::Invalid(
                    "No active account can approve a triage: switching four-eyes on would put every decision in a queue nobody can empty. Create an administrator, a CISO or a security lead first."
                        .to_owned(),
                ));
            }
            if snapshot.publishers < 2 {
                return Err(SaveRefusal::Invalid(
                    "Fewer than two active accounts can publish a checklist template: under four-eyes its author may not publish it, so no draft could ever be published. Create a second platform governor, administrator or CISO first."
                        .to_owned(),
                ));
            }
            if snapshot.approvers < 2 {
                return Err(SaveRefusal::Invalid(
                    "Fewer than two active accounts can sign off a project checklist: under four-eyes none of its authors may sign it off, so a checklist its only approver filled in could never be signed off. Create a second administrator, CISO or security champion first."
                        .to_owned(),
                ));
            }
        }
        // Either narrower scope hands every request a champion raises — and, endorsing, every developer's
        // exception — to a CISO or an administrator: with neither, those requests wait for nobody. One is
        // enough — whoever it is asks a champion or a developer to raise what they would otherwise ask for.
        if setting == Setting::FourEyesChampionApproves
            && vectispire_contracts::triage::ChampionScope::from_setting(Some(value.as_str()))
                != vectispire_contracts::triage::ChampionScope::AnyRequest
            && snapshot.senior_approvers == 0
        {
            return Err(SaveRefusal::Invalid(
                "No active account is an administrator or a CISO: keeping the security champions to developers' requests would leave every other request — a champion's own first — in a queue nobody can empty. Create an administrator or a CISO first."
                    .to_owned(),
            ));
        }
        // A credential has one door, and this is not it: it would be stored in the clear.
        if setting.is_encrypted() {
            return Err(SaveRefusal::Invalid(format!(
                "{label} is a credential and is written by its own route, which encrypts it. Setting it here would store it in the clear."
            )));
        }
        setting
            .validate(&value)
            .map_err(|problem| SaveRefusal::Invalid(format!("{label} — {problem}")))?;
        // A pinned CA is read as a forge connection's is (`TicketService.caToPin`): CA certificates only,
        // current now, the whole paste read — refused here in its own words rather than at the next sweep,
        // which would only log it. Only on a change: a stored CA that has since expired, sent back unchanged by
        // a screen saving the section, is the calls' to refuse, not this save's.
        if setting == Setting::TicketCaPem
            && !value.is_empty()
            && value != java_trim(snapshot.value(setting))
        {
            crate::pinned_ca::PinnedCa::parse_pasted(
                &value,
                now,
                crate::pinned_ca::Subject::TRACKER,
            )
            .map_err(|refused| SaveRefusal::Invalid(refused.0))?;
        }
        // A tracker whose integration is off is not chosen — only on a change of tracker.
        if setting == Setting::TicketProvider {
            let chosen = TicketProvider::lenient(&value).unwrap_or(TicketProvider::None);
            let current =
                TicketProvider::lenient(snapshot.value(setting)).unwrap_or(TicketProvider::None);
            if let Some(key) = chosen.integration_key()
                && chosen != current
                && !snapshot.integration_on(&key)
            {
                return Err(SaveRefusal::IntegrationDisabled(key));
            }
        }
        if setting == Setting::TicketTokenExpiresOn
            && !value.is_empty()
            && token_expiry(&value).is_none()
        {
            return Err(SaveRefusal::Invalid(format!(
                "{label} — a date, written as 2027-01-31."
            )));
        }
        changes.push((setting, value));
    }

    // Checked against the state this save will produce, not the one stored: half of it may be here.
    let pending: BTreeMap<Setting, &str> = changes
        .iter()
        .map(|(setting, value)| (*setting, value.as_str()))
        .collect();
    let after = |setting: Setting| {
        pending
            .get(&setting)
            .copied()
            .unwrap_or_else(|| snapshot.value(setting))
    };
    let previous_acknowledgement = snapshot.value(Setting::AiReviewAllowRemoteUrl);
    let remote_after = after(Setting::AiReviewAllowRemoteUrl) == "true";
    let provider_after = AiProvider::of(after(Setting::AiReviewProvider));
    let provider_moves = pending.contains_key(&Setting::AiReviewProvider)
        && provider_after != AiProvider::of(snapshot.value(Setting::AiReviewProvider));
    let review_turns_on = pending.get(&Setting::AiReviewEnabled) == Some(&"true")
        && snapshot.value(Setting::AiReviewEnabled) != "true";
    if (provider_moves || review_turns_on)
        && !snapshot.integration_on(&provider_after.integration_key())
    {
        return Err(SaveRefusal::IntegrationDisabled(
            provider_after.integration_key(),
        ));
    }

    // `NotificationDestinations.configuredBy`: a value that would send, never compared with a secret.
    let channels = ChannelKind::ALL
        .iter()
        .copied()
        .filter(|&kind| {
            channel_settings(kind).iter().any(|&setting| {
                pending.get(&setting).is_some_and(|value| {
                    !java_trim(value).is_empty()
                        && *value != "false"
                        && (setting.is_secret() || *value != java_trim(snapshot.value(setting)))
                })
            })
        })
        .collect();

    let configured_url = |setting: Setting, default: &str| {
        let stored = java_trim(snapshot.value(setting));
        if stored.is_empty() {
            default.to_owned()
        } else {
            stored.to_owned()
        }
    };
    let mut url_after = match provider_after {
        AiProvider::Openai => pending.get(&Setting::AiReviewOpenaiUrl).map_or_else(
            || configured_url(Setting::AiReviewOpenaiUrl, DEFAULT_OPENAI_URL),
            |v| (*v).to_owned(),
        ),
        AiProvider::Ollama => pending.get(&Setting::AiReviewOllamaUrl).map_or_else(
            || configured_url(Setting::AiReviewOllamaUrl, DEFAULT_OLLAMA_URL),
            |v| (*v).to_owned(),
        ),
    };
    if java_trim(&url_after).is_empty() {
        url_after = match provider_after {
            AiProvider::Openai => DEFAULT_OPENAI_URL,
            AiProvider::Ollama => DEFAULT_OLLAMA_URL,
        }
        .to_owned();
    }

    // A GitHub repository goes into the path of every call made with the tracker token.
    let provider_now = snapshot.value(Setting::TicketProvider);
    let project_now = snapshot.value(Setting::TicketProject);
    let provider_after_save = after(Setting::TicketProvider);
    let project_after_save = after(Setting::TicketProject);
    if TicketProvider::lenient(provider_after_save) == Some(TicketProvider::Github)
        && !java_trim(project_after_save).is_empty()
        && (provider_after_save != provider_now || project_after_save != project_now)
        && !is_github_repository(project_after_save)
    {
        return Err(SaveRefusal::Invalid(format!(
            "{} — a GitHub repository is \"owner/repository\": letters, digits and hyphens for the owner, letters, digits, dots, underscores and hyphens for the repository, and nothing after it.",
            Setting::TicketProject.label()
        )));
    }

    // A save that takes the acknowledgement away is never refused: a guard that stops the configuration
    // from becoming safer points the wrong way.
    let withdraws = !remote_after && previous_acknowledgement == "true";
    let internal_destination =
        (!withdraws && !remote_after).then(|| (provider_after, url_after.clone()));

    let acknowledgement = pending
        .get(&Setting::AiReviewAllowRemoteUrl)
        .filter(|value| **value != previous_acknowledgement)
        .map(|_| {
            if remote_after {
                Acknowledgement::Recorded
            } else {
                Acknowledgement::Cleared
            }
        });

    Ok(Plan {
        changes,
        channels,
        internal_destination,
        acknowledgement,
    })
}

impl Plan {
    /// The audit entry's resource: the changed keys, comma-separated, in the request's order.
    #[must_use]
    pub fn keys(&self) -> String {
        self.changes
            .iter()
            .map(|(setting, _)| setting.key())
            .collect::<Vec<_>>()
            .join(",")
    }

    /// The audit entry's description: each change as `key = value` — **never a secret's value**: the
    /// entry is read by auditors, forwarded to the SIEM and kept for ever.
    #[must_use]
    pub fn description(&self) -> String {
        self.changes
            .iter()
            .map(|(setting, value)| {
                if *setting == Setting::TriageFourEyesRequired {
                    format!(
                        "Double validation (Four-Eyes Approval) for VEX triage set to {}",
                        if value.eq_ignore_ascii_case("true") {
                            "ENABLED"
                        } else {
                            "DISABLED"
                        }
                    )
                } else if setting.is_secret() {
                    format!(
                        "{}{}",
                        setting.key(),
                        if value.is_empty() {
                            " cleared"
                        } else {
                            " changed"
                        }
                    )
                } else if value.is_empty() {
                    format!("{} = (empty)", setting.key())
                } else {
                    format!("{} = {value}", setting.key())
                }
            })
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// Whether the entry is forwarded to the SIEM as a security-relevant change.
    #[must_use]
    pub fn governs_security(&self) -> bool {
        self.changes
            .iter()
            .any(|(setting, _)| setting.governs_security())
    }
}

/// `TokenExpiry.ofDate`: `YYYY-MM-DD`, trimmed, at the start of that day in UTC.
#[must_use]
pub fn token_expiry(value: &str) -> Option<Instant> {
    let text = java_trim(value);
    let mut parts = text.split('-');
    let (year, month, day) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some()
        || year.len() != 4
        || month.len() != 2
        || day.len() != 2
        || ![year, month, day]
            .iter()
            .all(|p| p.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    Instant::utc(
        year.parse().ok()?,
        month.parse().ok()?,
        day.parse().ok()?,
        0,
        0,
        0,
    )
}

// ------------------------------------------------------------------ the credentials' own routes

/// A credential as a route receives it: trimmed (`String.trim`, as Java stores it), bounded, blank
/// meaning "clear it".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewCredential {
    pub credential: Credential,
    /// `None`: clear it.
    pub value: Option<String>,
}

/// A credential longer than [`MAX_SECRET_LENGTH`], counted as Java counts it (UTF-16 units).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{what} is longer than {MAX_SECRET_LENGTH} characters.")]
pub struct OversizedCredential {
    what: &'static str,
}

impl NewCredential {
    /// # Errors
    /// [`OversizedCredential`] past the ceiling.
    pub fn parse(credential: Credential, raw: Option<&str>) -> Result<Self, OversizedCredential> {
        let trimmed = java_trim(raw.unwrap_or_default());
        if trimmed.encode_utf16().count() > MAX_SECRET_LENGTH {
            return Err(OversizedCredential {
                what: credential.what(),
            });
        }
        Ok(Self {
            credential,
            value: (!trimmed.is_empty()).then(|| trimmed.to_owned()),
        })
    }
}

/// `{"secret": …}`: the webhook signing secret, the OpenAI key, the inbound webhook secret.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SecretRequest {
    #[serde(default)]
    pub secret: Option<Secret>,
}

/// `{"token": …}`: the tracker token.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TokenRequest {
    #[serde(default)]
    pub token: Option<Secret>,
}

// ------------------------------------------------------------------ the tracker token's state

/// The internal rows `TrackerTokenState` keeps, outside the catalogue.
pub const TOKEN_REPORTED_EXPIRY: &str = "ticket_token_reported_expiry";
pub const TOKEN_REFUSED: &str = "ticket_token_refused";
pub const TOKEN_CHECKED_AT: &str = "ticket_token_checked_at";

/// What `TrackerTokenState.read` and `TicketService.standing` read: the internal rows (absent `""`),
/// the declared expiry, and the configured tracker.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TokenRows {
    pub reported_expiry: String,
    pub refused: String,
    pub checked_at: String,
}
