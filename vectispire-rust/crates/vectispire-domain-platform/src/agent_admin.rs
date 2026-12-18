//! Administering agents — Java's `AgentAdministrationService`: declaring one with its integration key,
//! changing what it may take, pinning the key that signs its reports. **A screen's routes**: the shapes
//! are this interface's (camelCase), the rules and the sentences Java's.

use crate::agent::{CredentialsMode, concurrency, labels};
use vectispire_kernel::instant::{Duration, Instant};

/// What the agent's key is called, in front of the agent's name, in a column of 255 — the narrower of
/// the two the name lands in.
pub const KEY_NAME_PREFIX: &str = "Agent ";
const MAX_NAME_LENGTH: usize = 255 - KEY_NAME_PREFIX.len();
const MAX_DESCRIPTION_LENGTH: usize = 500;
const MAX_LABELS_LENGTH: usize = 255;
/// Heard from within this, an agent reads as online.
pub const ONLINE_TTL: Duration = Duration::seconds(120);
/// Said after every change of the signing key: the sealing key it vouched for goes with it.
pub const SEALING_KEY_FORGOTTEN: &str =
    " Its sealing key is forgotten until it announces one signed with the key now pinned.";

/// Why a declaration or a change is refused — Java's sentences.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AgentInputError {
    #[error("The agent's name is required.")]
    NameRequired,
    #[error("{what} is longer than {max} characters.")]
    TooLong { what: &'static str, max: usize },
    #[error("Unknown credentials mode: \"{0}\".")]
    UnknownMode(String),
    #[error("max_concurrent must be between {min} and {max}, not {0}.", min = concurrency::MIN, max = concurrency::MAX)]
    Concurrency(i32),
    #[error(
        "That is not an Ed25519 public key: 32 bytes of base64 are expected. Send \"generate\" to have one made here instead."
    )]
    SigningKey,
}

fn within(value: String, max: usize, what: &'static str) -> Result<String, AgentInputError> {
    if value.encode_utf16().count() > max {
        return Err(AgentInputError::TooLong { what, max });
    }
    Ok(value)
}

fn trimmed(value: Option<&str>) -> String {
    value
        .map(vectispire_kernel::text::java_trim)
        .unwrap_or("")
        .to_owned()
}

/// The labels as stored: parsed, joined with commas; `None` when there are none.
fn joined_labels(raw: Option<&str>) -> Result<Option<String>, AgentInputError> {
    let parsed = labels(raw);
    if parsed.is_empty() {
        return Ok(None);
    }
    within(parsed.join(","), MAX_LABELS_LENGTH, "The labels").map(Some)
}

fn bounded(requested: i32) -> Result<i32, AgentInputError> {
    if (concurrency::MIN..=concurrency::MAX).contains(&requested) {
        Ok(requested)
    } else {
        Err(AgentInputError::Concurrency(requested))
    }
}

pub use vectispire_contracts::agent_admin::{
    AgentSummary, ChangeRequest, DeclareRequest, DeclaredAgent, PinnedSigningKey, SigningKeyRequest,
};

/// A declaration, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declaration {
    pub name: String,
    pub description: Option<String>,
    pub credentials_mode: CredentialsMode,
    pub labels: Option<String>,
    pub max_concurrent: i32,
}

impl TryFrom<&DeclareRequest> for Declaration {
    type Error = AgentInputError;

    fn try_from(request: &DeclareRequest) -> Result<Self, Self::Error> {
        let name = trimmed(request.name.as_deref());
        if name.is_empty() {
            return Err(AgentInputError::NameRequired);
        }
        let name = within(name, MAX_NAME_LENGTH, "The agent's name")?;
        let description = Some(trimmed(request.description.as_deref()))
            .filter(|d| !d.is_empty())
            .map(|d| within(d, MAX_DESCRIPTION_LENGTH, "The description"))
            .transpose()?;
        let mode = trimmed(request.credentials_mode.as_deref());
        let credentials_mode = if mode.is_empty() {
            CredentialsMode::Local
        } else {
            CredentialsMode::from_wire(&mode).ok_or_else(|| {
                AgentInputError::UnknownMode(request.credentials_mode.clone().unwrap_or_default())
            })?
        };
        Ok(Self {
            name,
            description,
            credentials_mode,
            labels: joined_labels(request.labels.as_deref())?,
            max_concurrent: request
                .max_concurrent
                .map_or(Ok(concurrency::DEFAULT), bounded)?,
        })
    }
}

/// What an agent is, and what a change makes of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub enabled: bool,
    pub labels: Option<String>,
    pub max_concurrent: Option<i32>,
}

impl Settings {
    /// The settings after `request`, or why it is refused.
    ///
    /// # Errors
    /// A label list past its column, a concurrency out of bounds.
    pub fn changed_by(&self, request: &ChangeRequest) -> Result<Self, AgentInputError> {
        Ok(Self {
            enabled: request.enabled.unwrap_or(self.enabled),
            labels: match &request.labels {
                Some(raw) => joined_labels(Some(raw))?,
                None => self.labels.clone(),
            },
            max_concurrent: match request.max_concurrent {
                Some(requested) => Some(bounded(requested)?),
                None => self.max_concurrent,
            },
        })
    }

    /// The audit sentences of a change, one per thing that moved — each is an authorization decision
    /// (labels open targets) or a load decision (concurrency) somebody may have to answer for.
    #[must_use]
    pub fn changes_since(&self, before: &Self, name: &str) -> Vec<String> {
        let mut said = Vec::new();
        if self.labels != before.labels {
            said.push(format!(
                "Agent {name} labels: {} (previously {})",
                self.labels.as_deref().unwrap_or("none"),
                before.labels.as_deref().unwrap_or("none")
            ));
        }
        if self.enabled != before.enabled {
            said.push(format!(
                "Agent {name}{}",
                if self.enabled {
                    " re-enabled"
                } else {
                    " disabled"
                }
            ));
        }
        if self.max_concurrent != before.max_concurrent {
            said.push(format!(
                "Agent {name} max concurrent scans: {} (previously {})",
                self.max_concurrent
                    .map_or_else(|| "null".to_owned(), |m| m.to_string()),
                concurrency::effective(before.max_concurrent)
            ));
        }
        said
    }
}

/// Whether an agent heard from at `last_seen_at` is online at `as_of`.
#[must_use]
pub fn is_online(last_seen_at: Option<Instant>, as_of: Instant) -> bool {
    last_seen_at.is_some_and(|seen| as_of - seen < ONLINE_TTL)
}

/// The architecture an agent said it runs on — `arm64` of `linux/arm64` — or `None`: an agent that
/// never announced, or one from before agents said it (`linux` alone).
#[must_use]
pub fn architecture(platform: Option<&str>) -> Option<&str> {
    let (_, architecture) = platform?.split_once('/')?;
    let architecture = architecture.trim();
    (!architecture.is_empty()).then_some(architecture)
}

/// **The architectures the enabled agents would each scan an image for**, when there is more than
/// one and nothing says which to pull — empty otherwise.
///
/// A package's purl carries the architecture of the variant scanned (`?arch=aarch64`), and the purl
/// enters `Issue::fingerprint`: with no `VECTISPIRE_IMAGE_SCAN_PLATFORM`, each agent pulls its own
/// machine's variant, and one image scanned by an amd64 agent then an arm64 one holds every system
/// package's vulnerability twice, the triage staying on the one the other agent found. Java did the
/// same. The fingerprint is a data contract and is not touched: the fleet is named instead, so that
/// the setting is made before the second agent scans. An agent that never said its architecture
/// counts for none — unknown is not different.
#[must_use]
pub fn unpinned_architectures<'a>(
    image_platform: Option<&str>,
    enabled_platforms: impl IntoIterator<Item = &'a str>,
) -> Vec<&'a str> {
    if image_platform.is_some_and(|set| !set.trim().is_empty()) {
        return Vec::new();
    }
    let found: std::collections::BTreeSet<&str> = enabled_platforms
        .into_iter()
        .filter_map(|platform| architecture(Some(platform)))
        .collect();
    if found.len() < 2 {
        return Vec::new();
    }
    found.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fleet_of_two_architectures_is_named_until_the_platform_to_pull_is_set() {
        let mixed = ["linux/amd64", "linux/arm64", "linux/amd64"];
        assert_eq!(unpinned_architectures(None, mixed), ["amd64", "arm64"]);
        assert_eq!(
            unpinned_architectures(Some("  "), mixed),
            ["amd64", "arm64"]
        );
        assert!(unpinned_architectures(Some("linux/amd64"), mixed).is_empty());
        assert!(unpinned_architectures(None, ["linux/arm64", "linux/arm64"]).is_empty());
        // An agent of the previous version says `linux`: unknown, and unknown is not a second one.
        assert!(unpinned_architectures(None, ["linux", "linux/arm64", "linux/"]).is_empty());
        assert!(unpinned_architectures(None, []).is_empty());
        assert_eq!(architecture(Some("linux/arm64")), Some("arm64"));
        assert_eq!(architecture(Some("linux")), None);
        assert_eq!(architecture(None), None);
    }

    fn declare(json: serde_json::Value) -> Result<Declaration, AgentInputError> {
        Declaration::try_from(&serde_json::from_value::<DeclareRequest>(json).unwrap())
    }

    #[test]
    fn a_declaration_is_read_with_java_s_rules() {
        let read = declare(serde_json::json!({"name": " edge ", "labels": " GPU, ,arm ", "credentialsMode": "delegated"})).unwrap();
        assert_eq!(
            read,
            Declaration {
                name: "edge".into(),
                description: None,
                credentials_mode: CredentialsMode::Delegated,
                labels: Some("gpu,arm".into()),
                max_concurrent: 1
            }
        );
        assert_eq!(
            declare(serde_json::json!({"name": "  "})),
            Err(AgentInputError::NameRequired)
        );
        assert_eq!(
            declare(serde_json::json!({"name": "x".repeat(250)}))
                .unwrap_err()
                .to_string(),
            "The agent's name is longer than 249 characters."
        );
        assert_eq!(
            declare(serde_json::json!({"name": "e", "credentialsMode": "root"}))
                .unwrap_err()
                .to_string(),
            "Unknown credentials mode: \"root\"."
        );
        assert_eq!(
            declare(serde_json::json!({"name": "e", "maxConcurrent": 17}))
                .unwrap_err()
                .to_string(),
            "max_concurrent must be between 1 and 16, not 17."
        );
        assert_eq!(
            declare(serde_json::json!({"name": "e", "labels": " , "}))
                .unwrap()
                .labels,
            None
        );
    }

    /// A member spelt otherwise is not read as absent: each of these, read leniently, did something other than
    /// what was asked — a `local` agent, a limit left as it was, a signing key removed.
    #[test]
    fn a_member_this_screen_does_not_know_is_refused_not_ignored() {
        let refused = |result: Result<(), serde_json::Error>| {
            assert!(
                result
                    .as_ref()
                    .is_err_and(|e| e.to_string().contains("unknown field")),
                "{result:?}"
            );
        };
        refused(
            serde_json::from_value::<DeclareRequest>(
                serde_json::json!({"name": "e", "credentials_mode": "delegated"}),
            )
            .map(drop),
        );
        refused(
            serde_json::from_value::<ChangeRequest>(serde_json::json!({"max_concurrent": 4}))
                .map(drop),
        );
        refused(
            serde_json::from_value::<SigningKeyRequest>(
                serde_json::json!({"public_key": "generate"}),
            )
            .map(drop),
        );
        let pinned: SigningKeyRequest =
            serde_json::from_value(serde_json::json!({"publicKey": "generate"})).unwrap();
        assert_eq!(pinned.public_key.as_deref(), Some("generate"));
    }

    #[test]
    fn a_change_keeps_what_it_does_not_name_and_says_what_moved() {
        let before = Settings {
            enabled: true,
            labels: Some("gpu".into()),
            max_concurrent: None,
        };
        let after = before
            .changed_by(&ChangeRequest {
                enabled: Some(false),
                labels: None,
                max_concurrent: Some(4),
            })
            .unwrap();
        assert_eq!(
            after,
            Settings {
                enabled: false,
                labels: Some("gpu".into()),
                max_concurrent: Some(4)
            }
        );
        assert_eq!(
            after.changes_since(&before, "edge"),
            [
                "Agent edge disabled",
                "Agent edge max concurrent scans: 4 (previously 1)"
            ]
        );
        let cleared = before
            .changed_by(&ChangeRequest {
                labels: Some("".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            cleared.changes_since(&before, "edge"),
            ["Agent edge labels: none (previously gpu)"]
        );
        assert!(
            before
                .changed_by(&ChangeRequest {
                    max_concurrent: Some(0),
                    ..Default::default()
                })
                .is_err()
        );
    }

    #[test]
    fn online_is_heard_from_within_two_minutes() {
        let now = Instant::utc(2026, 6, 1, 12, 0, 0).unwrap();
        assert!(is_online(Some(now - Duration::seconds(119)), now));
        assert!(!is_online(Some(now - Duration::seconds(120)), now));
        assert!(!is_online(None, now));
    }
}
