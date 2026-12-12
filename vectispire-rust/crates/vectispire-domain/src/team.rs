//! Teams: what one may be called, and how the screen sees one — Java's `TeamRules` and the records of
//! `TeamsController`, the views redesigned for the screen (camelCase).
//!
//! **Why teams exist beside an account's own grants**: a grant per account per target makes onboarding a
//! repetition and adding a repository a list to remember. A team is that relation factorised, and the two
//! are **unioned** by the visibility — intersecting them would make joining a team narrow what somebody
//! already had.

use serde::{Deserialize, Serialize};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::text::{java_trim, truncate_utf16};

pub const MAX_NAME_LENGTH: usize = 100;
pub const MAX_DESCRIPTION_LENGTH: usize = 255;
/// The width of `t_team_webhook.url`, in UTF-16 units: the relay reads the value as Java stored it.
pub const MAX_WEBHOOK_URL_LENGTH: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TeamInputError {
    #[error("A team name is required.")]
    NameRequired,
    #[error("A team name is at most {MAX_NAME_LENGTH} characters.")]
    NameTooLong,
    /// `java.util.List.toString` of the ids: `[3, 4]`.
    #[error("No such account(s): [{}]", .0.iter().map(i64::to_string).collect::<Vec<_>>().join(", "))]
    UnknownAccounts(Vec<i64>),
    /// `BoundedText.within(url, 500, "The webhook URL")`: refused before the guard resolves anything.
    #[error("The webhook URL is longer than {MAX_WEBHOOK_URL_LENGTH} characters.")]
    WebhookUrlTooLong,
}

/// A team's name, trimmed: `"Backend "` and `"Backend"` are one team to whoever reads the screen. Unique
/// whatever its casing — a question for the table, asked by the storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeamName(String);

impl TryFrom<&str> for TeamName {
    type Error = TeamInputError;

    fn try_from(typed: &str) -> Result<Self, Self::Error> {
        let trimmed = java_trim(typed);
        if trimmed.is_empty() {
            Err(TeamInputError::NameRequired)
        } else if trimmed.encode_utf16().count() > MAX_NAME_LENGTH {
            Err(TeamInputError::NameTooLong)
        } else {
            Ok(Self(trimmed.to_owned()))
        }
    }
}

impl TeamName {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A description: trimmed, `None` when blank, clipped to 255 units on a character boundary — a cut
/// emoji's lone half is not a character in any encoding, and PostgreSQL refuses the row.
#[must_use]
pub fn description(typed: &str) -> Option<String> {
    let trimmed = java_trim(typed);
    (!trimmed.is_empty()).then(|| truncate_utf16(trimmed, MAX_DESCRIPTION_LENGTH).to_owned())
}

/// `POST` and `PATCH /api/v1/teams…`: on a change, a member left out is left as it is.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct TeamRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

/// What a team's change writes: `None` keeps the stored value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeamChange {
    pub name: Option<TeamName>,
    /// `Some(None)`: cleared.
    pub description: Option<Option<String>>,
}

impl TryFrom<&TeamRequest> for TeamChange {
    type Error = TeamInputError;

    fn try_from(request: &TeamRequest) -> Result<Self, Self::Error> {
        Ok(Self {
            name: request
                .name
                .as_deref()
                .map(TeamName::try_from)
                .transpose()?,
            description: request.description.as_deref().map(description),
        })
    }
}

/// The members a replacement asks for: missing entries and repeats dropped, the order kept.
#[must_use]
pub fn members(body: &[Option<i64>]) -> Vec<i64> {
    let mut wanted = Vec::new();
    for id in body.iter().flatten() {
        if !wanted.contains(id) {
            wanted.push(*id);
        }
    }
    wanted
}

/// `PUT /api/v1/teams/{id}/webhook`: the channel, or empty to remove it. **Write-only by construction**:
/// no route answers it back, so an account that should not hold the capability cannot read it out of the
/// screen that sets it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct WebhookRequest {
    #[serde(default)]
    pub url: Option<String>,
}

/// What a channel change asks: none of its own — the team falls back to the global webhook, the state it
/// was in before anybody set one — or this URL, trimmed as `String.trim` trims it.
#[derive(Clone, PartialEq, Eq)]
pub enum TeamChannel {
    Cleared,
    Set(String),
}

impl std::fmt::Debug for TeamChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cleared => f.write_str("Cleared"),
            Self::Set(_) => f.write_str("Set(<capability>)"),
        }
    }
}

impl TryFrom<&WebhookRequest> for TeamChannel {
    type Error = TeamInputError;

    fn try_from(request: &WebhookRequest) -> Result<Self, Self::Error> {
        let url = java_trim(request.url.as_deref().unwrap_or(""));
        if url.is_empty() {
            Ok(Self::Cleared)
        } else if url.encode_utf16().count() > MAX_WEBHOOK_URL_LENGTH {
            Err(TeamInputError::WebhookUrlTooLong)
        } else {
            Ok(Self::Set(url.to_owned()))
        }
    }
}

impl TeamChannel {
    /// The audit sentence — **never the URL**: the log is read by people who may not post in that
    /// channel, and it is never purged, so a capability copied there outlives its rotation.
    #[must_use]
    pub fn described(&self, team: &str) -> String {
        match self {
            Self::Cleared => format!("Webhook removed from {team}"),
            Self::Set(_) => format!("Webhook set on {team}"),
        }
    }
}

/// A team on the screen. **Never its webhook's URL** — a bearer capability: whoever reads it can post in
/// the channel where the team awaits Vectispire's alerts. Whether it has one, only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct TeamSummary {
    pub id: i64,
    pub name: String,
    pub description: Option<String>,
    pub created_at: Instant,
    /// With `target_count`, "four people, two repositories" without a request per team: a team with no
    /// target grants nothing, which is worth seeing at a glance.
    pub member_count: i64,
    pub target_count: i64,
    pub notified: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rules_of_team_rules_test() {
        assert_eq!(
            TeamName::try_from("  Backend  ").map(|n| n.0),
            Ok("Backend".to_owned())
        );
        assert_eq!(TeamName::try_from("   "), Err(TeamInputError::NameRequired));
        assert_eq!(
            TeamName::try_from("x".repeat(MAX_NAME_LENGTH + 1).as_str()),
            Err(TeamInputError::NameTooLong)
        );
        assert!(TeamName::try_from("x".repeat(MAX_NAME_LENGTH).as_str()).is_ok());
        assert_eq!(description("   "), None);
        assert_eq!(
            description(" the platform team "),
            Some("the platform team".to_owned())
        );
        assert_eq!(
            description(&"y".repeat(MAX_DESCRIPTION_LENGTH + 50)).map(|d| d.len()),
            Some(MAX_DESCRIPTION_LENGTH)
        );
        let straddling = format!("{}😀", "y".repeat(MAX_DESCRIPTION_LENGTH - 1));
        assert_eq!(
            description(&straddling),
            Some("y".repeat(MAX_DESCRIPTION_LENGTH - 1))
        );
    }

    #[test]
    fn a_channel_is_trimmed_bounded_and_never_described_with_its_url() {
        let read = |url: Option<&str>| {
            TeamChannel::try_from(&WebhookRequest {
                url: url.map(str::to_owned),
            })
        };
        assert_eq!(read(None), Ok(TeamChannel::Cleared));
        assert_eq!(read(Some("  ")), Ok(TeamChannel::Cleared));
        assert_eq!(
            read(Some(" https://hooks.example/x ")),
            Ok(TeamChannel::Set("https://hooks.example/x".to_owned()))
        );
        let long = format!("https://h.example/{}", "a".repeat(MAX_WEBHOOK_URL_LENGTH));
        assert_eq!(read(Some(&long)), Err(TeamInputError::WebhookUrlTooLong));
        assert_eq!(
            TeamInputError::WebhookUrlTooLong.to_string(),
            "The webhook URL is longer than 500 characters."
        );
        let set = read(Some("https://hooks.example/secret-path")).expect("read");
        assert_eq!(set.described("Backend"), "Webhook set on Backend");
        assert!(!format!("{set:?}").contains("secret-path"));
        assert_eq!(
            TeamChannel::Cleared.described("Backend"),
            "Webhook removed from Backend"
        );
    }

    #[test]
    fn members_drop_holes_and_repeats() {
        assert_eq!(members(&[Some(3), None, Some(1), Some(3)]), vec![3, 1]);
        assert_eq!(
            TeamInputError::UnknownAccounts(vec![3, 4]).to_string(),
            "No such account(s): [3, 4]"
        );
    }
}
