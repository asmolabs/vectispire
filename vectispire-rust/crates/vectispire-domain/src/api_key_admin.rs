//! Issuing, listing and revoking integration API keys — Java's `ApiKeys.normalizeScopes`,
//! `normalizeLifetime` and the rules of `ApiKeyAdministrationService`; the request and the views are
//! the screen's own (camelCase).
//!
//! **The secret is shown once.** Only its Argon2id hash and its first twelve characters (the prefix, not
//! a secret: what narrows the lookup before a hash is checked) are stored; nothing can show it again.

use crate::api_key::ApiKeyScope;
use crate::target::{ScanTarget, TargetKind};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_kernel::lenient::Lenient;
use vectispire_kernel::secret::Secret;
use vectispire_kernel::text::{is_java_whitespace, java_trim};

/// Narrower than the column: the name is written beside the account's in every audit entry the key
/// causes, and that column is 255 wide.
pub const MAX_NAME_LENGTH: usize = 100;
/// Ten years: a lifetime past it is a key that does not expire, spelled differently.
pub const MAX_LIFETIME_DAYS: i64 = 3650;

/// Java's `InvalidApiKeyException` and `InvalidInputException` sentences: 400.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyRequestError {
    #[error("A name is required.")]
    NameRequired,
    #[error("A key's name is at most {MAX_NAME_LENGTH} characters.")]
    NameTooLong,
    #[error("A key with no scope at all could do nothing.")]
    NoScope,
    /// Refused rather than ignored: a caller who misspells a scope and gets a working key believes it
    /// was granted.
    #[error("Unknown scope(s): {}", .0.join(", "))]
    UnknownScopes(Vec<String>),
    #[error("Invalid lifetime: a number of days between 1 and {MAX_LIFETIME_DAYS}, or nothing.")]
    Lifetime,
    /// An agent's key is created with its agent, which binds it to that agent; issued here it would
    /// belong to nobody and authenticate nowhere.
    #[error("The agent scope is not issued here: declare the agent, which creates its key.")]
    AgentScope,
    /// A kind alone would read as "everything of that kind", which is no restriction.
    #[error("A restricted key needs both a target kind and a target id.")]
    HalfRestriction,
    #[error("Unknown target kind: \"{0}\".")]
    UnknownTargetKind(String),
    /// Absent and hidden alike, or issuing a key would probe which ids exist.
    #[error("No {} {id} to restrict the key to.", kind.wire_name())]
    NoSuchTarget { kind: TargetKind, id: i64 },
}

/// `POST /api/v1/api-keys`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct KeyRequest {
    #[serde(default)]
    pub name: Option<String>,
    /// Absent or empty: the defaults — `read`, `scan`, `export`.
    #[serde(default)]
    pub scopes: Option<Vec<Option<String>>>,
    #[serde(default)]
    pub target_kind: Option<String>,
    #[serde(default)]
    pub target_id: Option<i64>,
    /// Absent: the key does not expire.
    #[serde(default)]
    pub expires_in_days: Option<i64>,
}

/// A key to issue, every member read. Its restriction is still to be checked against what its account
/// sees, which takes the database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyIssue {
    pub name: String,
    /// In declaration order, so two keys granted the same scopes store the same text.
    pub scopes: Vec<ApiKeyScope>,
    pub lifetime: Option<Duration>,
    pub restriction: Option<ScanTarget>,
}

impl KeyIssue {
    /// `t_api_key.scopes`.
    #[must_use]
    pub fn stored_scopes(&self) -> String {
        self.scopes
            .iter()
            .map(|scope| scope.wire_name())
            .collect::<Vec<_>>()
            .join(",")
    }
}

impl TryFrom<&KeyRequest> for KeyIssue {
    type Error = KeyRequestError;

    /// In Java's order: the name, the scopes, the lifetime, the agent scope, the restriction.
    fn try_from(request: &KeyRequest) -> Result<Self, Self::Error> {
        let name = java_trim(request.name.as_deref().unwrap_or(""));
        if name.is_empty() {
            return Err(KeyRequestError::NameRequired);
        }
        if name.encode_utf16().count() > MAX_NAME_LENGTH {
            return Err(KeyRequestError::NameTooLong);
        }
        let scopes = normalize_scopes(request.scopes.as_deref())?;
        let lifetime = request
            .expires_in_days
            .map(|days| {
                (1..=MAX_LIFETIME_DAYS)
                    .contains(&days)
                    .then(|| Duration::days(days))
                    .ok_or(KeyRequestError::Lifetime)
            })
            .transpose()?;
        if scopes.contains(&ApiKeyScope::Agent) {
            return Err(KeyRequestError::AgentScope);
        }
        Ok(Self {
            name: name.to_owned(),
            scopes,
            lifetime,
            restriction: restriction(request.target_kind.as_deref(), request.target_id)?,
        })
    }
}

/// `ApiKeys.normalizeScopes`: absent or empty is the defaults; blank entries are dropped, and nothing
/// left is refused; each entry trimmed and compared without case; an unknown one refused by name.
pub fn normalize_scopes(
    requested: Option<&[Option<String>]>,
) -> Result<Vec<ApiKeyScope>, KeyRequestError> {
    let Some(requested) = requested.filter(|r| !r.is_empty()) else {
        return Ok(vec![
            ApiKeyScope::Read,
            ApiKeyScope::Scan,
            ApiKeyScope::Export,
        ]);
    };
    let cleaned: Vec<&str> = requested
        .iter()
        .flatten()
        .filter(|scope| !scope.chars().all(is_java_whitespace))
        .map(|scope| java_trim(scope))
        .collect();
    if cleaned.is_empty() {
        return Err(KeyRequestError::NoScope);
    }
    let mut granted = BTreeSet::new();
    let mut unknown = Vec::new();
    for candidate in cleaned {
        match ApiKeyScope::from_wire(&candidate.to_lowercase()) {
            Some(scope) => {
                granted.insert(scope);
            }
            None => unknown.push(candidate.chars().take(64).collect()),
        }
    }
    if unknown.is_empty() {
        Ok(granted.into_iter().collect())
    } else {
        Err(KeyRequestError::UnknownScopes(unknown))
    }
}

/// None for an unrestricted key; a repository or an image otherwise — a project is no restriction a key
/// may carry: one that grows when somebody files a repository is not a restriction.
fn restriction(kind: Option<&str>, id: Option<i64>) -> Result<Option<ScanTarget>, KeyRequestError> {
    let kind = java_trim(kind.unwrap_or("")).to_lowercase();
    match (kind.is_empty(), id) {
        (true, None) => Ok(None),
        (true, Some(_)) | (false, None) => Err(KeyRequestError::HalfRestriction),
        (false, Some(id)) => TargetKind::from_wire(&kind)
            .map(|kind| Some(ScanTarget::of(kind, id)))
            .ok_or_else(|| KeyRequestError::UnknownTargetKind(kind.chars().take(64).collect())),
    }
}

/// A key on the screen: **never its hash**. The prefix is shown; it is not a secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ApiKeySummary {
    pub id: uuid::Uuid,
    pub name: String,
    pub prefix: Option<String>,
    /// As stored, split on commas: each member its scope, or the text a scope this version does not know
    /// was stored as.
    pub scopes: Vec<Lenient<ApiKeyScope>>,
    pub target_kind: Option<Lenient<TargetKind>>,
    pub target_id: Option<i64>,
    /// The target's name now, `repository 4 (deleted)` once it is gone.
    pub target_label: Option<String>,
    /// The account it acts for; `None` for a key issued before keys had one, which authenticates nowhere
    /// and is listed so it can be revoked.
    pub owner: Option<String>,
    pub created_at: Instant,
    pub last_used_at: Option<Instant>,
    pub expires_at: Option<Instant>,
    /// Decided by the server: an expired key is refused by the server, and two notions of "expired"
    /// would come to disagree by a timezone.
    pub expired: bool,
}

/// A key just issued, with **the only occurrence of its secret**.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct IssuedKey {
    pub key: ApiKeySummary,
    pub secret: Secret,
}

/// A target a key may be restricted to, named.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct KeyTargetOption {
    pub id: i64,
    pub label: String,
}

/// `GET /api/v1/api-keys/targets`: so the screen offers names rather than numbers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct KeyTargets {
    pub repositories: Vec<KeyTargetOption>,
    pub containers: Vec<KeyTargetOption>,
}

/// The label of a key's restriction: the target's name, or the kind, the id and `(deleted)`.
#[must_use]
pub fn target_label(kind: &str, id: i64, name: Option<&str>) -> String {
    name.map_or_else(|| format!("{kind} {id} (deleted)"), str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vectispire_kernel::ids::RepositoryId;

    fn scopes(list: &[&str]) -> Result<Vec<ApiKeyScope>, KeyRequestError> {
        let owned: Vec<Option<String>> = list.iter().map(|s| Some((*s).to_owned())).collect();
        normalize_scopes(Some(&owned))
    }

    #[test]
    fn the_scopes_of_api_keys_test() {
        let defaults = vec![ApiKeyScope::Read, ApiKeyScope::Scan, ApiKeyScope::Export];
        assert_eq!(normalize_scopes(None), Ok(defaults.clone()));
        assert_eq!(normalize_scopes(Some(&[])), Ok(defaults));
        assert_eq!(
            scopes(&["export", "read"]),
            Ok(vec![ApiKeyScope::Read, ApiKeyScope::Export])
        );
        assert_eq!(
            scopes(&[" SARIF_import ", "read"]),
            Ok(vec![ApiKeyScope::Read, ApiKeyScope::SarifImport])
        );
        assert_eq!(
            scopes(&["read", "admin"]).map_err(|e| e.to_string()),
            Err("Unknown scope(s): admin".to_owned())
        );
        assert_eq!(scopes(&["  ", ""]), Err(KeyRequestError::NoScope));
        assert_eq!(
            normalize_scopes(Some(&[None])),
            Err(KeyRequestError::NoScope)
        );
    }

    fn issue(json: serde_json::Value) -> Result<KeyIssue, KeyRequestError> {
        KeyIssue::try_from(&serde_json::from_value::<KeyRequest>(json).expect("shape"))
    }

    #[test]
    fn a_request_is_read_in_javas_order() {
        assert_eq!(
            issue(serde_json::json!({"name": " "})),
            Err(KeyRequestError::NameRequired)
        );
        assert_eq!(
            issue(serde_json::json!({"name": "x".repeat(101)})),
            Err(KeyRequestError::NameTooLong)
        );
        for days in [0, -1, 3651] {
            assert_eq!(
                issue(serde_json::json!({"name": "ci", "expiresInDays": days})),
                Err(KeyRequestError::Lifetime)
            );
        }
        assert_eq!(
            issue(serde_json::json!({"name": "ci", "scopes": ["agent"]})),
            Err(KeyRequestError::AgentScope)
        );
        assert_eq!(
            issue(serde_json::json!({"name": "ci", "targetKind": "repository"})),
            Err(KeyRequestError::HalfRestriction)
        );
        assert_eq!(
            issue(serde_json::json!({"name": "ci", "targetKind": " Project ", "targetId": 3}))
                .map_err(|e| e.to_string()),
            Err("Unknown target kind: \"project\".".to_owned())
        );
        let read = issue(serde_json::json!({"name": " ci ", "scopes": ["scan", "read"], "targetKind": "REPOSITORY", "targetId": 4, "expiresInDays": 90}))
            .expect("valid");
        assert_eq!(read.name, "ci");
        assert_eq!(read.stored_scopes(), "read,scan");
        assert_eq!(read.lifetime, Some(Duration::days(90)));
        assert_eq!(
            read.restriction,
            Some(ScanTarget::Repository(RepositoryId(4)))
        );
    }

    #[test]
    fn a_gone_target_is_labelled_so() {
        assert_eq!(
            target_label("repository", 4, None),
            "repository 4 (deleted)"
        );
        assert_eq!(target_label("repository", 4, Some("org/app")), "org/app");
    }
}
