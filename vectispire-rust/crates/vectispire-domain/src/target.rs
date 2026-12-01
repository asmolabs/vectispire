//! What a scan examines: a repository or a container image — Java's `ScanTarget`.

use serde::{Deserialize, Serialize};
use std::fmt;

/// A repository's row id. A type of its own so a container's id cannot be passed for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RepositoryId(pub i64);

/// A container image's row id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ContainerId(pub i64);

/// A scanned thing. Ordered repositories first, then by id, so sets of them print stably.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ScanTarget {
    Repository(RepositoryId),
    Container(ContainerId),
}

/// The kind as the API and the columns spell it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    Repository,
    Container,
}

impl TargetKind {
    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Repository => "repository",
            Self::Container => "container",
        }
    }

    #[must_use]
    pub fn from_wire(value: &str) -> Option<Self> {
        match value {
            "repository" => Some(Self::Repository),
            "container" => Some(Self::Container),
            _ => None,
        }
    }
}

impl ScanTarget {
    #[must_use]
    pub fn of(kind: TargetKind, id: i64) -> Self {
        match kind {
            TargetKind::Repository => Self::Repository(RepositoryId(id)),
            TargetKind::Container => Self::Container(ContainerId(id)),
        }
    }

    /// From the pair of nullable columns every per-target table carries; the repository wins
    /// when both are set, as in Java.
    #[must_use]
    pub fn of_columns(repository: Option<i64>, container: Option<i64>) -> Option<Self> {
        repository
            .map(|id| Self::Repository(RepositoryId(id)))
            .or_else(|| container.map(|id| Self::Container(ContainerId(id))))
    }

    #[must_use]
    pub const fn kind(self) -> TargetKind {
        match self {
            Self::Repository(_) => TargetKind::Repository,
            Self::Container(_) => TargetKind::Container,
        }
    }

    #[must_use]
    pub const fn id(self) -> i64 {
        match self {
            Self::Repository(RepositoryId(id)) | Self::Container(ContainerId(id)) => id,
        }
    }

    /// The target's part of an issue fingerprint. **A data contract**: changing it re-identifies
    /// every issue and loses all triage.
    #[must_use]
    pub fn fingerprint_key(self) -> String {
        match self {
            Self::Repository(RepositoryId(id)) => format!("repo:{id}"),
            Self::Container(ContainerId(id)) => format!("container:{id}"),
        }
    }

    /// The inverse of [`Self::fingerprint_key`]; `None` for anything it did not write.
    #[must_use]
    pub fn from_fingerprint_key(key: &str) -> Option<Self> {
        let (prefix, id) = key.split_once(':')?;
        let id = parse_java_long(id)?;
        match prefix {
            "repo" => Some(Self::Repository(RepositoryId(id))),
            "container" => Some(Self::Container(ContainerId(id))),
            _ => None,
        }
    }
}

/// `Long.parseLong`: an optional sign, then ASCII digits only.
fn parse_java_long(value: &str) -> Option<i64> {
    let digits = value.strip_prefix(['-', '+']).unwrap_or(value);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

impl fmt::Display for ScanTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.kind().wire_name(), self.id())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_keys_round_trip() {
        for target in [
            ScanTarget::Repository(RepositoryId(7)),
            ScanTarget::Container(ContainerId(-3)),
        ] {
            assert_eq!(
                ScanTarget::from_fingerprint_key(&target.fingerprint_key()),
                Some(target)
            );
        }
        assert_eq!(
            ScanTarget::from_fingerprint_key("repo:7"),
            Some(ScanTarget::Repository(RepositoryId(7)))
        );
        assert_eq!(ScanTarget::from_fingerprint_key("repo: 7"), None);
        assert_eq!(ScanTarget::from_fingerprint_key("image:7"), None);
    }

    #[test]
    fn repository_column_wins() {
        assert_eq!(
            ScanTarget::of_columns(Some(1), Some(2)),
            Some(ScanTarget::Repository(RepositoryId(1)))
        );
        assert_eq!(ScanTarget::of_columns(None, None), None);
    }
}
