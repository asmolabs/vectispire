//! What a scan examines: a repository or a container image — Java's `ScanTarget`.

use std::fmt;

use vectispire_kernel::ids::{ContainerId, RepositoryId};

/// A scanned thing. Ordered repositories first, then by id, so sets of them print stably.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ScanTarget {
    Repository(RepositoryId),
    Container(ContainerId),
}

/// The kind as the API and the columns spell it.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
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

impl fmt::Display for TargetKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.wire_name())
    }
}

/// Read from a column as every other stored vocabulary is (`Lenient<TargetKind>`).
impl vectispire_kernel::lenient::WireEnum for TargetKind {
    fn wire_name(self) -> &'static str {
        Self::wire_name(self)
    }

    fn from_wire(value: &str) -> Option<Self> {
        Self::from_wire(value)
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

/// A repository URL with its credentials masked — Java's `RepositoryUrl.redact`: the user part of a
/// `scheme://user[:password]@` URL becomes `***`, except a bare SSH login (`ssh://git@…`), which is a
/// name and not a secret.
#[must_use]
pub fn redact_url(url: &str) -> std::borrow::Cow<'_, str> {
    // `^([A-Za-z][A-Za-z0-9+.-]*://)([^/]*)@`: a scheme, then everything up to the last `@` before
    // the first `/`.
    let scheme_end = url.find("://").filter(|&end| {
        let scheme = &url[..end];
        scheme
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'))
    });
    let Some(end) = scheme_end else {
        return url.into();
    };
    let authority_start = end + 3;
    let authority_end = url[authority_start..]
        .find('/')
        .map_or(url.len(), |i| authority_start + i);
    let Some(at) = url[authority_start..authority_end]
        .rfind('@')
        .map(|i| authority_start + i)
    else {
        return url.into();
    };
    let scheme = &url[..authority_start];
    let user = &url[authority_start..at];
    if scheme.eq_ignore_ascii_case("ssh://") && !user.contains(':') {
        return url.into();
    }
    format!("{scheme}***@{}", &url[at + 1..]).into()
}

/// The name a repository is shown by when nobody chose one — Java's `RepositoryUrl.shortName`: the
/// URL masked, one `.git` and the trailing slashes dropped (in that order, so `x.git/` keeps its
/// `.git`, as in Java), then the last two segments split on `/` and `:`.
#[must_use]
pub fn short_name(url: &str) -> String {
    let redacted = redact_url(url);
    let without_git = redacted.strip_suffix(".git").unwrap_or(&redacted);
    let trimmed = without_git.trim_end_matches('/');
    let parts: Vec<&str> = trimmed
        .split(['/', ':'])
        .filter(|s| !s.is_empty())
        .collect();
    match parts.as_slice() {
        [] => trimmed.to_owned(),
        [only] => (*only).to_owned(),
        [.., a, b] => format!("{a}/{b}"),
    }
}

/// Java's `RepositoryUrl.displayName`: the chosen name, trimmed, or the URL's short name.
#[must_use]
pub fn repository_display_name(chosen: Option<&str>, url: &str) -> String {
    match chosen.filter(|n| !vectispire_kernel::text::java_strip(n).is_empty()) {
        Some(name) => vectispire_kernel::text::java_trim(name).to_owned(),
        None => short_name(url),
    }
}

/// Java's `ImageReference.displayName`: `image:tag`, the registry left out.
#[must_use]
pub fn image_display_name(image_name: &str, tag: &str) -> String {
    format!("{image_name}:{tag}")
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
