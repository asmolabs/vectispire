//! The wire side of the domain's `target`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::target`.

use std::fmt;
use vectispire_kernel::ids::ContainerId;
use vectispire_kernel::ids::RepositoryId;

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
}

impl fmt::Display for ScanTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.kind().wire_name(), self.id())
    }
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
