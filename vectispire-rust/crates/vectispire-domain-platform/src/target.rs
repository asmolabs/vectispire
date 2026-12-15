//! What a scan examines: a repository or a container image — Java's `ScanTarget`.

use vectispire_kernel::ids::{ContainerId, RepositoryId};

pub use vectispire_contracts::target::{ScanTarget, TargetKind};

/// `Long.parseLong`: an optional sign, then ASCII digits only.
fn parse_java_long(value: &str) -> Option<i64> {
    let digits = value.strip_prefix(['-', '+']).unwrap_or(value);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

pub use vectispire_contracts::target::redact_url;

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

/// What [`ScanTarget`] is built from or answers with this crate's own types: its methods that read the
/// domain, kept here when the view moved to `vectispire_contracts`.
pub trait ScanTargetExt: Sized {
    /// The inverse of [`Self::fingerprint_key`]; `None` for anything it did not write.
    #[must_use]
    fn from_fingerprint_key(key: &str) -> Option<Self>;
}

impl ScanTargetExt for ScanTarget {
    fn from_fingerprint_key(key: &str) -> Option<Self> {
        let (prefix, id) = key.split_once(':')?;
        let id = parse_java_long(id)?;
        match prefix {
            "repo" => Some(Self::Repository(RepositoryId(id))),
            "container" => Some(Self::Container(ContainerId(id))),
            _ => None,
        }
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
