//! Paths as the scanner containers see them — Java's `ContainerPaths`. **POSIX strings, never the
//! host's separator**: the path is inside a Linux container whatever machine launched the scan.
//!
//! [`relative_to_source`] turns a scanner's path back into the one a finding records, and **that path
//! enters the issue's fingerprint**: its rule — including that gitleaks' paths are taken relative to the
//! clone, checkov's and semgrep's relative to the sub-path — is Java's, to the character.

use super::workspace::{RULES_SUBDIR, SOURCE_SUBDIR};

/// Where the workspace root is mounted in every scanner container.
pub const MOUNT: &str = "/repo";

/// The scanned tree, or a directory of it.
#[must_use]
pub fn source(sub_path: Option<&str>) -> String {
    let base = format!("{MOUNT}/{SOURCE_SUBDIR}");
    match sub_path.filter(|sub| !vectispire_domain::text::java_strip(sub).is_empty()) {
        None => base,
        Some(sub) => format!(
            "{base}/{}",
            sub.trim_start_matches('/').trim_end_matches('/')
        ),
    }
}

/// A file of the rule tree Vectispire placed in the workspace.
#[must_use]
pub fn rules(segments: &[&str]) -> String {
    format!("{MOUNT}/{RULES_SUBDIR}/{}", segments.join("/"))
}

/// A container path made relative to the scanned tree: the [`source`] prefix removed when it is there,
/// then every leading `/`.
#[must_use]
pub fn relative_to_source(container_path: Option<&str>, sub_path: Option<&str>) -> String {
    let Some(path) = container_path else {
        return String::new();
    };
    let prefix = source(sub_path);
    path.strip_prefix(prefix.as_str())
        .unwrap_or(path)
        .trim_start_matches('/')
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scanner_path_is_made_relative_to_the_tree_it_scanned() {
        assert_eq!(source(None), "/repo/source");
        assert_eq!(source(Some("/services/api/")), "/repo/source/services/api");
        assert_eq!(
            rules(&["gitleaks", "gitleaks.toml"]),
            "/repo/rules/gitleaks/gitleaks.toml"
        );
        assert_eq!(
            relative_to_source(Some("/repo/source/services/api/a.tf"), Some("services/api")),
            "a.tf"
        );
        assert_eq!(relative_to_source(Some("/main.tf"), Some("x")), "main.tf");
        assert_eq!(relative_to_source(None, None), "");
        // A prefix that is not a whole segment is still removed, as Java's `startsWith` removes it.
        assert_eq!(relative_to_source(Some("/repo/sourcexyz"), None), "xyz");
    }
}
