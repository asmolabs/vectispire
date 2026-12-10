//! A scan's workspace — Java's `Workspace`: an ephemeral 0700 directory, and its layout.
//!
//! **The scanned tree is a subdirectory, not the root.** What Vectispire produces itself — the SBOM for
//! the matcher, the secrets report holding every detected secret in the clear — lands at the root,
//! outside the analysed tree, so nothing walking the source can reach it.
//!
//! **Removed when dropped**, whatever ended the scan: a failure, a lost lease that dropped the scan's
//! future, a shutdown. A scan that fails leaves a clone behind, and often the secrets report; failures are
//! exactly when cleanup is forgotten.

use std::io;
use std::path::{Path, PathBuf};

/// The subdirectory holding **only** the scan's target.
pub const SOURCE_SUBDIR: &str = "source";
/// Its sibling, carrying the rule tree for the duration of the scan.
pub const RULES_SUBDIR: &str = "rules";

#[derive(Debug)]
pub struct Workspace {
    root: PathBuf,
}

impl Workspace {
    /// A fresh directory under the system's temporary directory, created 0700, with a random name: a
    /// second scan of the same target must not overwrite the first.
    ///
    /// # Errors
    /// The directory could not be created.
    pub fn create() -> io::Result<Self> {
        Ok(Self {
            root: private_directory(&std::env::temp_dir(), "vectispire-scan-")?,
        })
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    #[must_use]
    pub fn source(&self) -> PathBuf {
        self.root.join(SOURCE_SUBDIR)
    }

    #[must_use]
    pub fn rules(&self) -> PathBuf {
        self.root.join(RULES_SUBDIR)
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        remove_tree(&self.root);
    }
}

/// A new directory `<prefix><random>` under `parent`, readable by this process's user alone — created
/// with its mode, so there is no instant at which it is anyone else's to read.
///
/// # Errors
/// The directory could not be created.
pub fn private_directory(parent: &Path, prefix: &str) -> io::Result<PathBuf> {
    let path = parent.join(format!("{prefix}{}", uuid::Uuid::new_v4().simple()));
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&path)?;
    Ok(path)
}

/// Deletes a tree as far as it can and never fails — Java's `Directories.deleteRecursively`. One file
/// that will not go must not keep the rest, and every caller runs in a cleanup where an error would
/// replace the one that explains what went wrong. Links are removed as links, never followed.
pub fn remove_tree(root: &Path) {
    if std::fs::remove_dir_all(root).is_err() {
        // What could not go in one sweep — a directory a container left read-only — is retried entry
        // by entry, deepest first; whatever still resists is left for the temporary directory's owner.
        let _ = remove_by_entries(root);
    }
}

fn remove_by_entries(path: &Path) -> io::Result<()> {
    let metadata = std::fs::symlink_metadata(path)?;
    if metadata.is_dir() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
        }
        for entry in std::fs::read_dir(path)?.flatten() {
            let _ = remove_by_entries(&entry.path());
        }
        std::fs::remove_dir(path)
    } else {
        std::fs::remove_file(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_workspace_is_private_and_goes_when_dropped() {
        let workspace = Workspace::create().expect("workspace");
        let root = workspace.root().to_path_buf();
        std::fs::create_dir_all(workspace.source().join("deep")).expect("source");
        std::fs::write(root.join("vectispire-gitleaks-report.json"), "[]").expect("report");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&root)
                .expect("metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o700);
        }
        drop(workspace);
        assert!(!root.exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_link_out_of_the_tree_is_removed_as_a_link() {
        let outside =
            private_directory(&std::env::temp_dir(), "vectispire-outside-").expect("outside");
        std::fs::write(outside.join("keep"), "x").expect("file");
        let workspace = Workspace::create().expect("workspace");
        std::os::unix::fs::symlink(&outside, workspace.root().join("link")).expect("link");
        drop(workspace);
        assert!(
            outside.join("keep").exists(),
            "the link's target was followed"
        );
        remove_tree(&outside);
    }
}
