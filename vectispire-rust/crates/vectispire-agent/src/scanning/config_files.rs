//! The scanners' own configuration files, taken out of the clone before any of them runs — Java's
//! `ScannerConfigurationFiles`.
//!
//! **The target does not configure its own audit.** checkov reads a `.checkov.yaml` or `.checkov.yml` in
//! its `-d` directory (skipped checks, and external checks whose Python it then runs), gitleaks a
//! `.gitleaksignore` beside the `--config` Vectispire forces, semgrep every `.semgrepignore` of the tree
//! despite `--no-git-ignore`. Each silenced what a fixture planted: exit 0, a clean report, an empty list
//! — which resolves the target's backlog of the type and passes the gate (decision 0007). None of the
//! three has a switch that turns the file off, so the files leave the clone, Vectispire's own copy made
//! for this scan.
//!
//! **The whole clone, links removed as links and never followed**, and a directory bearing one of the
//! names too: read as a configuration it would make the scanner fail rather than run.

use std::io;
use std::path::Path;

/// The names the pinned scanners read from the analysed tree.
pub const NAMES: [&str; 4] = [
    ".checkov.yaml",
    ".checkov.yml",
    ".gitleaksignore",
    ".semgrepignore",
];

/// Removes every file, link or directory bearing one of [`NAMES`] under `clone`, and says which —
/// relative to the clone, for the log.
///
/// # Errors
/// The tree could not be walked, or an entry could not be removed: the scan then fails rather than run
/// scanners the target may still configure. A directory that cannot be read may hold one of the files.
pub fn remove_from(clone: &Path) -> io::Result<Vec<String>> {
    let mut removed = Vec::new();
    walk(clone, clone, &mut removed)?;
    Ok(removed)
}

fn walk(clone: &Path, directory: &Path, removed: &mut Vec<String>) -> io::Result<()> {
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        // `file_type` does not follow a link: a link to a directory is an entry, never entered.
        let kind = entry.file_type()?;
        let configuration = NAMES.iter().any(|name| entry.file_name() == *name);
        if configuration {
            if kind.is_dir() {
                std::fs::remove_dir_all(&path)?;
            } else {
                std::fs::remove_file(&path)?;
            }
            removed.push(
                path.strip_prefix(clone)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .into_owned(),
            );
        } else if kind.is_dir() {
            walk(clone, &path, removed)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanning::workspace::{private_directory, remove_tree};

    #[test]
    fn every_scanner_configuration_leaves_the_clone_and_nothing_else() {
        let clone = private_directory(&std::env::temp_dir(), "vectispire-clone-").expect("clone");
        std::fs::create_dir_all(clone.join("a/b/.semgrepignore")).expect("dir named like one");
        std::fs::write(clone.join("a/b/.semgrepignore/inner"), "x").expect("inner");
        std::fs::write(clone.join(".gitleaksignore"), "x").expect("gitleaks");
        std::fs::write(clone.join("a/.checkov.yml"), "x").expect("checkov");
        std::fs::write(clone.join("a/.checkov.yaml.bak"), "x").expect("kept");
        std::fs::write(clone.join("keep.py"), "x").expect("kept");
        let outside =
            private_directory(&std::env::temp_dir(), "vectispire-outside-").expect("outside");
        std::fs::write(outside.join(".semgrepignore"), "x").expect("outside file");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                outside.join(".semgrepignore"),
                clone.join("a/.semgrepignore"),
            )
            .expect("link");
            std::os::unix::fs::symlink(&outside, clone.join("linked-dir")).expect("dir link");
        }
        let mut removed = remove_from(&clone).expect("removed");
        removed.sort();
        let mut expected = vec![".gitleaksignore", "a/.checkov.yml", "a/b/.semgrepignore"];
        #[cfg(unix)]
        expected.push("a/.semgrepignore");
        expected.sort_unstable();
        assert_eq!(removed, expected);
        assert!(clone.join("a/.checkov.yaml.bak").exists());
        assert!(clone.join("keep.py").exists());
        assert!(
            outside.join(".semgrepignore").exists(),
            "a link was followed out of the clone"
        );
        remove_tree(&clone);
        remove_tree(&outside);
    }
}
