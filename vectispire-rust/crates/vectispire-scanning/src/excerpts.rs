//! The `asvs-excerpts` step's walk (decision 0051 §4): every regular file of the scanned tree, in path order,
//! offered to the domain's [`Selection`] — which decides what is kept, so the built-in worker and an agent
//! keep the same lines of the same tree.
//!
//! Links are neither followed nor read, a file is read only through [`source_files::read_bounded`], and the
//! walk is bounded by entries and time like the census: a walk that stops at a bound **fails the step**
//! rather than reporting what it saw as the tree — a model shown half the code would answer for all of it.

use super::container::StepFailure;
use super::source_files;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use vectispire_domain::asvs_excerpts::{AsvsExcerpts, FILE_BYTES, Selection, skipped};

/// More than any real repository's files.
pub const MAX_ENTRIES: usize = 200_000;
pub const DEADLINE: Duration = Duration::from_secs(120);

/// The excerpts of the tree at `root`.
///
/// # Errors
/// A [`StepFailure`] labelled `asvs-excerpts` when the tree cannot be read or the walk hits a bound.
pub fn read(root: &Path) -> Result<AsvsExcerpts, StepFailure> {
    read_bounded(root, MAX_ENTRIES, Instant::now() + DEADLINE)
}

/// [`read`] with its bounds given.
///
/// # Errors
/// See [`read`].
pub fn read_bounded(
    root: &Path,
    max_entries: usize,
    give_up_at: Instant,
) -> Result<AsvsExcerpts, StepFailure> {
    let failed = |why: &str| StepFailure::of("asvs-excerpts", why);
    if !std::fs::symlink_metadata(root).is_ok_and(|m| m.is_dir()) {
        return Err(failed("The tree to read excerpts from is not there."));
    }
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    let mut pending: Vec<PathBuf> = vec![root.to_path_buf()];
    let mut seen = 0_usize;
    while let Some(directory) = pending.pop() {
        let entries = std::fs::read_dir(&directory)
            .map_err(|_| failed("A directory of the tree could not be listed."))?;
        for entry in entries {
            seen += 1;
            if seen > max_entries || Instant::now() > give_up_at {
                return Err(failed(
                    "The tree is larger than the excerpts' walk reads: no excerpt is reported rather than part of them.",
                ));
            }
            let entry = entry.map_err(|_| failed("A directory entry could not be read."))?;
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            let path = entry.path();
            let Ok(relative) = path.strip_prefix(root) else {
                continue;
            };
            let relative = relative
                .components()
                .map(|c| c.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            if skipped(&relative) {
                continue;
            }
            if kind.is_dir() {
                pending.push(path);
            } else if kind.is_file() {
                files.push((relative, path));
            }
        }
    }
    files.sort();
    let mut selection = Selection::new();
    for (relative, path) in files {
        let bytes = source_files::read_bounded(&path, FILE_BYTES as u64)
            .map_err(|_| failed("A file of the tree could not be read."))?;
        if let Some(text) = bytes.and_then(|b| String::from_utf8(b).ok()) {
            selection.offer(&relative, &text);
        }
    }
    Ok(selection.finish())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::{private_directory, remove_tree};

    #[test]
    fn the_walk_reads_files_in_path_order_and_never_through_a_link() {
        let dir = private_directory(&std::env::temp_dir(), "vectispire-excerpts-").expect("dir");
        std::fs::create_dir_all(dir.join("src")).expect("src");
        std::fs::write(dir.join("src/session.rs"), "cookie.set_http_only(true);\n").expect("write");
        std::fs::create_dir_all(dir.join("node_modules/x")).expect("nm");
        std::fs::write(dir.join("node_modules/x/session.js"), "session").expect("write");
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc", dir.join("src/etc")).expect("link");
        let read = read(&dir).expect("read");
        let v7 = read.chapter("V7").expect("V7");
        assert!(v7.excerpts.iter().all(|e| e.path == "src/session.rs"));
        assert!(
            read.chapters
                .iter()
                .flat_map(|c| &c.excerpts)
                .all(|e| !e.path.starts_with("src/etc"))
        );
        remove_tree(&dir);
    }

    #[test]
    fn a_walk_at_its_bound_fails_rather_than_reporting_part_of_the_tree() {
        let dir = private_directory(&std::env::temp_dir(), "vectispire-excerpts-").expect("dir");
        for n in 0..5 {
            std::fs::write(dir.join(format!("f{n}")), "x").expect("write");
        }
        assert!(read_bounded(&dir, 3, Instant::now() + DEADLINE).is_err());
        remove_tree(&dir);
    }
}
