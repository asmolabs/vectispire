//! Reading a file of the repository under analysis in this process — Java's `SourceFiles`.
//!
//! **The content is the author's, and so is its shape.** The scanners in containers are bounded by the
//! container; the manifest reader and the API discovery run here. A committed `a.js -> /dev/zero` never
//! reached the end of its file, a `package.json -> /etc/…` read a host file into the recorded version,
//! and a 1 GB source file filled the heap. So a file is read only if it is a regular file *itself* — not
//! through a link — and only up to [`MAX_BYTES`], a bound also held while reading: the file can grow
//! between the check and the read.

use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// Larger than any manifest or source file worth parsing; smaller than any heap.
pub const MAX_BYTES: u64 = 2 * 1024 * 1024;

/// A regular file, not reached through a link.
#[must_use]
pub fn is_regular_file(file: &Path) -> bool {
    std::fs::symlink_metadata(file).is_ok_and(|metadata| metadata.file_type().is_file())
}

/// Whether a walk should read this entry at all — the walk's metadata does not follow links.
#[must_use]
pub fn is_readable(metadata: &std::fs::Metadata) -> bool {
    metadata.file_type().is_file() && metadata.len() <= MAX_BYTES
}

/// The file's bytes, or `None` when it is absent, a link, not a regular file, or too large.
///
/// **The entry checked is the entry read**: the file opened is compared with the one examined, by
/// device and inode, so a link swapped in between is refused rather than followed.
///
/// # Errors
/// A regular file of acceptable size that cannot be read.
pub fn read_bytes(file: &Path) -> io::Result<Option<Vec<u8>>> {
    read_bounded(file, MAX_BYTES)
}

/// [`read_bytes`] as UTF-8 text, malformed sequences replaced as Java's decoder replaces them.
///
/// # Errors
/// See [`read_bytes`].
pub fn read_text(file: &Path) -> io::Result<Option<String>> {
    Ok(read_bytes(file)?.map(|bytes| String::from_utf8_lossy(&bytes).into_owned()))
}

/// A regular file of at most `ceiling` bytes, not through a link; `None` otherwise.
///
/// # Errors
/// The file could not be opened or read.
pub fn read_bounded(file: &Path, ceiling: u64) -> io::Result<Option<Vec<u8>>> {
    let examined = match std::fs::symlink_metadata(file) {
        Ok(metadata) => metadata,
        Err(absent) if absent.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(other) => return Err(other),
    };
    if !examined.file_type().is_file() || examined.len() > ceiling {
        return Ok(None);
    }
    let opened = std::fs::File::open(file)?;
    if !same_file(&examined, &opened.metadata()?) {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    opened.take(ceiling + 1).read_to_end(&mut bytes)?;
    Ok((u64::try_from(bytes.len()).unwrap_or(u64::MAX) <= ceiling).then_some(bytes))
}

#[cfg(unix)]
fn same_file(examined: &std::fs::Metadata, opened: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    opened.file_type().is_file() && examined.dev() == opened.dev() && examined.ino() == opened.ino()
}

#[cfg(not(unix))]
fn same_file(_: &std::fs::Metadata, opened: &std::fs::Metadata) -> bool {
    opened.file_type().is_file()
}

/// Why the directory a scan is limited to cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum WithinError {
    /// The syntax rule refused it — `RepositorySubPath`'s sentence.
    #[error("{0}")]
    Refused(#[from] vectispire_domain::target_admin::TargetInputError),
    #[error("The sub-path \"{0}\" leads outside the repository.")]
    Outside(String),
    #[error("The clone could not be resolved.")]
    Unresolvable(#[source] io::Error),
}

/// The directory a scan is limited to, **proven to lie inside the clone** — the syntax rule first, then
/// the file system's answer: a directory of the repository may itself be a link (`docs -> /`), and only
/// the real path says where it leads. An absent one is returned as it is: not a way out, and the
/// caller's refusal to make.
///
/// # Errors
/// See [`WithinError`].
pub fn within(source: &Path, sub_path: &str) -> Result<PathBuf, WithinError> {
    let relative = normalized_sub_path(sub_path)?;
    let root = source.canonicalize().map_err(WithinError::Unresolvable)?;
    let candidate = if relative.is_empty() {
        root.clone()
    } else {
        root.join(&relative)
    };
    if std::fs::symlink_metadata(&candidate).is_err() {
        return Ok(candidate);
    }
    let real = candidate
        .canonicalize()
        .map_err(WithinError::Unresolvable)?;
    if !real.starts_with(&root) {
        return Err(WithinError::Outside(relative));
    }
    Ok(real)
}

/// `RepositorySubPath.normalize`: trimmed, its trailing slashes removed, `""` for the whole tree — or the
/// rule it breaks, in Java's words.
///
/// # Errors
/// [`vectispire_domain::target_admin::TargetInputError`] naming the rule broken.
pub fn normalized_sub_path(
    sub_path: &str,
) -> Result<String, vectispire_domain::target_admin::TargetInputError> {
    vectispire_domain::target_admin::sub_path(sub_path).map(Option::unwrap_or_default)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::{private_directory, remove_tree};

    #[test]
    fn a_link_and_an_oversized_file_are_not_read() {
        let dir = private_directory(&std::env::temp_dir(), "vectispire-source-").expect("dir");
        std::fs::write(dir.join("small.txt"), "hello").expect("small");
        std::fs::write(dir.join("big.txt"), vec![b'a'; 11]).expect("big");
        assert_eq!(
            read_bytes(&dir.join("small.txt")).expect("read"),
            Some(b"hello".to_vec())
        );
        assert_eq!(read_bounded(&dir.join("big.txt"), 10).expect("read"), None);
        assert_eq!(read_bytes(&dir.join("absent")).expect("read"), None);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.join("small.txt"), dir.join("link")).expect("link");
            assert_eq!(read_bytes(&dir.join("link")).expect("read"), None);
            assert!(!is_regular_file(&dir.join("link")));
        }
        remove_tree(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_sub_path_leading_out_of_the_clone_is_refused() {
        let dir = private_directory(&std::env::temp_dir(), "vectispire-within-").expect("dir");
        let source = dir.join("source");
        std::fs::create_dir_all(source.join("services/api")).expect("tree");
        std::os::unix::fs::symlink("/", source.join("docs")).expect("link");
        assert!(
            within(&source, "services/api")
                .expect("inside")
                .ends_with("services/api")
        );
        assert!(within(&source, "services/api/").is_ok());
        assert!(matches!(
            within(&source, "docs"),
            Err(WithinError::Outside(_))
        ));
        assert!(matches!(
            within(&source, "../x"),
            Err(WithinError::Refused(_))
        ));
        assert!(matches!(
            within(&source, "/etc"),
            Err(WithinError::Refused(_))
        ));
        assert!(
            within(&source, "absent").is_ok(),
            "absent is the caller's to refuse"
        );
        remove_tree(&dir);
    }
}
