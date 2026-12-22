//! The audit mirror as a file — Java's `FileAuditMirror` (`VECTISPIRE_AUDIT_MIRROR`): one JSON object per
//! line, appended, never rewritten.
//!
//! **NDJSON, not a JSON array**: an array has to be closed, so every append would rewrite the end of the
//! file, and a process killed mid-write would leave a document no parser reads — an audit copy destroyed by
//! a restart. A truncated last line costs one entry, and every log collector ships the format as it is.
//!
//! **Opened at each append**: a long-lived handle keeps writing into a file log rotation has moved, and the
//! current one stays empty. **One write for the line and its terminator**: two could interleave with
//! another instance's, and a corrupt line in an integrity copy is indistinguishable from tampering.

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use vectispire_domain::audit_mirror::{MirroredEntry, entry_hash_of};
use vectispire_storage::audit::Mirror;

/// The file, created with its directory at the first entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileMirror {
    path: PathBuf,
}

/// The mirror could not be read at all: the verification fails rather than report "nothing missing".
#[derive(Debug, thiserror::Error)]
#[error("The audit mirror at {path} could not be read: {cause}")]
pub(crate) struct MirrorUnreadable {
    path: String,
    cause: std::io::Error,
}

impl FileMirror {
    /// `VECTISPIRE_AUDIT_MIRROR`, trimmed: blank is no mirror — off unless configured, and said so by the
    /// verification, since writing to a default path fails on a read-only container filesystem.
    #[must_use]
    pub fn configured(setting: Option<&str>) -> Option<Self> {
        setting
            .map(str::trim)
            .filter(|path| !path.is_empty())
            .map(|path| Self {
                path: PathBuf::from(path),
            })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn write(&self, entry: &MirroredEntry) -> std::io::Result<()> {
        if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            // An operator pointing the mirror under a volume need not create the directory first; failing
            // on the first entry is the worst moment to find that out.
            fs::create_dir_all(parent)?;
        }
        let mut line = entry.line();
        line.push('\n');
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?
            .write_all(line.as_bytes())
    }

    /// Every entry hash the file holds, in the order written. No file yet is not an error: a mirror freshly
    /// configured has none until its first entry, and "the mirror holds nothing" is then true. A line that
    /// is no entry is skipped — the counts then differ from the table's, which is the finding.
    pub(crate) fn entry_hashes(&self) -> Result<Vec<String>, MirrorUnreadable> {
        let unreadable = |cause| MirrorUnreadable {
            path: self.path.display().to_string(),
            cause,
        };
        let file = match fs::File::open(&self.path) {
            Ok(file) => file,
            Err(missing) if missing.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(other) => return Err(unreadable(other)),
        };
        let mut hashes = Vec::new();
        for line in BufReader::new(file).lines() {
            let line = line.map_err(unreadable)?;
            match entry_hash_of(&line) {
                Some(hash) => hashes.push(hash),
                None if !line.trim().is_empty() => {
                    tracing::warn!(path = %self.path.display(), "a line of the audit mirror could not be read as an audit entry");
                }
                None => {}
            }
        }
        Ok(hashes)
    }
}

impl Mirror for FileMirror {
    /// Never fails onwards: logged loudly, and the verification shows the entry as in the table and not in
    /// the mirror — the honest description of what happened.
    fn append(&self, entry: &MirroredEntry) -> bool {
        match self.write(entry) {
            Ok(()) => true,
            Err(error) => {
                tracing::error!(entry = %entry.id, path = %self.path.display(), %error, "an audit entry could not be mirrored");
                false
            }
        }
    }
}
