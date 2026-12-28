//! The catalogue as the upstream's host serves it: one gzip member holding a tar archive, as `git archive`
//! writes it — what Java's fetcher read from a shallow clone's checkout (`RuleCatalogueFetcher.read`).
//!
//! **An archive, not a clone, and why.** Every outbound request goes through the pinned door
//! (`vectispire_server::pinned`), which speaks HTTP and nothing else; a git client opens its own connections
//! past the guard and its pin. An archive is one `GET` through that door. The commit it was cut from is the
//! one `git archive` records in its pax global header (`comment=<sha>`) — read from there, never inferred
//! from a name, and **refused when absent**: a set whose provenance cannot be stated is not imported.
//!
//! **Read as it inflates, bounded twice.** The archive's own bytes are bounded by the download; what they
//! inflate to is bounded here ([`MAX_INFLATED_BYTES`]), and what is kept of it — the rule files and the
//! licence — by Java's ceiling ([`MAX_KEPT_BYTES`]), counted on what is read, never on a declared size.
//!
//! **A regular file itself, never a link.** A link is something a commit can hold: Java read
//! `LICENSE -> /run/secrets/encryption_key` from its host until it refused links. Nothing here touches a
//! file system — an entry is bytes in the stream —, and a link entry is still left out whatever it names:
//! one standing for the licence leaves the catalogue without one, which [`super::licence_of`] refuses.

use super::{Entry, FetchFailure};
use crate::scan_evidence::gzip;

/// What is kept of the archive — the rule files and the licence: Java's `MAX_BYTES`, 128 MiB. Well above
/// the catalogue's real size and well below what would trouble the process.
pub const MAX_KEPT_BYTES: u64 = 128 * 1024 * 1024;

/// What the archive may inflate to: the upstream's tests and documentation are read past, not kept, but
/// they are still inflated. A gzip member of a few megabytes can stand for gigabytes.
pub const MAX_INFLATED_BYTES: u64 = 1024 * 1024 * 1024;

const BLOCK: usize = 512;

/// The commit the archive was cut from and its interesting files, the top-level directory stripped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Archive {
    pub commit: String,
    pub entries: Vec<Entry>,
}

/// Reads a `.tar.gz` as `git archive` writes it.
///
/// # Errors
/// [`FetchFailure`], in the words an operator reads: not gzip, not a tar, past a ceiling, or no commit.
pub fn read(member: &[u8]) -> Result<Archive, FetchFailure> {
    let mut reader = TarReader::default();
    gzip::inflate(member, MAX_INFLATED_BYTES, |chunk| reader.feed(chunk)).map_err(|refused| {
        reader.failure.clone().unwrap_or_else(|| match refused {
            gzip::NotGzip::TooLarge(_) => FetchFailure(format!(
                "The catalogue's archive inflates past {} MB; refusing to read it.",
                MAX_INFLATED_BYTES / 1024 / 1024
            )),
            other => FetchFailure(format!("The catalogue's archive is not readable: {other}.")),
        })
    })?;
    reader.finish()
}

/// What the stream is in the middle of.
#[derive(Debug, Default)]
enum Expect {
    #[default]
    Header,
    /// An entry's content: `remaining` bytes of it, then `padding` to the next block.
    Content {
        remaining: u64,
        padding: u64,
        kind: Kind,
    },
    /// The end-of-archive block was read; nothing after it is looked at.
    End,
}

#[derive(Debug)]
enum Kind {
    /// A file kept, under this path.
    Kept(String),
    /// A pax header, global (`g`) or for the next entry (`x`).
    Pax { global: bool },
    /// Read past: a directory, a link, a file nobody needs.
    Skipped,
}

#[derive(Debug, Default)]
struct TarReader {
    expect: Expect,
    /// An unfinished header, or the content of a kept file or a pax header.
    buffer: Vec<u8>,
    /// The path a pax `x` header names for the next entry.
    next_path: Option<String>,
    commit: Option<String>,
    entries: Vec<Entry>,
    kept: u64,
    failure: Option<FetchFailure>,
}

impl TarReader {
    fn feed(&mut self, mut chunk: &[u8]) {
        while !chunk.is_empty() && self.failure.is_none() {
            match self.step(chunk) {
                Ok(used) => chunk = &chunk[used..],
                Err(failure) => self.failure = Some(failure),
            }
        }
    }

    /// Consumes what it can of `chunk`, and says how much.
    fn step(&mut self, chunk: &[u8]) -> Result<usize, FetchFailure> {
        match &mut self.expect {
            Expect::End => Ok(chunk.len()),
            Expect::Header => {
                let wanted = BLOCK - self.buffer.len();
                let used = wanted.min(chunk.len());
                self.buffer.extend_from_slice(&chunk[..used]);
                if self.buffer.len() == BLOCK {
                    let header = std::mem::take(&mut self.buffer);
                    self.header(&header)?;
                }
                Ok(used)
            }
            Expect::Content {
                remaining,
                padding,
                kind,
            } => {
                let available = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
                if *remaining > 0 {
                    let used = usize::try_from((*remaining).min(available)).unwrap_or(chunk.len());
                    if !matches!(kind, Kind::Skipped) {
                        self.buffer.extend_from_slice(&chunk[..used]);
                    }
                    *remaining -= used as u64;
                    return Ok(used);
                }
                if *padding > 0 {
                    let used = usize::try_from((*padding).min(available)).unwrap_or(chunk.len());
                    *padding -= used as u64;
                    return Ok(used);
                }
                let kind = std::mem::replace(kind, Kind::Skipped);
                self.expect = Expect::Header;
                let content = std::mem::take(&mut self.buffer);
                self.close(kind, &content)?;
                Ok(0)
            }
        }
    }

    fn header(&mut self, header: &[u8]) -> Result<(), FetchFailure> {
        if header.iter().all(|&b| b == 0) {
            self.expect = Expect::End;
            return Ok(());
        }
        if !checksum_matches(header) {
            return Err(not_a_tar("a header's checksum does not match"));
        }
        let size = octal(&header[124..136]).ok_or_else(|| not_a_tar("a size is unreadable"))?;
        let padding = (BLOCK as u64 - size % BLOCK as u64) % BLOCK as u64;
        let kind = match header[156] {
            b'g' => Kind::Pax { global: true },
            b'x' => Kind::Pax { global: false },
            // A regular file: `0`, or NUL in the oldest writers.
            b'0' | 0 => {
                let named = self.next_path.take().unwrap_or_else(|| ustar_name(header));
                match without_top_directory(&named) {
                    Some(path) if is_interesting(path) => {
                        self.kept = self.kept.saturating_add(size);
                        if self.kept > MAX_KEPT_BYTES {
                            return Err(FetchFailure(format!(
                                "The catalogue exceeds {} MB; refusing to read it into memory.",
                                MAX_KEPT_BYTES / 1024 / 1024
                            )));
                        }
                        Kind::Kept(path.to_owned())
                    }
                    _ => Kind::Skipped,
                }
            }
            // A link (`1`, `2`), a directory, anything else: read past. A pax path named for it goes with it.
            _ => {
                self.next_path = None;
                Kind::Skipped
            }
        };
        self.expect = Expect::Content {
            remaining: size,
            padding,
            kind,
        };
        Ok(())
    }

    fn close(&mut self, kind: Kind, content: &[u8]) -> Result<(), FetchFailure> {
        match kind {
            Kind::Kept(path) => self.entries.push(Entry {
                path,
                content: String::from_utf8_lossy(content).into_owned(),
            }),
            Kind::Pax { global } => {
                for (key, value) in pax_records(content)? {
                    match (global, key) {
                        (true, "comment") => self.commit = Some(value.to_owned()),
                        (false, "path") => self.next_path = Some(value.to_owned()),
                        _ => {}
                    }
                }
            }
            Kind::Skipped => {}
        }
        Ok(())
    }

    fn finish(mut self) -> Result<Archive, FetchFailure> {
        if let Some(failure) = self.failure {
            return Err(failure);
        }
        // A last entry whose content ended exactly with the stream, without the end blocks.
        if let Expect::Content {
            remaining: 0,
            padding: 0,
            ..
        } = self.expect
        {
            self.step(&[])?;
        }
        match self.expect {
            Expect::End | Expect::Header if self.buffer.is_empty() => {}
            _ => return Err(not_a_tar("it ends in the middle of an entry")),
        }
        let commit = self
            .commit
            .map(|c| c.trim().to_ascii_lowercase())
            .filter(|c| super::is_commit(c))
            .ok_or_else(|| {
                FetchFailure(format!(
                    "The archive of {} names no commit; refusing rules whose provenance cannot be stated.",
                    super::UPSTREAM
                ))
            })?;
        // In the order of their paths, as Java's walk sorted them: the licence found first is the same one
        // whatever order the archive was written in.
        self.entries.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(Archive {
            commit,
            entries: self.entries,
        })
    }
}

fn not_a_tar(why: &str) -> FetchFailure {
    FetchFailure(format!("The catalogue's archive is not readable: {why}."))
}

/// POSIX's checksum: every byte of the header summed, the checksum field counted as spaces.
fn checksum_matches(header: &[u8]) -> bool {
    let sum: u64 = header
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            if (148..156).contains(&i) {
                32
            } else {
                u64::from(b)
            }
        })
        .sum();
    octal(&header[148..156]) == Some(sum)
}

/// An octal field, padded with spaces or NULs. A base-256 size (a file past 8 GiB) is refused: no rule
/// file is one.
fn octal(field: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(field).ok()?;
    let digits = text.trim_matches(|c: char| c == ' ' || c == '\0');
    if digits.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(digits, 8).ok()
}

/// `prefix/name`, as ustar splits a long path.
fn ustar_name(header: &[u8]) -> String {
    let field = |range: std::ops::Range<usize>| {
        let bytes = &header[range];
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        String::from_utf8_lossy(&bytes[..end]).into_owned()
    };
    let name = field(0..100);
    let prefix = if &header[257..262] == b"ustar" {
        field(345..500)
    } else {
        String::new()
    };
    if prefix.is_empty() {
        name
    } else {
        format!("{prefix}/{name}")
    }
}

/// A pax header's records: `<length> <key>=<value>\n`, the length counting the whole record.
fn pax_records(content: &[u8]) -> Result<Vec<(&str, &str)>, FetchFailure> {
    let text = std::str::from_utf8(content).map_err(|_| not_a_tar("a pax header is not UTF-8"))?;
    let mut records = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let (length, _) = rest
            .split_once(' ')
            .ok_or_else(|| not_a_tar("a pax record has no length"))?;
        let length: usize = length
            .parse()
            .map_err(|_| not_a_tar("a pax record's length is unreadable"))?;
        let record = rest
            .get(..length)
            .filter(|r| r.ends_with('\n'))
            .ok_or_else(|| not_a_tar("a pax record is cut short"))?;
        let (_, pair) = record[..length - 1]
            .split_once(' ')
            .ok_or_else(|| not_a_tar("a pax record has no length"))?;
        let (key, value) = pair
            .split_once('=')
            .ok_or_else(|| not_a_tar("a pax record has no value"))?;
        records.push((key, value));
        rest = &rest[length..];
    }
    Ok(records)
}

/// The path inside the repository: `git archive` puts every file under one directory, `<repo>-<ref>/`.
fn without_top_directory(path: &str) -> Option<&str> {
    path.split_once('/')
        .map(|(_, inside)| inside)
        .filter(|inside| !inside.is_empty() && !inside.ends_with('/'))
}

/// Rule files and the licence. Everything else is tests, CI and documentation.
fn is_interesting(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path).to_lowercase();
    name.ends_with(".yaml") || name.ends_with(".yml") || name.starts_with("license")
}

#[cfg(test)]
pub(crate) mod tests;
