//! The archive read once, every entry hashed as it is inflated — through the domain's bounded reader, which
//! counts what comes out of the inflater rather than believing a header.
//!
//! **Then the central directory, held to the entries just read.** This reader walks the local headers; `unzip`,
//! a file manager and every library that opens an archive by name walk the central directory instead. An
//! archive whose directory names other bytes than the ones verified here would be "valid" on this side and
//! hand the auditor something else on theirs — so the directory must list exactly the entries read, each at
//! its offset with its CRC and sizes, and the end record must close the file: nothing between the last entry
//! and the directory, nothing in it that was not read, nothing after it, no comment to hide bytes in.

use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use vectispire_domain::imports::zip::{Archive, Counter, Read, Unreadable};

/// An entry kept in memory when it is at most this large: the manifests, signatures, the audit log. A larger
/// one — a scanner's raw output — is hashed and counted, never held.
const KEPT: u64 = 256 * 1024 * 1024;
/// No entry of a Vectispire document inflates past this (a raw output is capped well below it).
const ENTRY_CEILING: u64 = 4 * 1024 * 1024 * 1024;

#[derive(Debug)]
pub(crate) struct Entry {
    pub(crate) name: String,
    pub(crate) sha256: String,
    pub(crate) size: u64,
    pub(crate) content: Option<Vec<u8>>,
}

/// Why the archive did not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Failure {
    /// Not a zip at all: the input is something else.
    NotAnArchive,
    /// A zip that does not read to its end — a CRC, a size or a header that does not hold: altered or damaged.
    Damaged(String),
    /// Two entries of one name: a reader would see one and a verifier the other.
    Duplicate(String),
    /// The entries read, and a central directory that does not describe them: another reader would open
    /// something else than what was verified.
    Directory(String),
}

struct Hashing {
    digest: Sha256,
    size: u64,
    kept: Option<Vec<u8>>,
}

struct TooLarge;

impl Counter<TooLarge> for Hashing {
    fn spend(&mut self, bytes: &[u8]) -> Result<(), TooLarge> {
        self.size += bytes.len() as u64;
        if self.size > ENTRY_CEILING {
            return Err(TooLarge);
        }
        self.digest.update(bytes);
        if let Some(kept) = &mut self.kept {
            if self.size > KEPT {
                self.kept = None;
            } else {
                kept.extend_from_slice(bytes);
            }
        }
        Ok(())
    }
}

/// Every entry of `bytes`, in order.
pub(crate) fn entries(bytes: &[u8]) -> Result<Vec<Entry>, Failure> {
    if !bytes.starts_with(b"PK\x03\x04") {
        return Err(Failure::NotAnArchive);
    }
    let mut archive = Archive::new(bytes);
    let mut names = BTreeSet::new();
    let mut entries = Vec::new();
    let mut listed = Vec::new();
    loop {
        let offset = archive.position();
        let header = match archive.next_header::<TooLarge>() {
            Ok(Some(header)) => header,
            Ok(None) => break,
            Err(_) => {
                return Err(Failure::Damaged(format!(
                    "the entry after {} has a header that does not read",
                    entries
                        .last()
                        .map_or("the start".to_owned(), |e: &Entry| e.name.clone())
                )));
            }
        };
        if !names.insert(header.name.clone()) {
            return Err(Failure::Duplicate(header.name));
        }
        let mut counter = Hashing {
            digest: Sha256::new(),
            size: 0,
            kept: Some(Vec::new()),
        };
        let read = archive
            .read_entry(&header, &mut counter)
            .map_err(|failure| {
                Failure::Damaged(match failure {
                    Unreadable::Refused(TooLarge) => {
                        format!("{} inflates past {ENTRY_CEILING} bytes", header.name)
                    }
                    Unreadable::Truncated => format!("{} is cut short", header.name),
                    Unreadable::Malformed => {
                        format!("{} does not match its CRC or its size", header.name)
                    }
                })
            })?;
        listed.push(Listed {
            name: header.name.clone(),
            offset,
            stored: header.is_stored(),
            read,
        });
        entries.push(Entry {
            name: header.name,
            sha256: hex::encode(counter.digest.finalize()),
            size: counter.size,
            content: counter.kept,
        });
    }
    if entries.is_empty() {
        return Err(Failure::Damaged("the archive holds no entry".to_owned()));
    }
    directory(bytes, archive.position(), &listed).map_err(Failure::Directory)?;
    Ok(entries)
}

/// What the central directory must say of one entry.
struct Listed {
    name: String,
    offset: usize,
    stored: bool,
    read: Read,
}

const CENTRAL_HEADER: u32 = 0x0201_4b50;
const END_RECORD: u32 = 0x0605_4b50;
const ZIP64_END_RECORD: u32 = 0x0606_4b50;
/// A central record before its name, and the end record before its comment.
const CENTRAL_FIXED: usize = 46;
const END_FIXED: usize = 22;

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// The central directory starting at `start` — where the entries ended — lists `listed` and nothing else,
/// and the end record after it closes the file. The refusal, in words an auditor can act on.
///
/// ZIP64 is refused, not read: no document this platform writes reaches 4 GiB or 65 535 entries
/// (`document_zip` writes neither form), and a second directory format would be a second place to hide in.
fn directory(bytes: &[u8], start: usize, listed: &[Listed]) -> Result<(), String> {
    let cut = || "the central directory is cut short".to_owned();
    let mut at = start;
    for entry in listed {
        match u32_at(bytes, at) {
            Some(CENTRAL_HEADER) => {}
            Some(END_RECORD) => {
                return Err(format!(
                    "the central directory does not list {}: another reader would not see it",
                    entry.name
                ));
            }
            _ if at == start => {
                return Err(
                    "bytes that are neither an entry nor the central directory follow the last entry"
                        .to_owned(),
                );
            }
            _ => return Err(cut()),
        }
        let field16 = |offset| u16_at(bytes, at + offset).ok_or_else(cut);
        let field32 = |offset| u32_at(bytes, at + offset).ok_or_else(cut);
        let method = field16(10)?;
        let crc = field32(16)?;
        let compressed = field32(20)?;
        let size = field32(24)?;
        let name_length = usize::from(field16(28)?);
        let extra_length = usize::from(field16(30)?);
        let comment_length = usize::from(field16(32)?);
        let disk = field16(34)?;
        let offset = field32(42)?;
        let name = bytes
            .get(at + CENTRAL_FIXED..at + CENTRAL_FIXED + name_length)
            .ok_or_else(cut)?;
        if name != entry.name.as_bytes() {
            return Err(format!(
                "the central directory names {} where the archive holds {}",
                String::from_utf8_lossy(name),
                entry.name
            ));
        }
        let describes = u64::from(offset) == entry.offset as u64
            && u64::from(compressed) == entry.read.compressed
            && u64::from(size) == entry.read.size
            && crc == entry.read.crc
            && (method == 0) == entry.stored
            && disk == 0;
        if !describes {
            return Err(format!(
                "the central directory describes {} otherwise than the archive holds it",
                entry.name
            ));
        }
        if comment_length != 0 {
            return Err(format!(
                "{} carries a comment in the central directory",
                entry.name
            ));
        }
        at += CENTRAL_FIXED + name_length + extra_length;
    }
    match u32_at(bytes, at) {
        Some(END_RECORD) => {}
        Some(CENTRAL_HEADER) => {
            let name_length = usize::from(u16_at(bytes, at + 28).ok_or_else(cut)?);
            let name = bytes
                .get(at + CENTRAL_FIXED..at + CENTRAL_FIXED + name_length)
                .ok_or_else(cut)?;
            return Err(format!(
                "the central directory lists {}, which is not among the entries read",
                String::from_utf8_lossy(name)
            ));
        }
        Some(ZIP64_END_RECORD) => {
            return Err("a ZIP64 archive is not one this verifier reads".to_owned());
        }
        _ => return Err(cut()),
    }
    let field16 = |offset| u16_at(bytes, at + offset).ok_or_else(cut);
    let field32 = |offset| u32_at(bytes, at + offset).ok_or_else(cut);
    let closes = field16(4)? == 0
        && field16(6)? == 0
        && usize::from(field16(8)?) == listed.len()
        && usize::from(field16(10)?) == listed.len()
        && field32(12)? as usize == at - start
        && field32(16)? as usize == start;
    if !closes {
        return Err(
            "the end record does not describe the central directory the archive holds".to_owned(),
        );
    }
    if field16(20)? != 0 || bytes.len() != at + END_FIXED {
        return Err("bytes follow the end of the archive".to_owned());
    }
    Ok(())
}
