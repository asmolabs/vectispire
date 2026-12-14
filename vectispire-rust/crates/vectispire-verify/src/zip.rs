//! The archive read once, every entry hashed as it is inflated — through the domain's bounded reader, which
//! counts what comes out of the inflater rather than believing a header.

use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use vectispire_domain::imports::zip::{Archive, Counter, Unreadable};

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
    loop {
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
        archive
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
    Ok(entries)
}
