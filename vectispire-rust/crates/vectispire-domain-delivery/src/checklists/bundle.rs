//! A revision's bundle — decision 0051 §7: its document, every evidence file, its measurements, optionally
//! the model exchanges behind its accepted suggestions, and a signed manifest, in one zip **written as a
//! stream**, its size stated before the first byte.
//!
//! **Stored, not deflated, and framed here.** An evidence file is 25 MB at most but a revision holds any
//! number of them: the archive is never assembled in memory, one file at a time is read, its CRC taken, and
//! its bytes written behind its header. Without compression every entry's size is known before it is read
//! (`t_checklist_evidence.file_size`), so the whole archive's length is, and a client can refuse it.
//!
//! **The same bytes every time**, apart from the manifest's signature: entries in a fixed order, each dated
//! 1980-02-01 00:00 as [`super::document_zip`] dates them, names in UTF-8. No ZIP64: a bundle past 4 GiB or
//! 65,535 entries is refused rather than written in a form some readers cannot open.

/// The DOS date of 1980-02-01, as `document_zip` writes it.
const DOS_DATE: u16 = 0x0041;
const DOS_TIME: u16 = 0;
const UTF8_NAMES: u16 = 0x0800;
const LOCAL: u32 = 0x0403_4b50;
const CENTRAL: u32 = 0x0201_4b50;
const END: u32 = 0x0605_4b50;
const VERSION: u16 = 20;

/// The fixed part of a local header, and of a central entry.
const LOCAL_FIXED: u64 = 30;
const CENTRAL_FIXED: u64 = 46;
const END_FIXED: u64 = 22;

/// An entry as planned: its name and its size, known before it is read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Planned {
    pub name: String,
    pub size: u64,
}

/// Why a bundle is not written.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct TooLarge(pub String);

/// The archive's length for these entries, in this order.
///
/// # Errors
/// [`TooLarge`] past what a zip without ZIP64 holds.
pub fn length(entries: &[Planned]) -> Result<u64, TooLarge> {
    if entries.len() > usize::from(u16::MAX) {
        return Err(TooLarge(format!(
            "The revision's bundle would hold {} files; one bundle holds 65,535 at most.",
            entries.len()
        )));
    }
    let total = entries
        .iter()
        .map(|e| LOCAL_FIXED + CENTRAL_FIXED + 2 * e.name.len() as u64 + e.size)
        .sum::<u64>()
        + END_FIXED;
    if total > u64::from(u32::MAX) || entries.iter().any(|e| e.size > u64::from(u32::MAX)) {
        return Err(TooLarge(format!(
            "The revision's bundle would weigh {total} bytes; one bundle weighs 4 GiB at most."
        )));
    }
    Ok(total)
}

fn u16_of(value: usize) -> u16 {
    u16::try_from(value).unwrap_or(u16::MAX)
}

fn u32_of(value: u64) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

/// What the central directory keeps of an entry written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    pub name: String,
    pub crc32: u32,
    pub size: u64,
    pub offset: u64,
}

/// The local header of a stored entry whose content has this CRC and size.
#[must_use]
pub fn local_header(name: &str, crc32: u32, size: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(30 + name.len());
    out.extend_from_slice(&LOCAL.to_le_bytes());
    out.extend_from_slice(&VERSION.to_le_bytes());
    out.extend_from_slice(&UTF8_NAMES.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes()); // stored
    out.extend_from_slice(&DOS_TIME.to_le_bytes());
    out.extend_from_slice(&DOS_DATE.to_le_bytes());
    out.extend_from_slice(&crc32.to_le_bytes());
    out.extend_from_slice(&u32_of(size).to_le_bytes());
    out.extend_from_slice(&u32_of(size).to_le_bytes());
    out.extend_from_slice(&u16_of(name.len()).to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out
}

/// The central directory and its end record, for the entries written in order.
#[must_use]
pub fn central_directory(written: &[Written]) -> Vec<u8> {
    let mut out = Vec::new();
    let start = written
        .last()
        .map_or(0, |w| w.offset + LOCAL_FIXED + w.name.len() as u64 + w.size);
    for w in written {
        out.extend_from_slice(&CENTRAL.to_le_bytes());
        out.extend_from_slice(&VERSION.to_le_bytes());
        out.extend_from_slice(&VERSION.to_le_bytes());
        out.extend_from_slice(&UTF8_NAMES.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&DOS_TIME.to_le_bytes());
        out.extend_from_slice(&DOS_DATE.to_le_bytes());
        out.extend_from_slice(&w.crc32.to_le_bytes());
        out.extend_from_slice(&u32_of(w.size).to_le_bytes());
        out.extend_from_slice(&u32_of(w.size).to_le_bytes());
        out.extend_from_slice(&u16_of(w.name.len()).to_le_bytes());
        out.extend_from_slice(&[0; 12]); // extra, comment, disk, internal, external (4)
        out.extend_from_slice(&u32_of(w.offset).to_le_bytes());
        out.extend_from_slice(w.name.as_bytes());
    }
    let size = out.len() as u64;
    out.extend_from_slice(&END.to_le_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&u16_of(written.len()).to_le_bytes());
    out.extend_from_slice(&u16_of(written.len()).to_le_bytes());
    out.extend_from_slice(&u32_of(size).to_le_bytes());
    out.extend_from_slice(&u32_of(start).to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out
}

/// The whole archive at once — for a test, and for a caller whose entries are all in memory.
#[must_use]
pub fn write_all(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut written = Vec::new();
    for (name, bytes) in entries {
        let crc32 = crc32fast::hash(bytes);
        written.push(Written {
            name: name.clone(),
            crc32,
            size: bytes.len() as u64,
            offset: out.len() as u64,
        });
        out.extend(local_header(name, crc32, bytes.len() as u64));
        out.extend_from_slice(bytes);
    }
    out.extend(central_directory(&written));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_length_is_known_before_writing_and_the_archive_reads_back() {
        let entries = vec![
            ("document/checklist.json".to_owned(), b"{}".to_vec()),
            ("evidence/abc".to_owned(), vec![7; 1000]),
            ("manifest.json".to_owned(), b"{\"files\":[]}".to_vec()),
        ];
        let planned: Vec<Planned> = entries
            .iter()
            .map(|(n, b)| Planned {
                name: n.clone(),
                size: b.len() as u64,
            })
            .collect();
        let archive = write_all(&entries);
        assert_eq!(length(&planned), Ok(archive.len() as u64));
        let read = super::super::document_zip::entries(&archive).expect("a zip");
        assert_eq!(read, entries);
        assert_eq!(write_all(&entries), archive, "the same bytes every time");
    }

    #[test]
    fn a_bundle_past_four_gibibytes_is_refused() {
        let planned = vec![Planned {
            name: "a".into(),
            size: u64::from(u32::MAX),
        }];
        assert!(length(&planned).is_err());
    }
}
