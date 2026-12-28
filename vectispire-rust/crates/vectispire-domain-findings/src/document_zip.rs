//! A zip written the same way every time — Java's `DocumentZip`: the entries in the order given, each
//! dated 1980-02-01 00:00 (a local date-time, no time zone involved), no extra field, no comment, names in
//! UTF-8 (flag bit 11, as `ZipOutputStream` sets it). One revision renders to the same bytes today and next
//! year *on this build*.
//!
//! **Not Java's bytes.** The JVM deflates through zlib, this through `miniz_oxide`: the same entries
//! compress to different, equally valid streams, so a zip is never compared across the two. What a
//! signature or a digest covers is the entries' content — `checklist.json`, `export.json`, each detached
//! `.sig` signing the part it names — which both produce from the same rows; the archive around them is
//! a container (ARCHITECTURE.md, "Differences with Java").

/// The DOS date of 1980-02-01: `(1980 − 1980) << 9 | 2 << 5 | 1`.
const DOS_DATE: u16 = 0x0041;
const DOS_TIME: u16 = 0;
/// Names are UTF-8.
const UTF8_NAMES: u16 = 0x0800;
/// zlib's default level, `Deflater.DEFAULT_COMPRESSION`.
const LEVEL: u8 = 6;

/// An entry to write. `stored` keeps it uncompressed, as its source archive had it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub bytes: Vec<u8>,
    pub stored: bool,
    pub directory: bool,
    /// `bytes` are already a raw deflate stream of a content this CRC-32 and size describe — a gzip
    /// member's body, written as it is: a scan's evidence carries outputs of hundreds of megabytes once
    /// inflated, which the archive never holds inflated (`scan_evidence_bundle`).
    pub deflated: Option<Deflated>,
}

/// What a raw deflate stream inflates to, as its gzip trailer and the inflation that checked it say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deflated {
    pub crc32: u32,
    pub size: u32,
}

impl Entry {
    /// A file, deflated.
    #[must_use]
    pub fn of(name: impl Into<String>, bytes: Vec<u8>) -> Self {
        Self {
            name: name.into(),
            bytes,
            stored: false,
            directory: false,
            deflated: None,
        }
    }

    /// A file whose `deflate` stream was compressed elsewhere, written without inflating it.
    #[must_use]
    pub fn deflated(name: impl Into<String>, deflate: Vec<u8>, inflated: Deflated) -> Self {
        Self {
            name: name.into(),
            bytes: deflate,
            stored: false,
            directory: false,
            deflated: Some(inflated),
        }
    }
}

/// The archive's bytes.
#[must_use]
pub fn write(entries: &[Entry]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for entry in entries {
        let stored = entry.deflated.is_none() && (entry.stored || entry.directory);
        let (data, crc, size) = match entry.deflated {
            Some(inflated) => (entry.bytes.clone(), inflated.crc32, inflated.size),
            None if stored => (
                entry.bytes.clone(),
                crc32fast::hash(&entry.bytes),
                u32::try_from(entry.bytes.len()).unwrap_or(u32::MAX),
            ),
            None => (
                miniz_oxide::deflate::compress_to_vec(&entry.bytes, LEVEL),
                crc32fast::hash(&entry.bytes),
                u32::try_from(entry.bytes.len()).unwrap_or(u32::MAX),
            ),
        };
        let (method, version): (u16, u16) = if stored { (0, 10) } else { (8, 20) };
        let offset = u32::try_from(out.len()).unwrap_or(u32::MAX);
        let name = entry.name.as_bytes();
        let sizes = [u32::try_from(data.len()).unwrap_or(u32::MAX), size];
        let name_length = u16::try_from(name.len()).unwrap_or(u16::MAX);

        out.extend_from_slice(&0x0403_4b50_u32.to_le_bytes());
        out.extend_from_slice(&version.to_le_bytes());
        out.extend_from_slice(&UTF8_NAMES.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&DOS_TIME.to_le_bytes());
        out.extend_from_slice(&DOS_DATE.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&sizes[0].to_le_bytes());
        out.extend_from_slice(&sizes[1].to_le_bytes());
        out.extend_from_slice(&name_length.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(&data);

        central.extend_from_slice(&0x0201_4b50_u32.to_le_bytes());
        central.extend_from_slice(&version.to_le_bytes());
        central.extend_from_slice(&version.to_le_bytes());
        central.extend_from_slice(&UTF8_NAMES.to_le_bytes());
        central.extend_from_slice(&method.to_le_bytes());
        central.extend_from_slice(&DOS_TIME.to_le_bytes());
        central.extend_from_slice(&DOS_DATE.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&sizes[0].to_le_bytes());
        central.extend_from_slice(&sizes[1].to_le_bytes());
        central.extend_from_slice(&name_length.to_le_bytes());
        // Extra, comment, disk, internal and external attributes.
        central.extend_from_slice(&[0_u8; 12]);
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name);
    }
    let central_offset = u32::try_from(out.len()).unwrap_or(u32::MAX);
    let central_size = u32::try_from(central.len()).unwrap_or(u32::MAX);
    let count = u16::try_from(entries.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
    out.extend_from_slice(&[0_u8; 4]);
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&central_size.to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out
}

/// The content of the entry `name` of an archive this module (or Java's `DocumentZip`) wrote — how the
/// project export reads back a signed package's `checklist.json`. `None` when the archive holds no such
/// entry or cannot be read.
#[must_use]
pub fn read_entry(archive: &[u8], name: &str) -> Option<Vec<u8>> {
    use crate::imports::zip::Archive;
    let mut zip = Archive::new(archive);
    while let Ok(Some(header)) = zip.next_header::<()>() {
        let mut collected = Collect(Vec::new());
        zip.read_entry(&header, &mut collected).ok()?;
        if header.name == name {
            return Some(collected.0);
        }
    }
    None
}

/// Every entry of an archive this module (or Java's `DocumentZip`) wrote, in its order: name and content.
/// `None` when it cannot be read.
#[must_use]
pub fn entries(archive: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    use crate::imports::zip::Archive;
    let mut zip = Archive::new(archive);
    let mut found = Vec::new();
    while let Some(header) = zip.next_header::<()>().ok()? {
        let mut collected = Collect(Vec::new());
        zip.read_entry(&header, &mut collected).ok()?;
        found.push((header.name, collected.0));
    }
    Some(found)
}

/// An entry's bytes, bounded: a package this platform wrote holds nothing near the bound.
struct Collect(Vec<u8>);

/// The most an entry read back may inflate to: the project export's own bound on its JSON.
const READ_LIMIT: usize = 64 * 1024 * 1024;

impl crate::imports::zip::Counter<()> for Collect {
    fn spend(&mut self, bytes: &[u8]) -> Result<(), ()> {
        if self.0.len() + bytes.len() > READ_LIMIT {
            return Err(());
        }
        self.0.extend_from_slice(bytes);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_entries_write_the_same_bytes_and_read_back() {
        let entries = [
            Entry::of("checklist.json", b"{ }".to_vec()),
            Entry {
                name: "xl/media/a.bin".to_owned(),
                bytes: vec![1, 2, 3],
                stored: true,
                directory: false,
                deflated: None,
            },
        ];
        let first = write(&entries);
        assert_eq!(first, write(&entries));
        assert_eq!(
            read_entry(&first, "checklist.json").as_deref(),
            Some(&b"{ }"[..])
        );
        assert_eq!(
            read_entry(&first, "xl/media/a.bin").as_deref(),
            Some(&[1_u8, 2, 3][..])
        );
        assert_eq!(read_entry(&first, "missing"), None);
        assert_eq!(&first[10..14], &[0, 0, 0x41, 0], "dated 1980-02-01 00:00");
    }
}
