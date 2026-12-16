//! The one file a bounded output holds, read out of the tar archive the daemon answers for it — Java's
//! `OutputArchive`. **Read like anything else a stranger wrote**: a link is archived as a link and
//! refused, only a regular file is read, and its declared size is held to the ceiling before a byte of
//! its content is.

use crate::container::OutputFile;

const BLOCK: usize = 512;
/// What an extended header may weigh: a path and a size, never megabytes.
const MAX_META: u64 = 64 * 1024;

/// Why the archive could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub(super) struct Unreadable(&'static str);

/// The entry named `file`, the first of the archive — the archive of one path is that path.
///
/// # Errors
/// An archive cut inside a header or an entry, or one declaring an impossible size.
pub(super) fn read(tar: &[u8], file: &str, ceiling: u64) -> Result<OutputFile, Unreadable> {
    let mut cursor = Cursor { tar, at: 0 };
    let mut pending_name: Option<String> = None;
    let mut pending_size: Option<u64> = None;
    while let Some(header) = cursor.block()? {
        if header.iter().all(|&b| b == 0) {
            break;
        }
        let kind = header[156];
        let mut size = size(header)?;
        match kind {
            b'x' | b'L' => {
                let meta = cursor.content(size, MAX_META)?;
                if kind == b'L' {
                    pending_name = Some(c_string(meta));
                } else {
                    pending_name = pax(meta, "path")?.or(pending_name);
                    pending_size = match pax(meta, "size")? {
                        Some(text) => Some(text.trim().parse().map_err(|_| {
                            Unreadable("The output archive carries a malformed extended header.")
                        })?),
                        None => pending_size,
                    };
                }
                continue;
            }
            b'g' => {
                cursor.content(size, MAX_META)?;
                continue;
            }
            _ => {}
        }
        let name = pending_name.unwrap_or_else(|| name(header));
        if let Some(declared) = pending_size {
            size = declared;
        }
        let regular = kind == b'0' || kind == 0;
        if !regular || name != file {
            return Ok(OutputFile::NotRegular);
        }
        if size > ceiling {
            return Ok(OutputFile::TooLarge(size));
        }
        return Ok(OutputFile::Read(cursor.content(size, ceiling)?.to_vec()));
    }
    Ok(OutputFile::Missing)
}

struct Cursor<'a> {
    tar: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn block(&mut self) -> Result<Option<&'a [u8]>, Unreadable> {
        let rest = &self.tar[self.at.min(self.tar.len())..];
        if rest.is_empty() {
            return Ok(None);
        }
        if rest.len() < BLOCK {
            return Err(Unreadable("The output archive ends inside a header."));
        }
        self.at += BLOCK;
        Ok(Some(&rest[..BLOCK]))
    }

    fn content(&mut self, size: u64, ceiling: u64) -> Result<&'a [u8], Unreadable> {
        if size > ceiling {
            return Err(Unreadable(
                "An entry of the output archive is larger than it may be.",
            ));
        }
        let size = usize::try_from(size)
            .map_err(|_| Unreadable("An entry of the output archive is larger than it may be."))?;
        let rest = &self.tar[self.at.min(self.tar.len())..];
        if rest.len() < size {
            return Err(Unreadable("The output archive ends inside an entry."));
        }
        let padded = size.div_ceil(BLOCK) * BLOCK;
        self.at += padded.min(rest.len());
        Ok(&rest[..size])
    }
}

/// The size field: octal text, or base-256 when its high bit is set.
fn size(header: &[u8]) -> Result<u64, Unreadable> {
    if header[124] & 0x80 != 0 {
        let mut value = u64::from(header[124] & 0x7f);
        for &byte in &header[125..136] {
            if value > (u64::MAX >> 9) {
                return Err(Unreadable(
                    "An entry of the output archive declares an impossible size.",
                ));
            }
            value = (value << 8) | u64::from(byte);
        }
        return Ok(value);
    }
    let octal = c_string(&header[124..136]);
    let octal = vectispire_kernel::text::java_strip(&octal);
    if octal.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(octal, 8)
        .map_err(|_| Unreadable("An entry of the output archive declares no readable size."))
}

fn name(header: &[u8]) -> String {
    let name = c_string(&header[..100]);
    if c_string(&header[257..263]).starts_with("ustar") {
        let prefix = c_string(&header[345..500]);
        if !prefix.is_empty() {
            return format!("{prefix}/{name}");
        }
    }
    name
}

fn c_string(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// One record of a PAX extended header: `<length> <key>=<value>\n`.
fn pax(meta: &[u8], key: &str) -> Result<Option<String>, Unreadable> {
    let malformed = || Unreadable("The output archive carries a malformed extended header.");
    let mut at = 0;
    while at < meta.len() {
        let Some(space) = meta[at..].iter().position(|&b| b == b' ').map(|p| p + at) else {
            break;
        };
        let length: usize = std::str::from_utf8(&meta[at..space])
            .ok()
            .and_then(|digits| digits.parse().ok())
            .ok_or_else(malformed)?;
        if length <= space - at + 1 || at + length > meta.len() {
            return Err(malformed());
        }
        let record = String::from_utf8_lossy(&meta[space + 1..at + length - 1]);
        if let Some((name, value)) = record.split_once('=')
            && !name.is_empty()
            && name == key
        {
            return Ok(Some(value.to_owned()));
        }
        at += length;
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(name: &str, kind: u8, size: u64) -> Vec<u8> {
        let mut block = vec![0_u8; BLOCK];
        block[..name.len()].copy_from_slice(name.as_bytes());
        let octal = format!("{size:011o}");
        block[124..135].copy_from_slice(octal.as_bytes());
        block[156] = kind;
        block[257..262].copy_from_slice(b"ustar");
        block
    }

    fn archive(entries: &[(&str, u8, &[u8])]) -> Vec<u8> {
        let mut tar = Vec::new();
        for (name, kind, content) in entries {
            tar.extend(header(name, *kind, content.len() as u64));
            tar.extend_from_slice(content);
            tar.resize(tar.len().div_ceil(BLOCK) * BLOCK, 0);
        }
        tar.extend(vec![0; 2 * BLOCK]);
        tar
    }

    #[test]
    fn only_the_named_regular_file_is_read_within_its_ceiling() {
        let tar = archive(&[("results.sarif", b'0', b"{\"version\":\"2.1.0\"}")]);
        assert_eq!(
            read(&tar, "results.sarif", 1024),
            Ok(OutputFile::Read(b"{\"version\":\"2.1.0\"}".to_vec()))
        );
        assert_eq!(read(&tar, "results.sarif", 4), Ok(OutputFile::TooLarge(19)));
        let link = archive(&[("results.sarif", b'2', b"")]);
        assert_eq!(
            read(&link, "results.sarif", 1024),
            Ok(OutputFile::NotRegular)
        );
        assert_eq!(read(&[], "results.sarif", 1024), Ok(OutputFile::Missing));
        assert!(read(&tar[..100], "results.sarif", 1024).is_err());
        let pax = format!("{} path=results.sarif\n", 22);
        let renamed = archive(&[
            ("x", b'x', pax.as_bytes()),
            ("PaxHeaders/other", b'0', b"ok"),
        ]);
        assert_eq!(
            read(&renamed, "results.sarif", 1024),
            Ok(OutputFile::Read(b"ok".to_vec()))
        );
    }
}
