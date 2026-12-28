//! A zip archive read entry by entry from its local headers, as Java's `ZipInputStream` reads it —
//! what `TestReport` opens — **inflating through a counter**.
//!
//! **The sizes an archive declares are its author's claim, and a zip bomb's is a lie**: an entry's bytes
//! are counted as they come out of the inflater, never taken from a header, and the caller's
//! [`Counter`] stops the inflation the moment a bound is passed. Nothing is written anywhere: an entry's
//! name is a name and nothing more, so a `../` in it reaches no file system.
//!
//! Read as `ZipInputStream` does — the local headers in order, the central directory never consulted,
//! the first bytes that are not a local header ending the archive. `STORED` and `DEFLATED` entries,
//! a data descriptor after a deflated one (signed or not, its ZIP64 form past 4 GiB), ZIP64 sizes in the
//! local header's extra field; each entry's size and CRC-32 checked once it is read. An encrypted entry,
//! another method, or a mismatch is an archive that does not read.

use miniz_oxide::inflate::stream::{InflateState, inflate};
use miniz_oxide::{DataFormat, MZError, MZFlush, MZStatus};

const LOCAL_HEADER: u32 = 0x0403_4b50;
const DATA_DESCRIPTOR: u32 = 0x0807_4b50;
const ZIP64_MAGIC: u32 = 0xFFFF_FFFF;
const CHUNK: usize = 64 * 1024;

/// Why an archive did not read — the two refusals `TestReport.zip` words differently.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unreadable<E> {
    /// Not a readable zip: a bad header, a method or a flag not supported, a size or CRC that does not
    /// match (`ZipException`).
    Malformed,
    /// The bytes ran out inside an entry (`IOException`).
    Truncated,
    /// The counter refused an entry's bytes.
    Refused(E),
}

/// Where the inflated bytes go, a chunk at a time; an `Err` stops the inflation at once.
pub trait Counter<E> {
    fn spend(&mut self, bytes: &[u8]) -> Result<(), E>;
    /// How many compressed bytes the inflater has consumed of the current entry, told before each
    /// chunk it hands to [`Counter::spend`] — what a ratio guard judges a deflated entry by (the
    /// inflater's own count, as Java's `Inflater.getBytesRead`). Nothing by default.
    fn compressed(&mut self, _consumed: u64) {}
}

/// One entry's local header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// The entry's name, as the archive spells it.
    pub name: String,
    flag: u16,
    method: u16,
    crc: u32,
    compressed: u64,
    size: u64,
    zip64: bool,
    data_at: usize,
}

impl Header {
    /// A directory: its name ends with a slash.
    #[must_use]
    pub fn is_directory(&self) -> bool {
        self.name.ends_with('/')
    }

    /// Kept uncompressed (`STORED`) rather than deflated.
    #[must_use]
    pub const fn is_stored(&self) -> bool {
        self.method == 0
    }

    /// The compression method code declared in the local file header.
    #[must_use]
    pub const fn method(&self) -> u16 {
        self.method
    }

    const fn described_after(&self) -> bool {
        self.flag & 0x08 != 0
    }
}

/// What an entry turned out to be once read and checked: the figures its central directory record must
/// repeat. A deflated entry written as a stream carries zeros in its local header and these after its data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Read {
    pub crc: u32,
    /// The bytes the entry's data takes in the archive.
    pub compressed: u64,
    /// The bytes it inflates to.
    pub size: u64,
}

/// The archive, read forward.
#[derive(Debug)]
pub struct Archive<'a> {
    bytes: &'a [u8],
    at: usize,
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

impl<'a> Archive<'a> {
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    /// Where the archive stands: the offset of the next entry's local header, and — once
    /// [`Self::next_header`] has answered `None` — of the first byte after the last entry. What a reader
    /// that also holds the central directory to account (the offline verifier) compares its offsets with.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.at
    }

    /// The next entry's header, `None` at the end of the entries — the bytes that follow are not a
    /// local header (the central directory, or anything else).
    pub fn next_header<E>(&mut self) -> Result<Option<Header>, Unreadable<E>> {
        let bytes = self.bytes;
        let at = self.at;
        if bytes.len().saturating_sub(at) < 30 || u32_at(bytes, at) != Some(LOCAL_HEADER) {
            return Ok(None);
        }
        let field16 = |offset| u16_at(bytes, at + offset).ok_or(Unreadable::Truncated);
        let field32 = |offset| u32_at(bytes, at + offset).ok_or(Unreadable::Truncated);
        let flag = field16(6)?;
        let method = field16(8)?;
        let crc = field32(14)?;
        let compressed = field32(18)?;
        let size = field32(22)?;
        let name_length = usize::from(field16(26)?);
        let extra_length = usize::from(field16(28)?);
        let name_at = at + 30;
        let extra_at = name_at + name_length;
        let data_at = extra_at + extra_length;
        if data_at > bytes.len() {
            return Err(Unreadable::Truncated);
        }
        if flag & 0x01 != 0 {
            return Err(Unreadable::Malformed); // encrypted ZIP entry not supported
        }
        let name = std::str::from_utf8(&bytes[name_at..extra_at])
            .map_err(|_| Unreadable::Malformed)?
            .to_owned();
        let mut header = Header {
            name,
            flag,
            method,
            crc,
            compressed: u64::from(compressed),
            size: u64::from(size),
            zip64: false,
            data_at,
        };
        match method {
            0 if header.described_after() => return Err(Unreadable::Malformed),
            0 | 8 => {}
            _ => return Err(Unreadable::Malformed), // invalid compression method
        }
        if !header.described_after() && (compressed == ZIP64_MAGIC || size == ZIP64_MAGIC) {
            let (zip64_size, zip64_compressed) =
                zip64_sizes(&bytes[extra_at..data_at]).ok_or(Unreadable::Malformed)?;
            header.size = zip64_size;
            header.compressed = zip64_compressed;
            header.zip64 = true;
        }
        Ok(Some(header))
    }

    /// The entry's bytes, through `counter`, then its size and CRC checked; the archive then stands at
    /// the next header. Answers what was read.
    pub fn read_entry<E>(
        &mut self,
        header: &Header,
        counter: &mut impl Counter<E>,
    ) -> Result<Read, Unreadable<E>> {
        let data = &self.bytes[header.data_at..];
        let mut crc = crc32fast::Hasher::new();
        let (consumed, written) = match header.method {
            0 => {
                if header.size != header.compressed {
                    return Err(Unreadable::Malformed);
                }
                let length = usize::try_from(header.size).map_err(|_| Unreadable::Truncated)?;
                let stored = data.get(..length).ok_or(Unreadable::Truncated)?;
                for chunk in stored.chunks(CHUNK) {
                    counter.spend(chunk).map_err(Unreadable::Refused)?;
                    crc.update(chunk);
                }
                (length, header.size)
            }
            _ => inflate_counted(data, counter, &mut crc)?,
        };
        let mut next = header.data_at + consumed;
        let (expected_crc, expected_compressed, expected_size) = if header.described_after() {
            let descriptor = &self.bytes[next..];
            let zip64 =
                written > u64::from(ZIP64_MAGIC) || consumed as u64 > u64::from(ZIP64_MAGIC);
            let signed = u32_at(descriptor, 0) == Some(DATA_DESCRIPTOR);
            let body = if signed { 4 } else { 0 };
            let read = if zip64 {
                (
                    u32_at(descriptor, body),
                    u64_at(descriptor, body + 4),
                    u64_at(descriptor, body + 12),
                    body + 20,
                )
            } else {
                (
                    u32_at(descriptor, body),
                    u32_at(descriptor, body + 4).map(u64::from),
                    u32_at(descriptor, body + 8).map(u64::from),
                    body + 12,
                )
            };
            let (Some(crc), Some(compressed), Some(size), length) = read else {
                return Err(Unreadable::Truncated);
            };
            next += length;
            (crc, compressed, size)
        } else {
            (header.crc, header.compressed, header.size)
        };
        if expected_size != written
            || expected_compressed != consumed as u64
            || expected_crc != crc.finalize()
        {
            return Err(Unreadable::Malformed);
        }
        self.at = next;
        Ok(Read {
            crc: expected_crc,
            compressed: expected_compressed,
            size: expected_size,
        })
    }
}

/// The ZIP64 extended information's sizes (id `0x0001`): the original size, then the compressed one.
fn zip64_sizes(extra: &[u8]) -> Option<(u64, u64)> {
    let mut at = 0;
    while at + 4 <= extra.len() {
        let id = u16_at(extra, at)?;
        let length = usize::from(u16_at(extra, at + 2)?);
        if id == 0x0001 && length >= 16 {
            return Some((u64_at(extra, at + 4)?, u64_at(extra, at + 12)?));
        }
        at += 4 + length;
    }
    None
}

/// Raw DEFLATE inflated a chunk at a time, each chunk counted before the next is produced: how many
/// compressed bytes the stream took, and how many it gave.
fn inflate_counted<E>(
    data: &[u8],
    counter: &mut impl Counter<E>,
    crc: &mut crc32fast::Hasher,
) -> Result<(usize, u64), Unreadable<E>> {
    let mut state = InflateState::new_boxed(DataFormat::Raw);
    let mut output = vec![0_u8; CHUNK];
    let mut consumed = 0_usize;
    let mut written = 0_u64;
    loop {
        let step = inflate(&mut state, &data[consumed..], &mut output, MZFlush::None);
        consumed += step.bytes_consumed;
        let produced = &output[..step.bytes_written];
        if !produced.is_empty() {
            counter.compressed(consumed as u64);
            counter.spend(produced).map_err(Unreadable::Refused)?;
            crc.update(produced);
            written += produced.len() as u64;
        }
        match step.status {
            Ok(MZStatus::StreamEnd) => return Ok((consumed, written)),
            Ok(_) => {}
            // No progress for want of input: the archive ends inside the entry.
            Err(MZError::Buf) if consumed >= data.len() => return Err(Unreadable::Truncated),
            Err(MZError::Buf) if step.bytes_consumed == 0 && step.bytes_written == 0 => {
                return Err(Unreadable::Truncated);
            }
            Err(MZError::Buf) => {}
            Err(_) => return Err(Unreadable::Malformed),
        }
    }
}

/// What the tests build archives with: entries written as `ZipOutputStream` writes them, and a deflate
/// stream of many spaces built without compressing them (a bomb that costs nothing to make).
/// Behind `test-support` for the checklists' workbook tests, in the crate above.
#[cfg(any(test, feature = "test-support"))]
pub mod build {
    /// An entry's content: deflated (as Java writes it, a signed data descriptor after it) or stored.
    #[derive(Debug)]
    pub enum Body {
        Deflated(Vec<u8>),
        /// A raw DEFLATE stream already made, with the size and CRC of what it inflates to.
        Raw {
            stream: Vec<u8>,
            size: u32,
            crc: u32,
        },
        Stored(Vec<u8>),
    }

    pub fn archive<N: AsRef<str>>(entries: &[(N, Body)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, body) in entries {
            let name = name.as_ref();
            let (method, flag, stream, size, crc) = match body {
                Body::Deflated(content) => (
                    8_u16,
                    0x08_u16,
                    miniz_oxide::deflate::compress_to_vec(content, 9),
                    u32::try_from(content.len()).unwrap_or(u32::MAX),
                    crc32fast::hash(content),
                ),
                Body::Raw { stream, size, crc } => (8, 0x08, stream.clone(), *size, *crc),
                Body::Stored(content) => (
                    0,
                    0,
                    content.clone(),
                    u32::try_from(content.len()).unwrap_or(u32::MAX),
                    crc32fast::hash(content),
                ),
            };
            let compressed = u32::try_from(stream.len()).unwrap_or(u32::MAX);
            let described = flag & 0x08 != 0;
            out.extend_from_slice(&super::LOCAL_HEADER.to_le_bytes());
            out.extend_from_slice(&20_u16.to_le_bytes());
            out.extend_from_slice(&flag.to_le_bytes());
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&[0; 4]);
            for value in if described {
                [0, 0, 0]
            } else {
                [crc, compressed, size]
            } {
                out.extend_from_slice(&value.to_le_bytes());
            }
            out.extend_from_slice(&u16::try_from(name.len()).unwrap_or(0).to_le_bytes());
            out.extend_from_slice(&0_u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&stream);
            if described {
                out.extend_from_slice(&super::DATA_DESCRIPTOR.to_le_bytes());
                for value in [crc, compressed, size] {
                    out.extend_from_slice(&value.to_le_bytes());
                }
            }
        }
        // A central directory's signature: what ends `ZipInputStream`'s walk.
        out.extend_from_slice(&0x0201_4b50_u32.to_le_bytes());
        out
    }

    /// Writes bits least significant first, as DEFLATE packs them.
    struct Bits {
        out: Vec<u8>,
        current: u64,
        count: u32,
    }

    impl Bits {
        fn put(&mut self, value: u64, width: u32) {
            self.current |= value << self.count;
            self.count += width;
            while self.count >= 8 {
                self.out.push((self.current & 0xff) as u8);
                self.current >>= 8;
                self.count -= 8;
            }
        }

        /// A Huffman code, written most significant bit first.
        fn code(&mut self, code: u64, width: u32) {
            let reversed = (0..width).fold(0, |r, i| r | (((code >> i) & 1) << (width - 1 - i)));
            self.put(reversed, width);
        }

        /// A literal below 144: fixed Huffman code `0x30 + literal`, eight bits.
        fn literal(&mut self, byte: u8) {
            self.code(0x30 + u64::from(byte), 8);
        }
    }

    /// `prefix`, `spaces` spaces, `suffix` — every byte below 144 — as one fixed-Huffman block: each run
    /// of 258 spaces a back-reference of 13 bits, so 40 MiB deflate to about 260 KB without anything
    /// being compressed. Also the size and CRC-32 of what it inflates to.
    pub fn spaces(prefix: &[u8], spaces: u64, suffix: &[u8]) -> (Vec<u8>, u32, u32) {
        let mut bits = Bits {
            out: Vec::new(),
            current: 0,
            count: 0,
        };
        bits.put(1, 1); // the last block
        bits.put(1, 2); // fixed Huffman codes
        let mut crc = crc32fast::Hasher::new();
        for byte in prefix {
            bits.literal(*byte);
        }
        crc.update(prefix);
        let mut left = spaces;
        if left > 0 {
            bits.literal(b' ');
            left -= 1;
        }
        let run = [b' '; 258];
        while left >= 258 {
            bits.code(0b1100_0101, 8); // length code 285: 258 bytes
            bits.code(0, 5); // distance code 0: one byte back
            left -= 258;
        }
        for _ in 0..left {
            bits.literal(b' ');
        }
        let whole = spaces / 258;
        for _ in 0..whole {
            crc.update(&run);
        }
        let rest = usize::try_from(spaces % 258).unwrap_or(0);
        crc.update(&run[..rest]);
        for byte in suffix {
            bits.literal(*byte);
        }
        crc.update(suffix);
        bits.code(0, 7); // end of block: code 256, seven zero bits
        if bits.count > 0 {
            bits.put(0, 8 - bits.count);
        }
        let size = prefix.len() as u64 + spaces + suffix.len() as u64;
        (
            bits.out,
            u32::try_from(size).unwrap_or(u32::MAX),
            crc.finalize(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::build::{Body, archive, spaces};
    use super::*;

    struct Collect(Vec<u8>);

    impl Counter<()> for Collect {
        fn spend(&mut self, bytes: &[u8]) -> Result<(), ()> {
            self.0.extend_from_slice(bytes);
            Ok(())
        }
    }

    fn entries(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>, Unreadable<()>> {
        let mut zip = Archive::new(bytes);
        let mut read = Vec::new();
        while let Some(header) = zip.next_header()? {
            let mut content = Collect(Vec::new());
            zip.read_entry(&header, &mut content)?;
            read.push((header.name, content.0));
        }
        Ok(read)
    }

    #[test]
    fn deflated_and_stored_entries_read_back() {
        let bytes = archive(&[
            ("a/", Body::Stored(Vec::new())),
            ("a/one.xml", Body::Deflated(b"<testsuite/>".repeat(100))),
            ("two.txt", Body::Stored(b"hello".to_vec())),
        ]);
        let read = entries(&bytes).expect("read");
        assert_eq!(read.len(), 3);
        assert_eq!(read[1].1, b"<testsuite/>".repeat(100));
        assert_eq!(read[2], ("two.txt".to_owned(), b"hello".to_vec()));
    }

    #[test]
    fn the_hand_made_stream_inflates_to_what_it_says() {
        let (stream, size, crc) = spaces(b"<a>", 1_000, b"</a>");
        let bytes = archive(&[("x.xml", Body::Raw { stream, size, crc })]);
        let read = entries(&bytes).expect("read");
        assert_eq!(read[0].1.len(), 1_007);
        assert!(read[0].1.starts_with(b"<a>   "));
        assert!(read[0].1.ends_with(b"   </a>"));
    }

    #[test]
    fn what_does_not_read() {
        assert_eq!(entries(b"<testsuite/>"), Ok(Vec::new()));
        let mut bad_crc = archive(&[("a.txt", Body::Stored(b"hello".to_vec()))]);
        bad_crc[14] ^= 1;
        assert_eq!(entries(&bad_crc), Err(Unreadable::Malformed));
        let mut encrypted = archive(&[("a.txt", Body::Stored(b"hello".to_vec()))]);
        encrypted[6] |= 1;
        assert_eq!(entries(&encrypted), Err(Unreadable::Malformed));
        let whole = archive(&[(
            "a.xml",
            Body::Deflated(b"<testsuite name=\"s\"/>".repeat(50)),
        )]);
        assert_eq!(entries(&whole[..40]), Err(Unreadable::Truncated));
    }

    #[test]
    fn the_counter_stops_the_inflation() {
        struct Ceiling(u64);
        impl Counter<&'static str> for Ceiling {
            fn spend(&mut self, bytes: &[u8]) -> Result<(), &'static str> {
                self.0 = self.0.checked_sub(bytes.len() as u64).ok_or("past")?;
                Ok(())
            }
        }
        let (stream, size, crc) = spaces(b"", 10_000_000, b"");
        let bytes = archive(&[("bomb.txt", Body::Raw { stream, size, crc })]);
        let mut zip = Archive::new(&bytes);
        let header = zip
            .next_header::<&str>()
            .expect("header")
            .expect("an entry");
        assert_eq!(
            zip.read_entry(&header, &mut Ceiling(1_000_000)),
            Err(Unreadable::Refused("past"))
        );
    }
}
