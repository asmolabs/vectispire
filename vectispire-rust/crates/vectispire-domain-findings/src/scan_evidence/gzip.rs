//! A kept output's container: one gzip member (RFC 1952) — what Java's `GZIPOutputStream` wrote into
//! `t_scan_evidence.raw`, so a converted row and a Rust one are read alike.
//!
//! **Inflated bounded, and checked whole.** A compressed output of 16 MiB may stand for gigabytes, and the
//! executor that sent it is not trusted to have meant what it declared: past the ceiling the reading stops
//! and fails; the trailer's CRC-32 and size must match what came out, and nothing may follow the member.
//! What came out is digested as it comes, never held: the control plane checks an output against the digest
//! its executor declared, and a bundle writes the member's deflate stream as it is, without inflating it.

use sha2::{Digest, Sha256};
use std::ops::Range;

/// The member's header as this module writes it: no name, no time, no extra field; deflate; unknown OS.
const HEADER: [u8; 10] = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
/// zlib's default level, as `GZIPOutputStream` uses it.
const LEVEL: u8 = 6;

const FHCRC: u8 = 0x02;
const FEXTRA: u8 = 0x04;
const FNAME: u8 = 0x08;
const FCOMMENT: u8 = 0x10;

/// `content`, as one gzip member.
#[must_use]
pub fn compress(content: &[u8]) -> Vec<u8> {
    let deflate = miniz_oxide::deflate::compress_to_vec(content, LEVEL);
    let mut out = Vec::with_capacity(HEADER.len() + deflate.len() + 8);
    out.extend_from_slice(&HEADER);
    out.extend_from_slice(&deflate);
    out.extend_from_slice(&crc32fast::hash(content).to_le_bytes());
    // ISIZE is the size modulo 2³²: RFC 1952's own definition.
    #[expect(clippy::cast_possible_truncation)]
    out.extend_from_slice(&(content.len() as u32).to_le_bytes());
    out
}

/// What a member inflated to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inflated {
    /// SHA-256 of the content, lowercase hexadecimal.
    pub sha256: String,
    pub bytes: u64,
    pub crc32: u32,
    /// Where the raw deflate stream lies in the member.
    pub deflate: Range<usize>,
}

/// Why a member was not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NotGzip {
    #[error("not a gzip member")]
    Header,
    #[error("its deflate stream is corrupt or cut short")]
    Stream,
    #[error("it inflates past {0} bytes")]
    TooLarge(u64),
    #[error("its trailer does not match its content")]
    Trailer,
    #[error("something follows the member")]
    Trailing,
}

/// Inflates `member` into `sink`, at most `ceiling` bytes, digesting it on the way.
///
/// # Errors
/// [`NotGzip`]: a header that is not gzip's, a stream that does not end, a content past `ceiling`, a trailer
/// that does not describe it, or anything after the member.
pub fn inflate(
    member: &[u8],
    ceiling: u64,
    mut sink: impl FnMut(&[u8]),
) -> Result<Inflated, NotGzip> {
    use miniz_oxide::inflate::stream::{InflateState, inflate as step};
    use miniz_oxide::{DataFormat, MZError, MZFlush, MZStatus};

    let start = header_length(member).ok_or(NotGzip::Header)?;
    let mut state = InflateState::new_boxed(DataFormat::Raw);
    let mut buffer = vec![0_u8; 64 * 1024];
    let mut digest = Sha256::new();
    let mut crc = crc32fast::Hasher::new();
    let mut total: u64 = 0;
    let mut position = start;
    loop {
        let result = step(&mut state, &member[position..], &mut buffer, MZFlush::None);
        position += result.bytes_consumed;
        let out = &buffer[..result.bytes_written];
        total += out.len() as u64;
        if total > ceiling {
            return Err(NotGzip::TooLarge(ceiling));
        }
        digest.update(out);
        crc.update(out);
        sink(out);
        match result.status {
            Ok(MZStatus::StreamEnd) => break,
            Ok(_) if result.bytes_consumed > 0 || result.bytes_written > 0 => {}
            // No progress and no end: the input ran out mid-stream.
            Ok(_) | Err(MZError::Buf) => return Err(NotGzip::Stream),
            Err(_) => return Err(NotGzip::Stream),
        }
    }
    let deflate = start..position;
    let trailer = member.get(position..position + 8).ok_or(NotGzip::Trailer)?;
    if member.len() != position + 8 {
        return Err(NotGzip::Trailing);
    }
    let crc32 = crc.finalize();
    let declared_crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    let declared_size = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);
    #[expect(clippy::cast_possible_truncation)]
    if declared_crc != crc32 || declared_size != total as u32 {
        return Err(NotGzip::Trailer);
    }
    Ok(Inflated {
        sha256: hex::encode(digest.finalize()),
        bytes: total,
        crc32,
        deflate,
    })
}

/// The length of a member's header, its optional fields included; `None` for one that is not gzip's
/// deflate, or is cut short.
fn header_length(member: &[u8]) -> Option<usize> {
    if member.get(..3)? != [0x1f, 0x8b, 8] {
        return None;
    }
    let flags = *member.get(3)?;
    if flags & 0xe0 != 0 {
        // Reserved bits: RFC 1952 says a reader must refuse them.
        return None;
    }
    let mut at = 10;
    member.get(..at)?;
    if flags & FEXTRA != 0 {
        let length = u16::from_le_bytes([*member.get(at)?, *member.get(at + 1)?]);
        at += 2 + usize::from(length);
        member.get(..at)?;
    }
    for flag in [FNAME, FCOMMENT] {
        if flags & flag != 0 {
            at += member.get(at..)?.iter().position(|&b| b == 0)? + 1;
        }
    }
    if flags & FHCRC != 0 {
        at += 2;
        member.get(..at)?;
    }
    Some(at)
}
