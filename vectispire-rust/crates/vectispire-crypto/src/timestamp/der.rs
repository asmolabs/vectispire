//! The little DER a time-stamp needs: read a TLV and keep its raw bytes, write one.
//!
//! **Why by hand.** A token's signature covers bytes that a typed decoder throws away — the signed
//! attributes as they were encoded, re-tagged as a SET — and a certificate's covers its `tbsCertificate`
//! exactly as received. A reader that keeps every element's raw span is what verification needs, and it is
//! sixty lines; the typed ASN.1 crates of the day disagree on their `der` major and would have brought a
//! second one into a crate whose graph is a deny-list. Single-byte tags only (every tag a time-stamp uses),
//! definite lengths only (DER has no other).

/// The universal tags this module reads and writes.
pub mod tag {
    pub const BOOLEAN: u8 = 0x01;
    pub const INTEGER: u8 = 0x02;
    pub const BIT_STRING: u8 = 0x03;
    pub const OCTET_STRING: u8 = 0x04;
    pub const NULL: u8 = 0x05;
    pub const OID: u8 = 0x06;
    pub const UTF8_STRING: u8 = 0x0C;
    pub const PRINTABLE_STRING: u8 = 0x13;
    pub const UTC_TIME: u8 = 0x17;
    pub const GENERALIZED_TIME: u8 = 0x18;
    pub const SEQUENCE: u8 = 0x30;
    pub const SET: u8 = 0x31;
}

/// Bytes that are not the DER expected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

/// One element: its tag, its whole encoding and its content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub raw: &'a [u8],
    pub value: &'a [u8],
}

impl<'a> Tlv<'a> {
    /// The single element `input` holds, nothing after it.
    ///
    /// # Errors
    /// Not one element, or bytes after it.
    pub fn whole(input: &'a [u8]) -> Result<Self, Malformed> {
        let (tlv, rest) = read(input)?;
        if rest.is_empty() {
            Ok(tlv)
        } else {
            Err(Malformed)
        }
    }

    /// The element if it carries `tag`.
    ///
    /// # Errors
    /// Another tag.
    pub const fn expect(self, tag: u8) -> Result<Self, Malformed> {
        if self.tag == tag {
            Ok(self)
        } else {
            Err(Malformed)
        }
    }

    /// The elements a constructed one contains, in order.
    ///
    /// # Errors
    /// Content that is not a run of elements.
    pub fn children(&self) -> Result<Vec<Tlv<'a>>, Malformed> {
        let mut rest = self.value;
        let mut children = Vec::new();
        while !rest.is_empty() {
            let (child, after) = read(rest)?;
            children.push(child);
            rest = after;
        }
        Ok(children)
    }
}

/// The first element of `input`, and what follows it.
///
/// # Errors
/// A high tag number, an indefinite or oversized length, or fewer bytes than the length says.
pub fn read(input: &[u8]) -> Result<(Tlv<'_>, &[u8]), Malformed> {
    let tag = *input.first().ok_or(Malformed)?;
    if tag & 0x1F == 0x1F {
        return Err(Malformed);
    }
    let first = *input.get(1).ok_or(Malformed)?;
    let (length, header) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let count = usize::from(first & 0x7F);
        // 0x80 is BER's indefinite form; more than four length bytes is no time-stamp.
        if count == 0 || count > 4 {
            return Err(Malformed);
        }
        let bytes = input.get(2..2 + count).ok_or(Malformed)?;
        let length = bytes
            .iter()
            .fold(0_usize, |sum, byte| (sum << 8) | usize::from(*byte));
        (length, 2 + count)
    };
    let end = header.checked_add(length).ok_or(Malformed)?;
    let raw = input.get(..end).ok_or(Malformed)?;
    let value = raw.get(header..).ok_or(Malformed)?;
    Ok((
        Tlv { tag, raw, value },
        input.get(end..).unwrap_or_default(),
    ))
}

/// An OBJECT IDENTIFIER's content from its dotted form; a malformed one encodes nothing and matches nothing.
#[must_use]
pub fn oid(dotted: &str) -> Vec<u8> {
    let arcs: Option<Vec<u64>> = dotted.split('.').map(|arc| arc.parse().ok()).collect();
    let Some(arcs) = arcs.filter(|arcs| arcs.len() >= 2) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut push = |mut arc: u64| {
        let mut bytes = vec![(arc & 0x7F) as u8];
        arc >>= 7;
        while arc > 0 {
            bytes.push(((arc & 0x7F) as u8) | 0x80);
            arc >>= 7;
        }
        bytes.reverse();
        out.extend(bytes);
    };
    push(arcs[0] * 40 + arcs[1]);
    for arc in &arcs[2..] {
        push(*arc);
    }
    out
}

/// An element of `tag` around `content`.
#[must_use]
pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let length = content.len();
    if let Ok(short @ 0..0x80) = u8::try_from(length) {
        out.push(short);
    } else {
        let bytes: Vec<u8> = length
            .to_be_bytes()
            .into_iter()
            .skip_while(|byte| *byte == 0)
            .collect();
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a `usize` has eight bytes at most"
        )]
        let count = bytes.len() as u8;
        out.push(0x80 | count);
        out.extend(bytes);
    }
    out.extend_from_slice(content);
    out
}

/// A constructed element of `tag` around `parts`, concatenated.
#[must_use]
pub fn constructed(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    tlv(tag, &parts.concat())
}

#[must_use]
pub fn sequence(parts: &[&[u8]]) -> Vec<u8> {
    constructed(tag::SEQUENCE, parts)
}

#[must_use]
pub fn set(parts: &[&[u8]]) -> Vec<u8> {
    constructed(tag::SET, parts)
}

#[must_use]
pub fn object_identifier(dotted: &str) -> Vec<u8> {
    tlv(tag::OID, &oid(dotted))
}

/// A non-negative INTEGER from its big-endian magnitude: leading zeros dropped, one put back when the
/// high bit would read as a sign.
#[must_use]
pub fn unsigned_integer(magnitude: &[u8]) -> Vec<u8> {
    let trimmed: Vec<u8> = magnitude.iter().copied().skip_while(|b| *b == 0).collect();
    let mut content = Vec::with_capacity(trimmed.len() + 1);
    if trimmed.first().is_none_or(|b| b & 0x80 != 0) {
        content.push(0);
    }
    content.extend(trimmed);
    tlv(tag::INTEGER, &content)
}

#[must_use]
pub fn small_integer(value: u64) -> Vec<u8> {
    unsigned_integer(&value.to_be_bytes())
}

#[must_use]
pub fn octet_string(content: &[u8]) -> Vec<u8> {
    tlv(tag::OCTET_STRING, content)
}

/// A BIT STRING of whole bytes.
#[must_use]
pub fn bit_string(content: &[u8]) -> Vec<u8> {
    let mut bits = vec![0];
    bits.extend_from_slice(content);
    tlv(tag::BIT_STRING, &bits)
}

/// The content of a BIT STRING of whole bytes.
///
/// # Errors
/// Unused bits, or no content.
pub fn bit_string_bytes<'a>(element: &Tlv<'a>) -> Result<&'a [u8], Malformed> {
    match element.expect(tag::BIT_STRING)?.value.split_first() {
        Some((0, bytes)) => Ok(bytes),
        _ => Err(Malformed),
    }
}

/// `[n]` EXPLICIT, constructed context tag.
#[must_use]
pub fn explicit(number: u8, content: &[u8]) -> Vec<u8> {
    tlv(0xA0 | number, content)
}

/// An INTEGER's content without its sign byte: how two serial numbers or nonces are compared.
#[must_use]
pub fn magnitude(content: &[u8]) -> &[u8] {
    let mut rest = content;
    while let [0, after @ ..] = rest {
        if after.is_empty() {
            break;
        }
        rest = after;
    }
    rest
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_encode_as_x690_says() {
        assert_eq!(
            oid("1.2.840.113549.1.7.2"),
            [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02]
        );
        assert_eq!(
            oid("2.16.840.1.101.3.4.2.1"),
            [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]
        );
        assert_eq!(oid("1.3.132.0.34"), [0x2B, 0x81, 0x04, 0x00, 0x22]);
    }

    #[test]
    fn a_long_element_reads_back() {
        let content = vec![7_u8; 300];
        let encoded = octet_string(&content);
        assert_eq!(&encoded[..4], &[0x04, 0x82, 0x01, 0x2C]);
        let read = Tlv::whole(&encoded).expect("reads");
        assert_eq!(read.value, content.as_slice());
        assert_eq!(read.raw, encoded.as_slice());
    }

    #[test]
    fn truncated_and_indefinite_elements_are_refused() {
        assert_eq!(read(&[0x04, 0x05, 1, 2]), Err(Malformed));
        assert_eq!(read(&[0x30, 0x80, 0, 0]), Err(Malformed));
        assert_eq!(Tlv::whole(&[0x05, 0x00, 0x05]), Err(Malformed));
    }

    #[test]
    fn integers_carry_no_sign_surprise() {
        assert_eq!(small_integer(0), [0x02, 0x01, 0x00]);
        assert_eq!(small_integer(0x80), [0x02, 0x02, 0x00, 0x80]);
        assert_eq!(magnitude(&[0x00, 0x80]), &[0x80]);
        assert_eq!(magnitude(&[0x00]), &[0x00]);
    }
}
