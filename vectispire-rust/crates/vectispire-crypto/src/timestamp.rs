//! RFC 3161 time-stamps: the request a time-stamping authority (TSA) is sent, its reply read, and the
//! token it returns verified — by the control plane before it stores one, and by the offline verifier an
//! auditor runs (`vectispire-verify`), with the same code.
//!
//! **What a token proves.** A third party, whose certificate the reader pins, states that it saw a given
//! SHA-256 at a given time. The control plane has it state the head of the audit chain
//! (`vectispire_domain::audit_anchor`): an administrator who later rewrites the chain from some row onward,
//! or deletes the newest rows, produces a log in which the stamped head is no longer what it was — and
//! cannot obtain a new stamp dated in the past.
//!
//! **What is checked**, in order: the token is a CMS `SignedData` whose content is a `TSTInfo`; its message
//! imprint is SHA-256 and equals the one expected; the signed attributes carry that content type and the
//! digest of the `TSTInfo` as encoded; the signature over those attributes verifies with the signer's
//! certificate, found in the token by its issuer and serial number or its key identifier; that certificate
//! is valid at the stamped time, is meant for time-stamping (extended key usage `timeStamping`), and is
//! either a pinned certificate or chains to one through the token's own CA certificates. Revocation is not
//! checked: offline, there is nothing to ask — said in the auditor's guide.
//!
//! **Algorithms**: RSA PKCS #1 v1.5 (2048 to 8192 bits) and ECDSA on P-256 and P-384, with SHA-256, -384 or
//! -512 — ring's verification, no private-key operation and no RSA crate.

#[cfg(any(test, feature = "test-authority"))]
pub mod authority;
pub mod der;

use base64::Engine as _;
use der::{Malformed, Tlv, tag};
use ring::digest;
use ring::signature::{self, UnparsedPublicKey, VerificationAlgorithm};

/// The media types of a request and of its reply (RFC 3161 §3.4).
pub const QUERY_MEDIA_TYPE: &str = "application/timestamp-query";
pub const REPLY_MEDIA_TYPE: &str = "application/timestamp-reply";

pub(crate) const SHA256: &str = "2.16.840.1.101.3.4.2.1";
pub(crate) const SHA384: &str = "2.16.840.1.101.3.4.2.2";
pub(crate) const SHA512: &str = "2.16.840.1.101.3.4.2.3";
pub(crate) const SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
pub(crate) const TST_INFO: &str = "1.2.840.113549.1.9.16.1.4";
pub(crate) const CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
pub(crate) const MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
const RSA: &str = "1.2.840.113549.1.1.1";
pub(crate) const SHA256_RSA: &str = "1.2.840.113549.1.1.11";
const SHA384_RSA: &str = "1.2.840.113549.1.1.12";
const SHA512_RSA: &str = "1.2.840.113549.1.1.13";
pub(crate) const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
pub(crate) const P256: &str = "1.2.840.10045.3.1.7";
const P384: &str = "1.3.132.0.34";
pub(crate) const ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
const ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";
pub(crate) const EXTENDED_KEY_USAGE: &str = "2.5.29.37";
pub(crate) const TIME_STAMPING: &str = "1.3.6.1.5.5.7.3.8";
pub(crate) const BASIC_CONSTRAINTS: &str = "2.5.29.19";
const SUBJECT_KEY_IDENTIFIER: &str = "2.5.29.14";

/// How many CA certificates of the token may stand between its signer and a pinned certificate.
const MAX_INTERMEDIATES: usize = 4;

/// Why a reply or a token was not accepted, in a sentence an operator or an auditor reads.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct TokenError(pub String);

fn refused(reason: impl Into<String>) -> TokenError {
    TokenError(reason.into())
}

impl From<Malformed> for TokenError {
    fn from(_: Malformed) -> Self {
        refused("the time-stamp token is not well-formed DER.")
    }
}

/// What a verified token states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stamp {
    /// `genTime`, ISO-8601 UTC as the token spells it (`2026-12-14T10:00:00Z`, a fraction when it has one).
    pub gen_time: String,
    /// The token's serial number, hexadecimal.
    pub serial: String,
    /// The TSA's policy, dotted.
    pub policy: String,
    /// The nonce, as the integer's magnitude; `None` when the TSA returned none.
    pub nonce: Option<Vec<u8>>,
    /// SHA-256 of the signing certificate, hexadecimal: which certificate of the TSA signed it.
    pub signer_sha256: String,
}

/// A `TimeStampReq` for a SHA-256 imprint: version 1, the nonce given, the TSA's certificate asked for
/// (`certReq`), so the token carries what verifies it.
#[must_use]
pub fn request(imprint: &[u8; 32], nonce: &[u8]) -> Vec<u8> {
    der::sequence(&[
        &der::small_integer(1),
        &message_imprint(imprint),
        &der::unsigned_integer(nonce),
        &der::tlv(tag::BOOLEAN, &[0xFF]),
    ])
}

pub(crate) fn message_imprint(imprint: &[u8]) -> Vec<u8> {
    der::sequence(&[
        &der::sequence(&[&der::object_identifier(SHA256), &der::tlv(tag::NULL, &[])]),
        &der::octet_string(imprint),
    ])
}

/// The token a `TimeStampResp` carries, when its status grants one (0, granted, or 1, with modifications).
///
/// # Errors
/// A reply that does not read, a status refusing the request (its text quoted), or no token.
pub fn token_of_reply(reply: &[u8]) -> Result<Vec<u8>, TokenError> {
    let response = Tlv::whole(reply)
        .and_then(|t| t.expect(tag::SEQUENCE))
        .map_err(|_| refused("the TSA's reply is not a TimeStampResp."))?;
    let parts = response.children()?;
    let info = parts
        .first()
        .ok_or_else(|| refused("the TSA's reply carries no status."))?
        .expect(tag::SEQUENCE)?
        .children()?;
    let status = info
        .first()
        .ok_or_else(|| refused("the TSA's reply carries no status."))?
        .expect(tag::INTEGER)?;
    if !matches!(der::magnitude(status.value), [0 | 1]) {
        let text: Vec<String> = info
            .get(1)
            .filter(|t| t.tag == tag::SEQUENCE)
            .and_then(|t| t.children().ok())
            .unwrap_or_default()
            .iter()
            .map(|t| String::from_utf8_lossy(t.value).into_owned())
            .collect();
        return Err(refused(format!(
            "the TSA refused the request (status {}){}.",
            der::magnitude(status.value)
                .iter()
                .fold(0_u64, |sum, b| (sum << 8) | u64::from(*b)),
            if text.is_empty() {
                String::new()
            } else {
                format!(": {}", text.join(" "))
            }
        )));
    }
    parts
        .get(1)
        .map(|token| token.raw.to_vec())
        .ok_or_else(|| refused("the TSA granted the request and returned no token."))
}

/// Every `CERTIFICATE` block of a PEM text, as DER; anything else in the text is ignored.
#[must_use]
pub fn certificates_from_pem(text: &str) -> Vec<Vec<u8>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut found = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(BEGIN) {
        let after = &rest[start + BEGIN.len()..];
        let Some(end) = after.find(END) else { break };
        let body: String = after[..end]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(body) {
            found.push(bytes);
        }
        rest = &after[end + END.len()..];
    }
    found
}

/// A certificate as DER, written as PEM.
#[must_use]
pub fn certificate_pem(der: &[u8]) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in encoded.as_bytes().chunks(64) {
        pem.push_str(&String::from_utf8_lossy(line));
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

/// Verifies `token` (a DER `ContentInfo`) as a time-stamp of `imprint` (a SHA-256) by a TSA whose certificate
/// is one of `trusted`, or is issued by one of them.
///
/// # Errors
/// The first check that fails, in words.
pub fn verify(token: &[u8], imprint: &[u8], trusted: &[Vec<u8>]) -> Result<Stamp, TokenError> {
    let signed = SignedToken::read(token)?;
    let info = TstInfo::read(signed.content)?;
    if info.hash_algorithm != der::oid(SHA256) {
        return Err(refused("the token stamps a digest other than SHA-256."));
    }
    if info.imprint != imprint {
        return Err(refused(
            "the token stamps another digest than the one expected: it is not this statement's.",
        ));
    }
    let attributes = signed.attributes()?;
    if attributes.content_type != der::oid(TST_INFO) {
        return Err(refused("the signed content type is not a TSTInfo."));
    }
    let expected = digest_of(&signed.digest_algorithm, signed.content)
        .ok_or_else(|| refused("the token's digest algorithm is not supported."))?;
    if attributes.message_digest != expected {
        return Err(refused(
            "the TSTInfo no longer matches the digest its signature covers: the token was altered.",
        ));
    }
    let certificates: Vec<Certificate<'_>> = signed
        .certificates
        .iter()
        .filter_map(|raw| Certificate::read(raw).ok())
        .collect();
    let signer = certificates
        .iter()
        .find(|c| signed.identifies(c))
        .ok_or_else(|| refused("the token does not carry the certificate that signed it."))?;
    // The signed attributes are signed as a SET, not as the [0] they are carried in (RFC 5652 §5.4).
    let mut message = signed.signed_attributes.to_vec();
    if let Some(first) = message.first_mut() {
        *first = tag::SET;
    }
    if !verify_signature(
        &signer.spki,
        &signed.signature_algorithm,
        Some(&signed.digest_algorithm),
        &message,
        signed.signature,
    ) {
        return Err(refused(
            "the token's signature does not verify with the certificate it names.",
        ));
    }
    let at =
        comparable(&info.gen_time).ok_or_else(|| refused("the token's genTime does not read."))?;
    if !signer.valid_at(&at) {
        return Err(refused(
            "the TSA's certificate was not valid at the time the token states.",
        ));
    }
    if !signer.time_stamping {
        return Err(refused(
            "the certificate that signed the token is not meant for time-stamping (no timeStamping usage).",
        ));
    }
    let trusted: Vec<Certificate<'_>> = trusted
        .iter()
        .filter_map(|raw| Certificate::read(raw).ok())
        .collect();
    if trusted.is_empty() {
        return Err(refused("no pinned TSA certificate could be read."));
    }
    chains(signer, &certificates, &trusted, &at)?;
    Ok(Stamp {
        gen_time: iso(&info.gen_time).unwrap_or_else(|| info.gen_time.clone()),
        serial: hex(info.serial),
        policy: dotted(&info.policy),
        nonce: info.nonce.map(<[u8]>::to_vec),
        signer_sha256: hex(digest::digest(&digest::SHA256, signer.raw).as_ref()),
    })
}

/// The nonce a token returns, unverified: what the control plane compares with the one it sent before it
/// verifies the rest.
///
/// # Errors
/// A token that does not read.
pub fn nonce_of(token: &[u8]) -> Result<Option<Vec<u8>>, TokenError> {
    let signed = SignedToken::read(token)?;
    Ok(TstInfo::read(signed.content)?.nonce.map(<[u8]>::to_vec))
}

fn chains(
    signer: &Certificate<'_>,
    carried: &[Certificate<'_>],
    trusted: &[Certificate<'_>],
    at: &str,
) -> Result<(), TokenError> {
    if trusted.iter().any(|t| t.raw == signer.raw) {
        return Ok(());
    }
    let mut current = signer;
    for _ in 0..=MAX_INTERMEDIATES {
        if trusted.iter().any(|t| issued(current, t)) {
            return Ok(());
        }
        match carried
            .iter()
            .find(|c| c.ca && c.raw != current.raw && c.valid_at(at) && issued(current, c))
        {
            Some(next) => current = next,
            None => break,
        }
    }
    Err(refused(
        "the TSA's certificate is not a pinned one and does not chain to one: this token is not from the authority you trust.",
    ))
}

fn issued(child: &Certificate<'_>, issuer: &Certificate<'_>) -> bool {
    child.issuer == issuer.subject
        && verify_signature(
            &issuer.spki,
            &child.signature_algorithm,
            None,
            child.tbs,
            child.signature,
        )
}

/// The `ContentInfo` around a `SignedData` around a `TSTInfo`, the one signer's fields kept as encoded.
struct SignedToken<'a> {
    content: &'a [u8],
    certificates: Vec<&'a [u8]>,
    sid: Tlv<'a>,
    digest_algorithm: Vec<u8>,
    signed_attributes: &'a [u8],
    signature_algorithm: Vec<u8>,
    signature: &'a [u8],
}

struct Attributes {
    content_type: Vec<u8>,
    message_digest: Vec<u8>,
}

/// A signature's or a digest's `AlgorithmIdentifier`: its OID, the parameters absent or NULL — nothing else
/// may ride along unsigned.
fn algorithm(element: &Tlv<'_>) -> Result<Vec<u8>, Malformed> {
    let children = element.expect(tag::SEQUENCE)?.children()?;
    match children.as_slice() {
        [kind] => Ok(kind.expect(tag::OID)?.value.to_vec()),
        [kind, parameters] if parameters.tag == tag::NULL && parameters.value.is_empty() => {
            Ok(kind.expect(tag::OID)?.value.to_vec())
        }
        _ => Err(Malformed),
    }
}

impl<'a> SignedToken<'a> {
    fn read(token: &'a [u8]) -> Result<Self, TokenError> {
        let info = Tlv::whole(token)?.expect(tag::SEQUENCE)?.children()?;
        if info.first().map(|t| t.raw) != Some(der::object_identifier(SIGNED_DATA).as_slice()) {
            return Err(refused("the token is not a CMS SignedData."));
        }
        let wrapped = info.get(1).ok_or(Malformed)?.expect(0xA0)?.children()?;
        let fields = wrapped
            .first()
            .ok_or(Malformed)?
            .expect(tag::SEQUENCE)?
            .children()?;
        // Version 3: the content is not id-data (RFC 5652 §5.1). Every unsigned field is held to its one
        // value, so that nothing in a token can change without its verification noticing.
        if fields.first().map(|v| v.raw) != Some(der::small_integer(3).as_slice()) {
            return Err(refused("the token's SignedData is not version 3."));
        }
        let digests = fields
            .get(1)
            .ok_or(Malformed)?
            .expect(tag::SET)?
            .children()?;
        let digests = digests
            .iter()
            .map(algorithm)
            .collect::<Result<Vec<_>, _>>()?;
        let encapsulated = fields
            .get(2)
            .ok_or(Malformed)?
            .expect(tag::SEQUENCE)?
            .children()?;
        if encapsulated.first().map(|t| t.raw) != Some(der::object_identifier(TST_INFO).as_slice())
        {
            return Err(refused("the token's content is not a TSTInfo."));
        }
        let content = encapsulated
            .get(1)
            .ok_or_else(|| refused("the token carries no TSTInfo."))?
            .expect(0xA0)?
            .children()?
            .first()
            .ok_or(Malformed)?
            .expect(tag::OCTET_STRING)?
            .value;
        let certificates = fields
            .iter()
            .skip(3)
            .find(|t| t.tag == 0xA0)
            .map(Tlv::children)
            .transpose()?
            .unwrap_or_default()
            .into_iter()
            .filter(|c| c.tag == tag::SEQUENCE)
            .map(|c| c.raw)
            .collect();
        let signers = fields
            .last()
            .ok_or(Malformed)?
            .expect(tag::SET)?
            .children()?;
        let [signer] = signers.as_slice() else {
            return Err(refused("the token must have exactly one signer."));
        };
        let signer = signer.expect(tag::SEQUENCE)?.children()?;
        let sid = *signer.get(1).ok_or(Malformed)?;
        let version = match sid.tag {
            tag::SEQUENCE => der::small_integer(1),
            _ => der::small_integer(3),
        };
        if signer.first().map(|v| v.raw) != Some(version.as_slice()) {
            return Err(refused("the token's SignerInfo has the wrong version."));
        }
        let digest_algorithm = algorithm(signer.get(2).ok_or(Malformed)?)?;
        if !digests.contains(&digest_algorithm) {
            return Err(refused(
                "the token's signer uses a digest its SignedData does not list.",
            ));
        }
        if signer.len() > 7 || signer.get(6).is_some_and(|t| t.tag != 0xA1) {
            return Err(Malformed.into());
        }
        let signed_attributes = signer
            .get(3)
            .filter(|t| t.tag == 0xA0)
            .ok_or_else(|| refused("the token's signer has no signed attributes."))?
            .raw;
        let signature_algorithm = algorithm(signer.get(4).ok_or(Malformed)?)?;
        let signature = signer
            .get(5)
            .ok_or(Malformed)?
            .expect(tag::OCTET_STRING)?
            .value;
        Ok(Self {
            content,
            certificates,
            sid,
            digest_algorithm,
            signed_attributes,
            signature_algorithm,
            signature,
        })
    }

    fn attributes(&self) -> Result<Attributes, TokenError> {
        let (mut content_type, mut message_digest) = (None, None);
        for attribute in Tlv::whole(self.signed_attributes)?.children()? {
            let parts = attribute.expect(tag::SEQUENCE)?.children()?;
            let kind = parts.first().ok_or(Malformed)?.expect(tag::OID)?.value;
            let values = parts
                .get(1)
                .ok_or(Malformed)?
                .expect(tag::SET)?
                .children()?;
            let [value] = values.as_slice() else {
                return Err(refused("a signed attribute carries more than one value."));
            };
            let slot = if kind == der::oid(CONTENT_TYPE).as_slice() {
                &mut content_type
            } else if kind == der::oid(MESSAGE_DIGEST).as_slice() {
                &mut message_digest
            } else {
                continue;
            };
            if slot.replace(value.value.to_vec()).is_some() {
                return Err(refused("a signed attribute is repeated."));
            }
        }
        Ok(Attributes {
            content_type: content_type
                .ok_or_else(|| refused("the signed attributes name no content type."))?,
            message_digest: message_digest
                .ok_or_else(|| refused("the signed attributes carry no message digest."))?,
        })
    }

    /// Whether `certificate` is the one the signer identifier names: issuer and serial number, or `[0]` its
    /// subject key identifier.
    fn identifies(&self, certificate: &Certificate<'_>) -> bool {
        match self.sid.tag {
            tag::SEQUENCE => self.sid.children().is_ok_and(|parts| {
                matches!(parts.as_slice(), [issuer, serial]
                    if issuer.raw == certificate.issuer
                        && serial.tag == tag::INTEGER
                        && der::magnitude(serial.value) == der::magnitude(certificate.serial))
            }),
            0x80 => certificate.key_identifier == Some(self.sid.value),
            _ => false,
        }
    }
}

struct TstInfo<'a> {
    policy: Vec<u8>,
    hash_algorithm: Vec<u8>,
    imprint: &'a [u8],
    serial: &'a [u8],
    gen_time: String,
    nonce: Option<&'a [u8]>,
}

impl<'a> TstInfo<'a> {
    fn read(content: &'a [u8]) -> Result<Self, TokenError> {
        let fields = Tlv::whole(content)?.expect(tag::SEQUENCE)?.children()?;
        let policy = fields
            .get(1)
            .ok_or(Malformed)?
            .expect(tag::OID)?
            .value
            .to_vec();
        let imprint = fields
            .get(2)
            .ok_or(Malformed)?
            .expect(tag::SEQUENCE)?
            .children()?;
        let hash_algorithm = algorithm(imprint.first().ok_or(Malformed)?)?;
        let imprint = imprint
            .get(1)
            .ok_or(Malformed)?
            .expect(tag::OCTET_STRING)?
            .value;
        let serial = fields.get(3).ok_or(Malformed)?.expect(tag::INTEGER)?.value;
        let gen_time = fields
            .get(4)
            .ok_or(Malformed)?
            .expect(tag::GENERALIZED_TIME)?;
        // accuracy (SEQUENCE) and ordering (BOOLEAN) may come first; the nonce is the next INTEGER.
        let nonce = fields
            .iter()
            .skip(5)
            .find(|t| t.tag == tag::INTEGER)
            .map(|t| der::magnitude(t.value));
        Ok(Self {
            policy,
            hash_algorithm,
            imprint,
            serial,
            gen_time: String::from_utf8_lossy(gen_time.value).into_owned(),
            nonce,
        })
    }
}

struct Certificate<'a> {
    raw: &'a [u8],
    tbs: &'a [u8],
    signature_algorithm: Vec<u8>,
    signature: &'a [u8],
    serial: &'a [u8],
    issuer: &'a [u8],
    subject: &'a [u8],
    not_before: String,
    not_after: String,
    spki: Tlv<'a>,
    time_stamping: bool,
    ca: bool,
    key_identifier: Option<&'a [u8]>,
}

impl<'a> Certificate<'a> {
    fn read(raw: &'a [u8]) -> Result<Self, Malformed> {
        let outer = Tlv::whole(raw)?.expect(tag::SEQUENCE)?.children()?;
        let [tbs, signature_algorithm, signature] = outer.as_slice() else {
            return Err(Malformed);
        };
        let fields = tbs.expect(tag::SEQUENCE)?.children()?;
        let skip = usize::from(fields.first().is_some_and(|f| f.tag == 0xA0));
        let field = |index: usize| fields.get(skip + index).copied().ok_or(Malformed);
        let validity = field(3)?.expect(tag::SEQUENCE)?.children()?;
        let time = |index: usize| -> Result<String, Malformed> {
            let element = validity.get(index).ok_or(Malformed)?;
            comparable_time(element).ok_or(Malformed)
        };
        let mut certificate = Self {
            raw,
            tbs: tbs.raw,
            signature_algorithm: algorithm(signature_algorithm)?,
            signature: der::bit_string_bytes(signature)?,
            serial: field(0)?.expect(tag::INTEGER)?.value,
            issuer: field(2)?.expect(tag::SEQUENCE)?.raw,
            subject: field(4)?.expect(tag::SEQUENCE)?.raw,
            not_before: time(0)?,
            not_after: time(1)?,
            spki: field(5)?.expect(tag::SEQUENCE)?,
            time_stamping: false,
            ca: false,
            key_identifier: None,
        };
        let extensions = fields.iter().skip(skip + 6).find(|f| f.tag == 0xA3);
        if let Some(extensions) = extensions {
            let list = extensions.children()?;
            for extension in list
                .first()
                .ok_or(Malformed)?
                .expect(tag::SEQUENCE)?
                .children()?
            {
                let parts = extension.expect(tag::SEQUENCE)?.children()?;
                let kind = parts.first().ok_or(Malformed)?.expect(tag::OID)?.value;
                let value = parts
                    .last()
                    .ok_or(Malformed)?
                    .expect(tag::OCTET_STRING)?
                    .value;
                let inner = Tlv::whole(value)?;
                if kind == der::oid(EXTENDED_KEY_USAGE).as_slice() {
                    certificate.time_stamping = inner
                        .children()?
                        .iter()
                        .any(|usage| usage.value == der::oid(TIME_STAMPING).as_slice());
                } else if kind == der::oid(BASIC_CONSTRAINTS).as_slice() {
                    certificate.ca = inner
                        .children()?
                        .first()
                        .is_some_and(|flag| flag.tag == tag::BOOLEAN && flag.value == [0xFF]);
                } else if kind == der::oid(SUBJECT_KEY_IDENTIFIER).as_slice() {
                    certificate.key_identifier = Some(inner.expect(tag::OCTET_STRING)?.value);
                }
            }
        }
        Ok(certificate)
    }

    fn valid_at(&self, at: &str) -> bool {
        self.not_before.as_str() <= at && at <= self.not_after.as_str()
    }
}

/// A UTCTime or GeneralizedTime as `YYYYMMDDHHMMSS`, which compares as text.
fn comparable_time(element: &Tlv<'_>) -> Option<String> {
    let text = std::str::from_utf8(element.value).ok()?;
    match element.tag {
        tag::UTC_TIME => {
            let year: u32 = text.get(..2)?.parse().ok()?;
            let century = if year >= 50 { "19" } else { "20" };
            let rest = text.get(..12)?;
            Some(format!("{century}{rest}"))
        }
        tag::GENERALIZED_TIME => comparable(text),
        _ => None,
    }
}

fn comparable(generalized: &str) -> Option<String> {
    let digits = generalized.get(..14)?;
    digits
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| digits.to_owned())
}

/// `20261214100000.25Z` → `2026-12-14T10:00:00.25Z`.
fn iso(generalized: &str) -> Option<String> {
    let digits = comparable(generalized)?;
    let fraction = generalized
        .get(14..)
        .map(|rest| rest.trim_end_matches('Z'))
        .filter(|rest| rest.starts_with('.'))
        .unwrap_or_default();
    Some(format!(
        "{}-{}-{}T{}:{}:{}{fraction}Z",
        &digits[..4],
        &digits[4..6],
        &digits[6..8],
        &digits[8..10],
        &digits[10..12],
        &digits[12..14]
    ))
}

fn digest_of(algorithm: &[u8], content: &[u8]) -> Option<Vec<u8>> {
    let function = if algorithm == der::oid(SHA256).as_slice() {
        &digest::SHA256
    } else if algorithm == der::oid(SHA384).as_slice() {
        &digest::SHA384
    } else if algorithm == der::oid(SHA512).as_slice() {
        &digest::SHA512
    } else {
        return None;
    };
    Some(digest::digest(function, content).as_ref().to_vec())
}

/// Verifies `signed` with the key of `spki` under `algorithm` — a signature algorithm, or CMS's bare
/// `rsaEncryption` with the signer's `digest` naming the hash.
fn verify_signature(
    spki: &Tlv<'_>,
    algorithm: &[u8],
    digest: Option<&[u8]>,
    signed: &[u8],
    signature: &[u8],
) -> bool {
    let Ok(parts) = spki.children() else {
        return false;
    };
    let [key_algorithm, key] = parts.as_slice() else {
        return false;
    };
    let (Ok((kind, curve)), Ok(key)) = (
        algorithm_with_parameter(key_algorithm),
        der::bit_string_bytes(key),
    ) else {
        return false;
    };
    let is = |dotted: &str| algorithm == der::oid(dotted).as_slice();
    let hashed_by = |dotted: &str| digest.is_some_and(|d| d == der::oid(dotted).as_slice());
    let chosen: Option<&'static dyn VerificationAlgorithm> = match (kind, curve) {
        (kind, _) if kind == der::oid(RSA) => {
            if is(SHA256_RSA) || (is(RSA) && hashed_by(SHA256)) {
                Some(&signature::RSA_PKCS1_2048_8192_SHA256)
            } else if is(SHA384_RSA) || (is(RSA) && hashed_by(SHA384)) {
                Some(&signature::RSA_PKCS1_2048_8192_SHA384)
            } else if is(SHA512_RSA) || (is(RSA) && hashed_by(SHA512)) {
                Some(&signature::RSA_PKCS1_2048_8192_SHA512)
            } else {
                None
            }
        }
        (kind, Some(curve)) if kind == der::oid(EC_PUBLIC_KEY) => {
            let (p256, p384) = (curve == der::oid(P256), curve == der::oid(P384));
            match (is(ECDSA_SHA256), is(ECDSA_SHA384)) {
                (true, _) if p256 => Some(&signature::ECDSA_P256_SHA256_ASN1),
                (true, _) if p384 => Some(&signature::ECDSA_P384_SHA256_ASN1),
                (_, true) if p256 => Some(&signature::ECDSA_P256_SHA384_ASN1),
                (_, true) if p384 => Some(&signature::ECDSA_P384_SHA384_ASN1),
                _ => None,
            }
        }
        _ => None,
    };
    chosen.is_some_and(|chosen| {
        UnparsedPublicKey::new(chosen, key)
            .verify(signed, signature)
            .is_ok()
    })
}

/// An `AlgorithmIdentifier`'s OID and, when its parameter is an OID (a named curve), that one.
fn algorithm_with_parameter(element: &Tlv<'_>) -> Result<(Vec<u8>, Option<Vec<u8>>), Malformed> {
    let children = element.expect(tag::SEQUENCE)?.children()?;
    let kind = children
        .first()
        .ok_or(Malformed)?
        .expect(tag::OID)?
        .value
        .to_vec();
    let parameter = children
        .get(1)
        .filter(|p| p.tag == tag::OID)
        .map(|p| p.value.to_vec());
    Ok((kind, parameter))
}

/// An OID's content in its dotted form.
fn dotted(content: &[u8]) -> String {
    let mut arcs: Vec<u64> = Vec::new();
    let mut current: u64 = 0;
    for byte in content {
        current = (current << 7) | u64::from(byte & 0x7F);
        if byte & 0x80 == 0 {
            if arcs.is_empty() {
                let first = (current / 40).min(2);
                arcs.push(first);
                arcs.push(current - first * 40);
            } else {
                arcs.push(current);
            }
            current = 0;
        }
    }
    arcs.iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

#[cfg(test)]
mod tests;
