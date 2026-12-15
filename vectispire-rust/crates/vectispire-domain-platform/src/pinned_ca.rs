//! The certificate authorities one outbound TLS destination is verified against, **in place of** the
//! public ones — Java's `PinnedCa` (and the SIEM's `CollectorCa`, which delegates to it): a tracker, a forge
//! connection, a syslog collector on an internal network whose certificate comes from the organisation's
//! own CA.
//!
//! **Pinned to one destination, and instead of the public CAs.** Trusted for that destination and nothing
//! else, and a certificate some public CA issued for the server's name does not pass. Hostname verification
//! is never relaxed by it: the server's certificate must still name the host as typed. "Skip verification"
//! exists nowhere: it would hand the token sent to that server to whoever answers first on the path.
//!
//! **What is refused, and why at the save**: a certificate that is not a CA (a leaf pasted in place of its
//! issuer would make anybody who copied it "trusted", and a leaf rotates without warning), one that has
//! expired or is not yet valid — the TLS stack does not read a trust anchor's own dates, so a lapsed anchor
//! would be accepted silently —, anything that is not a certificate (a private key pasted by mistake is
//! refused without being echoed), a bundle past [`MAX_LENGTH`] characters or [`MAX_CERTIFICATES`]
//! certificates.
//!
//! **Read as BouncyCastle reads it, because the sentences and the subject are shown**: the PEM by
//! `PemReader`'s line rules (a `-----BEGIN` line it cannot read ends the reading, silently — which is why a
//! pasted bundle counts its markers), the name by `BCStyle` (the RDNs in their encoded order, its symbols,
//! `IETFUtils.valueToString`'s escapes). Proven against the JVM running Java's own class
//! (`parity/PinnedCas.java`, `tests/java_parity_pinned_ca.rs`). A CA is public: it is stored as written.

use base64::Engine as _;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::text::java_trim;
use x509_cert::Certificate;
use x509_cert::der::asn1::ObjectIdentifier;
use x509_cert::der::{Any, Decode, Encode, Tagged};
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage};

/// A generous bundle — a root and a few intermediates — in UTF-16 units, as Java's `String.length` counts.
pub const MAX_LENGTH: usize = 16_384;

/// More than a chain needs; past it the field is holding something other than a CA.
pub const MAX_CERTIFICATES: usize = 8;

/// Who the sentences speak of, so that each screen's refusal names its own field — a forge's CA refused
/// in the SIEM's words would send the administrator to the wrong screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subject {
    /// How the field is called at the start of a sentence.
    pub field: &'static str,
    /// The server whose certificate the CA must have issued.
    pub server: &'static str,
}

impl Subject {
    /// `TicketService.CA`.
    pub const TRACKER: Self = Self {
        field: "The tracker CA",
        server: "the tracker",
    };
    /// `ForgeTargets.CA`.
    pub const FORGE: Self = Self {
        field: "The forge's CA",
        server: "the forge",
    };
    /// `CollectorCa.SUBJECT`.
    pub const COLLECTOR: Self = Self {
        field: "The collector CA",
        server: "the collector",
    };
    /// The mail relay's (`VECTISPIRE_MAIL_CA`) — Rust's own: Java trusted the JVM's `cacerts` for it.
    pub const MAIL_RELAY: Self = Self {
        field: "The mail relay's CA",
        server: "the mail relay",
    };
    /// `VECTISPIRE_ENCRYPTION_VAULT_CA`: the key management server — Rust's own, Java trusted the JVM's
    /// `cacerts`.
    pub const KEY_MANAGEMENT: Self = Self {
        field: "The Vault server's CA",
        server: "the Vault server",
    };
    /// The identity provider's (`VECTISPIRE_OIDC_CA`) — Rust's own: Java's client trusted the JVM's store,
    /// replaced as a whole by `-Djavax.net.ssl.trustStore`.
    pub const IDENTITY_PROVIDER: Self = Self {
        field: "The identity provider's CA",
        server: "the identity provider",
    };
    /// The control plane's, as the agent reaches it (`VECTISPIRE_TLS_CA_BUNDLE`) — Rust's own: Java's agent
    /// trusted its JVM's store, replaced as a whole by `-Djavax.net.ssl.trustStore`.
    pub const CONTROL_PLANE: Self = Self {
        field: "The control plane's CA",
        server: "the control plane",
    };
}

/// One certificate of the bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anchor {
    /// Its subject as BouncyCastle's `X500Name.toString` writes it.
    pub subject: String,
    pub not_before: Instant,
    pub not_after: Instant,
    /// Its DER encoding — what the TLS stack is handed.
    pub der: Vec<u8>,
}

/// A bundle read and checked: never empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedCa {
    pem: String,
    anchors: Vec<Anchor>,
}

/// Why a bundle is refused — Java's `InvalidInputException`, worded for the person who pasted it: a 400.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Refused(pub String);

impl PinnedCa {
    /// `PinnedCa.parse`: read, and every certificate valid at `now`.
    ///
    /// # Errors
    /// [`Refused`], naming what is wrong.
    pub fn parse(pem: &str, now: Instant, subject: Subject) -> Result<Self, Refused> {
        Self::read(pem, subject)?.require_current(now, subject)
    }

    /// `PinnedCa.parsePasted`: [`Self::parse`], and refused when part of what was pasted would not be read —
    /// a root followed by a damaged intermediate would otherwise be pinned as the root alone, and the
    /// handshake fail later with nothing pointing at the paste. Only where the text is typed: a stored bundle
    /// is read as it was accepted.
    ///
    /// # Errors
    /// [`Refused`].
    pub fn parse_pasted(pem: &str, now: Instant, subject: Subject) -> Result<Self, Refused> {
        let read = Self::parse(pem, now, subject)?;
        if markers(&read.pem) > read.anchors.len() {
            return Err(Refused(format!(
                "{} has a -----BEGIN line that cannot be read, and what follows it would be ignored. Paste each certificate whole, from its -----BEGIN CERTIFICATE----- line to its -----END CERTIFICATE----- line.",
                subject.field
            )));
        }
        Ok(read)
    }

    /// `PinnedCa.read`: the bundle's shape, not its dates — for describing a stored one, which may have expired
    /// since it was saved and must still be shown so that somebody replaces it.
    ///
    /// # Errors
    /// [`Refused`] when the text is not a bundle of CA certificates.
    pub fn read(pem: &str, subject: Subject) -> Result<Self, Refused> {
        let field = subject.field;
        let value = java_trim(pem);
        if value.is_empty() {
            return Err(Refused(format!("{field} is empty.")));
        }
        let length = value.encode_utf16().count();
        if length > MAX_LENGTH {
            return Err(Refused(format!(
                "{field} is {length} characters long; at most {MAX_LENGTH} are accepted."
            )));
        }
        let unreadable = || Refused(format!("{field} is not a readable PEM certificate."));
        let mut anchors = Vec::new();
        let mut lines = Lines::new(value);
        while let Some(object) = next_object(&mut lines).map_err(|Unreadable| unreadable())? {
            let PemObject::Certificate(der) = object else {
                // The object is not named: if it is a private key, its type is all this says.
                return Err(Refused(format!(
                    "{field} holds something other than certificates. Paste the CA's certificate in PEM form (-----BEGIN CERTIFICATE-----); a private key never belongs here."
                )));
            };
            if anchors.len() == MAX_CERTIFICATES {
                return Err(Refused(format!(
                    "{field} holds more than {MAX_CERTIFICATES} certificates."
                )));
            }
            anchors.push(anchor_of(der, subject).map_err(|refusal| match refusal {
                AnchorRefusal::Unreadable => unreadable(),
                AnchorRefusal::Refused(refused) => refused,
            })?);
        }
        if anchors.is_empty() {
            return Err(Refused(format!(
                "{field} holds no certificate. Paste it in PEM form, -----BEGIN CERTIFICATE----- included."
            )));
        }
        Ok(Self {
            pem: value.to_owned(),
            anchors,
        })
    }

    /// This bundle, when every certificate of it is valid at `now`.
    ///
    /// # Errors
    /// [`Refused`], naming the first certificate that is not.
    pub fn require_current(self, now: Instant, subject: Subject) -> Result<Self, Refused> {
        for anchor in &self.anchors {
            if now >= anchor.not_after {
                return Err(Refused(format!(
                    "{} \"{}\" expired on {}.",
                    subject.field,
                    anchor.subject,
                    anchor.not_after.java_string()
                )));
            }
            if now < anchor.not_before {
                return Err(Refused(format!(
                    "{} \"{}\" is not valid before {}.",
                    subject.field,
                    anchor.subject,
                    anchor.not_before.java_string()
                )));
            }
        }
        Ok(self)
    }

    /// The bundle as stored, trimmed.
    #[must_use]
    pub fn pem(&self) -> &str {
        &self.pem
    }

    /// Each certificate, in order.
    #[must_use]
    pub fn anchors(&self) -> &[Anchor] {
        &self.anchors
    }

    /// The first certificate's subject: what a screen shows to say which CA is pinned.
    #[must_use]
    pub fn subject(&self) -> &str {
        self.anchors
            .first()
            .map_or("", |anchor| anchor.subject.as_str())
    }

    /// The earliest expiry of the bundle: past it, the server is no longer reachable.
    #[must_use]
    pub fn not_after(&self) -> Instant {
        self.anchors
            .iter()
            .map(|anchor| anchor.not_after)
            .min()
            .unwrap_or_else(|| unreachable!("a bundle is read with at least one certificate"))
    }
}

/// Every object the reader returned started at one; one it skipped leaves its marker uncounted. Counted in
/// any ASCII case, overlapping as Java's `indexOf(…, at + 1)` counts: the reader knows only `-----BEGIN`, so a
/// certificate behind `-----begin` was dropped as silently as one behind a broken line.
fn markers(pem: &str) -> usize {
    let folded = pem.to_ascii_lowercase();
    let bytes = folded.as_bytes();
    let marker = b"-----begin";
    (0..bytes.len())
        .filter(|&at| bytes[at..].starts_with(marker))
        .count()
}

/// The lines of a text as Java's `BufferedReader.readLine` cuts them: at `\n`, `\r` or `\r\n`.
struct Lines<'a> {
    rest: Option<&'a str>,
}

impl<'a> Lines<'a> {
    const fn new(text: &'a str) -> Self {
        Self { rest: Some(text) }
    }
}

impl<'a> Iterator for Lines<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<&'a str> {
        let rest = self.rest?;
        if rest.is_empty() {
            self.rest = None;
            return None;
        }
        match rest.find(['\n', '\r']) {
            None => {
                self.rest = None;
                Some(rest)
            }
            Some(at) => {
                let skip = if rest[at..].starts_with("\r\n") { 2 } else { 1 };
                self.rest = Some(&rest[at + skip..]);
                Some(&rest[..at])
            }
        }
    }
}

const BEGIN: &str = "-----BEGIN ";
const END: &str = "-----END ";

/// BouncyCastle's `PEMParser` refusing an object: an `IOException` or a runtime failure, which `PinnedCa`
/// answers with "is not a readable PEM certificate".
struct Unreadable;

/// What `PEMParser.readObject` hands back.
enum PemObject {
    /// `CERTIFICATE` or `X509 CERTIFICATE`: the DER to read.
    Certificate(Vec<u8>),
    /// A type the parser knows that is not a certificate — a key, a request, a CRL.
    Other,
}

/// The types `PEMParser` has a parser for, other than the two certificates.
const OTHER_TYPES: [&str; 15] = [
    "CERTIFICATE REQUEST",
    "NEW CERTIFICATE REQUEST",
    "TRUSTED CERTIFICATE",
    "X509 CRL",
    "PKCS7",
    "CMS",
    "ATTRIBUTE CERTIFICATE",
    "EC PARAMETERS",
    "PUBLIC KEY",
    "RSA PUBLIC KEY",
    "RSA PRIVATE KEY",
    "DSA PRIVATE KEY",
    "EC PRIVATE KEY",
    "ENCRYPTED PRIVATE KEY",
    "PRIVATE KEY",
];

/// `PemReader.readPemObject` then `PEMParser.readObject`: `None` at the end — or at a `-----BEGIN` line whose
/// shape it cannot read, which ends the reading silently.
fn next_object(lines: &mut Lines<'_>) -> Result<Option<PemObject>, Unreadable> {
    let Some(begin) = lines.by_ref().find(|line| line.starts_with(BEGIN)) else {
        return Ok(None);
    };
    let label = java_trim(&begin[BEGIN.len()..]);
    // `index > 0 && endsWith("-----") && length - index == 5`: a type, then exactly five dashes.
    let Some(index) = label.find('-').filter(|&index| index > 0) else {
        return Ok(None);
    };
    if &label[index..] != "-----" {
        return Ok(None);
    }
    let kind = &label[..index];
    let end_marker = format!("{END}{kind}-----");
    let mut body = String::new();
    let mut ended = false;
    for line in lines.by_ref() {
        // A header (`Proc-Type: …`) is any line holding a colon.
        if line.contains(':') {
            continue;
        }
        if line.starts_with(&end_marker) {
            ended = true;
            break;
        }
        body.push_str(java_trim(line));
    }
    if !ended {
        return Err(Unreadable);
    }
    let content = decode_base64(&body)?;
    match kind {
        "CERTIFICATE" | "X509 CERTIFICATE" => Ok(Some(PemObject::Certificate(content))),
        other if OTHER_TYPES.contains(&other) => {
            // Each of BouncyCastle's parsers reads an ASN.1 structure first; one that is none is a failure.
            Any::from_der(&content).map_err(|_| Unreadable)?;
            Ok(Some(PemObject::Other))
        }
        // "unrecognised object".
        _ => Err(Unreadable),
    }
}

/// BouncyCastle's `Base64.decode`: whitespace ignored, padding where the length asks for it.
fn decode_base64(body: &str) -> Result<Vec<u8>, Unreadable> {
    let compact: String = body
        .chars()
        .filter(|c| !matches!(c, ' ' | '\t' | '\r' | '\n'))
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(compact)
        .map_err(|_| Unreadable)
}

enum AnchorRefusal {
    Unreadable,
    Refused(Refused),
}

/// `anchorOf`: a CA that may sign certificates, with its name and dates.
fn anchor_of(der: Vec<u8>, subject: Subject) -> Result<Anchor, AnchorRefusal> {
    let certificate = Certificate::from_der(&der).map_err(|_| AnchorRefusal::Unreadable)?;
    let tbs = certificate.tbs_certificate();
    let name = bc_name(tbs.subject()).ok_or(AnchorRefusal::Unreadable)?;
    let server = subject.server;
    let constraints = tbs
        .get_extension::<BasicConstraints>()
        .map_err(|_| AnchorRefusal::Unreadable)?;
    if !constraints.is_some_and(|(_, constraints)| constraints.ca) {
        return Err(AnchorRefusal::Refused(Refused(format!(
            "\"{name}\" is not a certificate authority (its basic constraints do not say CA): pin the CA that issued {server}'s certificate, not {server}'s own."
        ))));
    }
    let usage = tbs
        .get_extension::<KeyUsage>()
        .map_err(|_| AnchorRefusal::Unreadable)?;
    if usage.is_some_and(|(_, usage)| !usage.key_cert_sign()) {
        return Err(AnchorRefusal::Refused(Refused(format!(
            "\"{name}\" may not sign certificates (its key usage lacks keyCertSign), so it cannot have issued {server}'s."
        ))));
    }
    let instant = |time: x509_cert::time::Time| {
        i64::try_from(time.to_unix_duration().as_millis())
            .ok()
            .and_then(Instant::from_unix_millis)
            .ok_or(AnchorRefusal::Unreadable)
    };
    let validity = tbs.validity();
    Ok(Anchor {
        subject: name,
        not_before: instant(validity.not_before)?,
        not_after: instant(validity.not_after)?,
        der,
    })
}

/// `BCStyle`'s symbol for an attribute, as `X500Name.toString` writes it.
fn symbol(oid: &ObjectIdentifier) -> Option<&'static str> {
    const SYMBOLS: [(&str, &str); 38] = [
        ("2.5.4.6", "C"),
        ("2.5.4.10", "O"),
        ("2.5.4.12", "T"),
        ("2.5.4.11", "OU"),
        ("2.5.4.3", "CN"),
        ("2.5.4.7", "L"),
        ("2.5.4.8", "ST"),
        ("2.5.4.5", "SERIALNUMBER"),
        ("1.2.840.113549.1.9.1", "E"),
        ("0.9.2342.19200300.100.1.25", "DC"),
        ("0.9.2342.19200300.100.1.1", "UID"),
        ("2.5.4.9", "STREET"),
        ("2.5.4.4", "SURNAME"),
        ("2.5.4.42", "GIVENNAME"),
        ("2.5.4.43", "INITIALS"),
        ("2.5.4.44", "GENERATION"),
        ("2.5.4.13", "DESCRIPTION"),
        ("2.5.4.72", "ROLE"),
        ("1.2.840.113549.1.9.8", "unstructuredAddress"),
        ("1.2.840.113549.1.9.2", "unstructuredName"),
        ("2.5.4.45", "UniqueIdentifier"),
        ("2.5.4.46", "DN"),
        ("2.5.4.65", "Pseudonym"),
        ("2.5.4.16", "PostalAddress"),
        ("1.3.36.8.3.14", "NameAtBirth"),
        ("1.3.6.1.5.5.7.9.4", "CountryOfCitizenship"),
        ("1.3.6.1.5.5.7.9.5", "CountryOfResidence"),
        ("1.3.6.1.5.5.7.9.3", "Gender"),
        ("1.3.6.1.5.5.7.9.2", "PlaceOfBirth"),
        ("1.3.6.1.5.5.7.9.1", "DateOfBirth"),
        ("2.5.4.17", "PostalCode"),
        ("2.5.4.15", "BusinessCategory"),
        ("2.5.4.20", "TelephoneNumber"),
        ("2.5.4.41", "Name"),
        ("2.5.4.97", "organizationIdentifier"),
        ("1.3.6.1.4.1.311.60.2.1.3", "jurisdictionCountry"),
        ("1.3.6.1.4.1.311.60.2.1.2", "jurisdictionState"),
        ("1.3.6.1.4.1.311.60.2.1.1", "jurisdictionLocality"),
    ];
    let dotted = oid.to_string();
    SYMBOLS
        .iter()
        .find(|(id, _)| *id == dotted)
        .map(|(_, symbol)| *symbol)
}

/// `BCStyle.toString(X500Name)`: the RDNs in their encoded order separated by `,`, a multi-valued one's
/// members by `+`, each `SYMBOL=value`. `None` for a value with no encoding — never, for a decoded name.
fn bc_name(name: &x509_cert::name::Name) -> Option<String> {
    let mut rdns = Vec::new();
    for rdn in name.iter_rdn() {
        let mut members = Vec::new();
        for attribute in rdn.iter() {
            let kind =
                symbol(&attribute.oid).map_or_else(|| attribute.oid.to_string(), str::to_owned);
            members.push(format!("{kind}={}", value_to_string(&attribute.value)?));
        }
        rdns.push(members.join("+"));
    }
    Some(rdns.join(","))
}

/// `IETFUtils.valueToString`: a string type read as its text — `#` escaped when it leads —, anything else
/// (a `UniversalString` included) as `#` and the hex of its DER encoding; then `,"\+=<>;` escaped, and the
/// leading and trailing spaces.
fn value_to_string(value: &Any) -> Option<String> {
    let mut text: Vec<char> = match string_of(value) {
        Some(string) => {
            let mut chars = Vec::with_capacity(string.len() + 1);
            if string.starts_with('#') {
                chars.push('\\');
            }
            chars.extend(string.chars());
            chars
        }
        None => format!("#{}", hex::encode(value.to_der().ok()?))
            .chars()
            .collect(),
    };
    let mut index = if text.len() >= 2 && text[0] == '\\' && text[1] == '#' {
        2
    } else {
        0
    };
    while index < text.len() {
        if matches!(text[index], ',' | '"' | '\\' | '+' | '=' | '<' | '>' | ';') {
            text.insert(index, '\\');
            index += 2;
        } else {
            index += 1;
        }
    }
    let mut start = 0;
    while text.get(start) == Some(&' ') {
        text.insert(start, '\\');
        start += 2;
    }
    let mut end = text.len();
    while end > start && text[end - 1] == ' ' {
        text.insert(end - 1, '\\');
        end -= 1;
    }
    Some(text.into_iter().collect())
}

/// `ASN1String.getString` for every string type but `UniversalString`: UTF-8 as UTF-8, `BMPString` as
/// UTF-16BE, the others byte by byte (`Strings.fromByteArray`).
fn string_of(value: &Any) -> Option<String> {
    let bytes = value.value();
    if value.tag().class() != x509_cert::der::Class::Universal {
        return None;
    }
    // By the universal tag's number.
    match value.tag().number().value() {
        12 => Some(String::from_utf8_lossy(bytes).into_owned()),
        30 => {
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_be_bytes(*pair))
                .collect();
            Some(String::from_utf16_lossy(&units))
        }
        // Numeric, Printable, Teletex, Videotex, IA5, Graphic, Visible, General.
        18..=22 | 25..=27 => Some(bytes.iter().map(|&byte| char::from(byte)).collect()),
        _ => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_cut_as_javas_reader_cuts_them() {
        let lines: Vec<&str> = Lines::new("a\r\nb\rc\n\nd").collect();
        assert_eq!(lines, vec!["a", "b", "c", "", "d"]);
        assert_eq!(Lines::new("a\n").collect::<Vec<_>>(), vec!["a"]);
    }

    #[test]
    fn markers_are_counted_in_any_case_and_overlapping() {
        assert_eq!(markers("-----BEGIN x -----begin y"), 2);
        assert_eq!(markers("------begin"), 1);
        assert_eq!(markers("nothing"), 0);
    }
}
