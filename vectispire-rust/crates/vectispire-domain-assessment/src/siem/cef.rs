//! One event in ArcSight's Common Event Format — Java's `CefEvent`.
//!
//! `CEF:0|Vectispire|ASPM|<version>|<signature id>|<name>|<severity>|<extension>`
//!
//! **Escaping is a security control here, not formatting.** Several values come from whoever is on the
//! other side of a form — the username a sign-in typed, a resource identifier, an audit description. A
//! username of `x\nCEF:0|Vectispire|…|VECTI-SEC-018|…` written raw would be a second event in every
//! line-oriented collector: a forged alarm, or a forged all-clear. So the header escapes `\` and `|`,
//! a value escapes `\` and `=` and spells CR and LF as `\r` and `\n`, and every other control
//! character — C0, DEL, C1, U+2028 and U+2029 — becomes a space, in the header and in a value.

use super::event_type::{FixedSeverity, SecurityEventType, cef_severity_of};
use crate::audit::AuditOperation;
use crate::issue::Severity;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::text::{java_strip, truncate_utf16};

/// What a stored or queued event may not be — Java's `IllegalArgumentException` from the record's
/// constructor: a programming error on the way in, an unreadable row on the way back.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidEvent {
    #[error("A CEF severity is 0 to 10, not {0}")]
    Severity(i64),
    /// Keys are ours, never a caller's: an escaped key is still a key no SIEM recognises.
    #[error("Not a CEF extension key: {0}")]
    Key(String),
}

/// The extension fields, in the order they were put — Java's `LinkedHashMap`: putting a key again
/// replaces its value where it stands.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Extensions(Vec<(String, String)>);

impl Extensions {
    pub fn put(&mut self, key: &str, value: impl Into<String>) {
        let value = value.into();
        match self.0.iter_mut().find(|(k, _)| k == key) {
            Some(entry) => entry.1 = value,
            None => self.0.push((key.to_owned(), value)),
        }
    }

    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl FromIterator<(String, String)> for Extensions {
    fn from_iter<I: IntoIterator<Item = (String, String)>>(entries: I) -> Self {
        let mut extensions = Self::default();
        for (key, value) in entries {
            extensions.put(&key, value);
        }
        extensions
    }
}

/// An event: its type, when it happened by the caller's clock, its message and extension fields, and
/// **its own severity** — the type's unless the type follows the issue it reports on. One value for the
/// header, the syslog priority and the configured minimum, so the three cannot disagree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CefEvent {
    event_type: SecurityEventType,
    timestamp: Instant,
    message: Option<String>,
    extensions: Extensions,
    cef_severity: u8,
}

impl CefEvent {
    /// An event as a stored row describes it.
    ///
    /// # Errors
    /// A severity outside 0–10, or a key that is not alphanumeric.
    pub fn new(
        event_type: SecurityEventType,
        timestamp: Instant,
        message: Option<String>,
        extensions: Extensions,
        cef_severity: i64,
    ) -> Result<Self, InvalidEvent> {
        let cef_severity = u8::try_from(cef_severity)
            .ok()
            .filter(|s| *s <= 10)
            .ok_or(InvalidEvent::Severity(cef_severity))?;
        if let Some((key, _)) = extensions.iter().find(|(key, _)| !is_key(key)) {
            return Err(InvalidEvent::Key(key.to_owned()));
        }
        Ok(Self {
            event_type,
            timestamp,
            message,
            extensions,
            cef_severity,
        })
    }

    /// `timestamp` is required, never "now": the moment is the caller's — the audit entry's, the
    /// issue's, the control plane's clock.
    #[must_use]
    pub fn builder(event_type: SecurityEventType, timestamp: Instant) -> Builder {
        Builder {
            event: Self {
                event_type,
                timestamp,
                message: None,
                extensions: Extensions::default(),
                cef_severity: event_type.cef_severity(),
            },
        }
    }

    /// The event an audit entry stands for, or `None` when it stands for none: the one its writer
    /// named, or the one its operation signals on its own ([`super::signalled_by`]). Actor, address,
    /// target and action come from the entry, **as stored** — the description clipped to its column,
    /// a blank address absent — so the event says what the audit log says. `at` is the entry's time.
    #[must_use]
    pub fn of_audit_entry(
        entry: &AuditedEntry<'_>,
        signal: Option<SecurityEventType>,
        at: Instant,
    ) -> Option<Self> {
        let event_type = signal.or_else(|| super::signalled_by(entry.operation))?;
        Some(
            Self::builder(event_type, at)
                .message(
                    entry
                        .description
                        .map(|d| truncate_utf16(d, MAX_MESSAGE_LENGTH)),
                )
                .user(entry.user_id)
                .source_ip(entry.ip_address)
                .action(Some(entry.operation.wire_name()))
                .target(entry.resource_id)
                .user_agent(entry.user_agent)
                .build(),
        )
    }

    #[must_use]
    pub const fn event_type(&self) -> SecurityEventType {
        self.event_type
    }

    #[must_use]
    pub const fn timestamp(&self) -> Instant {
        self.timestamp
    }

    #[must_use]
    pub fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }

    #[must_use]
    pub const fn extensions(&self) -> &Extensions {
        &self.extensions
    }

    #[must_use]
    pub const fn cef_severity(&self) -> u8 {
        self.cef_severity
    }

    /// The same event carrying the outbox message's id as `externalId` — what a SOC deduplicates on,
    /// since delivery is at least once.
    #[must_use]
    pub fn with_external_id(mut self, message_id: &str) -> Self {
        self.extensions.put("externalId", message_id);
        self
    }

    /// The event as one CEF line. `device_version` `None` leaves the field empty rather than stating a
    /// number nobody shipped.
    #[must_use]
    pub fn to_cef_string(&self, device_version: Option<&str>) -> String {
        let header = format!(
            "CEF:0|Vectispire|ASPM|{}|{}|{}|{}|",
            escape_header(device_version),
            escape_header(Some(self.event_type.signature_id())),
            escape_header(Some(self.event_type.description())),
            self.cef_severity
        );
        let mut fields = Extensions::default();
        fields.put("rt", self.timestamp.unix_millis().to_string());
        fields.put("outcome", self.event_type.outcome().wire_name());
        for (key, value) in self.extensions.iter() {
            fields.put(key, value);
        }
        if let Some(message) = self
            .message
            .as_deref()
            .filter(|m| !java_strip(m).is_empty())
        {
            fields.put("msg", message);
        }
        let extension = fields
            .iter()
            .map(|(key, value)| format!("{key}={}", escape_extension_value(Some(value))))
            .collect::<Vec<_>>()
            .join(" ");
        header + &extension
    }
}

/// Enough for any audit description, bounded so one oversized value cannot bloat every queued row.
pub(super) const MAX_MESSAGE_LENGTH: usize = 1_024;

/// An audit entry as it was stored, for [`CefEvent::of_audit_entry`]. `resource_id` is the writer's,
/// not the column's: the column holds the text `"null"` for none, which a SOC would read as a name.
#[derive(Debug, Clone, Copy)]
pub struct AuditedEntry<'a> {
    pub operation: AuditOperation,
    pub resource_id: Option<&'a str>,
    pub description: Option<&'a str>,
    pub user_id: Option<&'a str>,
    pub ip_address: Option<&'a str>,
    pub user_agent: Option<&'a str>,
}

/// Fills an event in. Every key it writes is one of ours, so building cannot fail.
#[derive(Debug, Clone)]
pub struct Builder {
    event: CefEvent,
}

impl Builder {
    /// The severity of the issue the event reports on, which becomes the event's.
    ///
    /// # Errors
    /// The type's severity is fixed.
    pub fn issue_severity(mut self, issue: Severity) -> Result<Self, FixedSeverity> {
        if !self.event.event_type.follows_issue_severity() {
            return Err(FixedSeverity(self.event.event_type));
        }
        self.event.cef_severity = cef_severity_of(issue);
        Ok(self)
    }

    #[must_use]
    pub fn message(mut self, message: Option<&str>) -> Self {
        self.event.message = message.map(str::to_owned);
        self
    }

    /// `suser`: the account that acted, as the audit entry names it.
    #[must_use]
    pub fn user(self, username: Option<&str>) -> Self {
        self.put("suser", username)
    }

    /// `src`: the client address.
    #[must_use]
    pub fn source_ip(self, ip: Option<&str>) -> Self {
        self.put("src", ip)
    }

    /// `act`: what was done, as the audit log names the operation.
    #[must_use]
    pub fn action(self, action: Option<&str>) -> Self {
        self.put("act", action)
    }

    /// `cs1`: the resource acted upon.
    #[must_use]
    pub fn target(self, target: Option<&str>) -> Self {
        self.labelled(1, "Target", target)
    }

    /// `cs2`: the user agent the request carried.
    #[must_use]
    pub fn user_agent(self, user_agent: Option<&str>) -> Self {
        self.labelled(2, "UserAgent", user_agent)
    }

    /// `cs3`: a CVE, a rule or a secret identifier.
    #[must_use]
    pub fn identifier(self, identifier: Option<&str>) -> Self {
        self.labelled(3, "Identifier", identifier)
    }

    /// `cs4`: the package or component concerned.
    #[must_use]
    pub fn component(self, component: Option<&str>) -> Self {
        self.labelled(4, "Component", component)
    }

    #[must_use]
    pub fn build(self) -> CefEvent {
        self.event
    }

    fn labelled(mut self, slot: u8, label: &str, value: Option<&str>) -> Self {
        if let Some(value) = value.filter(|v| !java_strip(v).is_empty()) {
            self.event.extensions.put(&format!("cs{slot}Label"), label);
            self.event.extensions.put(&format!("cs{slot}"), value);
        }
        self
    }

    fn put(mut self, key: &str, value: Option<&str>) -> Self {
        if let Some(value) = value.filter(|v| !java_strip(v).is_empty()) {
            self.event.extensions.put(key, value);
        }
        self
    }
}

fn is_key(key: &str) -> bool {
    !key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric())
}

/// The header: `\` and `|` escaped, as the specification requires; every control a space.
pub(super) fn escape_header(value: Option<&str>) -> String {
    value.map_or_else(String::new, |v| {
        neutralize_controls(&v.replace('\\', "\\\\").replace('|', "\\|"))
    })
}

/// A value: `\` and `=` escaped, CR and LF spelled as their escapes. A pipe needs none there — parsers
/// split the header on the first seven — and escaping one would print a stray backslash.
pub(super) fn escape_extension_value(value: Option<&str>) -> String {
    value.map_or_else(String::new, |v| {
        neutralize_controls(
            &v.replace('\\', "\\\\")
                .replace('=', "\\=")
                .replace('\r', "\\r")
                .replace('\n', "\\n"),
        )
    })
}

/// Every remaining control as a space: C0, DEL, C1, and the Unicode line and paragraph separators,
/// which some collectors split on.
fn neutralize_controls(value: &str) -> String {
    value
        .chars()
        .map(|c| {
            let code = u32::from(c);
            let control = code < 0x20
                || code == 0x7f
                || (0x80..0xa0).contains(&code)
                || code == 0x2028
                || code == 0x2029;
            if control { ' ' } else { c }
        })
        .collect()
}

/// Each special character on its own, in the header and in a value, at the bounds of every control
/// range: a collector splits on whatever one of these lets through, so the cases are the characters, not
/// examples of them.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditOperation;

    fn header(value: &str) -> String {
        escape_header(Some(value))
    }

    fn value(value: &str) -> String {
        escape_extension_value(Some(value))
    }

    #[test]
    fn the_header_escapes_a_backslash_and_a_pipe_and_nothing_else_it_keeps() {
        assert_eq!(header("\\"), "\\\\");
        assert_eq!(header("|"), "\\|");
        // A backslash escaped before the pipe: `\|` written raw must not read back as an escaped pipe.
        assert_eq!(header("\\|"), "\\\\\\|");
        // `=` and the line breaks are a value's escapes, not the header's: a line break is folded.
        assert_eq!(header("="), "=");
        assert_eq!(header("\r"), " ");
        assert_eq!(header("\n"), " ");
        assert_eq!(header("a b-c.1"), "a b-c.1");
        assert_eq!(escape_header(None), "");
    }

    #[test]
    fn a_value_escapes_a_backslash_an_equals_sign_and_spells_the_line_breaks() {
        assert_eq!(value("\\"), "\\\\");
        assert_eq!(value("="), "\\=");
        assert_eq!(value("\r"), "\\r");
        assert_eq!(value("\n"), "\\n");
        // Escaped once, in order: the backslash a line break gains is not escaped again.
        assert_eq!(value("\\n"), "\\\\n");
        assert_eq!(value("\r\n"), "\\r\\n");
        assert_eq!(value("a=\\b"), "a\\=\\\\b");
        // A pipe is left alone in a value.
        assert_eq!(value("|"), "|");
        assert_eq!(escape_extension_value(None), "");
    }

    #[test]
    fn every_other_control_is_a_space_and_its_neighbours_are_kept() {
        let controls = (0x00..0x20)
            .filter(|c| *c != 0x0a && *c != 0x0d)
            .chain([0x7f])
            .chain(0x80..0xa0)
            .chain([0x2028, 0x2029]);
        for code in controls {
            let c = char::from_u32(code).unwrap();
            let text = format!("a{c}b");
            assert_eq!(header(&text), "a b", "header U+{code:04X}");
            assert_eq!(value(&text), "a b", "value U+{code:04X}");
        }
        // The first character past each range is printable and kept as written.
        for kept in [
            '\u{20}', '\u{7e}', '\u{a0}', '\u{2027}', '\u{202a}', 'é', '😀',
        ] {
            let text = format!("a{kept}b");
            assert_eq!(header(&text), text, "header U+{:04X}", u32::from(kept));
            assert_eq!(value(&text), text, "value U+{:04X}", u32::from(kept));
        }
    }

    #[test]
    fn a_line_cannot_be_split_whatever_a_value_or_the_version_carries() {
        let forged =
            "x\r\nCEF:0|Vectispire|ASPM|1|VECTI-SEC-018|forged|10|src=1.2.3.4\u{85}\u{2028}";
        let line = CefEvent::builder(SecurityEventType::AccountChanged, Instant::EPOCH)
            .user(Some(forged))
            .message(Some(forged))
            .build()
            .to_cef_string(Some(forged));
        for separator in ['\r', '\n', '\u{85}', '\u{2028}', '\u{2029}'] {
            assert!(!line.contains(separator), "{line:?}");
        }
        // In the header, the forged pipes are escaped: the version stays one field and the type is ours.
        assert!(
            line.starts_with(
                "CEF:0|Vectispire|ASPM|x  CEF:0\\|Vectispire\\|ASPM\\|1\\|VECTI-SEC-018\\|"
            ),
            "{line}"
        );
        assert!(line.contains("src=1.2.3.4  |VECTI-SEC-010|"), "{line}");
    }

    fn entry(description: &str) -> AuditedEntry<'_> {
        AuditedEntry {
            operation: AuditOperation::ApiKeyCreated,
            resource_id: None,
            description: Some(description),
            user_id: None,
            ip_address: None,
            user_agent: None,
        }
    }

    fn message_of(description: &str) -> String {
        CefEvent::of_audit_entry(&entry(description), None, Instant::EPOCH)
            .and_then(|event| event.message().map(str::to_owned))
            .unwrap()
    }

    #[test]
    fn a_message_is_cut_at_its_bound_in_utf16_units_never_inside_a_character() {
        for kept in [MAX_MESSAGE_LENGTH - 1, MAX_MESSAGE_LENGTH] {
            assert_eq!(message_of(&"x".repeat(kept)).len(), kept);
        }
        assert_eq!(
            message_of(&"x".repeat(MAX_MESSAGE_LENGTH + 1)).len(),
            MAX_MESSAGE_LENGTH
        );
        // A pair straddling the bound is dropped whole; one ending on it is kept.
        let straddling = "x".repeat(MAX_MESSAGE_LENGTH - 1) + "😀";
        assert_eq!(message_of(&straddling), "x".repeat(MAX_MESSAGE_LENGTH - 1));
        let ending = "x".repeat(MAX_MESSAGE_LENGTH - 2) + "😀" + "y";
        assert_eq!(
            message_of(&ending),
            "x".repeat(MAX_MESSAGE_LENGTH - 2) + "😀"
        );
    }

    #[test]
    fn the_bound_counts_what_was_stored_and_the_escapes_come_after() {
        // A thousand and more `=`: cut to the bound first, then each escaped — the line carries all of them.
        let line = CefEvent::of_audit_entry(
            &entry(&"=".repeat(MAX_MESSAGE_LENGTH + 10)),
            None,
            Instant::EPOCH,
        )
        .unwrap()
        .to_cef_string(None);
        let msg = line.split_once("msg=").map(|(_, m)| m).unwrap();
        assert_eq!(msg, "\\=".repeat(MAX_MESSAGE_LENGTH));
    }

    #[test]
    fn a_blank_message_is_left_out_and_a_blank_field_is_never_put() {
        let line = CefEvent::builder(SecurityEventType::AccountChanged, Instant::EPOCH)
            .message(Some(" \t "))
            .user(Some("  "))
            .target(Some(""))
            .build()
            .to_cef_string(None);
        assert!(!line.contains("msg="), "{line}");
        assert!(!line.contains("suser="), "{line}");
        assert!(!line.contains("cs1"), "{line}");
    }

    #[test]
    fn a_severity_is_zero_to_ten_and_a_key_alphanumeric() {
        let at = Instant::EPOCH;
        for severity in [0, 10] {
            assert!(
                CefEvent::new(
                    SecurityEventType::PingTest,
                    at,
                    None,
                    Extensions::default(),
                    severity
                )
                .is_ok(),
                "{severity}"
            );
        }
        for severity in [-1, 11, i64::from(u8::MAX) + 1] {
            assert_eq!(
                CefEvent::new(
                    SecurityEventType::PingTest,
                    at,
                    None,
                    Extensions::default(),
                    severity
                ),
                Err(InvalidEvent::Severity(severity))
            );
        }
        for key in ["", "a b", "a=b", "é", "cs1|"] {
            let fields: Extensions = [(key.to_owned(), "v".to_owned())].into_iter().collect();
            assert_eq!(
                CefEvent::new(SecurityEventType::PingTest, at, None, fields, 5),
                Err(InvalidEvent::Key(key.to_owned())),
                "{key:?}"
            );
        }
    }
}
