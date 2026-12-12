//! What an outbox row of type [`TYPE`] holds — Java's `SiemEvents.QueuedEvent`. **A data contract**:
//! during a switch, an event Java queued may be relayed here and the reverse.
//!
//! The event, not its rendering: the CEF line is rendered at delivery, so the product version and the
//! message id it carries are the ones in force when it leaves, and the column holds data rather than a
//! format.

use super::cef::{CefEvent, Extensions};
use super::event_type::SecurityEventType;
use crate::outbox::Outgoing;
use serde::{Deserialize, Serialize};
use vectispire_kernel::instant::Instant;

/// The outbox `message_type`. Stored on every row: it must not move.
pub const TYPE: &str = "siem_event";

/// The record as Jackson writes it: `eventType`, `timestamp` (epoch milliseconds, CEF's `rt` anyway),
/// `message`, `extensions` in their order, `cefSeverity` — in that order, `null`s written. The outbox
/// appends `message_id`, which a reader ignores.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct QueuedEvent {
    /// The type's constant name.
    pub event_type: String,
    pub timestamp: i64,
    pub message: Option<String>,
    /// Strings to strings, in the order they were put. A `null` value — which no writer produces — reads
    /// as an empty one, which is how the CEF line would render it.
    pub extensions: Option<serde_json::Map<String, serde_json::Value>>,
    /// The event's own severity. `null` in a row queued before it was stored, which leaves at its type's
    /// severity, as it would have then.
    pub cef_severity: Option<i64>,
}

/// Why a queued row cannot be sent — Java's `IllegalStateException`, counted and retried, then
/// abandoned: a row written by a newer version during an upgrade waits for that version's relay.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UnreadableEvent {
    #[error("SIEM event {0} names an event type this version does not know")]
    UnknownType(String),
    #[error("SIEM event {id} cannot be read: {reason}")]
    Invalid { id: String, reason: String },
}

impl QueuedEvent {
    #[must_use]
    pub fn of(event: &CefEvent) -> Self {
        Self {
            event_type: event.event_type().wire_name().to_owned(),
            timestamp: event.timestamp().unix_millis(),
            message: event.message().map(str::to_owned),
            extensions: Some(
                event
                    .extensions()
                    .iter()
                    .map(|(k, v)| (k.to_owned(), serde_json::Value::String(v.to_owned())))
                    .collect(),
            ),
            cef_severity: Some(i64::from(event.cef_severity())),
        }
    }

    /// The outbox message carrying `event`.
    ///
    /// # Errors
    /// The payload does not serialize — it is strings and integers, so never in practice.
    pub fn outgoing(event: &CefEvent) -> serde_json::Result<Outgoing> {
        Outgoing::new(TYPE, &Self::of(event))
    }

    /// The event to send, carrying the outbox message's id as `externalId`.
    ///
    /// # Errors
    /// A type this version does not know, or a row no event can be made of.
    pub fn to_event(&self, message_id: &str) -> Result<CefEvent, UnreadableEvent> {
        let event_type = SecurityEventType::from_wire(&self.event_type)
            .ok_or_else(|| UnreadableEvent::UnknownType(message_id.to_owned()))?;
        let invalid = |reason: String| UnreadableEvent::Invalid {
            id: message_id.to_owned(),
            reason,
        };
        let timestamp = Instant::from_unix_millis(self.timestamp)
            .ok_or_else(|| invalid(format!("no instant at {} ms", self.timestamp)))?;
        let mut extensions = Extensions::default();
        for (key, value) in self.extensions.iter().flatten() {
            let value = match value {
                serde_json::Value::String(text) => text.clone(),
                serde_json::Value::Null => String::new(),
                other => return Err(invalid(format!("the extension {key} is {other}"))),
            };
            extensions.put(key, value);
        }
        let severity = self
            .cef_severity
            .unwrap_or_else(|| i64::from(event_type.cef_severity()));
        CefEvent::new(
            event_type,
            timestamp,
            self.message.clone(),
            extensions,
            severity,
        )
        .map(|event| event.with_external_id(message_id))
        .map_err(|error| invalid(error.to_string()))
    }
}
