//! The outbox's rules — Java's `OutboxRetry` and the messages it carries. A message becomes durable in
//! the transaction of the state it describes, and a relay delivers it later, at least once.
//!
//! **The rows are a data contract**: during a switch, a message Java queued may be relayed here and
//! the reverse, so a message type, its payload's field names and the stamped `message_id` are Java's.

use serde::{Deserialize, Serialize};
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_kernel::text::truncate_utf16;
use vectispire_kernel::wire_enum;

wire_enum! {
    pub enum Status {
        Pending => "pending",
        Sent => "sent",
        Failed => "failed",
    }
}

/// How often a message is tried before it is abandoned.
pub const MAX_ATTEMPTS: i32 = 8;
/// Messages one pass tries: a backlog of thousands must not hold the maintenance tick.
pub const MAX_PER_PASS: i64 = 20;
/// How long a claim keeps other instances off a message being delivered.
pub const CLAIM_WINDOW: Duration = Duration::minutes(5);
/// How long a held message waits before it is tried again — its attempts untouched.
pub const HOLD_INTERVAL: Duration = Duration::minutes(5);
/// How long a delivered message is kept before it is purged.
pub const SENT_RETENTION: Duration = Duration::days(7);
const BASE_BACKOFF: Duration = Duration::seconds(60);
const MAX_BACKOFF: Duration = Duration::hours(1);
const MAX_ERROR_LENGTH: usize = 500;

/// The wait after the n-th failed attempt: doubled each time from a minute, an hour at most. The
/// exponent is bounded, so a corrupted counter cannot wrap to a negative delay and retry at once.
#[must_use]
pub fn backoff(attempts: i32) -> Duration {
    if attempts <= 0 {
        return BASE_BACKOFF;
    }
    let exponent = (attempts - 1).min(20);
    let seconds = BASE_BACKOFF
        .whole_seconds()
        .saturating_mul(1_i64 << exponent);
    Duration::seconds(seconds.min(MAX_BACKOFF.whole_seconds()))
}

/// When the next attempt may run, or `None`: out of attempts, abandoned.
#[must_use]
pub fn next_attempt_at(attempts: i32, now: Instant) -> Option<Instant> {
    (attempts < MAX_ATTEMPTS).then(|| now + backoff(attempts))
}

/// The error kept on the row, as an operator reads it: `Kind: message`, within the column.
#[must_use]
pub fn recordable_error(kind: &str, message: &str) -> String {
    truncate_utf16(&format!("{kind}: {message}"), MAX_ERROR_LENGTH).to_owned()
}

/// A message on its way to the outbox: its type and its payload, serialized once, here.
#[derive(Debug, Clone, PartialEq)]
pub struct Outgoing {
    message_type: &'static str,
    payload: serde_json::Value,
}

impl Outgoing {
    /// # Errors
    /// The payload does not serialize.
    pub fn new<T: Serialize>(message_type: &'static str, payload: &T) -> serde_json::Result<Self> {
        Ok(Self {
            message_type,
            payload: serde_json::to_value(payload)?,
        })
    }

    #[must_use]
    pub const fn message_type(&self) -> &'static str {
        self.message_type
    }

    /// The payload as stored: its own fields, then `message_id` — the order Java's `ObjectNode.put`
    /// gives. A payload that is not a JSON object is stored as it is: only an object carries the id.
    #[must_use]
    pub fn stamped(&self, message_id: &str) -> String {
        let mut value = self.payload.clone();
        if let Some(object) = value.as_object_mut() {
            object.insert(
                "message_id".to_owned(),
                serde_json::Value::String(message_id.to_owned()),
            );
        }
        value.to_string()
    }
}

/// `agent_result_audit`: the audit entry of an accepted agent result, queued in the result's
/// transaction (decision 0033) — written after the commit, a stop in between lost it, and a re-sent
/// result is answered "no longer yours", so nothing ever wrote it again.
pub mod agent_result_audit {
    use super::{Deserialize, Serialize};

    pub const TYPE: &str = "agent_result_audit";

    /// Java's `AgentResultAuditDelivery.Queued`, as Jackson writes the record.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
    #[serde(rename_all = "camelCase")]
    pub struct Queued {
        pub scan_id: i64,
        pub description: String,
        pub agent_name: String,
        pub ip_address: Option<String>,
        pub user_agent: Option<String>,
    }

    impl Queued {
        /// The entry's description once delivered: the message's id, so two deliveries of one message
        /// — at least once — can be told from two results.
        #[must_use]
        pub fn delivered_description(&self, message_id: &str) -> String {
            format!("{} Delivery {message_id}.", self.description)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_from_a_minute_to_an_hour() {
        let minutes = |n| backoff(n).whole_seconds() / 60;
        assert_eq!(
            [0, 1, 2, 3, 6, 7, 8, 40].map(minutes),
            [1, 1, 2, 4, 32, 60, 60, 60]
        );
        let now = Instant::utc(2026, 6, 1, 12, 0, 0).unwrap();
        assert_eq!(next_attempt_at(7, now), Some(now + Duration::hours(1)));
        assert_eq!(next_attempt_at(8, now), None);
    }

    #[test]
    fn the_queued_audit_is_written_as_jackson_writes_the_record() {
        let queued = agent_result_audit::Queued {
            scan_id: 7,
            description: "Result accepted.".into(),
            agent_name: "edge".into(),
            ip_address: None,
            user_agent: Some("agent/1".into()),
        };
        assert_eq!(
            serde_json::to_string(&queued).unwrap(),
            r#"{"scanId":7,"description":"Result accepted.","agentName":"edge","ipAddress":null,"userAgent":"agent/1"}"#
        );
        assert_eq!(
            queued.delivered_description("m-1"),
            "Result accepted. Delivery m-1."
        );
        let outgoing = Outgoing::new(agent_result_audit::TYPE, &queued).unwrap();
        assert!(
            outgoing
                .stamped("m-1")
                .ends_with(r#""userAgent":"agent/1","message_id":"m-1"}"#)
        );
        assert_eq!(recordable_error("Storage", &"x".repeat(600)).len(), 500);
    }
}
