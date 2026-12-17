//! The outbound POST every integration sends through — the contract between whoever sends (the pinned
//! sender: the guard's check, the connection pinned to the addresses it checked, no redirect, bounded
//! body and time) and whoever has something to say (the notification channels, the SIEM export).
//! Java's `OutboundPost`: the destination is checked **at every send**, not only when it was entered.

use std::future::Future;
use std::pin::Pin;
use vectispire_domain::outbound::Policy;

/// One JSON POST: the body already encoded — a signature covers these exact bytes.
#[derive(Debug, Clone)]
pub struct JsonRequest<'a> {
    pub url: &'a str,
    pub body: &'a str,
    pub policy: Policy,
    /// What the destination is, in every refusal and log line: "Notification webhook", "Slack".
    pub label: &'a str,
    pub headers: &'a [(String, String)],
}

/// Why a POST did not deliver. Each says, in its sentence, what an operator can do about it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SendError {
    /// The guard refused the destination: Java's sentence (`Notification webhook: … is …`).
    #[error("{0}")]
    Refused(String),
    /// The destination answered outside 2xx — Java's `OutboundStatusException`, its sentence word for
    /// word: it reaches the outbox's `last_error` and the screens. Rate-limited is "slow down", not "no":
    /// nothing about the credential follows from it.
    #[error("{label}: HTTP {status}{}", if *rate_limited { ", rate-limited." } else { "." })]
    Status {
        label: String,
        status: u16,
        rate_limited: bool,
    },
    /// The connection, the TLS handshake or the time limit.
    #[error("{label}: {reason}")]
    Transport { label: String, reason: String },
}

/// The answer's body, on a 2xx.
pub type Sent = Result<String, SendError>;

/// Sends a JSON POST. Object-safe, so the state can hold one and a test can hold another.
pub trait JsonPost: Send + Sync + std::fmt::Debug {
    fn post_json<'a>(
        &'a self,
        request: JsonRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = Sent> + Send + 'a>>;
}
