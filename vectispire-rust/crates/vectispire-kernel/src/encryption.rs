//! Which key opens a stored secret — the state crypto finds and the credential screens list.

wire_enum! {
    /// Whether the configured keys still open a stored secret. A column and not a log line: a secret
    /// only the previous key opens has not finished being rotated, and one no key opens fails the next
    /// clone that needs it — hours later, in an agent.
    pub enum EncryptionState {
        Current => "current",
        PreviousKey => "previous_key",
        Unreadable => "unreadable",
    }
}
