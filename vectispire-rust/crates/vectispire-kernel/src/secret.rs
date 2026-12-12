//! A secret held in memory — a password typed, a token issued, a key opened from its seal. **One type** for
//! every crate: the domain is the lowest crate the server, the storage, the agent and the interface all reach,
//! and the interface compiles it to wasm (`zeroize` and `subtle` are pure Rust).
//!
//! Before it, each holder wrote its own redacting `Debug` — and several did not: a login body, an account's
//! password, an enrolment, a forge token, a key issued once, a generated signing key all derived `Debug` over a
//! `String`, so one `tracing::debug!(?body)` put them in a log. A field typed `Secret` cannot be printed.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::fmt;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Wiped from memory when dropped, and never printed: `Debug` writes `<redacted>`, and there is no `Display`,
/// so a secret cannot reach a `format!` by accident. The value is read through [`Secret::expose`] alone — at
/// the one place that seals, hashes, signs or sends it.
///
/// **On the wire it is the plain string** (`#[serde(transparent)]`'s shape): a request or an answer that
/// carries one keeps its JSON, so the agent protocol and the CI/CD API are unchanged.
///
/// **`Clone`**, because the types that hold one are cloned where the value is still needed twice: the
/// interface's session hands its token to each request, a task's credential is handed to the clone and kept
/// for the redaction of its output, a request body is moved to a detached task. Each copy is a `Secret` of its
/// own and is wiped when it drops.
///
/// **In the browser, a secret is a `Secret` from the moment a form is sent — not while it is typed.** The
/// input's value lives in the DOM, and `oninput` hands the page a fresh `String` per keystroke from
/// JavaScript's own string: the interface's form signals hold that `String` until the submit wraps it, since a
/// `Secret` in the signal would wipe one copy of several nobody can wipe. What is printable is the typed text
/// in a signal; every struct and payload that carries it on (`ReplacementForm`, `SshKeyRequest`,
/// `LoginRequest`…) holds a `Secret`, and the interface's `tests/secrets_redacted.rs` checks them.
///
/// **`PartialEq` compares in constant time**, through [`Secret::matches`]: a comparison that stops at the first
/// differing byte tells whoever times it how much of a guess was right.
///
/// **No `Default`.** An empty secret stood for "none" — an unreadable seal opened to `""`, a page with no
/// session sent `Bearer ` — and an empty value is a value: a caller that means "absent" says
/// `Option<Secret>` (or an enum naming why), and the compiler makes the next reader handle it.
#[derive(Clone)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    /// The value, for the one place that must use it — a seal, a hash, a header, a signature.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether `presented` is this secret — **the one constant-time comparison of the workspace**, the one a
    /// webhook's token, its signature and every `==` between two secrets go through.
    ///
    /// The SHA-256 digests of both are compared with `subtle`, not the bytes: `subtle` compares two slices of
    /// different lengths by answering `false` at once, which would time the stored secret's length for an
    /// anonymous caller. Two digests are always 32 bytes, so the time depends on neither length nor on where
    /// the first difference is — what Java's `MessageDigest.isEqual` promised the webhook check.
    #[must_use]
    pub fn matches(&self, presented: &str) -> bool {
        let expected = Sha256::digest(self.0.as_bytes());
        let presented = Sha256::digest(presented.as_bytes());
        bool::from(expected.as_slice().ct_eq(presented.as_slice()))
    }
}

impl From<String> for Secret {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for Secret {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl PartialEq for Secret {
    fn eq(&self, other: &Self) -> bool {
        self.matches(other.expose())
    }
}

impl Eq for Secret {}

impl Serialize for Secret {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.expose())
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::new)
    }
}

/// The contract's shape: the plain string, as `Serialize` writes and `Deserialize` reads it.
#[cfg(feature = "schema")]
impl schemars::JsonSchema for Secret {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Secret".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({"type": "string"})
    }
}

/// Asserts that `{:?}` of `value` does not contain `secret` — the check every type holding one passes, in its
/// own crate's tests. Public (not `cfg(test)`) because those tests are other crates': the domain's
/// `tests/secrets_redacted.rs` (every wire type), crypto's keys and tokens, and the interface's
/// `tests/secrets_redacted.rs` (its forms and its session). The server, the agent and the scanning library
/// keep their own secrets in `Secret` fields under a derived `Debug`, redacted by the type, and do not call it
/// today; a type there that printed one some other way would be checked with this, in its crate. It panics,
/// so it is for tests only.
///
/// # Panics
/// When the secret is printed.
#[doc(hidden)]
pub fn assert_redacted(value: &impl fmt::Debug, secret: &str) {
    let printed = format!("{value:?}");
    assert!(
        !secret.is_empty() && !printed.contains(secret),
        "the secret is printed by {}: {printed}",
        std::any::type_name_of_val(value)
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    const TYPED: &str = "hunter2-hunter2";

    #[test]
    fn a_secret_is_never_printed_and_is_a_plain_string_on_the_wire() {
        let secret = Secret::new(TYPED);
        assert_eq!(format!("{secret:?}"), "<redacted>");
        assert_eq!(secret.expose(), TYPED);
        let json = serde_json::to_string(&secret).expect("json");
        assert_eq!(json, format!("\"{TYPED}\""));
        let back: Secret = serde_json::from_str(&json).expect("read");
        assert_eq!(back, secret);
        assert_ne!(back, Secret::new("hunter2-hunter3"));
        assert_ne!(back, Secret::new("hunter2"));
        assert!(secret.matches(TYPED));
        assert!(!secret.matches("hunter2-hunter3"));
        assert!(!secret.matches(""));
        assert!(!Secret::new("").matches(TYPED));
        assert!(Secret::new("").matches(""));
        assert_redacted(&Some(secret), TYPED);
    }

    #[test]
    #[should_panic(expected = "the secret is printed")]
    fn the_helper_fails_on_a_printed_secret() {
        assert_redacted(&TYPED.to_owned(), TYPED);
    }
}
