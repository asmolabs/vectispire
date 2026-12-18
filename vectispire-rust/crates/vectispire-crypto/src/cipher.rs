//! Encryption at rest — Java's `SecretCipher`: AES-256-GCM, `v2:base64(nonce ‖ ciphertext ‖ tag)`.
//!
//! **The associated data binds a ciphertext to its row.** Without it, whoever can write to the
//! database copies key A's ciphertext into row B, it decrypts cleanly, and repository A is cloned
//! with B's key — silently. The context is therefore a type built only by the constructors below:
//! a context string assembled at a call site is how two spellings of one place come about, and a
//! value sealed under one is unreadable under the other.

use crate::key::EncryptionKey;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use std::fmt;
use vectispire_kernel::secret::Secret;
use zeroize::Zeroizing;

/// The marker every ciphertext carries; public so a caller can ask "was this ever encrypted"
/// without attempting a decryption — a lost key and a never-encrypted value both fail to open,
/// and call for opposite handling.
pub const FORMAT_PREFIX: &str = "v2:";
const NONCE_BYTES: usize = 12;
const TAG_BYTES: usize = 16;

/// Where a secret lives. Each constructor is the one definition of its place.
#[derive(Clone, PartialEq, Eq)]
pub struct Context(String);

impl Context {
    #[must_use]
    pub fn ssh_private_key(key_id: &str) -> Self {
        Self(format!("ssh_key:{key_id}:private_key"))
    }

    /// **The row's id and the host the token is presented to** (decision 0022, amended 17/12/2026). The
    /// id alone bound the ciphertext to its row and left the row's host free: whoever writes to the
    /// database and holds no key renamed the host, pointed a repository there, and was sent the token in
    /// the clear — the one way that hand had to read a secret it cannot decrypt. The host as the row
    /// stores it: a row whose host was rewritten no longer opens.
    #[must_use]
    pub fn git_token(token_id: &str, host: &str) -> Self {
        Self(format!("git_token:{token_id}:{host}:token"))
    }

    /// What a token was sealed for before its host was bound — the JVM's bytes, and this build's until
    /// 17/12/2026. **Read by the binding pass alone** (`vectispire reseal-secrets
    /// --bind-git-token-hosts`), never where a token is used: a context accepted at use would leave the
    /// host as free as it was.
    #[must_use]
    pub fn git_token_without_host(token_id: &str) -> Self {
        Self(format!("git_token:{token_id}:token"))
    }

    #[must_use]
    pub fn forge_connection(connection_id: &str) -> Self {
        Self(format!("forge_connection:{connection_id}:token"))
    }

    #[must_use]
    pub fn totp_secret(user_id: i64) -> Self {
        Self(format!("user:totp_secret:{user_id}"))
    }

    #[must_use]
    pub fn mfa_backup_codes(user_id: i64) -> Self {
        Self(format!("user:backup_codes:{user_id}"))
    }

    #[must_use]
    pub fn siem_auth_header() -> Self {
        Self("siem_config:auth_header".to_owned())
    }

    #[must_use]
    pub fn ticket_token() -> Self {
        Self("setting:ticket_token".to_owned())
    }

    #[must_use]
    pub fn ticket_webhook_secret() -> Self {
        Self("setting:ticket_webhook_secret".to_owned())
    }

    #[must_use]
    pub fn notification_webhook_secret() -> Self {
        Self("setting:notification_webhook_secret".to_owned())
    }

    #[must_use]
    pub fn openai_key() -> Self {
        Self("ai_review_openai_key".to_owned())
    }

    /// A scan's source excerpts for a model (decision 0051 §4), bound to the scan.
    #[must_use]
    pub fn scan_excerpts(scan_id: i64) -> Self {
        Self(format!("scan:{scan_id}:asvs_excerpts"))
    }

    /// One chapter's exchange with a model (decision 0051 §6), bound to its request and chapter.
    #[must_use]
    pub fn suggestion_exchange(request_id: i64, chapter: &str) -> Self {
        Self(format!(
            "checklist_suggestion_request:{request_id}:{chapter}:exchange"
        ))
    }

    #[must_use]
    pub fn document_signing_key() -> Self {
        Self("internal:document_signing_key".to_owned())
    }

    #[must_use]
    pub fn document_signing_keys() -> Self {
        Self("internal:document_signing_keys".to_owned())
    }
}

impl Context {
    /// The associated data as bytes — AES-GCM's, and Vault Transit's key-derivation context.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl fmt::Debug for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Context({})", self.0)
    }
}

/// Seals `plain` for `context`. An empty value stays empty, as in Java: there is nothing to
/// protect, and a column that held `""` must keep meaning "not set".
///
/// **Crate-private**: a caller seals through [`crate::Keyring::seal`], which uses the current key and no
/// other — "seal only with the current key" is the type's rule, not a convention at every call site.
pub(crate) fn seal(
    key: &EncryptionKey,
    plain: &str,
    context: &Context,
) -> Result<String, crate::RandomFailure> {
    if plain.is_empty() {
        return Ok(String::new());
    }
    let mut nonce = [0_u8; NONCE_BYTES];
    crate::token::fill_random(&mut nonce)?;
    Ok(seal_with_nonce(key, plain, context, nonce))
}

/// The layout, apart from the random nonce — so that a test holds it against the JVM's bytes.
fn seal_with_nonce(
    key: &EncryptionKey,
    plain: &str,
    context: &Context,
    nonce: [u8; NONCE_BYTES],
) -> String {
    let cipher = Aes256Gcm::new(key.material().into());
    let sealed = cipher
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: plain.as_bytes(),
                aad: context.0.as_bytes(),
            },
        )
        .unwrap_or_else(|_| unreachable!("GCM encryption of a bounded message cannot fail"));
    let mut combined = Vec::with_capacity(NONCE_BYTES + sealed.len());
    combined.extend_from_slice(&nonce);
    combined.extend_from_slice(&sealed);
    format!("{FORMAT_PREFIX}{}", STANDARD.encode(combined))
}

/// `None` when this key does not open this value — **never an error**. During a rotation failing
/// with one key is the ordinary path; and a wrong key, a wrong context and an altered value look
/// alike on purpose, since telling them apart tells an attacker which one they got right.
///
/// The plain text is a [`Secret`]: wiped when dropped, and so is the buffer it was decrypted into, even
/// when it is not UTF-8.
#[must_use]
pub fn open(key: &EncryptionKey, sealed: &str, context: &Context) -> Option<Secret> {
    let combined = STANDARD.decode(sealed.strip_prefix(FORMAT_PREFIX)?).ok()?;
    if combined.len() < NONCE_BYTES + TAG_BYTES {
        return None;
    }
    let (nonce, body) = combined.split_at(NONCE_BYTES);
    let cipher = Aes256Gcm::new(key.material().into());
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                &Nonce::try_from(nonce).ok()?,
                Payload {
                    msg: body,
                    aad: context.0.as_bytes(),
                },
            )
            .ok()?,
    );
    std::str::from_utf8(&plain).ok().map(Secret::new)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretState {
    Current,
    PreviousKey,
    Unreadable,
}

/// What the credentials' screen says of a stored secret: `current`, `previous_key`, `unreadable` —
/// `SecretState.name().toLowerCase()`.
impl From<SecretState> for vectispire_kernel::encryption::EncryptionState {
    fn from(state: SecretState) -> Self {
        match state {
            SecretState::Current => Self::Current,
            SecretState::PreviousKey => Self::PreviousKey,
            SecretState::Unreadable => Self::Unreadable,
        }
    }
}

/// A stored value opened — the plain text and which key opened it — or not. The text is a [`Secret`]: never
/// printed, wiped on drop.
///
/// **An unreadable value has no plain text**, rather than an empty one: it was once `plain: ""` beside
/// `state: Unreadable`, and a caller that forgot to look at the state sent an empty token, or sealed `""` back
/// over the value no key opened. A caller now reaches the text through [`Decrypted::plain`] or
/// [`Decrypted::into_plain`], which answer `None` for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decrypted {
    /// Opened by the current key.
    Current(Secret),
    /// Opened by a key being rotated away from: readable, and to be sealed again under the current one.
    PreviousKey(Secret),
    /// No configured key opens it.
    Unreadable,
}

impl Decrypted {
    /// Which key opened it — what the census counts and the credentials' screen shows.
    #[must_use]
    pub const fn state(&self) -> SecretState {
        match self {
            Self::Current(_) => SecretState::Current,
            Self::PreviousKey(_) => SecretState::PreviousKey,
            Self::Unreadable => SecretState::Unreadable,
        }
    }

    /// The plain text — `None` when no key opened it.
    #[must_use]
    pub const fn plain(&self) -> Option<&Secret> {
        match self {
            Self::Current(plain) | Self::PreviousKey(plain) => Some(plain),
            Self::Unreadable => None,
        }
    }

    /// [`Self::plain`], taken.
    #[must_use]
    pub fn into_plain(self) -> Option<Secret> {
        match self {
            Self::Current(plain) | Self::PreviousKey(plain) => Some(plain),
            Self::Unreadable => None,
        }
    }
}

/// Opens `sealed` with the keyring — [`crate::Keyring::open`]: the current key, then each previous one,
/// `Current` only for the current key.
#[must_use]
pub fn open_with_any(keys: &crate::Keyring, sealed: &str, context: &Context) -> Decrypted {
    keys.open(sealed, context)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> EncryptionKey {
        EncryptionKey::derive(&STANDARD.encode([seed; 32])).expect("key")
    }

    #[test]
    fn a_ciphertext_moved_to_another_row_does_not_open() {
        let here = Context::git_token("a", "git.example.org");
        let sealed = seal(&key(1), "secret", &here).expect("seal");
        assert!(sealed.starts_with(FORMAT_PREFIX));
        assert_eq!(open(&key(1), &sealed, &here), Some(Secret::new("secret")));
        assert_eq!(
            open(
                &key(1),
                &sealed,
                &Context::git_token("b", "git.example.org")
            ),
            None
        );
        assert_eq!(open(&key(2), &sealed, &here), None);
    }

    /// A token is sealed for the host it is presented to: the row's host rewritten, it no longer opens — and
    /// neither context opens what the other sealed, so a token is never carried over by being read.
    #[test]
    fn a_token_whose_host_was_rewritten_does_not_open() {
        let here = Context::git_token("a", "git.example.org");
        let sealed = seal(&key(1), "secret", &here).expect("seal");
        for elsewhere in [
            "evil.example",
            "git.example.org.evil.example",
            "",
            "GIT.example.org",
        ] {
            assert_eq!(
                open(&key(1), &sealed, &Context::git_token("a", elsewhere)),
                None,
                "{elsewhere}"
            );
        }
        let earlier = Context::git_token_without_host("a");
        assert_eq!(open(&key(1), &sealed, &earlier), None);
        let before = seal(&key(1), "secret", &earlier).expect("seal");
        assert_eq!(open(&key(1), &before, &here), None);
        // A host that spells the rest of the earlier place opens nothing either.
        assert_eq!(
            open(&key(1), &before, &Context::git_token("a", "token")),
            None
        );
    }

    #[test]
    fn rotation_reports_which_key_opened() {
        let context = Context::ticket_token();
        let sealed = seal(&key(1), "t", &context).expect("seal");
        assert_eq!(
            open_with_any(&vec![key(2), key(1)].into(), &sealed, &context).state(),
            SecretState::PreviousKey
        );
        assert_eq!(
            open_with_any(&vec![key(1)].into(), &sealed, &context).state(),
            SecretState::Current
        );
        assert_eq!(
            open_with_any(&vec![key(3)].into(), &sealed, &context).state(),
            SecretState::Unreadable
        );
        assert_eq!(
            open_with_any(&vec![key(1)].into(), "plain", &context),
            Decrypted::Unreadable
        );
    }

    /// Sealed by the JVM's AES-GCM (`parity/Golden.java`): key all ones, nonce zero, context
    /// `git_token:a:token`. Opening it proves the layout and the associated data agree, not
    /// merely that this side round-trips with itself.
    #[test]
    fn opens_what_the_jvm_sealed() {
        let sealed = "v2:AAAAAAAAAAAAAAAAzFD7rhBPfe7xLYhuknA7swA47XC+Fw==";
        assert_eq!(
            open(&key(1), sealed, &Context::git_token_without_host("a")),
            Some(Secret::new("secret"))
        );
        assert_eq!(
            open(&key(1), sealed, &Context::git_token_without_host("b")),
            None
        );
    }

    /// Sealed by the JVM's AES-GCM (`java parity/Golden.java`, `SEALED_CREDENTIAL`): key all ones, nonce
    /// 0..11, the contexts `SecretCipher.privateKeyContext`, `gitTokenContext` and `forgeConnectionContext` give a row. The bytes are
    /// the same both ways: what the credentials' screen seals here, Java opens, and the reverse.
    #[test]
    fn credentials_are_sealed_as_the_jvm_seals_them() {
        let nonce: [u8; NONCE_BYTES] = std::array::from_fn(|i| u8::try_from(i).unwrap_or(0));
        let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\nécrit à la main\n-----END OPENSSH PRIVATE KEY-----";
        let cases = [
            (
                Context::ssh_private_key("0b4e7c1a-3f2d-4e5b-9a8c-1d2e3f4a5b6c"),
                pem,
                "v2:AAECAwQFBgcICQoLlou4Cw28Qz63JMeLcCyG8P2OS1qn2BNBJY8Yy+TeEJ9//veuE/BQxGg5Su+QQ7HxDK87UyLJMsSFvptBy5WkwSlmi+luOE5eF6QST1hratQnVFzJseq5ggjIkaU1V6N2A+GFwx0NlpStkvKDWoWYPOa19X+cCjxRxdZeyuXWCZ0=",
            ),
            (
                // The JVM seals a token for its row alone: the place the binding pass reads (decision 0022).
                Context::git_token_without_host("7c9e6679-7425-40de-944b-e07fc1f90ae7"),
                "glpat-Abc_123-xyz",
                "v2:AAECAwQFBgcICQoL3MrlR1TTRxudNdb2E0Sw2tTQoQlRP5GOP2i3uoQ0U9FZ",
            ),
            // A forge connection's token, under `forgeConnectionContext`: what the connections' screen seals
            // here a Java control plane's discovery opens, and the reverse.
            (
                Context::forge_connection("3f2504e0-4f89-11d3-9a0c-0305e82c3301"),
                "github_pat_11ABCDEFG0_é-ünïcode",
                "v2:AAECAwQFBgcICQoL3M/hTlWcWQmfHrj1ESiK4OqDLU3FzoapXAmE7mIoXt02ti6l/TuO6nbyeZeE3fdw6+0=",
            ),
        ];
        for (context, plain, jvm) in cases {
            assert_eq!(seal_with_nonce(&key(1), plain, &context, nonce), jvm);
            assert_eq!(open(&key(1), jvm, &context), Some(Secret::new(plain)));
        }
    }

    /// Sealed by the JVM (`java parity/Totp.java`, `SEALED`): a TOTP secret as the client sent it and the
    /// backup codes joined by commas, under `user:totp_secret:<id>` and `user:backup_codes:<id>` — key all
    /// ones, nonce 0..11. What an enrolment seals here is what Java would have stored, byte for byte.
    #[test]
    fn second_factor_secrets_are_sealed_as_the_jvm_seals_them() {
        let nonce: [u8; NONCE_BYTES] = std::array::from_fn(|i| u8::try_from(i).unwrap_or(0));
        let cases = [
            (
                Context::totp_secret(42),
                "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
                "v2:AAECAwQFBgcICQoL/OPPYmewRC+5M9SQcSaC8umDMU6y3wdWNpML1PDId+MoCUzT8sPmQYzX+zVVHYWk",
            ),
            (
                Context::totp_secret(7),
                "gezd gnbv gy3t qojq",
                "v2:AAECAwQFBgcICQoL3MPvQgCZaBuISoC9Ex3o0sGsGtUZgTYb5OzPybBJi0+C2Ro=",
            ),
            (
                Context::mfa_backup_codes(42),
                "a1b2-c3d4,e5f6-g7h8,i9j0-k1l2,m3n4-o5p6,q7r8-s9t0,u1v2-w3x4,y5z6-a7b8,c9d0-e1f2",
                "v2:AAECAwQFBgcICQoL2pf3FA2dNR3KRoLxRl/lxJmuUyacqC8wXKEJ7JOrUIE85/fLRLMkhHtgdq3cc7n3ZtslFjCRWvL3h+4suGN3lHZuyKuVtA0LErRSSwBjUuvFSbphD+3wwWkHU2CZj2U=",
            ),
            (
                Context::mfa_backup_codes(42),
                "a1b2-c3d4,u1v2-w3x4",
                "v2:AAECAwQFBgcICQoL2pf3FA2dNR3KRpL1Vlvl1J2+X2K8EJMdObhQFkO55kiUpwM=",
            ),
        ];
        for (context, plain, jvm) in cases {
            assert_eq!(seal_with_nonce(&key(1), plain, &context, nonce), jvm);
        }
    }
}
