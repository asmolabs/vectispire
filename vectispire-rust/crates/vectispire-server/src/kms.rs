//! Who holds the key every stored secret is sealed under — Java's `KmsProvider`, `LocalKmsProvider` and
//! `VaultKmsProvider`: `ENCRYPTION_KEY` on this host ([`Kms::Local`]), or HashiCorp Vault's Transit engine
//! ([`Kms::Vault`], `VECTISPIRE_ENCRYPTION_KMS_TYPE=vault`).
//!
//! **Asynchronous at this boundary only.** With Vault, sealing and opening are a round trip to it; the local
//! AEAD stays the synchronous [`Keyring::seal`] and [`Keyring::open`] underneath, and a `v2:` value is
//! opened without a call whoever holds custody.
//!
//! **Fails closed.** Asked for Vault, the start reads the Transit key and stops when Vault does not answer
//! or refuses — never falling back to the local key, which would move every later write out of Vault's
//! custody, and leave secrets a later start that reaches Transit cannot tell apart. A seal Vault does not
//! answer is an error and nothing is stored; an open Vault does not answer is `Unreadable`, which every
//! caller already treats as "refuse", never as "send it without".
//!
//! **The token never leaves this module.** It travels in `X-Vault-Token` and nowhere else: `Debug` prints
//! it redacted, and every sentence built from Vault's answers has it cut out ([`VaultError`]).

use crate::outbound::OutboundGuard;
use crate::pinned::{Call, Method, OutboundHttp};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use vectispire_crypto::transit::{self, KeyFacts};
use vectispire_crypto::{Context, Decrypted, EncryptionKey, Keyring, SecretState};
use vectispire_domain::outbound::Policy;
use vectispire_domain::pinned_ca::PinnedCa;
use vectispire_domain::secret::Secret;

/// Java's `VaultKmsProvider.TIMEOUT`: each connection and read; the whole exchange gets twice it.
const TIMEOUT: Duration = Duration::from_secs(5);

/// What the outbound door's refusals and the log call it — Java's label.
const LABEL: &str = "Vault KMS";

/// `VECTISPIRE_ENCRYPTION_VAULT_TOKEN[_FILE]`. Printed redacted (its [`Secret`]), compared nowhere.
#[derive(Debug, Clone)]
pub struct VaultToken(Secret);

impl VaultToken {
    /// `None` for a blank token: Java's `isConfigured` read blank as absent.
    #[must_use]
    pub fn new(token: &str) -> Option<Self> {
        let token = token.trim();
        (!token.is_empty()).then(|| Self(Secret::new(token)))
    }
}

/// Where Vault is and which Transit key seals — `vectispire.encryption.vault-*`, read and refused at start by
/// [`crate::config`].
#[derive(Debug, Clone)]
pub struct VaultSettings {
    /// `VECTISPIRE_ENCRYPTION_VAULT_ENDPOINT`, an http(s) URL, its trailing slashes dropped (Java's).
    pub endpoint: String,
    pub token: VaultToken,
    /// `VECTISPIRE_ENCRYPTION_VAULT_KEY_NAME`, `vectispire` unset.
    pub key_name: String,
    /// `VECTISPIRE_ENCRYPTION_VAULT_MOUNT_PATH`, `transit` unset.
    pub mount_path: String,
    /// `VECTISPIRE_ENCRYPTION_VAULT_CA`: Vault's certificate verified against this alone, in place of the public
    /// roots — Rust's own; Java trusted the JVM's `cacerts`.
    pub ca: Option<PinnedCa>,
}

impl VaultSettings {
    fn url(&self, action: &str) -> String {
        format!(
            "{}/v1/{}/{action}/{}",
            self.endpoint, self.mount_path, self.key_name
        )
    }
}

/// The exchange that failed, in the sentences.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Encrypt,
    Decrypt,
    ReadKey,
}

impl fmt::Display for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Encrypt => "encryption",
            Self::Decrypt => "decryption",
            Self::ReadKey => "reading of the Transit key",
        })
    }
}

/// Why Vault did not seal, open or describe its key. **Never the token**: what Vault said is quoted with the
/// token cut out of it, should a proxy in front of Vault echo the request.
#[derive(Clone, PartialEq, Eq, thiserror::Error)]
pub enum VaultError {
    #[error("Vault Transit at {endpoint} could not be reached for the {operation}: {reason}")]
    Unreachable {
        endpoint: String,
        operation: Operation,
        reason: String,
    },
    #[error("Vault Transit at {endpoint} refused the {operation} (HTTP {status}){}{}",
        if reasons.is_empty() { String::new() } else { format!(": {reasons}") },
        if *status == 404 && *operation == Operation::ReadKey { " — the key does not exist, or the mount is not a Transit engine" } else { "" })]
    Refused {
        endpoint: String,
        operation: Operation,
        status: u16,
        reasons: String,
    },
    /// Java's sentence: a context sent to an ordinary key is ignored by Vault, silently.
    #[error(
        "Vault Transit key \"{key}\" is not a derived key, so Vault would ignore the context that binds each secret to its row. Create the key with derived=true (vault write -f {mount}/keys/{key} derived=true) and point Vectispire at it."
    )]
    NotDerived { key: String, mount: String },
    #[error("Vault Transit at {endpoint}, {operation}: {missing}")]
    Malformed {
        endpoint: String,
        operation: Operation,
        missing: transit::Malformed,
    },
}

/// The sentence, not the structure: `main` returns this error, and Rust prints a returned error with `Debug`.
impl fmt::Debug for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// The Transit engine, once its key has been read.
pub struct Transit {
    settings: VaultSettings,
    http: OutboundHttp,
    /// What the start read of the key. `derived` never changes on a Transit key.
    key: KeyFacts,
    /// Whether the last exchange with Vault succeeded — what the compliance assessment is told.
    answering: AtomicBool,
}

impl fmt::Debug for Transit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Transit")
            .field("endpoint", &self.settings.endpoint)
            .field("mount_path", &self.settings.mount_path)
            .field("key_name", &self.settings.key_name)
            .field("derived", &self.key.derived)
            .finish_non_exhaustive()
    }
}

impl Transit {
    /// Reads the Transit key through the outbound door (`Policy::InternalAllowed`, Java's): Vault is usually
    /// on the private network. **Refused when Vault does not describe its key** — unreachable, the token
    /// refused, the key missing: the start stops rather than run with a custody it cannot use.
    ///
    /// A key that is not derived is accepted, said at error level: the values already sealed under it stay
    /// readable — refusing would lock the deployment out of its own secrets, and Vault cannot convert a key —
    /// and nothing new is sealed under it ([`VaultError::NotDerived`]).
    ///
    /// # Errors
    /// [`VaultError`] naming Vault and what failed.
    pub async fn start(settings: VaultSettings, guard: OutboundGuard) -> Result<Self, VaultError> {
        let http = OutboundHttp::with_timeout(guard, TIMEOUT);
        let mut transit = Self {
            settings,
            http,
            key: KeyFacts {
                derived: false,
                latest_version: 0,
            },
            answering: AtomicBool::new(false),
        };
        transit.key = transit.read_key().await?;
        if !transit.key.derived {
            tracing::error!(
                key = transit.settings.key_name,
                "Vault Transit key \"{}\" is not derived: the ciphertexts it holds are not bound to their rows, and one moved to another row would still decrypt. Nothing new is encrypted under it; re-save the secrets after switching to a key created with derived=true.",
                transit.settings.key_name
            );
        }
        Ok(transit)
    }

    /// What the start read of the key.
    #[must_use]
    pub const fn key(&self) -> KeyFacts {
        self.key
    }

    /// `GET /v1/{mount}/keys/{key}`.
    async fn read_key(&self) -> Result<KeyFacts, VaultError> {
        let answer = self
            .exchange(Method::Get, "keys", None, Operation::ReadKey)
            .await?;
        transit::key_facts(&answer).map_err(|missing| self.malformed(Operation::ReadKey, missing))
    }

    /// Seals under the Transit key, the context sent for its derivation.
    ///
    /// # Errors
    /// [`VaultError::NotDerived`] before any call when the key would ignore the context; otherwise what the
    /// exchange met.
    pub async fn encrypt(&self, plain: &str, context: &Context) -> Result<String, VaultError> {
        if !self.key.derived {
            return Err(VaultError::NotDerived {
                key: self.settings.key_name.clone(),
                mount: self.settings.mount_path.clone(),
            });
        }
        let body = transit::encrypt_body(plain, context);
        let answer = self
            .exchange(Method::Post, "encrypt", Some(&body), Operation::Encrypt)
            .await?;
        transit::ciphertext_of(&answer)
            .map_err(|missing| self.malformed(Operation::Encrypt, missing))
    }

    /// Opens a `vault:` value with the context it was sealed for.
    ///
    /// # Errors
    /// What the exchange met: a value Vault cannot open — another context, another key — is its `400`.
    pub async fn decrypt(&self, ciphertext: &str, context: &Context) -> Result<Secret, VaultError> {
        let body = transit::decrypt_body(ciphertext, context);
        let answer = self
            .exchange(Method::Post, "decrypt", Some(&body), Operation::Decrypt)
            .await?;
        transit::plaintext_of(&answer)
            .map_err(|missing| self.malformed(Operation::Decrypt, missing))
    }

    /// Whether Vault answers now: the key read again.
    pub async fn answers(&self) -> bool {
        self.read_key().await.is_ok()
    }

    async fn exchange(
        &self,
        method: Method,
        action: &str,
        body: Option<&str>,
        operation: Operation,
    ) -> Result<String, VaultError> {
        let url = self.settings.url(action);
        let headers = [
            (
                "X-Vault-Token".to_owned(),
                self.settings.token.0.expose().to_owned(),
            ),
            ("Content-Type".to_owned(), "application/json".to_owned()),
        ];
        let sent = self
            .http
            .call(Call {
                method,
                url: &url,
                policy: Policy::InternalAllowed,
                label: LABEL,
                headers: &headers,
                body,
                trust: self.settings.ca.as_ref(),
            })
            .await;
        let outcome = match sent {
            Err(failure) => Err(VaultError::Unreachable {
                endpoint: self.settings.endpoint.clone(),
                operation,
                reason: self.redacted(&failure.to_string()),
            }),
            Ok(answer) if answer.status == 200 => Ok(answer.body),
            Ok(answer) => Err(VaultError::Refused {
                endpoint: self.settings.endpoint.clone(),
                operation,
                status: answer.status,
                reasons: self.redacted(&transit::errors_of(&answer.body)),
            }),
        };
        self.answering.store(outcome.is_ok(), Ordering::Relaxed);
        outcome
    }

    fn malformed(&self, operation: Operation, missing: transit::Malformed) -> VaultError {
        VaultError::Malformed {
            endpoint: self.settings.endpoint.clone(),
            operation,
            missing,
        }
    }

    /// `text` with the token cut out, wherever it appears.
    fn redacted(&self, text: &str) -> String {
        text.replace(self.settings.token.0.expose(), "<token>")
    }
}

/// Why a value was not sealed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SealError {
    /// Java's `MissingEncryptionKeyException`: the deployment misconfigured rather than broken.
    #[error(
        "No encryption key is configured: a new value cannot be encrypted. Generate one with `openssl rand -base64 32` and set ENCRYPTION_KEY before saving a secret."
    )]
    NoKey,
    #[error(transparent)]
    Vault(#[from] VaultError),
    #[error("the system's random source failed: {0}")]
    Random(String),
}

impl From<vectispire_crypto::SealFailure> for SealError {
    fn from(failure: vectispire_crypto::SealFailure) -> Self {
        match failure {
            vectispire_crypto::SealFailure::NoCurrentKey => Self::NoKey,
            vectispire_crypto::SealFailure::Random(random) => Self::Random(random.to_string()),
        }
    }
}

/// A missing key is Java's 412 `encryption-key-missing` — an operator reading it sets a variable rather than
/// opening a ticket; Vault not sealing is a 503 naming Vault, its cause (the endpoint, Vault's words) in the
/// log only; the random source a 500.
impl From<SealError> for crate::error::ApiError {
    fn from(error: SealError) -> Self {
        use axum::http::StatusCode;
        use vectispire_domain::problem::ProblemCode;
        match error {
            SealError::NoKey => Self::new(
                StatusCode::PRECONDITION_FAILED,
                ProblemCode::EncryptionKeyMissing,
                error.to_string(),
            ),
            SealError::Vault(failure) => {
                tracing::error!(%failure, "Vault did not seal a value; nothing was stored");
                Self::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    ProblemCode::Unavailable,
                    "Vault did not encrypt the value, so nothing was saved. The cause is in the control plane's log.",
                )
            }
            SealError::Random(_) => Self::internal(&error),
        }
    }
}

/// The deployment's custody: the local keys, or Vault Transit beside them.
#[derive(Debug, Clone)]
pub enum Kms {
    /// `ENCRYPTION_KEY` seals; it and `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS` open.
    Local(Keyring),
    /// Vault seals and opens every `vault:` value; the local keys still open the `v2:` values written before
    /// Vault held custody — Java's fallback — and seal nothing.
    Vault {
        transit: Arc<Transit>,
        local: Keyring,
    },
}

impl From<Keyring> for Kms {
    fn from(keys: Keyring) -> Self {
        Self::Local(keys)
    }
}

/// The first key current, the rest previous — the tests' and fixtures' order ([`Keyring`]'s own `From`).
impl From<Vec<EncryptionKey>> for Kms {
    fn from(keys: Vec<EncryptionKey>) -> Self {
        Self::Local(keys.into())
    }
}

impl Default for Kms {
    fn default() -> Self {
        Self::Local(Keyring::none())
    }
}

impl Kms {
    /// The local keys — what a `v2:` value opens with, whoever holds custody.
    #[must_use]
    pub const fn local(&self) -> &Keyring {
        match self {
            Self::Local(keys) | Self::Vault { local: keys, .. } => keys,
        }
    }

    /// The Transit engine, when Vault holds custody.
    #[must_use]
    pub fn transit(&self) -> Option<&Transit> {
        match self {
            Self::Local(_) => None,
            Self::Vault { transit, .. } => Some(transit),
        }
    }

    /// Whether a new value can be sealed: `ENCRYPTION_KEY` set, or a derived Transit key — Java's
    /// `isConfigured`, which a screen asks before asking for a secret.
    #[must_use]
    pub fn can_seal(&self) -> bool {
        match self {
            Self::Local(keys) => keys.current().is_some(),
            Self::Vault { transit, .. } => transit.key.derived,
        }
    }

    /// Seals `plain` for `context`. Empty stays empty, as Java's: a column that held `""` keeps meaning "not set".
    ///
    /// # Errors
    /// [`SealError::NoKey`] without `ENCRYPTION_KEY` (locally), [`SealError::Vault`] when Vault does not seal —
    /// **never a local seal in its place**.
    pub async fn seal(&self, plain: &str, context: &Context) -> Result<String, SealError> {
        if plain.is_empty() {
            return Ok(String::new());
        }
        match self {
            Self::Local(keys) => keys.seal(plain, context).map_err(SealError::from),
            Self::Vault { transit, .. } => Ok(transit.encrypt(plain, context).await?),
        }
    }

    /// Opens a stored value and says what it was sealed under.
    ///
    /// - a `vault:` value: opened by Vault, `Current`; `Unreadable` when Vault does not open it (logged with
    ///   Vault's reason) or when Vault holds no custody here;
    /// - a `v2:` value: opened by the local keys. **Under Vault's custody a value the local key opens is
    ///   `PreviousKey`**, never `Current` as Java called it: it is a value still to move into Vault, and the
    ///   census and the re-sealing paths treat it as such (see "Differences with Java").
    pub async fn open(&self, stored: &str, context: &Context) -> Decrypted {
        match self {
            Self::Local(keys) => keys.open(stored, context),
            Self::Vault {
                transit: engine, ..
            } if transit::is_transit(stored) => match engine.decrypt(stored, context).await {
                Ok(plain) => Decrypted {
                    plain,
                    state: SecretState::Current,
                },
                Err(failure) => {
                    tracing::warn!(%failure, ?context, "a value sealed by Vault was not opened");
                    unreadable()
                }
            },
            Self::Vault { local, .. } => {
                let opened = local.open(stored, context);
                match opened.state {
                    SecretState::Current => Decrypted {
                        state: SecretState::PreviousKey,
                        ..opened
                    },
                    _ => opened,
                }
            }
        }
    }

    /// Whether key custody is external **and working now** — what the compliance assessment credits. Vault is
    /// asked (its key read): configured but not answering is not custody anybody can rely on, and Java's
    /// `isExternallyManaged`, which said only "configured", credited it all the same.
    pub async fn external_custody(&self) -> bool {
        match self {
            Self::Local(_) => false,
            Self::Vault { transit, .. } => transit.answers().await,
        }
    }

    /// Whether the last exchange with Vault succeeded — `false` locally. For a log line; the assessment asks
    /// [`Self::external_custody`].
    #[must_use]
    pub fn vault_answering(&self) -> bool {
        self.transit()
            .is_some_and(|transit| transit.answering.load(Ordering::Relaxed))
    }
}

fn unreadable() -> Decrypted {
    Decrypted {
        plain: Secret::default(),
        state: SecretState::Unreadable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    fn key(seed: u8) -> EncryptionKey {
        EncryptionKey::derive(&base64::engine::general_purpose::STANDARD.encode([seed; 32]))
            .expect("key")
    }

    #[test]
    fn the_token_is_never_printed() {
        let token = VaultToken::new(" hvs.secret-token \n").expect("token");
        assert_eq!(format!("{token:?}"), "VaultToken(<redacted>)");
        assert!(VaultToken::new("  ").is_none());
    }

    #[tokio::test]
    async fn locally_a_value_seals_under_the_current_key_and_reads_back_current() {
        let kms = Kms::from(vec![key(1), key(2)]);
        let context = Context::ticket_token();
        let sealed = kms.seal("t", &context).await.expect("sealed");
        assert!(sealed.starts_with(vectispire_crypto::FORMAT_PREFIX));
        let opened = kms.open(&sealed, &context).await;
        assert_eq!(
            (opened.plain.expose(), opened.state),
            ("t", SecretState::Current)
        );
        assert_eq!(kms.seal("", &context).await.as_deref(), Ok(""));
        assert!(kms.can_seal());

        // A `vault:` value with no Vault here: unreadable, never improvised.
        assert_eq!(
            kms.open("vault:v1:abc", &context).await.state,
            SecretState::Unreadable
        );
        // Previous keys alone seal nothing.
        let previous = Kms::from(Keyring::new(None, [key(1)]));
        assert!(!previous.can_seal());
        assert_eq!(previous.seal("t", &context).await, Err(SealError::NoKey));
        assert!(!previous.external_custody().await);
    }

    /// A Transit engine whose key was read as `derived`, at an address nothing listens on: what is decided
    /// before any call is decided without one.
    fn vault(derived: bool, local: Keyring) -> Kms {
        let guard = crate::outbound::Outbound::unrestricted().guard;
        Kms::Vault {
            transit: Arc::new(Transit {
                settings: VaultSettings {
                    endpoint: "http://127.0.0.1:9".to_owned(),
                    token: VaultToken::new("hvs.the-token").expect("token"),
                    key_name: "vectispire".to_owned(),
                    mount_path: "transit".to_owned(),
                    ca: None,
                },
                http: OutboundHttp::with_timeout(guard, Duration::from_millis(500)),
                key: KeyFacts {
                    derived,
                    latest_version: 1,
                },
                answering: AtomicBool::new(true),
            }),
            local,
        }
    }

    #[tokio::test]
    async fn under_vault_a_local_value_still_opens_and_is_one_to_move() {
        let context = Context::git_token("a");
        let sealed = Keyring::from(key(1)).seal("t", &context).expect("seal");
        let kms = vault(true, Keyring::new(Some(key(1)), []));
        let opened = kms.open(&sealed, &context).await;
        assert_eq!(
            (opened.plain.expose(), opened.state),
            ("t", SecretState::PreviousKey)
        );
        // A key that opens nothing is still nothing.
        let other = vault(true, Keyring::new(Some(key(2)), []));
        assert_eq!(
            other.open(&sealed, &context).await.state,
            SecretState::Unreadable
        );
    }

    #[tokio::test]
    async fn an_ordinary_transit_key_seals_nothing_and_is_never_asked() {
        let kms = vault(false, Keyring::new(Some(key(1)), []));
        assert!(!kms.can_seal());
        let refused = kms.seal("t", &Context::ticket_token()).await;
        assert_eq!(
            refused.map_err(|e| e.to_string()),
            Err("Vault Transit key \"vectispire\" is not a derived key, so Vault would ignore the context that binds each secret to its row. Create the key with derived=true (vault write -f transit/keys/vectispire derived=true) and point Vectispire at it.".to_owned())
        );
        // Nothing was sent: the last exchange's flag is still the one the fixture set.
        assert!(kms.vault_answering());
    }

    /// Fails closed: Vault not answering is an error naming it, never a local seal, and the token is nowhere.
    #[tokio::test]
    async fn vault_not_answering_seals_nothing_and_opens_nothing() {
        let kms = vault(true, Keyring::new(Some(key(1)), []));
        let context = Context::ticket_token();
        let refused = kms.seal("t", &context).await.expect_err("no Vault");
        let sentence = refused.to_string();
        assert!(
            sentence.starts_with(
                "Vault Transit at http://127.0.0.1:9 could not be reached for the encryption: "
            ),
            "{sentence}"
        );
        assert!(!sentence.contains("the-token"), "{sentence}");
        assert!(!format!("{refused:?}").contains("the-token"));
        assert!(!kms.vault_answering());
        assert_eq!(
            kms.open("vault:v1:abc", &context).await.state,
            SecretState::Unreadable
        );
        assert!(!kms.external_custody().await);
    }

    #[test]
    fn vaults_own_words_are_quoted_without_the_token() {
        let Kms::Vault { transit, .. } = vault(true, Keyring::none()) else {
            unreachable!("a Vault fixture")
        };
        assert_eq!(
            transit.redacted("permission denied for hvs.the-token"),
            "permission denied for <token>"
        );
        let refused = VaultError::Refused {
            endpoint: "https://vault.internal".to_owned(),
            operation: Operation::ReadKey,
            status: 404,
            reasons: String::new(),
        };
        assert_eq!(
            refused.to_string(),
            "Vault Transit at https://vault.internal refused the reading of the Transit key (HTTP 404) — the key does not exist, or the mount is not a Transit engine"
        );
        assert!(format!("{:?}", transit).contains("vectispire"));
        assert!(!format!("{:?}", transit).contains("the-token"));
    }
}
