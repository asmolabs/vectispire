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
//! **The token is tended, not read once** ([`Transit::tend_token`], the `vault-token` job): its file read again
//! and a new token adopted once Vault accepts it, and the token renewed at half its life. One Vault refuses —
//! expired, revoked — puts the probe `DOWN` ([`Kms::token_refused`]): an instance that can neither seal nor open a
//! secret is not one to route to, and its restart reads the token afresh. Vault not answering does not: that is
//! Vault's outage, already met by every seal and open as it comes.
//!
//! **The token never leaves this module.** It travels in `X-Vault-Token` and nowhere else: `Debug` prints
//! it redacted, and every sentence built from Vault's answers has it cut out ([`VaultError`]).

use crate::outbound::OutboundGuard;
use crate::pinned::{Call, Method, OutboundHttp};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;
use vectispire_crypto::transit::{self, KeyFacts, Renewal, TokenFacts};
use vectispire_crypto::{Context, Decrypted, EncryptionKey, Keyring};
use vectispire_domain::outbound::Policy;
use vectispire_domain::pinned_ca::PinnedCa;
use vectispire_kernel::secret::Secret;

/// Java's `VaultKmsProvider.TIMEOUT`: each connection and read; the whole exchange gets twice it.
const TIMEOUT: Duration = Duration::from_secs(5);

/// What the outbound door's refusals and the log call it — Java's label.
const LABEL: &str = "Vault KMS";

/// `VECTISPIRE_ENCRYPTION_VAULT_TOKEN[_FILE]`. Printed redacted (its [`Secret`]); compared only with the one its
/// file holds now, to see that it changed.
#[derive(Debug, Clone, PartialEq, Eq)]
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
    /// The file the token was read from — `VECTISPIRE_ENCRYPTION_VAULT_TOKEN_FILE`, or
    /// `/run/secrets/VECTISPIRE_ENCRYPTION_VAULT_TOKEN` — read again by the `vault-token` job; `None` when the
    /// token came from the variable, which a running process cannot see change.
    pub token_file: Option<String>,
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

    /// `auth/token/{action}`: the token's own endpoints, whichever auth method issued it.
    fn token_url(&self, action: &str) -> String {
        format!("{}/v1/auth/token/{action}", self.endpoint)
    }
}

/// The exchange that failed, in the sentences.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Encrypt,
    Decrypt,
    ReadKey,
    LookUpToken,
    RenewToken,
}

impl fmt::Display for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Encrypt => "encryption",
            Self::Decrypt => "decryption",
            Self::ReadKey => "reading of the Transit key",
            Self::LookUpToken => "lookup of its own token",
            Self::RenewToken => "renewal of its own token",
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
    /// The token in use: the start's, until the `vault-token` job adopts the one its file holds now.
    token: RwLock<VaultToken>,
    /// Whether Vault refused the token itself — its lookup and the key's reading both answered 403. The probe
    /// says `DOWN` while it holds.
    token_refused: AtomicBool,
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
        let token = RwLock::new(settings.token.clone());
        let mut transit = Self {
            settings,
            http,
            key: KeyFacts {
                derived: false,
                latest_version: 0,
            },
            answering: AtomicBool::new(false),
            token,
            token_refused: AtomicBool::new(false),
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

    /// `GET /v1/{mount}/keys/{key}`.
    async fn read_key(&self) -> Result<KeyFacts, VaultError> {
        let answer = self
            .exchange(
                Method::Get,
                &self.settings.url("keys"),
                None,
                Operation::ReadKey,
                &self.current_token(),
            )
            .await?;
        transit::key_facts(&answer).map_err(|missing| self.malformed(Operation::ReadKey, missing))
    }

    /// Seals under the Transit key, the context sent for its derivation.
    ///
    /// # Errors
    /// [`VaultError::NotDerived`] before any call when the key would ignore the context; otherwise what the
    /// exchange met.
    pub(crate) async fn encrypt(
        &self,
        plain: &str,
        context: &Context,
    ) -> Result<String, VaultError> {
        if !self.key.derived {
            return Err(VaultError::NotDerived {
                key: self.settings.key_name.clone(),
                mount: self.settings.mount_path.clone(),
            });
        }
        let body = transit::encrypt_body(plain, context);
        let answer = self
            .exchange(
                Method::Post,
                &self.settings.url("encrypt"),
                Some(&body),
                Operation::Encrypt,
                &self.current_token(),
            )
            .await?;
        transit::ciphertext_of(&answer)
            .map_err(|missing| self.malformed(Operation::Encrypt, missing))
    }

    /// Opens a `vault:` value with the context it was sealed for.
    ///
    /// # Errors
    /// What the exchange met: a value Vault cannot open — another context, another key — is its `400`.
    pub(crate) async fn decrypt(
        &self,
        ciphertext: &str,
        context: &Context,
    ) -> Result<Secret, VaultError> {
        let body = transit::decrypt_body(ciphertext, context);
        let answer = self
            .exchange(
                Method::Post,
                &self.settings.url("decrypt"),
                Some(&body),
                Operation::Decrypt,
                &self.current_token(),
            )
            .await?;
        transit::plaintext_of(&answer)
            .map_err(|missing| self.malformed(Operation::Decrypt, missing))
    }

    /// Whether Vault answers now: the key read again.
    pub(crate) async fn answers(&self) -> bool {
        self.read_key().await.is_ok()
    }

    /// The token in use, copied out of its lock so that no exchange holds it across an await.
    fn current_token(&self) -> VaultToken {
        self.token
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// `GET /v1/auth/token/lookup-self` with `token`.
    async fn look_up(&self, token: &VaultToken) -> Result<TokenFacts, VaultError> {
        let answer = self
            .exchange(
                Method::Get,
                &self.settings.token_url("lookup-self"),
                None,
                Operation::LookUpToken,
                token,
            )
            .await?;
        transit::token_facts(&answer)
            .map_err(|missing| self.malformed(Operation::LookUpToken, missing))
    }

    /// `POST /v1/auth/token/renew-self`, no increment asked: Vault grants the token's own TTL, bounded by its
    /// maximum. The lease it answers.
    async fn renew(&self, token: &VaultToken) -> Result<Duration, VaultError> {
        let answer = self
            .exchange(
                Method::Post,
                &self.settings.token_url("renew-self"),
                Some("{}"),
                Operation::RenewToken,
                token,
            )
            .await?;
        transit::renewed_lease(&answer)
            .map_err(|missing| self.malformed(Operation::RenewToken, missing))
    }

    /// One look at the token, every [`TOKEN_CADENCE`] — what the `vault-token` job runs:
    ///
    /// 1. **its file read again**, when it came from one: a token there that differs from the one in use is
    ///    adopted once Vault accepts it (its lookup answers), and refused otherwise, the one in use kept — a
    ///    sidecar writing half a file, or a wrong one, must not end a custody that works;
    /// 2. **the token renewed at half its life** ([`transit::renewal`]), and said when it cannot be: not renewable,
    ///    or at its maximum TTL, with how long it has left;
    /// 3. **a token Vault refuses** — its lookup *and* the key's reading answered 403 — marked for the probe. A
    ///    lookup refused while the key still reads is a token without the `default` policy: it works, and only its
    ///    expiry cannot be watched.
    ///
    /// Never fails: what went wrong is the outcome, said by the job.
    pub async fn tend_token(
        &self,
        read_file: &(dyn Fn(&str) -> Option<String> + Sync),
    ) -> TokenOutcome {
        let adopted = match &self.settings.token_file {
            None => None,
            Some(path) => match read_file(path).as_deref().and_then(VaultToken::new) {
                None => Some(TokenFile::Unreadable(path.clone())),
                Some(fresh) if fresh == self.current_token() => None,
                Some(fresh) => Some(match self.look_up(&fresh).await {
                    Ok(_) => {
                        *self.token.write().unwrap_or_else(PoisonError::into_inner) = fresh;
                        TokenFile::Adopted(path.clone())
                    }
                    Err(refused) => TokenFile::Refused {
                        path: path.clone(),
                        reason: refused,
                    },
                }),
            },
        };
        let token = self.current_token();
        let state = match self.look_up(&token).await {
            Ok(facts) => {
                self.token_refused.store(false, Ordering::Relaxed);
                match transit::renewal(facts, TOKEN_CADENCE) {
                    Renewal::NotYet => TokenState::Lasts(facts.ttl),
                    Renewal::Expiring(left) => TokenState::NotRenewable(left),
                    Renewal::Renew => match self.renew(&token).await {
                        // Vault grants no more than the maximum TTL: a lease no longer than what was left is a
                        // token that will end whatever is renewed. Vault states both in whole seconds, the look-up's
                        // remainder cut down and the renewal's lease taken a moment later, so a capped token's lease
                        // can read one second over what was left: a second's grace, or it is reported renewed.
                        Ok(lease) if lease <= facts.ttl + Duration::from_secs(1) => {
                            TokenState::AtMaximum(lease)
                        }
                        Ok(lease) => TokenState::Renewed(lease),
                        Err(failed) => TokenState::RenewalFailed {
                            left: facts.ttl,
                            reason: failed,
                        },
                    },
                }
            }
            Err(refused) if refused.status() == Some(403) => match self.read_key().await {
                Ok(_) => {
                    self.token_refused.store(false, Ordering::Relaxed);
                    TokenState::Unwatched
                }
                Err(also) if also.status() == Some(403) => {
                    self.token_refused.store(true, Ordering::Relaxed);
                    TokenState::Refused(also)
                }
                Err(other) => TokenState::Unknown(other),
            },
            Err(other) => TokenState::Unknown(other),
        };
        TokenOutcome {
            file: adopted,
            state,
        }
    }

    async fn exchange(
        &self,
        method: Method,
        url: &str,
        body: Option<&str>,
        operation: Operation,
        token: &VaultToken,
    ) -> Result<String, VaultError> {
        let headers = [
            ("X-Vault-Token".to_owned(), token.0.expose().to_owned()),
            ("Content-Type".to_owned(), "application/json".to_owned()),
        ];
        let sent = self
            .http
            .call(Call {
                method,
                url,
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
                reason: self.redacted(&failure.to_string(), token),
            }),
            Ok(answer) if answer.status == 200 => Ok(answer.body),
            Ok(answer) => Err(VaultError::Refused {
                endpoint: self.settings.endpoint.clone(),
                operation,
                status: answer.status,
                reasons: self.redacted(&transit::errors_of(&answer.body), token),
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

    /// `text` with the token sent and the one in use cut out, wherever they appear.
    fn redacted(&self, text: &str, sent: &VaultToken) -> String {
        text.replace(sent.0.expose(), "<token>")
            .replace(self.current_token().0.expose(), "<token>")
    }
}

/// How often the `vault-token` job looks at the token. A minute: a token is renewed at three looks from its end
/// at the latest, so one living less than that is not one this can keep alive — Vault's own minimum for a
/// renewable token is far above it.
pub(crate) const TOKEN_CADENCE: Duration = Duration::from_secs(60);

/// What one look at the token found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenOutcome {
    /// What the token file held, when it was read and something was to be said.
    pub file: Option<TokenFile>,
    pub state: TokenState,
}

/// The token file, read again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenFile {
    /// It holds a new token, which Vault accepted: in use from now.
    Adopted(String),
    /// It holds a new token, which Vault did not accept: the one in use is kept.
    Refused { path: String, reason: VaultError },
    /// It cannot be read, or is blank: the one in use is kept.
    Unreadable(String),
}

/// The token in use, as Vault describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenState {
    /// It lives this long, and its renewal is not due — or it never expires (zero).
    Lasts(Duration),
    /// Renewed: it lives this long from now.
    Renewed(Duration),
    /// Renewed, but no longer than it had: it has reached its maximum TTL and ends in this long.
    AtMaximum(Duration),
    /// Due and not renewable: it ends in this long.
    NotRenewable(Duration),
    /// Due, and the renewal failed: it still has this long.
    RenewalFailed { left: Duration, reason: VaultError },
    /// It works — the key reads — but may not look itself up: its expiry is not watched.
    Unwatched,
    /// Vault refuses it: expired or revoked. Nothing is sealed or opened until a valid one is given.
    Refused(VaultError),
    /// Vault did not say: unreachable, or an answer that is not one.
    Unknown(VaultError),
}

/// The `vault-token` job: a look at the token every [`TOKEN_CADENCE`] ([`Transit::tend_token`]), said in the log
/// ([`TokenLog`]). Idle where Vault holds no custody.
pub(crate) fn spawn_token_watch(
    state: crate::state::AppState,
    pulse: crate::maintenance::Pulse,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let keys = state.keys.clone();
        let Some(transit) = keys.transit() else {
            pulse.idle();
            return;
        };
        let mut log = TokenLog::default();
        let mut tick = tokio::time::interval(TOKEN_CADENCE);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            pulse.beat(tick.period());
            let file_contents = match transit.settings.token_file.as_deref() {
                Some(path) => tokio::fs::read_to_string(path).await.ok(),
                None => None,
            };
            let outcome = transit.tend_token(&|_| file_contents.clone()).await;
            log.say(&outcome, tokio::time::Instant::now());
        }
    })
}

/// What the job says of each look. **A trouble is said at once and again every [`TokenLog::REPEAT`] while it
/// lasts**, not every minute: a log one line a minute long is one nobody reads to the end. Adopting and renewing
/// are said each time — they are what an operator checks happened.
#[derive(Debug, Default)]
pub(crate) struct TokenLog {
    said: std::collections::HashMap<&'static str, tokio::time::Instant>,
}

impl TokenLog {
    /// How often a trouble that lasts is said again.
    pub(crate) const REPEAT: Duration = Duration::from_secs(15 * 60);

    /// Whether `kind` is to be said at `now`: never said, or last said [`Self::REPEAT`] ago. A kind that stops
    /// being met is forgotten, so its return is said at once.
    fn due(&mut self, kind: &'static str, now: tokio::time::Instant) -> bool {
        match self.said.get(kind) {
            Some(last) if now.duration_since(*last) < Self::REPEAT => false,
            _ => {
                self.said.insert(kind, now);
                true
            }
        }
    }

    /// Says `outcome`, the troubles at most once per [`Self::REPEAT`].
    pub(crate) fn say(&mut self, outcome: &TokenOutcome, now: tokio::time::Instant) {
        let met = Self::kinds(outcome);
        self.said.retain(|kind, _| met.contains(kind));
        match &outcome.file {
            None => {}
            Some(TokenFile::Adopted(path)) => tracing::info!(
                file = path,
                "Vault token: the new token in its file is accepted by Vault and in use from now"
            ),
            Some(TokenFile::Refused { path, reason }) => {
                if self.due("file-refused", now) {
                    tracing::error!(file = path, %reason, "Vault token: the token now in its file is not accepted by Vault; the one in use is kept");
                }
            }
            Some(TokenFile::Unreadable(path)) if self.due("file-unreadable", now) => {
                tracing::warn!(
                    file = path,
                    "Vault token: its file cannot be read or is blank; the token in use is kept"
                );
            }
            Some(TokenFile::Unreadable(_)) => {}
        }
        let hours = |left: &Duration| left.as_secs() / 3600;
        let minutes = |left: &Duration| left.as_secs() / 60 % 60;
        match &outcome.state {
            TokenState::Lasts(_) => {}
            TokenState::Renewed(lease) => tracing::info!(
                lease_seconds = lease.as_secs(),
                "Vault token renewed: valid for {}h{:02} from now",
                hours(lease),
                minutes(lease)
            ),
            TokenState::AtMaximum(left) => {
                if self.due("at-maximum", now) {
                    tracing::error!(
                        left_seconds = left.as_secs(),
                        "Vault token: renewed no further than its maximum TTL, it ends in {}h{:02}. Give a new token in its file before then — or restart with one — or nothing will be sealed or opened",
                        hours(left),
                        minutes(left)
                    );
                }
            }
            TokenState::NotRenewable(left) => {
                if self.due("not-renewable", now) {
                    tracing::error!(
                        left_seconds = left.as_secs(),
                        "Vault token: not renewable, it ends in {}h{:02}. Give a new token in its file before then — or restart with one — or nothing will be sealed or opened",
                        hours(left),
                        minutes(left)
                    );
                }
            }
            TokenState::RenewalFailed { left, reason } => {
                if self.due("renewal-failed", now) {
                    tracing::error!(left_seconds = left.as_secs(), %reason, "Vault token: its renewal failed, it ends in {}h{:02} unless a later attempt succeeds", hours(left), minutes(left));
                }
            }
            TokenState::Unwatched => {
                if self.due("unwatched", now) {
                    tracing::warn!(
                        "Vault token: it may not look itself up (auth/token/lookup-self), so its expiry is neither watched nor renewed here. Grant it the default policy, or renew it outside Vectispire"
                    );
                }
            }
            TokenState::Refused(reason) => {
                if self.due("refused", now) {
                    tracing::error!(%reason, "Vault refuses the token — expired or revoked: no secret can be sealed or opened, and the health probe answers DOWN until a valid token is in its file or the instance restarts with one");
                }
            }
            TokenState::Unknown(reason) => {
                if self.due("unknown", now) {
                    tracing::warn!(%reason, "Vault token: Vault did not answer its lookup; looked at again in a minute");
                }
            }
        }
    }

    /// The troubles `outcome` meets, by the names [`Self::due`] remembers.
    fn kinds(outcome: &TokenOutcome) -> Vec<&'static str> {
        let file = match &outcome.file {
            Some(TokenFile::Refused { .. }) => Some("file-refused"),
            Some(TokenFile::Unreadable(_)) => Some("file-unreadable"),
            _ => None,
        };
        let state = match &outcome.state {
            TokenState::AtMaximum(_) => Some("at-maximum"),
            TokenState::NotRenewable(_) => Some("not-renewable"),
            TokenState::RenewalFailed { .. } => Some("renewal-failed"),
            TokenState::Unwatched => Some("unwatched"),
            TokenState::Refused(_) => Some("refused"),
            TokenState::Unknown(_) => Some("unknown"),
            TokenState::Lasts(_) | TokenState::Renewed(_) => None,
        };
        file.into_iter().chain(state).collect()
    }
}

impl VaultError {
    /// The HTTP status Vault refused with, if it answered.
    #[must_use]
    pub(crate) const fn status(&self) -> Option<u16> {
        match self {
            Self::Refused { status, .. } => Some(*status),
            _ => None,
        }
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
                Ok(plain) => Decrypted::Current(plain),
                Err(failure) => {
                    tracing::warn!(%failure, ?context, "a value sealed by Vault was not opened");
                    Decrypted::Unreadable
                }
            },
            Self::Vault { local, .. } => match local.open(stored, context) {
                Decrypted::Current(plain) => Decrypted::PreviousKey(plain),
                opened => opened,
            },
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

    /// Whether Vault refused the token itself at the `vault-token` job's last look — expired or revoked: the probe
    /// answers `DOWN` while it holds. `false` locally, and while Vault is merely unreachable.
    #[must_use]
    pub fn token_refused(&self) -> bool {
        self.transit()
            .is_some_and(|transit| transit.token_refused.load(Ordering::Relaxed))
    }

    /// Whether the last exchange with Vault succeeded — `false` locally. For a log line; the assessment asks
    /// [`Self::external_custody`].
    #[must_use]
    #[cfg(test)]
    pub(crate) fn vault_answering(&self) -> bool {
        self.transit()
            .is_some_and(|transit| transit.answering.load(Ordering::Relaxed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use vectispire_crypto::SecretState;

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
        assert_eq!(opened, Decrypted::Current(Secret::new("t")));
        assert_eq!(kms.seal("", &context).await.as_deref(), Ok(""));
        assert!(kms.can_seal());

        // A `vault:` value with no Vault here: unreadable, never improvised.
        assert_eq!(
            kms.open("vault:v1:abc", &context).await.state(),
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
        Kms::Vault {
            transit: Arc::new(transit_at("http://127.0.0.1:9", None, derived)),
            local,
        }
    }

    fn transit_at(endpoint: &str, token_file: Option<&str>, derived: bool) -> Transit {
        let guard = crate::outbound::Outbound::unrestricted().guard;
        let token = VaultToken::new("hvs.the-token").expect("token");
        Transit {
            settings: VaultSettings {
                endpoint: endpoint.to_owned(),
                token: token.clone(),
                token_file: token_file.map(str::to_owned),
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
            token: RwLock::new(token),
            token_refused: AtomicBool::new(false),
        }
    }

    #[tokio::test]
    async fn under_vault_a_local_value_still_opens_and_is_one_to_move() {
        let context = Context::git_token("a", "git.example.org");
        let sealed = Keyring::from(key(1)).seal("t", &context).expect("seal");
        let kms = vault(true, Keyring::new(Some(key(1)), []));
        let opened = kms.open(&sealed, &context).await;
        assert_eq!(opened, Decrypted::PreviousKey(Secret::new("t")));
        // A key that opens nothing is still nothing.
        let other = vault(true, Keyring::new(Some(key(2)), []));
        assert_eq!(
            other.open(&sealed, &context).await.state(),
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
            kms.open("vault:v1:abc", &context).await.state(),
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
            transit.redacted(
                "permission denied for hvs.the-token, then hvs.sent",
                &VaultToken::new("hvs.sent").expect("token")
            ),
            "permission denied for <token>, then <token>"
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

    /// A Vault that knows tokens, answers their lookup and renewal and reads the Transit key — on loopback, for
    /// what `tend_token` decides from Vault's answers.
    #[derive(Default)]
    struct FakeVault {
        /// token → (ttl, renewable, creation_ttl), in seconds.
        tokens: std::collections::HashMap<String, (u64, bool, u64)>,
        /// Tokens that read the key but may not look themselves up — no `default` policy.
        key_only: std::collections::HashSet<String>,
        /// The lease a renewal grants.
        lease: u64,
        renewals: u32,
    }

    type Shared = Arc<std::sync::Mutex<FakeVault>>;

    fn token_of(headers: &axum::http::HeaderMap) -> String {
        headers
            .get("X-Vault-Token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    }

    const DENIED: &str = r#"{"errors":["permission denied"]}"#;

    async fn fake_vault(vault: Shared) -> String {
        use axum::extract::State;
        use axum::http::{HeaderMap, StatusCode};
        use axum::routing::{get, post};
        async fn lookup(State(v): State<Shared>, h: HeaderMap) -> (StatusCode, String) {
            let v = v.lock().expect("lock");
            match v.tokens.get(&token_of(&h)) {
                Some((ttl, renewable, creation)) => (
                    StatusCode::OK,
                    format!(
                        r#"{{"data":{{"ttl":{ttl},"renewable":{renewable},"creation_ttl":{creation}}}}}"#
                    ),
                ),
                None => (StatusCode::FORBIDDEN, DENIED.to_owned()),
            }
        }
        async fn renew(State(v): State<Shared>, h: HeaderMap) -> (StatusCode, String) {
            let mut v = v.lock().expect("lock");
            if !v.tokens.contains_key(&token_of(&h)) {
                return (StatusCode::FORBIDDEN, DENIED.to_owned());
            }
            v.renewals += 1;
            (
                StatusCode::OK,
                format!(
                    r#"{{"auth":{{"lease_duration":{},"renewable":true}}}}"#,
                    v.lease
                ),
            )
        }
        async fn key(State(v): State<Shared>, h: HeaderMap) -> (StatusCode, String) {
            let v = v.lock().expect("lock");
            let token = token_of(&h);
            if v.tokens.contains_key(&token) || v.key_only.contains(&token) {
                (
                    StatusCode::OK,
                    r#"{"data":{"derived":true,"latest_version":1}}"#.to_owned(),
                )
            } else {
                (StatusCode::FORBIDDEN, DENIED.to_owned())
            }
        }
        let app = axum::Router::new()
            .route("/v1/auth/token/lookup-self", get(lookup))
            .route("/v1/auth/token/renew-self", post(renew))
            .route("/v1/transit/keys/vectispire", get(key))
            .with_state(vault);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bound");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move { axum::serve(listener, app).await });
        format!("http://{address}")
    }

    fn vault_knowing(tokens: &[(&str, (u64, bool, u64))], lease: u64) -> Shared {
        Arc::new(std::sync::Mutex::new(FakeVault {
            tokens: tokens
                .iter()
                .map(|(t, facts)| ((*t).to_owned(), *facts))
                .collect(),
            lease,
            ..FakeVault::default()
        }))
    }

    const NO_FILE: &(dyn Fn(&str) -> Option<String> + Sync) = &|_| None;

    #[tokio::test]
    async fn the_token_is_renewed_at_half_its_life_and_said_when_it_cannot_be() {
        let vault = vault_knowing(&[("hvs.the-token", (3000, true, 3600))], 3600);
        let transit = transit_at(&fake_vault(Arc::clone(&vault)).await, None, true);
        let outcome = transit.tend_token(NO_FILE).await;
        assert_eq!(
            outcome,
            TokenOutcome {
                file: None,
                state: TokenState::Lasts(Duration::from_secs(3000))
            }
        );
        assert_eq!(vault.lock().expect("lock").renewals, 0, "not due");

        vault
            .lock()
            .expect("lock")
            .tokens
            .insert("hvs.the-token".to_owned(), (1800, true, 3600));
        assert_eq!(
            transit.tend_token(NO_FILE).await.state,
            TokenState::Renewed(Duration::from_secs(3600))
        );
        assert_eq!(vault.lock().expect("lock").renewals, 1);

        // Vault grants no more than what was left: the maximum TTL is reached.
        vault.lock().expect("lock").lease = 1700;
        assert_eq!(
            transit.tend_token(NO_FILE).await.state,
            TokenState::AtMaximum(Duration::from_secs(1700))
        );
        vault
            .lock()
            .expect("lock")
            .tokens
            .insert("hvs.the-token".to_owned(), (100, false, 3600));
        assert_eq!(
            transit.tend_token(NO_FILE).await.state,
            TokenState::NotRenewable(Duration::from_secs(100))
        );
        assert_eq!(
            vault.lock().expect("lock").renewals,
            2,
            "a token that is not renewable is not renewed"
        );
        assert!(!transit.token_refused.load(Ordering::Relaxed));
    }

    /// A token rewritten in its file is adopted once Vault accepts it — and only then.
    #[tokio::test]
    async fn a_new_token_in_its_file_is_adopted_once_vault_accepts_it() {
        let vault = vault_knowing(
            &[
                ("hvs.the-token", (0, false, 0)),
                ("hvs.next", (0, false, 0)),
            ],
            0,
        );
        let endpoint = fake_vault(Arc::clone(&vault)).await;
        let transit = transit_at(&endpoint, Some("/run/token"), true);
        let file = |content: &'static str| {
            move |path: &str| (path == "/run/token").then(|| content.to_owned())
        };

        let same = file("hvs.the-token\n");
        assert_eq!(
            transit.tend_token(&same).await.file,
            None,
            "unchanged: nothing to say"
        );

        let wrong = file("hvs.unknown");
        let outcome = transit.tend_token(&wrong).await;
        assert!(
            matches!(&outcome.file, Some(TokenFile::Refused { path, reason }) if path == "/run/token" && reason.status() == Some(403)),
            "{outcome:?}"
        );
        assert_eq!(
            transit.current_token(),
            VaultToken::new("hvs.the-token").expect("token")
        );
        assert_eq!(
            outcome.state,
            TokenState::Lasts(Duration::ZERO),
            "the token in use still works"
        );

        let blank = file("  \n");
        assert_eq!(
            transit.tend_token(&blank).await.file,
            Some(TokenFile::Unreadable("/run/token".to_owned()))
        );

        let next = file("hvs.next\n");
        assert_eq!(
            transit.tend_token(&next).await.file,
            Some(TokenFile::Adopted("/run/token".to_owned()))
        );
        assert_eq!(
            transit.current_token(),
            VaultToken::new("hvs.next").expect("token")
        );
        // The old token gone from Vault changes nothing now: the key reads with the new one.
        vault.lock().expect("lock").tokens.remove("hvs.the-token");
        assert_eq!(transit.read_key().await.map(|k| k.derived), Ok(true));
        // A file set aside is no reason to drop a token that works.
        assert_eq!(
            transit.tend_token(NO_FILE).await.state,
            TokenState::Lasts(Duration::ZERO)
        );
    }

    /// Refused is the token's lookup and the key's reading both answering 403 — then the probe says DOWN; a token
    /// that only may not look itself up still works, and Vault unreachable is not the token's fault.
    #[tokio::test]
    async fn a_token_vault_refuses_puts_the_probe_down_and_nothing_else_does() {
        let fake = vault_knowing(&[], 0);
        let endpoint = fake_vault(Arc::clone(&fake)).await;
        let kms = Kms::Vault {
            transit: Arc::new(transit_at(&endpoint, None, true)),
            local: Keyring::none(),
        };
        let transit = kms.transit().expect("vault");
        assert!(!kms.token_refused());
        let outcome = transit.tend_token(NO_FILE).await;
        assert!(
            matches!(&outcome.state, TokenState::Refused(reason) if reason.status() == Some(403) && !reason.to_string().contains("the-token")),
            "{outcome:?}"
        );
        assert!(kms.token_refused());

        fake.lock()
            .expect("lock")
            .key_only
            .insert("hvs.the-token".to_owned());
        assert_eq!(
            transit.tend_token(NO_FILE).await.state,
            TokenState::Unwatched
        );
        assert!(
            !kms.token_refused(),
            "it works: only its expiry is not watched"
        );

        fake.lock()
            .expect("lock")
            .tokens
            .insert("hvs.the-token".to_owned(), (0, false, 0));
        transit.token_refused.store(true, Ordering::Relaxed);
        assert_eq!(
            transit.tend_token(NO_FILE).await.state,
            TokenState::Lasts(Duration::ZERO)
        );
        assert!(!kms.token_refused(), "accepted again: up again");

        let unreachable = vault(true, Keyring::none());
        let Kms::Vault { transit: away, .. } = &unreachable else {
            unreachable!("a Vault fixture")
        };
        away.token_refused.store(true, Ordering::Relaxed);
        assert!(matches!(
            away.tend_token(NO_FILE).await.state,
            TokenState::Unknown(_)
        ));
        assert!(
            unreachable.token_refused(),
            "an outage neither marks nor clears the token"
        );
        away.token_refused.store(false, Ordering::Relaxed);
        assert!(matches!(
            away.tend_token(NO_FILE).await.state,
            TokenState::Unknown(_)
        ));
        assert!(!unreachable.token_refused());
        assert!(!Kms::default().token_refused());
    }

    #[test]
    fn a_lasting_trouble_is_said_again_only_every_quarter_hour() {
        let mut log = TokenLog::default();
        let start = tokio::time::Instant::now();
        assert!(log.due("refused", start));
        assert!(!log.due("refused", start + Duration::from_secs(60)));
        assert!(
            log.due("unknown", start + Duration::from_secs(60)),
            "each trouble its own"
        );
        assert!(!log.due("refused", start + TokenLog::REPEAT - Duration::from_secs(1)));
        assert!(log.due("refused", start + TokenLog::REPEAT));

        // A trouble that stops is forgotten: its return is said at once.
        let refused = TokenOutcome {
            file: None,
            state: TokenState::Refused(VaultError::Refused {
                endpoint: "e".to_owned(),
                operation: Operation::ReadKey,
                status: 403,
                reasons: String::new(),
            }),
        };
        let mut log = TokenLog::default();
        log.say(&refused, start);
        assert!(log.said.contains_key("refused"));
        log.say(
            &TokenOutcome {
                file: Some(TokenFile::Unreadable("/f".to_owned())),
                state: TokenState::Lasts(Duration::ZERO),
            },
            start + Duration::from_secs(60),
        );
        assert!(!log.said.contains_key("refused"));
        assert!(log.said.contains_key("file-unreadable"));
        assert!(log.due("refused", start + Duration::from_secs(120)));
    }
}
