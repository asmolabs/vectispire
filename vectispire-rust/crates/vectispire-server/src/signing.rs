//! The key every Vectispire signature is made with — Java's `SigningKeyService`, behaviour for behaviour.
//!
//! **Where the key comes from.** `VECTISPIRE_SIGNING_KEY` (a P-256 PKCS#8 PEM, or `…_FILE`), checked at
//! start; otherwise the key generated on first use and kept in `t_setting` (`internal.document_signing_key`),
//! sealed under `ENCRYPTION_KEY` and bound to its row — the stored ciphertext a Java control plane wrote opens
//! here, and the other way round (`vectispire-crypto/tests/java_parity_cosign.rs`).
//!
//! **Refused rather than improvised.** No configured key and no `ENCRYPTION_KEY`: signing is refused (412
//! `encryption-key-missing`). A stored key no configured `ENCRYPTION_KEY` opens: refused, and **never
//! replaced** — a new key would overwrite the one every verifier has learned.
//!
//! **Rotation keeps the past verifiable.** Every public half signed with is recorded in a second row,
//! sealed for its authenticity (`vectispire_crypto::signing_record`), and published beside the active one;
//! a key listed in `VECTISPIRE_SIGNING_REVOKED_KEYS` stays published, `REVOKED`, and verifies nothing.
//! The record's statuses are the record's, not this instance's: every instance behind a load balancer
//! publishes the same list.
//!
//! **No key material in a log or a `Debug`.** A key prints as its id; the private PEM is decrypted into
//! [`Secret`] text and parsed at once.

use crate::error::ApiError;
use crate::kms::{Kms, SealError, VaultError};
use crate::state::AppState;
use axum::http::StatusCode;
use std::collections::{BTreeSet, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use vectispire_crypto::cosign::{PrivateKeyError, PublicKey, SigningKey};
use vectispire_crypto::signing_record::{Instance, Known, Record, reconcile};
use vectispire_crypto::{Context, SecretState, is_ciphertext};
use vectispire_domain::instant::Instant;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::secret::Secret;
use vectispire_domain::signing::{
    DsseEnvelope, KeyStatus, PublishedKey, Verification, key_ids, publication_order,
};
use vectispire_storage::Database;
use vectispire_storage::signing::{self as rows, Row};

/// `MissingEncryptionKeyException`'s sentence.
const NO_ENCRYPTION_KEY: &str = "No encryption key is configured: a new value cannot be encrypted. Generate one with `openssl rand -base64 32` and set ENCRYPTION_KEY before saving a secret.";

/// How many times the record is re-read and written again when another instance wrote it in between.
const REGISTER_ATTEMPTS: usize = 5;

#[derive(Debug, thiserror::Error)]
pub enum SigningError {
    #[error("{NO_ENCRYPTION_KEY}")]
    MissingEncryptionKey,
    #[error(
        "The stored document signing key cannot be decrypted by any configured ENCRYPTION_KEY. It is not replaced: a new key would make every document already signed unverifiable. Restore the key it was encrypted with, or set vectispire.signing.key."
    )]
    StoredKeyUnreadable,
    #[error("{0}")]
    Key(#[from] PrivateKeyError),
    #[error(
        "The document signing key {0} is listed in vectispire.signing.revoked-keys and cannot sign. Configure a new key in vectispire.signing.key."
    )]
    Revoked(String),
    #[error(
        "Could not record the document signing key {0} among the published keys: the row kept changing under five attempts."
    )]
    Contended(String),
    #[error("a stored value could not be sealed: {0}")]
    Random(String),
    /// Vault did not seal or open: refused, never sealed under a local key instead.
    #[error(transparent)]
    Vault(#[from] VaultError),
    #[error(transparent)]
    Storage(#[from] vectispire_storage::StorageError),
}

impl From<SigningError> for ApiError {
    fn from(error: SigningError) -> Self {
        match error {
            SigningError::MissingEncryptionKey => ApiError::new(
                StatusCode::PRECONDITION_FAILED,
                ProblemCode::EncryptionKeyMissing,
                NO_ENCRYPTION_KEY,
            ),
            SigningError::Vault(failure) => SealError::Vault(failure).into(),
            other => ApiError::internal(&other),
        }
    }
}

/// What a deployment configures: its key, and the ids it revoked or vouches for.
#[derive(Debug, Default)]
pub struct SigningSettings {
    configured: Option<Arc<SigningKey>>,
    revoked: BTreeSet<String>,
    adopted: BTreeSet<String>,
}

impl SigningSettings {
    /// `vectispire.signing.key`, `…revoked-keys`, `…adopt-unsealed-keys`. A configured key is read here —
    /// a malformed, non-P-256 or revoked key is a deployment error, found at start rather than at the first
    /// export.
    pub fn new(key: Option<&str>, revoked: &str, adopted: &str) -> Result<Self, SigningError> {
        let revoked = key_ids(revoked);
        let configured = match key.map(vectispire_domain::text::java_trim) {
            Some(text) if !text.is_empty() => {
                let key = SigningKey::parse(text)?;
                refuse_revoked(&revoked, &key)?;
                Some(Arc::new(key))
            }
            _ => None,
        };
        Ok(Self {
            configured,
            revoked,
            adopted: key_ids(adopted),
        })
    }
}

fn refuse_revoked(revoked: &BTreeSet<String>, key: &SigningKey) -> Result<(), SigningError> {
    let id = key.key_id();
    if revoked.contains(&id) {
        return Err(SigningError::Revoked(id));
    }
    Ok(())
}

/// The instance's key, once loaded, and whether it is recorded as the active one.
#[derive(Debug, Default)]
struct Loaded {
    material: Option<Arc<SigningKey>>,
    registered: bool,
}

/// The service, held by [`AppState`].
#[derive(Debug)]
pub struct SigningKeys {
    settings: SigningSettings,
    started_at: Instant,
    loaded: tokio::sync::Mutex<Loaded>,
    /// The record last opened, by the stored value it was opened from: the list is served to anyone, and
    /// opening it at every request would be a decryption whose rate an anonymous caller chooses.
    opened: Mutex<Option<(String, Option<Record>)>>,
    warned_unavailable: AtomicBool,
    /// Refused lines already warned about: an anonymous caller cannot fill the log with them.
    warned_lines: Mutex<HashSet<String>>,
    warned_record: Mutex<Option<String>>,
}

/// What the service needs of the instance: its database and its keys — `ENCRYPTION_KEY` the only one that seals.
#[derive(Debug, Clone, Copy)]
pub struct Store<'a> {
    pub db: &'a Database,
    pub keys: &'a Kms,
    pub now: Instant,
}

impl<'a> From<&'a AppState> for Store<'a> {
    fn from(state: &'a AppState) -> Self {
        Self {
            db: &state.db,
            keys: &state.keys,
            now: state.clock.now(),
        }
    }
}

impl Store<'_> {
    async fn encrypt(&self, plain: &str, context: &Context) -> Result<String, SigningError> {
        self.keys
            .seal(plain, context)
            .await
            .map_err(|refused| match refused {
                SealError::NoKey => SigningError::MissingEncryptionKey,
                SealError::Vault(failure) => SigningError::Vault(failure),
                SealError::Random(failure) => SigningError::Random(failure),
            })
    }

    async fn inspect(&self, stored: &str, context: &Context) -> (Secret, SecretState) {
        let opened = self.keys.open(stored, context).await;
        (opened.plain, opened.state)
    }
}

impl SigningKeys {
    #[must_use]
    pub fn new(settings: SigningSettings, started_at: Instant) -> Self {
        Self {
            settings,
            started_at,
            loaded: tokio::sync::Mutex::default(),
            opened: Mutex::default(),
            warned_unavailable: AtomicBool::new(false),
            warned_lines: Mutex::default(),
            warned_record: Mutex::default(),
        }
    }

    /// What Java's constructor does once the database is reachable: a revoked generated key refused (the
    /// instance does not start), the record re-sealed under the current `ENCRYPTION_KEY`, the keys the
    /// operator vouched for adopted.
    pub async fn start(&self, store: Store<'_>) -> Result<(), SigningError> {
        if self.settings.configured.is_none() && !self.settings.revoked.is_empty() {
            self.refuse_revoked_stored_key(store).await?;
        }
        self.reseal_record(store).await?;
        self.adopt_vouched_keys(store).await
    }

    async fn refuse_revoked_stored_key(&self, store: Store<'_>) -> Result<(), SigningError> {
        let Some(stored) = stored_text(rows::read(store.db, Row::StoredKey).await?) else {
            return Ok(());
        };
        // Only a key that can be read is refused here; one that cannot signs nothing either way, and its
        // refusal stays the first use's, with the reason it gives.
        let Ok(key) = decrypt(store, &stored)
            .await
            .and_then(|pem| Ok(SigningKey::parse(pem.expose())?))
        else {
            return Ok(());
        };
        refuse_revoked(&self.settings.revoked, &key)
    }

    async fn reseal_record(&self, store: Store<'_>) -> Result<(), SigningError> {
        let Some(raw) = rows::read(store.db, Row::SealedRecord).await? else {
            return Ok(());
        };
        let stored = vectispire_domain::text::java_trim(&raw);
        if stored.is_empty() {
            return Ok(());
        }
        let (plain, state) = store
            .inspect(stored, &Context::document_signing_keys())
            .await;
        if state != SecretState::PreviousKey {
            return Ok(());
        }
        match store
            .encrypt(plain.expose(), &Context::document_signing_keys())
            .await
        {
            Ok(sealed) => {
                if rows::replace(store.db, Row::SealedRecord, &raw, &sealed).await? {
                    tracing::info!(
                        "Re-sealed the record of published document signing keys under the current ENCRYPTION_KEY."
                    );
                }
            }
            Err(refused) => tracing::warn!(
                "The record of published document signing keys could not be re-sealed now ({refused}); the next start tries again."
            ),
        }
        Ok(())
    }

    async fn adopt_vouched_keys(&self, store: Store<'_>) -> Result<(), SigningError> {
        let unsealed = self.read_lines(rows::read(store.db, Row::UnsealedRecord).await?.as_deref());
        let adopted_ids = &self.settings.adopted;
        if unsealed.keys.is_empty() && adopted_ids.is_empty() {
            return Ok(());
        }
        let raw = rows::read(store.db, Row::SealedRecord).await?;
        let Some(sealed) = self.open_record(store, raw.as_deref()).await else {
            tracing::warn!(
                "The unsealed record of published document signing keys (internal.document_signing_keys) is not adopted: the sealed record cannot be opened, and is not overwritten."
            );
            return Ok(());
        };
        let present: BTreeSet<&str> = sealed.keys.iter().map(|k| k.key_id.as_str()).collect();
        let adopted: Vec<Known> = unsealed
            .keys
            .iter()
            .filter(|k| adopted_ids.contains(&k.key_id) && !present.contains(k.key_id.as_str()))
            .cloned()
            .collect();
        let ignored: Vec<&str> = unsealed
            .keys
            .iter()
            .map(|k| k.key_id.as_str())
            .filter(|id| !adopted_ids.contains(*id) && !present.contains(id))
            .collect();
        let missing: Vec<&str> = adopted_ids
            .iter()
            .map(String::as_str)
            .filter(|id| !present.contains(id) && unsealed.keys.iter().all(|k| k.key_id != *id))
            .collect();
        if !ignored.is_empty() {
            tracing::warn!(
                "The unsealed record of published document signing keys (internal.document_signing_keys) lists {} key(s) that are neither published nor used to verify, since nothing authenticates that record: {}. If this installation signed with them, list their ids in vectispire.signing.adopt-unsealed-keys and restart.",
                ignored.len(),
                ignored.join(", ")
            );
        }
        if !missing.is_empty() {
            tracing::warn!(
                "vectispire.signing.adopt-unsealed-keys names {} key(s) the unsealed record does not hold: {}.",
                missing.len(),
                missing.join(", ")
            );
        }
        if adopted.is_empty() {
            return Ok(());
        }
        if !store.keys.can_seal() {
            tracing::warn!(
                "The document signing keys named in vectispire.signing.adopt-unsealed-keys are not adopted: without ENCRYPTION_KEY the record cannot be sealed."
            );
            return Ok(());
        }
        let keys: Vec<Known> = sealed.keys.iter().chain(&adopted).cloned().collect();
        let names: Vec<&str> = adopted.iter().map(|k| k.key_id.as_str()).collect();
        if write_record(store, raw.as_deref(), &Record::text(&keys, &sealed.refused)).await? {
            tracing::info!(
                "Adopted {} document signing key(s) from the unsealed record, as vectispire.signing.adopt-unsealed-keys names them: {}. They are published, and verify, from now on.",
                adopted.len(),
                names.join(", ")
            );
        } else {
            tracing::warn!(
                "The record of published document signing keys changed while the named keys were adopted; the next start adopts them."
            );
        }
        Ok(())
    }

    /// The instance's key — loaded, or generated and stored the first time — once it is recorded as the
    /// active one: nothing is signed before it is.
    pub async fn material(&self, store: Store<'_>) -> Result<Arc<SigningKey>, SigningError> {
        let mut loaded = self.loaded.lock().await;
        let material = match &loaded.material {
            Some(material) => Arc::clone(material),
            None => {
                let key = match &self.settings.configured {
                    Some(configured) => Arc::clone(configured),
                    None => Arc::new(load_or_create(store).await?),
                };
                refuse_revoked(&self.settings.revoked, &key)?;
                loaded.material = Some(Arc::clone(&key));
                key
            }
        };
        if !loaded.registered {
            self.register(store, &material).await?;
            loaded.registered = true;
        }
        Ok(material)
    }

    /// A detached signature, base64 — what a `.sig` file holds — and the id of the key that made it.
    pub async fn sign(
        &self,
        store: Store<'_>,
        payload: &[u8],
    ) -> Result<(String, String), SigningError> {
        let key = self.material(store).await?;
        Ok((key.sign(payload), key.key_id()))
    }

    pub async fn dsse(
        &self,
        store: Store<'_>,
        payload_type: &str,
        payload: &[u8],
    ) -> Result<DsseEnvelope, SigningError> {
        Ok(self
            .material(store)
            .await?
            .wrap_and_sign_dsse(payload_type, payload))
    }

    pub async fn key_id(&self, store: Store<'_>) -> Result<String, SigningError> {
        Ok(self.material(store).await?.key_id())
    }

    /// Every key published, the active one first. Readable without the signing key: an instance whose own
    /// key cannot be loaded still publishes what it recorded, and says why once.
    pub async fn published(&self, store: Store<'_>) -> Result<Vec<PublishedKey>, SigningError> {
        let active = match self.material(store).await {
            Ok(key) => Some(key),
            Err(SigningError::Storage(failure)) => return Err(SigningError::Storage(failure)),
            Err(unavailable) => {
                if !self.warned_unavailable.swap(true, Ordering::Relaxed) {
                    tracing::warn!(
                        "The document signing key cannot be loaded ({unavailable}); the published keys are served from the record alone."
                    );
                }
                None
            }
        };
        let raw = rows::read(store.db, Row::SealedRecord).await?;
        let mut known = self
            .open_record(store, raw.as_deref())
            .await
            .map(|r| r.keys)
            .unwrap_or_default();
        // The key that signs is always published, whatever the row says: a restore of an older dump can
        // take it away under a running instance.
        if let Some(key) = active
            && known.iter().all(|k| k.key_id != key.key_id())
        {
            known.push(Known::of(key.public(), None, None));
        }
        let mut published: Vec<PublishedKey> = known
            .iter()
            .filter_map(|k| {
                Some(PublishedKey {
                    key_id: k.key_id.clone(),
                    status: k.status(&self.settings.revoked),
                    public_key: k.public_key()?.to_pem(),
                    active_from: k.active_from,
                    retired_at: k.retired_at,
                })
            })
            .collect();
        publication_order(&mut published);
        Ok(published)
    }

    /// What `public-key.pub` serves: the key the list calls active, so that it agrees with the list on every
    /// instance; only when the record names none, this instance's key, loaded or generated.
    pub async fn active_public_pem(&self, store: Store<'_>) -> Result<String, SigningError> {
        if let Some(active) = self
            .published(store)
            .await?
            .into_iter()
            .find(|k| k.status == KeyStatus::Active)
        {
            return Ok(active.public_key);
        }
        Ok(self.material(store).await?.public().to_pem())
    }

    /// One published key by its id, the case ignored.
    pub async fn published_key(
        &self,
        store: Store<'_>,
        key_id: &str,
    ) -> Result<Option<PublishedKey>, SigningError> {
        Ok(self
            .published(store)
            .await?
            .into_iter()
            .find(|k| k.key_id.eq_ignore_ascii_case(key_id)))
    }

    /// Checks a signature, against Vectispire's keys or against one the caller supplies — and the answer
    /// names the key it was checked against. `Err(None)`: the supplied key cannot be read (400).
    pub async fn verify(
        &self,
        store: Store<'_>,
        payload: &[u8],
        signature: &str,
        supplied: Option<&str>,
    ) -> Result<Result<Verification, vectispire_crypto::cosign::PublicKeyError>, SigningError> {
        let supplied = supplied.filter(|k| !k.chars().all(char::is_whitespace));
        let Some(supplied) = supplied else {
            for key in self.published(store).await? {
                let Ok(public) = PublicKey::parse(&key.public_key) else {
                    continue;
                };
                if public.verify(payload, signature) {
                    return Ok(Ok(Verification::matched(
                        key.key_id,
                        key.status,
                        key.retired_at,
                    )));
                }
            }
            return Ok(Ok(Verification::matched_none()));
        };
        let public = match PublicKey::parse(supplied) {
            Ok(public) => public,
            Err(unreadable) => return Ok(Err(unreadable)),
        };
        let id = public.key_id();
        let valid = public.verify(payload, signature);
        let known = self.published_key(store, &id).await?;
        Ok(Ok(match (valid, known) {
            (false, known) => Verification::not_the_supplied_key(id, known.map(|k| k.status)),
            (true, None) => Verification::a_stranger_key(id),
            (true, Some(known)) => Verification::matched(id, known.status, known.retired_at),
        }))
    }

    /// Records the key this instance signs with as the active one, conditionally on what was read, so two
    /// instances starting together each re-read and agree.
    async fn register(&self, store: Store<'_>, active: &SigningKey) -> Result<(), SigningError> {
        for _ in 0..REGISTER_ATTEMPTS {
            let raw = rows::read(store.db, Row::SealedRecord).await?;
            let Some(record) = self.open_record(store, raw.as_deref()).await else {
                // Never overwritten: the key it was sealed under may come back.
                tracing::warn!(
                    "The document signing key {} is not recorded among the published keys: the record cannot be opened. It signs, and is published as the active key while it does.",
                    active.key_id()
                );
                return Ok(());
            };
            let replaced_stored = if self.settings.configured.is_some() {
                self.stored_public_key(store).await?
            } else {
                None
            };
            let after = reconcile(
                &record.keys,
                &Instance {
                    active: active.public(),
                    started_at: self.started_at,
                    now: store.now,
                    replaced_stored: replaced_stored.as_ref(),
                },
            );
            if after == record.keys {
                return Ok(());
            }
            if !store.keys.can_seal() {
                // A record nobody can authenticate is a record anybody can write: none is kept.
                tracing::warn!(
                    "The document signing key {} is not recorded among the published keys: without ENCRYPTION_KEY the record cannot be sealed. Set ENCRYPTION_KEY before rotating the signing key, or what this one signed stops verifying.",
                    active.key_id()
                );
                return Ok(());
            }
            let value = Record::text(&after, &record.refused);
            if write_record(store, raw.as_deref(), &value).await? {
                if let Some(retired) = record
                    .keys
                    .iter()
                    .find(|k| k.retired_at.is_none() && k.key_id != active.key_id())
                {
                    tracing::info!(
                        "The document signing key is now {}; {} is retired and stays published for verification.",
                        active.key_id(),
                        retired.key_id
                    );
                }
                return Ok(());
            }
        }
        Err(SigningError::Contended(active.key_id()))
    }

    /// The public half of the generated key a configured key replaced, when it can be read.
    async fn stored_public_key(&self, store: Store<'_>) -> Result<Option<PublicKey>, SigningError> {
        let Some(stored) = stored_text(rows::read(store.db, Row::StoredKey).await?) else {
            return Ok(None);
        };
        match decrypt(store, &stored)
            .await
            .and_then(|pem| Ok(SigningKey::parse(pem.expose())?))
        {
            Ok(key) => Ok(Some(key.public().clone())),
            Err(unreadable) => {
                tracing::warn!(
                    "The stored document signing key cannot be read ({unreadable}): documents it signed will not be verifiable against the published keys."
                );
                Ok(None)
            }
        }
    }

    /// The sealed record, opened: empty when there is none, `None` when what is stored is not a value this
    /// installation sealed for this row — refused whole, and never overwritten.
    async fn open_record(&self, store: Store<'_>, raw: Option<&str>) -> Option<Record> {
        let stored = raw
            .map(vectispire_domain::text::java_trim)
            .filter(|s| !s.is_empty());
        let Some(stored) = stored else {
            return Some(Record::default());
        };
        if let Ok(cache) = self.opened.lock()
            && let Some((value, read)) = cache.as_ref()
            && value == stored
        {
            return read.clone();
        }
        let read = if is_ciphertext(stored) {
            let (plain, state) = store
                .inspect(stored, &Context::document_signing_keys())
                .await;
            (state != SecretState::Unreadable).then(|| self.read_lines(Some(plain.expose())))
        } else {
            None
        };
        if read.is_none()
            && let Ok(mut warned) = self.warned_record.lock()
            && warned.as_deref() != Some(stored)
        {
            *warned = Some(stored.to_owned());
            tracing::warn!(
                "The record of published document signing keys (internal.document_signing_keys.sealed) is refused: it is not a value sealed for it under a configured ENCRYPTION_KEY. Nothing in it is published or used to verify, and it is not overwritten. Restore the ENCRYPTION_KEY it was sealed under, or the row from a backup."
            );
        }
        if let Ok(mut cache) = self.opened.lock() {
            *cache = Some((stored.to_owned(), read.clone()));
        }
        read
    }

    /// The record's lines, a refused one warned about once per line and instance — its claimed id only,
    /// cut at 64 characters.
    fn read_lines(&self, row: Option<&str>) -> Record {
        let record = Record::read(row);
        if let Ok(mut warned) = self.warned_lines.lock() {
            for line in &record.refused {
                if warned.insert(line.clone()) {
                    let claimed: String = line
                        .split(';')
                        .next()
                        .unwrap_or_default()
                        .chars()
                        .take(64)
                        .collect();
                    tracing::warn!(
                        "A line of internal.document_signing_keys is refused: its key cannot be read, or {claimed} is not the key's own id. It is neither published nor used to verify."
                    );
                }
            }
        }
        record
    }
}

/// A stored value `String.trim`med, `None` when blank.
fn stored_text(raw: Option<String>) -> Option<String> {
    raw.map(|v| vectispire_domain::text::java_trim(&v).to_owned())
        .filter(|v| !v.is_empty())
}

async fn decrypt(store: Store<'_>, stored: &str) -> Result<Secret, SigningError> {
    let (plain, state) = store
        .inspect(stored, &Context::document_signing_key())
        .await;
    if state == SecretState::Unreadable {
        return Err(SigningError::StoredKeyUnreadable);
    }
    Ok(plain)
}

/// Seals the record, conditionally on what was read still being what is stored.
async fn write_record(
    store: Store<'_>,
    read: Option<&str>,
    lines: &str,
) -> Result<bool, SigningError> {
    let sealed = store
        .encrypt(lines, &Context::document_signing_keys())
        .await?;
    Ok(match read {
        None => rows::store_if_absent(store.db, Row::SealedRecord, &sealed).await?,
        Some(read) => rows::replace(store.db, Row::SealedRecord, read, &sealed).await?,
    })
}

/// The stored key — re-sealed under the current `ENCRYPTION_KEY` when a previous one opened it — or a new
/// one, generated, sealed and stored if absent, then **read back**: of two instances generating together,
/// both sign with the row that won.
async fn load_or_create(store: Store<'_>) -> Result<SigningKey, SigningError> {
    let raw = rows::read(store.db, Row::StoredKey).await?;
    if let Some(stored) = stored_text(raw.clone()) {
        let (plain, state) = store
            .inspect(&stored, &Context::document_signing_key())
            .await;
        if state == SecretState::Unreadable {
            return Err(SigningError::StoredKeyUnreadable);
        }
        if state == SecretState::PreviousKey {
            let resealed = match store
                .encrypt(plain.expose(), &Context::document_signing_key())
                .await
            {
                Ok(sealed) => rows::replace(
                    store.db,
                    Row::StoredKey,
                    raw.as_deref().unwrap_or_default(),
                    &sealed,
                )
                .await
                .map_err(|e| e.to_string()),
                Err(refused) => Err(refused.to_string()),
            };
            match resealed {
                Ok(true) => tracing::info!(
                    "Re-sealed the document signing key under the current ENCRYPTION_KEY."
                ),
                Ok(false) => {}
                Err(refused) => tracing::warn!(
                    "The document signing key is still sealed under a previous ENCRYPTION_KEY and could not be re-sealed now ({refused}); the next start tries again."
                ),
            }
        }
        return Ok(SigningKey::parse(plain.expose())?);
    }
    let generated = SigningKey::generate()?;
    // Refused without ENCRYPTION_KEY: a key that cannot be kept is a key whose signatures die with this
    // process.
    let sealed = store
        .encrypt(&generated.to_pem()?, &Context::document_signing_key())
        .await?;
    drop(generated);
    let inserted = rows::store_if_absent(store.db, Row::StoredKey, &sealed).await?;
    let kept = stored_text(rows::read(store.db, Row::StoredKey).await?)
        .ok_or(SigningError::StoredKeyUnreadable)?;
    let key = SigningKey::parse(decrypt(store, &kept).await?.expose())?;
    if inserted {
        tracing::info!(
            "Generated the document signing key {} and stored it encrypted. Keep ENCRYPTION_KEY: without it, this key cannot be read back and nothing can be signed.",
            key.key_id()
        );
    } else {
        tracing::info!(
            "Another instance stored the document signing key {} first; signing with it.",
            key.key_id()
        );
    }
    Ok(key)
}
