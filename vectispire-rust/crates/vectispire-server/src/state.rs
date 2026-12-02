//! What every handler shares.

use crate::clock::Clock;
use crate::error::ApiError;
use crate::throttle::LoginThrottle;
use axum::http::StatusCode;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use vectispire_crypto::EncryptionKey;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::session::SessionPolicy;
use vectispire_storage::Database;
use vectispire_storage::audit::{AuditWriter, Record};

/// Cheap to clone: one `Arc`.
#[derive(Clone, Debug)]
pub struct AppState(Arc<Inner>);

#[derive(Debug)]
pub struct Inner {
    pub db: Database,
    pub audit: AuditWriter,
    pub clock: Clock,
    pub keys: Vec<EncryptionKey>,
    pub sessions: SessionPolicy,
    pub queue: vectispire_domain::queue::Policy,
    pub scanning: Scanning,
    pub throttle: LoginThrottle,
    /// Argon2 holds 19 MiB a derivation: a burst of sign-ins without a bound is a way to exhaust
    /// the process's memory.
    derivations: Semaphore,
    /// Verified for an unknown or deactivated account, so the answer takes the time a wrong
    /// password takes: no account-existence oracle in the timing.
    stand_in_hash: String,
}

/// How long a sign-in waits for a derivation permit before answering 503.
const DERIVATION_WAIT: Duration = Duration::from_secs(10);
const CONCURRENT_DERIVATIONS: usize = 4;

impl std::ops::Deref for AppState {
    type Target = Inner;

    fn deref(&self) -> &Inner {
        &self.0
    }
}

/// What the control plane decides about every scan, whoever runs it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Scanning {
    /// The variant of an image to pull (`linux/amd64`…), `VECTISPIRE_IMAGE_SCAN_PLATFORM`: a decision
    /// about what runs in production, not about the machine that scans. `None`: the registry's default.
    pub image_platform: Option<String>,
}

impl AppState {
    pub fn new(
        db: Database,
        clock: Clock,
        keys: Vec<EncryptionKey>,
    ) -> Result<Self, vectispire_crypto::PasswordError> {
        Self::with_scanning(db, clock, keys, Scanning::default())
    }

    pub fn with_scanning(
        db: Database,
        clock: Clock,
        keys: Vec<EncryptionKey>,
        scanning: Scanning,
    ) -> Result<Self, vectispire_crypto::PasswordError> {
        Ok(Self(Arc::new(Inner {
            db,
            audit: AuditWriter::new(),
            clock,
            keys,
            sessions: SessionPolicy::default(),
            queue: vectispire_domain::queue::Policy::default(),
            scanning,
            throttle: LoginThrottle::default(),
            derivations: Semaphore::new(CONCURRENT_DERIVATIONS),
            stand_in_hash: vectispire_crypto::hash_password(
                "stand-in: no account has this password",
            )?,
        })))
    }

    /// Verifies on a blocking thread under the derivation bound. `None` as `hash` verifies the
    /// stand-in, and answers `false` whatever it says.
    pub async fn verify_password(
        &self,
        password: String,
        hash: Option<String>,
    ) -> Result<bool, ApiError> {
        let busy = || {
            // Busy is not a failure: the password was never compared, and must not be counted.
            ApiError {
                retry_after_seconds: Some(5),
                ..ApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    ProblemCode::Unavailable,
                    "Too many sign-ins are being verified. Try again in a few seconds.",
                )
            }
        };
        let _permit = tokio::time::timeout(DERIVATION_WAIT, self.derivations.acquire())
            .await
            .map_err(|_| busy())?
            .map_err(|_| busy())?;
        let real = hash.is_some();
        let encoded = hash.unwrap_or_else(|| self.stand_in_hash.clone());
        let matches = tokio::task::spawn_blocking(move || {
            vectispire_crypto::verify_password(&password, Some(&encoded))
        })
        .await
        .map_err(|e| ApiError::internal(&e))?;
        Ok(real && matches)
    }

    /// Hashes on a blocking thread under the same bound.
    pub async fn hash_password(&self, password: String) -> Result<String, ApiError> {
        let _permit = self
            .derivations
            .acquire()
            .await
            .map_err(|e| ApiError::internal(&e))?;
        tokio::task::spawn_blocking(move || vectispire_crypto::hash_password(&password))
            .await
            .map_err(|e| ApiError::internal(&e))?
            .map_err(|e| ApiError::internal(&e))
    }

    /// Records, never failing the caller.
    pub async fn audit(&self, record: Record) {
        self.audit.record(&self.db, record, self.clock.now()).await;
    }
}
