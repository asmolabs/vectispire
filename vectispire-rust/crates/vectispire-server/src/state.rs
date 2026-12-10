//! What every handler shares.

use crate::clock::Clock;
use crate::error::ApiError;
use crate::kms::Kms;
use crate::outbound::{GitHosts, Outbound, OutboundGuard};
use crate::pinned::OutboundPost;
use crate::send::JsonPost;
use crate::throttle::LoginThrottle;
use axum::http::StatusCode;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::secret::Secret;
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
    /// Who seals and opens the stored secrets ([`crate::kms`]): `ENCRYPTION_KEY`, the only local key that seals,
    /// and the previous ones a rotation still reads — or Vault Transit beside them.
    pub keys: Kms,
    pub sessions: SessionPolicy,
    pub queue: vectispire_domain::queue::Policy,
    pub scanning: Scanning,
    pub throttle: LoginThrottle,
    /// The tracker webhook's ceilings and its suspension notices.
    pub inbound: crate::inbound::Inbound,
    /// Each integration key's request budget: a leaked or looping key cannot flood the control plane.
    pub key_budget: crate::auth::KeyBudget,
    /// Whose `X-Forwarded-For` is believed (`VECTISPIRE_TRUSTED_PROXIES`, [`crate::client_address`]).
    pub trusted_proxies: vectispire_domain::client_address::TrustedProxies,
    /// The audit trail's second copy (`VECTISPIRE_AUDIT_MIRROR`), read back by the verification; the writer
    /// ([`Self::audit`]) appends to it.
    pub audit_mirror: Option<Arc<crate::audit_mirror::FileMirror>>,
    /// SCIM provisioning's token and its binding rule ([`crate::scim_auth`]).
    pub scim: crate::scim_auth::ScimSettings,
    /// Single sign-on: the provider, what was learnt of it, the authorization requests waiting for their
    /// callback, and which doors are open ([`crate::single_sign_on`]).
    pub sign_on: Arc<crate::single_sign_on::SingleSignOn>,
    /// The per-address bucket in front of the sign-in doors ([`crate::sign_in_bucket`]).
    pub sign_in_bucket: crate::sign_in_bucket::SignInBucket,
    /// The refused bearer tokens each client has spent ([`crate::bearer_ceiling`]). Per process, as Java's.
    pub bearer_failures: std::sync::Mutex<vectispire_domain::bearer_ceiling::FailureCeiling>,
    /// Every outbound destination is checked by it: the policy on private addresses, the metadata
    /// ranges, and Vectispire's own endpoints (the daemon, the database, the cluster's API).
    pub outbound: OutboundGuard,
    /// The hosts repositories may be cloned from, with the guard's reserved endpoints refused whatever
    /// it lists — asked before every repository task is handed out.
    pub git_hosts: GitHosts,
    /// Every outbound JSON POST — the notification channels, the SIEM export: the guard asked again at
    /// each send, the connection pinned to the addresses it checked, no redirect, bounded in time and
    /// size ([`crate::pinned`]). A test hands another one to [`AppState::assembled`].
    pub http: Arc<dyn JsonPost>,
    /// Every call to a tracker or a forge — any verb, the integration's headers, whatever status answers —
    /// through the same guard and pinning as [`Self::http`] ([`crate::pinned::OutboundHttp`]).
    pub calls: crate::pinned::OutboundHttp,
    /// The end-of-life catalogue, with its day-long cache: it lives as long as the process does.
    pub end_of_life: Arc<crate::prepare::end_of_life::EndOfLifeLookup>,
    /// The document signing key ([`crate::signing`]): what every export, sign-off and report is signed with.
    pub signing: crate::signing::SigningKeys,
    /// Where CISA's KEV catalogue and FIRST's EPSS file are read from, and how far each may reach
    /// ([`crate::threat_feeds`]).
    pub threat_feeds: crate::threat_feeds::FeedSources,
    /// The OWASP reports completed scans asked for, written one at a time ([`crate::owasp::AfterScans`]).
    pub owasp_reports: crate::owasp::AfterScans,
    /// The mail relay (`VECTISPIRE_MAIL_*`, [`crate::mail`]); `None`: no relay — no mail channel, nothing queued
    /// for one.
    pub mail: Option<Arc<crate::mail::Relay>>,
    /// The name the exported documents state for this installation — `vectispire.branding.name`.
    pub brand: vectispire_domain::report::Brand,
    /// The report plugins' executor, its worker and its lease ([`crate::reports`]); none by default — a
    /// request is then refused `report-executor-unavailable`.
    pub reports: crate::reports::Reports,
    /// The built-in worker ([`crate::worker`]): off by default — the state a test starts from; `main` composes
    /// it from `VECTISPIRE_EMBEDDED_WORKER`.
    pub worker: crate::worker::BuiltInWorker,
    /// The API keys this process verified within the last minute ([`crate::key_cache`]): what spares a key
    /// its Argon2 derivation on every request. The key's row is still read each time.
    pub verified_keys: crate::key_cache::VerifiedKeys,
    /// The supervised background jobs' states ([`crate::maintenance`]), read by the health probe.
    pub jobs: Arc<crate::maintenance::JobHealth>,
    /// Cancelled when the process stops: the supervised jobs end with it.
    pub shutdown: tokio_util::sync::CancellationToken,
    /// The request pipeline's deadlines and load bound ([`crate::pipeline`]).
    pub pipeline: crate::pipeline::Pipeline,
    /// The antivirus every upload is scanned by before it is read or stored (`VECTISPIRE_CLAMAV_ADDRESS`,
    /// [`crate::antivirus`]); off by default — the state a test starts from.
    pub antivirus: crate::antivirus::Antivirus,
    /// Argon2 holds 19 MiB a derivation: a burst of sign-ins without a bound is a way to exhaust
    /// the process's memory.
    derivations: Semaphore,
    /// Argon2 verifications run since start — what shows a cached key verified without one.
    derivations_run: std::sync::atomic::AtomicU64,
    /// Verified for an unknown or deactivated account, so the answer takes the time a wrong
    /// password takes: no account-existence oracle in the timing.
    stand_in_hash: String,
}

/// [`AppState::with_access`] on a state already handed out.
#[derive(Debug, thiserror::Error)]
#[error("the access settings are set before the state is shared")]
pub struct AlreadyShared;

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
    /// Where this installation is reached, `VECTISPIRE_PUBLIC_URL`: the link a scan notification gives,
    /// and the origin a SARIF or VEX document names. `None`: no link.
    pub public_url: Option<String>,
}

impl AppState {
    pub fn new(
        db: Database,
        clock: Clock,
        keys: impl Into<Kms>,
    ) -> Result<Self, vectispire_crypto::PasswordError> {
        Self::with_scanning(db, clock, keys, Scanning::default())
    }

    /// No reserved endpoint and no host list ([`Outbound::unrestricted`]): for tests. A deployment's
    /// state is built by [`Self::configured`] from its [`crate::config::Config`].
    pub fn with_scanning(
        db: Database,
        clock: Clock,
        keys: impl Into<Kms>,
        scanning: Scanning,
    ) -> Result<Self, vectispire_crypto::PasswordError> {
        Self::configured(db, clock, keys, scanning, Outbound::unrestricted())
    }

    pub fn configured(
        db: Database,
        clock: Clock,
        keys: impl Into<Kms>,
        scanning: Scanning,
        outbound: Outbound,
    ) -> Result<Self, vectispire_crypto::PasswordError> {
        let http = Arc::new(OutboundPost::new(Arc::clone(&outbound.guard)));
        Self::assembled(db, clock, keys, scanning, outbound, http)
    }

    /// [`Self::configured`] with the sender named — a test's recording one, or a pinned sender with a
    /// shorter timeout. A deployment's is the pinned sender over the same guard.
    pub fn assembled(
        db: Database,
        clock: Clock,
        keys: impl Into<Kms>,
        scanning: Scanning,
        outbound: Outbound,
        http: Arc<dyn JsonPost>,
    ) -> Result<Self, vectispire_crypto::PasswordError> {
        let started_at = clock.now();
        Ok(Self(Arc::new(Inner {
            db,
            audit: AuditWriter::new(),
            clock,
            keys: keys.into(),
            sessions: SessionPolicy::default(),
            queue: vectispire_domain::queue::Policy::default(),
            scanning,
            throttle: LoginThrottle::default(),
            inbound: crate::inbound::Inbound::default(),
            key_budget: crate::auth::KeyBudget::default(),
            trusted_proxies: vectispire_domain::client_address::TrustedProxies::default(),
            audit_mirror: None,
            scim: crate::scim_auth::ScimSettings::default(),
            sign_on: Arc::default(),
            sign_in_bucket: crate::sign_in_bucket::SignInBucket::default(),
            bearer_failures: std::sync::Mutex::default(),
            calls: crate::pinned::OutboundHttp::new(Arc::clone(&outbound.guard)),
            outbound: outbound.guard,
            git_hosts: outbound.git_hosts,
            http,
            end_of_life: Arc::new(crate::prepare::end_of_life::EndOfLifeLookup::endoflife_date()),
            signing: crate::signing::SigningKeys::new(
                crate::signing::SigningSettings::default(),
                started_at,
            ),
            threat_feeds: crate::threat_feeds::FeedSources::default(),
            owasp_reports: crate::owasp::AfterScans::default(),
            mail: None,
            brand: vectispire_domain::report::Brand::default(),
            reports: crate::reports::Reports::default(),
            worker: crate::worker::BuiltInWorker::off(),
            verified_keys: crate::key_cache::VerifiedKeys::default(),
            jobs: Arc::default(),
            shutdown: tokio_util::sync::CancellationToken::new(),
            pipeline: crate::pipeline::Pipeline::default(),
            antivirus: crate::antivirus::Antivirus::Off,
            derivations: Semaphore::new(CONCURRENT_DERIVATIONS),
            derivations_run: std::sync::atomic::AtomicU64::new(0),
            stand_in_hash: vectispire_crypto::hash_password(
                "stand-in: no account has this password",
            )?,
        })))
    }

    /// The access settings a deployment configures beside the defaults — SCIM's token, the bearer ceiling.
    /// Called on a state nothing else holds yet, right after it is built: refused once it is shared, since a
    /// router serving it would keep the settings it started with.
    pub fn with_access(
        mut self,
        scim: crate::scim_auth::ScimSettings,
        ceiling: vectispire_domain::bearer_ceiling::FailureCeiling,
    ) -> Result<Self, AlreadyShared> {
        let inner = std::sync::Arc::get_mut(&mut self.0).ok_or(AlreadyShared)?;
        inner.scim = scim;
        inner.bearer_failures = std::sync::Mutex::new(ceiling);
        Ok(self)
    }

    /// What the deployment sets for the request chain and the audit trail ([`crate::controls`]): the trusted
    /// proxies, each integration key's budget, the tracker webhook's ceiling, the password throttle's ceilings, the audit mirror. On a state
    /// nothing else holds yet, as [`Self::with_access`].
    pub fn with_controls(
        mut self,
        controls: crate::controls::Controls,
    ) -> Result<Self, AlreadyShared> {
        let inner = Arc::get_mut(&mut self.0).ok_or(AlreadyShared)?;
        inner.trusted_proxies = controls.trusted_proxies;
        inner.key_budget = crate::auth::KeyBudget::new(controls.api_key_requests_per_minute);
        inner.inbound = crate::inbound::Inbound::new(controls.webhook);
        inner.throttle = LoginThrottle::new(controls.sign_in);
        let mirror = controls.audit_mirror.map(Arc::new);
        inner.audit = match &mirror {
            Some(file) => {
                AuditWriter::mirrored(Arc::clone(file) as Arc<dyn vectispire_storage::audit::Mirror>)
            }
            None => AuditWriter::new(),
        };
        inner.audit_mirror = mirror;
        Ok(self)
    }

    /// The deployment's signing settings (its configured key, the ids it revoked or vouches for), on a state
    /// nothing else holds yet, as [`Self::with_access`].
    pub fn with_signing(
        mut self,
        settings: crate::signing::SigningSettings,
    ) -> Result<Self, AlreadyShared> {
        let started_at = self.clock.now();
        Arc::get_mut(&mut self.0).ok_or(AlreadyShared)?.signing =
            crate::signing::SigningKeys::new(settings, started_at);
        Ok(self)
    }

    /// Where the threat feeds are read from — the deployment's mirrors, or a test's server — on a state
    /// nothing else holds yet, as [`Self::with_access`].
    pub fn with_threat_feeds(
        mut self,
        sources: crate::threat_feeds::FeedSources,
    ) -> Result<Self, AlreadyShared> {
        Arc::get_mut(&mut self.0).ok_or(AlreadyShared)?.threat_feeds = sources;
        Ok(self)
    }

    /// The OWASP report writer's wait for a busy model shortened — a test's. Called on a state nothing else
    /// holds yet, as [`Self::with_access`].
    pub fn with_owasp_reports(
        mut self,
        writer: crate::owasp::AfterScans,
    ) -> Result<Self, AlreadyShared> {
        Arc::get_mut(&mut self.0)
            .ok_or(AlreadyShared)?
            .owasp_reports = writer;
        Ok(self)
    }

    /// The report plugins' executor ([`crate::reports::DockerExecutor`] in a deployment, a test's own), on a
    /// state nothing else holds yet, as [`Self::with_access`].
    pub fn with_reports(mut self, reports: crate::reports::Reports) -> Result<Self, AlreadyShared> {
        Arc::get_mut(&mut self.0).ok_or(AlreadyShared)?.reports = reports;
        Ok(self)
    }

    /// The built-in worker, on a state nothing else holds yet, as [`Self::with_access`].
    pub fn with_worker(
        mut self,
        worker: crate::worker::BuiltInWorker,
    ) -> Result<Self, AlreadyShared> {
        Arc::get_mut(&mut self.0).ok_or(AlreadyShared)?.worker = worker;
        Ok(self)
    }

    /// The deployment's mail relay ([`crate::mail::Relay::from_env`]), on a state nothing else holds yet, as
    /// [`Self::with_access`].
    pub fn with_mail(mut self, relay: Option<crate::mail::Relay>) -> Result<Self, AlreadyShared> {
        Arc::get_mut(&mut self.0).ok_or(AlreadyShared)?.mail = relay.map(Arc::new);
        Ok(self)
    }

    /// Whether this deployment has a mail relay — what decides whether mail is a channel at all.
    #[must_use]
    pub fn mail_relay(&self) -> vectispire_domain::notifications::MailRelay {
        if self.mail.is_some() {
            vectispire_domain::notifications::MailRelay::Configured
        } else {
            vectispire_domain::notifications::MailRelay::Absent
        }
    }

    /// The installation's name on its documents (`VECTISPIRE_BRAND_NAME`…), on a state nothing else holds yet,
    /// as [`Self::with_access`].
    pub fn with_brand(
        mut self,
        brand: vectispire_domain::report::Brand,
    ) -> Result<Self, AlreadyShared> {
        Arc::get_mut(&mut self.0).ok_or(AlreadyShared)?.brand = brand;
        Ok(self)
    }

    /// The door to trackers and forges replaced — the real-socket tests' own, trusting their authority. Called
    /// on a state nothing else holds yet, as [`Self::with_access`].
    /// Single sign-on's provider and switches, on a state nothing else holds yet, as [`Self::with_access`].
    pub fn with_sign_on(
        mut self,
        settings: crate::single_sign_on::SignOnSettings,
    ) -> Result<Self, AlreadyShared> {
        Arc::get_mut(&mut self.0).ok_or(AlreadyShared)?.sign_on =
            Arc::new(crate::single_sign_on::SingleSignOn::new(settings));
        Ok(self)
    }

    /// The sign-in doors' per-address bucket as the deployment sets it, on a state nothing else holds yet, as
    /// [`Self::with_access`].
    pub fn with_sign_in_bucket(
        mut self,
        bucket: crate::sign_in_bucket::SignInBucket,
    ) -> Result<Self, AlreadyShared> {
        Arc::get_mut(&mut self.0)
            .ok_or(AlreadyShared)?
            .sign_in_bucket = bucket;
        Ok(self)
    }

    /// The request pipeline's bounds as the deployment sets them, on a state nothing else holds yet, as
    /// [`Self::with_access`].
    pub fn with_pipeline(
        mut self,
        settings: crate::pipeline::PipelineSettings,
    ) -> Result<Self, AlreadyShared> {
        Arc::get_mut(&mut self.0).ok_or(AlreadyShared)?.pipeline =
            crate::pipeline::Pipeline::new(settings);
        Ok(self)
    }

    /// The antivirus [`crate::antivirus::start`] checked, on a state nothing else holds yet, as [`Self::with_access`].
    pub fn with_antivirus(
        mut self,
        antivirus: crate::antivirus::Antivirus,
    ) -> Result<Self, AlreadyShared> {
        Arc::get_mut(&mut self.0).ok_or(AlreadyShared)?.antivirus = antivirus;
        Ok(self)
    }

    /// How many Argon2 verifications this process has run.
    #[must_use]
    pub fn derivations_run(&self) -> u64 {
        self.derivations_run
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn with_calls(mut self, calls: crate::pinned::OutboundHttp) -> Result<Self, AlreadyShared> {
        Arc::get_mut(&mut self.0).ok_or(AlreadyShared)?.calls = calls;
        Ok(self)
    }

    /// Verifies on a blocking thread under the derivation bound. `None` as `hash` verifies the
    /// stand-in, and answers `false` whatever it says.
    pub async fn verify_password(
        &self,
        password: Secret,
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
        self.derivations_run
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let matches = tokio::task::spawn_blocking(move || {
            vectispire_crypto::verify_password(password.expose(), Some(&encoded))
        })
        .await
        .map_err(|e| ApiError::internal(&e))?;
        Ok(real && matches)
    }

    /// Hashes on a blocking thread under the same bound. A password a person chose comes as a
    /// [`vectispire_domain::account::NewPassword`]'s secret; a key or a random stand-in as its own.
    pub async fn hash_password(&self, password: Secret) -> Result<String, ApiError> {
        let _permit = self
            .derivations
            .acquire()
            .await
            .map_err(|e| ApiError::internal(&e))?;
        tokio::task::spawn_blocking(move || vectispire_crypto::hash_password(password.expose()))
            .await
            .map_err(|e| ApiError::internal(&e))?
            .map_err(|e| ApiError::internal(&e))
    }

    /// Records, never failing the caller.
    pub async fn audit(&self, record: Record) {
        self.audit.record(&self.db, record, self.clock.now()).await;
    }
}
