//! What every handler shares — the core every route reads (the database, the clock, the audit trail, the key
//! custody) and four sub-states, each a handler may extract alone through axum's [`FromRef`]:
//!
//! | sub-state | what it holds |
//! |---|---|
//! | [`Access`] | who may come in: sessions, the throttles and ceilings, SCIM, single sign-on, the key cache, the trusted proxies, the request pipeline, the password derivations |
//! | [`Egress`] | every door out: the outbound guard and the hosts repositories are cloned from, the pinned senders, the threat feeds, the mail relay, the antivirus |
//! | [`Work`] | what runs beside the requests: the scan policy, the built-in worker, the report executor, the OWASP writer, the supervised jobs and the shutdown token |
//! | [`Documents`] | what a document is signed and named with: the signing keys, the brand, the VEX author |
//!
//! **Built once, by [`Builder`]**: every setting is handed to the builder in any order and the state is made by
//! [`Builder::build`]; nothing is set on a state after it is built. The previous `with_*` setters reached into an
//! `Arc` with `Arc::get_mut` and failed at run time (`AlreadyShared`) when called on a state already cloned —
//! an ordering mistake the type checker now rules out.

use crate::clock::Clock;
use crate::error::ApiError;
use crate::kms::Kms;
use crate::outbound::{GitHosts, Outbound, OutboundGuard};
use crate::pinned::OutboundPost;
use crate::send::JsonPost;
use crate::throttle::LoginThrottle;
use axum::extract::FromRef;
use axum::http::StatusCode;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use vectispire_domain::account::{InvalidPassword, NewPassword};
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::session::SessionPolicy;
use vectispire_kernel::secret::Secret;
use vectispire_storage::Database;
use vectispire_storage::audit::{AuditWriter, Record};

/// Cheap to clone: one `Arc`.
#[derive(Clone, Debug)]
pub struct AppState(Arc<Inner>);

/// The core and the sub-states. Read through [`AppState`]'s `Deref`.
#[derive(Debug)]
pub struct Inner {
    pub db: Database,
    pub audit: AuditWriter,
    /// The audit trail's second copy (`VECTISPIRE_AUDIT_MIRROR`), read back by the verification; the writer
    /// ([`Self::audit`]) appends to it.
    pub audit_mirror: Option<Arc<crate::audit_mirror::FileMirror>>,
    pub clock: Clock,
    /// Who seals and opens the stored secrets ([`crate::kms`]): `ENCRYPTION_KEY`, the only local key that seals,
    /// and the previous ones a rotation still reads — or Vault Transit beside them.
    pub keys: Kms,
    pub access: Arc<Access>,
    pub egress: Arc<Egress>,
    pub work: Arc<Work>,
    pub documents: Arc<Documents>,
}

/// Who may come in, and at what rate.
#[derive(Debug)]
pub struct Access {
    pub sessions: SessionPolicy,
    pub throttle: LoginThrottle,
    /// The tracker webhook's ceilings and its suspension notices.
    pub inbound: crate::inbound::Inbound,
    /// Each integration key's request budget: a leaked or looping key cannot flood the control plane.
    pub key_budget: crate::auth::KeyBudget,
    /// Whose `X-Forwarded-For` is believed (`VECTISPIRE_TRUSTED_PROXIES`, [`crate::client_address`]).
    pub trusted_proxies: vectispire_domain::client_address::TrustedProxies,
    /// SCIM provisioning's token and its binding rule ([`crate::scim_auth`]).
    pub scim: crate::scim_auth::ScimSettings,
    /// `VECTISPIRE_METRICS_SCRAPE_TOKEN`: the only credential that reads the metrics ([`crate::metrics`]); `None`, nobody
    /// does.
    pub metrics_token: Option<crate::metrics::MetricsToken>,
    /// Single sign-on: the provider, what was learnt of it, the authorization requests waiting for their
    /// callback, and which doors are open ([`crate::single_sign_on`]).
    pub sign_on: Arc<crate::single_sign_on::SingleSignOn>,
    /// The per-address bucket in front of the sign-in doors ([`crate::sign_in_bucket`]).
    pub sign_in_bucket: crate::sign_in_bucket::SignInBucket,
    /// The refused bearer tokens each client has spent ([`crate::bearer_ceiling`]). Per process, as Java's.
    pub bearer_failures: std::sync::Mutex<vectispire_domain::bearer_ceiling::FailureCeiling>,
    /// The API keys this process verified within the last minute ([`crate::key_cache`]): what spares a key
    /// its Argon2 derivation on every request. The key's row is still read each time.
    pub verified_keys: crate::key_cache::VerifiedKeys,
    /// The request pipeline's deadlines and load bound ([`crate::pipeline`]).
    pub pipeline: crate::pipeline::Pipeline,
    /// The operator's list of breached passwords (`VECTISPIRE_BREACHED_PASSWORDS_FILE`,
    /// [`crate::breached_passwords`]), every new password looked up in it before it is hashed; `None`: no
    /// such check — a test's default.
    breached_passwords: Option<Arc<crate::breached_passwords::BreachedPasswords>>,
    /// Argon2 holds 19 MiB a derivation: a burst of sign-ins without a bound is a way to exhaust
    /// the process's memory.
    derivations: Semaphore,
    /// Argon2 verifications run since start — what shows a cached key verified without one.
    derivations_run: std::sync::atomic::AtomicU64,
    /// Verified for an unknown or deactivated account, so the answer takes the time a wrong
    /// password takes: no account-existence oracle in the timing.
    stand_in_hash: String,
}

/// Every door out of the process.
#[derive(Debug)]
pub struct Egress {
    /// Every outbound destination is checked by it: the policy on private addresses, the metadata
    /// ranges, and Vectispire's own endpoints (the daemon, the database, the cluster's API).
    pub guard: OutboundGuard,
    /// The hosts repositories may be cloned from, with the guard's reserved endpoints refused whatever
    /// it lists — asked before every repository task is handed out.
    pub git_hosts: GitHosts,
    /// Every outbound JSON POST — the notification channels, the SIEM export: the guard asked again at
    /// each send, the connection pinned to the addresses it checked, no redirect, bounded in time and
    /// size ([`crate::pinned`]). A test hands another one to [`Builder::http`].
    pub http: Arc<dyn JsonPost>,
    /// Every call to a tracker or a forge — any verb, the integration's headers, whatever status answers —
    /// through the same guard and pinning as [`Self::http`] ([`crate::pinned::OutboundHttp`]).
    pub calls: crate::pinned::OutboundHttp,
    /// The end-of-life catalogue, with its day-long cache: it lives as long as the process does.
    pub end_of_life: Arc<crate::prepare::end_of_life::EndOfLifeLookup>,
    /// Where CISA's KEV catalogue and FIRST's EPSS file are read from, and how far each may reach
    /// ([`crate::threat_feeds`]).
    pub threat_feeds: crate::threat_feeds::FeedSources,
    /// The upstream rule catalogue and the preview it last answered ([`crate::rule_catalogue`]).
    pub rule_catalogue: Arc<crate::rule_catalogue::RuleCatalogue>,
    /// The mail relay (`VECTISPIRE_MAIL_*`, [`crate::mail`]); `None`: no relay — no mail channel, nothing queued
    /// for one.
    pub mail: Option<Arc<crate::mail::Relay>>,
    /// The antivirus every upload is scanned by before it is read or stored (`VECTISPIRE_CLAMAV_ADDRESS`,
    /// [`crate::antivirus`]); off by default — the state a test starts from.
    pub antivirus: crate::antivirus::Antivirus,
    /// The time-stamping authority the audit chain's head is anchored with (`VECTISPIRE_AUDIT_TSA_*`,
    /// [`crate::audit_anchoring`]); `None`: the chain is not anchored.
    pub audit_anchoring: Option<Arc<crate::audit_anchoring::AnchorSettings>>,
}

/// What runs beside the requests.
#[derive(Debug)]
pub struct Work {
    pub queue: vectispire_domain::queue::Policy,
    pub scanning: Scanning,
    /// This process among the instances (`HOSTNAME`): what its claims are taken under.
    pub instance: Instance,
    /// The OWASP reports completed scans asked for, written one at a time ([`crate::owasp::AfterScans`]).
    pub owasp_reports: crate::owasp::AfterScans,
    /// The report plugins' executor, its worker and its lease ([`crate::reports`]); none by default — a
    /// request is then refused `report-executor-unavailable`.
    pub reports: crate::reports::Reports,
    /// The built-in worker ([`crate::worker`]): off by default — the state a test starts from; `main` composes
    /// it from `VECTISPIRE_EMBEDDED_WORKER`.
    pub worker: crate::worker::BuiltInWorker,
    /// The branch names a forge discovery reads of each repository (`VECTISPIRE_FORGES_DISCOVERY_TRACKED_BRANCHES`),
    /// which the selection filters on and an import names.
    pub tracked_branches: vectispire_domain::forges::branches::TrackedBranches,
    /// The most a scanner's output is kept compressed (`VECTISPIRE_EVIDENCE_RAW_MAX_BYTES`): this control plane's
    /// bound on what any executor sends, whatever bound the executor applied.
    pub evidence_raw_cap: u64,
    /// The integration the last ticket sweep found suspended, so only state transitions are logged.
    pub tracker_suspension: std::sync::Mutex<String>,
    /// The supervised background jobs' states ([`crate::maintenance`]), read by the health probe.
    pub jobs: Arc<crate::maintenance::JobHealth>,
    /// Cancelled when the process stops: the supervised jobs end with it.
    pub shutdown: tokio_util::sync::CancellationToken,
    /// The detached changes ([`crate::pipeline`]) and the audit appends (`vectispire_storage::audit`) still running:
    /// closed and waited for, bounded, once the process stops serving ([`crate::pipeline::drain`]).
    pub tasks: tokio_util::task::TaskTracker,
}

/// What a document is signed and named with.
#[derive(Debug)]
pub struct Documents {
    /// The document signing key ([`crate::signing`]): what every export, sign-off and report is signed with.
    pub signing: crate::signing::SigningKeys,
    /// The name the exported documents state for this installation — `vectispire.branding.name`.
    pub brand: vectispire_domain::brand::Brand,
    /// The author a VEX document names when the caller names none: `VECTISPIRE_VEX_AUTHOR`, else the brand.
    pub vex_author: String,
    /// Where the image keeps the CycloneDX SBOMs of Vectispire's own components (`VECTISPIRE_SBOM_DIR`, set to
    /// `/app/sbom` by the image); `None` for a build that carries none.
    pub own_sbom: Option<std::path::PathBuf>,
}

/// This process as the other instances see it: the host it runs on (`HOSTNAME`, read once by
/// [`crate::config::Config`]) and a suffix of its own, so that two instances on one host never share a claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instance {
    host: Option<String>,
    suffix: String,
}

impl Default for Instance {
    fn default() -> Self {
        Self::on(None)
    }
}

impl Instance {
    /// The host name as configured; blank is none.
    #[must_use]
    pub fn on(host: Option<&str>) -> Self {
        Self {
            host: host
                .map(str::trim)
                .filter(|h| !h.is_empty())
                .map(str::to_owned),
            suffix: uuid::Uuid::new_v4().simple().to_string()[..8].to_owned(),
        }
    }

    /// The host as the syslog header states it: `None` is the NILVALUE.
    #[must_use]
    pub(crate) fn host(&self) -> Option<&str> {
        self.host.as_deref()
    }

    /// The host, `control-plane` when none is known, cut to `limit` characters — the first part of a claim.
    #[must_use]
    pub(crate) fn host_or_default(&self, limit: usize) -> String {
        self.host
            .as_deref()
            .unwrap_or("control-plane")
            .chars()
            .take(limit)
            .collect()
    }

    /// `host/kind-suffix`: what a claim of `kind` is taken under by this process.
    #[must_use]
    pub(crate) fn claimant(&self, kind: &str) -> String {
        format!("{}/{kind}-{}", self.host_or_default(80), self.suffix)
    }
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

macro_rules! sub_state {
    ($($field:ident: $ty:ty),* $(,)?) => {$(
        impl FromRef<AppState> for Arc<$ty> {
            fn from_ref(state: &AppState) -> Self {
                Arc::clone(&state.$field)
            }
        }
    )*};
}

sub_state!(access: Access, egress: Egress, work: Work, documents: Documents);

impl FromRef<AppState> for Database {
    fn from_ref(state: &AppState) -> Self {
        state.db.clone()
    }
}

impl FromRef<AppState> for crate::kms::Kms {
    fn from_ref(state: &AppState) -> Self {
        state.keys.clone()
    }
}

impl FromRef<AppState> for Clock {
    fn from_ref(state: &AppState) -> Self {
        state.clock.clone()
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

/// Every setting of a state, in any order, and the state made once from them. Each setter takes the builder
/// and gives it back: no setting can be made on a state already shared.
#[must_use]
#[derive(Debug)]
pub struct Builder {
    db: Database,
    clock: Clock,
    keys: Kms,
    scanning: Scanning,
    outbound: Outbound,
    http: Option<Arc<dyn JsonPost>>,
    calls: Option<crate::pinned::OutboundHttp>,
    scim: crate::scim_auth::ScimSettings,
    metrics_token: Option<crate::metrics::MetricsToken>,
    bearer_ceiling: vectispire_domain::bearer_ceiling::FailureCeiling,
    controls: Option<crate::controls::Controls>,
    signing: crate::signing::SigningSettings,
    sign_on: Option<crate::single_sign_on::SignOnSettings>,
    sign_in_bucket: crate::sign_in_bucket::SignInBucket,
    pipeline: Option<crate::pipeline::PipelineSettings>,
    threat_feeds: crate::threat_feeds::FeedSources,
    audit_anchoring: Option<crate::audit_anchoring::AnchorSettings>,
    rule_catalogue: crate::rule_catalogue::CatalogueSource,
    owasp_reports: crate::owasp::AfterScans,
    reports: crate::reports::Reports,
    worker: crate::worker::BuiltInWorker,
    mail: Option<crate::mail::Relay>,
    brand: vectispire_domain::brand::Brand,
    vex_author: Option<String>,
    own_sbom: Option<std::path::PathBuf>,
    tracked_branches: vectispire_domain::forges::branches::TrackedBranches,
    evidence_raw_cap: u64,
    antivirus: crate::antivirus::Antivirus,
    instance: Instance,
    breached_passwords: Option<Arc<crate::breached_passwords::BreachedPasswords>>,
}

impl AppState {
    /// A state with every default: no reserved endpoint, no host list ([`Outbound::unrestricted`]) — a test's.
    pub fn new(
        db: Database,
        clock: Clock,
        keys: impl Into<Kms>,
    ) -> Result<Self, vectispire_crypto::PasswordError> {
        Self::builder(db, clock, keys).build()
    }

    /// The builder of a state over these three, every other setting its default until set. A deployment's is
    /// set from its [`crate::config::Config`] by `main`.
    pub fn builder(db: Database, clock: Clock, keys: impl Into<Kms>) -> Builder {
        Builder {
            db,
            clock,
            keys: keys.into(),
            scanning: Scanning::default(),
            outbound: Outbound::unrestricted(),
            http: None,
            calls: None,
            scim: crate::scim_auth::ScimSettings::default(),
            metrics_token: None,
            bearer_ceiling: vectispire_domain::bearer_ceiling::FailureCeiling::default(),
            controls: None,
            signing: crate::signing::SigningSettings::default(),
            sign_on: None,
            sign_in_bucket: crate::sign_in_bucket::SignInBucket::default(),
            pipeline: None,
            threat_feeds: crate::threat_feeds::FeedSources::default(),
            audit_anchoring: None,
            rule_catalogue: crate::rule_catalogue::CatalogueSource::default(),
            owasp_reports: crate::owasp::AfterScans::default(),
            reports: crate::reports::Reports::default(),
            worker: crate::worker::BuiltInWorker::off(),
            mail: None,
            brand: vectispire_domain::brand::Brand::default(),
            vex_author: None,
            own_sbom: None,
            tracked_branches: vectispire_domain::forges::branches::TrackedBranches::default(),
            evidence_raw_cap: vectispire_domain::scan_evidence::DEFAULT_RAW_CAP_BYTES,
            antivirus: crate::antivirus::Antivirus::Off,
            instance: Instance::default(),
            breached_passwords: None,
        }
    }

    /// Whether this deployment has a mail relay — what decides whether mail is a channel at all.
    #[must_use]
    pub(crate) fn mail_relay(&self) -> vectispire_domain::notifications::MailRelay {
        if self.egress.mail.is_some() {
            vectispire_domain::notifications::MailRelay::Configured
        } else {
            vectispire_domain::notifications::MailRelay::Absent
        }
    }

    /// How many Argon2 verifications this process has run.
    #[must_use]
    pub fn derivations_run(&self) -> u64 {
        self.access
            .derivations_run
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Verifies on a blocking thread under the derivation bound ([`Access::verify_password`]).
    pub(crate) async fn verify_password(
        &self,
        password: Secret,
        hash: Option<String>,
    ) -> Result<bool, ApiError> {
        self.access.verify_password(password, hash).await
    }

    /// Hashes on a blocking thread under the derivation bound ([`Access::hash_password`]).
    pub(crate) async fn hash_password(&self, password: Secret) -> Result<String, ApiError> {
        self.access.hash_password(password).await
    }

    /// Records, never failing the caller.
    pub async fn audit(&self, record: Record) {
        self.audit.record(&self.db, record, self.clock.now()).await;
    }

    /// Chains the entries a governance write held in its transaction, now that it has committed — never
    /// failing the caller: one not chained here waits for the `audit-held` job (`vectispire_storage::audit::Held`).
    pub(crate) async fn chain(&self, held: &[vectispire_storage::audit::Held]) {
        self.audit
            .chain_all_held(&self.db, held, self.clock.now())
            .await;
    }
}

impl Builder {
    /// What the control plane decides about every scan.
    pub fn scanning(mut self, scanning: Scanning) -> Self {
        self.scanning = scanning;
        self
    }

    /// The outbound guard and the git hosts — a deployment's reserved endpoints. The senders not set otherwise
    /// are built over this guard.
    pub fn outbound(mut self, outbound: Outbound) -> Self {
        self.outbound = outbound;
        self
    }

    /// The JSON POST sender — a test's recording one, or a pinned sender with a shorter timeout. Unset: the
    /// pinned sender over the guard.
    pub fn http(mut self, http: Arc<dyn JsonPost>) -> Self {
        self.http = Some(http);
        self
    }

    /// The door to trackers and forges — the real-socket tests' own, trusting their authority. Unset: the
    /// pinned door over the guard.
    pub fn calls(mut self, calls: crate::pinned::OutboundHttp) -> Self {
        self.calls = Some(calls);
        self
    }

    /// SCIM's token and the bearer ceiling.
    pub fn access(
        mut self,
        scim: crate::scim_auth::ScimSettings,
        ceiling: vectispire_domain::bearer_ceiling::FailureCeiling,
    ) -> Self {
        self.scim = scim;
        self.bearer_ceiling = ceiling;
        self
    }

    /// What the deployment sets for the request chain and the audit trail ([`crate::controls`]): the trusted
    /// proxies, each integration key's budget, the tracker webhook's ceiling, the password throttle's ceilings,
    /// the audit mirror.
    pub fn controls(mut self, controls: crate::controls::Controls) -> Self {
        self.controls = Some(controls);
        self
    }

    /// The deployment's signing settings: its configured key, the ids it revoked or vouches for.
    pub fn signing(mut self, settings: crate::signing::SigningSettings) -> Self {
        self.signing = settings;
        self
    }

    /// Single sign-on's provider and switches.
    pub fn sign_on(mut self, settings: crate::single_sign_on::SignOnSettings) -> Self {
        self.sign_on = Some(settings);
        self
    }

    /// The sign-in doors' per-address bucket.
    pub fn sign_in_bucket(mut self, bucket: crate::sign_in_bucket::SignInBucket) -> Self {
        self.sign_in_bucket = bucket;
        self
    }

    /// The token the metrics endpoint is read with.
    pub fn metrics_token(mut self, token: Option<crate::metrics::MetricsToken>) -> Self {
        self.metrics_token = token;
        self
    }

    /// The request pipeline's bounds.
    pub fn pipeline(mut self, settings: crate::pipeline::PipelineSettings) -> Self {
        self.pipeline = Some(settings);
        self
    }

    /// The time-stamping authority the audit chain is anchored with — the deployment's, or a test's.
    pub fn audit_anchoring(
        mut self,
        settings: Option<crate::audit_anchoring::AnchorSettings>,
    ) -> Self {
        self.audit_anchoring = settings;
        self
    }

    /// Where the threat feeds are read from — the deployment's mirrors, or a test's server.
    pub fn threat_feeds(mut self, sources: crate::threat_feeds::FeedSources) -> Self {
        self.threat_feeds = sources;
        self
    }

    /// Where the rule catalogue's archive is read from — a test's server; a deployment keeps the upstream's.
    pub fn rule_catalogue(mut self, source: crate::rule_catalogue::CatalogueSource) -> Self {
        self.rule_catalogue = source;
        self
    }

    /// The OWASP report writer — a test's, with its wait for a busy model shortened.
    pub fn owasp_reports(mut self, writer: crate::owasp::AfterScans) -> Self {
        self.owasp_reports = writer;
        self
    }

    /// The report plugins' executor ([`crate::reports::DockerExecutor`] in a deployment, a test's own).
    pub fn reports(mut self, reports: crate::reports::Reports) -> Self {
        self.reports = reports;
        self
    }

    /// The built-in worker.
    pub fn worker(mut self, worker: crate::worker::BuiltInWorker) -> Self {
        self.worker = worker;
        self
    }

    /// The deployment's mail relay (`VECTISPIRE_MAIL_*`, read by [`crate::config::Config`]).
    pub fn mail(mut self, relay: Option<crate::mail::Relay>) -> Self {
        self.mail = relay;
        self
    }

    /// The installation's name on its documents (`VECTISPIRE_BRAND_NAME`…).
    pub fn brand(mut self, brand: vectispire_domain::brand::Brand) -> Self {
        self.brand = brand;
        self
    }

    /// The author a VEX document names when the caller names none (`VECTISPIRE_VEX_AUTHOR`); unset or blank,
    /// the brand.
    pub fn vex_author(mut self, author: Option<String>) -> Self {
        self.vex_author = author;
        self
    }

    /// The directory of Vectispire's own SBOMs (`VECTISPIRE_SBOM_DIR`).
    pub fn own_sbom(mut self, dir: Option<std::path::PathBuf>) -> Self {
        self.own_sbom = dir;
        self
    }

    /// The breached-password list [`crate::breached_passwords::BreachedPasswords::open`] checked.
    pub fn breached_passwords(
        mut self,
        list: Option<Arc<crate::breached_passwords::BreachedPasswords>>,
    ) -> Self {
        self.breached_passwords = list;
        self
    }

    /// The antivirus [`crate::antivirus::start`] checked.
    pub fn antivirus(mut self, antivirus: crate::antivirus::Antivirus) -> Self {
        self.antivirus = antivirus;
        self
    }

    /// The branch names a forge discovery reads (`VECTISPIRE_FORGES_DISCOVERY_TRACKED_BRANCHES`).
    pub fn tracked_branches(
        mut self,
        tracked: vectispire_domain::forges::branches::TrackedBranches,
    ) -> Self {
        self.tracked_branches = tracked;
        self
    }

    /// The most a scanner's output is kept compressed (`VECTISPIRE_EVIDENCE_RAW_MAX_BYTES`).
    pub const fn evidence_raw_cap(mut self, bytes: u64) -> Self {
        self.evidence_raw_cap = bytes;
        self
    }

    /// This process among the instances (`HOSTNAME`).
    pub fn instance(mut self, instance: Instance) -> Self {
        self.instance = instance;
        self
    }

    /// The state. Fails only when the stand-in password hash cannot be derived.
    pub fn build(self) -> Result<AppState, vectispire_crypto::PasswordError> {
        let started_at = self.clock.now();
        let controls = self.controls.unwrap_or_default();
        let mirror = controls.audit_mirror.map(Arc::new);
        // One tracker for what the shutdown waits for: the detached changes and the audit appends.
        let tasks = tokio_util::task::TaskTracker::new();
        let audit = AuditWriter::tracked(
            tasks.clone(),
            mirror
                .as_ref()
                .map(|file| Arc::clone(file) as Arc<dyn vectispire_storage::audit::Mirror>),
        );
        let guard = self.outbound.guard;
        let http = self
            .http
            .unwrap_or_else(|| Arc::new(OutboundPost::new(Arc::clone(&guard))));
        let calls = self
            .calls
            .unwrap_or_else(|| crate::pinned::OutboundHttp::new(Arc::clone(&guard)));
        let vex_author = self
            .vex_author
            .filter(|a| !a.is_empty())
            .unwrap_or_else(|| self.brand.as_str().to_owned());
        Ok(AppState(Arc::new(Inner {
            db: self.db,
            audit,
            audit_mirror: mirror,
            clock: self.clock,
            keys: self.keys,
            access: Arc::new(Access {
                sessions: SessionPolicy::default(),
                throttle: LoginThrottle::new(controls.sign_in),
                inbound: crate::inbound::Inbound::new(controls.webhook),
                key_budget: crate::auth::KeyBudget::new(controls.api_key_requests_per_minute),
                trusted_proxies: controls.trusted_proxies,
                scim: self.scim,
                metrics_token: self.metrics_token,
                sign_on: Arc::new(
                    self.sign_on
                        .map(crate::single_sign_on::SingleSignOn::new)
                        .unwrap_or_default(),
                ),
                sign_in_bucket: self.sign_in_bucket,
                bearer_failures: std::sync::Mutex::new(self.bearer_ceiling),
                verified_keys: crate::key_cache::VerifiedKeys::default(),
                pipeline: crate::pipeline::Pipeline::tracked(
                    self.pipeline.unwrap_or_default(),
                    tasks.clone(),
                ),
                breached_passwords: self.breached_passwords,
                derivations: Semaphore::new(CONCURRENT_DERIVATIONS),
                derivations_run: std::sync::atomic::AtomicU64::new(0),
                stand_in_hash: vectispire_crypto::hash_password(
                    "stand-in: no account has this password",
                )?,
            }),
            egress: Arc::new(Egress {
                guard,
                git_hosts: self.outbound.git_hosts,
                http,
                calls,
                end_of_life: Arc::new(
                    crate::prepare::end_of_life::EndOfLifeLookup::endoflife_date(),
                ),
                threat_feeds: self.threat_feeds,
                rule_catalogue: Arc::new(crate::rule_catalogue::RuleCatalogue::new(
                    self.rule_catalogue,
                )),
                mail: self.mail.map(Arc::new),
                antivirus: self.antivirus,
                audit_anchoring: self.audit_anchoring.map(Arc::new),
            }),
            work: Arc::new(Work {
                queue: vectispire_domain::queue::Policy::default(),
                scanning: self.scanning,
                instance: self.instance,
                owasp_reports: self.owasp_reports,
                reports: self.reports,
                worker: self.worker,
                tracked_branches: self.tracked_branches,
                evidence_raw_cap: self.evidence_raw_cap,
                tracker_suspension: std::sync::Mutex::new(String::new()),
                jobs: Arc::default(),
                shutdown: tokio_util::sync::CancellationToken::new(),
                tasks,
            }),
            documents: Arc::new(Documents {
                signing: crate::signing::SigningKeys::new(self.signing, started_at),
                brand: self.brand,
                vex_author,
                own_sbom: self.own_sbom,
            }),
        })))
    }
}

impl Access {
    /// Verifies on a blocking thread under the derivation bound. `None` as `hash` verifies the
    /// stand-in, and answers `false` whatever it says.
    pub(crate) async fn verify_password(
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

    /// A password a person chose, looked up in the breached list when there is one, then hashed — the
    /// one way a [`NewPassword`] becomes a hash, so no door sets one the list holds.
    ///
    /// # Errors
    /// 400 `password-breached`; 500 when the list cannot be read (fails closed) or the hash fails.
    pub(crate) async fn hash_new_password(
        &self,
        password: NewPassword,
    ) -> Result<String, ApiError> {
        self.screen(&password).await?;
        self.hash_password(password.into_secret()).await
    }

    /// The breached list's verdict on `password`, read on a blocking thread; `Ok` without a list.
    ///
    /// # Errors
    /// [`InvalidPassword::Breached`], or [`InvalidPassword::BreachListUnavailable`] when the file fails.
    pub(crate) async fn screen(&self, password: &NewPassword) -> Result<(), InvalidPassword> {
        let Some(list) = self.breached_passwords.clone() else {
            return Ok(());
        };
        let typed = Secret::new(password.expose());
        let listed = tokio::task::spawn_blocking(move || list.contains(typed.expose()))
            .await
            .map_err(|_| InvalidPassword::BreachListUnavailable)?
            .map_err(|error| {
                tracing::error!(%error, "the breached-password list could not be read: the password is not set");
                InvalidPassword::BreachListUnavailable
            })?;
        if listed {
            Err(InvalidPassword::Breached)
        } else {
            Ok(())
        }
    }

    /// Hashes on a blocking thread under the same bound. A password a person chose goes through
    /// [`Self::hash_new_password`]; a key or a random stand-in comes as its own secret.
    pub(crate) async fn hash_password(&self, password: Secret) -> Result<String, ApiError> {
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
}

#[cfg(test)]
mod tests {
    use super::Instance;

    #[test]
    fn an_instance_claims_under_its_host_or_the_control_plane() {
        let named = Instance::on(Some("  node-1 "));
        assert_eq!(named.host(), Some("node-1"));
        assert!(named.claimant("report").starts_with("node-1/report-"));
        let blank = Instance::on(Some("   "));
        assert_eq!(blank.host(), None);
        assert!(
            blank
                .claimant("discovery")
                .starts_with("control-plane/discovery-")
        );
        assert_eq!(
            Instance::on(Some(&"x".repeat(300)))
                .host_or_default(200)
                .len(),
            200
        );
        assert_ne!(
            Instance::on(None).claimant("a"),
            Instance::on(None).claimant("a")
        );
    }
}
