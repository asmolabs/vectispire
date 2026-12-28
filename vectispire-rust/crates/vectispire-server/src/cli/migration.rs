//! `vectispire migrate --from <java database> --to <new database>`: the switch from the Java control plane
//! to this one, offline and one way — going back is restoring the backup taken before it.
//!
//! **The order is the guarantee.** Everything that refuses runs before anything is written: the source must
//! be a Java database at a version this build carries ([`java_schema::installed`] — a failed, changed,
//! out-of-order or newer version is refused), the target must be empty, and the source's audit chain must
//! verify — it is what shows the dates were written in UTC (`source_chain`) — and its sealed values must
//! open under the configured keys (`source_sealed`), and no two gate policies of a scope may share a version
//! (`source_gate_policies`, which also names the active policies the conversion switches off). The target's history is opened
//! first with an import row marked **unfinished**, and that row is completed last, after every check —
//! so a conversion that stops half-way, for any reason, leaves a database every start refuses, never one
//! that looks converted.
//!
//! **The steps**, each said on the log as it runs:
//! 1. the target's schema at the source's version: Rust's baseline when the source is at
//!    [`migrate::BASELINE_JAVA_VERSION`], else Java's files up to the source's version;
//! 2. the catalogues compared — same tables, same columns — and the tables ordered by foreign key;
//! 3. the rows copied, table by table, each converted ([`java_import::convert`]) and digested;
//! 4. the copy verified: the target read back to the digest written, and the source read a second time
//!    to that same digest — unchanged while it was copied;
//! 5. from an older source, Java's remaining files played on the copied rows, as the Java control plane
//!    would have played them; the baseline then recorded as reached;
//! 6. the counters moved past the copied ids, Rust's migrations applied, what Flyway's history said
//!    carried (since when reopenings are recorded), and what a Rust migration could only guess of a Java
//!    row set right (each checklist contact on the template of its project's latest revision);
//! 7. the audit chain verified on the target, to the same verdict as on the source; the sealed values
//!    counted against the configured keys, to the same census as the source's; the history checked as a
//!    start checks it;
//! 8. the import marked finished, and the target opened as a start opens it.

use crate::clock::Clock;
use crate::config::ConfigError;
use crate::database_url::{Credentials, DatabaseUrl, TlsSettings};
use crate::kms::Kms;
use crate::state::AppState;
use std::time::Instant as Elapsed;
use vectispire_domain::audit::{Verification, compute_entry_hash, verify_chain};
use vectispire_domain::encryption_census::StoreCensus;
use vectispire_kernel::instant::Duration;
use vectispire_storage::audit::{self, StoredEntry};
use vectispire_storage::java_import::{self, Catalogue, Pair};
use vectispire_storage::{Database, StorageError, java_schema, migrate};

/// Why the conversion stopped.
#[derive(Debug, thiserror::Error)]
pub enum MigrationError {
    /// The command line cannot be read: nothing was done.
    #[error("{0}")]
    Usage(String),
    /// A connection setting is wrong: nothing was done.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// The source or the target is not one this build converts: nothing was written.
    #[error("refused: {0}")]
    Refused(String),
    /// The conversion failed after it began writing; the target is marked unfinished.
    #[error("failed — the target is left marked unfinished, drop it and run again: {0}")]
    Failed(String),
}

impl MigrationError {
    /// The process's exit status: 2 when nothing was written, 1 when the target was.
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::Usage(_) | Self::Config(_) | Self::Refused(_) => 2,
            Self::Failed(_) => 1,
        }
    }
}

/// One database of the conversion: the URL it is reached at, and the same without its credentials — the
/// only form ever written to the log.
#[derive(Clone)]
pub struct Endpoint {
    url: String,
    shown: String,
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.shown)
    }
}

impl std::fmt::Display for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.shown)
    }
}

impl Endpoint {
    /// `mysql://host:port/db`, `postgres://…` or Java's `jdbc:mysql://host/db`, with its user and password from
    /// `VECTISPIRE_MIGRATE_<FROM|TO>_USER` and `…_PASSWORD` (or `…_PASSWORD_FILE`) — **never from the command
    /// line**, where any process list shows them: a URL carrying a user or a password is refused. Its TLS
    /// options are translated as a start translates `VECTISPIRE_DB_URL`'s ([`crate::database_url`]), and a
    /// database on another host requires TLS unless the URL says otherwise.
    pub fn parse(
        url: &str,
        side: Side,
        secret: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Self, MigrationError> {
        let (user_name, password_name) = side.credentials();
        if carries_credentials(url) {
            return Err(MigrationError::Usage(format!(
                "{} carries a user or a password, and a command line is visible to every process list: give them \
                 in {user_name} and {password_name} (or {password_name}_FILE)\n{USAGE}",
                side.option()
            )));
        }
        let user = secret(user_name);
        let password = secret(password_name);
        let url = DatabaseUrl {
            setting: side.option(),
            url,
            credentials: Some(Credentials {
                user: user.as_deref(),
                password: password.as_deref(),
            }),
            tls: TlsSettings::default(),
        }
        .to_sqlx()?;
        let shown = without_credentials(&url);
        Ok(Self { url, shown })
    }

    #[must_use]
    pub(crate) fn url(&self) -> &str {
        &self.url
    }
}

/// Which end of the conversion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    From,
    To,
}

impl Side {
    /// The option the URL was given under.
    const fn option(self) -> &'static str {
        match self {
            Self::From => "--from",
            Self::To => "--to",
        }
    }

    const fn credentials(self) -> (&'static str, &'static str) {
        match self {
            Self::From => (
                "VECTISPIRE_MIGRATE_FROM_USER",
                "VECTISPIRE_MIGRATE_FROM_PASSWORD",
            ),
            Self::To => (
                "VECTISPIRE_MIGRATE_TO_USER",
                "VECTISPIRE_MIGRATE_TO_PASSWORD",
            ),
        }
    }
}

/// Whether the URL names a user or a password before its host.
fn carries_credentials(url: &str) -> bool {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    authority.contains('@')
}

/// `scheme://user:password@host/db?options` → `scheme://host/db`.
fn without_credentials(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return "<unreadable URL>".to_owned();
    };
    let rest = rest.rsplit_once('@').map_or(rest, |(_, address)| address);
    let rest = rest.split_once('?').map_or(rest, |(address, _)| address);
    format!("{scheme}://{rest}")
}

/// The command line after `migrate`.
#[derive(Debug, Clone)]
pub struct Arguments {
    pub from: String,
    pub to: String,
    pub options: Options,
}

/// What the person running the conversion accepted, in so many words, on the command line.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Options {
    /// `--accept-broken-audit-chain`: the source's audit chain does not verify, the person has seen why and
    /// carries the log as it is. Never an answer to dates written in local time, which stay refused.
    pub accept_broken_audit_chain: bool,
    /// `--accept-unreadable-sealed-values`: the source holds sealed values no configured key opens — a key
    /// lost long ago, or no key given — and the person carries them unproven.
    pub accept_unreadable_sealed_values: bool,
}

pub(crate) const USAGE: &str = "usage: vectispire migrate --from <Java database URL> --to <new, empty database URL>\n\
     \x20                         [--accept-broken-audit-chain] [--accept-unreadable-sealed-values]\n\
     \n\
     A URL is mysql://host:port/database, postgres://host:port/database, or Java's\n\
     jdbc:mysql://host:port/database — without a user or a password, which a command line shows to every\n\
     process list: they are read from VECTISPIRE_MIGRATE_FROM_USER and VECTISPIRE_MIGRATE_FROM_PASSWORD (or\n\
     VECTISPIRE_MIGRATE_FROM_PASSWORD_FILE), and VECTISPIRE_MIGRATE_TO_* for the target. TLS is the URL's own\n\
     option (sslMode=VERIFY_IDENTITY, sslmode=verify-full, ssl-ca=/path/ca.pem…), required by default for a\n\
     database that is not on this machine or a one-label container name.\n\
     ENCRYPTION_KEY (and VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS) as the Java control plane had them: the\n\
     sealed values are counted under them on both sides.\n\
     \n\
     A source whose audit chain does not verify is refused before anything is written, the first broken\n\
     entry named: --accept-broken-audit-chain carries it as it is, once you know why it is broken. Dates\n\
     the Java control plane wrote in local time (its container had TZ set) are refused either way.\n\
     A source holding sealed values that no configured key opens is refused too — the key is missing or is\n\
     not the Java control plane's: --accept-unreadable-sealed-values carries them, unproven.";

impl Arguments {
    /// `--from X --to Y`, in either order, `--from=X` as well, and the two `--accept-…` options; anything
    /// else is refused.
    pub fn parse(arguments: impl IntoIterator<Item = String>) -> Result<Self, MigrationError> {
        let mut from = None;
        let mut to = None;
        let mut options = Options::default();
        let mut arguments = arguments.into_iter();
        while let Some(argument) = arguments.next() {
            let (name, inline) = match argument.split_once('=') {
                Some((name, value)) => (name.to_owned(), Some(value.to_owned())),
                None => (argument, None),
            };
            let slot = match name.as_str() {
                "--from" => &mut from,
                "--to" => &mut to,
                "--accept-broken-audit-chain" if inline.is_none() => {
                    options.accept_broken_audit_chain = true;
                    continue;
                }
                "--accept-unreadable-sealed-values" if inline.is_none() => {
                    options.accept_unreadable_sealed_values = true;
                    continue;
                }
                "--help" | "-h" => return Err(MigrationError::Usage(USAGE.to_owned())),
                other => {
                    return Err(MigrationError::Usage(format!(
                        "unknown argument {other:?}\n{USAGE}"
                    )));
                }
            };
            let value = inline
                .or_else(|| arguments.next())
                .ok_or_else(|| MigrationError::Usage(format!("{name} needs a value\n{USAGE}")))?;
            if slot.replace(value).is_some() {
                return Err(MigrationError::Usage(format!(
                    "{name} is given twice\n{USAGE}"
                )));
            }
        }
        match (from, to) {
            (Some(from), Some(to)) => Ok(Self { from, to, options }),
            _ => Err(MigrationError::Usage(USAGE.to_owned())),
        }
    }
}

/// What a finished conversion did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    pub java_version: u32,
    pub tables: usize,
    pub rows: u64,
    pub rust_migrations: Vec<u32>,
}

/// The log the conversion writes, a line at a time.
pub(crate) type Log<'a> = &'a mut (dyn FnMut(&str) + Send);

fn refused(error: StorageError) -> MigrationError {
    MigrationError::Refused(error.to_string())
}

fn failed(error: impl std::fmt::Display) -> MigrationError {
    MigrationError::Failed(error.to_string())
}

/// Converts the Java database `from` into the empty database `to`.
pub async fn run(
    from: &Endpoint,
    to: &Endpoint,
    keys: Kms,
    options: Options,
    log: Log<'_>,
) -> Result<Summary, MigrationError> {
    let started = Elapsed::now();
    log(&format!("source {from}, target {to}"));
    let source = Database::connect(from.url(), 2)
        .await
        .map_err(|e| MigrationError::Refused(format!("the source cannot be reached: {e}")))?;
    let target = Database::connect(to.url(), 4)
        .await
        .map_err(|e| MigrationError::Refused(format!("the target cannot be reached: {e}")))?;

    // ---- refusals: nothing is written before these pass.
    let installed = java_schema::installed(&source).await.map_err(refused)?;
    log(&format!(
        "source: a Java database on {}, at V{} (this build converts up to V{})",
        source.engine().vendor(),
        installed.version,
        migrate::BASELINE_JAVA_VERSION
    ));
    let tables = migrate::count_tables(&target).await.map_err(refused)?;
    if tables > 0 {
        return Err(MigrationError::Refused(format!(
            "the target holds {tables} tables: give an empty database, never the Java one nor a half-converted one"
        )));
    }

    source_chain(&source, options, log).await?;
    let sealed = source_sealed(&source, &installed, &keys, options, log).await?;
    source_gate_policies(&source, &installed, log).await?;

    // ---- from here the target is written, and marked unfinished until the end.
    migrate::begin_import(
        &target,
        &format!("{} V{}", source.engine().vendor(), installed.version),
    )
    .await
    .map_err(refused)?;
    log("target: history opened, the import marked unfinished");
    let summary = convert(&source, &target, &installed, keys, sealed, log)
        .await
        .map_err(|error| match error {
            MigrationError::Refused(reason) => MigrationError::Failed(reason),
            other => other,
        })?;
    migrate::finish_import(&target).await.map_err(failed)?;
    // The start's own check, on the finished database: it must apply nothing.
    let report = migrate::migrate(&target).await.map_err(failed)?;
    if !report.applied.is_empty() {
        return Err(failed(format!(
            "a start would still apply {:?}",
            report.applied
        )));
    }
    log(&format!(
        "done in {}s: {} tables, {} rows, Java V{} → Rust schema {:?}. Start Vectispire 2 on the target.",
        started.elapsed().as_secs(),
        summary.tables,
        summary.rows,
        summary.java_version,
        summary.rust_migrations
    ));
    Ok(summary)
}

async fn convert(
    source: &Database,
    target: &Database,
    installed: &java_schema::Installed,
    keys: Kms,
    source_sealed: Option<Vec<StoreCensus>>,
    log: Log<'_>,
) -> Result<Summary, MigrationError> {
    let newest = migrate::BASELINE_JAVA_VERSION;
    // 1. The target's schema at the source's version.
    if installed.version == newest {
        migrate::apply_baseline(target).await.map_err(failed)?;
        log(&format!("target: Rust's baseline (Java V{newest}) created"));
    } else {
        java_schema::replay(target, 1..=installed.version)
            .await
            .map_err(failed)?;
        log(&format!(
            "target: Java's schema at V{} rebuilt from Java's migrations",
            installed.version
        ));
    }

    // 2. Catalogues and plan.
    let source_catalogue = java_import::catalogue(source).await.map_err(failed)?;
    let target_catalogue = java_import::catalogue(target).await.map_err(failed)?;
    java_import::compare(&source_catalogue, &target_catalogue).map_err(failed)?;
    let plan = java_import::plan(&target_catalogue);
    log(&format!(
        "plan: {} tables in foreign-key order, {} foreign keys deferred",
        plan.order.len(),
        plan.deferred.len()
    ));

    case_changes(source, target, &source_catalogue, log).await?;

    // 3. The copy.
    let deferred = java_import::drop_foreign_keys(target, &plan.deferred)
        .await
        .map_err(failed)?;
    java_import::clear(target, &plan).await.map_err(failed)?;
    let mut rows = 0;
    let mut copied = Vec::with_capacity(plan.order.len());
    for table in &plan.order {
        let source_table = source_table(&source_catalogue, &table.name)?;
        let pair = Pair {
            source: source_table,
            target: table,
        };
        let began = Elapsed::now();
        let mut last_said = Elapsed::now();
        let name = table.name.clone();
        let mut progress = |so_far: u64| {
            if last_said.elapsed().as_secs() >= 10 {
                log(&format!("  {name}: {so_far} rows so far"));
                last_said = Elapsed::now();
            }
        };
        let done = java_import::copy_table(source, target, pair, &mut progress)
            .await
            .map_err(failed)?;
        log(&format!(
            "  {}: {} rows in {} ms",
            table.name,
            done.rows,
            began.elapsed().as_millis()
        ));
        rows += done.rows;
        copied.push((pair, done));
    }
    java_import::restore_foreign_keys(target, &deferred)
        .await
        .map_err(failed)?;

    // 4. The copy verified: the target read back to the digest written, and the source read a second
    //    time to that same digest — a count alone does not see a row changed after its page was read.
    for (pair, done) in &copied {
        let read_back = java_import::digest(target, pair.target)
            .await
            .map_err(failed)?;
        if read_back != *done {
            return Err(failed(format!(
                "{}: the target holds {} rows that do not read back as the {} written",
                pair.target.name, read_back.rows, done.rows
            )));
        }
    }
    for (pair, done) in &copied {
        let again = java_import::source_digest(source, *pair)
            .await
            .map_err(failed)?;
        if again.rows != done.rows {
            return Err(failed(format!(
                "{}: the source now holds {} rows, {} were copied — is the Java control plane stopped?",
                pair.source.name, again.rows, done.rows
            )));
        }
        if again != *done {
            return Err(failed(format!(
                "{}: the source's rows changed while they were being copied — is the Java control plane stopped, every replica of it?",
                pair.source.name
            )));
        }
    }
    log(&format!(
        "verified: {} tables, {rows} rows, every table read back to its digest and the source read again to the same — nothing changed meanwhile",
        copied.len()
    ));
    java_import::reset_identities(target, &target_catalogue)
        .await
        .map_err(failed)?;

    // 5. An older source: Java's remaining migrations, on the copied rows.
    if installed.version < newest {
        let played = java_schema::replay(target, installed.version + 1..=newest)
            .await
            .map_err(failed)?;
        migrate::record_baseline_reached(
            target,
            &format!(
                "Java V{} copied, then Java's V{newest} migrations played",
                installed.version
            ),
        )
        .await
        .map_err(failed)?;
        log(&format!(
            "target: Java's migrations {played:?} played on the copied rows; the baseline reached"
        ));
    }

    // 6. Rust's migrations, and what Flyway's history said.
    let rust_migrations = migrate::apply_after_baseline(target)
        .await
        .map_err(failed)?;
    log(&format!(
        "target: Rust migrations {rust_migrations:?} applied"
    ));
    if let Some(since) = installed.reopenings_recorded_since {
        java_import::carry_milestone(target, "reopenings_recorded", since)
            .await
            .map_err(failed)?;
        log(&format!(
            "carried: reopenings recorded since {} (Java's V68)",
            since.java_string()
        ));
    }

    let unattached = java_import::carry_checklist_contacts(target)
        .await
        .map_err(failed)?;
    if unattached.is_empty() {
        log("carried: each checklist contact onto the template of its project's latest revision");
    } else {
        log(&format!(
            "checklist contacts kept but shown nowhere — their project has no checklist, link them again once it opens one: {}",
            unattached
                .iter()
                .map(|c| format!("{} (project #{})", c.profile, c.project_id))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    // 7. The audit chain, the sealed values, the history.
    let chain = verification(target).await.map_err(failed)?;
    match java_verification(source).await {
        Ok(theirs) if theirs != chain => {
            return Err(failed(format!(
                "the audit chain verifies differently on the target ({chain:?}) than on the source ({theirs:?})"
            )));
        }
        Ok(_) => {}
        // An older source's audit table is not one this build reads: the target's chain must hold.
        Err(_) if chain.broken.is_none() => {}
        Err(unread) => {
            return Err(failed(format!(
                "the audit chain does not verify on the target ({:?}), and the source's could not be read to compare: {unread}",
                chain.broken
            )));
        }
    }
    match &chain.broken {
        None => log(&format!(
            "audit chain: verified ({} entries from before the chain)",
            chain.unverifiable
        )),
        // Only ever reached with `--accept-broken-audit-chain`: `source_chain` refused it otherwise.
        Some(broken) => log(&format!(
            "audit chain: broken on the source already, and carried as it was — {broken}"
        )),
    }
    let ours = census(target, &keys).await.map_err(failed)?;
    match &source_sealed {
        Some(theirs) if *theirs != ours => {
            return Err(failed(format!(
                "the sealed values do not open on the target as they open on the source: {}",
                census_difference(theirs, &ours)
            )));
        }
        Some(_) => {}
        // Said by `source_sealed` when it happened; said again where the proof is missing.
        None => log(
            "sealed values: NOT compared with the source's, which could not be counted — check GET /actuator/encryption after the first start",
        ),
    }
    let unreadable: u64 = ours.iter().map(|s| s.unreadable).sum();
    let sealed: u64 = ours.iter().map(|s| s.current + s.previous_key).sum();
    log(&format!(
        "sealed values: {sealed} open under the configured keys, {unreadable} do not{}",
        if !keys.can_seal() {
            " — ENCRYPTION_KEY is not set: set the Java control plane's"
        } else {
            ""
        }
    ));
    // Java sealed an HTTPS token for its row alone, and the census counts such a token with what no key opens
    // (decision 0022, amended): told apart here, or a token the conversion damaged would read as one that only
    // waits to be bound — and said, since binding them is the operator's next step.
    let waiting = crate::encryption_census::unbound_git_tokens(target, &keys)
        .await
        .map_err(failed)?;
    // Counted on the source whenever its census was: read through Rust's own enumeration, this count
    // failed on every Java database — no table of V13's — and the comparison below never ran.
    if source_sealed.is_some() {
        let theirs = crate::encryption_census::java_unbound_git_tokens(source, &keys)
            .await
            .map_err(failed)?;
        if theirs != waiting {
            return Err(failed(
                "the HTTPS tokens do not open on the target as they open on the source",
            ));
        }
    }
    if waiting > 0 {
        log(&format!(
            "HTTPS tokens: {waiting} of the values counted as not opening are tokens sealed for their row alone, as Java seals them — check each token's host, then run `{}` once",
            crate::encryption_census::BIND_GIT_TOKEN_HOSTS
        ));
    }
    git_transport_refused(target, log).await?;
    migrate::check_current(target).await.map_err(failed)?;
    Ok(Summary {
        java_version: installed.version,
        tables: copied.len(),
        rows,
        rust_migrations,
    })
}

/// Java cloned `git://` from anywhere; 2.0.0 refuses it past loopback (`UrlRefusal::CleartextGit`).
/// The rows are copied unchanged — data is never rewritten behind the operator — and named here, since
/// each will fail its every scan until its URL is changed to the forge's https:// or ssh:// address.
async fn git_transport_refused(target: &Database, log: Log<'_>) -> Result<(), MigrationError> {
    let refused: Vec<_> = vectispire_storage::targets::cloned_over_git(target)
        .await
        .map_err(failed)?
        .into_iter()
        .filter(|(_, _, url)| {
            vectispire_domain::repository_url::validate(url)
                == Err(vectispire_domain::repository_url::UrlRefusal::CleartextGit)
        })
        .collect();
    if refused.is_empty() {
        return Ok(());
    }
    log(&format!(
        "repositories cloned over git://, which Vectispire 2 refuses past this machine — change each URL to the forge's https:// or ssh:// address, or its scans fail: {}",
        refused
            .iter()
            .map(|(id, name, _)| format!("{name} (#{id})"))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    Ok(())
}

fn source_table<'a>(
    catalogue: &'a Catalogue,
    name: &str,
) -> Result<&'a java_import::Table, MigrationError> {
    catalogue
        .tables
        .iter()
        .find(|t| t.name == name)
        .ok_or_else(|| failed(format!("{name} is missing from the source")))
}

/// Refuses, before anything is written, a source whose audit chain does not verify.
///
/// The chain is the only witness the conversion has of **what zone Java wrote its dates in**: `datetime(6)`
/// holds none, Rust reads every one as UTC, and an entry's hash covers its true instant. A Java control
/// plane whose container had `TZ` set wrote local time; read as UTC every date of the installation moves
/// by an hour or two — deadlines, first sightings, acceptances — and on PostgreSQL the shift is engraved
/// in a `timestamptz`. Before this check the one symptom was a log line saying the chain was "broken on
/// the source already", the conversion succeeding since both sides read alike.
///
/// So a broken chain stops the conversion. When its entries verify once moved by a whole offset, the
/// refusal names the offset and no option lifts it: this build has no conversion for such dates. Any
/// other break — a row rewritten or deleted years ago — is the installation's history, carried as it is
/// once the person says so (`--accept-broken-audit-chain`).
async fn source_chain(
    source: &Database,
    options: Options,
    log: Log<'_>,
) -> Result<(), MigrationError> {
    // An older source's audit table is not one this build reads: step 7 then requires the target's to hold.
    let Ok(entries) = audit::java_chain_order(source).await else {
        log(
            "source: the audit chain could not be read at this Java version, so the zone its dates were written in is not checked",
        );
        return Ok(());
    };
    if !entries.iter().any(|e| e.verifiable().hash().is_some()) {
        log(
            "source: no chained audit entry, so the zone its dates were written in could not be checked — the conversion reads them as UTC",
        );
        return Ok(());
    }
    let verdict = chain_verdict(&entries);
    let Some(broken) = verdict.broken else {
        log("source: the audit chain verifies, its dates read as UTC");
        return Ok(());
    };
    let offsets = written_offsets(&entries);
    if !offsets.is_empty() {
        return Err(MigrationError::Refused(format!(
            "the source's dates were not written in UTC: its audit entries verify once read as {} — the Java \
             control plane ran with a local time zone (TZ, or -Duser.timezone). Converted as they are, every \
             date of the installation would move by that much; this build does not convert such a database",
            offsets
                .iter()
                .map(|minutes| utc_offset(*minutes))
                .collect::<Vec<_>>()
                .join(" and ")
        )));
    }
    if options.accept_broken_audit_chain {
        log(&format!(
            "source: the audit chain is broken, and accepted as it is (--accept-broken-audit-chain) — {broken}"
        ));
        return Ok(());
    }
    Err(MigrationError::Refused(format!(
        "the source's audit chain does not verify — {broken} Find out why before the switch: afterwards a \
         break made by the conversion could not be told from this one. To carry the log as it is, run again \
         with --accept-broken-audit-chain"
    )))
}

/// How many entries whose hash fails are tried against other offsets: enough to meet both of a zone's
/// offsets across a change of hour, bounded so that a million-row log rewritten by hand costs nothing.
const OFFSET_SAMPLE: usize = 512;

/// The offsets from UTC, in minutes, under which entries whose hash fails as read verify after all —
/// empty when none does. A zone with summer time gives two.
///
/// A stored `datetime` is the true instant plus the writer's offset, so the true one is the stored one
/// less the offset. Every quarter of an hour from UTC−12:00 to UTC+14:00 is tried, which covers every
/// zone in use; a SHA-256 that matches is no coincidence.
fn written_offsets(entries: &[StoredEntry]) -> Vec<i64> {
    let mut found = std::collections::BTreeSet::new();
    let failing = entries
        .iter()
        .map(StoredEntry::verifiable)
        .filter(|e| {
            e.hash()
                .is_some_and(|hash| hash != compute_entry_hash(&e.entry))
        })
        .take(OFFSET_SAMPLE);
    for entry in failing {
        let Some(stored) = entry.entry.timestamp else {
            continue;
        };
        let verifies_at = (-12 * 4..=14 * 4_i64)
            .map(|quarter| quarter * 15)
            .filter(|minutes| *minutes != 0)
            .find(|minutes| {
                let mut moved = entry.entry.clone();
                moved.timestamp = Some(stored - Duration::minutes(*minutes));
                entry.hash() == Some(compute_entry_hash(&moved).as_str())
            });
        if let Some(minutes) = verifies_at {
            found.insert(minutes);
        }
    }
    found.into_iter().collect()
}

/// `UTC+02:00`, `UTC-03:30`.
fn utc_offset(minutes: i64) -> String {
    let sign = if minutes < 0 { '-' } else { '+' };
    let minutes = minutes.abs();
    format!("UTC{sign}{:02}:{:02}", minutes / 60, minutes % 60)
}

/// The audit chain's verdict, as `GET /api/v1/audit/verify` gives it.
async fn verification(db: &Database) -> Result<Verification, StorageError> {
    Ok(chain_verdict(&audit::all_in_chain_order(db).await?))
}

/// The Java source's verdict: its log has no erasure column, and nothing was ever erased from it.
async fn java_verification(db: &Database) -> Result<Verification, StorageError> {
    Ok(chain_verdict(&audit::java_chain_order(db).await?))
}

fn chain_verdict(entries: &[StoredEntry]) -> Verification {
    let verifiable: Vec<_> = entries.iter().map(StoredEntry::verifiable).collect();
    verify_chain(&verifiable)
}

/// MySQL → PostgreSQL: says what an exact comparison changes on rows the copy leaves as they are
/// ([`java_import::review_case`]) — who signs in only under a name as written, and which recorded names
/// stop joining their account. Java 1.0 promised MySQL alone, so an installation choosing PostgreSQL at the
/// switch changes how its unchanged data is compared; the choice is its own, and it is told what it costs.
async fn case_changes(
    source: &Database,
    target: &Database,
    catalogue: &Catalogue,
    log: Log<'_>,
) -> Result<(), MigrationError> {
    use vectispire_storage::Engine;
    if (source.engine(), target.engine()) != (Engine::MySql, Engine::Postgres) {
        return Ok(());
    }
    let review = java_import::review_case(source, catalogue)
        .await
        .map_err(failed)?;
    log(&format!(
        "engines: MySQL compared names without regard to case, PostgreSQL compares them exactly — on the target an account signs in only under its name as written. Accounts whose name holds a capital letter: {}",
        if review.capitalised_accounts.is_empty() {
            "none".to_owned()
        } else {
            review.capitalised_accounts.join(", ")
        }
    ));
    if !review.recorded.is_empty() {
        log(&format!(
            "engines: names recorded beside a decision (columns named …_by, author, actor, owner, user_id) that matched their account on MySQL and will not on PostgreSQL — copied as they are: {}",
            review
                .recorded
                .iter()
                .map(|r| format!("{} {:?} (account {})", r.place, r.recorded, r.username))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    Ok(())
}

/// Names the gate policies Rust's V14 will switch off, and refuses those it would stop on — both read on
/// the source, before anything is written ([`java_import::review_gate_policies`]).
async fn source_gate_policies(
    source: &Database,
    installed: &java_schema::Installed,
    log: Log<'_>,
) -> Result<(), MigrationError> {
    let scope = |p: &java_import::GatePolicyRow| {
        format!(
            "#{} ({} {}, version {})",
            p.id, p.target_kind, p.target_id, p.version
        )
    };
    let review = match java_import::review_gate_policies(source).await {
        Ok(review) => review,
        // An older source's table may not be one this build reads: V14 then decides alone, and says nothing.
        Err(unread) if installed.version < migrate::BASELINE_JAVA_VERSION => {
            log(&format!(
                "source: its gate policies could not be read at Java V{} ({unread}) — a scope with several active ones keeps the latest, unnamed here",
                installed.version
            ));
            return Ok(());
        }
        Err(unread) => return Err(refused(unread)),
    };
    if !review.same_version.is_empty() {
        return Err(MigrationError::Refused(format!(
            "gate policies share a version number within their scope, which Vectispire 2 does not allow: {}. \
             A pipeline's verdict names its policy by that number: on the Java database, give each a number \
             of its own (the superseded one a free number, never the active one's), then run again",
            review
                .same_version
                .iter()
                .map(scope)
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }
    if !review.superseded.is_empty() {
        log(&format!(
            "gate policies: active alongside a later one of their scope, and switched off by the conversion — Java applied the later one, as Vectispire 2 will: {}",
            review
                .superseded
                .iter()
                .map(scope)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    Ok(())
}

/// Counts the source's sealed values before anything is written — what the target must count again
/// (step 7) — and refuses a source holding values no configured key opens.
///
/// **This comparison is the proof that every Git token, deploy key and second factor opens after the
/// switch**, and it has passed empty twice: read with the census of a Rust database the source has no V13
/// table, the read failed and `if let Ok(theirs)` skipped the comparison without a line; and with no
/// `ENCRYPTION_KEY`, or the wrong one, both sides count everything unreadable — equal, so accepted. A
/// source at the newest Java version is now counted or the conversion stops; an older one, whose tables
/// this build may not read, says on the log that nothing was compared; and unreadable values are refused
/// until the person accepts them in words.
async fn source_sealed(
    source: &Database,
    installed: &java_schema::Installed,
    keys: &Kms,
    options: Options,
    log: Log<'_>,
) -> Result<Option<Vec<StoreCensus>>, MigrationError> {
    let census = match crate::encryption_census::java_census(source, keys).await {
        Ok(census) => census,
        Err(unread) if installed.version < migrate::BASELINE_JAVA_VERSION => {
            log(&format!(
                "source: its sealed values could not be counted at Java V{} ({unread}) — they will NOT be compared with the target's",
                installed.version
            ));
            return Ok(None);
        }
        Err(unread) => {
            return Err(MigrationError::Refused(format!(
                "the source's sealed values could not be counted: {unread}"
            )));
        }
    };
    // An HTTPS token Java sealed for its row alone is counted with what no key opens, and every Java
    // database that has one holds it so: it opens, for the place it had, and waits to be bound to its
    // host after the conversion. Only what no key opens for either place is a reason to refuse.
    let waiting = crate::encryption_census::java_unbound_git_tokens(source, keys)
        .await
        .map_err(|unread| {
            MigrationError::Refused(format!(
                "the source's HTTPS tokens could not be counted: {unread}"
            ))
        })?;
    let git_tokens = vectispire_domain::encryption_census::Store::GitTokens.wire_name();
    let unreadable: Vec<String> = census
        .iter()
        .map(|store| {
            let lost = if store.store == git_tokens {
                store.unreadable.saturating_sub(waiting)
            } else {
                store.unreadable
            };
            (store, lost)
        })
        .filter(|(_, lost)| *lost > 0)
        .map(|(store, lost)| format!("{} ({lost})", store.store))
        .collect();
    if unreadable.is_empty() {
        return Ok(Some(census));
    }
    let why = if keys.can_seal() {
        "the configured ENCRYPTION_KEY is not the one they were sealed under"
    } else {
        "ENCRYPTION_KEY is not set"
    };
    if options.accept_unreadable_sealed_values {
        log(&format!(
            "source: sealed values no configured key opens, accepted as they are (--accept-unreadable-sealed-values) — {}",
            unreadable.join(", ")
        ));
        return Ok(Some(census));
    }
    Err(MigrationError::Refused(format!(
        "the source holds sealed values no configured key opens — {}: {why}. Give the Java control plane's \
         ENCRYPTION_KEY (and VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS), so the conversion can prove they open on \
         the target; if that key is lost, run again with --accept-unreadable-sealed-values",
        unreadable.join(", ")
    )))
}

/// The stores whose counts differ, by name and count — never a value.
fn census_difference(theirs: &[StoreCensus], ours: &[StoreCensus]) -> String {
    theirs
        .iter()
        .zip(ours)
        .filter(|(their, our)| their != our)
        .map(|(their, our)| {
            format!(
                "{}: source {} current / {} previous key / {} unreadable / {} clear, target {} / {} / {} / {}",
                their.store,
                their.current,
                their.previous_key,
                their.unreadable,
                their.clear,
                our.current,
                our.previous_key,
                our.unreadable,
                our.clear
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// The sealed stores counted against `keys`, as `GET /actuator/encryption` counts them.
async fn census(db: &Database, keys: &Kms) -> Result<Vec<StoreCensus>, MigrationError> {
    let state = AppState::new(db.clone(), Clock::System, keys.clone()).map_err(failed)?;
    crate::encryption_census::take(&state).await.map_err(failed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vectispire_kernel::instant::Instant;

    fn arguments(line: &[&str]) -> Result<Arguments, MigrationError> {
        Arguments::parse(line.iter().map(|s| (*s).to_owned()))
    }

    fn entry(id: &str, at: Instant, previous: Option<&str>) -> StoredEntry {
        let mut entry = StoredEntry {
            id: id.to_owned(),
            timestamp: at,
            operation_type: "LOGIN".to_owned(),
            resource_id: "admin".to_owned(),
            description: "signed in".to_owned(),
            user_id: Some("admin".to_owned()),
            ip_address: None,
            user_agent: None,
            previous_hash: previous.map(str::to_owned),
            entry_hash: None,
            erased_by: None,
        };
        entry.entry_hash = Some(compute_entry_hash(&entry.verifiable().entry));
        entry
    }

    /// A zone with summer time gives two offsets, and both are named; a row rewritten by hand gives none —
    /// a break that is no time zone must never be reported as one.
    #[test]
    fn dates_written_in_local_time_are_told_from_a_rewritten_row() {
        let winter = Instant::utc(2026, 1, 10, 9, 0, 0).expect("instant");
        let summer = Instant::utc(2026, 7, 10, 9, 0, 0).expect("instant");
        let first = entry("a", winter, None);
        let second = entry("b", summer, first.entry_hash.as_deref());
        assert!(written_offsets(&[first.clone(), second.clone()]).is_empty());

        // As a Java control plane in Europe/Brussels stored them, read back as UTC.
        let mut local = [first.clone(), second.clone()];
        local[0].timestamp = winter + Duration::hours(1);
        local[1].timestamp = summer + Duration::hours(2);
        assert_eq!(written_offsets(&local), vec![60, 120]);
        local[0].timestamp = winter - Duration::minutes(210);
        assert_eq!(written_offsets(&local[..1]), vec![-210]);
        assert_eq!(
            (utc_offset(120), utc_offset(-210)),
            ("UTC+02:00".to_owned(), "UTC-03:30".to_owned())
        );

        let mut rewritten = [first, second];
        rewritten[1].description = "signed out".to_owned();
        assert!(written_offsets(&rewritten).is_empty());
    }

    #[test]
    fn a_broken_chain_is_accepted_only_in_so_many_words() {
        let line = ["--from", "a", "--to", "b"];
        assert_eq!(arguments(&line).expect("read").options, Options::default());
        let accepted =
            arguments(&["--accept-broken-audit-chain", "--from", "a", "--to", "b"]).expect("read");
        assert!(accepted.options.accept_broken_audit_chain);
        let unproven = arguments(&[
            "--from",
            "a",
            "--to",
            "b",
            "--accept-unreadable-sealed-values",
        ])
        .expect("read");
        assert_eq!(
            unproven.options,
            Options {
                accept_unreadable_sealed_values: true,
                ..Options::default()
            }
        );
        assert!(
            arguments(&["--from", "a", "--to", "b", "--accept-broken-audit-chain=no"]).is_err()
        );
    }

    #[test]
    fn the_command_line_names_both_databases() {
        let parsed = arguments(&["--to", "postgres://h/b", "--from=mysql://h/a"]).expect("read");
        assert_eq!(
            (parsed.from.as_str(), parsed.to.as_str()),
            ("mysql://h/a", "postgres://h/b")
        );
        for wrong in [
            &["--from", "mysql://h/a"][..],
            &["--from", "a", "--from", "b", "--to", "c"],
            &["--from", "a", "--to"],
            &["--from", "a", "--to", "b", "--force"],
        ] {
            assert!(
                matches!(arguments(wrong), Err(MigrationError::Usage(_))),
                "{wrong:?}"
            );
        }
    }

    #[test]
    fn a_password_never_reaches_the_log() {
        let secrets = |name: &str| match name {
            "VECTISPIRE_MIGRATE_TO_USER" => Some("v".to_owned()),
            "VECTISPIRE_MIGRATE_TO_PASSWORD" => Some("p@ss".to_owned()),
            _ => None,
        };
        let jdbc =
            Endpoint::parse("jdbc:postgresql://pg:5432/v2", Side::To, &secrets).expect("read");
        assert_eq!(jdbc.url(), "postgres://v:p%40ss@pg:5432/v2?sslmode=prefer");
        assert_eq!(jdbc.to_string(), "postgres://pg:5432/v2");
        let native = Endpoint::parse(
            "mysql://db.example.org:3306/vectispire?ssl-mode=verify_identity",
            Side::To,
            &secrets,
        )
        .expect("read");
        assert_eq!(
            native.url(),
            "mysql://v:p%40ss@db.example.org:3306/vectispire?ssl-mode=VERIFY_IDENTITY"
        );
        assert_eq!(
            format!("{native:?}"),
            "mysql://db.example.org:3306/vectispire"
        );
        let none = |_: &str| None;
        assert!(Endpoint::parse("sqlite:/tmp/x", Side::To, &none).is_err());
    }

    /// The credentials come from the environment only: a URL on the command line carrying a password — or a
    /// user — is refused before anything connects, and the refusal does not repeat it.
    #[test]
    fn a_password_on_the_command_line_is_refused() {
        let none = |_: &str| None;
        for url in [
            "mysql://root:s3cret@db:3306/vectispire",
            "postgres://postgres:s3cret@pg/v",
            "mysql://root@db/v",
            "jdbc:mysql://root:s3cret@db/v",
        ] {
            match Endpoint::parse(url, Side::From, &none) {
                Err(MigrationError::Usage(sentence)) => {
                    assert!(
                        sentence.contains("VECTISPIRE_MIGRATE_FROM_PASSWORD"),
                        "{sentence}"
                    );
                    assert!(!sentence.contains("s3cret"), "{sentence}");
                }
                other => panic!("{url}: {other:?}"),
            }
        }
        // An `@` in the path or the options is not a user.
        assert!(Endpoint::parse("mysql://db/v?ssl-ca=/a@b.pem", Side::From, &none).is_ok());
    }

    #[test]
    fn a_refusal_and_a_failure_exit_differently() {
        assert_eq!(MigrationError::Refused(String::new()).exit_code(), 2);
        assert_eq!(MigrationError::Failed(String::new()).exit_code(), 1);
    }
}
