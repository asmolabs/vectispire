//! `vectispire migrate --from <java database> --to <new database>`: the switch from the Java control plane
//! to this one, offline and one way — going back is restoring the backup taken before it.
//!
//! **The order is the guarantee.** Everything that refuses runs before anything is written: the source must
//! be a Java database at a version this build carries ([`java_schema::installed`] — a failed, changed,
//! out-of-order or newer version is refused), the target must be empty. The target's history is opened
//! first with an import row marked **unfinished**, and that row is completed last, after every check —
//! so a conversion that stops half-way, for any reason, leaves a database every start refuses, never one
//! that looks converted.
//!
//! **The steps**, each said on the log as it runs:
//! 1. the target's schema at the source's version: Rust's baseline when the source is at
//!    [`migrate::BASELINE_JAVA_VERSION`], else Java's files up to the source's version;
//! 2. the catalogues compared — same tables, same columns — and the tables ordered by foreign key;
//! 3. the rows copied, table by table, each converted ([`java_import::convert`]) and digested;
//! 4. the copy verified: the source's count of every table, and the target read back to the same digest;
//! 5. from an older source, Java's remaining files played on the copied rows, as the Java control plane
//!    would have played them; the baseline then recorded as reached;
//! 6. the counters moved past the copied ids, Rust's migrations applied, what Flyway's history said
//!    carried (since when reopenings are recorded);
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
use vectispire_domain::audit::{Verification, verify_chain};
use vectispire_domain::encryption_census::StoreCensus;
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
    pub fn url(&self) -> &str {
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
}

pub const USAGE: &str = "usage: vectispire migrate --from <Java database URL> --to <new, empty database URL>\n\
     \n\
     A URL is mysql://host:port/database, postgres://host:port/database, or Java's\n\
     jdbc:mysql://host:port/database — without a user or a password, which a command line shows to every\n\
     process list: they are read from VECTISPIRE_MIGRATE_FROM_USER and VECTISPIRE_MIGRATE_FROM_PASSWORD (or\n\
     VECTISPIRE_MIGRATE_FROM_PASSWORD_FILE), and VECTISPIRE_MIGRATE_TO_* for the target. TLS is the URL's own\n\
     option (sslMode=VERIFY_IDENTITY, sslmode=verify-full, ssl-ca=/path/ca.pem…), required by default for a\n\
     database that is not on this machine or a one-label container name.\n\
     ENCRYPTION_KEY (and VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS) as the Java control plane had them: the\n\
     sealed values are counted under them on both sides.";

impl Arguments {
    /// `--from X --to Y`, in either order, `--from=X` as well; anything else is refused.
    pub fn parse(arguments: impl IntoIterator<Item = String>) -> Result<Self, MigrationError> {
        let mut from = None;
        let mut to = None;
        let mut arguments = arguments.into_iter();
        while let Some(argument) = arguments.next() {
            let (name, inline) = match argument.split_once('=') {
                Some((name, value)) => (name.to_owned(), Some(value.to_owned())),
                None => (argument, None),
            };
            let slot = match name.as_str() {
                "--from" => &mut from,
                "--to" => &mut to,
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
            (Some(from), Some(to)) => Ok(Self { from, to }),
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
pub type Log<'a> = &'a mut (dyn FnMut(&str) + Send);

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

    // ---- from here the target is written, and marked unfinished until the end.
    migrate::begin_import(
        &target,
        &format!("{} V{}", source.engine().vendor(), installed.version),
    )
    .await
    .map_err(refused)?;
    log("target: history opened, the import marked unfinished");
    let summary = convert(&source, &target, &installed, keys, log)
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

    // 4. The copy verified: every count the source's, every digest read back.
    for (pair, done) in &copied {
        let in_source = java_import::count(source, pair.source)
            .await
            .map_err(failed)?;
        if in_source != done.rows {
            return Err(failed(format!(
                "{}: the source now holds {in_source} rows, {} were copied — is the Java control plane stopped?",
                pair.source.name, done.rows
            )));
        }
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
    log(&format!(
        "verified: {} tables, {rows} rows, every count equal to the source's and every table read back to its digest",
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
        Some(broken) => log(&format!(
            "audit chain: broken on the source already, and carried as it was — {broken}"
        )),
    }
    let theirs = census(source, &keys).await;
    let ours = census(target, &keys).await.map_err(failed)?;
    if let Ok(theirs) = theirs
        && theirs != ours
    {
        return Err(failed(
            "the sealed values do not open on the target as they open on the source",
        ));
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
    if let Ok(theirs) = crate::encryption_census::unbound_git_tokens(source, &keys).await
        && theirs != waiting
    {
        return Err(failed(
            "the HTTPS tokens do not open on the target as they open on the source",
        ));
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

/// The sealed stores counted against `keys`, as `GET /actuator/encryption` counts them.
async fn census(db: &Database, keys: &Kms) -> Result<Vec<StoreCensus>, MigrationError> {
    let state = AppState::new(db.clone(), Clock::System, keys.clone()).map_err(failed)?;
    crate::encryption_census::take(&state).await.map_err(failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arguments(line: &[&str]) -> Result<Arguments, MigrationError> {
        Arguments::parse(line.iter().map(|s| (*s).to_owned()))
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
