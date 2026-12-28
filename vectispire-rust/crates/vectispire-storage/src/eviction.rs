//! MySQL's error 1615, "Prepared statement needs to be re-prepared": a table definition evicted from the
//! server's cache between a statement's preparation and its execution. MySQL prepares again by itself,
//! three times, then gives up with 1615. The definitions a statement opens are its table's and, for a
//! write, every table whose foreign keys name it: nine name `t_user`, one names `t_api_key`. On a server
//! whose table-definition cache is smaller than its working set (the test servers hold a thousand schemas,
//! and an installation sharing its server with others may too), the eviction is ordinary, and the write
//! failed with a 500 that nothing about the request explained.
//!
//! **A deletion from a table that others reference is never prepared.** Such a statement opens every
//! referencing table when it runs, and running it again does not help it: once the open tables alone fill the
//! definition cache — `table_open_cache` is 4000 by default, `table_definition_cache` 2000 — a definition is
//! dropped as soon as it is released, on every attempt. Measured on MySQL 8.4 in that state: 774 of 800
//! prepared deletions from `t_api_key` and `t_user` refused, none sent as text, and none of the other prepared
//! statements tried (a select, an insert, an update of `t_user`, a deletion from a table nothing references).
//! They are sent with `raw_sql`, their key written in — an integer or a `Uuid`, all [`crate::text!`] accepts —
//! and `tests::no_deletion_from_a_referenced_table_is_prepared` holds it. The retry below is for the rest.
//!
//! Nothing of the statement ran when 1615 is raised, and a transaction that met it is rolled back when its
//! handle drops: the whole transaction is run again. One helper, so a write is retried the same way
//! wherever it is — a `?` inside `on!` leaves the function, not a loop around it, so the loop is outside.

use crate::{Result, StorageError};
use std::future::Future;
use std::time::Duration;

/// How many times a write is attempted in all before its 1615 is answered. Three, back to back, was not
/// enough: the evictions come in bursts — a server opening a thousand schemas at once — and the three
/// attempts of a password change fell inside one burst, 6 ms apart, about once a suite run.
const ATTEMPTS: u32 = 6;

/// The pause before the second attempt; each later one doubles it (25, 50, 100, 200, 400 ms), so the last
/// attempt comes most of a second after the first — past a burst, and still short for a write a person waits on.
const FIRST_PAUSE: Duration = Duration::from_millis(25);

/// A stored API key's id as a quoted literal, for a deletion sent as text: spelled **exactly as stored**, with
/// its hyphens or without. Any other spelling is refused rather than normalised — the deletion would match no
/// row, and leave alive a key the caller goes on to report as revoked.
pub(crate) fn stored_key_literal(stored: &str) -> Result<crate::SqlText> {
    let trimmed = stored.trim();
    if let Ok(id) = uuid::Uuid::try_parse(trimmed) {
        let simple = id.simple();
        if id.to_string() == trimmed {
            return Ok(crate::text!("'{id}'", id));
        }
        if simple.to_string() == trimmed {
            return Ok(crate::text!("'{simple}'", simple));
        }
    }
    Err(StorageError::Corrupt(format!("an API key id: {stored:?}")))
}

/// Whether `error` is MySQL's 1615.
pub(crate) fn needs_preparing_again(error: &StorageError) -> bool {
    const MYSQL_NEEDS_REPREPARE: u16 = 1615;
    matches!(error, StorageError::Database(e) if e.as_database_error()
        .and_then(|d| d.try_downcast_ref::<sqlx::mysql::MySqlDatabaseError>())
        .is_some_and(|m| m.number() == MYSQL_NEEDS_REPREPARE))
}

/// Runs `once` — a whole transaction, or a single statement — and runs it again while it fails with 1615,
/// [`ATTEMPTS`] times in all, pausing between attempts. Any other outcome, success or error, is answered as
/// it came.
pub(crate) async fn rerun_on_eviction<T, F>(once: impl FnMut() -> F) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    rerun_while(
        once,
        needs_preparing_again,
        |pause| tokio::time::sleep(pause),
        say_gave_up,
    )
    .await
}

/// Said when every attempt met the eviction and the 1615 is answered — the caller's 500. The error alone
/// does not tell an exhausted retry from a statement nobody retried, nor a burst a little longer than the
/// pauses from a server that never stops evicting: on 18/12/2026 a password change failed so on MySQL 8.4,
/// once, and nothing in the run said which it was. The attempts and the time they took do.
fn say_gave_up(attempts: u32, elapsed: Duration) {
    tracing::warn!(
        attempts,
        elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
        "MySQL 1615 (statement needs to be re-prepared) outlasted every attempt: the table-definition cache is smaller than the schemas this server holds open"
    );
}

/// Runs `once` and retries on MySQL 1615 when `storage_error` extracts a [`StorageError`] from `E`.
pub(crate) async fn rerun_on_eviction_err<T, E, F>(
    mut once: impl FnMut() -> F,
    storage_error: impl Fn(&E) -> Option<&StorageError>,
) -> std::result::Result<T, E>
where
    F: Future<Output = std::result::Result<T, E>>,
{
    let started = std::time::Instant::now();
    let mut attempt = 1;
    loop {
        match once().await {
            Err(error)
                if attempt < ATTEMPTS
                    && storage_error(&error).is_some_and(needs_preparing_again) =>
            {
                tokio::time::sleep(pause_after(attempt, jitter())).await;
                attempt += 1;
            }
            outcome => {
                if let Err(error) = &outcome
                    && storage_error(error).is_some_and(needs_preparing_again)
                {
                    say_gave_up(attempt, started.elapsed());
                }
                return outcome;
            }
        }
    }
}

/// The loop, with what counts as an eviction and how a pause is waited given, so it is tested without a
/// MySQL error, which only the driver can make.
async fn rerun_while<T, F, P>(
    mut once: impl FnMut() -> F,
    evicted: impl Fn(&StorageError) -> bool,
    mut wait: impl FnMut(Duration) -> P,
    mut gave_up: impl FnMut(u32, Duration),
) -> Result<T>
where
    F: Future<Output = Result<T>>,
    P: Future<Output = ()>,
{
    let started = std::time::Instant::now();
    let mut attempt = 1;
    loop {
        match once().await {
            Err(error) if attempt < ATTEMPTS && evicted(&error) => {
                wait(pause_after(attempt, jitter())).await;
                attempt += 1;
            }
            outcome => {
                if outcome.as_ref().is_err_and(&evicted) {
                    gave_up(attempt, started.elapsed());
                }
                return outcome;
            }
        }
    }
}

/// The pause after the `attempt`-th attempt: half its step plus `jitter` (0 to 1) of the other half, so
/// writes that met the same burst do not come back together.
fn pause_after(attempt: u32, jitter: f64) -> Duration {
    let step = FIRST_PAUSE * 2u32.pow(attempt - 1);
    step / 2 + (step / 2).mul_f64(jitter)
}

/// A fraction from 0 to 1, from a v4 UUID's random bits — the crate's random source already; a pause
/// needs no stronger one.
fn jitter() -> f64 {
    let random = uuid::Uuid::new_v4().into_bytes();
    f64::from(u16::from_be_bytes([random[14], random[15]])) / f64::from(u16::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[tokio::test]
    async fn an_error_other_than_the_eviction_is_answered_at_once() {
        let calls = Cell::new(0);
        let outcome: Result<()> = rerun_on_eviction(|| {
            calls.set(calls.get() + 1);
            async { Err(StorageError::Corrupt("no".into())) }
        })
        .await;
        assert!(matches!(outcome, Err(StorageError::Corrupt(_))));
        assert_eq!(calls.get(), 1);
    }

    #[tokio::test]
    async fn a_success_is_answered_at_once() {
        let calls = Cell::new(0);
        let outcome = rerun_on_eviction(|| {
            calls.set(calls.get() + 1);
            async { Ok(7) }
        })
        .await;
        assert_eq!(outcome.unwrap(), 7);
        assert_eq!(calls.get(), 1);
    }

    fn evicted() -> StorageError {
        StorageError::Corrupt("evicted".into())
    }

    fn is_evicted(error: &StorageError) -> bool {
        matches!(error, StorageError::Corrupt(m) if m == "evicted")
    }

    #[tokio::test]
    async fn an_eviction_that_outlasts_three_attempts_is_waited_out() {
        let calls = Cell::new(0);
        let waited = std::cell::RefCell::new(Vec::new());
        let outcome = rerun_while(
            || {
                calls.set(calls.get() + 1);
                let n = calls.get();
                async move { if n < 5 { Err(evicted()) } else { Ok(n) } }
            },
            is_evicted,
            |pause| {
                waited.borrow_mut().push(pause);
                async {}
            },
            |_, _| panic!("an eviction waited out is not given up on"),
        )
        .await;
        assert_eq!(outcome.unwrap(), 5);
        let waited = waited.into_inner();
        assert_eq!(
            waited.len(),
            4,
            "a pause before each attempt after the first"
        );
        assert!(
            waited.windows(2).all(|w| w[1] >= w[0]),
            "the pauses grow: {waited:?}"
        );
    }

    #[tokio::test]
    async fn an_eviction_that_never_ends_is_answered_after_every_attempt() {
        let calls = Cell::new(0);
        let said = Cell::new(None);
        let outcome: Result<()> = rerun_while(
            || {
                calls.set(calls.get() + 1);
                async { Err(evicted()) }
            },
            is_evicted,
            |_| async {},
            |attempts, _| said.set(Some(attempts)),
        )
        .await;
        assert!(outcome.as_ref().is_err_and(is_evicted));
        assert_eq!(calls.get(), ATTEMPTS);
        assert_eq!(said.get(), Some(ATTEMPTS), "said once, with every attempt");
    }

    /// Another error ends the attempts, and is not the eviction's to report.
    #[tokio::test]
    async fn another_error_after_an_eviction_is_not_reported_as_one() {
        let calls = Cell::new(0);
        let outcome: Result<()> = rerun_while(
            || {
                calls.set(calls.get() + 1);
                let n = calls.get();
                async move {
                    Err(if n < 2 {
                        evicted()
                    } else {
                        StorageError::Corrupt("no".into())
                    })
                }
            },
            is_evicted,
            |_| async {},
            |_, _| panic!("not an eviction"),
        )
        .await;
        assert!(outcome.is_err());
        assert_eq!(calls.get(), 2);
    }

    #[test]
    fn the_pauses_double_and_stay_within_their_step() {
        assert_eq!(pause_after(1, 0.0), Duration::from_micros(12_500));
        assert_eq!(pause_after(1, 1.0), Duration::from_millis(25));
        assert_eq!(pause_after(2, 0.0), Duration::from_millis(25));
        assert_eq!(pause_after(5, 1.0), Duration::from_millis(400));
        let fraction = jitter();
        assert!((0.0..=1.0).contains(&fraction));
    }

    #[test]
    fn a_stored_key_is_written_as_it_is_stored_or_refused() {
        let hyphens = "01234567-89ab-cdef-0123-456789abcdef";
        let bare = "0123456789abcdef0123456789abcdef";
        let spelled = |stored: &str| stored_key_literal(stored).map(|t| t.as_str().to_owned());
        assert_eq!(spelled(hyphens).unwrap(), format!("'{hyphens}'"));
        // `char(36)` comes back blank-padded on PostgreSQL.
        assert_eq!(
            spelled(&format!("{bare}    ")).unwrap(),
            format!("'{bare}'")
        );
        for refused in [
            &bare.to_uppercase(),
            "",
            "x' or '1'='1",
            &format!("{{{hyphens}}}"),
        ] {
            assert!(spelled(refused).is_err(), "{refused}");
        }
    }

    /// Prepared deletions whose table is chosen when they run, by file: each was read, and its tables are
    /// referenced by none. A new one is read too, before its count changes here.
    const CHOSEN_TABLE: [(&str, usize); 9] = [
        ("delivery/forges/connections.rs", 1),
        ("delivery/report_runs.rs", 1),
        ("findings/api_inventory.rs", 1),
        ("findings/inventory.rs", 2),
        ("findings/solutions.rs", 1),
        ("findings/target_admin.rs", 1),
        ("platform/retention.rs", 2),
        ("platform/scim.rs", 1),
        ("platform/teams.rs", 1),
    ];

    /// The tables a foreign key names, read from the migrations.
    fn referenced(folder: &std::path::Path, into: &mut std::collections::BTreeSet<String>) {
        for entry in std::fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                referenced(&path, into);
                continue;
            }
            let sql = std::fs::read_to_string(&path)
                .unwrap()
                .to_lowercase()
                .replace(['`', '"'], "");
            into.extend(sql.split("references ").skip(1).map(table_name));
        }
    }

    fn table_name(text: &str) -> String {
        text.chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect()
    }

    fn sources(folder: &std::path::Path, into: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                sources(&path, into);
            } else if path.extension().is_some_and(|e| e == "rs") {
                into.push(path);
            }
        }
    }

    /// A deletion that binds a value is prepared; one sent as text carries its key. See the module: prepared,
    /// a deletion from a referenced table fails for good on a server whose definition cache is full.
    #[test]
    fn no_deletion_from_a_referenced_table_is_prepared() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut parents = std::collections::BTreeSet::new();
        referenced(&root.join("schema"), &mut parents);
        for known in ["t_user", "t_api_key", "t_team", "t_scan", "t_repository"] {
            assert!(
                parents.contains(known),
                "{known} not read as referenced: {parents:?}"
            );
        }
        let src = root.join("src");
        let mut files = Vec::new();
        sources(&src, &mut files);
        let mut chosen = std::collections::BTreeMap::new();
        for file in files {
            let name = file
                .strip_prefix(&src)
                .unwrap()
                .to_str()
                .unwrap()
                .replace('\\', "/");
            // This file names the pattern; the fixtures and the conversion run on databases of their own.
            if name == "eviction.rs" || name == "fixtures.rs" || name.starts_with("migration/") {
                continue;
            }
            let source = std::fs::read_to_string(&file).unwrap();
            for after in source.split("delete from ").skip(1) {
                let statement = after.split('"').next().unwrap();
                if !statement.contains('?') && !statement.contains("({})") {
                    continue;
                }
                if statement.starts_with('{') {
                    *chosen.entry(name.clone()).or_insert(0) += 1;
                    continue;
                }
                let table = table_name(statement);
                assert!(
                    !parents.contains(&table),
                    "{name}: `delete from {table}` is prepared, and other tables reference it: send it as text"
                );
            }
        }
        let expected: std::collections::BTreeMap<String, usize> = CHOSEN_TABLE
            .iter()
            .map(|(file, count)| ((*file).to_owned(), *count))
            .collect();
        assert_eq!(
            chosen, expected,
            "a prepared deletion whose table is chosen at run time: read its tables"
        );
    }
}
