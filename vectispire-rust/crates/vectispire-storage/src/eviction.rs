//! MySQL's error 1615, "Prepared statement needs to be re-prepared": a table definition evicted from the
//! server's cache between a statement's preparation and its execution. MySQL prepares again by itself,
//! three times, then gives up with 1615. The definitions a statement opens are its table's and, for a
//! write, every table whose foreign keys name it: nine name `t_user`, one names `t_api_key`. On a server
//! whose table-definition cache is smaller than its working set (the test servers hold a thousand schemas,
//! and an installation sharing its server with others may too), the eviction is ordinary, and the write
//! failed with a 500 that nothing about the request explained.
//!
//! Nothing of the statement ran when 1615 is raised, and a transaction that met it is rolled back when its
//! handle drops: the whole transaction is run again. One helper, so a write is retried the same way
//! wherever it is — a `?` inside `on!` leaves the function, not a loop around it, so the loop is outside.

use crate::{Result, StorageError};
use std::future::Future;

/// How many times a write is attempted in all before its 1615 is answered.
const ATTEMPTS: u32 = 3;

/// Whether `error` is MySQL's 1615.
pub(crate) fn needs_preparing_again(error: &StorageError) -> bool {
    const MYSQL_NEEDS_REPREPARE: u16 = 1615;
    matches!(error, StorageError::Database(e) if e.as_database_error()
        .and_then(|d| d.try_downcast_ref::<sqlx::mysql::MySqlDatabaseError>())
        .is_some_and(|m| m.number() == MYSQL_NEEDS_REPREPARE))
}

/// Runs `once` — a whole transaction, or a single statement — and runs it again while it fails with 1615,
/// [`ATTEMPTS`] times in all. Any other outcome, success or error, is answered as it came.
pub(crate) async fn rerun_on_eviction<T, F>(mut once: impl FnMut() -> F) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    let mut attempt = 1;
    loop {
        match once().await {
            Err(error) if attempt < ATTEMPTS && needs_preparing_again(&error) => attempt += 1,
            outcome => return outcome,
        }
    }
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
}
