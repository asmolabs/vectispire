//! The reactions to new evidence about a repository, queued in the evidence's transaction — Java's
//! `AnswersFromEvidence` and `OwaspReportOnScan`, called by `ScanDispatcher.announce` and
//! `ReportedRepositories.announce` (decision 0033). The switches are read in the same transaction.
//!
//! **This relay does not deliver them**: answering a checklist and asking a model for a report are not
//! ported, and the relay reads only the types it delivers (`outbox::due`), so a Java control plane's
//! relay on the same database still answers them. Queued anyway, as Java queues them: the message is
//! the evidence's, and a reaction not queued with it is lost for that evidence.

use crate::{InTransaction, Result, StorageError, outbox, within};
use std::collections::BTreeMap;
use vectispire_domain::instant::Instant;
use vectispire_domain::reactions::{
    CHECKLIST_AUTO_ANSWER, Evidence, MODEL_REVIEW, OWASP_AFTER_SCAN, Switches,
};

/// Queues what the evidence asks for, in the caller's transaction.
pub async fn queue_in<'t, 'c: 't>(
    transaction: impl Into<InTransaction<'t, 'c>>,
    evidence: Evidence,
    now: Instant,
) -> Result<()> {
    let mut transaction = transaction.into();
    let keys = [CHECKLIST_AUTO_ANSWER.0, OWASP_AFTER_SCAN.0, MODEL_REVIEW.0];
    let stored: Vec<(String, Option<String>)> = within!(&mut transaction, |connection, engine| {
        sqlx::query_as(&engine.sql("select `key`, value from t_setting where `key` in (?, ?, ?)"))
            .bind(keys[0])
            .bind(keys[1])
            .bind(keys[2])
            .fetch_all(connection)
            .await?
    });
    // A row holding no value reads as `""`, as `settings::get` reads it: not "true".
    let stored: BTreeMap<String, String> = stored
        .into_iter()
        .map(|(key, value)| (key, value.unwrap_or_default()))
        .collect();
    let switches = Switches::from_settings(|key| stored.get(key).cloned());
    let messages = evidence
        .reactions(switches)
        .map_err(|e| StorageError::Corrupt(format!("a reaction that does not serialize: {e}")))?;
    for message in &messages {
        outbox::enqueue_in(reborrow(&mut transaction), message, None, now).await?;
    }
    Ok(())
}

/// The caller's transaction again, for a callee that takes it by value.
fn reborrow<'a, 'c>(tx: &'a mut InTransaction<'_, 'c>) -> InTransaction<'a, 'c> {
    match tx {
        InTransaction::MySql(transaction) => InTransaction::MySql(transaction),
        InTransaction::Postgres(transaction) => InTransaction::Postgres(transaction),
    }
}
