//! A scan's result written — Java's `ScanDispatcher.record` and `write`: **in one transaction**, the
//! claim checked and held, the target's issues folded, the findings filed against them, the scan row
//! completed. Half of it would leave a scan completed whose issues say otherwise, or the reverse.

use crate::SqlText;
use crate::backlog::{self, Fold, FoldError, WRITE_ATTEMPTS};
use crate::text;
use crate::{
    Database, StorageError, inventory, notifications, on, outbox, reactions, scan_evidence,
};
use vectispire_domain::dependency_graph::DependencyGraph;
use vectispire_domain::ingest::Observed;
use vectispire_domain::notifications::MailRelay;
use vectispire_domain::outbox::Outgoing;
use vectispire_domain::reactions::Evidence;
use vectispire_domain::scan::ScanStatus;
use vectispire_domain::scan_artifacts::ScanArtifacts;
use vectispire_domain::scan_result::ResultColumns;
use vectispire_domain::target::ScanTarget;
use vectispire_kernel::instant::Instant;

/// A result to write: whose scan it is, what it says, and what announces it.
#[derive(Debug, Clone, Copy)]
pub struct Submission<'a> {
    pub scan_id: i64,
    /// The worker that holds the scan — the agent's id.
    pub worker: &'a str,
    pub artifacts: &'a ScanArtifacts,
    pub observed: &'a Observed,
    /// The outbox messages that commit with it.
    pub alongside: &'a [Outgoing],
    /// The lease the write holds the scan under until it commits.
    pub lease_until: Instant,
    /// Whether the deployment has a mail relay: mail is a channel only then.
    pub mail_relay: MailRelay,
    /// The most a scanner's output is kept compressed — this control plane's
    /// `VECTISPIRE_EVIDENCE_RAW_MAX_BYTES`, never the executor's.
    pub evidence_raw_cap: u64,
}

/// What became of a result.
#[derive(Debug)]
pub enum Recorded {
    /// Written; the fold's new and reopened issues are the caller's to announce.
    Accepted { fold: Fold, status: ScanStatus },
    /// The scan is no longer this worker's — its lease was taken over while it ran: the results are
    /// discarded, so they cannot overwrite the successor's.
    NoLongerYours,
}

/// Writes the result, with the outbox messages `alongside` it — in its transaction, so they commit
/// with the result or not at all (decision 0033). **Folded again, never failed, when a person triaged meanwhile**: the backlog
/// refuses a save over an issue that changed under it (its revision), the transaction rolls back
/// whole, and the next attempt reads what is committed — the person's decision included.
pub async fn record(
    db: &Database,
    submission: &Submission<'_>,
    now: Instant,
) -> Result<Recorded, FoldError> {
    // Parsed once on the CPU before opening any transaction or locking `t_scan`: parsing a multi-megabyte
    // SBOM inside the transaction held row locks across CPU work, and re-parsed on every optimistic retry.
    let graph = DependencyGraph::of_sbom(submission.artifacts.sbom.as_ref());
    let mut attempt = 1;
    let mut lock_attempt = 1;
    loop {
        match crate::eviction::rerun_on_eviction_err(
            || write(db, submission, &graph, now),
            |e| match e {
                FoldError::Storage(s) => Some(s),
                _ => None,
            },
        )
        .await
        {
            Err(error) if error.changed_meanwhile() && attempt < WRITE_ATTEMPTS => {
                tracing::info!(
                    scan_id = submission.scan_id,
                    attempt = attempt + 1,
                    "an issue the scan folds changed meanwhile; folding again"
                );
                attempt += 1;
            }
            Err(FoldError::Storage(StorageError::Database(error)))
                if crate::is_lock_failure(&error) && lock_attempt < WRITE_ATTEMPTS =>
            {
                tokio::time::sleep(std::time::Duration::from_millis(
                    10 * u64::from(lock_attempt),
                ))
                .await;
                lock_attempt += 1;
            }
            other => return other,
        }
    }
}

/// One attempt, in a function of its own: a `?` in an `on!` body returns from the enclosing function,
/// and written inline it would leave the retry loop above instead of looping.
async fn write(
    db: &Database,
    submission: &Submission<'_>,
    graph: &DependencyGraph,
    now: Instant,
) -> Result<Recorded, FoldError> {
    let Submission {
        scan_id,
        worker,
        artifacts,
        observed,
        alongside,
        lease_until,
        mail_relay,
        evidence_raw_cap,
    } = *submission;
    on!(db, |pool, engine| {
        let mut transaction = pool.begin().await?;
        // Held until the commit: the lease renewed by an update on the row, which a concurrent reclaim
        // waits behind — and which matches nothing once the scan was taken over.
        let held = sqlx::query(&engine.sql(
            "update t_scan set lease_expires_at = ? where id = ? and status = ? and claimed_by = ?",
        ))
        .bind(lease_until.offset_date_time())
        .bind(scan_id)
        .bind(ScanStatus::Scanning.wire_name())
        .bind(worker)
        .execute(&mut *transaction)
        .await?;
        if held.rows_affected() == 0 {
            return Ok(Recorded::NoLongerYours);
        }

        // The inventory, from the same document the findings' directness was read from: an absent SBOM
        // leaves the previous one alone, an absent API half leaves its rows — absent is not empty.
        inventory::components_in(&mut transaction, scan_id, artifacts.sbom.as_ref(), graph).await?;
        let repository = match observed.observation.target {
            ScanTarget::Repository(id) => Some(id),
            ScanTarget::Container(_) => None,
        };
        inventory::apis_in(
            &mut transaction,
            scan_id,
            repository,
            artifacts.api_endpoints.as_deref(),
            artifacts.api_contracts.as_deref(),
            now,
        )
        .await?;

        let fold = backlog::fold_in(&mut transaction, &observed.observation, now).await?;
        // A secret found is a security event the SIEM is told in the scan's transaction.
        for leak in fold.leaks() {
            crate::siem::queue_in(
                &mut transaction,
                &vectispire_domain::siem::secret_leak(leak),
                now,
            )
            .await?;
        }

        // The findings themselves: what this scan observed, each pointing at the issue it is an
        // occurrence of — the scan detail, the SARIF export and the proof an issue existed that day.
        // Batched so a scan of thousands of findings runs a handful of statements under `t_scan`'s lock
        // while staying well below the 65,535 bind-parameter ceiling on both engines.
        let pairs: Vec<_> = observed
            .rows
            .iter()
            .zip(&fold.reconciliation.issue_ids)
            .collect();
        let created_at = now.offset_date_time();
        for batch in pairs.chunks(FINDINGS_PER_INSERT) {
            let text = text!(
                "insert into t_finding ({FINDING_COLUMNS}) values {}",
                finding_tuples(batch.len()),
                FINDING_COLUMNS
            );
            let sql = engine.sql(&text);
            let mut query = sqlx::query(&sql);
            for (row, issue) in batch {
                query = query
                    .bind(row.scan_id)
                    .bind(row.kind.wire_name())
                    .bind(&row.source)
                    .bind(&row.identifier)
                    .bind(row.severity.wire_name())
                    .bind(&row.package_name)
                    .bind(&row.package_version)
                    .bind(&row.purl)
                    .bind(&row.file_path)
                    .bind(row.line)
                    .bind(row.is_direct_dependency)
                    .bind(&row.owasp_category)
                    .bind(&row.cwes)
                    .bind(&row.asvs_refs)
                    .bind(row.epss_score)
                    .bind(row.cvss_score)
                    .bind(&row.cvss_vector)
                    .bind(&row.fix_state)
                    .bind(&row.fix_versions)
                    .bind(&row.link)
                    .bind(row.is_kev)
                    .bind(&row.description)
                    .bind(&row.tool)
                    .bind(&row.tool_name)
                    .bind(&row.tool_version)
                    .bind(**issue)
                    .bind(created_at)
                    .bind(&row.suppressed_in_source);
            }
            query.execute(&mut *transaction).await?;
        }

        // How the scan was made, beside what it found and in the same transaction: findings an auditor
        // cannot trace to the runs that produced them are what the record exists to prevent.
        let admitted = scan_evidence::record_in(
            &mut transaction,
            scan_id,
            artifacts.evidence.as_ref(),
            evidence_raw_cap,
        )
        .await?;
        match admitted {
            Some(admission) if admission.dropped > 0 => tracing::warn!(
                scan_id,
                dropped = admission.dropped,
                "scanner runs not recorded: an unknown tool, a time no column holds, or past the limit"
            ),
            Some(_) => {}
            None => tracing::info!(
                scan_id,
                "the executor reported no evidence; the scan is marked as carrying none"
            ),
        }

        let columns = ResultColumns::of(
            artifacts,
            &observed.observation.scanned_types,
            &fold.reconciliation,
        );
        sqlx::query(&engine.sql(
            "update t_scan set status = ?, findings_count = ?, new_issues_count = ?, resolved_issues_count = ?,
                               duration_ms = ?, error = ?, plugin_steps = ?, examined_types = ?, detected_languages = ?,
                               claimed_by = null, claimed_at = null, lease_expires_at = null
              where id = ?",
        ))
        .bind(columns.status.wire_name())
        .bind(columns.findings_count)
        .bind(columns.new_issues_count)
        .bind(columns.resolved_issues_count)
        .bind(columns.duration_ms)
        .bind(&columns.error)
        .bind(&columns.plugin_steps)
        .bind(&columns.examined_types)
        .bind(&columns.detected_languages)
        .bind(scan_id)
        .execute(&mut *transaction)
        .await?;
        // Left as they were when absent: a scan with no SBOM or no manifest says nothing about them.
        if let Some(sbom) = &columns.sbom {
            sqlx::query(&engine.sql("update t_scan set sbom = ? where id = ?"))
                .bind(sbom)
                .bind(scan_id)
                .execute(&mut *transaction)
                .await?;
        }
        if let Some(project) = &columns.project {
            sqlx::query(
                &engine.sql("update t_scan set project_type = ?, version = ? where id = ?"),
            )
            .bind(&project.kind)
            .bind(&project.version)
            .bind(scan_id)
            .execute(&mut *transaction)
            .await?;
        }
        // What the result's acceptance announces — its audit entry — commits with it or not at all.
        for message in alongside {
            outbox::enqueue_in(&mut transaction, message, None, now).await?;
        }
        // And what the scan changed, one row per listening destination: written here, never after,
        // a notification queued one line later is lost by the very crash the outbox exists to cover.
        let listeners = notifications::listeners_in(&mut transaction, observed.observation.target)
            .await?
            .with_mail_relay(mail_relay);
        let addressed = listeners
            .route(&notifications::delta(scan_id, &fold))
            .map_err(|e| {
                StorageError::Corrupt(format!("a scan notification that does not serialize: {e}"))
            })?;
        for message in &addressed {
            outbox::enqueue_in(&mut transaction, &message.message, message.team_id, now).await?;
        }
        // A repository's completed scan is new evidence: what reacts to it — a draft checklist's
        // measured lines, the OWASP report after a scan — is queued here, committing with the scan
        // (Java's `ScanDispatcher.announce`). Never for a failed scan, never for an image.
        if let (ScanTarget::Repository(repository), ScanStatus::Completed) =
            (observed.observation.target, columns.status)
        {
            let scanned = Evidence::Scanned {
                repository,
                scan_id,
            };
            reactions::queue_in(&mut transaction, scanned, now).await?;
        }
        transaction.commit().await?;
        Ok(Recorded::Accepted {
            fold,
            status: columns.status,
        })
    })
}

/// Rows per multi-row `t_finding` insert: 250 × 26 = 6,500 bind parameters, well below the 65,535
/// ceiling on PostgreSQL and MySQL.
const FINDINGS_PER_INSERT: usize = 250;
const FINDING_WIDTH: usize = 28;
const FINDING_COLUMNS: &str = "scan_id, type, source, identifier, severity, package_name, package_version, purl, \
     file_path, line, is_direct_dependency, owasp_category, cwes, asvs_refs, epss_score, cvss_score, cvss_vector, \
     fix_state, fix_versions, link, is_kev, description, tool, tool_name, tool_version, issue_id, \
     created_at, suppressed_in_source";

fn finding_tuples(rows: usize) -> SqlText {
    let tuple = text!("({})", crate::marks(FINDING_WIDTH));
    SqlText::joined(std::iter::repeat_n(&tuple, rows), ", ")
}
