//! Folding one scan's observation into a target's issues (`t_issue`) — Java's `IssueSyncService.sync`,
//! the heart of the backlog. The rules are `vectispire_domain::backlog`'s; this module reads the rows,
//! applies them, and writes the rows back.
//!
//! **In the caller's transaction.** The issues commit with the scan's findings, or neither does: a
//! scan that rolls back reopened nothing, and one that commits cannot leave a reopening the history
//! does not show. [`fold_in`] takes the caller's open `sqlx::Transaction` — on either engine, through
//! [`InTransaction`] — and never commits it: Java's `Propagation.MANDATORY` as a type, since there is
//! no way to call it without one. [`fold`] opens its own, for a caller with nothing else to write.
//!
//! **Optimistic, as Java's `@Version` (V89).** The fold reads the issues without locking them and
//! writes each one back `where revision = ?`, raising the revision: a person's triage committed
//! between the read and the write makes that update match no row, and the fold answers
//! [`FoldError::IssueChanged`] instead of putting the issue back to what it had read. The caller rolls
//! its transaction back and folds again from what is committed — Java's `ScanDispatcher` does it up to
//! [`WRITE_ATTEMPTS`] times. Raising the revision is also what refuses a triage (Java's or this one's)
//! that read the issue before the scan wrote it.
//!
//! **What it does not do — no event bus exists here.** Java publishes a `SecurityEventRaised` for each
//! new high secret, and hands a `ScanDelta` (new and reopened issues, resolved count) to the
//! notification outbox before the commit. [`Fold`] returns those issues instead ([`Fold::leaks`] are
//! the SIEM's), so the caller can queue them in the same transaction once those modules exist.

pub use crate::InTransaction;
use crate::SqlText;
use crate::text;
use crate::{Database, Engine, StorageError, flag, on, within};
use std::collections::{BTreeMap, HashMap, HashSet};
use time::OffsetDateTime;
use vectispire_domain::backlog::{
    Filed, Grouped, ImportObservation, Issue, MissingToolKey, ResolutionScope, Triage, TriageEntry,
    TriageOrigin, describe, resolution_seconds,
};
use vectispire_domain::issue::{FindingType, IssueState, Severity, TriageStatus};
use vectispire_domain::observation::{Observation, ObservedFinding, Reconciliation};
use vectispire_domain::target::ScanTarget;
use vectispire_domain::triage_rules::CreatedBy;
use vectispire_kernel::instant::Instant;

/// Fingerprints per lookup, and tools per resolution query: far under every engine's ceiling of bind
/// parameters — PostgreSQL's driver refuses a statement past 65,535, and a scan's findings are sized
/// by the tree it read (Java's `FINGERPRINT_BATCH`).
pub const FINGERPRINT_BATCH: usize = 1_000;

/// How many times a scan's results are folded when an issue changes under them, the first included
/// (Java's `ScanDispatcher.WRITE_ATTEMPTS`). [`fold`] uses it; a caller folding in its own transaction
/// retries the whole transaction as many times.
pub const WRITE_ATTEMPTS: u32 = 5;

/// Why a fold did not complete.
#[derive(Debug, thiserror::Error)]
pub enum FoldError {
    /// An issue the fold read was written by somebody else before the fold wrote it (its revision
    /// moved). **Retry**: roll the transaction back and fold again from what is committed.
    #[error(
        "issue {issue_id} changed while the scan's results were folded into it; fold again from what is committed"
    )]
    IssueChanged { issue_id: i64 },
    /// An issue with this identity was created by another writer — a concurrent scan of the same
    /// target — after the fold looked for it. **Retry**: the next fold finds and refreshes it.
    #[error(
        "an issue with fingerprint {fingerprint} was created while the scan's results were folded; fold again"
    )]
    IssueCreated { fingerprint: String },
    /// A finding the fold cannot identify: a defect upstream, never retried.
    #[error(transparent)]
    Finding(#[from] MissingToolKey),
    #[error(transparent)]
    Storage(#[from] StorageError),
}

impl FoldError {
    /// Another writer got there first: folding again, in a new transaction, is the answer.
    #[must_use]
    pub const fn changed_meanwhile(&self) -> bool {
        matches!(self, Self::IssueChanged { .. } | Self::IssueCreated { .. })
    }
}

impl From<sqlx::Error> for FoldError {
    // `#[track_caller]` so that the operation recorded is the statement\'s place, not this line.
    #[track_caller]
    fn from(error: sqlx::Error) -> Self {
        Self::Storage(crate::StorageError::from(error))
    }
}

/// What a fold did — the reconciliation the scan records, and the issues a notification names.
#[derive(Debug, Clone, PartialEq)]
pub struct Fold {
    pub reconciliation: Reconciliation,
    /// The issues this scan opened, in the order their findings first appear.
    pub new_issues: Vec<Filed>,
    /// The resolved issues it saw again and reopened.
    pub reopened_issues: Vec<Filed>,
}

impl Fold {
    /// The new high secrets — what a SOC is told about, once per issue, at its creation. A leak seen
    /// again, or come back after being resolved, is the same leak and is not among them.
    pub fn leaks(&self) -> impl Iterator<Item = &Filed> {
        self.new_issues.iter().filter(|filed| filed.issue.is_leak())
    }
}

/// Folds `observation` into its target's issues, in the caller's transaction, which it neither
/// commits nor rolls back. **Called only for a completed scan**: one that failed observed nothing,
/// and reading that as absence would resolve the target's whole backlog.
///
/// On [`FoldError::changed_meanwhile`] the transaction has written part of the fold: roll it back
/// and run the whole write again.
pub async fn fold_in<'t, 'c: 't>(
    transaction: impl Into<InTransaction<'t, 'c>>,
    observation: &Observation,
    now: Instant,
) -> Result<Fold, FoldError> {
    fold_sighting(
        transaction.into(),
        &Sighting {
            target: observation.target,
            findings: &observation.findings,
            scope: ResolutionScope::of(observation),
            descriptions: &observation.descriptions,
            scan_id: Some(observation.scan_id),
            import_source: None,
        },
        now,
    )
    .await
}

/// Folds a declared source's import into its repository's issues, in the caller's transaction —
/// Java's `IssueSyncService.syncImport`. The issues it opens name no scan, every issue it touches
/// carries the source's slug (`import_source`), and **only the tools it carried are resolved**: an
/// issue of another tool, of a plugin or of a scan is never closed by an import.
///
/// On [`FoldError::changed_meanwhile`] roll the transaction back and run the whole write again, as
/// for a scan: a person's triage committed meanwhile is kept, never put back.
pub async fn fold_import_in<'t, 'c: 't>(
    transaction: impl Into<InTransaction<'t, 'c>>,
    import: &ImportObservation,
    now: Instant,
) -> Result<Fold, FoldError> {
    let none = BTreeMap::new();
    fold_sighting(
        transaction.into(),
        &Sighting {
            target: import.target,
            findings: &import.findings,
            scope: ResolutionScope::of_tools(&import.tools),
            descriptions: &none,
            scan_id: None,
            import_source: Some(&import.source),
        },
        now,
    )
    .await
}

/// What one sighting brings to the fold — a scan's or an import's.
struct Sighting<'a> {
    target: ScanTarget,
    findings: &'a [ObservedFinding],
    scope: ResolutionScope<'a>,
    descriptions: &'a BTreeMap<String, String>,
    /// `None` for an import: no scan saw it.
    scan_id: Option<i64>,
    /// The declared source an import came from, kept on every issue it touches; `None` for a scan,
    /// which leaves the column as it was.
    import_source: Option<&'a str>,
}

async fn fold_sighting(
    mut tx: InTransaction<'_, '_>,
    observation: &Sighting<'_>,
    now: Instant,
) -> Result<Fold, FoldError> {
    let grouped = Grouped::of_findings(observation.target, observation.findings)?;
    let fingerprints: Vec<&str> = grouped
        .distinct
        .iter()
        .map(|(fingerprint, _)| fingerprint.as_str())
        .collect();
    let mut existing = read_by_fingerprints(&mut tx, &fingerprints).await?;

    let mut new_issues = Vec::new();
    // Beside each created issue, the finding as the scanner wrote it: a standing rule matches the whole
    // values, never the columns' clipped copies (decision 0050 §1).
    let mut created = Vec::new();
    let mut reopened_issues = Vec::new();
    let mut reopenings = Vec::new();
    let mut ids: HashMap<&str, i64> = HashMap::with_capacity(grouped.distinct.len());
    for ((fingerprint, finding), waived) in
        grouped.distinct.iter().zip(&grouped.suppressed_in_source)
    {
        let description = describe(finding, observation.descriptions);
        let filed = if let Some(Read {
            mut filed,
            revision,
        }) = existing.remove(fingerprint.as_str())
        {
            let reopened = filed
                .issue
                .seen_again(finding, description, observation.scan_id, now);
            filed.issue.waived_in_source(*waived);
            update_seen(&mut tx, &filed, revision, observation.import_source).await?;
            if let Some(reopened) = reopened {
                reopenings.push(reopened.entry(&filed, observation.scan_id, now));
                reopened_issues.push(filed.clone());
            }
            filed
        } else {
            let mut issue = Issue::opened(
                observation.target,
                fingerprint,
                finding,
                description,
                observation.scan_id,
                now,
            );
            issue.waived_in_source(*waived);
            let filed = Filed {
                id: insert(&mut tx, &issue, observation.import_source).await?,
                issue,
            };
            created.push(crate::triage_rules::Created {
                index: new_issues.len(),
                finding,
            });
            new_issues.push(filed.clone());
            filed
        };
        ids.insert(fingerprint.as_str(), filed.id);
    }
    // **A standing rule decides only what this sync created, and only its triage** (decision 0050): after the
    // insert gave each new issue its number, in this transaction, before the caller's leak events so that each
    // names the rule that settled it. It hides nothing and filters nothing — the issue is open, counted as
    // seen and resolved like any other — and it never touches an issue that already existed.
    let by = match (observation.scan_id, observation.import_source) {
        (Some(scan), _) => CreatedBy::Scan(scan),
        (None, source) => CreatedBy::Import(source.unwrap_or("")),
    };
    crate::triage_rules::apply_in(
        &mut tx,
        observation.target,
        by,
        &mut new_issues,
        &created,
        now,
    )
    .await?;
    // In this transaction, with the issues they describe; nothing for an issue already open.
    for entry in &reopenings {
        insert_history(&mut tx, entry).await?;
    }

    let seen: HashSet<&str> = fingerprints.iter().copied().collect();
    let resolved =
        resolve_disappeared(&mut tx, observation.target, &observation.scope, &seen, now).await?;

    let issue_ids = grouped
        .per_finding
        .iter()
        .map(|fingerprint| {
            ids.get(fingerprint.as_str()).copied().ok_or_else(|| {
                StorageError::Corrupt(format!(
                    "no issue was filed for fingerprint {}",
                    fingerprint.as_str()
                ))
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let count = |n: usize| i32::try_from(n).unwrap_or(i32::MAX);
    Ok(Fold {
        reconciliation: Reconciliation {
            created: count(new_issues.len()),
            resolved: count(resolved),
            reopened: count(reopened_issues.len()),
            still_open: count(grouped.distinct.len() - new_issues.len() - reopened_issues.len()),
            issue_ids,
        },
        new_issues,
        reopened_issues,
    })
}

/// [`fold_in`] in a transaction of its own, committed — folded again, up to [`WRITE_ATTEMPTS`] times,
/// when an issue changed meanwhile, and then answering that conflict.
pub async fn fold(
    db: &Database,
    observation: &Observation,
    now: Instant,
) -> Result<Fold, FoldError> {
    let mut attempt = 1;
    loop {
        match crate::eviction::rerun_on_eviction_err(
            || fold_once(db, observation, now),
            |e| match e {
                FoldError::Storage(s) => Some(s),
                _ => None,
            },
        )
        .await
        {
            Err(conflict) if conflict.changed_meanwhile() && attempt < WRITE_ATTEMPTS => {
                tracing::info!(scan = observation.scan_id, attempt = attempt + 1, error = %conflict,
                    "an issue the scan folds changed meanwhile; folding again");
                attempt += 1;
            }
            outcome => return outcome,
        }
    }
}

/// One attempt, in a transaction of its own. A function rather than a block of the loop: a `?` in an
/// `on!` body returns from the function around it, which would leave the loop on the first conflict.
async fn fold_once(
    db: &Database,
    observation: &Observation,
    now: Instant,
) -> Result<Fold, FoldError> {
    on!(db, |pool, _engine| {
        let mut transaction = pool.begin().await?;
        // Dropped without a commit on failure: sqlx rolls it back.
        let fold = fold_in(&mut transaction, observation, now).await?;
        transaction.commit().await?;
        Ok(fold)
    })
}

/// [`fold_import_in`] in a transaction of its own, committed — folded again, up to
/// [`WRITE_ATTEMPTS`] times, when an issue changed meanwhile.
pub async fn fold_import(
    db: &Database,
    import: &ImportObservation,
    now: Instant,
) -> Result<Fold, FoldError> {
    let mut attempt = 1;
    loop {
        match crate::eviction::rerun_on_eviction_err(
            || fold_import_once(db, import, now),
            |e| match e {
                FoldError::Storage(s) => Some(s),
                _ => None,
            },
        )
        .await
        {
            Err(conflict) if conflict.changed_meanwhile() && attempt < WRITE_ATTEMPTS => {
                tracing::info!(source = %import.source, attempt = attempt + 1, error = %conflict,
                    "an issue the import folds changed meanwhile; folding again");
                attempt += 1;
            }
            outcome => return outcome,
        }
    }
}

async fn fold_import_once(
    db: &Database,
    import: &ImportObservation,
    now: Instant,
) -> Result<Fold, FoldError> {
    on!(db, |pool, _engine| {
        let mut transaction = pool.begin().await?;
        let fold = fold_import_in(&mut transaction, import, now).await?;
        transaction.commit().await?;
        Ok(fold)
    })
}

/// A target's issues, open and resolved, by id.
pub async fn of_target(db: &Database, target: ScanTarget) -> Result<Vec<Filed>, StorageError> {
    let rows: Vec<IssueRow> = on!(db, |pool, engine| {
        let sql = text!(
            "select {} from t_issue where {} = ? order by id",
            columns(engine),
            target_column(target)
        );
        sqlx::query_as::<_, IssueRow>(&engine.sql(&sql))
            .bind(target.id())
            .fetch_all(pool)
            .await?
    });
    rows.into_iter()
        .map(|row| Read::try_from(row).map(|read| read.filed))
        .collect()
}

/// An issue's triage history, oldest first.
pub async fn triage_history(
    db: &Database,
    issue_id: i64,
) -> Result<Vec<TriageEntry>, StorageError> {
    let rows: Vec<HistoryRow> = on!(db, |pool, engine| {
        sqlx::query_as::<_, HistoryRow>(&engine.sql(
        "select issue_id, from_status, to_status, justification, origin, occurred_at, previous_resolved_at, scan_id
           from t_issue_triage_event where issue_id = ? order by occurred_at, id",
    ))
    .bind(issue_id)
    .fetch_all(pool)
    .await?
    });
    rows.into_iter().map(TriageEntry::try_from).collect()
}

/// The fold's columns of `t_issue`, booleans read as integers.
fn columns(engine: Engine) -> SqlText {
    text!(
        "id, revision, repo_id, container_id, fingerprint, type, identifier, purl, package_name, package_version,
         file_path, line, {} as is_direct_dependency, severity, owasp_category, cwes, asvs_refs, source, epss_score, cvss_score,
         cvss_vector, fix_state, fix_versions, link, {} as is_kev, tool, tool_name, tool_version, description,
         suppressed_in_source, state, first_seen_at, last_seen_at, resolved_at, resolution_seconds, first_seen_scan_id,
         last_seen_scan_id, times_seen, triage_status, triage_justification, triaged_by, triaged_at, triage_rule_id", engine.flag("is_direct_dependency"), engine.flag("is_kev"))
}

/// The column naming the target — a constant, never a value.
const fn target_column(target: ScanTarget) -> &'static str {
    match target {
        ScanTarget::Repository(_) => "repo_id",
        ScanTarget::Container(_) => "container_id",
    }
}

use crate::marks as placeholders;

/// An issue as read, and the revision its write must name.
struct Read {
    filed: Filed,
    revision: i64,
}

#[derive(sqlx::FromRow)]
struct IssueRow {
    id: i64,
    revision: i64,
    repo_id: Option<i64>,
    container_id: Option<i64>,
    fingerprint: String,
    #[sqlx(rename = "type")]
    kind: String,
    identifier: Option<String>,
    purl: Option<String>,
    package_name: Option<String>,
    package_version: Option<String>,
    file_path: Option<String>,
    line: Option<i32>,
    is_direct_dependency: Option<i64>,
    severity: Option<String>,
    owasp_category: Option<String>,
    cwes: Option<String>,
    asvs_refs: Option<String>,
    source: Option<String>,
    epss_score: Option<f64>,
    cvss_score: Option<f64>,
    cvss_vector: Option<String>,
    fix_state: Option<String>,
    fix_versions: Option<String>,
    link: Option<String>,
    is_kev: i64,
    tool: Option<String>,
    tool_name: Option<String>,
    tool_version: Option<String>,
    description: Option<String>,
    suppressed_in_source: Option<String>,
    state: String,
    first_seen_at: OffsetDateTime,
    last_seen_at: OffsetDateTime,
    resolved_at: Option<OffsetDateTime>,
    resolution_seconds: Option<i64>,
    first_seen_scan_id: Option<i64>,
    last_seen_scan_id: Option<i64>,
    times_seen: i32,
    triage_status: String,
    triage_justification: Option<String>,
    triaged_by: Option<String>,
    triaged_at: Option<OffsetDateTime>,
    triage_rule_id: Option<i64>,
}

impl TryFrom<IssueRow> for Read {
    type Error = StorageError;

    fn try_from(row: IssueRow) -> Result<Self, StorageError> {
        let corrupt = |what: &str, value: &str| {
            StorageError::Corrupt(format!("issue {}: {what} {value:?}", row.id))
        };
        let target = ScanTarget::of_columns(row.repo_id, row.container_id)
            .ok_or_else(|| corrupt("belongs to no target", ""))?;
        let kind = FindingType::from_wire(&row.kind).ok_or_else(|| corrupt("type", &row.kind))?;
        let state =
            IssueState::from_wire(&row.state).ok_or_else(|| corrupt("state", &row.state))?;
        // A blank status is read as under review, as Java's history reads it; an unknown one is
        // reported rather than guessed — a guessed triage is a decision nobody took.
        let status = if row.triage_status.trim().is_empty() {
            TriageStatus::UnderReview
        } else {
            TriageStatus::from_wire(&row.triage_status)
                .ok_or_else(|| corrupt("triage status", &row.triage_status))?
        };
        Ok(Self {
            revision: row.revision,
            filed: Filed {
                id: row.id,
                issue: Issue {
                    target,
                    fingerprint: row.fingerprint,
                    kind,
                    identifier: row.identifier,
                    purl: row.purl,
                    package_name: row.package_name,
                    package_version: row.package_version,
                    file_path: row.file_path,
                    line: row.line,
                    direct_dependency: row.is_direct_dependency.map(flag),
                    severity: Severity::lenient(row.severity.as_deref()),
                    owasp_category: row.owasp_category,
                    cwes: row.cwes,
                    asvs_refs: row.asvs_refs,
                    source: row.source,
                    epss_score: row.epss_score,
                    cvss_score: row.cvss_score,
                    cvss_vector: row.cvss_vector,
                    fix_state: row.fix_state,
                    fix_versions: row.fix_versions,
                    link: row.link,
                    kev: flag(row.is_kev),
                    tool: row.tool,
                    tool_name: row.tool_name,
                    tool_version: row.tool_version,
                    description: row.description,
                    suppressed_in_source: row.suppressed_in_source,
                    state,
                    first_seen_at: row.first_seen_at.into(),
                    last_seen_at: row.last_seen_at.into(),
                    resolved_at: row.resolved_at.map(Instant::from),
                    resolution_seconds: row.resolution_seconds,
                    first_seen_scan_id: row.first_seen_scan_id,
                    last_seen_scan_id: row.last_seen_scan_id,
                    times_seen: row.times_seen,
                    triage: Triage {
                        status,
                        justification: row.triage_justification,
                        triaged_by: row.triaged_by,
                        triaged_at: row.triaged_at.map(Instant::from),
                        rule_id: row.triage_rule_id,
                    },
                },
            },
        })
    }
}

/// The issues already filed under these fingerprints, a batch at a time. Not narrowed by target: the
/// fingerprint holds the target, and is unique (`uq_issue_fingerprint`).
async fn read_by_fingerprints(
    tx: &mut InTransaction<'_, '_>,
    fingerprints: &[&str],
) -> Result<HashMap<String, Read>, FoldError> {
    let mut found = HashMap::with_capacity(fingerprints.len());
    if fingerprints.is_empty() {
        return Ok(found);
    }
    for batch in fingerprints.chunks(FINGERPRINT_BATCH) {
        let rows: Vec<IssueRow> = within!(tx, |conn, engine| {
            let sql = text!(
                "select {} from t_issue where fingerprint in ({})",
                columns(engine),
                placeholders(batch.len())
            );
            let text = engine.sql(&sql);
            let mut query = sqlx::query_as::<_, IssueRow>(&text);
            for fingerprint in batch {
                query = query.bind(*fingerprint);
            }
            query.fetch_all(&mut *conn).await?
        });
        for row in rows {
            let read = Read::try_from(row)?;
            found
                .entry(read.filed.issue.fingerprint.clone())
                .or_insert(read);
        }
    }
    Ok(found)
}

const INSERT: &str = "insert into t_issue (repo_id, container_id, fingerprint, type, identifier, purl, package_name,
        package_version, file_path, line, is_direct_dependency, severity, owasp_category, cwes, asvs_refs, source, epss_score,
        cvss_score, cvss_vector, fix_state, fix_versions, link, is_kev, tool, tool_name, tool_version, description,
        state, first_seen_at, last_seen_at, first_seen_scan_id, last_seen_scan_id, times_seen, triage_status,
        import_source, suppressed_in_source, reachability, revision)
    values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'UNKNOWN', 0)";

/// The binds of [`INSERT`], the same on both engines.
macro_rules! bind_new {
    ($query:expr, $issue:expr, $target:expr, $import_source:expr) => {{
        let issue: &Issue = $issue;
        let (repo, container) = match $target {
            ScanTarget::Repository(id) => (Some(id.0), None),
            ScanTarget::Container(id) => (None, Some(id.0)),
        };
        $query
            .bind(repo)
            .bind(container)
            .bind(&issue.fingerprint)
            .bind(issue.kind.wire_name())
            .bind(&issue.identifier)
            .bind(&issue.purl)
            .bind(&issue.package_name)
            .bind(&issue.package_version)
            .bind(&issue.file_path)
            .bind(issue.line)
            .bind(issue.direct_dependency)
            .bind(issue.severity.wire_name())
            .bind(&issue.owasp_category)
            .bind(&issue.cwes)
            .bind(&issue.asvs_refs)
            .bind(&issue.source)
            .bind(issue.epss_score)
            .bind(issue.cvss_score)
            .bind(&issue.cvss_vector)
            .bind(&issue.fix_state)
            .bind(&issue.fix_versions)
            .bind(&issue.link)
            .bind(issue.kev)
            .bind(&issue.tool)
            .bind(&issue.tool_name)
            .bind(&issue.tool_version)
            .bind(&issue.description)
            .bind(issue.state.wire_name())
            .bind(issue.first_seen_at.offset_date_time())
            .bind(issue.last_seen_at.offset_date_time())
            .bind(issue.first_seen_scan_id)
            .bind(issue.last_seen_scan_id)
            .bind(issue.times_seen)
            .bind(issue.triage.status.wire_name())
            .bind($import_source)
            .bind(&issue.suppressed_in_source)
    }};
}

/// Files a new issue; its id — `last_insert_id` on MySQL, `returning id` on PostgreSQL.
async fn insert(
    tx: &mut InTransaction<'_, '_>,
    issue: &Issue,
    import_source: Option<&str>,
) -> Result<i64, FoldError> {
    let created_meanwhile = |error: sqlx::Error| match error.as_database_error() {
        Some(database) if database.is_unique_violation() => FoldError::IssueCreated {
            fingerprint: issue.fingerprint.clone(),
        },
        _ => FoldError::from(error),
    };
    match tx {
        InTransaction::MySql(transaction) => {
            let done = bind_new!(sqlx::query(INSERT), issue, issue.target, import_source)
                .execute(&mut ***transaction)
                .await
                .map_err(created_meanwhile)?;
            i64::try_from(done.last_insert_id())
                .map_err(|_| StorageError::Corrupt("an issue id past i64".to_owned()).into())
        }
        InTransaction::Postgres(transaction) => {
            let sql = text!("{} returning id", Engine::Postgres.sql(INSERT));
            bind_new!(
                sqlx::query_scalar::<_, i64>(&crate::Engine::Postgres.sql(&sql)),
                issue,
                issue.target,
                import_source
            )
            .fetch_one(&mut ***transaction)
            .await
            .map_err(created_meanwhile)
        }
    }
}

/// Writes back an issue seen again, if nobody wrote it since it was read.
async fn update_seen(
    tx: &mut InTransaction<'_, '_>,
    filed: &Filed,
    revision: i64,
    import_source: Option<&str>,
) -> Result<(), FoldError> {
    let issue = &filed.issue;
    let updated = within!(tx, |conn, engine| {
        sqlx::query(&engine.sql(
        "update t_issue set package_version = ?, line = ?, is_direct_dependency = ?, severity = ?, owasp_category = ?,
                cwes = ?, asvs_refs = ?,
                source = ?, epss_score = ?, cvss_score = ?, cvss_vector = ?, fix_state = ?, fix_versions = ?, link = ?,
                is_kev = ?, tool_name = ?, tool_version = ?, description = ?, suppressed_in_source = ?, state = ?,
                last_seen_at = ?,
                last_seen_scan_id = ?, times_seen = ?, resolved_at = ?, resolution_seconds = ?, triage_status = ?,
                triage_justification = ?, triaged_by = ?, triaged_at = ?,
                import_source = coalesce(?, import_source), revision = revision + 1
          where id = ? and revision = ?",
    ))
    .bind(&issue.package_version)
    .bind(issue.line)
    .bind(issue.direct_dependency)
    .bind(issue.severity.wire_name())
    .bind(&issue.owasp_category)
    .bind(&issue.cwes)
    .bind(&issue.asvs_refs)
    .bind(&issue.source)
    .bind(issue.epss_score)
    .bind(issue.cvss_score)
    .bind(&issue.cvss_vector)
    .bind(&issue.fix_state)
    .bind(&issue.fix_versions)
    .bind(&issue.link)
    .bind(issue.kev)
    .bind(&issue.tool_name)
    .bind(&issue.tool_version)
    .bind(&issue.description)
    .bind(&issue.suppressed_in_source)
    .bind(issue.state.wire_name())
    .bind(issue.last_seen_at.offset_date_time())
    .bind(issue.last_seen_scan_id)
    .bind(issue.times_seen)
    .bind(issue.resolved_at.map(Instant::offset_date_time))
    .bind(issue.resolution_seconds)
    .bind(issue.triage.status.wire_name())
    .bind(&issue.triage.justification)
    .bind(&issue.triage.triaged_by)
    .bind(issue.triage.triaged_at.map(Instant::offset_date_time))
    // A scan leaves the source that last imported the issue; an import names itself (Java sets it only
    // when non-null).
    .bind(import_source)
    .bind(filed.id)
    .bind(revision)
    .execute(&mut *conn)
    .await?
    .rows_affected()
    });
    written(updated, filed.id)
}

/// One row, or somebody wrote the issue since it was read. The revision always moves, so MySQL's
/// affected-rows count (changed rows, not matched ones) is one exactly when the row matched.
fn written(updated: u64, issue_id: i64) -> Result<(), FoldError> {
    if updated == 1 {
        Ok(())
    } else {
        Err(FoldError::IssueChanged { issue_id })
    }
}

async fn insert_history(
    tx: &mut InTransaction<'_, '_>,
    entry: &TriageEntry,
) -> Result<(), FoldError> {
    within!(tx, |conn, engine| {
        sqlx::query(&engine.sql(
        "insert into t_issue_triage_event (issue_id, from_status, to_status, justification, origin, occurred_at,
                                           previous_resolved_at, scan_id)
         values (?, ?, ?, ?, ?, ?, ?, ?)",
    ))
    .bind(entry.issue_id)
    .bind(entry.from_status.wire_name())
    .bind(entry.to_status.wire_name())
    .bind(&entry.justification)
    .bind(entry.origin.wire_name())
    .bind(entry.occurred_at.offset_date_time())
    .bind(entry.previous_resolved_at.map(Instant::offset_date_time))
    .bind(entry.scan_id)
    .execute(&mut *conn)
    .await
    .map(drop)
    })?;
    Ok(())
}

#[derive(sqlx::FromRow)]
struct OpenRow {
    id: i64,
    revision: i64,
    fingerprint: String,
    first_seen_at: OffsetDateTime,
}

/// Resolves the target's open issues this scan did not see again — **only** of the types it looked
/// at, and of the tools that reported; nothing when it looked at nothing (decision 0007). A type
/// nobody looked at keeps its issues: "no secret findings because nobody looked" must not read as
/// "the secrets scanner ran and found nothing".
async fn resolve_disappeared(
    tx: &mut InTransaction<'_, '_>,
    target: ScanTarget,
    scope: &ResolutionScope<'_>,
    seen: &HashSet<&str>,
    now: Instant,
) -> Result<usize, FoldError> {
    if scope.is_empty() {
        return Ok(0);
    }
    let mut open: Vec<OpenRow> = Vec::new();
    if !scope.types.is_empty() {
        let types: Vec<&str> = scope.types.iter().map(|kind| kind.wire_name()).collect();
        open.extend(open_of(tx, target, &types, None).await?);
    }
    if !scope.tools.is_empty() {
        let tool_scoped: Vec<&str> = ResolutionScope::tool_scoped_types()
            .iter()
            .map(|kind| kind.wire_name())
            .collect();
        for tools in scope.tools.chunks(FINGERPRINT_BATCH) {
            open.extend(open_of(tx, target, &tool_scoped, Some(tools)).await?);
        }
    }
    let mut resolved = 0;
    for row in open
        .iter()
        .filter(|row| !seen.contains(row.fingerprint.as_str()))
    {
        resolve(tx, row, now).await?;
        resolved += 1;
    }
    Ok(resolved)
}

/// The target's open issues of `types` — and, given tools, of those tools only. Both lists are
/// non-empty: the caller's `if`s hold that, since an empty `in ()` is refused or, worse, read as
/// "any" by some engines.
async fn open_of(
    tx: &mut InTransaction<'_, '_>,
    target: ScanTarget,
    types: &[&str],
    tools: Option<&[&str]>,
) -> Result<Vec<OpenRow>, FoldError> {
    let tool_filter = tools.map_or_else(SqlText::new, |tools| {
        text!(" and tool in ({})", placeholders(tools.len()))
    });
    let sql = text!(
        "select id, revision, fingerprint, first_seen_at from t_issue
          where state = 'open' and {} = ? and type in ({}){tool_filter}
          order by id",
        target_column(target),
        placeholders(types.len()),
        tool_filter
    );
    Ok(within!(tx, |conn, engine| {
        let text = engine.sql(&sql);
        let mut query = sqlx::query_as::<_, OpenRow>(&text).bind(target.id());
        for kind in types {
            query = query.bind(*kind);
        }
        for tool in tools.unwrap_or_default() {
            query = query.bind(*tool);
        }
        query.fetch_all(&mut *conn).await?
    }))
}

/// Java's `IssueEntity.resolveAt`, written: the state, the instant and the duration together.
async fn resolve(
    tx: &mut InTransaction<'_, '_>,
    row: &OpenRow,
    now: Instant,
) -> Result<(), FoldError> {
    let seconds = resolution_seconds(row.first_seen_at.into(), now);
    let updated = within!(tx, |conn, engine| {
        sqlx::query(&engine.sql(
        "update t_issue set state = ?, resolved_at = ?, resolution_seconds = ?, revision = revision + 1
          where id = ? and revision = ?",
    ))
    .bind(IssueState::Resolved.wire_name())
    .bind(now.offset_date_time())
    .bind(seconds)
    .bind(row.id)
    .bind(row.revision)
    .execute(&mut *conn)
    .await?
    .rows_affected()
    });
    written(updated, row.id)
}

#[derive(sqlx::FromRow)]
struct HistoryRow {
    issue_id: i64,
    from_status: String,
    to_status: String,
    justification: Option<String>,
    origin: String,
    occurred_at: OffsetDateTime,
    previous_resolved_at: Option<OffsetDateTime>,
    scan_id: Option<i64>,
}

impl TryFrom<HistoryRow> for TriageEntry {
    type Error = StorageError;

    fn try_from(row: HistoryRow) -> Result<Self, StorageError> {
        let corrupt = |what: &str, value: &str| {
            StorageError::Corrupt(format!(
                "triage entry of issue {}: {what} {value:?}",
                row.issue_id
            ))
        };
        Ok(Self {
            issue_id: row.issue_id,
            from_status: TriageStatus::from_wire(&row.from_status)
                .ok_or_else(|| corrupt("from status", &row.from_status))?,
            to_status: TriageStatus::from_wire(&row.to_status)
                .ok_or_else(|| corrupt("to status", &row.to_status))?,
            justification: row.justification,
            origin: TriageOrigin::from_wire(&row.origin)
                .ok_or_else(|| corrupt("origin", &row.origin))?,
            occurred_at: row.occurred_at.into(),
            previous_resolved_at: row.previous_resolved_at.map(Instant::from),
            scan_id: row.scan_id,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Busy;

    #[test]
    fn pool_timeout_maps_to_busy_rather_than_database_error() {
        let error = FoldError::from(sqlx::Error::PoolTimedOut);
        assert!(
            matches!(
                error,
                FoldError::Storage(StorageError::Busy(Busy::PoolExhausted, _))
            ),
            "expected Busy(PoolExhausted), got {error:?}"
        );
    }
}
