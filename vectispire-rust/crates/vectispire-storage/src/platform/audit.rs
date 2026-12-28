//! The audit log (`t_audit_log`) and its chain — Java's `AuditLogService` and its query service.
//!
//! **One writer at a time, across instances.** Each append takes `t_audit_chain_head`'s single row
//! `for update` before reading the head, so two instances never chain onto the same predecessor,
//! and dates the entry after that head, so the chain order is the timestamp order whatever the
//! clocks of the instances say. Same statements on both engines.

use crate::SqlText;
use crate::text;
use crate::{Database, InTransaction, Result, StorageError, is_lock_failure, on, within};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration as Pause;
use uuid::Uuid;
use vectispire_domain::audit::{AuditOperation, Entry, VerifiableEntry, compute_entry_hash};
use vectispire_domain::audit_mirror::MirroredEntry;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::siem::{AuditedEntry, CefEvent, SecurityEventType};
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_kernel::text::{java_strip, truncate_utf16};

const TEXT_COLUMN: usize = 255;
const ADDRESS_COLUMN: usize = 64;
/// Java's back-off on a lock timeout or a deadlock.
const LOCK_BACKOFF_MS: [u64; 5] = [50, 100, 200, 400, 800];

/// What is recorded.
#[derive(Debug, Clone)]
pub struct Record {
    pub operation: AuditOperation,
    /// Stored as Java stores `String.valueOf(resourceId)` — an absent id is the text `"null"`.
    pub resource_id: Option<String>,
    pub description: String,
    pub user_id: Option<String>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    /// The security event this entry signals beyond its operation's own — Java's `SiemEvents`.
    pub signal: Option<SecurityEventType>,
    /// The entry's id when the caller chose it beforehand — an erasure's, which the entries it
    /// pseudonymised already name (`crate::erasure`); a new one otherwise.
    pub id: Option<Uuid>,
}

impl Record {
    #[must_use]
    pub fn new(
        operation: AuditOperation,
        resource_id: impl Into<String>,
        description: impl Into<String>,
    ) -> Self {
        Self {
            operation,
            resource_id: Some(resource_id.into()),
            description: description.into(),
            user_id: None,
            ip_address: None,
            user_agent: None,
            signal: None,
            id: None,
        }
    }

    /// Written under `id`, chosen beforehand.
    #[must_use]
    pub const fn with_id(mut self, id: Uuid) -> Self {
        self.id = Some(id);
        self
    }

    /// Signals `event` to the SIEM with this entry, in its transaction.
    #[must_use]
    pub const fn signalling(mut self, event: SecurityEventType) -> Self {
        self.signal = Some(event);
        self
    }

    #[must_use]
    pub fn by(mut self, user_id: impl Into<String>) -> Self {
        self.user_id = Some(user_id.into());
        self
    }

    #[must_use]
    pub fn from_client(mut self, ip_address: Option<String>, user_agent: Option<String>) -> Self {
        self.ip_address = ip_address;
        self.user_agent = user_agent;
        self
    }
}

/// An entry written in an action's own transaction (`t_audit_held`, V19) and not chained yet.
///
/// **The action and its entry commit together, or neither does.** The chain is appended under one lock across
/// instances; taken inside the action's transaction it would line every governance action up behind every
/// other. Written after the commit, as before, a process stopped in between left an approval with no trace (RC 1
/// review, A-4). So the entry is held with the action, chained right after the commit
/// ([`AuditWriter::chain_held`]) and, if the process stopped first, by the next pass of the `audit-held` job
/// ([`AuditWriter::chain_waiting`]). Moving it deletes the row in the chain's transaction: chained once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "a held entry is chained once the action's transaction has committed"]
pub struct Held(pub Uuid);

/// A governance write's result and the audit entries it held in its transaction ([`Held`]), to hand to
/// [`AuditWriter::chain_all_held`] now that it has committed.
#[derive(Debug)]
#[must_use = "the held entries are chained once the write has committed"]
pub struct Audited<T> {
    pub value: T,
    pub held: Vec<Held>,
}

/// Holds `record` in the caller's transaction ([`Held`]).
pub(crate) async fn hold(
    tx: &mut InTransaction<'_, '_>,
    record: &Record,
    now: Instant,
) -> Result<Held> {
    let id = record.id.unwrap_or_else(Uuid::new_v4);
    within!(tx, |connection, engine| {
        sqlx::query(&engine.sql(
            "insert into t_audit_held (id, held_at, operation_type, resource_id, description, user_id,
                                       ip_address, user_agent, security_event)
             values (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ))
        .bind(id.to_string())
        .bind(now.offset_date_time())
        .bind(record.operation.wire_name())
        .bind(&record.resource_id)
        .bind(&record.description)
        .bind(&record.user_id)
        .bind(&record.ip_address)
        .bind(&record.user_agent)
        .bind(record.signal.map(SecurityEventType::wire_name))
        .execute(&mut *connection)
        .await?;
    });
    Ok(Held(id))
}

/// Holds every record, in order.
pub(crate) async fn hold_all(
    tx: &mut InTransaction<'_, '_>,
    records: &[Record],
    now: Instant,
) -> Result<Vec<Held>> {
    let mut held = Vec::with_capacity(records.len());
    for record in records {
        held.push(hold(tx, record, now).await?);
    }
    Ok(held)
}

#[derive(sqlx::FromRow)]
struct HeldRow {
    operation_type: String,
    resource_id: Option<String>,
    description: String,
    user_id: Option<String>,
    ip_address: Option<String>,
    user_agent: Option<String>,
    security_event: Option<String>,
}

impl HeldRow {
    /// The record as it was held. A vocabulary this binary does not know is refused, not guessed: the row
    /// stays, and the job says which one at every pass until a binary that knows it chains it.
    fn record(self, held: Held) -> Result<Record> {
        let unknown = |what: &str, value: &str| {
            StorageError::Corrupt(format!(
                "the held audit entry {} names the {what} {value:?}, which this version does not know",
                held.0
            ))
        };
        let operation = AuditOperation::from_wire(&self.operation_type)
            .ok_or_else(|| unknown("operation", &self.operation_type))?;
        let signal = self
            .security_event
            .map(|event| {
                SecurityEventType::from_wire(&event).ok_or_else(|| unknown("event", &event))
            })
            .transpose()?;
        Ok(Record {
            operation,
            resource_id: self.resource_id,
            description: self.description,
            user_id: self.user_id,
            ip_address: self.ip_address,
            user_agent: self.user_agent,
            signal,
            id: Some(held.0),
        })
    }
}

/// What an append writes: a record given now, or one an action held in its transaction.
#[derive(Debug, Clone)]
enum Source {
    Given(Record),
    Held(Held),
}

/// The SIEM event an entry raises, built from the values stored (the record's own resource id, not
/// the column's `"null"`): an operation that signals one, or the record's explicit signal.
fn siem_event(record: &Record, entry: &Entry) -> Option<CefEvent> {
    let audited = AuditedEntry {
        operation: record.operation,
        resource_id: record.resource_id.as_deref(),
        description: entry.description.as_deref(),
        user_id: entry.user_id.as_deref(),
        ip_address: entry.ip_address.as_deref(),
        user_agent: entry.user_agent.as_deref(),
    };
    CefEvent::of_audit_entry(&audited, record.signal, entry.timestamp?)
}

/// Where each entry is copied outside the database — Java's `AuditMirror` (`VECTISPIRE_AUDIT_MIRROR`).
/// **Must not fail the entry**: the action it describes has happened. `false` when the line could not be
/// written; the verification then reports the entry as missing from the mirror, which is what happened.
pub trait Mirror: std::fmt::Debug + Send + Sync {
    fn append(&self, entry: &MirroredEntry) -> bool;
}

/// A line to mirror, and who waits for it to be written.
type MirrorLine = (MirroredEntry, tokio::sync::oneshot::Sender<bool>);

/// The writer. One per process: it holds the last instant it issued, so two entries of one process never
/// share a millisecond. Cheap to clone — every clone is the same writer.
///
/// **An append cannot be cancelled half-way.** Each one runs in a task of its own, which the caller awaits:
/// a handler dropped because its client went away, or a background job aborted at shutdown, stops waiting
/// and the entry is still written. Before, the entry's transaction was dropped at whatever await the
/// cancellation reached — the action committed, its audit entry rolled back, and nothing logged.
#[derive(Debug, Clone)]
pub struct AuditWriter(Arc<Writer>);

#[derive(Debug)]
struct Writer {
    last_issued_ms: AtomicI64,
    /// Every append's task, so that a stopping process waits for the entries still being written
    /// ([`AuditWriter::tasks`]): a task of the runtime is dropped with it, and the entry with the task.
    tasks: tokio_util::task::TaskTracker,
    /// Chosen once, at start: "some entries are mirrored" is not a state anybody can verify. The lines go to
    /// one thread, in the order they are sent ([`AuditWriter::mirrored`]).
    mirror: Option<std::sync::mpsc::Sender<MirrorLine>>,
}

impl Default for AuditWriter {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(sqlx::FromRow)]
struct Head {
    entry_hash: Option<String>,
    #[sqlx(try_from = "time::OffsetDateTime")]
    timestamp: Instant,
}

impl AuditWriter {
    #[must_use]
    pub fn new() -> Self {
        Self::tracked(tokio_util::task::TaskTracker::new(), None)
    }

    /// A writer that copies every entry to `mirror` too — on a thread of its own, one line after the other
    /// in the order the entries committed; the thread ends with the last clone of the writer.
    #[must_use]
    pub fn mirrored(mirror: Arc<dyn Mirror>) -> Self {
        Self::tracked(tokio_util::task::TaskTracker::new(), Some(mirror))
    }

    /// A writer whose appends run as tasks of `tasks` — the process's, which its shutdown closes and waits
    /// for — mirrored to `mirror` when there is one.
    #[must_use]
    pub fn tracked(tasks: tokio_util::task::TaskTracker, mirror: Option<Arc<dyn Mirror>>) -> Self {
        let Some(mirror) = mirror else {
            return Self(Arc::new(Writer {
                last_issued_ms: AtomicI64::new(i64::MIN),
                tasks,
                mirror: None,
            }));
        };
        let (lines, queue) = std::sync::mpsc::channel::<MirrorLine>();
        let spawned = std::thread::Builder::new()
            .name("audit-mirror".to_owned())
            .spawn(move || {
                for (line, written) in queue {
                    let _ = written.send(mirror.append(&line));
                }
            });
        let mirror = match spawned {
            Ok(_) => Some(lines),
            Err(error) => {
                // Said at start, at error level, and every entry then reported missing from the mirror by
                // the verification — never a mirror silently skipped.
                tracing::error!(%error, "the audit mirror's thread could not be started");
                let (orphan, _) = std::sync::mpsc::channel();
                Some(orphan)
            }
        };
        Self(Arc::new(Writer {
            last_issued_ms: AtomicI64::new(i64::MIN),
            tasks,
            mirror,
        }))
    }

    /// The tracker every append runs under: closed and waited for by the process's shutdown.
    #[must_use]
    pub fn tasks(&self) -> &tokio_util::task::TaskTracker {
        &self.0.tasks
    }

    /// Whether a mirror is configured — what the verification and the compliance summary report.
    #[must_use]
    pub fn has_mirror(&self) -> bool {
        self.0.mirror.is_some()
    }

    /// **Mirrored after the entry's transaction commits**, and outside `t_audit_chain_head`'s lock: a file
    /// write held under the lock serialised every audited action of every instance behind one disk. Java
    /// wrote the line before its commit, so a commit that failed left a line the table never kept — read
    /// by the verification as an entry *deleted from the table*, a tampering alarm for a rollback. After
    /// the commit, the only gap is a process killed between the two, which the verification reports for
    /// what it is: an entry missing from the mirror. The comparison is a multiset, so the order of the
    /// lines does not enter it; they are written in the order sent all the same.
    async fn mirror(&self, line: MirroredEntry) {
        let Some(lines) = &self.0.mirror else {
            return;
        };
        let id = line.id.clone();
        let (written, ack) = tokio::sync::oneshot::channel();
        let written = lines.send((line, written)).is_ok() && ack.await.unwrap_or(false);
        if !written {
            tracing::error!(entry = %id, "an audit entry is in the table but not in the mirror");
        }
    }

    /// Records and never fails the caller: an audit entry that cannot be written is logged at
    /// error level, because the action it describes has already happened. A log that stops
    /// recording silently is worse than one that stops loudly.
    pub async fn record(&self, db: &Database, record: Record, now: Instant) {
        let operation = record.operation;
        if let Err(failure) = self.append(db, &record, now).await {
            tracing::error!(%operation, error = %failure, "audit entry could not be written");
        }
    }

    /// Appends, retrying on a lock timeout or a deadlock; the entry's id. Runs in a task of its own, tracked
    /// ([`Self::tasks`]): the caller may stop waiting, the entry is written all the same, and a stopping
    /// process waits for it.
    pub async fn append(&self, db: &Database, record: &Record, now: Instant) -> Result<Uuid> {
        self.spawned(db, Source::Given(record.clone()), now)
            .await?
            .ok_or_else(|| StorageError::Corrupt("a given audit entry was not written".to_owned()))
    }

    /// Chains an entry `held` in an action's transaction, once that transaction has committed; its id, or
    /// `None` when another instance or the job chained it first. **Never fails the caller**, like
    /// [`Self::record`]: the action has happened, and a held entry the call could not move stays held for the
    /// job's next pass, which says so if it cannot either.
    pub async fn chain_held(&self, db: &Database, held: Held, now: Instant) -> Option<Uuid> {
        match self.try_chain_held(db, held, now).await {
            Ok(chained) => chained,
            Err(failure) => {
                tracing::error!(entry = %held.0, error = %failure, "a held audit entry could not be chained yet; the audit-held job will retry");
                None
            }
        }
    }

    /// [`Self::chain_held`], its failure answered — for a caller that reports it, the command line's.
    ///
    /// # Errors
    /// The chain could not be written; the entry stays held.
    pub async fn try_chain_held(
        &self,
        db: &Database,
        held: Held,
        now: Instant,
    ) -> Result<Option<Uuid>> {
        self.spawned(db, Source::Held(held), now).await
    }

    /// Every entry in `held`, in order ([`Self::chain_held`]).
    pub async fn chain_all_held(&self, db: &Database, held: &[Held], now: Instant) {
        for entry in held {
            self.chain_held(db, *entry, now).await;
        }
    }

    /// The entries held longer than `grace` — their actions' processes stopped before chaining them, or the
    /// chain refused them — chained oldest first, at most `limit`; how many were chained. The first failure
    /// ends the pass: the next entry would meet the same lock or the same database.
    pub async fn chain_waiting(
        &self,
        db: &Database,
        now: Instant,
        grace: Duration,
        limit: i64,
    ) -> Result<usize> {
        let waiting = held_before(db, now - grace, limit).await?;
        let mut chained = 0;
        for held in waiting {
            if self.spawned(db, Source::Held(held), now).await?.is_some() {
                chained += 1;
            }
        }
        Ok(chained)
    }

    /// Runs the append in a task of its own, tracked ([`Self::tasks`]).
    async fn spawned(&self, db: &Database, source: Source, now: Instant) -> Result<Option<Uuid>> {
        let (writer, db) = (self.clone(), db.clone());
        let tasks = self.0.tasks.clone();
        tasks
            .spawn(async move { writer.append_now(&db, &source, now).await })
            .await
            .map_err(|failure| {
                StorageError::Corrupt(format!(
                    "the audit entry's task ended without an answer: {failure}"
                ))
            })?
    }

    async fn append_now(
        &self,
        db: &Database,
        record: &Source,
        now: Instant,
    ) -> Result<Option<Uuid>> {
        match self.append_with(db, record, now, true).await {
            Ok(written) => Ok(written.map(|(id, _)| id)),
            // Lock failures were retried; anything else is the event's write failing the entry's
            // transaction. The entry is the record and is written alone, then the event apart —
            // Java's order: a SIEM that cannot be told must not cost the audit log its entry.
            Err(StorageError::Database(error)) if !is_lock_failure(&error) => {
                tracing::warn!(%error, "an audit entry and its SIEM event could not be written together; the entry is written alone");
                let Some((id, event)) = self.append_with(db, record, now, false).await? else {
                    return Ok(None);
                };
                if let Some(event) = event
                    && let Err(failure) = crate::siem::queue(db, &event, now).await
                {
                    tracing::error!(%failure, "the SIEM event of an audit entry could not be queued");
                }
                Ok(Some(id))
            }
            Err(other) => Err(other),
        }
    }

    async fn append_with(
        &self,
        db: &Database,
        record: &Source,
        now: Instant,
        signalled: bool,
    ) -> Result<Option<(Uuid, Option<CefEvent>)>> {
        let mut attempt = 0;
        loop {
            match self.write(db, record, now, signalled).await {
                Err(StorageError::Database(error))
                    if is_lock_failure(&error) && attempt < LOCK_BACKOFF_MS.len() =>
                {
                    tokio::time::sleep(Pause::from_millis(LOCK_BACKOFF_MS[attempt])).await;
                    attempt += 1;
                }
                Ok(Some((id, event, line))) => {
                    // Committed, the chain's lock released: the file is written now.
                    self.mirror(line).await;
                    return Ok(Some((id, event)));
                }
                Ok(None) => return Ok(None),
                Err(failure) => return Err(failure),
            }
        }
    }

    async fn write(
        &self,
        db: &Database,
        source: &Source,
        now: Instant,
        signalled: bool,
    ) -> Result<Option<(Uuid, Option<CefEvent>, MirroredEntry)>> {
        let candidate = self.monotonic(now);
        on!(db, |pool, engine| {
            let mut transaction = pool.begin().await?;
            let locked: Option<i32> =
                sqlx::query_scalar("select id from t_audit_chain_head where id = 1 for update")
                    .fetch_optional(&mut *transaction)
                    .await?;
            if locked.is_none() {
                return Err(StorageError::Corrupt(
                    "t_audit_chain_head has lost its row: audit entries are not written without the chain's lock".to_owned(),
                ));
            }
            // A held entry is read and deleted under the chain's lock, in the transaction that chains it: two
            // instances, or the job and the action's own call, move it once. Gone already, nothing is written.
            let from_held;
            let record = match source {
                Source::Given(record) => record,
                Source::Held(held) => {
                    let row: Option<HeldRow> = sqlx::query_as(&engine.sql(
                        "select operation_type, resource_id, description, user_id, ip_address, user_agent,
                                security_event
                         from t_audit_held where id = ?",
                    ))
                    .bind(held.0.to_string())
                    .fetch_optional(&mut *transaction)
                    .await?;
                    let Some(row) = row else {
                        return Ok(None);
                    };
                    sqlx::query(&engine.sql("delete from t_audit_held where id = ?"))
                        .bind(held.0.to_string())
                        .execute(&mut *transaction)
                        .await?;
                    from_held = row.record(*held)?;
                    &from_held
                }
            };
            let id = record.id.unwrap_or_else(Uuid::new_v4);
            let head = sqlx::query_as::<_, Head>(&engine.sql(
                "select entry_hash, `timestamp` from t_audit_log order by `timestamp` desc, id desc limit 1",
            ))
            .fetch_optional(&mut *transaction)
            .await?;
            // **An erasure's entry seals everything erased so far** (`audit::erased_state_seal`), read here,
            // under the chain's lock and after the erasure committed: the order of the seals is then the
            // order of the entries, and the newest one is of the state every erasure before it left. Computed
            // in the deletion's own transaction, two deletions that crossed would each have sealed a state
            // without the other's entries, and whichever entry was appended last would have been wrong.
            let sealed;
            let record = if record.operation == vectispire_domain::audit::ERASURE_OPERATION {
                let erased: Vec<StoredEntry> = sqlx::query_as(&engine.sql(&text!(
                    "select {COLUMNS} from t_audit_log where erased_by is not null",
                    COLUMNS
                )))
                .fetch_all(&mut *transaction)
                .await?;
                let erased: Vec<_> = erased.iter().map(StoredEntry::verifiable).collect();
                sealed = Record {
                    description: vectispire_domain::audit::sealed(
                        &record.description,
                        &vectispire_domain::audit::erased_state_seal(&erased),
                        TEXT_COLUMN,
                    ),
                    ..record.clone()
                };
                &sealed
            } else {
                record
            };
            let (entry, hash) = chained(record, head, candidate);
            sqlx::query(&engine.sql(
                "insert into t_audit_log (id, description, operation_type, resource_id, `timestamp`, user_id, ip_address,
                                          user_agent, previous_hash, entry_hash)
                 values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ))
            .bind(id.to_string())
            .bind(&entry.description)
            .bind(&entry.operation_type)
            .bind(&entry.resource_id)
            .bind(entry.timestamp.map(Instant::offset_date_time))
            .bind(&entry.user_id)
            .bind(&entry.ip_address)
            .bind(&entry.user_agent)
            .bind(&entry.previous_hash)
            .bind(&hash)
            .execute(&mut *transaction)
            .await?;
            // The SIEM's copy, from the values stored — in the entry's transaction (Java's
            // `SiemEvents.recordedInTransaction`): an entry and its event commit together.
            let event = siem_event(record, &entry);
            if signalled && let Some(event) = &event {
                crate::siem::queue_in(
                    &mut transaction,
                    event,
                    entry.timestamp.unwrap_or(candidate),
                )
                .await?;
            }
            transaction.commit().await?;
            Ok(Some((
                id,
                event,
                MirroredEntry::of(&id.to_string(), &entry, &hash),
            )))
        })
    }

    /// Milliseconds, strictly increasing within this process.
    fn monotonic(&self, now: Instant) -> Instant {
        let candidate = now.unix_millis();
        let mut previous = self.0.last_issued_ms.load(Ordering::SeqCst);
        let issued = loop {
            let next = if candidate > previous {
                candidate
            } else {
                previous.saturating_add(1)
            };
            match self.0.last_issued_ms.compare_exchange_weak(
                previous,
                next,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break next,
                Err(actual) => previous = actual,
            }
        };
        Instant::from_unix_millis(issued).unwrap_or(now)
    }
}

/// The entry as stored — truncated to its columns, dated after the head — and its hash.
fn chained(record: &Record, head: Option<Head>, candidate: Instant) -> (Entry, String) {
    let (previous_hash, timestamp) = match head {
        Some(head) if candidate <= head.timestamp => {
            (head.entry_hash, head.timestamp + Duration::milliseconds(1))
        }
        Some(head) => (head.entry_hash, candidate),
        None => (None, candidate),
    };
    let entry = Entry {
        previous_hash,
        timestamp: Some(timestamp),
        operation_type: record.operation.wire_name().to_owned(),
        resource_id: Some(
            truncate_utf16(record.resource_id.as_deref().unwrap_or("null"), TEXT_COLUMN).to_owned(),
        ),
        user_id: record
            .user_id
            .as_deref()
            .map(|v| truncate_utf16(v, TEXT_COLUMN).to_owned()),
        ip_address: blank_to_none(record.ip_address.as_deref())
            .map(|v| truncate_utf16(v, ADDRESS_COLUMN).to_owned()),
        user_agent: blank_to_none(record.user_agent.as_deref())
            .map(|v| truncate_utf16(v, TEXT_COLUMN).to_owned()),
        description: Some(truncate_utf16(&record.description, TEXT_COLUMN).to_owned()),
    };
    let hash = compute_entry_hash(&entry);
    (entry, hash)
}

fn blank_to_none(value: Option<&str>) -> Option<&str> {
    value.filter(|v| !java_strip(v).is_empty())
}

/// A stored entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredEntry {
    pub id: String,
    pub timestamp: Instant,
    pub operation_type: String,
    pub resource_id: String,
    pub description: String,
    pub user_id: Option<String>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub previous_hash: Option<String>,
    pub entry_hash: Option<String>,
    /// The erasure that pseudonymised the entry (`crate::erasure`), `None` for an entry as written.
    pub erased_by: Option<String>,
}

#[derive(sqlx::FromRow)]
struct RawStoredEntry {
    id: String,
    #[sqlx(try_from = "time::OffsetDateTime")]
    timestamp: Instant,
    operation_type: String,
    resource_id: String,
    description: String,
    user_id: Option<String>,
    ip_address: Option<String>,
    user_agent: Option<String>,
    previous_hash: Option<String>,
    entry_hash: Option<String>,
    erased_by: Option<String>,
}

impl<'r, R: sqlx::Row> sqlx::FromRow<'r, R> for StoredEntry
where
    for<'a> RawStoredEntry: sqlx::FromRow<'a, R>,
{
    fn from_row(row: &'r R) -> std::result::Result<Self, sqlx::Error> {
        let raw = RawStoredEntry::from_row(row)?;
        Ok(Self {
            // `t_audit_log.id` (and `cast(null as char(36)) as erased_by` on a Java database) is `char(36)`,
            // which PostgreSQL returns blank-padded whenever a row holds fewer than 36 characters.
            id: raw.id.trim().to_owned(),
            timestamp: raw.timestamp,
            operation_type: raw.operation_type,
            resource_id: raw.resource_id,
            description: raw.description,
            user_id: raw.user_id,
            ip_address: raw.ip_address,
            user_agent: raw.user_agent,
            previous_hash: raw.previous_hash,
            entry_hash: raw.entry_hash,
            erased_by: raw.erased_by.map(|id| id.trim().to_owned()),
        })
    }
}

impl StoredEntry {
    /// The id as the UUID Java writes; a malformed one is a corrupt row.
    pub fn uuid(&self) -> Result<Uuid> {
        Uuid::parse_str(self.id.trim())
            .map_err(|_| StorageError::Corrupt(format!("audit entry id {:?}", self.id)))
    }

    #[must_use]
    pub fn verifiable(&self) -> VerifiableEntry {
        VerifiableEntry {
            id: self.id.trim().to_owned(),
            entry_hash: self.entry_hash.clone(),
            entry: Entry {
                previous_hash: self.previous_hash.clone(),
                timestamp: Some(self.timestamp),
                operation_type: self.operation_type.clone(),
                resource_id: Some(self.resource_id.clone()),
                user_id: self.user_id.clone(),
                ip_address: self.ip_address.clone(),
                user_agent: self.user_agent.clone(),
                description: Some(self.description.clone()),
            },
            erased_by: self.erased_by.clone(),
        }
    }
}

/// Every column of [`StoredEntry`]: a reader that lists them itself misses the next one added (`erased_by` did).
pub(crate) const COLUMNS: &str = "id, `timestamp`, operation_type, resource_id, description, user_id, ip_address, user_agent, previous_hash, entry_hash, erased_by";

/// The same columns read from a Java database, which has no erasure (`vectispire migrate` compares its
/// chain's verdict with the converted one's).
const JAVA_COLUMNS: &str = "id, `timestamp`, operation_type, resource_id, description, user_id, ip_address, user_agent, previous_hash, entry_hash, cast(null as char(36)) as erased_by";

/// The list's filters, already bounded by the caller.
#[derive(Debug, Clone, Default)]
pub struct Filter {
    pub operation_type: Option<String>,
    pub user_id: Option<String>,
    /// Matched as Java matches it: lower-cased, inside `%…%`, against the description and the
    /// resource id.
    pub search: Option<String>,
    /// The chain's own order, oldest first, rather than the newest first.
    pub oldest_first: bool,
}

/// The filter as a `where`, and the values its `?` stand for, in order — the page and its count read through
/// the same one.
fn conditions(filter: &Filter) -> (SqlText, Vec<String>) {
    let mut clause = SqlText::from(" where 1 = 1");
    let mut values = Vec::new();
    if let Some(operation) = &filter.operation_type {
        clause.push(" and operation_type = ?");
        values.push(operation.clone());
    }
    if let Some(user) = &filter.user_id {
        clause.push(" and user_id = ?");
        values.push(user.clone());
    }
    if let Some(search) = &filter.search {
        let escaped = search
            .to_lowercase()
            .replace('!', "!!")
            .replace('%', "!%")
            .replace('_', "!_");
        let pattern = format!("%{escaped}%");
        clause.push(
            " and (lower(description) like ? escape '!' or lower(resource_id) like ? escape '!')",
        );
        values.extend([pattern.clone(), pattern]);
    }
    (clause, values)
}

/// One page, newest first unless the filter asks the oldest first, and the total.
/// The entries held since before `cutoff`, oldest first, at most `limit`.
async fn held_before(db: &Database, cutoff: Instant, limit: i64) -> Result<Vec<Held>> {
    let ids: Vec<String> = on!(db, |pool, engine| {
        sqlx::query_scalar(
            &engine
                .sql("select id from t_audit_held where held_at < ? order by held_at, id limit ?"),
        )
        .bind(cutoff.offset_date_time())
        .bind(limit)
        .fetch_all(pool)
        .await?
    });
    ids.iter()
        .map(|id| {
            Uuid::parse_str(id.trim())
                .map(Held)
                .map_err(|_| StorageError::Corrupt(format!("t_audit_held holds the id {id:?}")))
        })
        .collect()
}

/// How many entries wait in `t_audit_held`, and since when the oldest — what the job reports when it cannot
/// chain them.
pub async fn held_waiting(db: &Database) -> Result<(i64, Option<Instant>)> {
    let (count, oldest): (i64, Option<time::OffsetDateTime>) = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql("select count(*), min(held_at) from t_audit_held"))
            .fetch_one(pool)
            .await?
    });
    Ok((count, oldest.map(Instant::from)))
}

pub async fn page(
    db: &Database,
    filter: &Filter,
    window: ListWindow,
) -> Result<(Vec<StoredEntry>, u64)> {
    let (conditions, values) = conditions(filter);
    let order = if filter.oldest_first {
        " order by `timestamp` asc, id asc"
    } else {
        " order by `timestamp` desc, id desc"
    };
    let (items, total) = on!(db, |pool, engine| {
        let count = text!("select count(*) from t_audit_log{conditions}", conditions);
        let count = engine.sql(&count);
        let mut counted = sqlx::query_scalar::<_, i64>(&count);
        for value in &values {
            counted = counted.bind(value);
        }
        let total = counted.fetch_one(pool).await?;

        let rows = text!(
            "select {COLUMNS} from t_audit_log{conditions}{order} limit ? offset ?",
            COLUMNS,
            conditions,
            order
        );
        let rows = engine.sql(&rows);
        let mut read = sqlx::query_as::<_, StoredEntry>(&rows);
        for value in &values {
            read = read.bind(value);
        }
        let items = read
            .bind(i64::from(window.limit()))
            .bind(i64::from(window.offset()))
            .fetch_all(pool)
            .await?;
        (items, total)
    });
    Ok((items, u64::try_from(total).unwrap_or(0)))
}

/// The whole log in chain order, for the verification.
pub async fn all_in_chain_order(db: &Database) -> Result<Vec<StoredEntry>> {
    chain_order(db, COLUMNS).await
}

/// [`all_in_chain_order`] on a Java database, whose log was never erased from.
pub async fn java_chain_order(db: &Database) -> Result<Vec<StoredEntry>> {
    chain_order(db, JAVA_COLUMNS).await
}

async fn chain_order(db: &Database, columns: &'static str) -> Result<Vec<StoredEntry>> {
    on!(db, |pool, engine| {
        let sql = text!(
            "select {columns} from t_audit_log order by `timestamp` asc, id asc",
            columns
        );
        Ok(sqlx::query_as::<_, StoredEntry>(&engine.sql(&sql))
            .fetch_all(pool)
            .await?)
    })
}

pub async fn operation_types(db: &Database) -> Result<Vec<String>> {
    on!(db, |pool, _engine| {
        Ok(sqlx::query_scalar(
            "select distinct operation_type from t_audit_log order by operation_type asc",
        )
        .fetch_all(pool)
        .await?)
    })
}

/// The accounts, by the name they signed in under, with a successful sign-in recorded since `since` — whatever
/// the way in: the password, a provider, a second factor each record `LOGIN_SUCCESS` with the account's name as
/// the resource. An entry erased with its deleted account names nobody any more, and is not counted.
pub async fn signed_in_since(
    db: &Database,
    since: Instant,
) -> Result<std::collections::BTreeSet<String>> {
    on!(db, |pool, engine| {
        let names: Vec<String> = sqlx::query_scalar(&engine.sql(
            "select distinct resource_id from t_audit_log \
             where operation_type = ? and `timestamp` >= ? and erased_by is null",
        ))
        .bind(AuditOperation::LoginSuccess.wire_name())
        .bind(since.offset_date_time())
        .fetch_all(pool)
        .await?;
        Ok(names.into_iter().collect())
    })
}

/// How many entries of `operation` were written since `since` — `AuditLogQueryService.countSince`: the weekly
/// report's ledger, "has one gone out since Monday".
pub async fn count_since(db: &Database, operation: AuditOperation, since: Instant) -> Result<i64> {
    on!(db, |pool, engine| {
        let sql = text!(
            "select {} from t_audit_log where operation_type = ? and `timestamp` >= ?",
            engine.as_bigint("count(*)")
        );
        Ok(sqlx::query_scalar(&engine.sql(&sql))
            .bind(operation.wire_name())
            .bind(since.offset_date_time())
            .fetch_one(pool)
            .await?)
    })
}

/// Which of `resources` an entry of `operation` names — `AuditLogQueryService.resourcesNamed`: the checklist
/// reminders' ledger, one entry per recipient and week. Empty for an empty list, never "every row".
pub async fn resources_named(
    db: &Database,
    operation: AuditOperation,
    resources: &[String],
) -> Result<std::collections::BTreeSet<String>> {
    if resources.is_empty() {
        return Ok(std::collections::BTreeSet::new());
    }
    on!(db, |pool, engine| {
        let mut found = std::collections::BTreeSet::new();
        // A week's recipients are a few hundred at most; chunked all the same, under every engine's bound.
        for chunk in resources.chunks(500) {
            let placeholders = crate::marks(chunk.len());
            let sql = text!(
                "select distinct resource_id from t_audit_log where operation_type = ? and resource_id in ({placeholders})",
                placeholders
            );
            let sql = engine.sql(&sql);
            let mut query =
                sqlx::query_scalar::<_, Option<String>>(&sql).bind(operation.wire_name());
            for resource in chunk {
                query = query.bind(resource);
            }
            found.extend(query.fetch_all(pool).await?.into_iter().flatten());
        }
        Ok(found)
    })
}
