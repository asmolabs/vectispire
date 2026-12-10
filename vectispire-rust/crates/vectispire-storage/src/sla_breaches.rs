//! The remediation deadlines passed since the last turn, told to the SOC — Java's `SlaBreachSignals`
//! (`VECTI-SEC-030`, once per issue).
//!
//! **A crossing has no moment of its own**: nothing happens to the row when its window closes, the deadline
//! is `first_seen_at` plus the severity's window, computed on every read. So the turn asks which deadlines
//! passed and were not announced, queues each one's event and marks the issue
//! (`sla_breach_signalled_at`, V64) **in one transaction**: an event exists exactly when its mark does,
//! and a turn that rolls back leaves both for the next.
//!
//! **Only the deadlines passed within the last [`LOOKBACK`]**: without a lower bound the first turn after the
//! upgrade — or after a window was shortened — would announce every issue already late, thousands on a
//! mature backlog. **Marked whether or not anything was sent**: with the export off nothing is queued and the
//! issue is marked anyway; switching the export on does not replay the past week.
//!
//! **Two instances announce a crossing once**: the mark is written `where revision = ? and
//! sla_breach_signalled_at is null` and the event queued only when that write took — the second instance
//! finds the row changed and queues nothing. Raising the revision is Java's `@Version` write, which makes a
//! scan folding the same issue read it again rather than put it back.

use crate::{Database, Result, on, siem};
use vectispire_domain::issue::{Severity, TriageStatus};
use vectispire_domain::siem::{LateIssue, sla_breach};
use vectispire_domain::sla::{RemediationSla, WINDOWS};
use vectispire_domain::target::ScanTarget;
use vectispire_kernel::ids::{ContainerId, RepositoryId};
use vectispire_kernel::instant::{Duration, Instant};

/// How far back a passed deadline is still announced: longer than any outage the turn should outlive. A
/// deadline missed by more is a figure on the compliance report, not a fresh alarm.
pub const LOOKBACK: Duration = Duration::days(7);

/// Issues per transaction: a turn that finds many holds no lock for long.
pub const BATCH: usize = 200;

#[derive(sqlx::FromRow)]
struct LateRow {
    id: i64,
    identifier: Option<String>,
    package_name: Option<String>,
    #[sqlx(try_from = "time::OffsetDateTime")]
    first_seen_at: Instant,
    repo_id: Option<i64>,
    container_id: Option<i64>,
    revision: i64,
}

impl LateRow {
    fn issue(&self) -> LateIssue {
        LateIssue {
            id: self.id,
            identifier: self.identifier.clone(),
            package_name: self.package_name.clone(),
            first_seen_at: self.first_seen_at,
            target: match (self.repo_id, self.container_id) {
                (Some(id), _) => Some(ScanTarget::Repository(RepositoryId(id))),
                (None, Some(id)) => Some(ScanTarget::Container(ContainerId(id))),
                (None, None) => None,
            },
        }
    }
}

/// Announces the deadlines passed since the last turn; how many issues were marked. The most severe first,
/// so a turn interrupted part way has told the SOC what matters most.
pub async fn signal_crossings(db: &Database, sla: &RemediationSla, now: Instant) -> Result<usize> {
    let mut signalled = 0;
    for (severity, _, _) in WINDOWS {
        let Some(window) = sla.window_for(severity) else {
            continue;
        };
        let mut after = 0;
        loop {
            let page = signal_page(db, severity, window, now, after).await?;
            signalled += page.marked;
            match page.last {
                Some(last) if page.listed == BATCH => after = last,
                _ => break,
            }
        }
    }
    Ok(signalled)
}

struct Page {
    listed: usize,
    marked: usize,
    last: Option<i64>,
}

/// One page of one severity, in its own transaction: listed, marked, queued.
async fn signal_page(
    db: &Database,
    severity: Severity,
    window: Duration,
    now: Instant,
    after: i64,
) -> Result<Page> {
    let before = now - window;
    let since = before - LOOKBACK;
    // `not in` the settled statuses, as Java's query: a status this version does not know still counts as
    // undecided.
    let settled: Vec<&'static str> = TriageStatus::ALL
        .iter()
        .filter(|status| status.is_settled())
        .map(|status| status.wire_name())
        .collect();
    on!(db, |pool, engine| {
        let mut tx = pool.begin().await?;
        let text = format!(
            "select id, identifier, package_name, first_seen_at, repo_id, container_id, revision from t_issue
              where state = 'open' and severity = ?
                and first_seen_at < ? and first_seen_at >= ?
                and sla_breach_signalled_at is null
                and triage_status not in ({})
                and id > ?
              order by id
              limit {BATCH}",
            vec!["?"; settled.len()].join(", ")
        );
        let sql = engine.sql(&text);
        let mut query = sqlx::query_as::<_, LateRow>(&sql)
            .bind(severity.wire_name())
            .bind(before.offset_date_time())
            .bind(since.offset_date_time());
        for status in &settled {
            query = query.bind(*status);
        }
        let rows = query.bind(after).fetch_all(&mut *tx).await?;

        let mark = engine.sql(
            "update t_issue set sla_breach_signalled_at = ?, revision = revision + 1
              where id = ? and revision = ? and sla_breach_signalled_at is null",
        );
        let mut marked = 0;
        for row in &rows {
            let written = sqlx::query(&mark)
                .bind(now.offset_date_time())
                .bind(row.id)
                .bind(row.revision)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            if written == 0 {
                // Changed since it was read — by a scan, a person, or another instance announcing it. The
                // next turn reads it again if it is still late and unannounced.
                continue;
            }
            // Stamped with the moment the window closed, which is when the breach happened.
            let event = sla_breach(&row.issue(), severity, window, row.first_seen_at + window);
            siem::queue_in(&mut tx, &event, now).await?;
            marked += 1;
        }
        tx.commit().await?;
        Ok(Page {
            listed: rows.len(),
            marked,
            last: rows.last().map(|row| row.id),
        })
    })
}
