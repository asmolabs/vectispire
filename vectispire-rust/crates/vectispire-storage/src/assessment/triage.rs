//! A person's triage written, and a decision past its review date returned under review — Java's
//! `IssueTriageService.triage`, `triageVisible` and `expireStale`, over `t_issue` and
//! `t_issue_triage_event`; the approver's independence (`ApproverIndependence.require`) over
//! `t_account_administration`.
//!
//! **One transaction per decision, the rows checked are the rows written.** The issues are read once,
//! every one checked against the caller's visibility before the first is written, and each written back
//! `where revision = ?` (V89): a scan or a person who wrote one of them since it was read refuses the
//! whole decision ([`Refusal::ChangedMeanwhile`]), its history rows with it. Raising the revision is
//! also what makes a scan's fold read the issue again rather than put a triage back.

use crate::text;
use crate::{Database, InTransaction, Result, StorageError, on, settings, within};
use vectispire_domain::exports::disposition::VexJustification;
use vectispire_domain::issue::TriageStatus;
use vectispire_domain::role::Role;
use vectispire_domain::target::ScanTarget;
use vectispire_domain::triage::{
    AccountGesture, Authority, CHAMPION_APPROVES, Current, Decision, FOUR_EYES_REQUIRED, FourEyes,
    INDEPENDENCE_DAYS, Refusal, Transition, TriageOrigin, is_expired, require_as_requested,
    require_second_pair, require_within_scope,
};
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;
use vectispire_kernel::text::java_trim;

/// Why a decision was not written: refused by a rule, or the database failed.
#[derive(Debug, thiserror::Error)]
pub enum TriageFailure {
    #[error(transparent)]
    Refused(#[from] Refusal),
    #[error(transparent)]
    Storage(#[from] StorageError),
}

impl From<sqlx::Error> for TriageFailure {
    // `#[track_caller]` so that the operation recorded is the statement\'s place, not this line.
    #[track_caller]
    fn from(error: sqlx::Error) -> Self {
        Self::Storage(crate::StorageError::from(error))
    }
}

/// The account deciding.
#[derive(Debug, Clone, Copy)]
pub struct Approver<'a> {
    pub id: i64,
    pub username: &'a str,
    /// What the champion's scope is asked about (`four_eyes_champion_approves`).
    pub role: Role,
}

/// One issue decided: the status it had, and what it has now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Triaged {
    pub id: i64,
    /// As stored before the decision.
    pub previous: String,
    pub status: TriageStatus,
    pub requested: Option<TriageStatus>,
    pub justification: Option<VexJustification>,
    /// A champion's approval that only endorsed the request (`developers_endorsed`): the issue still waits,
    /// and `requested` is what was endorsed.
    pub endorsed: bool,
}

/// The four-eyes rule as the settings hold it now.
pub async fn four_eyes(db: &Database) -> Result<FourEyes> {
    let required = settings::get(db, FOUR_EYES_REQUIRED).await?;
    let days = settings::get(db, INDEPENDENCE_DAYS).await?;
    let champion = settings::get(db, CHAMPION_APPROVES).await?;
    Ok(FourEyes::from_settings(
        required.as_deref(),
        days.as_deref(),
        champion.as_deref(),
    ))
}

/// The role the account named `username` holds now, or `None`: no account of that name, or a role this
/// version does not know — either way nothing the champion's scope can take for a developer. **By name, as
/// the history records its requester, and as the column compares it** (MySQL's collation folds case, the
/// unique key holds one row either way): the same reading as the approver's independence just below, and
/// the one the queue shows a champion (`requester_roles`), so the screen and the refusal cannot disagree.
async fn role_named(tx: &mut InTransaction<'_, '_>, username: &str) -> Result<Option<Role>> {
    let roles: Vec<String> = within!(tx, |conn, engine| {
        sqlx::query_scalar(&engine.sql("select role from t_user where username = ?"))
            .bind(java_trim(username))
            .fetch_all(&mut *conn)
            .await?
    });
    Ok(read_role(&roles))
}

/// One row, one known role — anything else is unknown: two rows for one name would be two people.
fn read_role(roles: &[String]) -> Option<Role> {
    match roles {
        [role] => Role::from_wire(role),
        _ => None,
    }
}

/// The role each of `names` holds now, for the queue a champion reads: [`role_named`]'s reading, one name at
/// a time and each name once — a statement per *requester* of the page, not per request, and only asked
/// when the reader is held to a scope. Batched into one `in (…)` it would have to match the names back in
/// Rust, where MySQL's collation cannot be repeated, and the screen would then promise what the approval
/// refuses.
pub async fn requester_roles(
    db: &Database,
    names: &[&str],
) -> Result<std::collections::HashMap<String, Option<Role>>> {
    let mut found = std::collections::HashMap::new();
    for name in names {
        if found.contains_key(*name) {
            continue;
        }
        let roles: Vec<String> = on!(db, |pool, engine| {
            sqlx::query_scalar(&engine.sql("select role from t_user where username = ?"))
                .bind(java_trim(name))
                .fetch_all(pool)
                .await?
        });
        found.insert((*name).to_owned(), read_role(&roles));
    }
    Ok(found)
}

/// The role the account `id` holds now — a standing rule names its proposer by id.
pub async fn role_of(db: &Database, id: i64) -> Result<Option<Role>> {
    let roles: Vec<String> = on!(db, |pool, engine| {
        sqlx::query_scalar(&engine.sql("select role from t_user where id = ?"))
            .bind(id)
            .fetch_all(pool)
            .await?
    });
    Ok(read_role(&roles))
}

/// Records `decision` on every issue of `ids` — each id once, in that order — or on none: an issue
/// absent or outside `visible` is [`Refusal::NotFound`] before anything is written, and any refusal
/// rolls the whole decision back. Whether it settles, approves or waits is decided on each issue as read
/// ([`Decision::queued_on`]): one bulk decision can approve the requests it meets and ask for the rest.
#[expect(
    clippy::too_many_arguments,
    reason = "the decision, who may take it, and the entries it commits with: each a different question"
)]
pub async fn decide(
    db: &Database,
    ids: &[i64],
    visible: &Visibility,
    decision: &Decision,
    authority: Authority,
    approver: Approver<'_>,
    four_eyes: FourEyes,
    audit: impl Fn(&[Triaged]) -> Vec<crate::audit::Record>,
) -> Result<crate::audit::Audited<Vec<Triaged>>, TriageFailure> {
    crate::eviction::rerun_on_eviction_err(
        || async {
            on!(db, |pool, _engine| {
                let mut transaction = pool.begin().await?;
                let mut tx = (&mut transaction).into();
                // Dropped without a commit on a refusal: sqlx rolls it back, history rows included.
                let triaged = decide_in(
                    &mut tx,
                    ids,
                    visible,
                    decision,
                    authority,
                    Some(approver),
                    four_eyes,
                )
                .await?;
                // A dismissal is a security decision: its entry commits with it, or neither does.
                let held =
                    crate::audit::hold_all(&mut tx, &audit(&triaged), decision.triaged_at).await?;
                transaction.commit().await?;
                Ok(crate::audit::Audited {
                    value: triaged,
                    held,
                })
            })
        },
        |e| match e {
            TriageFailure::Storage(s) => Some(s),
            _ => None,
        },
    )
    .await
}

/// A request from no account — a tracker's word, queued for a person to approve (`IssueTriageService.triage`
/// with `canApprove = false`, as the webhook calls it). Every issue is in reach: the integration's secret
/// is its whole allowance. A decision that would approve a request is refused: a tracker is not an approver.
pub async fn request(
    db: &Database,
    id: i64,
    decision: &Decision,
) -> Result<Triaged, TriageFailure> {
    crate::eviction::rerun_on_eviction_err(
        || async {
            let four_eyes = four_eyes(db).await?;
            on!(db, |pool, _engine| {
                let mut transaction = pool.begin().await?;
                let mut triaged = decide_in(
                    &mut (&mut transaction).into(),
                    &[id],
                    &Visibility::Everything,
                    decision,
                    Authority::REQUEST_ONLY,
                    None,
                    four_eyes,
                )
                .await?;
                transaction.commit().await?;
                triaged.pop().ok_or_else(|| Refusal::NotFound.into())
            })
        },
        |e| match e {
            TriageFailure::Storage(s) => Some(s),
            _ => None,
        },
    )
    .await
}

/// One cleared identifier of a VEX import: the decision its statement carries — a request, always: an import
/// approves nothing (lot I §4), so each `not_affected` waits for a second person.
#[derive(Debug, Clone)]
pub struct VexClearance {
    pub identifier: String,
    pub decision: Decision,
}

/// What an import decided.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VexImported {
    /// The visible issues carrying a cleared identifier.
    pub matched: usize,
    pub triaged: Vec<Triaged>,
}

#[derive(sqlx::FromRow)]
struct VexCandidateRow {
    id: i64,
    state: String,
    triage_status: Option<String>,
    triage_requested_status: Option<String>,
    repo_id: Option<i64>,
    container_id: Option<i64>,
}

/// Applies a VEX document's clearances, **in one transaction**: for each, the issues carrying its identifier
/// (case aside, as Java's lookup reads on MySQL) that `visible` permits, those already cleared, resolved or
/// waiting for another status left as they are, the others decided through the same rules as a person's
/// decision — four-eyes, the approver's independence, the revision. Any refusal rolls the whole import back.
pub async fn import_vex(
    db: &Database,
    clearances: &[VexClearance],
    visible: &Visibility,
    approver: Approver<'_>,
    four_eyes: FourEyes,
    audit: impl Fn(&VexImported) -> Vec<crate::audit::Record>,
    now: Instant,
) -> Result<crate::audit::Audited<VexImported>, TriageFailure> {
    crate::eviction::rerun_on_eviction_err(
        || import_vex_once(db, clearances, visible, approver, four_eyes, &audit, now),
        |e| match e {
            TriageFailure::Storage(s) => Some(s),
            _ => None,
        },
    )
    .await
}

async fn import_vex_once(
    db: &Database,
    clearances: &[VexClearance],
    visible: &Visibility,
    approver: Approver<'_>,
    four_eyes: FourEyes,
    audit: &impl Fn(&VexImported) -> Vec<crate::audit::Record>,
    now: Instant,
) -> Result<crate::audit::Audited<VexImported>, TriageFailure> {
    on!(db, |pool, _engine| {
        let mut transaction = pool.begin().await?;
        let mut imported = VexImported::default();
        for clearance in clearances {
            let candidates: Vec<VexCandidateRow> =
                within!(&mut (&mut transaction).into(), |conn, engine| {
                    sqlx::query_as::<_, VexCandidateRow>(&engine.sql(
                    "select id, state, triage_status, triage_requested_status, repo_id, container_id
                       from t_issue where lower(identifier) = lower(?) order by id",
                ))
                .bind(&clearance.identifier)
                .fetch_all(&mut *conn)
                .await?
                });
            let visible_ones: Vec<VexCandidateRow> = candidates
                .into_iter()
                .filter(|row| {
                    visible.permits_row(ScanTarget::of_columns(row.repo_id, row.container_id))
                })
                .collect();
            imported.matched += visible_ones.len();
            let ids: Vec<i64> = visible_ones
                .into_iter()
                .filter(|row| {
                    !vectispire_domain::vex_ingest::Candidate {
                        id: row.id,
                        state: row.state.clone(),
                        triage_status: row.triage_status.clone(),
                        requested_status: row.triage_requested_status.clone(),
                    }
                    .is_left()
                })
                .map(|row| row.id)
                .collect();
            let triaged = decide_in(
                &mut (&mut transaction).into(),
                &ids,
                visible,
                &clearance.decision,
                Authority::REQUEST_ONLY,
                Some(approver),
                four_eyes,
            )
            .await?;
            imported.triaged.extend(triaged);
        }
        let held =
            crate::audit::hold_all(&mut (&mut transaction).into(), &audit(&imported), now).await?;
        transaction.commit().await?;
        Ok(crate::audit::Audited {
            value: imported,
            held,
        })
    })
}

#[derive(sqlx::FromRow)]
struct HeldRow {
    id: i64,
    revision: i64,
    repo_id: Option<i64>,
    container_id: Option<i64>,
    triage_status: Option<String>,
    triage_justification: Option<String>,
    triage_requested_status: Option<String>,
    triage_expires_at: Option<time::OffsetDateTime>,
    last_seen_scan_id: Option<i64>,
    triage_rule_id: Option<i64>,
    triage_requested_by: Option<String>,
    triage_requested_at: Option<time::OffsetDateTime>,
}

/// An issue as a decision read it, and the revision its write must name.
struct Held {
    id: i64,
    revision: i64,
    target: Option<ScanTarget>,
    current: Current,
    justification: Option<String>,
    expires_at: Option<Instant>,
    last_seen_scan_id: Option<i64>,
    /// The standing rule whose decision it carries; an expiry names it on its entry.
    rule_id: Option<i64>,
}

impl From<HeldRow> for Held {
    fn from(row: HeldRow) -> Self {
        Self {
            id: row.id,
            revision: row.revision,
            target: ScanTarget::of_columns(row.repo_id, row.container_id),
            current: Current {
                status: Lenient::read(row.triage_status.unwrap_or_default()),
                requested_status: row.triage_requested_status.map(Lenient::read),
                requested_by: row.triage_requested_by,
                requested_at: row.triage_requested_at.map(Instant::from),
            },
            justification: row.triage_justification,
            expires_at: row.triage_expires_at.map(Instant::from),
            last_seen_scan_id: row.last_seen_scan_id,
            rule_id: row.triage_rule_id,
        }
    }
}

const HELD_COLUMNS: &str =
    "id, revision, repo_id, container_id, triage_status, triage_justification,
    triage_requested_status, triage_expires_at, last_seen_scan_id, triage_rule_id, triage_requested_by,
    triage_requested_at";

#[allow(clippy::too_many_arguments)]
async fn decide_in(
    tx: &mut InTransaction<'_, '_>,
    ids: &[i64],
    visible: &Visibility,
    decision: &Decision,
    authority: Authority,
    approver: Option<Approver<'_>>,
    four_eyes: FourEyes,
) -> Result<Vec<Triaged>, TriageFailure> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let rows: Vec<HeldRow> = within!(tx, |conn, engine| {
        let sql = text!(
            "select {HELD_COLUMNS} from t_issue where id in ({})",
            crate::marks(ids.len()),
            HELD_COLUMNS
        );
        let text = engine.sql(&sql);
        let mut query = sqlx::query_as::<_, HeldRow>(&text);
        for id in ids {
            query = query.bind(*id);
        }
        query.fetch_all(&mut *conn).await?
    });
    let mut read: std::collections::HashMap<i64, Held> = rows
        .into_iter()
        .map(|row| (row.id, Held::from(row)))
        .collect();
    // Every one checked before the first is written: a batch with one hidden issue must not triage the
    // ones before it and then answer 404.
    let mut held = Vec::with_capacity(ids.len());
    for id in ids {
        let issue = read
            .remove(id)
            .filter(|issue| visible.permits_row(issue.target))
            .ok_or(Refusal::NotFound)?;
        held.push(issue);
    }
    let mut triaged = Vec::with_capacity(held.len());
    for issue in held {
        let queued = decision.clone().queued_on(&issue.current, authority);
        let transition = Transition::of(&issue.current, &queued);
        if transition.origin == TriageOrigin::Approval {
            let approver = approver.ok_or(Refusal::NotAnApprover)?;
            let endorser =
                require_an_independent_approver(tx, &issue, approver, four_eyes, transition.at)
                    .await?;
            require_as_requested(&issue.current, transition.status)?;
            // A champion held to endorsing: the developer's exception keeps waiting, one more name on it.
            // Asked after the scope, so it is a developer's request; a `fixed` is still the champion's.
            if transition.status.is_exception()
                && four_eyes.champion_approves.endorses(approver.role)
            {
                if let Some(endorser) = endorser {
                    return Err(Refusal::AlreadyEndorsed { endorser }.into());
                }
                endorse(tx, &issue, &transition, approver.username).await?;
                triaged.push(Triaged {
                    id: issue.id,
                    previous: issue.current.status.as_str().to_owned(),
                    status: TriageStatus::PendingApproval,
                    requested: Some(transition.status),
                    justification: transition.justification,
                    endorsed: true,
                });
                continue;
            }
        }
        write(tx, &issue, &transition).await?;
        record(tx, issue.id, issue.last_seen_scan_id, &transition).await?;
        triaged.push(Triaged {
            id: issue.id,
            previous: issue.current.status.as_str().to_owned(),
            status: transition.status,
            requested: transition.requested,
            justification: transition.justification,
            endorsed: false,
        });
    }
    Ok(triaged)
}

/// The endorsement: the row's revision moved — so that a grant or a turn-down read before it is refused as
/// changed meanwhile, as a second endorsement racing this one is — and an entry of origin `endorsement`
/// from and to pending approval, naming what was endorsed. Nothing else of the request changes.
async fn endorse(
    tx: &mut InTransaction<'_, '_>,
    issue: &Held,
    transition: &Transition,
    endorser: &str,
) -> Result<(), TriageFailure> {
    let updated = within!(tx, |conn, engine| {
        sqlx::query(
            &engine.sql("update t_issue set revision = revision + 1 where id = ? and revision = ?"),
        )
        .bind(issue.id)
        .bind(issue.revision)
        .execute(&mut *conn)
        .await?
        .rows_affected()
    });
    if updated != 1 {
        return Err(Refusal::ChangedMeanwhile.into());
    }
    let pending = TriageStatus::PendingApproval.wire_name();
    within!(tx, |conn, engine| {
        sqlx::query(&engine.sql(
            "insert into t_issue_triage_event (issue_id, from_status, to_status, justification, comment, actor, origin,
                                               occurred_at, expires_at, scan_id, requested_status)
             values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ))
        .bind(issue.id)
        .bind(pending)
        .bind(pending)
        .bind(transition.justification.map(|j| j.wire_name()))
        .bind(&transition.comment)
        .bind(endorser)
        .bind(TriageOrigin::Endorsement.wire_name())
        .bind(transition.at.offset_date_time())
        .bind(transition.expires_at.map(Instant::offset_date_time))
        .bind(issue.last_seen_scan_id)
        .bind(transition.status.wire_name())
        .execute(&mut *conn)
        .await?;
    });
    Ok(())
}

/// Four eyes counted as two people — and as two people neither of whom made the other. Under four-eyes, an
/// account the requester created, reset the password of or changed the role of within the window is refused
/// as the approver (`ApproverIndependence.require`); under every setting, so is an approver who did any of
/// that to the requester's account (Java asked the first only — a difference, ARCHITECTURE.md). Between the
/// two, the champion's scope (`four_eyes_champion_approves`): a security champion held to developers'
/// requests is refused anybody else's, an unknown requester's included. Answers who endorsed the request
/// since it was raised, if anybody did.
async fn require_an_independent_approver(
    tx: &mut InTransaction<'_, '_>,
    issue: &Held,
    approver: Approver<'_>,
    four_eyes: FourEyes,
    now: Instant,
) -> Result<Option<String>, TriageFailure> {
    // The issue's `triaged_by` is overwritten by each decision; the history alone remembers who asked. The
    // entries onto pending approval, newest first: endorsements since the request, then the request itself —
    // `exceptions::requester_of` and `endorser_of`'s reading, on the rows.
    let entries: Vec<(Option<String>, String)> = within!(tx, |conn, engine| {
        sqlx::query_as(&engine.sql(
            "select actor, origin from t_issue_triage_event where issue_id = ? and to_status = ?
              order by occurred_at desc, id desc",
        ))
        .bind(issue.id)
        .bind(TriageStatus::PendingApproval.wire_name())
        .fetch_all(&mut *conn)
        .await?
    });
    let endorsement = TriageOrigin::Endorsement.wire_name();
    let endorser = entries
        .iter()
        .take_while(|(_, origin)| origin == endorsement)
        .find_map(|(actor, _)| actor.clone());
    let requester = entries
        .into_iter()
        .find(|(_, origin)| origin != endorsement)
        .and_then(|(actor, _)| actor);
    require_second_pair(requester.as_deref(), approver.username)?;
    // Asked of the accounts only for the one approver a scope can hold back: everybody else's approval
    // costs no read. The role is the requester's as this transaction finds it — today's, see the rule.
    if !four_eyes.champion_approves.admits(approver.role, None) {
        let role = match requester.as_deref() {
            Some(name) => role_named(tx, name).await?,
            None => None,
        };
        require_within_scope(
            four_eyes.champion_approves,
            approver.role,
            requester.as_deref(),
            role,
        )?;
    }
    let Some(requester) = requester else {
        return Ok(endorser);
    };
    // **The other way first, and whatever the four-eyes setting**: did the approver make the requester's
    // account? An administrator who creates a developer's account — no second factor owed, no second
    // administrator asked — or resets its password signs in under it, asks, and approves under their own
    // name: two names on an accepted risk, one person. The gestures are already on the table.
    if let Some(window) = four_eyes.requester_window() {
        let made: Vec<(String,)> = within!(tx, |conn, engine| {
            sqlx::query_as(&engine.sql(
                "select a.gesture from t_account_administration a join t_user u on u.id = a.account_id
                  where a.administrator_id = ? and u.username = ? and a.administrator_id <> a.account_id
                    and a.occurred_at >= ?
                  order by a.occurred_at desc, a.id desc",
            ))
            .bind(approver.id)
            .bind(java_trim(&requester))
            .bind((now - window).offset_date_time())
            .fetch_all(&mut *conn)
            .await?
        });
        if let Some(gesture) = made
            .into_iter()
            .find_map(|(gesture,)| AccountGesture::from_wire(&gesture))
        {
            return Err(Refusal::AdministeredTheRequester {
                requester,
                gesture,
                window_days: four_eyes.independence_days,
            }
            .into());
        }
    }
    let Some(window) = four_eyes.independence_window() else {
        return Ok(endorser);
    };
    // By name, as the history records its requester; a name that is no account any more administered
    // nothing this table can show.
    let made: Vec<(String, String)> = within!(tx, |conn, engine| {
        sqlx::query_as(&engine.sql(
            "select a.gesture, u.username from t_account_administration a join t_user u on u.id = a.administrator_id
              where a.account_id = ? and u.username = ? and a.administrator_id <> a.account_id and a.occurred_at >= ?
              order by a.occurred_at desc, a.id desc",
        ))
        .bind(approver.id)
        .bind(java_trim(&requester))
        .bind((now - window).offset_date_time())
        .fetch_all(&mut *conn)
        .await?
    });
    match made
        .into_iter()
        .find_map(|(gesture, name)| AccountGesture::from_wire(&gesture).map(|g| (g, name)))
    {
        Some((gesture, requester)) => Err(Refusal::NotIndependent {
            requester,
            gesture,
            window_days: four_eyes.independence_days,
        }
        .into()),
        None => Ok(endorser),
    }
}

/// The decision onto the row, if nobody wrote it since it was read.
async fn write(
    tx: &mut InTransaction<'_, '_>,
    issue: &Held,
    transition: &Transition,
) -> Result<(), TriageFailure> {
    let updated = within!(tx, |conn, engine| {
        sqlx::query(&engine.sql(
            "update t_issue set triage_status = ?, triage_justification = ?, triage_comment = ?, triaged_by = ?,
                    triaged_at = ?, triage_expires_at = ?, triage_requested_status = ?, triage_rule_id = null,
                    triage_requested_by = ?, triage_requested_at = ?, triage_approved_by = ?, triage_approved_at = ?,
                    triage_approval = ?, revision = revision + 1
              where id = ? and revision = ?",
        ))
        .bind(transition.status.wire_name())
        .bind(transition.justification.map(|j| j.wire_name()))
        .bind(&transition.comment)
        .bind(&transition.actor)
        .bind(transition.at.offset_date_time())
        .bind(transition.expires_at.map(Instant::offset_date_time))
        .bind(transition.requested.map(TriageStatus::wire_name))
        .bind(&transition.acceptance.requested_by)
        .bind(transition.acceptance.requested_at.map(Instant::offset_date_time))
        .bind(&transition.acceptance.approved_by)
        .bind(transition.acceptance.approved_at.map(Instant::offset_date_time))
        .bind(transition.acceptance.approval.map(|a| a.wire_name()))
        .bind(issue.id)
        .bind(issue.revision)
        .execute(&mut *conn)
        .await?
        .rows_affected()
    });
    // The revision always moves, so MySQL's affected rows (changed, not matched) is one exactly when
    // the row matched.
    if updated == 1 {
        Ok(())
    } else {
        Err(Refusal::ChangedMeanwhile.into())
    }
}

/// The history row: the version the decision was taken against is the scan that last saw the issue.
async fn record(
    tx: &mut InTransaction<'_, '_>,
    issue_id: i64,
    scan_id: Option<i64>,
    transition: &Transition,
) -> Result<(), TriageFailure> {
    within!(tx, |conn, engine| {
        sqlx::query(&engine.sql(
            "insert into t_issue_triage_event (issue_id, from_status, to_status, justification, comment, actor, origin,
                                               occurred_at, expires_at, scan_id, requested_status)
             values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ))
        .bind(issue_id)
        .bind(&transition.from_status)
        .bind(transition.status.wire_name())
        .bind(transition.justification.map(|j| j.wire_name()))
        .bind(&transition.comment)
        .bind(&transition.actor)
        .bind(transition.origin.wire_name())
        .bind(transition.at.offset_date_time())
        .bind(transition.expires_at.map(Instant::offset_date_time))
        .bind(scan_id)
        .bind(transition.requested.map(TriageStatus::wire_name))
        .execute(&mut *conn)
        .await?;
    });
    Ok(())
}

/// Brings every decision that reached its review date back under review, now — the hourly
/// maintenance task's work. The justification, the comment and who decided are **kept**: whoever
/// re-examines the decision needs its reason. A request that waited past its date lapses with it.
/// The history records each as an expiry, with no actor: nobody decided, and inventing a "system"
/// user would put a person who does not exist in a compliance report.
///
/// An issue written by somebody else between the read and the write is left as they wrote it: their
/// decision is newer than the date that lapsed, and the next pass reads it again. The ids expired.
pub async fn expire_stale(db: &Database, now: Instant) -> Result<Vec<i64>> {
    crate::eviction::rerun_on_eviction(|| async {
        on!(db, |pool, _engine| {
            let mut transaction = pool.begin().await?;
            let expired = expire_in(&mut (&mut transaction).into(), now).await?;
            transaction.commit().await?;
            Ok(expired)
        })
    })
    .await
}

async fn expire_in(tx: &mut InTransaction<'_, '_>, now: Instant) -> Result<Vec<i64>> {
    // Selected on the date alone; the rule that decides what counts as expired is the domain's.
    let rows: Vec<HeldRow> = within!(tx, |conn, engine| {
        sqlx::query_as::<_, HeldRow>(&engine.sql(&text!(
            "select {HELD_COLUMNS} from t_issue where triage_expires_at is not null and triage_expires_at <= ?
              order by id"
        , HELD_COLUMNS)))
        .bind(now.offset_date_time())
        .fetch_all(&mut *conn)
        .await?
    });
    let mut expired = Vec::new();
    for issue in rows.into_iter().map(Held::from) {
        let status = TriageStatus::lenient(issue.current.status.as_str());
        if !is_expired(status, issue.expires_at, now) {
            // Already under review: rewriting it would move nothing but the revision.
            continue;
        }
        let updated = within!(tx, |conn, engine| {
            sqlx::query(&engine.sql(
                "update t_issue set triage_status = ?, triage_expires_at = null, triage_requested_status = null,
                        triage_rule_id = null, triage_requested_by = null, triage_requested_at = null,
                        triage_approved_by = null, triage_approved_at = null, triage_approval = null,
                        revision = revision + 1
                  where id = ? and revision = ?",
            ))
            .bind(TriageStatus::UnderReview.wire_name())
            .bind(issue.id)
            .bind(issue.revision)
            .execute(&mut *conn)
            .await?
            .rows_affected()
        });
        if updated != 1 {
            continue;
        }
        within!(tx, |conn, engine| {
            sqlx::query(&engine.sql(
                "insert into t_issue_triage_event (issue_id, from_status, to_status, justification, comment, actor,
                                                   origin, occurred_at, expires_at, scan_id, rule_id)
                 values (?, ?, ?, ?, null, null, ?, ?, null, ?, ?)",
            ))
            .bind(issue.id)
            .bind(issue.current.from_status())
            .bind(TriageStatus::UnderReview.wire_name())
            .bind(&issue.justification)
            .bind(TriageOrigin::Expiry.wire_name())
            .bind(now.offset_date_time())
            .bind(issue.last_seen_scan_id)
            // A standing rule's decision lapses the same way, the same hour as the rule (decision 0050 §6):
            // the issue took the rule's review date, and this is what brings it back. The entry names the rule.
            .bind(issue.rule_id)
            .execute(&mut *conn)
            .await?;
        });
        expired.push(issue.id);
    }
    Ok(expired)
}
