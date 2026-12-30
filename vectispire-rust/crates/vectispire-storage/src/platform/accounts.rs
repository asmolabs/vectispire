//! Account administration — `t_user` as an administrator reads and changes it, with what each change
//! revokes (`t_session`, `t_api_key`), what it grants (`t_user_target`) and who did it
//! (`t_account_administration`). Java's `AccountAdministrationService`'s writes and `AccountAdminService`'s
//! transaction boundaries.
//!
//! **A change and what it revokes commit together or not at all.** A password reset that committed
//! before the sessions closed left the stolen token working — the outcome the reset exists to prevent.
//!
//! **The last administrator is counted under a lock.** Every change and deletion locks the
//! administrative rows (in id order, so two of them never deadlock) before it reads the account and
//! counts the others: two administrators demoting each other at once are ordered, and the second sees
//! the first one's demotion. Java counts without the lock, and the race it leaves can empty the list.

use crate::SqlText;
use crate::audit::{Audited, Held, Record};
use crate::eviction::rerun_on_eviction;
use crate::text;
use crate::{Database, Engine, InTransaction, Result, StorageError, flag, on, within};
use vectispire_domain::account::Username;
use vectispire_domain::account_admin::{
    self, AccountGesture, AdministeredAccount, DecidedChange, Email, EmailOutcome, Remaining,
};
use vectispire_domain::erasure::Person;
use vectispire_domain::grants::{Grant, GrantKind};
use vectispire_domain::login_throttle;
use vectispire_domain::role::Role;
use vectispire_kernel::instant::Instant;

#[derive(sqlx::FromRow)]
struct Row {
    id: i64,
    username: String,
    email: Option<String>,
    display_name: Option<String>,
    role: String,
    is_active: i64,
    must_change_password: i64,
    mfa_enabled: i64,
    scim_managed: i64,
    federated: i64,
    has_password: i64,
    scim_lowered_from: Option<String>,
    #[sqlx(try_from = "time::OffsetDateTime")]
    created_at: Instant,
}

impl TryFrom<Row> for AdministeredAccount {
    type Error = StorageError;

    fn try_from(row: Row) -> Result<Self> {
        Ok(Self {
            // An unknown role is reported, never mapped to a default: a default role is an
            // authorization nobody granted.
            role: Role::from_wire(&row.role).ok_or_else(|| {
                StorageError::Corrupt(format!(
                    "account {} has the unknown role {:?}",
                    row.id, row.role
                ))
            })?,
            id: row.id,
            username: row.username,
            email: row.email,
            display_name: row.display_name,
            active: flag(row.is_active),
            must_change_password: flag(row.must_change_password),
            mfa_enabled: flag(row.mfa_enabled),
            scim_managed: flag(row.scim_managed),
            federated: flag(row.federated),
            has_password: flag(row.has_password),
            scim_lowered_from: row.scim_lowered_from,
            created_at: row.created_at,
        })
    }
}

fn select(engine: Engine, tail: impl crate::Fragment) -> crate::Sql<'static> {
    let sql = text!(
        "select id, username, email, display_name, role, {} as is_active, {} as must_change_password,
                {} as mfa_enabled, {} as scim_managed,
                {} as federated, {} as has_password,
                scim_lowered_from, created_at
           from t_user {tail}", engine.flag("is_active"), engine.flag("must_change_password"), engine.flag("mfa_enabled"), engine.flag("scim_managed"), engine.as_bigint("case when keycloak_id is null then 0 else 1 end"), engine.as_bigint("case when password is null then 0 else 1 end"), tail);
    engine.sql(&sql).into_owned()
}

/// `'SUPERUSER', 'ADMIN'`: the administrative roles, from the role's own flag — a second list of them
/// would disagree the day a role is added to one. Constants, never input.
fn administrative_roles() -> SqlText {
    SqlText::joined(
        Role::ALL
            .iter()
            .filter(|role| role.is_administrative())
            .map(|role| text!("'{}'", role.wire_name())),
        ", ",
    )
}

/// The roles the lock covers: the administrative ones, whose last active holder is kept, and those that
/// approve what a narrower champion scope withholds from a champion (an administrator, a CISO), whose last
/// active holder is kept while that scope holds. Constants, never input.
fn guarded_roles() -> SqlText {
    SqlText::joined(
        Role::ALL
            .iter()
            .filter(|role| {
                role.is_administrative() || account_admin::approves_above_champions(**role)
            })
            .map(|role| text!("'{}'", role.wire_name())),
        ", ",
    )
}

/// Locks the guarded rows — in id order, so two of these never deadlock — and counts who would remain once
/// account `id` changes or goes, with the champion scope as this transaction reads it. Two CISOs demoting
/// each other at once are ordered by the lock, and the second sees the first one's demotion.
pub(crate) async fn lock_remaining(tx: &mut InTransaction<'_, '_>, id: i64) -> Result<Remaining> {
    let guarded: Vec<(i64, i64, String)> = within!(tx, |connection, engine| {
        sqlx::query_as(&engine.sql(&text!(
            "select id, {}, role from t_user where role in ({}) order by id for update",
            engine.flag("is_active"),
            guarded_roles()
        )))
        .fetch_all(&mut *connection)
        .await?
    });
    let scope: Option<Option<String>> = within!(tx, |connection, engine| {
        sqlx::query_scalar(&engine.sql("select value from t_setting where `key` = ?"))
            .bind(vectispire_domain::triage::CHAMPION_APPROVES)
            .fetch_optional(&mut *connection)
            .await?
    });
    let others = |held: fn(Role) -> bool| {
        let count = guarded
            .iter()
            .filter(|(account, active, role)| {
                *account != id && flag(*active) && Role::from_wire(role).is_some_and(held)
            })
            .count();
        i64::try_from(count).unwrap_or(i64::MAX)
    };
    // A blank row reads as the approval reads it: a value no save accepts, so the narrowest scope.
    let scope = vectispire_domain::triage::ChampionScope::from_setting(
        scope.map(Option::unwrap_or_default).as_deref(),
    );
    Ok(Remaining {
        administrators: others(Role::is_administrative),
        senior_approvers: others(account_admin::approves_above_champions),
        seniors_required: scope != vectispire_domain::triage::ChampionScope::AnyRequest,
    })
}

/// Every account by username — the order a page is cut from — with its live sessions, counted on their
/// absolute expiry (the idle window is judged when a session is used).
pub async fn list(db: &Database, now: Instant) -> Result<Vec<(AdministeredAccount, i64)>> {
    let rows: Vec<Row> = on!(db, |pool, engine| {
        sqlx::query_as::<_, Row>(&select(engine, "order by username asc, id asc"))
            .fetch_all(pool)
            .await?
    });
    let sessions: Vec<(i64, i64)> = on!(db, |pool, engine| {
        let text = text!(
            "select user_id, {} from t_session where token_hash not like ? and expires_at > ? group by user_id",
            engine.as_bigint("count(*)")
        );
        sqlx::query_as(&engine.sql(&text))
            .bind(crate::sessions::HANDOFF)
            .bind(now.offset_date_time())
            .fetch_all(pool)
            .await?
    });
    let sessions: std::collections::HashMap<i64, i64> = sessions.into_iter().collect();
    rows.into_iter()
        .map(|row| {
            let active = sessions.get(&row.id).copied().unwrap_or(0);
            AdministeredAccount::try_from(row).map(|account| (account, active))
        })
        .collect()
}

pub async fn find(db: &Database, id: i64) -> Result<Option<AdministeredAccount>> {
    let row: Option<Row> = on!(db, |pool, engine| {
        sqlx::query_as::<_, Row>(&select(engine, "where id = ?"))
            .bind(id)
            .fetch_optional(pool)
            .await?
    });
    row.map(AdministeredAccount::try_from).transpose()
}

/// The account's live sessions — never an unconsumed single sign-on hand-off, which shares `t_session`
/// until it is traded for a session.
pub async fn active_sessions(db: &Database, id: i64, now: Instant) -> Result<i64> {
    on!(db, |pool, engine| {
        let text = text!(
            "select {} from t_session where user_id = ? and token_hash not like ? and expires_at > ?",
            engine.as_bigint("count(*)")
        );
        Ok(sqlx::query_scalar(&engine.sql(&text))
            .bind(id)
            .bind(crate::sessions::HANDOFF)
            .bind(now.offset_date_time())
            .fetch_one(pool)
            .await?)
    })
}

/// Whether an account holds this name — as the column compares it, as sign-in does.
pub async fn username_taken(db: &Database, username: &Username) -> Result<bool> {
    on!(db, |pool, engine| {
        let text = text!(
            "select {} from t_user where username = ?",
            engine.as_bigint("1")
        );
        let found: Option<i64> = sqlx::query_scalar(&engine.sql(&text))
            .bind(username.as_str())
            .fetch_optional(pool)
            .await?;
        Ok(found.is_some())
    })
}

/// Whether another account holds this address, letter case aside: MySQL's key refuses `A@x.org` beside
/// `a@x.org`, and a mailbox is not told apart by case anyway. Asked before the write, so a taken
/// address is a sentence rather than the unique key's 500.
pub async fn email_taken(db: &Database, email: &Email, except: Option<i64>) -> Result<bool> {
    on!(db, |pool, engine| {
        let text = text!(
            "select {} from t_user where lower(email) = lower(?) and id <> ?",
            engine.as_bigint("1")
        );
        let found: Option<i64> = sqlx::query_scalar(&engine.sql(&text))
            .bind(email.as_str())
            .bind(except.unwrap_or(-1))
            .fetch_optional(pool)
            .await?;
        Ok(found.is_some())
    })
}

/// Administrative accounts other than this one, **deactivated ones included**: counting the active
/// ones only let an administrator deactivate the others, act "alone", and reactivate them.
pub async fn other_administrators(db: &Database, excluding: i64) -> Result<i64> {
    on!(db, |pool, engine| {
        let text = text!(
            "select {} from t_user where role in ({}) and id <> ?",
            engine.as_bigint("count(*)"),
            administrative_roles()
        );
        Ok(sqlx::query_scalar(&engine.sql(&text))
            .bind(excluding)
            .fetch_one(pool)
            .await?)
    })
}

/// Active administrative accounts other than this one that hold a second factor — those who can reset
/// another's factor from the users screen, the way back `vectispire reset-second-factor` defers to.
pub async fn administrators_able_to_reset(db: &Database, excluding: i64) -> Result<i64> {
    on!(db, |pool, engine| {
        let text = text!(
            "select {} from t_user where role in ({}) and id <> ? and is_active = true and mfa_enabled = true",
            engine.as_bigint("count(*)"),
            administrative_roles()
        );
        Ok(sqlx::query_scalar(&engine.sql(&text))
            .bind(excluding)
            .fetch_one(pool)
            .await?)
    })
}

/// Whether an account other than this one left an administrative role since `since` — lowered, or
/// deleted: lowering the others to a role that approves nothing applies at once, and deleting them takes
/// their gestures with them, so either would otherwise leave the acting administrator alone.
pub async fn administrator_lowered_since(
    db: &Database,
    excluding: i64,
    since: Instant,
) -> Result<bool> {
    on!(db, |pool, engine| {
        let text = text!(
            "select {} from t_account_administration
              where gesture = ? and held_role in ({}) and occurred_at >= ? and account_id <> ?
             union all
             select {} from t_administrator_removal where occurred_at >= ?",
            engine.as_bigint("1"),
            administrative_roles(),
            engine.as_bigint("1")
        );
        let found: Vec<i64> = sqlx::query_scalar(&engine.sql(&text))
            .bind(AccountGesture::RoleChanged.wire_name())
            .bind(since.offset_date_time())
            .bind(excluding)
            .bind(since.offset_date_time())
            .fetch_all(pool)
            .await?;
        Ok(!found.is_empty())
    })
}

/// Whether a change to this account waits for a second administrator (`t_account_request`, filed by
/// the Java control plane under four-eyes).
pub async fn pending_request(db: &Database, account: i64) -> Result<bool> {
    on!(db, |pool, engine| {
        let text = text!(
            "select {} from t_account_request where status = 'pending' and account_id = ?",
            engine.as_bigint("1")
        );
        let found: Option<i64> = sqlx::query_scalar(&engine.sql(&text))
            .bind(account)
            .fetch_optional(pool)
            .await?;
        Ok(found.is_some())
    })
}

/// An account to write, its password already hashed.
#[derive(Debug, Clone)]
pub struct Creation<'a> {
    pub username: &'a Username,
    pub email: Option<&'a Email>,
    pub display_name: Option<&'a str>,
    pub role: Role,
    pub password_hash: &'a str,
}

const INSERT: &str = "insert into t_user (username, email, display_name, password, role, is_active, must_change_password, created_at, updated_at)
     values (?, ?, ?, ?, ?, true, true, ?, ?)";

/// Creates an account that must change its password at its first sign-in — the password was typed by
/// the administrator, so it is a pass, not the account's secret — and records who created it, in one
/// transaction; its id.
pub async fn create(
    db: &Database,
    account: &Creation<'_>,
    administrator: i64,
    now: Instant,
    audit: impl Fn(i64) -> Vec<Record>,
) -> Result<Audited<i64>> {
    rerun_on_eviction(|| async {
        on!(db, |pool, _engine| {
            let mut transaction = pool.begin().await?;
            let mut tx: InTransaction<'_, '_> = (&mut transaction).into();
            let id = create_in(&mut tx, account, &[administrator], now).await?;
            // An account made, an approver among them perhaps: its entry commits with it (A-4).
            let held = crate::audit::hold_all(&mut tx, &audit(id), now).await?;
            transaction.commit().await?;
            Ok(Audited { value: id, held })
        })
    })
    .await
}

/// [`create`] in the caller's transaction, every account behind it recorded as having created it — the
/// administrator who applied it, and the requester of an approved request: each knew the password.
pub(crate) async fn create_in(
    tx: &mut InTransaction<'_, '_>,
    account: &Creation<'_>,
    administrators: &[i64],
    now: Instant,
) -> Result<i64> {
    macro_rules! bound {
        ($query:expr) => {
            $query
                .bind(account.username.as_str())
                .bind(account.email.map(Email::as_str))
                .bind(account.display_name)
                .bind(account.password_hash)
                .bind(account.role.wire_name())
                .bind(now.offset_date_time())
                .bind(now.offset_date_time())
        };
    }
    let id = crate::insert_returning_id!(in tx, INSERT, |q| bound!(q))?;
    record_gestures(
        tx,
        id,
        None,
        administrators,
        &[AccountGesture::Created],
        now,
    )
    .await?;
    Ok(id)
}

/// `ApproverIndependence.recorded`: each administrator behind a gesture, each gesture — never an
/// administrator on their own account, which is no second identity.
async fn record_gestures(
    tx: &mut InTransaction<'_, '_>,
    account: i64,
    held_role: Option<Role>,
    administrators: &[i64],
    made: &[AccountGesture],
    now: Instant,
) -> Result<()> {
    for &administrator in administrators.iter().filter(|&&a| a != account) {
        for gesture in made {
            within!(tx, |connection, engine| {
                sqlx::query(&engine.sql(
                    "insert into t_account_administration (account_id, administrator_id, gesture, held_role, occurred_at)
                     values (?, ?, ?, ?, ?)",
                ))
                .bind(account)
                .bind(administrator)
                .bind(gesture.wire_name())
                .bind(held_role.map(Role::wire_name))
                .bind(now.offset_date_time())
                .execute(&mut *connection)
                .await?;
            });
        }
    }
    Ok(())
}

/// The account's keys, read to be named, then deleted by owner — so a key issued between the two is revoked
/// all the same. In the caller's transaction: the keys go with the change that takes them, or not at all.
pub(crate) async fn revoke_keys(
    tx: &mut InTransaction<'_, '_>,
    id: i64,
) -> Result<Vec<RevokedKey>> {
    let mut revoked =
        within!(tx, |connection, engine| {
            sqlx::query_as::<_, RevokedKey>(&engine.sql(
                "select id, name from t_api_key where owner_user_id = ? order by created_at, id",
            ))
            .bind(id)
            .fetch_all(&mut *connection)
            .await?
        });
    for key in &mut revoked {
        key.id = key.id.trim().to_owned();
    }
    within!(tx, |connection, engine| {
        sqlx::Executor::execute(
            &mut *connection,
            sqlx::raw_sql(&engine.sql(&text!(
                "delete from t_api_key where owner_user_id = {id}",
                id
            ))),
        )
        .await?;
    });
    Ok(revoked)
}

/// An integration key revoked with the change that closed its account's sessions — a password reset, a
/// deactivation, a role change — named, for one audit entry each.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct RevokedKey {
    pub id: String,
    pub name: String,
}

/// What a change wrote.
#[derive(Debug, Clone)]
pub struct Changed {
    pub before: AdministeredAccount,
    pub after: AdministeredAccount,
    pub decided: DecidedChange,
    pub revoked_keys: Vec<RevokedKey>,
}

/// How a locked write ended: the account was not there, a rule refused it, or it was written.
#[derive(Debug)]
pub enum Locked<T, E> {
    Missing,
    Refused(E),
    Done(T),
}

/// Changes an account under the administrators' lock: `decide` is handed the account as it now stands
/// and how many **other active** administrators there are, and answers what to write or why not. The
/// change, its session closures, the key revocations that go with them and the gestures four-eyes
/// remembers commit together.
pub async fn change<E>(
    db: &Database,
    id: i64,
    acting: i64,
    now: Instant,
    decide: impl Fn(&AdministeredAccount, Remaining) -> Result<DecidedChange, E>,
    audit: impl Fn(&Changed) -> Vec<Record>,
) -> Result<Locked<Audited<Changed>, E>> {
    rerun_on_eviction(|| change_once(db, id, acting, now, &decide, &audit)).await
}

async fn change_once<E>(
    db: &Database,
    id: i64,
    acting: i64,
    now: Instant,
    decide: &impl Fn(&AdministeredAccount, Remaining) -> Result<DecidedChange, E>,
    audit: &impl Fn(&Changed) -> Vec<Record>,
) -> Result<Locked<Audited<Changed>, E>> {
    on!(db, |pool, _engine| {
        let mut transaction = pool.begin().await?;
        let mut tx: InTransaction<'_, '_> = (&mut transaction).into();
        let Some((before, others)) = lock_account(&mut tx, id).await? else {
            return Ok(Locked::Missing);
        };
        let decided = match decide(&before, others) {
            Ok(decided) => decided,
            Err(refusal) => return Ok(Locked::Refused(refusal)),
        };
        let changed = write_change(&mut tx, before, decided, &[acting], now).await?;
        let held = crate::audit::hold_all(&mut tx, &audit(&changed), now).await?;
        transaction.commit().await?;
        Ok(Locked::Done(Audited {
            value: changed,
            held,
        }))
    })
}

/// Locks the guarded rows ([`lock_remaining`]) and the account's, and answers the account and who would
/// remain besides it — or `None`, no account.
pub(crate) async fn lock_account(
    tx: &mut InTransaction<'_, '_>,
    id: i64,
) -> Result<Option<(AdministeredAccount, Remaining)>> {
    let remaining = lock_remaining(tx, id).await?;
    let row: Option<Row> = within!(tx, |connection, engine| {
        sqlx::query_as::<_, Row>(&select(engine, "where id = ? for update"))
            .bind(id)
            .fetch_optional(&mut *connection)
            .await?
    });
    let Some(account) = row.map(AdministeredAccount::try_from).transpose()? else {
        return Ok(None);
    };
    Ok(Some((account, remaining)))
}

/// Writes a decided change over the account as it was locked, in the caller's transaction: the row, a
/// reset's password and key revocations, the sessions it closes, and the gestures each of
/// `administrators` made — the one applying it, and the requester of an approved request.
pub(crate) async fn write_change(
    tx: &mut InTransaction<'_, '_>,
    before: AdministeredAccount,
    decided: DecidedChange,
    administrators: &[i64],
    now: Instant,
) -> Result<Changed> {
    let id = before.id;
    let email = match &decided.email {
        EmailOutcome::Kept => before.email.clone(),
        EmailOutcome::Cleared => None,
        EmailOutcome::Set(email) => Some(email.as_str().to_owned()),
    };
    let lowered = if decided.role_sent {
        None
    } else {
        before.scim_lowered_from.clone()
    };
    within!(tx, |connection, engine| {
        sqlx::query(&engine.sql(
            "update t_user set role = ?, is_active = ?, email = ?, scim_lowered_from = ?, updated_at = ? where id = ?",
        ))
        .bind(decided.role.wire_name())
        .bind(decided.active)
        .bind(&email)
        .bind(&lowered)
        .bind(now.offset_date_time())
        .bind(id)
        .execute(&mut *connection)
        .await?;
    });
    if let Some(hash) = &decided.password_hash {
        within!(tx, |connection, engine| {
            sqlx::query(
                &engine.sql(
                    "update t_user set password = ?, must_change_password = true where id = ?",
                ),
            )
            .bind(hash)
            .bind(id)
            .execute(&mut *connection)
            .await?;
        });
    }
    if decided.closes_sessions(&before) {
        within!(tx, |connection, engine| {
            sqlx::query(&engine.sql("delete from t_session where user_id = ?"))
                .bind(id)
                .execute(&mut *connection)
                .await?;
            // A sign-in half done is a session about to open: the challenge it waits on proved the
            // password as it was, or the account as it stood, before this change.
            sqlx::query(&engine.sql("delete from t_mfa_challenge where user_id = ?"))
                .bind(id)
                .execute(&mut *connection)
                .await?;
        });
    }
    // **Whatever closes the sessions takes the account's keys too.** A reset: a key minted by whoever held
    // the stolen password would outlive the reset meant to shut them out. A deactivation or a role change:
    // a key asks for no second factor and has no session's lifetime, so the gesture that answers an incident
    // would otherwise leave the longest-lived credential standing — an administrator lowered to a reader
    // keeping the export of the whole estate, a deactivated account finding its keys again when reactivated.
    let revoked_keys = if decided.closes_sessions(&before) {
        revoke_keys(tx, id).await?
    } else {
        Vec::new()
    };
    record_gestures(
        tx,
        id,
        Some(before.role),
        administrators,
        &decided.gestures(&before),
        now,
    )
    .await?;
    let after: Row = within!(tx, |connection, engine| {
        sqlx::query_as::<_, Row>(&select(engine, "where id = ?"))
            .bind(id)
            .fetch_one(&mut *connection)
            .await?
    });
    Ok(Changed {
        before,
        after: AdministeredAccount::try_from(after)?,
        decided,
        revoked_keys,
    })
}

/// Who deletes an account, and when: an administrative account's deletion is recorded with them.
#[derive(Debug, Clone, Copy)]
pub struct Removal {
    /// The deleting account; `None` for the directory (SCIM).
    pub by: Option<i64>,
    pub at: Instant,
    /// The id of the audit entry the caller writes for the deletion once it has committed: the erasure
    /// every pseudonymised entry names (`t_audit_log.erased_by`, [`crate::erasure`]). Chosen before, so
    /// that the deletion and the erasure are one transaction; an entry that then failed to be written is
    /// what the chain's verification reports, never a silent gap.
    pub erasure: uuid::Uuid,
}

/// An account deleted, and what its erasure rewrote.
#[derive(Debug, Clone)]
pub struct Deleted {
    pub account: AdministeredAccount,
    pub erased: crate::erasure::Erased,
}

impl Deleted {
    /// The pseudonym the account's traces now carry.
    #[must_use]
    pub fn pseudonym(&self) -> String {
        vectispire_domain::erasure::pseudonym(self.account.id)
    }
}

/// Deletes an account under the administrators' lock, `check` deciding with the account and the other
/// active administrators — with its sessions, second-factor challenges, grants, memberships, keys, the
/// account requests about it or by it, the gestures naming it, the clients it signed in from and the
/// checklist contacts it was, in the same transaction, and **its personal data erased** from what outlives
/// it — the audit log, the attributions — in that transaction too ([`crate::erasure`]). An
/// administrative account's deletion is recorded in `t_administrator_removal`, which outlives it: without
/// that row, deleting the only other administrator (and with it every gesture about it) left the deleter
/// "alone" under four-eyes ([`administrator_lowered_since`]).
pub async fn delete<E>(
    db: &Database,
    id: i64,
    removal: Removal,
    check: impl Fn(&AdministeredAccount, Remaining) -> Result<(), E>,
) -> Result<Locked<Deleted, E>> {
    rerun_on_eviction(|| delete_once(db, id, removal, &check)).await
}

async fn delete_once<E>(
    db: &Database,
    id: i64,
    removal: Removal,
    check: &impl Fn(&AdministeredAccount, Remaining) -> Result<(), E>,
) -> Result<Locked<Deleted, E>> {
    on!(db, |pool, engine| {
        let mut transaction = pool.begin().await?;
        let remaining = {
            let mut tx: InTransaction<'_, '_> = (&mut transaction).into();
            lock_remaining(&mut tx, id).await?
        };
        let row: Option<Row> = sqlx::query_as::<_, Row>(&select(engine, "where id = ? for update"))
            .bind(id)
            .fetch_optional(&mut *transaction)
            .await?;
        let Some(account) = row.map(AdministeredAccount::try_from).transpose()? else {
            return Ok(Locked::Missing);
        };
        if let Err(refusal) = check(&account, remaining) {
            return Ok(Locked::Refused(refusal));
        }
        // What names the account goes first, explicitly, though every key cascades (V19, V37, V100):
        // revocation must not depend on a cascade an engine may not run. As text, not prepared: MySQL's 1615
        // ([`crate::eviction`]).
        for (table, column) in [
            ("t_session", "user_id"),
            ("t_mfa_challenge", "user_id"),
            ("t_user_target", "user_id"),
            ("t_team_member", "user_id"),
            ("t_api_key", "owner_user_id"),
            ("t_account_request", "account_id"),
            ("t_account_request", "requested_by_id"),
            ("t_account_administration", "account_id"),
            ("t_account_administration", "administrator_id"),
            // No foreign key on these two: without a statement here they outlived the account — the
            // known clients until the retention purge, the checklist contacts for good.
            ("t_sign_in_client", "account_id"),
            ("t_checklist_contact", "account_id"),
        ] {
            sqlx::Executor::execute(
                &mut *transaction,
                sqlx::raw_sql(&engine.sql(&text!(
                    "delete from {table} where {column} = {id}",
                    table,
                    column,
                    id
                ))),
            )
            .await?;
        }
        sqlx::Executor::execute(
            &mut *transaction,
            sqlx::raw_sql(&engine.sql(&text!("delete from t_user where id = {id}", id))),
        )
        .await?;
        if account.role.is_administrative() {
            sqlx::query(&engine.sql(
                "insert into t_administrator_removal (removed_by, held_role, occurred_at) values (?, ?, ?)",
            ))
            .bind(removal.by)
            .bind(account.role.wire_name())
            .bind(removal.at.offset_date_time())
            .execute(&mut *transaction)
            .await?;
        }
        let person = Person {
            account_id: account.id,
            username: account.username.clone(),
            email: account.email.clone(),
            display_name: account.display_name.clone(),
        };
        let erased = {
            let mut tx: InTransaction<'_, '_> = (&mut transaction).into();
            crate::erasure::erase_in(&mut tx, &person, &removal.erasure.to_string()).await?
        };
        transaction.commit().await?;
        Ok(Locked::Done(Deleted { account, erased }))
    })
}

/// Lifts the obligation to change the password, **discarding the local password** (`replacement`, a
/// hash of a random value nobody saw) when there is one, and closes the sessions — together.
pub async fn lift_password_requirement(
    db: &Database,
    id: i64,
    replacement: Option<&str>,
    now: Instant,
    audit: &[Record],
) -> Result<Vec<Held>> {
    rerun_on_eviction(|| lift_password_requirement_once(db, id, replacement, now, audit)).await
}

async fn lift_password_requirement_once(
    db: &Database,
    id: i64,
    replacement: Option<&str>,
    now: Instant,
    audit: &[Record],
) -> Result<Vec<Held>> {
    on!(db, |pool, engine| {
        let mut transaction = pool.begin().await?;
        sqlx::query(&engine.sql(
            "update t_user set must_change_password = false, password = coalesce(?, password), updated_at = ? where id = ?",
        ))
        .bind(replacement)
        .bind(now.offset_date_time())
        .bind(id)
        .execute(&mut *transaction)
        .await?;
        sqlx::query(&engine.sql("delete from t_session where user_id = ?"))
            .bind(id)
            .execute(&mut *transaction)
            .await?;
        // Pending second-factor challenges proved the discarded password and must end with it.
        sqlx::query(&engine.sql("delete from t_mfa_challenge where user_id = ?"))
            .bind(id)
            .execute(&mut *transaction)
            .await?;
        let held = crate::audit::hold_all(&mut (&mut transaction).into(), audit, now).await?;
        transaction.commit().await?;
        Ok(held)
    })
}

/// Clears the second factor, closes the sessions, drops pending second-factor challenges, revokes the
/// account's API keys (each audited with the reset), and records the gesture for four-eyes — together.
pub async fn reset_second_factor(
    db: &Database,
    id: i64,
    administrator: Option<i64>,
    now: Instant,
    audit: &[Record],
) -> Result<Vec<Held>> {
    rerun_on_eviction(|| reset_second_factor_once(db, id, administrator, now, audit)).await
}

async fn reset_second_factor_once(
    db: &Database,
    id: i64,
    administrator: Option<i64>,
    now: Instant,
    audit: &[Record],
) -> Result<Vec<Held>> {
    on!(db, |pool, engine| {
        let mut transaction = pool.begin().await?;
        let username: Option<String> =
            sqlx::query_scalar(&engine.sql("select username from t_user where id = ? for update"))
                .bind(id)
                .fetch_optional(&mut *transaction)
                .await?;
        sqlx::query(&engine.sql(
            "update t_user set mfa_enabled = false, totp_secret = null, mfa_backup_codes = null, totp_last_step = null,
                    updated_at = ? where id = ?",
        ))
        .bind(now.offset_date_time())
        .bind(id)
        .execute(&mut *transaction)
        .await?;
        sqlx::query(&engine.sql("delete from t_session where user_id = ?"))
            .bind(id)
            .execute(&mut *transaction)
            .await?;
        sqlx::query(&engine.sql("delete from t_mfa_challenge where user_id = ?"))
            .bind(id)
            .execute(&mut *transaction)
            .await?;
        let revoked_keys = {
            let mut tx = InTransaction::from(&mut transaction);
            let revoked = revoke_keys(&mut tx, id).await?;
            if let Some(admin_id) = administrator {
                record_gestures(
                    &mut tx,
                    id,
                    None,
                    &[admin_id],
                    &[AccountGesture::SecondFactorReset],
                    now,
                )
                .await?;
            }
            revoked
        };
        // The wrong codes counted against the factor that is gone, the day's included: the reset is what an
        // administrator does for an owner someone's guesses locked out, and the next factor starts clean.
        for key in [
            login_throttle::second_factor_key(id),
            login_throttle::second_factor_long_key(id),
        ] {
            sqlx::query(&engine.sql("delete from t_login_attempt where counter_key = ?"))
                .bind(key)
                .execute(&mut *transaction)
                .await?;
        }
        let mut all_records = audit.to_vec();
        let owner = username.as_deref().unwrap_or("unknown");
        for key in &revoked_keys {
            let mut entry = Record::new(
                vectispire_domain::audit::AuditOperation::ApiKeyDeleted,
                key.id.clone(),
                format!(
                    "API key revoked with its account's second-factor reset: {} (account {owner})",
                    key.name
                ),
            );
            if let Some(first) = audit.first() {
                entry.user_id.clone_from(&first.user_id);
                entry.ip_address.clone_from(&first.ip_address);
                entry.user_agent.clone_from(&first.user_agent);
            }
            all_records.push(entry);
        }
        let held =
            crate::audit::hold_all(&mut (&mut transaction).into(), &all_records, now).await?;
        transaction.commit().await?;
        Ok(held)
    })
}

#[derive(sqlx::FromRow)]
struct GrantRow {
    target_kind: String,
    target_id: i64,
}

/// What a grant table holds, by its own key's order. A kind this version does not know grants nothing
/// and is left out.
pub(crate) fn grants_of(rows: Vec<(String, i64)>) -> Vec<Grant> {
    let mut grants: Vec<Grant> = rows
        .into_iter()
        .filter_map(|(kind, id)| GrantKind::from_wire(&kind).map(|kind| Grant { kind, id }))
        .collect();
    grants.sort_by(Grant::listing_order);
    grants
}

/// The account's own grants.
pub async fn grants(db: &Database, id: i64) -> Result<Vec<Grant>> {
    let rows: Vec<GrantRow> = on!(db, |pool, engine| {
        sqlx::query_as::<_, GrantRow>(
            &engine.sql("select target_kind, target_id from t_user_target where user_id = ?"),
        )
        .bind(id)
        .fetch_all(pool)
        .await?
    });
    Ok(grants_of(
        rows.into_iter()
            .map(|r| (r.target_kind, r.target_id))
            .collect(),
    ))
}

/// Replaces the account's grants wholesale, in one transaction: half applied, it would see an arbitrary
/// subset of what was sent — the one state nobody would think to check for.
pub async fn replace_grants(
    db: &Database,
    id: i64,
    grants: &[Grant],
    audit: &[Record],
    now: Instant,
) -> Result<Vec<Held>> {
    rerun_on_eviction(|| replace_grants_once(db, id, grants, audit, now)).await
}

async fn replace_grants_once(
    db: &Database,
    id: i64,
    grants: &[Grant],
    audit: &[Record],
    now: Instant,
) -> Result<Vec<Held>> {
    on!(db, |pool, engine| {
        let mut transaction = pool.begin().await?;
        sqlx::query(&engine.sql("delete from t_user_target where user_id = ?"))
            .bind(id)
            .execute(&mut *transaction)
            .await?;
        for grant in grants {
            sqlx::query(&engine.sql(
                "insert into t_user_target (user_id, target_kind, target_id) values (?, ?, ?)",
            ))
            .bind(id)
            .bind(grant.kind.wire_name())
            .bind(grant.id)
            .execute(&mut *transaction)
            .await?;
        }
        let held = crate::audit::hold_all(&mut (&mut transaction).into(), audit, now).await?;
        transaction.commit().await?;
        Ok(held)
    })
}
