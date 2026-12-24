//! SCIM provisioning's reads and writes — `t_user` as the directory describes it, `t_team` and
//! `t_team_member` as it groups it. Java's `ScimProvisioningService`'s repositories and transaction
//! boundaries.
//!
//! **An account's change is decided under its row's lock** ([`change`]): the domain judges the account as it
//! stands — an administrative one refused, a binding checked — and the write and the session closures it
//! implies commit together. Java read, decided and saved without a lock, and closed the sessions after the
//! save: a promotion to administrator landing in between was overwritten by the directory.
//!
//! **A group's write is one transaction**, its audit entry written by the caller after the commit — inside,
//! it would record a rewrite that may still roll back. **SCIM's memberships are marked `scim`**, and a
//! membership the directory adds again is marked SCIM's (Java's `save` merges the row it finds).

use crate::accounts::Locked;
use crate::eviction::rerun_on_eviction;
use crate::text;
use crate::{Database, Engine, InTransaction, Result, StorageError, flag, on, within};
use sqlx::FromRow;
use vectispire_domain::account::Username;
use vectispire_domain::account_admin::Remaining;
use vectispire_domain::role::Role;
use vectispire_domain::scim::{
    GroupMember, GroupName, GroupStep, MemberRef, NewProvisionedAccount, Patched,
    ProvisionedAccount, ProvisionedGroup, Replacement, ScimRefusal,
};
use vectispire_kernel::instant::Instant;

/// The channel SCIM's membership rows are marked with (`TeamMemberEntity.Origin.SCIM`).
const ORIGIN: &str = "scim";
/// What a team the directory creates is described as.
const DESCRIPTION: &str = "Created via SCIM";

#[derive(FromRow)]
struct AccountRow {
    id: i64,
    username: String,
    email: Option<String>,
    display_name: Option<String>,
    role: String,
    is_active: i64,
    keycloak_id: Option<String>,
    mfa_enabled: i64,
    scim_lowered_from: Option<String>,
    #[sqlx(try_from = "time::OffsetDateTime")]
    created_at: Instant,
    #[sqlx(try_from = "time::OffsetDateTime")]
    updated_at: Instant,
}

impl TryFrom<AccountRow> for ProvisionedAccount {
    type Error = StorageError;

    fn try_from(row: AccountRow) -> Result<Self> {
        Ok(Self {
            // An unknown role is reported, never mapped to a default: a default role is an authorization
            // nobody granted.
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
            external_id: row.keycloak_id,
            mfa_enabled: flag(row.mfa_enabled),
            lowered_from: row.scim_lowered_from,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

fn select_accounts(engine: Engine, tail: impl crate::Fragment) -> crate::Sql<'static> {
    let sql = text!(
        "select id, username, email, display_name, role, {} as is_active, keycloak_id, {} as mfa_enabled,
                scim_lowered_from, created_at, updated_at
           from t_user {tail}", engine.flag("is_active"), engine.flag("mfa_enabled"), tail);
    engine.sql(&sql).into_owned()
}

fn accounts_of(rows: Vec<AccountRow>) -> Result<Vec<ProvisionedAccount>> {
    rows.into_iter().map(ProvisionedAccount::try_from).collect()
}

/// Every account by username — the order a page is cut from (a username is unique).
pub async fn accounts(db: &Database) -> Result<Vec<ProvisionedAccount>> {
    let rows: Vec<AccountRow> = on!(db, |pool, engine| {
        sqlx::query_as::<_, AccountRow>(&select_accounts(engine, "order by username asc, id asc"))
            .fetch_all(pool)
            .await?
    });
    accounts_of(rows)
}

pub async fn account(db: &Database, id: i64) -> Result<Option<ProvisionedAccount>> {
    let row: Option<AccountRow> = on!(db, |pool, engine| {
        sqlx::query_as::<_, AccountRow>(&select_accounts(engine, "where id = ?"))
            .bind(id)
            .fetch_optional(pool)
            .await?
    });
    row.map(ProvisionedAccount::try_from).transpose()
}

/// By username, as the column compares it — MySQL's collation folds case, PostgreSQL compares exactly, as
/// for the Java control plane.
pub async fn by_username(db: &Database, username: &Username) -> Result<Vec<ProvisionedAccount>> {
    let rows: Vec<AccountRow> = on!(db, |pool, engine| {
        sqlx::query_as::<_, AccountRow>(&select_accounts(engine, "where username = ?"))
            .bind(username.as_str())
            .fetch_all(pool)
            .await?
    });
    accounts_of(rows)
}

/// The account bound to this identity-provider subject, as the unique column compares it.
pub async fn by_external_id(db: &Database, subject: &str) -> Result<Option<ProvisionedAccount>> {
    let row: Option<AccountRow> = on!(db, |pool, engine| {
        sqlx::query_as::<_, AccountRow>(&select_accounts(engine, "where keycloak_id = ?"))
            .bind(subject)
            .fetch_optional(pool)
            .await?
    });
    row.map(ProvisionedAccount::try_from).transpose()
}

const INSERT_ACCOUNT: &str =
    "insert into t_user (username, display_name, email, keycloak_id, password, role, is_active,
                             must_change_password, scim_managed, created_at, updated_at)
     values (?, ?, ?, ?, ?, ?, ?, false, true, ?, ?)";

/// A provisioned account; its id. **No password anybody knows** (`password_hash`, a hash of a random value):
/// it signs in through the identity provider. Not "must change" — that flag held every federated session on a
/// screen asking for a current password nobody had. Marked as the directory's (`scim_managed`, V102): the
/// administration then refuses to change the address the directory would overwrite.
pub async fn create(
    db: &Database,
    account: &NewProvisionedAccount,
    password_hash: &str,
    now: Instant,
) -> Result<i64> {
    rerun_on_eviction(|| create_once(db, account, password_hash, now)).await
}

async fn create_once(
    db: &Database,
    account: &NewProvisionedAccount,
    password_hash: &str,
    now: Instant,
) -> Result<i64> {
    macro_rules! bound {
        ($query:expr) => {
            $query
                .bind(account.username.as_str())
                .bind(account.display_name.as_deref())
                .bind(account.email.as_deref())
                .bind(account.external_id.as_deref())
                .bind(password_hash)
                .bind(account.role.wire_name())
                .bind(account.active)
                .bind(now.offset_date_time())
                .bind(now.offset_date_time())
        };
    }
    on!(db, |pool, _engine| {
        let mut transaction = pool.begin().await?;
        let id = {
            let mut tx = InTransaction::from(&mut transaction);
            crate::insert_returning_id!(in &mut tx, INSERT_ACCOUNT, |q| bound!(q))?
        };
        transaction.commit().await?;
        Ok(id)
    })
}

/// What a decided change writes to the account's row.
#[derive(Debug, Clone)]
pub enum AccountWrite {
    Replace(Replacement),
    Patch(Patched),
}

impl AccountWrite {
    fn closes_sessions(&self) -> bool {
        match self {
            Self::Replace(replacement) => replacement.outcome.closes_sessions(),
            Self::Patch(patched) => patched.deactivated,
        }
    }
}

/// Changes an account under its row's lock: `decide` is handed the account as it stands and answers what to
/// write, or why not. The write, its mark as the directory's, and the sessions it closes commit together.
/// `Done` carries the decision and the account as written.
pub async fn change<E>(
    db: &Database,
    id: i64,
    now: Instant,
    decide: impl Fn(&ProvisionedAccount, Remaining) -> std::result::Result<AccountWrite, E>,
) -> Result<Locked<Written, E>> {
    rerun_on_eviction(|| change_once(db, id, now, &decide)).await
}

/// What the directory's change wrote: the account before and after, and the keys that went with its
/// sessions — named, for one audit entry each.
#[derive(Debug)]
pub struct Written {
    pub write: AccountWrite,
    pub before: ProvisionedAccount,
    pub after: ProvisionedAccount,
    pub revoked_keys: Vec<crate::accounts::RevokedKey>,
}

async fn change_once<E>(
    db: &Database,
    id: i64,
    now: Instant,
    decide: &impl Fn(&ProvisionedAccount, Remaining) -> std::result::Result<AccountWrite, E>,
) -> Result<Locked<Written, E>> {
    on!(db, |pool, engine| {
        let mut transaction = pool.begin().await?;
        // The account screens' lock first, in the same order, so a directory deactivating one CISO and an
        // administrator demoting the other are ordered — and never deadlock.
        let remaining = {
            let mut tx = InTransaction::from(&mut transaction);
            crate::accounts::lock_remaining(&mut tx, id).await?
        };
        let row: Option<AccountRow> =
            sqlx::query_as::<_, AccountRow>(&select_accounts(engine, "where id = ? for update"))
                .bind(id)
                .fetch_optional(&mut *transaction)
                .await?;
        let Some(before) = row.map(ProvisionedAccount::try_from).transpose()? else {
            return Ok(Locked::Missing);
        };
        let write = match decide(&before, remaining) {
            Ok(write) => write,
            Err(refusal) => return Ok(Locked::Refused(refusal)),
        };
        match &write {
            AccountWrite::Replace(replacement) => {
                sqlx::query(&engine.sql(
                    "update t_user set display_name = ?, email = ?, keycloak_id = ?, is_active = ?, role = ?,
                            scim_lowered_from = ?, scim_managed = true, updated_at = ?
                      where id = ?",
                ))
                .bind(replacement.display_name.as_deref())
                .bind(replacement.email.as_deref())
                .bind(replacement.external_id.as_deref())
                .bind(replacement.active)
                .bind(replacement.role.wire_name())
                .bind(replacement.lowered_from.as_deref())
                .bind(now.offset_date_time())
                .bind(id)
                .execute(&mut *transaction)
                .await?;
            }
            AccountWrite::Patch(patched) => {
                sqlx::query(&engine.sql(
                    "update t_user set display_name = ?, is_active = ?, scim_managed = true, updated_at = ? where id = ?",
                ))
                .bind(patched.display_name.as_deref())
                .bind(patched.active)
                .bind(now.offset_date_time())
                .bind(id)
                .execute(&mut *transaction)
                .await?;
            }
        }
        // A first binding to an identity-provider subject also ends every local session, challenge and
        // API key opened before the directory took over the account.
        let bound_now = matches!(
            &write,
            AccountWrite::Replace(replacement)
                if before.external_id.is_none() && replacement.external_id.is_some()
        );
        let revokes = write.closes_sessions() || bound_now;
        if revokes {
            sqlx::query(&engine.sql("delete from t_session where user_id = ?"))
                .bind(id)
                .execute(&mut *transaction)
                .await?;
            // And the sign-ins half done (`accounts::write_change`): a deactivated account's pending
            // challenge would open a session if the directory reactivated it within its five minutes.
            sqlx::query(&engine.sql("delete from t_mfa_challenge where user_id = ?"))
                .bind(id)
                .execute(&mut *transaction)
                .await?;
        }
        // And its keys, as the account screens' change takes them (`accounts::write_change`): the directory
        // deactivating a leaver must not leave their integration keys for the day they are reactivated.
        let revoked_keys = if revokes {
            let mut tx = InTransaction::from(&mut transaction);
            crate::accounts::revoke_keys(&mut tx, id).await?
        } else {
            Vec::new()
        };
        let after: AccountRow =
            sqlx::query_as::<_, AccountRow>(&select_accounts(engine, "where id = ?"))
                .bind(id)
                .fetch_one(&mut *transaction)
                .await?;
        transaction.commit().await?;
        Ok(Locked::Done(Written {
            write,
            before,
            after: ProvisionedAccount::try_from(after)?,
            revoked_keys,
        }))
    })
}

// --- Groups ---------------------------------------------------------------------------------------

#[derive(FromRow)]
struct TeamRow {
    id: i64,
    name: String,
    #[sqlx(try_from = "time::OffsetDateTime")]
    created_at: Instant,
}

#[derive(FromRow)]
struct MembershipRow {
    team_id: i64,
    user_id: i64,
    username: Option<String>,
}

fn group_of(team: TeamRow, memberships: &[MembershipRow]) -> ProvisionedGroup {
    ProvisionedGroup {
        id: team.id,
        name: team.name,
        created_at: team.created_at,
        members: memberships
            .iter()
            .filter(|membership| membership.team_id == team.id)
            .map(|membership| GroupMember {
                user_id: membership.user_id,
                username: membership.username.clone(),
            })
            .collect(),
    }
}

const MEMBERSHIPS: &str = "select m.team_id, m.user_id, u.username
                             from t_team_member m left join t_user u on u.id = m.user_id";

/// Every team by id — a total order, which a page needs and the table's own is not on PostgreSQL.
pub async fn groups(db: &Database) -> Result<Vec<(i64, String, Instant)>> {
    let rows: Vec<TeamRow> = on!(db, |pool, _engine| {
        sqlx::query_as::<_, TeamRow>("select id, name, created_at from t_team order by id")
            .fetch_all(pool)
            .await?
    });
    Ok(rows
        .into_iter()
        .map(|row| (row.id, row.name, row.created_at))
        .collect())
}

/// These teams with their members — two statements whatever their number: the memberships read once, with
/// their usernames.
pub async fn with_members(
    db: &Database,
    teams: &[(i64, String, Instant)],
) -> Result<Vec<ProvisionedGroup>> {
    if teams.is_empty() {
        return Ok(Vec::new());
    }
    let memberships: Vec<MembershipRow> = on!(db, |pool, engine| {
        sqlx::query_as::<_, MembershipRow>(&engine.sql(&text!(
            "{MEMBERSHIPS} order by m.team_id, m.user_id",
            MEMBERSHIPS
        )))
        .fetch_all(pool)
        .await?
    });
    Ok(teams
        .iter()
        .map(|(id, name, created_at)| {
            group_of(
                TeamRow {
                    id: *id,
                    name: name.clone(),
                    created_at: *created_at,
                },
                &memberships,
            )
        })
        .collect())
}

pub async fn group(db: &Database, id: i64) -> Result<Option<ProvisionedGroup>> {
    on!(db, |pool, engine| {
        let mut connection = pool.acquire().await?;
        let team: Option<TeamRow> = sqlx::query_as::<_, TeamRow>(
            &engine.sql("select id, name, created_at from t_team where id = ?"),
        )
        .bind(id)
        .fetch_optional(&mut *connection)
        .await?;
        let Some(team) = team else {
            return Ok(None);
        };
        let memberships: Vec<MembershipRow> =
            sqlx::query_as::<_, MembershipRow>(&engine.sql(&text!(
                "{MEMBERSHIPS} where m.team_id = ? order by m.user_id",
                MEMBERSHIPS
            )))
            .bind(id)
            .fetch_all(&mut *connection)
            .await?;
        Ok(Some(group_of(team, &memberships)))
    })
}

/// How a group's write ended. `NameTaken`: another team holds the name, whatever its case — nothing
/// written, the membership change beside it included. `Refused`: a PATCH operation's value was refused, and
/// the operations before it rolled back.
#[derive(Debug)]
pub enum GroupWrite {
    Absent,
    NameTaken,
    Refused(ScimRefusal),
    Written(ProvisionedGroup),
}

/// Runs `$body` (a `GroupWrite`) in a transaction of its own, committed only when it wrote — any other outcome
/// rolls back what the steps before it did.
macro_rules! group_transaction {
    ($db:expr, |$tx:ident| $body:expr) => {
        on!($db, |pool, _engine| {
            let mut transaction = pool.begin().await?;
            let outcome = {
                let mut $tx: InTransaction<'_, '_> = (&mut transaction).into();
                $body
            };
            if matches!(outcome, GroupWrite::Written(_)) {
                transaction.commit().await?;
            }
            Ok(outcome)
        })
    };
}

pub async fn create_group(
    db: &Database,
    name: &GroupName,
    members: &[MemberRef],
    now: Instant,
) -> Result<GroupWrite> {
    rerun_on_eviction(|| async {
        group_transaction!(db, |tx| {
            if name_taken(&mut tx, name, None).await? {
                GroupWrite::NameTaken
            } else {
                let id = insert_team(&mut tx, name, now).await?;
                join_all(&mut tx, id, members).await?;
                written(&mut tx, id).await?
            }
        })
    })
    .await
}

/// Replaces the name, when one is given, and **the whole membership** — a document without `members`
/// empties the team, as Java's replacement does.
pub async fn replace_group(
    db: &Database,
    id: i64,
    name: Option<&GroupName>,
    members: &[MemberRef],
) -> Result<GroupWrite> {
    rerun_on_eviction(|| async {
        group_transaction!(db, |tx| {
            if !lock_team(&mut tx, id).await? {
                GroupWrite::Absent
            } else if let Some(name) = name
                && name_taken(&mut tx, name, Some(id)).await?
            {
                GroupWrite::NameTaken
            } else {
                if let Some(name) = name {
                    rename(&mut tx, id, name).await?;
                }
                leave(&mut tx, id, None).await?;
                join_all(&mut tx, id, members).await?;
                written(&mut tx, id).await?
            }
        })
    })
    .await
}

/// Applies a PATCH's steps in order, in one transaction: the first refusal — a refused value, a name another
/// team holds — rolls back every step before it.
pub async fn patch_group(
    db: &Database,
    id: i64,
    steps: Vec<std::result::Result<GroupStep, ScimRefusal>>,
) -> Result<GroupWrite> {
    rerun_on_eviction(|| {
        let steps = steps.clone();
        async move {
            group_transaction!(db, |tx| {
                if lock_team(&mut tx, id).await? {
                    apply(&mut tx, id, steps).await?
                } else {
                    GroupWrite::Absent
                }
            })
        }
    })
    .await
}

async fn apply(
    tx: &mut InTransaction<'_, '_>,
    id: i64,
    steps: Vec<std::result::Result<GroupStep, ScimRefusal>>,
) -> Result<GroupWrite> {
    for step in steps {
        match step {
            Err(refusal) => return Ok(GroupWrite::Refused(refusal)),
            Ok(GroupStep::Rename(name)) => {
                if name_taken(tx, &name, Some(id)).await? {
                    return Ok(GroupWrite::NameTaken);
                }
                rename(tx, id, &name).await?;
            }
            Ok(GroupStep::AddMembers(members)) => join_all(tx, id, &members).await?,
            Ok(GroupStep::ReplaceMembers(members)) => {
                let mut listed = Vec::new();
                for member in &members {
                    if let Some(user) = resolve(tx, member).await?
                        && !listed.contains(&user)
                    {
                        listed.push(user);
                    }
                }
                let held = member_ids(tx, id).await?;
                // The others go, whatever set them; a listed member keeps its row and its channel; a
                // newcomer joins as SCIM's.
                for user in held.iter().filter(|user| !listed.contains(user)) {
                    leave(tx, id, Some(*user)).await?;
                }
                for user in listed.iter().filter(|user| !held.contains(user)) {
                    join(tx, id, *user).await?;
                }
            }
            Ok(GroupStep::RemoveMember(member)) => {
                if let Some(user) = resolve(tx, &member).await? {
                    leave(tx, id, Some(user)).await?;
                }
            }
            Ok(GroupStep::RemoveEvery) => leave(tx, id, None).await?,
        }
    }
    written(tx, id).await
}

/// Deletes a team with its memberships, its grants and its channel, in one transaction; its name, or `None`
/// when there was none — idempotent, as RFC 7644 lets it be.
pub async fn delete_group(db: &Database, id: i64) -> Result<Option<String>> {
    rerun_on_eviction(|| delete_group_once(db, id)).await
}

async fn delete_group_once(db: &Database, id: i64) -> Result<Option<String>> {
    on!(db, |pool, engine| {
        let mut transaction = pool.begin().await?;
        let name: Option<String> =
            sqlx::query_scalar(&engine.sql("select name from t_team where id = ? for update"))
                .bind(id)
                .fetch_optional(&mut *transaction)
                .await?;
        let Some(name) = name else {
            return Ok(None);
        };
        // Explicitly, not by the cascade: a capability (the team's webhook) must not outlive its team on an
        // engine that does not run one.
        for table in ["t_team_member", "t_team_target", "t_team_webhook"] {
            sqlx::query(&engine.sql(&text!("delete from {table} where team_id = ?", table)))
                .bind(id)
                .execute(&mut *transaction)
                .await?;
        }
        sqlx::Executor::execute(
            &mut *transaction,
            sqlx::raw_sql(&engine.sql(&text!("delete from t_team where id = {id}", id))),
        )
        .await?;
        transaction.commit().await?;
        Ok(Some(name))
    })
}

/// The team's row, locked for the transaction; `false` when there is none.
async fn lock_team(tx: &mut InTransaction<'_, '_>, id: i64) -> Result<bool> {
    let found: Option<i64> = within!(tx, |conn, engine| {
        sqlx::query_scalar(&engine.sql("select id from t_team where id = ? for update"))
            .bind(id)
            .fetch_optional(&mut *conn)
            .await?
    });
    Ok(found.is_some())
}

/// Whether a team other than `except` holds the name — Spring Data's `findByNameIgnoreCase`, `upper(name) =
/// upper(?)`. Asked before the write: the unique key answered a rename 500 on MySQL, whose collation folds
/// case, and stored a second "Payments" on PostgreSQL, whose does not.
async fn name_taken(
    tx: &mut InTransaction<'_, '_>,
    name: &GroupName,
    except: Option<i64>,
) -> Result<bool> {
    let found: Option<i64> = within!(tx, |conn, engine| {
        sqlx::query_scalar(
            &engine
                .sql("select id from t_team where upper(name) = upper(?) and id <> ? order by id"),
        )
        .bind(name.as_str())
        .bind(except.unwrap_or(-1))
        .fetch_optional(&mut *conn)
        .await?
    });
    Ok(found.is_some())
}

const INSERT_TEAM: &str = "insert into t_team (name, description, created_at) values (?, ?, ?)";

async fn insert_team(
    tx: &mut InTransaction<'_, '_>,
    name: &GroupName,
    now: Instant,
) -> Result<i64> {
    crate::insert_returning_id!(in tx, INSERT_TEAM, |q| q
        .bind(name.as_str())
        .bind(DESCRIPTION)
        .bind(now.offset_date_time()))
}

async fn rename(tx: &mut InTransaction<'_, '_>, id: i64, name: &GroupName) -> Result<()> {
    within!(tx, |conn, engine| {
        sqlx::query(&engine.sql("update t_team set name = ? where id = ?"))
            .bind(name.as_str())
            .bind(id)
            .execute(&mut *conn)
            .await?;
    });
    Ok(())
}

/// `resolveUserId`: the account an id or a username names, when there is one — an id no account holds is
/// skipped, as an unknown username is: it reached the insert, and the foreign key answered 500.
async fn resolve(tx: &mut InTransaction<'_, '_>, member: &MemberRef) -> Result<Option<i64>> {
    Ok(within!(tx, |conn, engine| match member {
        MemberRef::Id(id) => {
            sqlx::query_scalar(&engine.sql("select id from t_user where id = ?"))
                .bind(*id)
                .fetch_optional(&mut *conn)
                .await?
        }
        MemberRef::Name(username) => {
            sqlx::query_scalar(&engine.sql("select id from t_user where username = ? order by id"))
                .bind(username.as_str())
                .fetch_optional(&mut *conn)
                .await?
        }
    }))
}

async fn member_ids(tx: &mut InTransaction<'_, '_>, id: i64) -> Result<Vec<i64>> {
    Ok(within!(tx, |conn, engine| {
        sqlx::query_scalar(&engine.sql("select user_id from t_team_member where team_id = ?"))
            .bind(id)
            .fetch_all(&mut *conn)
            .await?
    }))
}

/// Each account named that exists joins the team.
async fn join_all(tx: &mut InTransaction<'_, '_>, id: i64, members: &[MemberRef]) -> Result<()> {
    for member in members {
        if let Some(user) = resolve(tx, member).await? {
            join(tx, id, user).await?;
        }
    }
    Ok(())
}

/// The account joins the team as SCIM's; already a member, its row is marked SCIM's — Java's `save` merges
/// the row it finds.
async fn join(tx: &mut InTransaction<'_, '_>, team: i64, user: i64) -> Result<()> {
    within!(tx, |conn, engine| {
        let upsert = match engine {
            Engine::MySql => {
                "insert into t_team_member (team_id, user_id, origin) values (?, ?, ?)
                 on duplicate key update origin = values(origin)"
            }
            Engine::Postgres => {
                "insert into t_team_member (team_id, user_id, origin) values ($1, $2, $3)
                 on conflict (team_id, user_id) do update set origin = excluded.origin"
            }
        };
        sqlx::query(upsert)
            .bind(team)
            .bind(user)
            .bind(ORIGIN)
            .execute(&mut *conn)
            .await?;
    });
    Ok(())
}

/// One member leaves the team, or (`None`) every member does.
async fn leave(tx: &mut InTransaction<'_, '_>, team: i64, user: Option<i64>) -> Result<()> {
    within!(tx, |conn, engine| match user {
        Some(user) => {
            sqlx::query(&engine.sql("delete from t_team_member where team_id = ? and user_id = ?"))
                .bind(team)
                .bind(user)
                .execute(&mut *conn)
                .await?;
        }
        None => {
            sqlx::query(&engine.sql("delete from t_team_member where team_id = ?"))
                .bind(team)
                .execute(&mut *conn)
                .await?;
        }
    });
    Ok(())
}

/// The team as the transaction now sees it, as written.
async fn written(tx: &mut InTransaction<'_, '_>, id: i64) -> Result<GroupWrite> {
    let team: Option<TeamRow> = within!(tx, |conn, engine| {
        sqlx::query_as::<_, TeamRow>(
            &engine.sql("select id, name, created_at from t_team where id = ?"),
        )
        .bind(id)
        .fetch_optional(&mut *conn)
        .await?
    });
    let Some(team) = team else {
        return Ok(GroupWrite::Absent);
    };
    let memberships: Vec<MembershipRow> = within!(tx, |conn, engine| {
        sqlx::query_as::<_, MembershipRow>(&engine.sql(&text!(
            "{MEMBERSHIPS} where m.team_id = ? order by m.user_id",
            MEMBERSHIPS
        )))
        .bind(id)
        .fetch_all(&mut *conn)
        .await?
    });
    Ok(GroupWrite::Written(group_of(team, &memberships)))
}
