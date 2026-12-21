//! The second factor's rows: an account's sealed TOTP secret, its sealed backup codes and the last time
//! step it used (`t_user`), and the challenges waiting between a password and its code
//! (`t_mfa_challenge`) — Java's `UserRepository` and `MfaChallengeRepository` statements.
//!
//! **Every write that decides is conditional, and its row count is the answer.** A code is accepted only
//! if the step it matched is past the last one used (`advance_step`): of two sign-ins presenting the same
//! code at once, one advances the step and the other finds it taken — the replay refused. A backup code is
//! spent only if the codes are still the ones read (`replace_backup_codes`). A challenge's tries are
//! counted by the database (`count_attempt`), never read, incremented and written back.

use crate::eviction::rerun_on_eviction;
use crate::text;
use crate::{Database, Result, StorageError, flag, on};
use vectispire_domain::mfa::CHALLENGES_PER_ACCOUNT;
use vectispire_kernel::ids::UserId;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::text::truncate_utf16;

/// An account's second factor as stored: sealed values, opened by the caller with its keys.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredFactor {
    pub enabled: bool,
    pub secret: Option<String>,
    pub backup_codes: Option<String>,
}

impl std::fmt::Debug for StoredFactor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredFactor")
            .field("enabled", &self.enabled)
            .finish_non_exhaustive()
    }
}

#[derive(sqlx::FromRow)]
struct FactorRow {
    enabled: i64,
    totp_secret: Option<String>,
    mfa_backup_codes: Option<String>,
}

pub async fn factor(db: &Database, account: UserId) -> Result<Option<StoredFactor>> {
    let row: Option<FactorRow> = on!(db, |pool, engine| {
        sqlx::query_as::<_, FactorRow>(&engine.sql(&text!(
            "select {} as enabled, totp_secret, mfa_backup_codes from t_user where id = ?",
            engine.flag("mfa_enabled")
        )))
        .bind(account.0)
        .fetch_optional(pool)
        .await?
    });
    Ok(row.map(|row| StoredFactor {
        enabled: flag(row.enabled),
        secret: row.totp_secret,
        backup_codes: row.mfa_backup_codes,
    }))
}

/// Enrols: the factor on, its sealed secret and codes, and the step that proved it — **that code opens
/// no sign-in after**. Only over an account with none: `false` when another enrolment got there first,
/// which Java, reading then saving, let replace silently.
pub async fn enable(
    db: &Database,
    account: UserId,
    sealed_secret: &str,
    sealed_codes: &str,
    proved_step: i64,
    now: Instant,
) -> Result<bool> {
    rerun_on_eviction(|| enable_once(db, account, sealed_secret, sealed_codes, proved_step, now))
        .await
}

async fn enable_once(
    db: &Database,
    account: UserId,
    sealed_secret: &str,
    sealed_codes: &str,
    proved_step: i64,
    now: Instant,
) -> Result<bool> {
    on!(db, |pool, engine| {
        let done = sqlx::query(&engine.sql(
            "update t_user set mfa_enabled = true, totp_secret = ?, mfa_backup_codes = ?, totp_last_step = ?, updated_at = ?
              where id = ? and mfa_enabled = false",
        ))
        .bind(sealed_secret)
        .bind(sealed_codes)
        .bind(proved_step)
        .bind(now.offset_date_time())
        .bind(account.0)
        .execute(pool)
        .await?;
        Ok(done.rows_affected() == 1)
    })
}

/// One's own factor replaced on proof of the current one, in one transaction: the new sealed secret and
/// backup codes, the step that proved the new secret (**that code opens no sign-in after**), every other
/// session of the account ended and every challenge waiting for a code of the old factor dropped.
///
/// **Only over the factor that was proved**: `proved_secret` is the sealed secret as it stood when the
/// current code was checked, so a factor removed, reset or replaced meanwhile is not overwritten — `None`,
/// and nothing changes. Otherwise, how many other sessions were ended. Half of it would leave a session
/// opened with the old factor — perhaps the stolen phone's — alive past the change meant to end it.
///
/// **The proof is spent here, by the same statement, or not at all** ([`ProvedBy`]): a time code's step must
/// still be past the last one used, a backup code's set must still be the one read — and the new factor's codes
/// replace that set. Spent beforehand in a write of its own, a backup code was gone even when the swap then
/// found the factor changed and answered 409: the code lost for a change that never happened.
pub async fn replace(
    db: &Database,
    account: UserId,
    change: Replace<'_>,
    now: Instant,
) -> Result<Option<u64>> {
    rerun_on_eviction(|| replace_once(db, account, change, now)).await
}

async fn replace_once(
    db: &Database,
    account: UserId,
    change: Replace<'_>,
    now: Instant,
) -> Result<Option<u64>> {
    // Rather than `totp_secret = ? or (? is null and …)`: an untyped null parameter is a type error on
    // PostgreSQL. Compile-time fragments only; every value is bound.
    let secret_held = match change.proved_secret {
        Some(_) => " and totp_secret = ?",
        None => " and totp_secret is null",
    };
    let proof_unspent = match change.proved_by {
        ProvedBy::TimeStep(_) => " and (totp_last_step is null or totp_last_step < ?)",
        ProvedBy::BackupCodes(_) => " and mfa_backup_codes = ?",
    };
    let statement = text!(
        "update t_user set totp_secret = ?, mfa_backup_codes = ?, totp_last_step = ?, updated_at = ?
          where id = ? and mfa_enabled = true{secret_held}{proof_unspent}"
    , secret_held, proof_unspent);
    on!(db, |pool, engine| {
        let mut transaction = pool.begin().await?;
        let mut update = sqlx::query(&engine.sql(&statement))
            .bind(change.sealed_secret)
            .bind(change.sealed_codes)
            .bind(change.proved_step)
            .bind(now.offset_date_time())
            .bind(account.0);
        if let Some(proved) = change.proved_secret {
            update = update.bind(proved);
        }
        update = match change.proved_by {
            ProvedBy::TimeStep(step) => update.bind(step),
            ProvedBy::BackupCodes(codes) => update.bind(codes),
        };
        let replaced = update.execute(&mut *transaction).await?;
        if replaced.rows_affected() != 1 {
            transaction.rollback().await?;
            return Ok(None);
        }
        let ended =
            sqlx::query(&engine.sql("delete from t_session where user_id = ? and token_hash <> ?"))
                .bind(account.0)
                .bind(change.keep_session)
                .execute(&mut *transaction)
                .await?
                .rows_affected();
        sqlx::query(&engine.sql("delete from t_mfa_challenge where user_id = ?"))
            .bind(account.0)
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await?;
        Ok(Some(ended))
    })
}

/// How the current factor was proved, and what [`replace`] spends of it in its own statement.
#[derive(Clone, Copy)]
pub enum ProvedBy<'a> {
    /// A time code of the current secret at this step: still past the last step used, or it is a replay.
    TimeStep(i64),
    /// One of the backup codes, the sealed set as read: still that set, or another sign-in spent one meanwhile.
    /// The replacement's codes take its place — the code is spent with the set.
    BackupCodes(&'a str),
}

/// The step, never the sealed set.
impl std::fmt::Debug for ProvedBy<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TimeStep(step) => f.debug_tuple("TimeStep").field(step).finish(),
            Self::BackupCodes(_) => f.write_str("BackupCodes(..)"),
        }
    }
}

/// What [`replace`] writes, and over what.
#[derive(Clone, Copy)]
pub struct Replace<'a> {
    /// The sealed secret the current code was checked against; `None` for a factor holding backup codes only.
    pub proved_secret: Option<&'a str>,
    /// The proof, spent by the replacement or not at all.
    pub proved_by: ProvedBy<'a>,
    pub sealed_secret: &'a str,
    pub sealed_codes: &'a str,
    /// The step of the new secret's code that proved it.
    pub proved_step: i64,
    /// The session asking, which stays: it proved the old factor and now the new one.
    pub keep_session: &'a str,
}

impl std::fmt::Debug for Replace<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Replace")
            .field("proved_step", &self.proved_step)
            .finish_non_exhaustive()
    }
}

/// A try given back: the code presented with it was never compared, because the factor's secret could not be
/// opened — the key custody's outage, not the presenter's mistake. Never below zero.
pub async fn uncount_attempt(db: &Database, token_hash: &str) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "update t_mfa_challenge set attempts = attempts - 1 where token_hash = ? and attempts > 0",
        ))
        .bind(token_hash)
        .execute(pool)
        .await?;
        Ok(())
    })
}

/// Disarms: nothing of the factor is kept.
pub async fn disable(db: &Database, account: UserId, now: Instant) -> Result<()> {
    rerun_on_eviction(|| disable_once(db, account, now)).await
}

async fn disable_once(db: &Database, account: UserId, now: Instant) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "update t_user set mfa_enabled = false, totp_secret = null, mfa_backup_codes = null, totp_last_step = null,
                    updated_at = ? where id = ?",
        ))
        .bind(now.offset_date_time())
        .bind(account.0)
        .execute(pool)
        .await?;
        Ok(())
    })
}

/// `advanceTotpStep`: records `step` as used, **only past the last one** — `false` for a code already
/// used, or one older than a code used since: it is the replay.
pub async fn advance_step(db: &Database, account: UserId, step: i64) -> Result<bool> {
    rerun_on_eviction(|| advance_step_once(db, account, step)).await
}

async fn advance_step_once(db: &Database, account: UserId, step: i64) -> Result<bool> {
    on!(db, |pool, engine| {
        let done = sqlx::query(&engine.sql(
            "update t_user set totp_last_step = ?
              where id = ? and (totp_last_step is null or totp_last_step < ?)",
        ))
        .bind(step)
        .bind(account.0)
        .bind(step)
        .execute(pool)
        .await?;
        Ok(done.rows_affected() == 1)
    })
}

/// `replaceTotpSecret`: a secret re-sealed under the current key, only if it is still the value read.
pub async fn replace_secret(
    db: &Database,
    account: UserId,
    expected: &str,
    replacement: &str,
) -> Result<bool> {
    rerun_on_eviction(|| replace_secret_once(db, account, expected, replacement)).await
}

async fn replace_secret_once(
    db: &Database,
    account: UserId,
    expected: &str,
    replacement: &str,
) -> Result<bool> {
    on!(db, |pool, engine| {
        let done = sqlx::query(
            &engine.sql("update t_user set totp_secret = ? where id = ? and totp_secret = ?"),
        )
        .bind(replacement)
        .bind(account.0)
        .bind(expected)
        .execute(pool)
        .await?;
        Ok(done.rows_affected() == 1)
    })
}

/// `replaceBackupCodes`: the codes replaced — one spent, or re-sealed — only if they are still the ones
/// read. `false`: another sign-in spent one in between, perhaps this very code.
pub async fn replace_backup_codes(
    db: &Database,
    account: UserId,
    expected: &str,
    replacement: &str,
    now: Instant,
) -> Result<bool> {
    rerun_on_eviction(|| replace_backup_codes_once(db, account, expected, replacement, now)).await
}

async fn replace_backup_codes_once(
    db: &Database,
    account: UserId,
    expected: &str,
    replacement: &str,
    now: Instant,
) -> Result<bool> {
    on!(db, |pool, engine| {
        let done = sqlx::query(&engine.sql(
            "update t_user set mfa_backup_codes = ?, updated_at = ? where id = ? and mfa_backup_codes = ?",
        ))
        .bind(replacement)
        .bind(now.offset_date_time())
        .bind(account.0)
        .bind(expected)
        .execute(pool)
        .await?;
        Ok(done.rows_affected() == 1)
    })
}

/// A challenge waiting for its code. Its token is held as its SHA-256, as a session's is: a reader of the
/// table holds nothing they can present.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Challenge {
    pub user_id: i64,
    #[sqlx(try_from = "time::OffsetDateTime")]
    pub expires_at: Instant,
    pub attempts: i64,
    pub user_agent: Option<String>,
    pub ip_address: Option<String>,
}

/// Where the password was presented from: the session the code opens is recorded as opened from there.
#[derive(Debug, Clone, Copy)]
pub struct ChallengeOrigin<'a> {
    pub user_agent: Option<&'a str>,
    pub ip_address: Option<&'a str>,
}

/// `rememberChallenge`: sweeps what nobody came back for, **drops the account's oldest past
/// [`CHALLENGES_PER_ACCOUNT`]**, then stores the challenge unless `cap` live ones already wait — `false`, and
/// nothing stored. **In the database, so any instance answers the code.** Java bounded only the total, which
/// one account signing in in a loop could fill for everybody.
pub async fn remember_challenge(
    db: &Database,
    token_hash: &str,
    account: i64,
    expires_at: Instant,
    origin: ChallengeOrigin<'_>,
    cap: i64,
    now: Instant,
) -> Result<bool> {
    const ATTEMPTS: u32 = 5;
    for attempt in 1..=ATTEMPTS {
        match rerun_on_eviction(|| {
            remember_challenge_once(db, token_hash, account, expires_at, origin, cap, now)
        })
        .await
        {
            Err(StorageError::Database(error))
                if attempt < ATTEMPTS && crate::is_lock_failure(&error) =>
            {
                tokio::time::sleep(std::time::Duration::from_millis(10 * u64::from(attempt))).await;
            }
            outcome => return outcome,
        }
    }
    Err(StorageError::Corrupt(format!(
        "mfa remember_challenge for account {account} could not settle after {ATTEMPTS} attempts"
    )))
}

async fn remember_challenge_once(
    db: &Database,
    token_hash: &str,
    account: i64,
    expires_at: Instant,
    origin: ChallengeOrigin<'_>,
    cap: i64,
    now: Instant,
) -> Result<bool> {
    on!(db, |pool, engine| {
        let mut tx = pool.begin().await?;
        sqlx::query(&engine.sql("delete from t_mfa_challenge where expires_at < ?"))
            .bind(now.offset_date_time())
            .execute(&mut *tx)
            .await?;
        // Every challenge lives as long: the latest to expire is the newest. Two sign-ins of one account at
        // the same instant may each keep one more than the bound — never a growth a loop can drive.
        let held: Vec<String> = sqlx::query_scalar(&engine.sql(
            "select token_hash from t_mfa_challenge where user_id = ? order by expires_at desc, token_hash for update",
        ))
        .bind(account)
        .fetch_all(&mut *tx)
        .await?;
        for oldest in held.iter().skip(CHALLENGES_PER_ACCOUNT.saturating_sub(1)) {
            sqlx::query(&engine.sql("delete from t_mfa_challenge where token_hash = ?"))
                .bind(oldest)
                .execute(&mut *tx)
                .await?;
        }
        let live: i64 = sqlx::query_scalar(&engine.sql(&text!(
            "select {} from t_mfa_challenge where expires_at > ?",
            engine.as_bigint("count(*)")
        )))
        .bind(now.offset_date_time())
        .fetch_one(&mut *tx)
        .await?;
        if live >= cap {
            tx.commit().await?;
            return Ok(false);
        }
        sqlx::query(&engine.sql(
            "insert into t_mfa_challenge (token_hash, user_id, expires_at, attempts, user_agent, ip_address)
             values (?, ?, ?, 0, ?, ?)",
        ))
        .bind(token_hash)
        .bind(account)
        .bind(expires_at.offset_date_time())
        // Clipped to the columns, as a session's are: a User-Agent past 255 failed the insert after the
        // password had been accepted — a 500 for an account with a second factor.
        .bind(origin.user_agent.map(|v| truncate_utf16(v, 255)))
        .bind(origin.ip_address.map(|v| truncate_utf16(v, 64)))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(true)
    })
}

pub async fn challenge(db: &Database, token_hash: &str) -> Result<Option<Challenge>> {
    on!(db, |pool, engine| {
        Ok(sqlx::query_as::<_, Challenge>(&engine.sql(&text!(
            "select user_id, expires_at, {} as attempts, user_agent, ip_address from t_mfa_challenge where token_hash = ?", engine.as_bigint("attempts"))))
        .bind(token_hash)
        .fetch_optional(pool)
        .await?)
    })
}

/// Counts one presentation **before the code is checked**, by the database, and reads the count back:
/// codes sent together each see the ones before them. `None` when the challenge is gone meanwhile.
pub async fn count_attempt(db: &Database, token_hash: &str) -> Result<Option<i64>> {
    const ATTEMPTS: u32 = 5;
    for attempt in 1..=ATTEMPTS {
        match rerun_on_eviction(|| count_attempt_once(db, token_hash)).await {
            Err(StorageError::Database(error))
                if attempt < ATTEMPTS && crate::is_lock_failure(&error) =>
            {
                tokio::time::sleep(std::time::Duration::from_millis(10 * u64::from(attempt))).await;
            }
            outcome => return outcome,
        }
    }
    Err(StorageError::Corrupt(
        "mfa count_attempt could not settle after 5 attempts".into(),
    ))
}

async fn count_attempt_once(db: &Database, token_hash: &str) -> Result<Option<i64>> {
    on!(db, |pool, engine| {
        let mut tx = pool.begin().await?;
        sqlx::query(
            &engine.sql("update t_mfa_challenge set attempts = attempts + 1 where token_hash = ?"),
        )
        .bind(token_hash)
        .execute(&mut *tx)
        .await?;
        let count: Option<i64> = sqlx::query_scalar(&engine.sql(&text!(
            "select {} from t_mfa_challenge where token_hash = ?",
            engine.as_bigint("attempts")
        )))
        .bind(token_hash)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(count)
    })
}

/// Destroys one challenge.
pub async fn discard(db: &Database, token_hash: &str) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql("delete from t_mfa_challenge where token_hash = ?"))
            .bind(token_hash)
            .execute(pool)
            .await?;
        Ok(())
    })
}
