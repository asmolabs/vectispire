//! Accounts (`t_user`).

use crate::eviction::rerun_on_eviction;
use crate::text;
use crate::{Database, Engine, Result, StorageError, flag, on};
use vectispire_domain::account::Username;
use vectispire_domain::role::Role;
use vectispire_domain::view::{InterfaceLanguage, ViewMode};
use vectispire_kernel::ids::UserId;
use vectispire_kernel::instant::Instant;

/// An account as authentication reads it. `Debug` leaves the hash out.
#[derive(Clone)]
pub struct Account {
    pub id: i64,
    pub username: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub role: Role,
    pub active: bool,
    pub must_change_password: bool,
    pub mfa_enabled: bool,
    pub password_hash: Option<String>,
    /// Bound to an identity provider's subject (`t_user.keycloak_id`): it signs in through the provider.
    pub federated: bool,
    /// The view the account last chose — `None` while it never chose, and its role decides (`ViewMode::of`).
    pub view: Option<ViewMode>,
    /// The language the account last chose — `None` while it never chose, and `default_language` decides.
    pub language: Option<InterfaceLanguage>,
}

impl Account {
    /// **The hash a password sign-in is compared with — none for an account bound to a provider.** The
    /// binding wrote the subject and left the password where it was, so the account kept two doors: with
    /// password sign-in open beside the provider, its password alone opened a session the realm's second
    /// factor never saw, and went on opening one after the provider had disabled the person. Refused at the
    /// door rather than wiped at the binding: the accounts bound before this are covered too, and nothing
    /// is destroyed that an operator who unbinds an account by hand would want back.
    #[must_use]
    pub fn sign_in_password(&self) -> Option<&str> {
        if self.federated {
            None
        } else {
            self.password_hash.as_deref()
        }
    }
}

impl std::fmt::Debug for Account {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Account")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("role", &self.role)
            .field("active", &self.active)
            .finish_non_exhaustive()
    }
}

/// The view `t_user.view_mode` holds — **and a view nobody can name is read as "never chose"**, logged, where
/// an unknown role is refused. The two are not alike: a defaulted role is a right nobody granted, a defaulted
/// view is a menu. Refusing here would refuse the account everything — every request loads it — over a
/// preference, and the day a later version's third view meets a binary rolled back to this one, that would be
/// every account that had chosen it.
pub(crate) fn stored_view(account: i64, stored: Option<&str>) -> Option<ViewMode> {
    let stored = stored?;
    let view = ViewMode::from_wire(stored);
    if view.is_none() {
        tracing::warn!(account, view = stored, "unknown view: the role's is shown");
    }
    view
}

/// The language `t_user.interface_language` holds — read as "never chose" when nobody can name it, for the
/// reason [`stored_view`] gives: a preference, never worth refusing the account over.
pub(crate) fn stored_language(account: i64, stored: Option<&str>) -> Option<InterfaceLanguage> {
    let stored = stored?;
    let language = InterfaceLanguage::from_wire(stored);
    if language.is_none() {
        tracing::warn!(
            account,
            language = stored,
            "unknown language: the default is shown"
        );
    }
    language
}

#[derive(sqlx::FromRow)]
struct AccountRow {
    id: i64,
    username: String,
    email: Option<String>,
    display_name: Option<String>,
    role: String,
    is_active: i64,
    must_change_password: i64,
    mfa_enabled: i64,
    password: Option<String>,
    federated: i64,
    view_mode: Option<String>,
    interface_language: Option<String>,
}

impl TryFrom<AccountRow> for Account {
    type Error = StorageError;

    fn try_from(row: AccountRow) -> Result<Self> {
        let view = stored_view(row.id, row.view_mode.as_deref());
        let language = stored_language(row.id, row.interface_language.as_deref());
        Ok(Self {
            view,
            language,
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
            password_hash: row.password,
            federated: flag(row.federated),
        })
    }
}

fn select(engine: Engine, condition: impl crate::Fragment) -> crate::Sql<'static> {
    let sql = text!(
        "select id, username, email, display_name, role, {} as is_active, {} as must_change_password, \
         {} as mfa_enabled, password, {} as federated, view_mode, interface_language from t_user where {condition}",
        engine.flag("is_active"),
        engine.flag("must_change_password"),
        engine.flag("mfa_enabled"),
        engine.as_bigint("case when keycloak_id is null then 0 else 1 end"),
        condition
    );
    engine.sql(&sql).into_owned()
}

/// By sign-in name, **as the column compares it — and the engines differ**, as they do for the
/// Java control plane: MySQL's collation ignores case and accents (`Alice` signs in as `alice`),
/// PostgreSQL compares exactly, and its unique key lets `Alice` and `alice` be two accounts. Folding
/// on PostgreSQL here would match two rows for one name. The caller refuses names no account can
/// hold before asking, so what the MySQL collation reads past opens no account.
pub async fn find_by_username(db: &Database, username: &Username) -> Result<Option<Account>> {
    let row = rerun_on_eviction(|| async {
        on!(db, |pool, engine| {
            Ok(
                sqlx::query_as::<_, AccountRow>(&select(engine, "username = ?"))
                    .bind(username.as_str())
                    .fetch_optional(pool)
                    .await?,
            )
        })
    })
    .await?;
    row.map(Account::try_from).transpose()
}

pub async fn find_by_id(db: &Database, id: UserId) -> Result<Option<Account>> {
    let row = rerun_on_eviction(|| async {
        on!(db, |pool, engine| {
            Ok(sqlx::query_as::<_, AccountRow>(&select(engine, "id = ?"))
                .bind(id.0)
                .fetch_optional(pool)
                .await?)
        })
    })
    .await?;
    row.map(Account::try_from).transpose()
}

/// The active accounts holding `role`, by name — who a person is told to ask (a CISO). Active is decided here, on
/// the flag the sign-in reads, rather than in the statement: the engines store it differently.
pub async fn active_with_role(db: &Database, role: Role) -> Result<Vec<Account>> {
    let rows: Vec<AccountRow> = rerun_on_eviction(|| async {
        on!(db, |pool, engine| {
            Ok(
                sqlx::query_as::<_, AccountRow>(&select(engine, "role = ? order by username, id"))
                    .bind(role.wire_name())
                    .fetch_all(pool)
                    .await?,
            )
        })
    })
    .await?;
    let mut found = Vec::with_capacity(rows.len());
    for row in rows {
        let account = Account::try_from(row)?;
        if account.active {
            found.push(account);
        }
    }
    Ok(found)
}

/// Every active account, whatever its role — what "Is this being used?" counts.
pub async fn active(db: &Database) -> Result<Vec<Account>> {
    let rows: Vec<AccountRow> = rerun_on_eviction(|| async {
        on!(db, |pool, engine| {
            Ok(
                sqlx::query_as::<_, AccountRow>(&select(engine, "1 = 1 order by id"))
                    .fetch_all(pool)
                    .await?,
            )
        })
    })
    .await?;
    let mut found = Vec::with_capacity(rows.len());
    for row in rows {
        let account = Account::try_from(row)?;
        if account.active {
            found.push(account);
        }
    }
    Ok(found)
}

/// These accounts, those that exist, in one statement per thousand — what a list naming accounts reads them by.
pub async fn find_by_ids(db: &Database, ids: &[UserId]) -> Result<Vec<Account>> {
    let mut found = Vec::with_capacity(ids.len());
    for batch in ids.chunks(1_000) {
        let condition = text!("id in ({})", crate::marks(batch.len()));
        let rows: Vec<AccountRow> = rerun_on_eviction(|| async {
            on!(db, |pool, engine| {
                let sql = select(engine, &condition);
                let mut query = sqlx::query_as::<_, AccountRow>(&sql);
                for id in batch {
                    query = query.bind(id.0);
                }
                Ok(query.fetch_all(pool).await?)
            })
        })
        .await?;
        for row in rows {
            found.push(Account::try_from(row)?);
        }
    }
    Ok(found)
}

/// The account's own choice of view, kept for its next sign-in — whichever browser it signs in from.
///
/// **`updated_at` is left alone**: SCIM answers it as the account's `meta.lastModified`, and a person
/// rearranging their own menu changed nothing a directory manages.
pub async fn set_view(db: &Database, id: UserId, view: ViewMode) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql("update t_user set view_mode = ? where id = ?"))
            .bind(view.wire_name())
            .bind(id.0)
            .execute(pool)
            .await?;
        Ok(())
    })
}

/// The account's own choice of language, kept for its next sign-in — whichever browser it signs in from.
/// `updated_at` is left alone, as [`set_view`] leaves it.
pub async fn set_language(db: &Database, id: UserId, language: InterfaceLanguage) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql("update t_user set interface_language = ? where id = ?"))
            .bind(language.wire_name())
            .bind(id.0)
            .execute(pool)
            .await?;
        Ok(())
    })
}

pub async fn count(db: &Database) -> Result<i64> {
    rerun_on_eviction(|| async {
        on!(db, |pool, _engine| Ok(sqlx::query_scalar(
            "select count(*) from t_user"
        )
        .fetch_one(pool)
        .await?))
    })
    .await
}

/// Replaces the password hash and the must-change flag together — a rehash on sign-in.
pub async fn set_password(
    db: &Database,
    id: UserId,
    hash: &str,
    must_change: bool,
    now: Instant,
) -> Result<()> {
    rerun_on_eviction(|| set_password_once(db, id, hash, must_change, now)).await
}

async fn set_password_once(
    db: &Database,
    id: UserId,
    hash: &str,
    must_change: bool,
    now: Instant,
) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "update t_user set password = ?, must_change_password = ?, updated_at = ? where id = ?",
        ))
        .bind(hash)
        .bind(must_change)
        .bind(now.offset_date_time())
        .bind(id.0)
        .execute(pool)
        .await?;
        Ok(())
    })
}

const INSERT: &str = "insert into t_user (username, display_name, password, role, is_active, must_change_password, created_at, updated_at)
     values (?, ?, ?, ?, true, ?, ?, ?)";

/// A new account; its id. The id comes back from `last_insert_id` on MySQL and from `returning`
/// on PostgreSQL, which has no session-wide last id.
pub async fn insert(
    db: &Database,
    username: &str,
    display_name: Option<&str>,
    role: Role,
    password_hash: &str,
    must_change_password: bool,
    now: Instant,
) -> Result<i64> {
    rerun_on_eviction(|| async {
        crate::insert_returning_id!(db, INSERT, |q| q
            .bind(username)
            .bind(display_name)
            .bind(password_hash)
            .bind(role.wire_name())
            .bind(must_change_password)
            .bind(now.offset_date_time())
            .bind(now.offset_date_time()))
    })
    .await
}

/// An API key revoked with its owner's password change.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct RevokedKey {
    pub id: String,
    pub name: String,
}

/// One's own password change, in one transaction: the hash replaced and the must-change flag
/// lifted, every other session closed, every API key the account owns revoked. Half of it would
/// leave a stolen session or key working past the change meant to end it.
pub async fn change_own_password(
    db: &Database,
    id: UserId,
    hash: &str,
    now: Instant,
    keep_session: Option<&str>,
) -> Result<Vec<RevokedKey>> {
    rerun_on_eviction(|| change_own_password_once(db, id, hash, now, keep_session)).await
}

async fn change_own_password_once(
    db: &Database,
    id: UserId,
    hash: &str,
    now: Instant,
    keep_session: Option<&str>,
) -> Result<Vec<RevokedKey>> {
    on!(db, |pool, engine| {
        let mut transaction = pool.begin().await?;
        sqlx::query(&engine.sql("update t_user set password = ?, must_change_password = false, updated_at = ? where id = ?"))
            .bind(hash)
            .bind(now.offset_date_time())
            .bind(id.0)
            .execute(&mut *transaction)
            .await?;
        if let Some(kept) = keep_session {
            sqlx::query(&engine.sql("delete from t_session where user_id = ? and token_hash <> ?"))
                .bind(id.0)
                .bind(kept)
                .execute(&mut *transaction)
                .await?;
        }
        // **The challenges waiting for a code go with the old password**: a sign-in that proved it before
        // the change would otherwise still open a session with its code, minutes after the change meant
        // to shut its holder out.
        sqlx::query(&engine.sql("delete from t_mfa_challenge where user_id = ?"))
            .bind(id.0)
            .execute(&mut *transaction)
            .await?;
        let mut revoked = sqlx::query_as::<_, RevokedKey>(
            &engine.sql("select id, name from t_api_key where owner_user_id = ?"),
        )
        .bind(id.0)
        .fetch_all(&mut *transaction)
        .await?;
        for key in &mut revoked {
            key.id = key.id.trim().to_owned();
        }
        // Sent as text rather than prepared: MySQL refuses a prepared `delete` on a referenced table
        // under table-definition cache eviction (error 1615); `id` is an `i64` composed via `text!`.
        sqlx::Executor::execute(
            &mut *transaction,
            sqlx::raw_sql(&engine.sql(&text!(
                "delete from t_api_key where owner_user_id = {id}",
                id = id.0
            ))),
        )
        .await?;
        transaction.commit().await?;
        Ok(revoked)
    })
}

/// The first account, if the table is empty — Java's `BootstrapService`. `false` when another
/// instance created one first, which is not a failure.
pub async fn create_first(
    db: &Database,
    username: &Username,
    hash: &str,
    now: Instant,
) -> Result<bool> {
    rerun_on_eviction(|| create_first_once(db, username, hash, now)).await
}

async fn create_first_once(
    db: &Database,
    username: &Username,
    hash: &str,
    now: Instant,
) -> Result<bool> {
    on!(db, |pool, engine| {
        let mut transaction = pool.begin().await?;
        // Two instances starting together create one account. MySQL: the count's lock covers the
        // table's gap. PostgreSQL refuses `for update` on an aggregate, so the table is locked
        // against other writers for the transaction instead.
        let existing: i64 = match engine {
            Engine::MySql => {
                sqlx::query_scalar("select count(*) from t_user for update")
                    .fetch_one(&mut *transaction)
                    .await?
            }
            Engine::Postgres => {
                sqlx::query("lock table t_user in share row exclusive mode")
                    .execute(&mut *transaction)
                    .await?;
                sqlx::query_scalar("select count(*) from t_user")
                    .fetch_one(&mut *transaction)
                    .await?
            }
        };
        if existing > 0 {
            return Ok(false);
        }
        sqlx::query(&engine.sql(
            "insert into t_user (username, password, role, is_active, must_change_password, created_at, updated_at)
             values (?, ?, 'SUPERUSER', true, true, ?, ?)",
        ))
        .bind(username.as_str())
        .bind(hash)
        .bind(now.offset_date_time())
        .bind(now.offset_date_time())
        .execute(&mut *transaction)
        .await?;
        // A new installation starts partitioned; an upgrade, which has accounts, never passes here.
        let seed = match engine {
            Engine::MySql => {
                "insert ignore into t_setting (`key`, value) values ('target_visibility', 'assigned')"
            }
            Engine::Postgres => {
                "insert into t_setting (\"key\", value) values ('target_visibility', 'assigned') on conflict do nothing"
            }
        };
        sqlx::query(seed).execute(&mut *transaction).await?;
        transaction.commit().await?;
        Ok(true)
    })
}
