//! The account changes four-eyes holds for a second administrator (`t_account_request`) — filed, listed,
//! approved or rejected — and the independence the approval reads (`t_account_administration`): Java's
//! `AccountRequestService`, `AccountAdministrationService.file` and `ApproverIndependence`.
//!
//! **A request is decided under its row lock, in one transaction with the change it applies**: two
//! administrators deciding at once are ordered, and the second reads the first one's decision. The change
//! is judged again with the approver acting — on the account as it stands, under the administrators' lock
//! ([`crate::accounts::lock_account`]) — since it is the approver who makes it now.
//!
//! **A filing is one transaction too**, where Java made it two: the activation or address a filed change
//! carries applies at once — stopping an account must not wait for a second person — and in the same
//! transaction as the request, under the account's lock, so a refusal of the filing leaves nothing half
//! done and two administrators filing at once are ordered.

use crate::accounts::{Changed, Creation, create_in, lock_account, write_change};
use crate::audit::{Audited, Record};
use crate::eviction::rerun_on_eviction;
use crate::text;
use crate::{Database, InTransaction, Result, StorageError, flag, on, within};
use vectispire_domain::account::Username;
use vectispire_domain::account_admin::{
    self, AccountGesture, Acting, AdministeredAccount, Asked, DecidedChange, Email, EmailOutcome,
    EmailRequest,
};
use vectispire_domain::account_requests::{
    AccountRequestView, DecisionRefusal, FilingRefusal, Independence, RequestKind, RequestStatus,
};
use vectispire_domain::role::Role;
use vectispire_domain::triage::FourEyes;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;

#[derive(sqlx::FromRow)]
struct Row {
    id: i64,
    kind: String,
    #[sqlx(try_from = "String")]
    status: Lenient<RequestStatus>,
    account_id: Option<i64>,
    username: String,
    email: Option<String>,
    display_name: Option<String>,
    held_role: Option<String>,
    requested_role: Option<String>,
    password_hash: Option<String>,
    requested_by_id: i64,
    requested_by: String,
    #[sqlx(try_from = "time::OffsetDateTime")]
    requested_at: Instant,
    decided_by: Option<String>,
}

const COLUMNS: &str = "id, kind, status, account_id, username, email, display_name, held_role, requested_role, \
     password_hash, requested_by_id, requested_by, requested_at, decided_by";

/// A role a request names: an unknown one is a corrupt row, never a default — a default role is an
/// authorization nobody granted.
fn role(id: i64, stored: Option<&str>) -> Result<Option<Role>> {
    stored
        .map(|wire| {
            Role::from_wire(wire).ok_or_else(|| {
                StorageError::Corrupt(format!(
                    "account request {id} names the unknown role {wire:?}"
                ))
            })
        })
        .transpose()
}

impl TryFrom<&Row> for AccountRequestView {
    type Error = StorageError;

    fn try_from(row: &Row) -> Result<Self> {
        Ok(Self {
            id: row.id,
            kind: RequestKind::from_wire(&row.kind).ok_or_else(|| {
                StorageError::Corrupt(format!(
                    "account request {} is of the unknown kind {:?}",
                    row.id, row.kind
                ))
            })?,
            account_id: row.account_id,
            username: row.username.clone(),
            email: row.email.clone(),
            display_name: row.display_name.clone(),
            held_role: role(row.id, row.held_role.as_deref())?,
            requested_role: role(row.id, row.requested_role.as_deref())?,
            password_reset: row.password_hash.is_some(),
            requested_by_id: row.requested_by_id,
            requested_by: row.requested_by.clone(),
            requested_at: row.requested_at,
        })
    }
}

/// The requests waiting, oldest first — the order they were filed in, and the id after it.
pub async fn pending(db: &Database) -> Result<Vec<AccountRequestView>> {
    let rows: Vec<Row> = on!(db, |pool, engine| {
        sqlx::query_as::<_, Row>(&engine.sql(&text!(
            "select {COLUMNS} from t_account_request where status = ? order by requested_at asc, id asc"
        , COLUMNS)))
        .bind(RequestStatus::Pending.wire_name())
        .fetch_all(pool)
        .await?
    });
    rows.iter().map(AccountRequestView::try_from).collect()
}

/// Who files or decides: the account's id — what four-eyes compares — its name, and its role.
#[derive(Debug, Clone, Copy)]
pub struct Administrator<'a> {
    pub id: i64,
    pub username: &'a str,
    pub role: Role,
}

/// A creation to file, its password already hashed.
#[derive(Debug, Clone)]
pub struct FiledCreation<'a> {
    pub username: &'a Username,
    pub email: Option<&'a Email>,
    pub display_name: Option<&'a str>,
    pub role: Role,
    pub password_hash: &'a str,
}

/// A request to write, as filed.
struct NewRequest<'a> {
    kind: RequestKind,
    account: Option<&'a AdministeredAccount>,
    username: &'a str,
    email: Option<&'a str>,
    display_name: Option<&'a str>,
    requested_role: Option<Role>,
    password_hash: Option<&'a str>,
}

async fn insert_in(
    tx: &mut InTransaction<'_, '_>,
    request: NewRequest<'_>,
    requester: Administrator<'_>,
    now: Instant,
) -> Result<AccountRequestView> {
    let NewRequest {
        kind,
        account,
        username,
        email,
        display_name,
        requested_role,
        password_hash,
    } = request;
    const INSERT: &str = "insert into t_account_request (kind, status, account_id, username, email, display_name, held_role,
            requested_role, password_hash, requested_by_id, requested_by, requested_at)
         values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
    macro_rules! bound {
        ($query:expr) => {
            $query
                .bind(kind.wire_name())
                .bind(RequestStatus::Pending.wire_name())
                .bind(account.map(|a| a.id))
                .bind(username)
                .bind(email)
                .bind(display_name)
                .bind(account.map(|a| a.role.wire_name()))
                .bind(requested_role.map(Role::wire_name))
                .bind(password_hash)
                .bind(requester.id)
                .bind(requester.username)
                .bind(now.offset_date_time())
        };
    }
    let id = crate::insert_returning_id!(in tx, INSERT, |q| bound!(q))?;
    let row: Row = within!(tx, |connection, engine| {
        sqlx::query_as::<_, Row>(&engine.sql(&text!(
            "select {COLUMNS} from t_account_request where id = ?",
            COLUMNS
        )))
        .bind(id)
        .fetch_one(&mut *connection)
        .await?
    });
    AccountRequestView::try_from(&row)
}

/// Files the creation of an account with an approving role: refused when one of the same name already
/// waits. Two of one name filed at once are caught when the second is approved, by the username's key.
pub async fn file_creation(
    db: &Database,
    filed: &FiledCreation<'_>,
    requester: Administrator<'_>,
    now: Instant,
    audit: impl Fn(&AccountRequestView) -> Vec<Record>,
) -> Result<Result<Audited<AccountRequestView>, FilingRefusal>> {
    on!(db, |pool, engine| {
        let mut transaction = pool.begin().await?;
        let waiting: Option<i64> = sqlx::query_scalar(&engine.sql(&text!(
            "select {} from t_account_request where status = ? and kind = ? and username = ?",
            engine.as_bigint("1")
        )))
        .bind(RequestStatus::Pending.wire_name())
        .bind(RequestKind::Create.wire_name())
        .bind(filed.username.as_str())
        .fetch_optional(&mut *transaction)
        .await?;
        if waiting.is_some() {
            return Ok(Err(FilingRefusal::CreationWaiting(
                filed.username.as_str().to_owned(),
            )));
        }
        let view = insert_in(
            &mut (&mut transaction).into(),
            NewRequest {
                kind: RequestKind::Create,
                account: None,
                username: filed.username.as_str(),
                email: filed.email.map(Email::as_str),
                display_name: filed.display_name,
                requested_role: Some(filed.role),
                password_hash: Some(filed.password_hash),
            },
            requester,
            now,
        )
        .await?;
        let held =
            crate::audit::hold_all(&mut (&mut transaction).into(), &audit(&view), now).await?;
        transaction.commit().await?;
        Ok(Ok(Audited { value: view, held }))
    })
}

/// A change to file: what the requester asked, the password already hashed.
#[derive(Debug, Clone)]
pub struct FiledChange {
    pub email: EmailRequest,
    pub role: Option<Role>,
    pub active: Option<bool>,
    pub password_hash: Option<String>,
}

/// A change filed: the request, and what of it applied at once — an activation or an address.
#[derive(Debug)]
pub struct Filed {
    pub request: AccountRequestView,
    pub applied: Option<Changed>,
}

/// Files a change that makes an approver, under the account's lock: judged first with the requester
/// acting — so a change the rules refuse is refused to the person asking rather than filed and refused to
/// the approver — then, for a raise to an approving role, the requester's knowledge of the password; then
/// one request waiting per account. The activation and the address it carries apply at once.
pub async fn file_change(
    db: &Database,
    id: i64,
    asked: FiledChange,
    requester: Administrator<'_>,
    four_eyes: FourEyes,
    now: Instant,
    audit: impl Fn(&Filed) -> Vec<Record>,
) -> Result<Result<Audited<Filed>, FilingRefusal>> {
    rerun_on_eviction(|| file_change_once(db, id, asked.clone(), requester, four_eyes, now, &audit))
        .await
}

async fn file_change_once(
    db: &Database,
    id: i64,
    asked: FiledChange,
    requester: Administrator<'_>,
    four_eyes: FourEyes,
    now: Instant,
    audit: &impl Fn(&Filed) -> Vec<Record>,
) -> Result<Result<Audited<Filed>, FilingRefusal>> {
    on!(db, |pool, _engine| {
        let mut transaction = pool.begin().await?;
        let mut tx: InTransaction<'_, '_> = (&mut transaction).into();
        let filed = match file_change_in(&mut tx, id, asked, requester, four_eyes, now).await? {
            Ok(filed) => filed,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let held = crate::audit::hold_all(&mut tx, &audit(&filed), now).await?;
        transaction.commit().await?;
        Ok(Ok(Audited { value: filed, held }))
    })
}

async fn file_change_in(
    tx: &mut InTransaction<'_, '_>,
    id: i64,
    asked: FiledChange,
    requester: Administrator<'_>,
    four_eyes: FourEyes,
    now: Instant,
) -> Result<Result<Filed, FilingRefusal>> {
    let Some((before, others)) = lock_account(tx, id).await? else {
        return Ok(Err(FilingRefusal::AccountGone));
    };
    let acting = Acting {
        id: requester.id,
        role: requester.role,
    };
    let judged = account_admin::decide(
        &before,
        others,
        acting,
        Asked {
            email: EmailRequest::Untouched,
            role: asked.role,
            active: asked.active,
            password_hash: None,
        },
    );
    if let Err(rule) = judged {
        return Ok(Err(FilingRefusal::Rule(rule.to_string())));
    }
    let next_role = asked.role.unwrap_or(before.role);
    let raises = next_role != before.role && next_role.approves();
    if raises
        && let Some(gesture) = password_known(tx, &before, requester.id, four_eyes, now).await?
    {
        return Ok(Err(FilingRefusal::PasswordKnown {
            administrator: requester.username.to_owned(),
            account: before.username.clone(),
            gesture,
            window_days: four_eyes.independence_days,
        }));
    }
    if waiting_for(tx, id).await? {
        return Ok(Err(FilingRefusal::ChangeWaiting(before.username.clone())));
    }
    let next_active = asked.active.unwrap_or(before.active);
    let email = EmailOutcome::of(&asked.email, before.email.as_deref());
    let applied = if next_active != before.active || email.changes() {
        let decided = DecidedChange {
            role: before.role,
            role_sent: false,
            active: next_active,
            password_hash: None,
            email,
        };
        Some(write_change(tx, before.clone(), decided, &[requester.id], now).await?)
    } else {
        None
    };
    let request = insert_in(
        tx,
        NewRequest {
            kind: RequestKind::Change,
            account: Some(&before),
            username: &before.username,
            email: None,
            display_name: None,
            requested_role: raises.then_some(next_role),
            password_hash: asked.password_hash.as_deref(),
        },
        requester,
        now,
    )
    .await?;
    Ok(Ok(Filed { request, applied }))
}

/// Whether a change to this account already waits.
async fn waiting_for(tx: &mut InTransaction<'_, '_>, account: i64) -> Result<bool> {
    let found: Option<i64> = within!(tx, |connection, engine| {
        sqlx::query_scalar(&engine.sql(&text!(
            "select {} from t_account_request where status = ? and account_id = ?",
            engine.as_bigint("1")
        )))
        .bind(RequestStatus::Pending.wire_name())
        .bind(account)
        .fetch_optional(&mut *connection)
        .await?
    });
    Ok(found.is_some())
}

/// The newest gesture `administrator` made on `account` within the window, read in the caller's
/// transaction; `skip_role_changes` for the question "may they know its password".
async fn newest_gesture(
    tx: &mut InTransaction<'_, '_>,
    account: i64,
    administrator: i64,
    since: Instant,
    skip_role_changes: bool,
) -> Result<Option<AccountGesture>> {
    if account == administrator {
        return Ok(None);
    }
    let made: Vec<String> = within!(tx, |connection, engine| {
        sqlx::query_scalar(&engine.sql(
            "select gesture from t_account_administration
              where account_id = ? and administrator_id = ? and occurred_at >= ?
              order by occurred_at desc, id desc",
        ))
        .bind(account)
        .bind(administrator)
        .bind(since.offset_date_time())
        .fetch_all(&mut *connection)
        .await?
    });
    Ok(made
        .iter()
        .filter_map(|wire| AccountGesture::from_wire(wire))
        .find(|gesture| !(skip_role_changes && *gesture == AccountGesture::RoleChanged)))
}

/// `requirePasswordUnknown`: the gesture by which `administrator` may know the account's password — its
/// creation or a reset within the window — under four-eyes.
async fn password_known(
    tx: &mut InTransaction<'_, '_>,
    account: &AdministeredAccount,
    administrator: i64,
    four_eyes: FourEyes,
    now: Instant,
) -> Result<Option<AccountGesture>> {
    let Some(window) = four_eyes.independence_window() else {
        return Ok(None);
    };
    newest_gesture(tx, account.id, administrator, now - window, true).await
}

/// A request decided: who filed it, and what its approval wrote.
#[derive(Debug)]
pub struct Approved {
    pub requester: String,
    pub written: Written,
}

/// What an approval applied.
#[derive(Debug)]
pub enum Written {
    Created {
        id: i64,
        username: String,
        role: Role,
    },
    Changed(Box<Changed>),
}

/// Approves a request as `approver`, applying it — every refusal in Java's order, nothing written unless
/// all pass.
pub async fn approve(
    db: &Database,
    id: i64,
    approver: Administrator<'_>,
    four_eyes: FourEyes,
    now: Instant,
    audit: impl Fn(&Approved) -> Vec<Record>,
) -> Result<Result<Audited<Approved>, DecisionRefusal>> {
    rerun_on_eviction(|| approve_once(db, id, approver, four_eyes, now, &audit)).await
}

async fn approve_once(
    db: &Database,
    id: i64,
    approver: Administrator<'_>,
    four_eyes: FourEyes,
    now: Instant,
    audit: &impl Fn(&Approved) -> Vec<Record>,
) -> Result<Result<Audited<Approved>, DecisionRefusal>> {
    on!(db, |pool, _engine| {
        let mut transaction = pool.begin().await?;
        let mut tx: InTransaction<'_, '_> = (&mut transaction).into();
        let approved = match approve_in(&mut tx, id, approver, four_eyes, now).await? {
            Ok(approved) => approved,
            Err(refusal) => return Ok(Err(refusal)),
        };
        // An approval can make an approver: it commits with its entries, or neither does (A-4).
        let held = crate::audit::hold_all(&mut tx, &audit(&approved), now).await?;
        transaction.commit().await?;
        Ok(Ok(Audited {
            value: approved,
            held,
        }))
    })
}

/// The request under its row lock, still pending.
async fn lock_pending(
    tx: &mut InTransaction<'_, '_>,
    id: i64,
) -> Result<Result<Row, DecisionRefusal>> {
    let row: Option<Row> = within!(tx, |connection, engine| {
        sqlx::query_as::<_, Row>(&engine.sql(&text!(
            "select {COLUMNS} from t_account_request where id = ? for update",
            COLUMNS
        )))
        .bind(id)
        .fetch_optional(&mut *connection)
        .await?
    });
    Ok(match row {
        None => Err(DecisionRefusal::NotFound),
        Some(row) if !row.status.is(RequestStatus::Pending) => {
            Err(DecisionRefusal::AlreadyDecided {
                by: row.decided_by.clone().unwrap_or_default(),
                status: row.status.to_string(),
            })
        }
        Some(row) => Ok(row),
    })
}

/// Settles the request: its decision recorded, and **the hash it carried dropped** — the account holds
/// the password now, or nobody does.
async fn settle(
    tx: &mut InTransaction<'_, '_>,
    id: i64,
    status: RequestStatus,
    decider: &str,
    now: Instant,
) -> Result<()> {
    within!(tx, |connection, engine| {
        sqlx::query(&engine.sql(
            "update t_account_request set status = ?, decided_by = ?, decided_at = ?, password_hash = null where id = ?",
        ))
        .bind(status.wire_name())
        .bind(decider)
        .bind(now.offset_date_time())
        .bind(id)
        .execute(&mut *connection)
        .await?;
    });
    Ok(())
}

async fn approve_in(
    tx: &mut InTransaction<'_, '_>,
    id: i64,
    approver: Administrator<'_>,
    four_eyes: FourEyes,
    now: Instant,
) -> Result<Result<Approved, DecisionRefusal>> {
    let request = match lock_pending(tx, id).await? {
        Ok(request) => request,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if request.requested_by_id == approver.id {
        return Ok(Err(DecisionRefusal::OwnRequest));
    }
    if request.account_id == Some(approver.id) {
        return Ok(Err(DecisionRefusal::OwnAccount));
    }
    // The requester's standing is read now, not when it filed: one deactivated or demoted since — on
    // suspicion, as often as not — has nobody left standing behind the request.
    let standing: Option<(String, i64)> = within!(tx, |connection, engine| {
        sqlx::query_as(&engine.sql(&text!(
            "select role, {} from t_user where id = ?",
            engine.flag("is_active")
        )))
        .bind(request.requested_by_id)
        .fetch_optional(&mut *connection)
        .await?
    });
    let stands = standing.is_some_and(|(role, active)| {
        flag(active) && Role::from_wire(&role).is_some_and(Role::is_administrative)
    });
    if !stands {
        return Ok(Err(DecisionRefusal::RequesterGone(
            request.requested_by.clone(),
        )));
    }
    if let Some(refusal) = mutual_independence(tx, &request, approver, four_eyes, now).await? {
        return Ok(Err(refusal));
    }
    let administrators = [request.requested_by_id, approver.id];
    let written = match RequestKind::from_wire(&request.kind) {
        Some(RequestKind::Create) => {
            match create_approved(tx, &request, approver, &administrators, now).await? {
                Ok(written) => written,
                Err(refusal) => return Ok(Err(refusal)),
            }
        }
        Some(RequestKind::Change) => {
            match change_approved(tx, &request, approver, four_eyes, &administrators, now).await? {
                Ok(written) => written,
                Err(refusal) => return Ok(Err(refusal)),
            }
        }
        None => {
            return Err(StorageError::Corrupt(format!(
                "account request {id} is of the unknown kind {:?}",
                request.kind
            )));
        }
    };
    settle(tx, id, RequestStatus::Approved, approver.username, now).await?;
    Ok(Ok(Approved {
        requester: request.requested_by,
        written,
    }))
}

/// `requireMutual`: under four-eyes, neither administered the other's account within the window — the
/// requester the approver's, then the approver the requester's.
async fn mutual_independence(
    tx: &mut InTransaction<'_, '_>,
    request: &Row,
    approver: Administrator<'_>,
    four_eyes: FourEyes,
    now: Instant,
) -> Result<Option<DecisionRefusal>> {
    let Some(window) = four_eyes.independence_window() else {
        return Ok(None);
    };
    let since = now - window;
    let refusal = |gesture, independence| DecisionRefusal::NotIndependent {
        requester: request.requested_by.clone(),
        gesture,
        window_days: four_eyes.independence_days,
        independence,
    };
    if let Some(gesture) =
        newest_gesture(tx, approver.id, request.requested_by_id, since, false).await?
    {
        return Ok(Some(refusal(
            gesture,
            Independence::RequesterAdministeredApprover,
        )));
    }
    if let Some(gesture) =
        newest_gesture(tx, request.requested_by_id, approver.id, since, false).await?
    {
        return Ok(Some(refusal(
            gesture,
            Independence::ApproverAdministeredRequester,
        )));
    }
    Ok(None)
}

/// `writeCreation` with the approver acting: the rules of a creation asked again — another account may
/// have taken the name or the address meanwhile, and who may grant the governor's role depends on who
/// grants it.
async fn create_approved(
    tx: &mut InTransaction<'_, '_>,
    request: &Row,
    approver: Administrator<'_>,
    administrators: &[i64],
    now: Instant,
) -> Result<Result<Written, DecisionRefusal>> {
    let rule = |sentence: String| Ok(Err(DecisionRefusal::Rule(sentence)));
    let username = match Username::try_from(request.username.as_str()) {
        Ok(username) => username,
        Err(invalid) => return rule(invalid.to_string()),
    };
    let Some(role) = role(request.id, request.requested_role.as_deref())? else {
        return rule("Unknown role: .".to_owned());
    };
    if let Err(refusal) =
        account_admin::refuse_governor_administration(approver.role, None, Some(role))
    {
        return rule(refusal.to_string());
    }
    if taken(tx, "username = ?", &request.username, None).await? {
        return rule(format!(
            "The username \"{}\" is already taken.",
            request.username
        ));
    }
    let email = match Email::parse(request.email.as_deref().unwrap_or("")) {
        Ok(email) => email,
        Err(invalid) => return rule(invalid.to_string()),
    };
    if let Some(email) = &email
        && taken(tx, "lower(email) = lower(?)", email.as_str(), None).await?
    {
        return rule(format!(
            "The e-mail address {email} is already used by another account."
        ));
    }
    let Some(hash) = request.password_hash.as_deref() else {
        return Err(StorageError::Corrupt(format!(
            "account request {} files a creation with no password",
            request.id
        )));
    };
    let id = create_in(
        tx,
        &Creation {
            username: &username,
            email: email.as_ref(),
            display_name: request.display_name.as_deref(),
            role,
            password_hash: hash,
        },
        administrators,
        now,
    )
    .await?;
    Ok(Ok(Written::Created {
        id,
        username: username.as_str().to_owned(),
        role,
    }))
}

/// Whether an account other than `except` matches `condition` on `value` — the name as the column
/// compares it, an address case aside.
async fn taken(
    tx: &mut InTransaction<'_, '_>,
    condition: &'static str,
    value: &str,
    except: Option<i64>,
) -> Result<bool> {
    let found: Option<i64> = within!(tx, |connection, engine| {
        sqlx::query_scalar(&engine.sql(&text!(
            "select {} from t_user where {condition} and id <> ?",
            engine.as_bigint("1"),
            condition
        )))
        .bind(value)
        .bind(except.unwrap_or(-1))
        .fetch_optional(&mut *connection)
        .await?
    });
    Ok(found.is_some())
}

/// `writeChange` with the approver acting: stale if the role moved since the filing; a raise refused when
/// either administrator may know the password; then the change's own rules.
async fn change_approved(
    tx: &mut InTransaction<'_, '_>,
    request: &Row,
    approver: Administrator<'_>,
    four_eyes: FourEyes,
    administrators: &[i64],
    now: Instant,
) -> Result<Result<Written, DecisionRefusal>> {
    let Some(account) = request.account_id else {
        return Err(StorageError::Corrupt(format!(
            "account request {} files a change to no account",
            request.id
        )));
    };
    let Some((before, others)) = lock_account(tx, account).await? else {
        return Ok(Err(DecisionRefusal::AccountGone));
    };
    // A held role this version cannot read is not the account's role: stale, as a moved one is.
    if request.held_role.as_deref().and_then(Role::from_wire) != Some(before.role) {
        return Ok(Err(DecisionRefusal::RoleMoved(before.username)));
    }
    let requested = role(request.id, request.requested_role.as_deref())?;
    let raises = requested.is_some_and(|r| r != before.role && r.approves());
    if raises {
        let behind = [
            (request.requested_by_id, request.requested_by.as_str()),
            (approver.id, approver.username),
        ];
        for (administrator, name) in behind {
            if let Some(gesture) =
                password_known(tx, &before, administrator, four_eyes, now).await?
            {
                return Ok(Err(DecisionRefusal::PasswordKnown {
                    administrator: name.to_owned(),
                    account: before.username.clone(),
                    gesture,
                    window_days: four_eyes.independence_days,
                }));
            }
        }
    }
    let decided = account_admin::decide(
        &before,
        others,
        Acting {
            id: approver.id,
            role: approver.role,
        },
        Asked {
            email: EmailRequest::Untouched,
            role: requested,
            active: None,
            password_hash: request.password_hash.clone(),
        },
    );
    let decided = match decided {
        Ok(decided) => decided,
        Err(rule) => return Ok(Err(DecisionRefusal::Rule(rule.to_string()))),
    };
    let changed = write_change(tx, before, decided, administrators, now).await?;
    Ok(Ok(Written::Changed(Box::new(changed))))
}

/// Rejects a request, applying nothing — any administrator may, its requester included, which withdraws
/// it. Answers who filed it.
pub async fn reject(
    db: &Database,
    id: i64,
    decider: &str,
    now: Instant,
    audit: impl Fn(&str) -> Vec<Record>,
) -> Result<Result<Audited<String>, DecisionRefusal>> {
    on!(db, |pool, _engine| {
        let mut transaction = pool.begin().await?;
        let mut tx: InTransaction<'_, '_> = (&mut transaction).into();
        let request = match lock_pending(&mut tx, id).await? {
            Ok(request) => request,
            Err(refusal) => return Ok(Err(refusal)),
        };
        settle(&mut tx, id, RequestStatus::Rejected, decider, now).await?;
        let held = crate::audit::hold_all(&mut tx, &audit(&request.requested_by), now).await?;
        transaction.commit().await?;
        Ok(Ok(Audited {
            value: request.requested_by,
            held,
        }))
    })
}
