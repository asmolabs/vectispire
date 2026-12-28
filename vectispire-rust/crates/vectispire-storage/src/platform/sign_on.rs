//! A single sign-on's writes — the binding of a subject to an account, the teams its groups claim, and the
//! hand-off session — **in one transaction**. Java's `AuthenticationFlowService.completeFederatedSignIn`
//! around `ExternalIdentityService.resolve`/`syncGroups` and `AuthService.openHandoff`.
//!
//! They were three in Java once, committed one after the other: a session that failed to open left the
//! subject bound and the teams reconciled for a person who was never signed in. Here a refusal, a failure
//! or a lost connection rolls back every one of them.
//!
//! **Decided under the account's row lock**, by the domain's rules ([`vectispire_domain::oidc`]): two first
//! sign-ons of one name wait for each other, and the second reads the binding the first wrote.

use crate::eviction::rerun_on_eviction;
use crate::sessions::Origin;
use crate::text;
use crate::users::Account;
use crate::{Database, Engine, Result, StorageError, flag, on};
use sqlx::FromRow;
use std::collections::BTreeSet;
use vectispire_domain::oidc::{Candidate, Claimed, Link, LinkRules, SignOnRefused, Subject};
use vectispire_domain::role::Role;
use vectispire_domain::session::Assurance;
use vectispire_kernel::ids::SessionId;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::text::truncate_utf16;

/// The channel single sign-on's memberships are marked with (`TeamMemberEntity.Origin.OIDC`): the
/// reconciliation adds and removes its own rows and never touches an administrator's or SCIM's.
const ORIGIN: &str = "oidc";

/// What a sign-on asks of the database.
#[derive(Debug, Clone, Copy)]
pub struct SignOn<'a> {
    pub subject: &'a Subject,
    pub claimed: &'a Claimed,
    pub rules: LinkRules,
    /// The groups claim as [`vectispire_domain::oidc::claimed_groups`] read it: `None` reconciles nothing.
    pub groups: Option<&'a [String]>,
    pub handoff: &'a NewHandoff,
    pub origin: Origin<'a>,
}

/// The hand-off to open: keyed by `handoff_hash_of` the token the browser is handed — `handoff:` and Base64,
/// a key no session hash can be (those are 64 hexadecimal characters), and one the session lookup refuses
/// besides ([`crate::sessions::find`]): the row opens nothing until it is exchanged. (The hexadecimal hash of
/// `handoff:` and the token it once was is exactly what a bearer token `handoff:<token>` hashed to.)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewHandoff {
    pub token_hash: String,
    /// Every row of `t_session` has one; a hand-off's is never shown.
    pub id: SessionId,
    pub opened_at: Instant,
    pub expires_at: Instant,
    /// What the provider stated: an administrator is refused without a second factor, and the session the
    /// hand-off is traded for carries it.
    pub assurance: Assurance,
}

#[derive(FromRow)]
struct Row {
    id: i64,
    username: String,
    email: Option<String>,
    display_name: Option<String>,
    role: String,
    is_active: i64,
    must_change_password: i64,
    mfa_enabled: i64,
    password: Option<String>,
    keycloak_id: Option<String>,
    scim_lowered_from: Option<String>,
    view_mode: Option<String>,
    interface_language: Option<String>,
}

impl Row {
    fn role(&self) -> Result<Role> {
        // An unknown role is reported, never mapped to a default — Java read it as privileged, which
        // refuses the binding too; here the sign-on fails rather than guess.
        Role::from_wire(&self.role).ok_or_else(|| {
            StorageError::Corrupt(format!(
                "account {} has the unknown role {:?}",
                self.id, self.role
            ))
        })
    }

    fn candidate(&self, role: Role) -> Candidate<'_> {
        Candidate {
            external_id: self.keycloak_id.as_deref(),
            mfa_enabled: flag(self.mfa_enabled),
            role,
            lowered_from: self.scim_lowered_from.as_deref(),
            active: flag(self.is_active),
        }
    }

    fn account(self, role: Role) -> Account {
        Account {
            view: crate::users::stored_view(self.id, self.view_mode.as_deref()),
            language: crate::users::stored_language(self.id, self.interface_language.as_deref()),
            id: self.id,
            username: self.username,
            email: self.email,
            display_name: self.display_name,
            role,
            active: flag(self.is_active),
            must_change_password: flag(self.must_change_password),
            mfa_enabled: flag(self.mfa_enabled),
            password_hash: self.password,
            // Read before the binding this very sign-on may write; whoever is signed on is bound by now.
            federated: true,
        }
    }
}

fn locked(engine: Engine, condition: impl crate::Fragment) -> crate::Sql<'static> {
    let sql = text!(
        "select id, username, email, display_name, role, {} as is_active, {} as must_change_password,
                {} as mfa_enabled, password, keycloak_id, scim_lowered_from, view_mode, interface_language
           from t_user where {condition} for update", engine.flag("is_active"), engine.flag("must_change_password"), engine.flag("mfa_enabled"), condition);
    engine.sql(&sql).into_owned()
}

/// Signs somebody on: the account bound to the subject, or the one the claim names bound to it now under
/// the rules; its teams reconciled with the groups claim; the hand-off opened. A refusal writes nothing.
///
/// # Errors
/// The database's; the outer `Ok(Err(…))` is a refusal, nothing written.
pub async fn sign_on(
    db: &Database,
    request: SignOn<'_>,
) -> Result<std::result::Result<Account, SignOnRefused>> {
    rerun_on_eviction(|| sign_on_once(db, request)).await
}

async fn sign_on_once(
    db: &Database,
    request: SignOn<'_>,
) -> Result<std::result::Result<Account, SignOnRefused>> {
    on!(db, |pool, engine| {
        let mut transaction = pool.begin().await?;
        // **The subject read without a lock, the account's row locked by its key.** A locking read of a
        // subject nobody holds takes MySQL's gap lock on the unique index, compatible with another's: two
        // first sign-ons both held it, and the first to bind wrote into the gap the second held — a
        // deadlock, seen by `concurrent_first_sign_ons_are_decided_under_the_lock`. The row lock below is
        // what serialises them; the second reads the binding the first committed.
        let bound_id: Option<i64> =
            sqlx::query_scalar(&engine.sql("select id from t_user where keycloak_id = ?"))
                .bind(request.subject.as_str())
                .fetch_optional(&mut *transaction)
                .await?;
        let bound: Option<Row> = match bound_id {
            Some(id) => {
                // Still bound to it under the lock — a binding is never moved, but this is the read
                // that decides.
                sqlx::query_as::<_, Row>(&locked(engine, "id = ?"))
                    .bind(id)
                    .fetch_optional(&mut *transaction)
                    .await?
                    .filter(|row| row.keycloak_id.as_deref() == Some(request.subject.as_str()))
            }
            None => None,
        };
        let row = if let Some(row) = bound {
            let candidate = row.candidate(row.role()?);
            if let Err(refused) = candidate
                .signs_in()
                .and_then(|()| candidate.admits(request.handoff.assurance))
            {
                return Ok(Err(refused));
            }
            row
        } else {
            // **The operator's switch for plain accounts too**, asked before the name is looked up, so the
            // answer says nothing of which names exist.
            if !request.rules.by_claim {
                return Ok(Err(SignOnRefused::NotLinked));
            }
            let name = match request.claimed.name_to_match(request.rules.claim) {
                Ok(name) => name,
                Err(refused) => return Ok(Err(refused)),
            };
            let found: Option<Row> = sqlx::query_as::<_, Row>(&locked(engine, "username = ?"))
                .bind(name.as_str())
                .fetch_optional(&mut *transaction)
                .await?;
            // The collation found it; the name has to agree too.
            let Some(row) = found.filter(|row| name.is_name_of(&row.username)) else {
                return Ok(Err(SignOnRefused::NoAccount));
            };
            let candidate = row.candidate(row.role()?);
            // The binding's rules in Java's order, then the second factor — both before the binding: a
            // refused sign-on binds nothing on its way out.
            let link = candidate
                .may_link(request.subject, request.rules)
                .and_then(|link| candidate.admits(request.handoff.assurance).map(|()| link));
            match link {
                Err(refused) => return Ok(Err(refused)),
                Ok(Link::Already) => {}
                Ok(Link::New) => {
                    // Only the subject: Java's binding saved the entity with nothing else changed.
                    sqlx::query(&engine.sql(
                        "update t_user set keycloak_id = ? where id = ? and keycloak_id is null",
                    ))
                    .bind(request.subject.as_str())
                    .bind(row.id)
                    .execute(&mut *transaction)
                    .await?;
                    // Sessions, half-done challenges and API keys opened under the local password do not
                    // outlive the move to the identity provider.
                    sqlx::query(&engine.sql("delete from t_session where user_id = ?"))
                        .bind(row.id)
                        .execute(&mut *transaction)
                        .await?;
                    sqlx::query(&engine.sql("delete from t_mfa_challenge where user_id = ?"))
                        .bind(row.id)
                        .execute(&mut *transaction)
                        .await?;
                    let revoked = {
                        let mut tx = crate::InTransaction::from(&mut transaction);
                        crate::accounts::revoke_keys(&mut tx, row.id).await?
                    };
                    if !revoked.is_empty() {
                        let records: Vec<crate::audit::Record> = revoked
                            .into_iter()
                            .map(|key| {
                                crate::audit::Record::new(
                                    vectispire_domain::audit::AuditOperation::ApiKeyDeleted,
                                    key.id,
                                    format!(
                                        "API key revoked with its account's identity-provider binding: {} (account {})",
                                        key.name, row.username
                                    ),
                                )
                            })
                            .collect();
                        crate::audit::hold_all(
                            &mut (&mut transaction).into(),
                            &records,
                            request.handoff.opened_at,
                        )
                        .await?;
                    }
                }
            }
            row
        };

        if let Some(groups) = request.groups {
            // The teams the claim names and that exist here. A group with no team is not an error: an
            // organisation's directory is wider than what this tool tracks. A name two teams answer to
            // (PostgreSQL compares names exactly, so `AppSec` and `appsec` may both exist) joins neither:
            // Java's lookup failed the whole sign-on there, and guessing would grant one of them.
            let mut claimed = Vec::new();
            for group in groups {
                let ids: Vec<i64> = sqlx::query_scalar(
                    &engine.sql("select id from t_team where upper(name) = upper(?)"),
                )
                .bind(group)
                .fetch_all(&mut *transaction)
                .await?;
                if let [id] = ids[..]
                    && !claimed.contains(&id)
                {
                    claimed.push(id);
                }
            }
            let held: Vec<(i64, String)> = sqlx::query_as(
                &engine.sql("select team_id, origin from t_team_member where user_id = ?"),
            )
            .bind(row.id)
            .fetch_all(&mut *transaction)
            .await?;
            let already: BTreeSet<i64> = held.iter().map(|(team, _)| *team).collect();
            let join = match engine {
                // A membership written meanwhile by an administrator is theirs: kept, not re-marked.
                Engine::MySql => {
                    "insert into t_team_member (team_id, user_id, origin) values (?, ?, ?)
                     on duplicate key update team_id = team_id"
                }
                Engine::Postgres => {
                    "insert into t_team_member (team_id, user_id, origin) values ($1, $2, $3)
                     on conflict (team_id, user_id) do nothing"
                }
            };
            for team in claimed.iter().filter(|team| !already.contains(team)) {
                sqlx::query(join)
                    .bind(team)
                    .bind(row.id)
                    .bind(ORIGIN)
                    .execute(&mut *transaction)
                    .await?;
            }
            // **Leaving a group in the directory removes the team here** — only the rows single sign-on
            // wrote: what an administrator assigned by hand and what SCIM provisioned stay.
            for (team, _) in held
                .iter()
                .filter(|(team, origin)| origin == ORIGIN && !claimed.contains(team))
            {
                sqlx::query(&engine.sql(
                    "delete from t_team_member where team_id = ? and user_id = ? and origin = ?",
                ))
                .bind(team)
                .bind(row.id)
                .bind(ORIGIN)
                .execute(&mut *transaction)
                .await?;
            }
        }

        let handoff = request.handoff;
        sqlx::query(&engine.sql(
            "insert into t_session (token_hash, public_id, user_id, created_at, last_seen_at, expires_at, user_agent, ip_address, second_factor)
             values (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ))
        .bind(&handoff.token_hash)
        .bind(handoff.id.as_str())
        .bind(row.id)
        .bind(handoff.opened_at.offset_date_time())
        .bind(handoff.opened_at.offset_date_time())
        .bind(handoff.expires_at.offset_date_time())
        .bind(request.origin.user_agent.map(|v| truncate_utf16(v, 255)))
        .bind(request.origin.ip_address.map(|v| truncate_utf16(v, 64)))
        .bind(handoff.assurance.second_factor())
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        let role = row.role()?;
        Ok(Ok(row.account(role)))
    })
}
