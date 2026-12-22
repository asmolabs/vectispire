//! The sign-in throttle — Java's `AuthService.reserve` over `t_login_attempt`, which every instance counts
//! together, and the clients known to an account (`t_sign_in_client`). The keys, the ceilings and the
//! decision are [`vectispire_domain::login_throttle`]'s; this is the order of the statements.
//!
//! **A failure is written before the check it may turn out to be** ([`LoginThrottle::reserve`]): each
//! attempt writes its rows and commits, then counts those written before it, so attempts sent together
//! each see the others and at most the ceiling are admitted — an Argon2 derivation or a code check is a
//! long window. A refused attempt takes its rows back, so being refused does not extend the lockout; an
//! admitted one keeps them as its failure, and a success takes them back and clears what it proved.
//!
//! **The cost, accepted as Java accepts it**: attempts arriving together may all be refused, each counting
//! the others' rows before they are taken back. The ceiling is never exceeded.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use vectispire_domain::login_throttle::{self, Ceilings, ClientId, SignInLimits, WINDOW};
use vectispire_domain::tickets::{RefusalTally, RefusalWording};
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_storage::{Database, Result, login_attempts};

/// The ceilings this deployment set (`VECTISPIRE_SIGN_IN_*`), and when each spent budget was last said in
/// the log.
#[derive(Debug)]
pub struct LoginThrottle {
    limits: SignInLimits,
    warned: Mutex<HashMap<String, Instant>>,
    /// Which refusals the audit trail hears of: every one wrote a row into a chained log nothing purges, so
    /// whoever reached the form wrote to it as fast as the form's bucket let them, from as many addresses as
    /// they had. Per process, as the webhook's tally is.
    refused_clients: Mutex<RefusalTally>,
    refused_accounts: Mutex<RefusalTally>,
}

impl Default for LoginThrottle {
    fn default() -> Self {
        Self::new(SignInLimits::default())
    }
}

/// An attempt counted before it is checked: its rows, and the verdicts. Kept, the rows are the failure;
/// [`LoginThrottle::release`] takes them back.
#[derive(Debug)]
#[must_use]
pub struct Reservation {
    rows: Vec<String>,
    /// How long to wait, when a hard ceiling refuses; `None`: admitted.
    pub retry_after: Option<Duration>,
    /// The soft ceilings' verdict — the account's budget across clients — which [`Self::retry_after`]
    /// leaves out: what it refuses is the caller's to decide.
    pub budget: Option<Duration>,
}

impl Reservation {
    #[must_use]
    pub const fn admitted(&self) -> bool {
        self.retry_after.is_none()
    }
}

impl LoginThrottle {
    #[must_use]
    pub(crate) fn new(limits: SignInLimits) -> Self {
        Self {
            limits,
            warned: Mutex::default(),
            refused_clients: Mutex::new(RefusalTally::new(RefusalWording::SIGN_IN_CLIENT)),
            refused_accounts: Mutex::new(RefusalTally::new(RefusalWording::SIGN_IN_ACCOUNT)),
        }
    }

    /// One refusal of `client` — by its own ceilings, or the password door being closed: what to append to
    /// its audit entry, or `None` for no entry. The first in a window is recorded, and the twentieth; the
    /// attempts in between were refused before anything was checked and say nothing the first did not.
    pub(crate) fn client_refused(&self, client: &ClientId, now: Instant) -> Option<String> {
        self.refused_clients
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .refused(&login_throttle::client_key(client), now)
    }

    /// One refusal by `budget`, an account's across every client ([`login_throttle::account_key`], or the
    /// typed name's): tallied per budget, since the clients it refuses are as many as the guesser has.
    pub(crate) fn budget_refused(&self, budget: &str, now: Instant) -> Option<String> {
        self.refused_accounts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .refused(budget, now)
    }

    #[must_use]
    pub(crate) const fn limits(&self) -> &SignInLimits {
        &self.limits
    }

    /// Writes one failure per counter, then decides against each ceiling — the strictest hard one wins; the
    /// soft ones answer [`Reservation::budget`]. Refused, the rows are taken back at once.
    pub async fn reserve(
        &self,
        db: &Database,
        ceilings: &Ceilings,
        now: Instant,
    ) -> Result<Reservation> {
        let keys: Vec<String> = ceilings.all().iter().map(|c| c.key.clone()).collect();
        let rows = login_attempts::reserve(db, &keys, now).await?;
        let mut retry_after: Option<Duration> = None;
        let mut budget: Option<Duration> = None;
        for ceiling in ceilings.all() {
            let others =
                login_attempts::occurrences(db, &ceiling.key, now - ceiling.window, &rows).await?;
            let wait = login_throttle::wait_for(&others, ceiling.limit, ceiling.window, now);
            let verdict = if ceiling.soft {
                &mut budget
            } else {
                &mut retry_after
            };
            *verdict = (*verdict).max(wait);
        }
        let reservation = Reservation {
            rows,
            retry_after,
            budget,
        };
        if reservation.admitted() {
            return Ok(reservation);
        }
        login_attempts::release(db, &reservation.rows).await?;
        Ok(Reservation {
            rows: Vec::new(),
            ..reservation
        })
    }

    /// `reservePassword`: the password a signed-in account presents again — a change, an enrolment — on the
    /// sign-in form's budget from the same client and the account's across clients. That one is soft here as at
    /// sign-in, by the same rule: a session is no exemption of its own — it may be a stolen one, used from
    /// anywhere — but the client the owner signs in from is.
    pub(crate) async fn reserve_password(
        &self,
        db: &Database,
        account: i64,
        client: &ClientId,
        now: Instant,
    ) -> Result<Reservation> {
        let reservation = self
            .reserve(db, &Ceilings::password(account, client, &self.limits), now)
            .await?;
        let Some(budget) = reservation.budget.filter(|_| reservation.admitted()) else {
            return Ok(reservation);
        };
        if self
            .is_known_client(db, Some(account), "", client, now)
            .await?
        {
            return Ok(reservation);
        }
        self.release(db, reservation).await?;
        Ok(Reservation {
            rows: Vec::new(),
            retry_after: Some(budget),
            budget: Some(budget),
        })
    }

    /// A right password presented by a signed-in account: its counter from this client starts again, as a
    /// sign-in's does; the global one keeps the other clients' failures.
    pub(crate) async fn password_proved(
        &self,
        db: &Database,
        reservation: Reservation,
        account: i64,
        client: &ClientId,
    ) -> Result<()> {
        self.release(db, reservation).await?;
        login_attempts::clear(db, &login_throttle::account_from_client(account, client)).await?;
        Ok(())
    }

    /// Takes a reservation's rows back: a refused attempt, or one whose outcome is no failure.
    pub(crate) async fn release(&self, db: &Database, reservation: Reservation) -> Result<()> {
        login_attempts::release(db, &reservation.rows).await
    }

    /// Empties counters — what a right password or a right code proves.
    pub(crate) async fn clear(&self, db: &Database, keys: &[String]) -> Result<()> {
        for key in keys {
            login_attempts::clear(db, key).await?;
        }
        Ok(())
    }

    /// `secondFactorLockout`: how long this account waits before presenting another code; `None` when it
    /// may. Asked before a challenge is issued, for the reason the password throttle is asked first.
    pub(crate) async fn second_factor_lockout(
        &self,
        db: &Database,
        account: i64,
        now: Instant,
    ) -> Result<Option<Duration>> {
        let mut wait = None;
        for ceiling in Ceilings::second_factor(account).all() {
            let failures =
                login_attempts::occurrences(db, &ceiling.key, now - ceiling.window, &[]).await?;
            wait = wait.max(login_throttle::wait_for(
                &failures,
                ceiling.limit,
                ceiling.window,
                now,
            ));
        }
        Ok(wait)
    }

    /// `isKnownClient`: whether the client signed in to the account within the retention. **Asked for an
    /// unknown name too**, of a key no row holds: asked only when the account exists, the query would time
    /// the answer to "does it exist".
    pub(crate) async fn is_known_client(
        &self,
        db: &Database,
        account: Option<i64>,
        typed: &str,
        client: &ClientId,
        now: Instant,
    ) -> Result<bool> {
        let key = account.map_or_else(
            || login_throttle::no_account_key(typed, client),
            |id| login_throttle::known_client_key(id, client),
        );
        let known =
            login_attempts::is_known_client(db, &key, now - self.limits.known_client_retention)
                .await?;
        Ok(account.is_some() && known)
    }

    /// `rememberClient`: the client a session was opened for. Never fails the sign-in — it succeeded, and
    /// this only makes the next one easier.
    pub(crate) async fn remember_client(
        &self,
        db: &Database,
        account: i64,
        client: &ClientId,
        now: Instant,
    ) {
        let key = login_throttle::known_client_key(account, client);
        if let Err(error) = login_attempts::remember_client(db, &key, account, now).await {
            tracing::debug!(account, %error, "the client of a sign-in could not be recorded");
        }
    }

    /// The operator's first sign that an account is guessed at from many places — which no single
    /// address's ceiling shows: said once a window per budget. The account by its id, or no name at all.
    pub(crate) fn warn_budget_spent(
        &self,
        budget: &str,
        account: Option<i64>,
        wait: Duration,
        now: Instant,
    ) {
        let mut warned = self.warned.lock().unwrap_or_else(PoisonError::into_inner);
        if warned.get(budget).is_some_and(|last| *last + WINDOW > now) {
            return;
        }
        if warned.len() >= 10_000 {
            warned.clear();
        }
        warned.insert(budget.to_owned(), now);
        let whom = account.map_or_else(
            || "a name no account holds".to_owned(),
            |id| format!("account {id}"),
        );
        tracing::warn!(
            "Sign-in budget across clients spent for {whom}: attempts from clients that have not signed in to it are refused for {}s. Several addresses are guessing its password.",
            wait.whole_seconds()
        );
    }
}
