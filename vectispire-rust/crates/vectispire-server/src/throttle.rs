//! The sign-in throttle — Java's `LoginThrottle` ceilings, kept in this process.
//!
//! Five failures an account from one client, fifty from everywhere, twenty a client across every
//! account, each in a fifteen-minute window. The typed name is counted as well as the account it
//! opens, so which counters an attempt meets does not depend on whether the account exists.
//!
//! **Known gap with Java, stated**: Java keeps these windows in `t_rate_window`, shared by every
//! instance, and lets a client known to the account through past the account's global budget.
//! Here they are per process and the global ceiling is a hard one. Two instances therefore admit
//! twice the attempts; a deployment of this binary runs one instance until the windows move to
//! the table (the access module's port).

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use vectispire_domain::instant::{Duration, Instant};

pub const PER_ACCOUNT_FROM_CLIENT: usize = 5;
pub const PER_ACCOUNT: usize = 50;
pub const PER_CLIENT: usize = 20;
pub const WINDOW: Duration = Duration::minutes(15);
/// Wrong second-factor codes an account may absorb per window, **across challenges** — Java's
/// `MAX_SECOND_FACTOR_FAILURES`. A challenge dies after three; this counter belongs to the account,
/// survives the password, and only a right code clears it: otherwise whoever holds the password signs in
/// again and brings three fresh guesses each time.
pub const SECOND_FACTOR_FAILURES: usize = 5;

#[derive(Debug, Default)]
pub struct LoginThrottle {
    failures: Mutex<HashMap<String, Vec<Instant>>>,
}

/// The counters one attempt meets, with their ceilings.
#[derive(Debug, Clone)]
pub struct Keys {
    counted: Vec<(String, usize)>,
    from_this_client: Vec<String>,
}

impl Keys {
    /// `typed` is folded as the collation folds it, so `Alice` and `alice` share a counter.
    #[must_use]
    pub fn of(typed: &str, account: Option<i64>, client: &str) -> Self {
        let name = typed.to_lowercase();
        let mut counted = vec![
            (format!("user:{name}@{client}"), PER_ACCOUNT_FROM_CLIENT),
            (format!("user:{name}"), PER_ACCOUNT),
            (format!("client:{client}"), PER_CLIENT),
        ];
        let mut from_this_client = vec![format!("user:{name}@{client}")];
        if let Some(id) = account {
            counted.push((format!("account:{id}@{client}"), PER_ACCOUNT_FROM_CLIENT));
            counted.push((format!("account:{id}"), PER_ACCOUNT));
            from_this_client.push(format!("account:{id}@{client}"));
        }
        Self {
            counted,
            from_this_client,
        }
    }
}

impl Keys {
    /// The account's budget of wrong second-factor codes — the challenge's, the disabling's, one counter.
    #[must_use]
    pub fn second_factor(account: i64) -> Self {
        Self {
            counted: vec![(format!("second-factor:{account}"), SECOND_FACTOR_FAILURES)],
            from_this_client: Vec::new(),
        }
    }
}

/// An attempt counted before it is checked: its failure is written first, so attempts arriving together
/// each see the ones before them and at most the ceiling are admitted. Kept, it is the failure; a success
/// takes it back ([`LoginThrottle::release`]).
#[derive(Debug)]
#[must_use]
pub struct Reservation {
    keys: Vec<String>,
    at: Instant,
}

impl LoginThrottle {
    /// Counts the attempt and admits it, or answers the wait — **in one step under the lock**: a check
    /// then a count would let codes sent at once all read "under the ceiling" (Java's
    /// `AuthService.reserve`). A refused attempt counts nothing, so being refused does not extend the
    /// lockout.
    pub fn reserve(&self, keys: &Keys, now: Instant) -> Result<Reservation, Duration> {
        let mut failures = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        let wait = keys
            .counted
            .iter()
            .filter_map(|(key, ceiling)| {
                let window = failures.get_mut(key)?;
                window.retain(|at| *at + WINDOW > now);
                (window.len() >= *ceiling).then(|| {
                    window
                        .first()
                        .map_or(WINDOW, |earliest| *earliest + WINDOW - now)
                })
            })
            .max();
        if let Some(wait) = wait {
            return Err(wait);
        }
        for (key, _) in &keys.counted {
            failures.entry(key.clone()).or_default().push(now);
        }
        Ok(Reservation {
            keys: keys.counted.iter().map(|(key, _)| key.clone()).collect(),
            at: now,
        })
    }

    /// Takes a reservation back: the attempt was not a failure.
    pub fn release(&self, reservation: Reservation) {
        let mut failures = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        for key in &reservation.keys {
            if let Some(window) = failures.get_mut(key)
                && let Some(position) = window.iter().rposition(|at| *at == reservation.at)
            {
                window.remove(position);
            }
        }
    }

    /// Empties every counter of `keys` — the second factor's, which only a right code clears.
    pub fn clear(&self, keys: &Keys) {
        let mut failures = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        for (key, _) in &keys.counted {
            failures.remove(key);
        }
    }

    /// How long to wait before trying again, or `None` when the attempt may proceed.
    pub fn wait(&self, keys: &Keys, now: Instant) -> Option<Duration> {
        let mut failures = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        keys.counted
            .iter()
            .filter_map(|(key, ceiling)| {
                let window = failures.get_mut(key)?;
                window.retain(|at| *at + WINDOW > now);
                (window.len() >= *ceiling).then(|| {
                    window
                        .first()
                        .map_or(WINDOW, |earliest| *earliest + WINDOW - now)
                })
            })
            .max()
    }

    pub fn failed(&self, keys: &Keys, now: Instant) {
        let mut failures = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        for (key, _) in &keys.counted {
            failures.entry(key.clone()).or_default().push(now);
        }
    }

    /// A success clears what it proves, and only that: the account and the typed name from this
    /// client. The client's counter and the account's global one keep failures other clients made.
    pub fn succeeded(&self, keys: &Keys) {
        let mut failures = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        for key in &keys.from_this_client {
            failures.remove(key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reservation_counts_first_and_a_success_takes_it_back() {
        let throttle = LoginThrottle::default();
        let now = Instant::from_unix_millis(1_000_000_000).expect("instant");
        let keys = Keys::second_factor(7);
        let mut kept = Vec::new();
        for _ in 0..SECOND_FACTOR_FAILURES {
            kept.push(throttle.reserve(&keys, now).expect("admitted"));
        }
        assert_eq!(
            throttle.reserve(&keys, now).map(|_| ()),
            Err(WINDOW),
            "the sixth is refused"
        );
        throttle.release(kept.pop().expect("one"));
        let admitted = throttle.reserve(&keys, now);
        assert!(admitted.is_ok(), "a released attempt frees its place");
        assert!(throttle.reserve(&keys, now).is_err());
        throttle.clear(&keys);
        assert!(throttle.reserve(&keys, now).is_ok(), "a right code clears");
        assert!(
            throttle.reserve(&Keys::second_factor(8), now).is_ok(),
            "another account's budget"
        );
    }

    #[test]
    fn five_from_one_client_then_wait_and_success_clears_only_this_client() {
        let throttle = LoginThrottle::default();
        let now = Instant::from_unix_millis(1_000_000_000).expect("instant");
        let keys = Keys::of("Alice", Some(1), "10.0.0.1");
        for _ in 0..PER_ACCOUNT_FROM_CLIENT {
            assert_eq!(throttle.wait(&keys, now), None);
            throttle.failed(&keys, now);
        }
        assert_eq!(throttle.wait(&keys, now), Some(WINDOW));
        assert_eq!(
            throttle.wait(&Keys::of("alice", Some(1), "10.0.0.2"), now),
            None,
            "another client is not locked out"
        );
        assert_eq!(
            throttle.wait(&keys, now + WINDOW),
            None,
            "the window slides"
        );
        throttle.succeeded(&keys);
        assert_eq!(throttle.wait(&keys, now), None);
    }
}
