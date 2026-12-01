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

use chrono::{DateTime, TimeDelta, Utc};
use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

pub const PER_ACCOUNT_FROM_CLIENT: usize = 5;
pub const PER_ACCOUNT: usize = 50;
pub const PER_CLIENT: usize = 20;
pub const WINDOW: TimeDelta = TimeDelta::minutes(15);

#[derive(Debug, Default)]
pub struct LoginThrottle {
    failures: Mutex<HashMap<String, Vec<DateTime<Utc>>>>,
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

impl LoginThrottle {
    /// How long to wait before trying again, or `None` when the attempt may proceed.
    pub fn wait(&self, keys: &Keys, now: DateTime<Utc>) -> Option<TimeDelta> {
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

    pub fn failed(&self, keys: &Keys, now: DateTime<Utc>) {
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
    fn five_from_one_client_then_wait_and_success_clears_only_this_client() {
        let throttle = LoginThrottle::default();
        let now = DateTime::from_timestamp(1_000_000, 0).expect("instant");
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
