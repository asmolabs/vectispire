//! The password throttle's counters — Java's `LoginThrottle` and `SignInLimits`, its keys proven against
//! the JVM (`tests/java_parity_client_address.rs`): the rows live in `t_login_attempt`, which every instance
//! counts together, and in `t_sign_in_client`, the clients that signed in to an account.
//!
//! **Three counters, and all have to pass**: an account from one client (the owner's mistypes), an account
//! from everywhere (a guess spread across addresses), a client across every account (one password tried
//! on many names). Each is counted twice — under the account it opens and under the name as typed, folded
//! as the collation folds it — so which counters an attempt meets does not depend on whether the account
//! exists.
//!
//! **The account's ceiling from everywhere is a budget, not a lock** ([`Ceiling::soft`]): past it, a client
//! the account has signed in from within the retention goes on to the password, and any other client is
//! refused `account-throttled` unless it sent the second factor with the password. Anyone who knows a
//! name and has ten addresses can no longer keep its owner out.
//!
//! **The window slides**, fifteen minutes: a fixed one hands a free burst at its boundary. The decision is
//! pure — the instants are read by the storage, the moment is a parameter.

use crate::tickets::client_bucket;
use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::is_combining_mark;
use vectispire_kernel::digest::sha256_fields;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_kernel::text::java_trim;

/// `LoginThrottle.WINDOW`: every counter reads it, and the attempts' purge keeps twice as long.
pub const WINDOW: Duration = Duration::minutes(15);
/// Wrong second-factor codes an account absorbs per window, **across challenges**: a challenge dies after
/// three, and only a right code clears this — not the password, or whoever holds it signs in again and
/// brings three fresh guesses each time. Not a setting, as in Java.
pub const MAX_SECOND_FACTOR_FAILURES: u32 = 5;

/// `vectispire.sign-in.*`: the ceilings and how long a client stays known to an account. A zero, negative or
/// unset value reads as the shipped one — a ceiling of zero would refuse every sign-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignInLimits {
    pub per_account_from_client: u32,
    pub per_account: u32,
    pub per_client: u32,
    pub known_client_retention: Duration,
}

impl Default for SignInLimits {
    fn default() -> Self {
        Self {
            per_account_from_client: 5,
            per_account: 50,
            per_client: 20,
            // A person who signs in once a month from the office keeps their exemption.
            known_client_retention: Duration::days(30),
        }
    }
}

impl SignInLimits {
    /// `SignInLimits`' compact constructor: each value kept when positive, the shipped one otherwise.
    #[must_use]
    pub fn new(
        per_account_from_client: i64,
        per_account: i64,
        per_client: i64,
        known_client_retention: Option<Duration>,
    ) -> Self {
        let shipped = Self::default();
        let ceiling = |value: i64, default: u32| {
            u32::try_from(value)
                .ok()
                .filter(|v| *v > 0)
                .unwrap_or(default)
        };
        Self {
            per_account_from_client: ceiling(
                per_account_from_client,
                shipped.per_account_from_client,
            ),
            per_account: ceiling(per_account, shipped.per_account),
            per_client: ceiling(per_client, shipped.per_client),
            known_client_retention: known_client_retention
                .filter(|d| d.is_positive())
                .unwrap_or(shipped.known_client_retention),
        }
    }
}

/// The client as the counters know it: the address the trusted proxies resolved — never a value the caller
/// chooses, which it could change at every attempt. Counted on its bucket (an IPv6 client is its /64).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientId(String);

impl ClientId {
    #[must_use]
    pub fn new(address: &str) -> Self {
        Self(address.to_owned())
    }

    #[must_use]
    pub fn address(&self) -> &str {
        &self.0
    }

    fn bucket(&self) -> String {
        client_bucket(&self.0)
    }
}

/// The letters MySQL's `utf8mb4_0900_ai_ci` equates with others that a compatibility decomposition leaves
/// alone — measured on the server by Java's `CollationFoldDatabaseTest`.
fn collation_letter(c: char) -> Option<&'static str> {
    Some(match c {
        'æ' => "ae",
        'œ' => "oe",
        'ø' => "o",
        'ł' | 'ŀ' => "l",
        'đ' | 'ð' => "d",
        'ħ' => "h",
        '·' => "",
        _ => return None,
    })
}

/// `LoginThrottle.userKey`: the typed name trimmed (`String.trim`), decomposed (NFKD), its marks dropped,
/// upper- then lower-cased (`ß` and `ẞ` meet as `ss`), and the collation's own letters folded — `Alice`,
/// `alice` and `Àlice` are one counter, as they are one account on MySQL.
#[must_use]
pub fn user_key(typed: &str) -> String {
    let folded: String = java_trim(typed)
        .nfkd()
        .filter(|c| !is_combining_mark(*c))
        .collect::<String>()
        .to_uppercase()
        .to_lowercase();
    let mut key = String::from("login:user:");
    for c in folded.chars() {
        match collation_letter(c) {
            Some(letters) => key.push_str(letters),
            None => key.push(c),
        }
    }
    key
}

/// `LoginThrottle.accountKey(id)`: the account's failures from every client — the soft budget.
#[must_use]
pub fn account_key(account: i64) -> String {
    format!("login:account:{account}")
}

/// A counter narrowed to one client's bucket, as a digest: the typed name has no length the column knows.
fn from_client(key: &str, client: &ClientId) -> String {
    format!(
        "login:from-client:{}",
        sha256_fields([Some(key), Some(client.bucket().as_str())])
    )
}

/// The account's failures from one client.
#[must_use]
pub fn account_from_client(account: i64, client: &ClientId) -> String {
    from_client(&account_key(account), client)
}

/// The typed name's failures from one client.
#[must_use]
pub fn typed_from_client(typed: &str, client: &ClientId) -> String {
    from_client(&user_key(typed), client)
}

/// One client's failures across every account.
#[must_use]
pub fn client_key(client: &ClientId) -> String {
    format!("login:client:{}", client.bucket())
}

/// A client that signed in to the account (`t_sign_in_client`), as a digest: the table answers "has this
/// client signed in here" and is not also a record of where every account signs in from.
#[must_use]
pub fn known_client_key(account: i64, client: &ClientId) -> String {
    sha256_fields([
        Some("login:known-client"),
        Some(account.to_string().as_str()),
        Some(client.bucket().as_str()),
    ])
}

/// The key asked of the known clients for a name no account holds — a query nobody's row answers, asked so
/// that the question costs the same whether the account exists. Java hashes the address as resolved, not
/// its bucket.
#[must_use]
pub fn no_account_key(typed: &str, client: &ClientId) -> String {
    sha256_fields([
        Some("login:no-account"),
        Some(typed),
        Some(client.address()),
    ])
}

/// Wrong second-factor codes, per account.
#[must_use]
pub fn second_factor_key(account: i64) -> String {
    format!("login:mfa:{account}")
}

/// One counter an attempt meets, its ceiling, and whether it is the soft budget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ceiling {
    pub key: String,
    pub limit: u32,
    pub soft: bool,
}

/// The counters one kind of attempt meets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ceilings(Vec<Ceiling>);

impl Ceilings {
    /// A sign-in with a password (`AuthService.login`): the account's counters when the name opens one, the
    /// typed name's always, and the client's.
    #[must_use]
    pub fn sign_in(
        typed: &str,
        account: Option<i64>,
        client: &ClientId,
        limits: &SignInLimits,
    ) -> Self {
        let mut ceilings = Vec::with_capacity(5);
        if let Some(account) = account {
            ceilings.push(hard(
                account_from_client(account, client),
                limits.per_account_from_client,
            ));
            ceilings.push(soft(account_key(account), limits.per_account));
        }
        ceilings.push(hard(
            typed_from_client(typed, client),
            limits.per_account_from_client,
        ));
        ceilings.push(soft(user_key(typed), limits.per_account));
        ceilings.push(hard(client_key(client), limits.per_client));
        Self(ceilings)
    }

    /// The password a signed-in account presents again — a change, an enrolment (`reservePassword`): a
    /// session is not a licence to guess the password behind it.
    #[must_use]
    pub fn password(account: i64, client: &ClientId, limits: &SignInLimits) -> Self {
        Self(vec![
            hard(
                account_from_client(account, client),
                limits.per_account_from_client,
            ),
            soft(account_key(account), limits.per_account),
        ])
    }

    /// The account's budget of wrong second-factor codes — the challenge's, the code sent with the password,
    /// the removal's: one counter.
    #[must_use]
    pub fn second_factor(account: i64) -> Self {
        Self(vec![hard(
            second_factor_key(account),
            MAX_SECOND_FACTOR_FAILURES,
        )])
    }

    #[must_use]
    pub fn all(&self) -> &[Ceiling] {
        &self.0
    }
}

fn hard(key: String, limit: u32) -> Ceiling {
    Ceiling {
        key,
        limit,
        soft: false,
    }
}

fn soft(key: String, limit: u32) -> Ceiling {
    Ceiling {
        key,
        limit,
        soft: true,
    }
}

/// What a right password clears, and only that: the account and the typed name from this client. The
/// client's counter and the account's global one keep failures other clients may have made.
#[must_use]
pub fn proved_from_this_client(typed: &str, account: i64, client: &ClientId) -> [String; 2] {
    [
        account_from_client(account, client),
        typed_from_client(typed, client),
    ]
}

/// `LoginThrottle.decide` for one counter: how long until the oldest failure still in the window leaves it,
/// when `limit` or more are in it — at least a second, since announcing zero to a caller still refused
/// makes it retry at once and fail again. `None`: within the ceiling.
#[must_use]
pub fn wait_for(occurrences: &[Instant], limit: u32, now: Instant) -> Option<Duration> {
    let cutoff = now - WINDOW;
    let within: Vec<Instant> = occurrences
        .iter()
        .copied()
        .filter(|at| *at > cutoff)
        .collect();
    if within.len() < usize::try_from(limit).unwrap_or(usize::MAX) {
        return None;
    }
    let earliest = within.iter().min()?;
    let remaining = *earliest + WINDOW - now;
    Some(if remaining < Duration::seconds(1) {
        Duration::seconds(1)
    } else {
        remaining
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(seconds: i64) -> Instant {
        Instant::from_unix_millis(1_800_000_000_000 + seconds * 1_000).unwrap_or(Instant::EPOCH)
    }

    #[test]
    fn the_wait_runs_from_the_oldest_failure_in_the_window() {
        let failures: Vec<Instant> = (0..5).map(at).collect();
        assert_eq!(wait_for(&failures[..4], 5, at(10)), None, "four of five");
        assert_eq!(
            wait_for(&failures, 5, at(10)),
            Some(WINDOW - Duration::seconds(10))
        );
        assert_eq!(
            wait_for(&failures, 5, at(900)),
            None,
            "the oldest left the window"
        );
        assert_eq!(
            wait_for(&failures, 5, at(899) + Duration::milliseconds(500)),
            Some(Duration::seconds(1)),
            "half a second left is announced as one: never less"
        );
    }

    #[test]
    fn a_zero_or_negative_setting_reads_as_the_shipped_one() {
        assert_eq!(SignInLimits::new(0, -3, 0, None), SignInLimits::default());
        let set = SignInLimits::new(3, 30, 10, Some(Duration::days(7)));
        assert_eq!(
            (set.per_account_from_client, set.per_account, set.per_client),
            (3, 30, 10)
        );
        assert_eq!(set.known_client_retention, Duration::days(7));
    }

    #[test]
    fn the_account_budget_and_the_typed_name_are_the_soft_ones() {
        let client = ClientId::new("203.0.113.9");
        let soft: Vec<String> =
            Ceilings::sign_in("Alice", Some(7), &client, &SignInLimits::default())
                .all()
                .iter()
                .filter(|c| c.soft)
                .map(|c| c.key.clone())
                .collect();
        assert_eq!(soft, ["login:account:7", "login:user:alice"]);
    }
}
