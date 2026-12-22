//! The two ceilings in front of the anonymous webhook: how many deliveries an address may send
//! (`WebhookRateLimitFilter`) and which refusals earn an audit entry (`WebhookRefusals`). Pure — the
//! moment is a parameter; the server holds one of each behind a lock.

use crate::client_address::address_literal;
use crate::net::parse_literal;
use crate::rate_window::Ceiling;
use std::collections::HashMap;
use std::net::IpAddr;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_kernel::text::is_java_blank;

/// Addresses either map remembers: the map must not itself be the attack.
const MAX_ADDRESSES: usize = 10_000;

/// Drops the eldest entry before a new key would take the map past [`MAX_ADDRESSES`].
fn make_room<V>(map: &mut HashMap<String, V>, key: &str, age: impl Fn(&V) -> Instant) {
    if map.contains_key(key) || map.len() < MAX_ADDRESSES {
        return;
    }
    if let Some(eldest) = map
        .iter()
        .min_by_key(|(_, value)| age(value))
        .map(|(key, _)| key.clone())
    {
        map.remove(&eldest);
    }
}

/// `ClientBuckets.of`: which budget an address spends — itself in IPv4 (an IPv4-mapped IPv6 address
/// included), its /64 in IPv6, where one host picks addresses in a whole /64 at will. Its port is dropped
/// and its literal read as the JDK reads it ([`address_literal`], [`parse_literal`]: `1.2.3` is
/// `1.2.0.3`); anything that is not an address literal is its own bucket.
#[must_use]
pub fn client_bucket(address: &str) -> String {
    if is_java_blank(address) {
        return address.to_owned();
    }
    match address_literal(address).as_deref().and_then(parse_literal) {
        Some(IpAddr::V4(v4)) => v4.to_string(),
        Some(IpAddr::V6(v6)) => format!("{}::/64", hex::encode(&v6.octets()[..8])),
        None => address.to_owned(),
    }
}

/// Deliveries per address — bucket4j's greedy refill: `capacity` at most, refilled continuously at
/// `capacity` per window. **Per process**: it drops a flood this instance already knows to refuse
/// before any statement; what it admits is then counted across instances against the same ceiling
/// ([`crate::rate_window`]), which is what makes the figure the deployment's rather than each instance's.
#[derive(Debug)]
pub struct DeliveryBudget {
    capacity: f64,
    window: Duration,
    buckets: HashMap<String, Bucket>,
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    refilled_at: Instant,
}

impl Default for DeliveryBudget {
    /// The webhook's shared ceiling ([`Ceiling::WEBHOOK`]), so that the two never disagree.
    fn default() -> Self {
        Self::new(Ceiling::WEBHOOK.hits(), Ceiling::WEBHOOK.length())
    }
}

impl DeliveryBudget {
    #[must_use]
    pub fn new(capacity: u32, window: Duration) -> Self {
        Self {
            capacity: f64::from(capacity),
            window,
            buckets: HashMap::new(),
        }
    }

    /// Spends one delivery of `bucket`'s, or answers how many whole seconds to wait — at least one.
    pub fn spend(&mut self, bucket: &str, now: Instant) -> Result<(), u64> {
        // The least recently refilled goes, as an access-ordered map drops its eldest.
        make_room(&mut self.buckets, bucket, |b| b.refilled_at);
        let per_second = self.capacity / self.window.as_seconds_f64();
        let capacity = self.capacity;
        let entry = self.buckets.entry(bucket.to_owned()).or_insert(Bucket {
            tokens: capacity,
            refilled_at: now,
        });
        let elapsed = (now - entry.refilled_at).as_seconds_f64().max(0.0);
        entry.tokens = (entry.tokens + elapsed * per_second).min(capacity);
        entry.refilled_at = now;
        if entry.tokens >= 1.0 {
            entry.tokens -= 1.0;
            return Ok(());
        }
        // `nanosToWaitForRefill / 1e9`, truncated, then at least one.
        let wait = ((1.0 - entry.tokens) / per_second).floor();
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "a floored wait, never negative; past `u64` it saturates"
        )]
        let seconds = wait as u64;
        Err(seconds.max(1))
    }
}

/// `WebhookRefusals`: the **first** refusal from an address in ten minutes, once more when it reaches
/// twenty, and never more than a hundred entries a window across every address — every refusal used
/// to write a row into the chained, never-purged audit log, so anybody who could reach the port could
/// write to it as fast as they could send.
///
/// The sign-in form's refusals are tallied the same way ([`RefusalWording::SIGN_IN_CLIENT`],
/// [`RefusalWording::SIGN_IN_ACCOUNT`]): a client the throttle already refuses tells the trail nothing new
/// with each further attempt, and wrote a row for each.
#[derive(Debug)]
pub struct RefusalTally {
    wording: RefusalWording,
    tallies: HashMap<String, (Instant, u32)>,
    budget_since: Instant,
    budget_spent: u32,
}

const WINDOW_MINUTES: i64 = 10;
const CEILING: u32 = 20;
const GLOBAL_BUDGET: u32 = 100;

/// Whose refusals a tally counts, as its notes say it: what one key is, and what stops being recorded once
/// the window's budget is spent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefusalWording {
    source: &'static str,
    refusals: &'static str,
}

impl RefusalWording {
    /// The anonymous webhook's, per address — Java's sentences.
    pub const WEBHOOK: Self = Self {
        source: "this address",
        refusals: "webhook refusals",
    };
    /// The sign-in form's, per client bucket: an IPv6 client is its /64, as the throttle counts it.
    pub const SIGN_IN_CLIENT: Self = Self {
        source: "this client",
        refusals: "sign-in refusals by client",
    };
    /// The sign-in form's, per account whose budget across clients is spent — the clients are many by
    /// definition, and a tally per client would write one entry for each.
    pub const SIGN_IN_ACCOUNT: Self = Self {
        source: "any client for this account",
        refusals: "sign-in refusals by account",
    };
}

impl Default for RefusalTally {
    /// The webhook's.
    fn default() -> Self {
        Self::new(RefusalWording::WEBHOOK)
    }
}

impl RefusalTally {
    #[must_use]
    pub fn new(wording: RefusalWording) -> Self {
        Self {
            wording,
            tallies: HashMap::new(),
            budget_since: Instant::EPOCH,
            budget_spent: 0,
        }
    }

    /// Counts one refusal from `address` — the webhook's full address as the audit log keeps it, or whatever
    /// key the tally's wording names — and answers what to append to the entry's description, or `None`
    /// when no entry is written.
    pub fn refused(&mut self, address: &str, now: Instant) -> Option<String> {
        let RefusalWording { source, refusals } = self.wording;
        let window = Duration::minutes(WINDOW_MINUTES);
        make_room(&mut self.tallies, address, |(start, _)| *start);
        let tally = self.tallies.entry(address.to_owned()).or_insert((now, 0));
        if now >= tally.0 + window {
            *tally = (now, 0);
        }
        tally.1 += 1;
        let note = match tally.1 {
            1 => format!(
                " (first in {WINDOW_MINUTES} min from {source}; more are counted, not recorded)"
            ),
            CEILING => format!(" ({CEILING} refusals from {source} in {WINDOW_MINUTES} min)"),
            _ => return None,
        };
        if now >= self.budget_since + window {
            self.budget_since = now;
            self.budget_spent = 0;
        }
        if self.budget_spent >= GLOBAL_BUDGET {
            return None;
        }
        self.budget_spent += 1;
        Some(if self.budget_spent == GLOBAL_BUDGET {
            format!("{note}; {refusals} are not recorded again for {WINDOW_MINUTES} min")
        } else {
            note
        })
    }
}
