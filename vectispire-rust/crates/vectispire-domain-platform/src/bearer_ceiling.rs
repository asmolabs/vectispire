//! A ceiling on **refused** bearer tokens, per client — Java's `BearerRateLimitFilter`, its arithmetic
//! (bucket4j's greedy refill) without its I/O: the moment is a parameter, the server holds one behind a lock.
//!
//! **The gap it closes was silence, not guessing.** Session tokens, API keys and the SCIM token are long and
//! random; a sweep through them left a 401 in an access log and nothing in the audit log, indistinguishable
//! from a misconfigured agent retrying. So only failures count, only on requests that carried a credential,
//! and the value of the control is mostly the one audit entry written when a client empties its budget.
//! Generous on purpose (sixty in five minutes): a stale agent key or a tab left open across an expiry must not
//! lock an operator out of their own control plane.

use std::collections::HashMap;
use vectispire_kernel::instant::{Duration, Instant};

/// Clients remembered at once; the least recently refilled is forgotten past it — the map must not be the
/// attack.
const MAX_CLIENTS: usize = 10_000;

/// `SecurityLimits`' shipped values.
pub const DEFAULT_CAPACITY: u32 = 60;
pub const DEFAULT_WINDOW: Duration = Duration::minutes(5);

#[derive(Debug)]
pub struct FailureCeiling {
    capacity: f64,
    window: Duration,
    buckets: HashMap<String, Bucket>,
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    refilled_at: Instant,
}

impl Default for FailureCeiling {
    fn default() -> Self {
        Self::new(DEFAULT_CAPACITY, DEFAULT_WINDOW)
    }
}

impl FailureCeiling {
    /// Zero capacity or a window that is not positive read as the defaults, as Java reads them.
    #[must_use]
    pub fn new(capacity: u32, window: Duration) -> Self {
        Self {
            capacity: f64::from(if capacity > 0 {
                capacity
            } else {
                DEFAULT_CAPACITY
            }),
            window: if window.is_positive() {
                window
            } else {
                DEFAULT_WINDOW
            },
            buckets: HashMap::new(),
        }
    }

    #[must_use]
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "built from a `u32`"
    )]
    pub fn capacity(&self) -> u32 {
        self.capacity as u32
    }

    #[must_use]
    pub const fn window(&self) -> Duration {
        self.window
    }

    /// The entry written when a client empties its budget, the window as `Duration.toString` writes it.
    #[must_use]
    pub fn audit_description(&self) -> String {
        format!(
            "{} bearer tokens refused from this address within {}. Further credentialed requests from it are \
             answered 429 until the window refills.",
            self.capacity(),
            java_duration(self.window)
        )
    }

    fn per_second(&self) -> f64 {
        self.capacity / self.window.as_seconds_f64()
    }

    fn refill(&self, bucket: &mut Bucket, now: Instant) {
        let elapsed = (now - bucket.refilled_at).as_seconds_f64().max(0.0);
        bucket.tokens = (bucket.tokens + elapsed * self.per_second()).min(self.capacity);
        bucket.refilled_at = now;
    }

    /// Whether `client` has spent its budget: the whole seconds until one failure is allowed again — at
    /// least one — or `None`. **Read without creating**: a bucket appears the first time a client fails, so
    /// an estate of well-configured agents leaves the map empty.
    pub fn exhausted(&mut self, client: &str, now: Instant) -> Option<u64> {
        let per_second = self.per_second();
        let mut bucket = *self.buckets.get(client)?;
        self.refill(&mut bucket, now);
        self.buckets.insert(client.to_owned(), bucket);
        (bucket.tokens < 1.0).then(|| {
            // `nanosToWaitForRefill / 1e9`, truncated, then at least one.
            let wait = ((1.0 - bucket.tokens) / per_second).floor();
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "a floored wait, never negative; past `u64` it saturates"
            )]
            let seconds = wait as u64;
            seconds.max(1)
        })
    }

    /// One refused credential from `client`. `true` on the failure that empties the budget — the one the
    /// audit log hears of, so a loop retrying every second does not bury it in a thousand identical rows.
    pub fn failed(&mut self, client: &str, now: Instant) -> bool {
        if !self.buckets.contains_key(client) && self.buckets.len() >= MAX_CLIENTS {
            let eldest = self
                .buckets
                .iter()
                .min_by_key(|(_, bucket)| bucket.refilled_at)
                .map(|(key, _)| key.clone());
            if let Some(eldest) = eldest {
                self.buckets.remove(&eldest);
            }
        }
        let capacity = self.capacity;
        let mut bucket = *self.buckets.entry(client.to_owned()).or_insert(Bucket {
            tokens: capacity,
            refilled_at: now,
        });
        self.refill(&mut bucket, now);
        let emptied = if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            // `tryConsumeAndReturnRemaining`: consumed, and the whole tokens left are none.
            bucket.tokens < 1.0
        } else {
            false
        };
        self.buckets.insert(client.to_owned(), bucket);
        emptied
    }
}

/// `java.time.Duration.toString()` of a positive duration: `PT5M`, `PT1H30M`, `PT0.5S`, `PT48H` — days as
/// hours, the seconds' fraction without its trailing zeros.
#[must_use]
pub fn java_duration(duration: Duration) -> String {
    let seconds = duration.whole_seconds();
    let nanos = duration.subsec_nanoseconds();
    let (hours, minutes, rest) = (seconds / 3600, (seconds % 3600) / 60, seconds % 60);
    let mut text = String::from("PT");
    if hours != 0 {
        text.push_str(&format!("{hours}H"));
    }
    if minutes != 0 {
        text.push_str(&format!("{minutes}M"));
    }
    if rest == 0 && nanos == 0 && text.len() > 2 {
        return text;
    }
    text.push_str(&rest.to_string());
    if nanos != 0 {
        let fraction = format!("{nanos:09}");
        text.push('.');
        text.push_str(fraction.trim_end_matches('0'));
    }
    text.push('S');
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(seconds: i64) -> Instant {
        Instant::from_unix_millis(1_800_000_000_000 + seconds * 1_000).unwrap_or(Instant::EPOCH)
    }

    #[test]
    fn sixty_failures_then_refused_until_the_window_refills_one() {
        let mut ceiling = FailureCeiling::default();
        assert_eq!(ceiling.exhausted("10.0.0.1", at(0)), None, "no bucket yet");
        let emptied: Vec<bool> = (0..60).map(|_| ceiling.failed("10.0.0.1", at(0))).collect();
        assert_eq!(emptied.iter().filter(|e| **e).count(), 1, "one entry");
        assert!(emptied[59], "on the sixtieth");
        // Five seconds refill one failure (60 in 300 s).
        assert_eq!(ceiling.exhausted("10.0.0.1", at(0)), Some(5));
        assert_eq!(ceiling.exhausted("10.0.0.1", at(4)), Some(1));
        assert_eq!(ceiling.exhausted("10.0.0.1", at(5)), None);
        assert_eq!(ceiling.exhausted("10.0.0.2", at(0)), None, "another client");
        // The refilled one spent empties it again: another entry.
        assert!(ceiling.failed("10.0.0.1", at(5)));
        // A refused failure (nothing left) consumes nothing and says nothing.
        assert!(!ceiling.failed("10.0.0.1", at(5)));
    }

    #[test]
    fn nonsense_settings_read_as_the_defaults() {
        let ceiling = FailureCeiling::new(0, Duration::ZERO);
        assert_eq!(
            (ceiling.capacity(), ceiling.window()),
            (60, Duration::minutes(5))
        );
    }
}
