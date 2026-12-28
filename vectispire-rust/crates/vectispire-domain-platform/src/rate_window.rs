//! A request limit counted by every instance together, in fixed windows, in the database — Java's
//! `RateWindows`. Pure: which window a hit falls in, its row's key, and whether the position the
//! database answered is within the ceiling; the counting itself is `vectispire_storage::rate_windows`.
//!
//! **Why the database.** A ceiling held in each instance's memory is multiplied by the instances: behind
//! a balancer of three, the operator who set three hundred a minute gets nine hundred. The database is
//! the one store every instance already shares.
//!
//! **Fixed windows, not a token bucket.** A window's state is a count, which one statement increments;
//! a bucket's is a level and an instant, which no portable statement updates. The cost is the boundary —
//! a subject can spend its allowance at the end of one window and again at the start of the next —
//! accepted for a limit meant to stop a flood rather than to meter a quota.

use std::num::NonZeroU32;
use vectispire_kernel::digest::sha256_hex;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_kernel::wire_enum;

wire_enum! {
    /// The limits counted across instances. The spelling enters every row's key.
    pub enum Limit {
        /// The inbound tracker webhook, per client bucket (`client_bucket`).
        TicketWebhook => "webhook",
        /// The signed transparency dossier, per account.
        TransparencyDossier => "transparency",
    }
}

/// So many hits per window of this length. The length is at least a millisecond by construction:
/// a zero-length window would number every instant apart and never refuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ceiling {
    hits: NonZeroU32,
    length_millis: i64,
}

/// A window shorter than a millisecond.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a rate window lasts at least a millisecond")]
pub struct TooShort;

/// A webhook ceiling a deployment asked for that would not be one — refused at start, never replaced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OutOfBounds {
    #[error(
        "{0} deliveries per window: at least 1 — a ceiling of zero refuses every tracker, and the webhook is switched off by clearing its secret, not by its ceiling"
    )]
    TooFewHits(i64),
    #[error(
        "{0} deliveries per window: at most {max} — past that the ceiling stops no flood",
        max = Ceiling::MAX_WEBHOOK_HITS
    )]
    TooManyHits(i64),
    #[error("the window lasts between one second and one hour — {0} ms is outside")]
    Window(i64),
}

impl Ceiling {
    /// `SecurityLimits`' shipped webhook ceiling: 300 a minute — a bulk edit in a tracker is a few
    /// hundred deliveries in a minute from one of its addresses, and a refused one is lost unless retried.
    pub const WEBHOOK: Self = Self {
        hits: NonZeroU32::MIN.saturating_add(299),
        length_millis: 60_000,
    };

    /// The signed transparency dossier: 5 per account in 10 minutes (RC 1 review, S-8). Each one is a
    /// signature by the installation's key and a read of every SBOM; an auditor takes one away, a script
    /// asking in a loop is held. Not a deployment's to change: nothing waits on a sixth in ten minutes.
    pub const TRANSPARENCY_DOSSIER: Self = Self {
        hits: NonZeroU32::MIN.saturating_add(4),
        length_millis: 600_000,
    };

    /// The most deliveries per window a deployment may allow one address.
    pub const MAX_WEBHOOK_HITS: u32 = 100_000;

    /// The webhook's ceiling as a deployment sets it (`VECTISPIRE_WEBHOOK_REQUESTS_PER_WINDOW`,
    /// `VECTISPIRE_WEBHOOK_REQUEST_WINDOW`): `1..=`[`Self::MAX_WEBHOOK_HITS`] deliveries in a window of one
    /// second to one hour. **Refused, never replaced**: Java read zero or a negative count as its shipped
    /// 300, so a deployment that meant "none" got the default without a word; and a window of a day would
    /// answer a refused tracker `Retry-After` in hours, losing its deliveries.
    pub fn webhook(hits: i64, length: Duration) -> Result<Self, OutOfBounds> {
        let hits = match u32::try_from(hits).ok().and_then(NonZeroU32::new) {
            Some(n) if n.get() <= Self::MAX_WEBHOOK_HITS => n,
            _ if hits > 0 => return Err(OutOfBounds::TooManyHits(hits)),
            _ => return Err(OutOfBounds::TooFewHits(hits)),
        };
        let millis = i64::try_from(length.whole_milliseconds()).unwrap_or(i64::MAX);
        if !(1_000..=3_600_000).contains(&millis) {
            return Err(OutOfBounds::Window(millis));
        }
        Ok(Self {
            hits,
            length_millis: millis,
        })
    }

    pub fn new(hits: NonZeroU32, length: Duration) -> Result<Self, TooShort> {
        let length_millis = i64::try_from(length.whole_milliseconds()).map_err(|_| TooShort)?;
        if length_millis < 1 {
            return Err(TooShort);
        }
        Ok(Self {
            hits,
            length_millis,
        })
    }

    #[must_use]
    pub const fn hits(self) -> u32 {
        self.hits.get()
    }

    #[must_use]
    pub const fn length(self) -> Duration {
        Duration::milliseconds(self.length_millis)
    }

    /// The window `now` falls in, for `subject` under `limit`.
    #[must_use]
    pub fn window(self, limit: Limit, subject: &str, now: Instant) -> Window {
        let millis = now.unix_millis();
        let number = millis.div_euclid(self.length_millis);
        // Back to the window's opening, sub-millisecond part included, then forward by its length:
        // total, where rebuilding the instant from `(number + 1) * length` milliseconds is not.
        let into = Duration::milliseconds(millis.rem_euclid(self.length_millis))
            + Duration::nanoseconds(i64::from(now.subsec_nanos() % 1_000_000));
        Window {
            // A digest, not the address: the table is a counter, not a record of who called, and a
            // digest has a width the column holds (`varchar(120)`) whatever the subject's spelling.
            key: format!("{}:{number}:{}", limit.wire_name(), sha256_hex(subject)),
            closes: now - into + self.length(),
        }
    }

    /// Whether the hit the database placed at `position` in `window` (one for the window's first) is
    /// admitted, or the whole seconds until the window closes — at least one.
    ///
    /// The position is the hit's own, read under the row lock its increment took: never more than the
    /// ceiling is admitted, and — unlike Java, which reads the count after its increment committed and
    /// may see others' later hits — nobody within the ceiling is refused.
    pub fn admits(self, window: &Window, position: u32, now: Instant) -> Result<(), u64> {
        if position <= self.hits.get() {
            return Ok(());
        }
        let seconds = (window.closes - now).whole_seconds();
        Err(u64::try_from(seconds).unwrap_or(0).max(1))
    }
}

/// One subject's window of one limit: its row's key, and when it closes (what the purge reads).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Window {
    key: String,
    closes: Instant,
}

impl Window {
    /// `limit:number:sha256(subject)` — at most 94 characters.
    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }

    #[must_use]
    pub const fn closes(&self) -> Instant {
        self.closes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(millis: i64) -> Instant {
        Instant::from_unix_millis(millis).expect("instant")
    }

    #[test]
    fn a_window_is_numbered_from_the_epoch_and_closes_at_its_end() {
        let window = Ceiling::WEBHOOK.window(Limit::TicketWebhook, "203.0.113.7", at(125_500));
        assert_eq!(
            window.key(),
            format!("webhook:2:{}", sha256_hex("203.0.113.7"))
        );
        assert!(window.key().len() <= 120);
        assert_eq!(window.closes(), at(180_000));
        // The window's last millisecond and the next one's first.
        assert_eq!(
            Ceiling::WEBHOOK
                .window(Limit::TicketWebhook, "203.0.113.7", at(179_999))
                .key(),
            window.key()
        );
        assert_ne!(
            Ceiling::WEBHOOK
                .window(Limit::TicketWebhook, "203.0.113.7", at(180_000))
                .key(),
            window.key()
        );
    }

    #[test]
    fn a_sub_millisecond_instant_still_closes_on_the_boundary() {
        let now = at(125_500) + Duration::nanoseconds(400_000);
        assert_eq!(
            Ceiling::WEBHOOK
                .window(Limit::TicketWebhook, "a", now)
                .closes(),
            at(180_000)
        );
    }

    #[test]
    fn subjects_have_windows_of_their_own() {
        let now = at(0);
        assert_ne!(
            Ceiling::WEBHOOK.window(Limit::TicketWebhook, "a", now),
            Ceiling::WEBHOOK.window(Limit::TicketWebhook, "b", now)
        );
    }

    #[test]
    fn the_ceiling_admits_up_to_its_hits_and_then_says_how_long_to_wait() {
        let ceiling =
            Ceiling::new(NonZeroU32::new(2).expect("two"), Duration::minutes(1)).expect("ceiling");
        let now = at(10_200);
        let window = ceiling.window(Limit::TicketWebhook, "a", now);
        assert_eq!(ceiling.admits(&window, 1, now), Ok(()));
        assert_eq!(ceiling.admits(&window, 2, now), Ok(()));
        // 49.8 s left: truncated, as Java's `toSeconds`.
        assert_eq!(ceiling.admits(&window, 3, now), Err(49));
        // Never zero, even in the window's last instant.
        assert_eq!(ceiling.admits(&window, 3, at(59_999)), Err(1));
    }

    #[test]
    fn a_deployments_webhook_ceiling_is_bounded_and_never_replaced() {
        let minute = Duration::minutes(1);
        assert_eq!(Ceiling::webhook(300, minute), Ok(Ceiling::WEBHOOK));
        assert_eq!(
            Ceiling::webhook(1, Duration::seconds(1)).map(|c| (c.hits(), c.length())),
            Ok((1, Duration::seconds(1)))
        );
        assert_eq!(
            Ceiling::webhook(100_000, Duration::hours(1)).map(Ceiling::hits),
            Ok(100_000)
        );
        assert_eq!(Ceiling::webhook(0, minute), Err(OutOfBounds::TooFewHits(0)));
        assert_eq!(
            Ceiling::webhook(-5, minute),
            Err(OutOfBounds::TooFewHits(-5))
        );
        assert_eq!(
            Ceiling::webhook(100_001, minute),
            Err(OutOfBounds::TooManyHits(100_001))
        );
        assert_eq!(
            Ceiling::webhook(i64::MAX, minute),
            Err(OutOfBounds::TooManyHits(i64::MAX))
        );
        assert_eq!(
            Ceiling::webhook(300, Duration::milliseconds(999)),
            Err(OutOfBounds::Window(999))
        );
        assert_eq!(
            Ceiling::webhook(300, Duration::hours(1) + Duration::milliseconds(1)),
            Err(OutOfBounds::Window(3_600_001))
        );
        assert_eq!(
            Ceiling::webhook(300, Duration::seconds(-60)),
            Err(OutOfBounds::Window(-60_000))
        );
        assert_eq!(
            OutOfBounds::TooFewHits(0).to_string(),
            "0 deliveries per window: at least 1 — a ceiling of zero refuses every tracker, and the webhook is switched off by clearing its secret, not by its ceiling"
        );
    }

    #[test]
    fn a_window_shorter_than_a_millisecond_is_refused() {
        let one = NonZeroU32::new(1).expect("one");
        assert_eq!(
            Ceiling::new(one, Duration::microseconds(999)),
            Err(TooShort)
        );
        assert_eq!(Ceiling::new(one, Duration::ZERO), Err(TooShort));
        assert_eq!(Ceiling::new(one, Duration::seconds(-1)), Err(TooShort));
        assert!(Ceiling::new(one, Duration::milliseconds(1)).is_ok());
    }
}
