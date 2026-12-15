//! What happens to a scan that could not run — Java's `ScanQueue` rules (common).

use crate::failure::FailureKind;
use vectispire_kernel::instant::{Duration, Instant};

/// What a scan taken over too many times without completing says — Java's `LEASE_EXHAUSTED_MESSAGE`,
/// stored on the scan.
pub const LEASE_EXHAUSTED: &str = "The scan was taken over too many times without completing: its worker stops responding \
     before the end. Check the agent's logs, then run the scan again.";

/// The queue's policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// How long a claim holds before it lapses unless renewed.
    pub lease: Duration,
    pub max_attempts: i32,
    /// How many times a claim reads the queue again after losing every candidate to another
    /// claimant. Exists for MySQL's REPEATABLE READ, where a contended queue loses races in a row.
    pub claim_attempts: u32,
    /// The wait before the n-th retry; the last repeats.
    pub retry_delays: Vec<Duration>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            lease: Duration::minutes(20),
            max_attempts: 3,
            claim_attempts: 12,
            retry_delays: vec![
                Duration::minutes(1),
                Duration::minutes(5),
                Duration::minutes(15),
            ],
        }
    }
}

/// After a failed attempt: back in the queue at a time, or failed — for good if another attempt
/// would meet the same refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    Retry { not_before: Instant },
    Fail { permanent: bool },
}

impl Policy {
    #[must_use]
    pub fn retry_delay(&self, attempt: i32) -> Duration {
        let index = usize::try_from(attempt.max(1))
            .unwrap_or(1)
            .min(self.retry_delays.len());
        index
            .checked_sub(1)
            .and_then(|i| self.retry_delays.get(i))
            .copied()
            .unwrap_or(Duration::ZERO)
    }

    #[must_use]
    pub fn after_failure(&self, attempt: i32, kind: FailureKind, failed_at: Instant) -> Next {
        if kind == FailureKind::Permanent {
            Next::Fail { permanent: true }
        } else if attempt >= self.max_attempts {
            Next::Fail { permanent: false }
        } else {
            Next::Retry {
                not_before: failed_at + self.retry_delay(attempt),
            }
        }
    }
}

/// A failed attempt as it was applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Abandoned {
    pub next: Next,
    pub attempt: i32,
    pub max_attempts: i32,
}

impl Abandoned {
    #[must_use]
    pub const fn retried(&self) -> bool {
        matches!(self.next, Next::Retry { .. })
    }

    #[must_use]
    pub const fn permanent(&self) -> bool {
        matches!(self.next, Next::Fail { permanent: true })
    }

    #[must_use]
    pub const fn not_before(&self) -> Option<Instant> {
        match self.next {
            Next::Retry { not_before } => Some(not_before),
            Next::Fail { .. } => None,
        }
    }

    /// The scan's stored error — Java's `ScanDispatcher.sentence`: the instant to the second, as a
    /// person reads it.
    #[must_use]
    pub fn sentence(&self, place: &str, reason: &str) -> String {
        let attempt = format!(
            "Attempt {} of {} could not run {place}",
            self.attempt, self.max_attempts
        );
        let next = match self.next {
            Next::Retry { not_before } => {
                format!(
                    "; the scan is back in the queue, not before {}: ",
                    not_before.truncated_to_seconds().java_string()
                )
            }
            Next::Fail { permanent: true } => {
                ", and another attempt would meet the same refusal: ".to_owned()
            }
            Next::Fail { permanent: false } => ", and it was the last: ".to_owned(),
        };
        format!("{attempt}{next}{reason}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retries_wait_longer_then_stop() {
        let policy = Policy::default();
        let at = Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant");
        assert_eq!(
            policy.after_failure(1, FailureKind::Transient, at),
            Next::Retry {
                not_before: at + Duration::minutes(1)
            }
        );
        assert_eq!(
            policy.after_failure(2, FailureKind::Transient, at),
            Next::Retry {
                not_before: at + Duration::minutes(5)
            }
        );
        assert_eq!(
            policy.after_failure(3, FailureKind::Transient, at),
            Next::Fail { permanent: false }
        );
        assert_eq!(
            policy.after_failure(1, FailureKind::Permanent, at),
            Next::Fail { permanent: true }
        );
        let done = Abandoned {
            next: policy.after_failure(1, FailureKind::Transient, at + Duration::milliseconds(700)),
            attempt: 1,
            max_attempts: 3,
        };
        assert_eq!(
            done.sentence("on agent \"a\"", "no space left"),
            "Attempt 1 of 3 could not run on agent \"a\"; the scan is back in the queue, not before 2026-06-01T12:01:00Z: no space left"
        );
    }
}
