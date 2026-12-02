//! The time, read in one place so that tests can hold it still.

use std::sync::{Arc, Mutex, PoisonError};
use vectispire_domain::instant::{Duration, Instant};

#[derive(Debug, Clone, Default)]
pub enum Clock {
    #[default]
    System,
    /// A clock a test sets and advances.
    Fixed(Arc<Mutex<Instant>>),
}

impl Clock {
    #[must_use]
    pub fn fixed(at: Instant) -> Self {
        Self::Fixed(Arc::new(Mutex::new(at)))
    }

    /// Now, truncated to the microsecond the columns keep, so that what is written and what is
    /// read back compare equal.
    #[must_use]
    pub fn now(&self) -> Instant {
        let now = match self {
            Self::System => Instant::now(),
            Self::Fixed(at) => *at.lock().unwrap_or_else(PoisonError::into_inner),
        };
        now.truncated_to_micros()
    }

    pub fn advance(&self, by: Duration) {
        if let Self::Fixed(at) = self {
            let mut at = at.lock().unwrap_or_else(PoisonError::into_inner);
            *at += by;
        }
    }
}
