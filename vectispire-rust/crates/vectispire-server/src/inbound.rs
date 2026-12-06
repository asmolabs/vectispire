//! The webhook's in-memory state: the deliveries each address spent, the refusals the audit log heard
//! of, and which trackers' deliveries are being ignored — so the log says when a suspension begins and
//! ends, never on every delivery. Per process, as the sign-in throttle is.

use std::collections::BTreeSet;
use std::sync::{Mutex, PoisonError};
use vectispire_domain::instant::Instant;
use vectispire_domain::tickets::{DeliveryBudget, RefusalTally};

#[derive(Debug, Default)]
pub struct Inbound {
    deliveries: Mutex<DeliveryBudget>,
    refusals: Mutex<RefusalTally>,
    ignoring: Mutex<BTreeSet<String>>,
}

impl Inbound {
    /// One delivery from `bucket`, or the whole seconds to wait.
    pub fn spend(&self, bucket: &str, now: Instant) -> Result<(), u64> {
        self.deliveries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .spend(bucket, now)
    }

    /// One refusal from `address`: what to append to its audit entry, or `None` for no entry.
    pub fn refused(&self, address: &str, now: Instant) -> Option<String> {
        self.refusals
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .refused(address, now)
    }

    /// Whether `integration` is ignored now: `true` the first time, so the suspension is logged once.
    pub fn begins_ignoring(&self, integration: &str) -> bool {
        self.ignoring
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(integration.to_owned())
    }

    /// Whether `integration` was being ignored until now: its end is logged once.
    pub fn stops_ignoring(&self, integration: &str) -> bool {
        self.ignoring
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(integration)
    }
}
