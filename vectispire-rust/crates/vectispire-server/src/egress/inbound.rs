//! The webhook's in-memory state: the deliveries each address spent, the refusals the audit log heard
//! of, and which trackers' deliveries are being ignored — so the log says when a suspension begins and
//! ends, never on every delivery. Per process; the deliveries are then counted across instances too
//! ([`Inbound::count_shared`]). Both layers count against one [`Ceiling`], the deployment's
//! (`VECTISPIRE_WEBHOOK_REQUESTS_PER_WINDOW`, [`crate::controls`]).

use std::collections::BTreeSet;
use std::sync::{Mutex, PoisonError};
use vectispire_domain::rate_window::{Ceiling, Limit};
use vectispire_domain::tickets::{DeliveryBudget, RefusalTally};
use vectispire_kernel::instant::Instant;
use vectispire_storage::{Database, rate_windows};

#[derive(Debug)]
pub struct Inbound {
    ceiling: Ceiling,
    deliveries: Mutex<DeliveryBudget>,
    refusals: Mutex<RefusalTally>,
    ignoring: Mutex<BTreeSet<String>>,
}

impl Default for Inbound {
    /// The shipped ceiling, [`Ceiling::WEBHOOK`].
    fn default() -> Self {
        Self::new(Ceiling::WEBHOOK)
    }
}

impl Inbound {
    /// One ceiling for both layers: this instance's budget and the shared count can never disagree.
    #[must_use]
    pub fn new(ceiling: Ceiling) -> Self {
        Self {
            ceiling,
            deliveries: Mutex::new(DeliveryBudget::new(ceiling.hits(), ceiling.length())),
            refusals: Mutex::default(),
            ignoring: Mutex::default(),
        }
    }

    /// The ceiling both layers count against.
    #[must_use]
    pub const fn ceiling(&self) -> Ceiling {
        self.ceiling
    }

    /// One delivery from `bucket`, counted by every instance together against the ceiling in
    /// `t_rate_window`, or the whole seconds until its window closes.
    ///
    /// **A database failure admits**, as Java's `RateWindows` does: the delivery behind the limit reads the
    /// database too and fails on its own, a 429 would only add to the outage, and the in-memory budget in
    /// front of this still bounds one instance. The failure is logged.
    pub async fn count_shared(&self, db: &Database, bucket: &str, now: Instant) -> Result<(), u64> {
        let window = self.ceiling.window(Limit::TicketWebhook, bucket, now);
        match rate_windows::hit(db, &window).await {
            Ok(position) => self.ceiling.admits(&window, position, now),
            Err(error) => {
                tracing::warn!(%error, "the shared webhook ceiling could not be counted; the delivery is admitted");
                Ok(())
            }
        }
    }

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
