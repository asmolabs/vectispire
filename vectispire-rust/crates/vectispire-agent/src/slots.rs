//! How many scans this agent may still start — Java's `Slots`.
//!
//! **Not `tokio::sync::Semaphore`**, because the limit moves while scans run: lowering a semaphore
//! means taking permits back, which waits on running scans or drives a count negative that nothing
//! reads. Here the limit is a number and the scans in progress another; a lowered limit stops new
//! starts until enough running ones finish — what the control plane does too. **Closing wakes the
//! waiter**, so a stop requested while every slot is busy does not wait for a scan to end before it
//! stops polling.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use tokio::sync::Notify;
use vectispire_domain::agent::concurrency;

#[derive(Debug)]
struct State {
    limit: i32,
    busy: i32,
    closed: bool,
}

#[derive(Debug)]
pub(crate) struct Slots {
    state: Mutex<State>,
    changed: Notify,
}

/// A slot taken; given back when dropped — whatever way the scan holding it ended.
#[derive(Debug)]
pub(crate) struct Slot(Arc<Slots>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.state().busy -= 1;
        self.0.changed.notify_waiters();
    }
}

impl Slots {
    #[must_use]
    pub(crate) fn new(limit: i32) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State {
                limit: concurrency::effective(Some(limit)),
                busy: 0,
                closed: false,
            }),
            changed: Notify::new(),
        })
    }

    /// Nothing is ever left half-updated under this lock: every change is one assignment.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits for a free slot and takes it; `None` once closed — nothing was taken, and the caller stops.
    pub(crate) async fn acquire(self: &Arc<Self>) -> Option<Slot> {
        loop {
            // Registered before the state is read, so a release between the two is not missed.
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            {
                let mut state = self.state();
                if state.closed {
                    return None;
                }
                if state.busy < state.limit {
                    state.busy += 1;
                    return Some(Slot(self.clone()));
                }
            }
            changed.await;
        }
    }

    /// A limit the control plane announced; clamped as everywhere it is read.
    pub(crate) fn resize(&self, requested: i32) {
        self.state().limit = concurrency::effective(Some(requested));
        self.changed.notify_waiters();
    }

    pub(crate) fn close(&self) {
        self.state().closed = true;
        self.changed.notify_waiters();
    }

    #[must_use]
    pub(crate) fn limit(&self) -> i32 {
        self.state().limit
    }

    #[cfg(test)]
    fn busy(&self) -> i32 {
        self.state().busy
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    async fn pending<T>(future: impl std::future::Future<Output = T>) -> bool {
        tokio::time::timeout(Duration::from_millis(50), future)
            .await
            .is_err()
    }

    #[tokio::test]
    async fn a_full_agent_waits_and_a_released_or_raised_slot_wakes_it() {
        let slots = Slots::new(1);
        let first = slots.acquire().await.expect("free");
        assert!(pending(slots.acquire()).await, "the limit is one");
        drop(first);
        let second = slots.acquire().await.expect("released");
        slots.resize(2);
        let third = slots.acquire().await.expect("raised");
        assert_eq!(slots.busy(), 2);
        // Lowered under what runs: no new start until enough have finished.
        slots.resize(1);
        drop(second);
        assert!(pending(slots.acquire()).await);
        drop(third);
        assert!(slots.acquire().await.is_some());
    }

    #[tokio::test]
    async fn closing_wakes_the_waiter_with_nothing_taken() {
        let slots = Slots::new(1);
        let _held = slots.acquire().await.expect("free");
        let waiter = tokio::spawn({
            let slots = slots.clone();
            async move { slots.acquire().await.is_none() }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        slots.close();
        assert!(waiter.await.expect("joined"), "closed, not acquired");
        assert_eq!(slots.busy(), 1);
    }

    #[test]
    fn a_limit_is_clamped() {
        assert_eq!(Slots::new(0).limit(), 1);
        assert_eq!(Slots::new(99).limit(), 16);
    }
}
