//! **How much of a scan's output this process may hold at once, all scans together.**
//!
//! Every large buffer the agent fills has a ceiling of its own — 256 MiB of a scanner's standard output,
//! a plugin's report, the 256 MiB result — and the agent runs up to sixteen scans at once: sixteen
//! ceilings are several gigabytes, more than the machine an operator sized for "a few scans". A reader
//! therefore **reserves its ceiling here before it reads**, keeps what it actually read once done, and
//! gives the rest back; a reader that finds the budget spent waits for another to finish rather than
//! push the process into the host's out-of-memory killer, which would take every running scan with it.
//!
//! **One reservation per reader, taken whole, never added to while held**: two readers each holding
//! half and waiting for more would wait for ever. A reservation larger than the whole budget is clamped
//! to it — it then waits for every other reader to finish, and runs alone.

use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Permits are kibibytes: a semaphore takes at most `u32` permits at once, and 4 TiB is far enough.
const UNIT: u64 = 1024;

/// The budget's default, `VECTISPIRE_AGENT_MEMORY_BUDGET_MIB`: four of the largest buffers at once.
pub const DEFAULT_MIB: u64 = 1024;

/// The smallest budget accepted: the largest single reservation — a result at the control plane's
/// ceiling, or a scanner's whole standard output. Under it, the largest reader would be clamped and
/// the bound would no longer be one.
pub const FLOOR_MIB: u64 = 256;

/// The most an operator may set: past it, the bound bounds nothing a host has.
pub const CEILING_MIB: u64 = 1024 * 1024;

/// The in-flight byte budget, shared by every slot — cloning shares it.
#[derive(Debug, Clone)]
pub struct MemoryBudget {
    permits: Arc<Semaphore>,
    total: u32,
}

impl Default for MemoryBudget {
    fn default() -> Self {
        Self::of_mib(DEFAULT_MIB)
    }
}

impl MemoryBudget {
    /// A budget of `mib` mebibytes, held between one kibibyte and [`CEILING_MIB`].
    #[must_use]
    pub fn of_mib(mib: u64) -> Self {
        Self::of_bytes(mib.clamp(1, CEILING_MIB).saturating_mul(1024 * 1024))
    }

    /// A budget of `bytes`, rounded up to a kibibyte — for a test's small numbers.
    #[must_use]
    pub fn of_bytes(bytes: u64) -> Self {
        let total = u32::try_from(units(bytes).max(1)).unwrap_or(u32::MAX);
        Self {
            permits: Arc::new(Semaphore::new(total as usize)),
            total,
        }
    }

    /// The whole budget, in bytes.
    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        u64::from(self.total) * UNIT
    }

    /// What no reader holds now, in bytes.
    #[must_use]
    pub fn available_bytes(&self) -> u64 {
        self.permits.available_permits() as u64 * UNIT
    }

    /// Waits until `bytes` — clamped to the whole budget — are free, and holds them.
    pub async fn reserve(&self, bytes: u64) -> Reservation {
        let wanted = u32::try_from(units(bytes))
            .unwrap_or(u32::MAX)
            .clamp(1, self.total);
        // The semaphore is never closed: `Err` cannot happen, and a reservation of nothing is then the
        // least wrong answer — the read goes on, as it did before there was a budget.
        Reservation(self.permits.clone().acquire_many_owned(wanted).await.ok())
    }
}

/// Bytes held from a [`MemoryBudget`], given back when dropped.
#[derive(Debug)]
pub struct Reservation(Option<OwnedSemaphorePermit>);

impl Reservation {
    /// Keeps `bytes` — what was actually read — and gives the rest back at once.
    pub fn keep(&mut self, bytes: u64) {
        let Some(permit) = self.0.as_mut() else {
            return;
        };
        let kept = usize::try_from(units(bytes)).unwrap_or(usize::MAX);
        let held = permit.num_permits();
        if kept < held {
            // Split off and dropped: those permits go back to the budget now.
            drop(permit.split(held - kept));
        }
    }

    /// What this reservation holds, in bytes.
    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.0
            .as_ref()
            .map_or(0, |permit| permit.num_permits() as u64 * UNIT)
    }
}

/// Bytes in kibibytes, rounded up.
const fn units(bytes: u64) -> u64 {
    bytes.div_ceil(UNIT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn a_reader_waits_while_the_budget_is_spent_and_runs_once_it_is_given_back() {
        let budget = MemoryBudget::of_bytes(8 * UNIT);
        let mut first = budget.reserve(6 * UNIT).await;
        assert_eq!(budget.available_bytes(), 2 * UNIT);
        // Four more do not fit beside the six held: the second reader waits.
        let second = budget.reserve(4 * UNIT);
        tokio::pin!(second);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut second)
                .await
                .is_err(),
            "the budget is spent: the second reader waits"
        );
        // The first kept one kibibyte of the six it reserved: the rest is back, and the second runs.
        first.keep(UNIT / 2);
        assert_eq!(first.bytes(), UNIT);
        let second = tokio::time::timeout(Duration::from_secs(1), second)
            .await
            .expect("the second reader runs once the first gave back what it did not read");
        assert_eq!(budget.available_bytes(), 3 * UNIT);
        drop((first, second));
        assert_eq!(budget.available_bytes(), 8 * UNIT, "everything comes back");
    }

    #[tokio::test]
    async fn a_reservation_over_the_whole_budget_is_clamped_and_runs_alone() {
        let budget = MemoryBudget::of_bytes(4 * UNIT);
        let alone = tokio::time::timeout(Duration::from_secs(1), budget.reserve(1 << 30))
            .await
            .expect("clamped to the budget, not waiting for ever");
        assert_eq!(alone.bytes(), 4 * UNIT);
        assert_eq!(budget.available_bytes(), 0);
    }

    #[test]
    fn an_operator_s_budget_is_held_to_its_bounds() {
        assert_eq!(MemoryBudget::of_mib(0).total_bytes(), 1024 * 1024);
        assert_eq!(
            MemoryBudget::of_mib(u64::MAX).total_bytes(),
            CEILING_MIB * 1024 * 1024
        );
        assert_eq!(
            MemoryBudget::default().total_bytes(),
            DEFAULT_MIB * 1024 * 1024
        );
    }
}
