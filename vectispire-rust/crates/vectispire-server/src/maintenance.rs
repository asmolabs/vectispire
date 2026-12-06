//! Every background task of the control plane, started in one place — Java's maintenance tick, and its
//! `MaintenanceJobsTest`.
//!
//! `IssueTriageService.expireStale` was called by nothing for as long as it existed: its javadoc named
//! a caller that did not exist, and every test of the service passed. A task is only wired when the
//! composition starts it, so `main` starts [`spawn`] and a test runs it against a database.

use crate::state::AppState;
use tokio::task::JoinHandle;

/// One running task, named for the log and for the test that asserts the composition.
#[derive(Debug)]
pub struct Job {
    pub name: &'static str,
    pub handle: JoinHandle<()>,
}

/// Starts every task, on every instance — each one's write is conditional, so two instances do it once.
pub fn spawn(state: &AppState) -> Vec<Job> {
    vec![
        // The outbox's relay: the claim keeps two instances off one message.
        Job {
            name: "outbox-relay",
            handle: crate::relay::spawn(state.clone()),
        },
        // A scan whose agent died goes back to the queue, or fails once its attempts are spent.
        Job {
            name: "lease-reclaim",
            handle: crate::dispatch::spawn_reclaim(state.clone()),
        },
        Job {
            name: "triage-expiry",
            handle: crate::triage::spawn(state.clone()),
        },
        // The periodic rescan: the lease elects one instance, and each target is taken up under its row
        // lock, so two instances queue it once.
        Job {
            name: "scan-scheduler",
            handle: crate::scheduler::spawn(state.clone()),
        },
    ]
}
