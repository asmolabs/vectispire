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
        // Tickets opened for what would fail a build and closed once resolved, and the tracker token's
        // expiry read: hourly. The issue's claim keeps two instances off one ticket.
        Job {
            name: "ticket-sweep",
            handle: crate::tracker::spawn(state.clone()),
        },
        // The forges' discoveries, on every instance whatever runs the scans: the conditional take gives each run
        // to one of them, and a run whose instance died is resumed by the next turn of either.
        Job {
            name: "forge-discovery",
            handle: crate::forges::worker::spawn(state.clone()),
        },
        // This month's compliance capture, rewritten at every pass, and the captures past the evidence
        // window purged: hourly. The unique key on period and framework keeps two instances to one row.
        Job {
            name: "compliance-history",
            handle: crate::compliance_history::spawn(state.clone()),
        },
        // The OWASP grid's weekly record, rewritten when six hours old (the unique key arbitrates two
        // instances), purged past the evidence window, and the model reviews a stopped process left running
        // settled as failed: hourly.
        Job {
            name: "owasp-weekly",
            handle: crate::owasp::spawn(state.clone()),
        },
        // CISA's KEV catalogue every six hours and FIRST's EPSS file daily, asked hourly: the sync row's
        // conditional claim gives each due synchronisation to one instance.
        Job {
            name: "threat-feeds",
            handle: crate::threat_feeds::spawn(state.clone()),
        },
        // The weekly posture report, offered hourly: the audit log's entry since Monday says whether it went.
        Job {
            name: "posture-digest",
            handle: crate::posture_digest::spawn(state.clone()),
        },
        // The weekly checklist reminders, offered hourly: one audit entry per recipient and week.
        Job {
            name: "checklist-reminders",
            handle: crate::reminders::spawn(state.clone()),
        },
    ]
}
