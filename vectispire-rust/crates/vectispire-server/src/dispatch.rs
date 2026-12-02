//! The claim an agent's poll makes — Java's `ScanDispatcher.claimForAgent` and `ScanQueue.claimWithin`:
//! what the agent may take, taken within its limit, and the task it is handed.
//!
//! **Only image scans are handed out yet.** A repository's task needs what this build does not have:
//! the URL rules checked again before the clone, the host allow-list and Vectispire's reserved
//! endpoints (the outbound guard), the active rule set, the plugins and the sealing of a deployment key.
//! Building it without them would send a clone where Java refuses one, so repository scans are left
//! in the queue — untouched, their attempts unspent — for an executor that can be given them.

use crate::agent_auth::AgentCaller;
use crate::error::ApiResult;
use crate::state::AppState;
use vectispire_domain::agent::{ExecutorTarget, Executors, concurrency};
use vectispire_domain::failure::{self, FailureKind};
use vectispire_domain::queue::Abandoned;
use vectispire_domain::scan::ScanStatus;
use vectispire_domain::task::{AgentTask, ScanTask};
use vectispire_storage::agents::Agent;
use vectispire_storage::queue::{self, Candidate, Taken};

/// How many pages of the queue one attempt walks before giving up: a cost bound, not a correctness
/// one — a scan the agent may take behind four thousand it may not waits for the queue to drain.
const PAGES: usize = 16;

/// A scan taken for an agent and not yet handed over. **Dropped undelivered** — the agent hung up
/// while the task was being built or written — the scan goes straight back to the queue rather than
/// sit claimed by an agent that never received it until its lease lapses. The attempt stays counted,
/// as Java's `returnUndelivered` keeps it: a refund would let a scan that keeps going undelivered
/// circulate for ever.
#[derive(Debug)]
pub struct Claimed {
    pub task: AgentTask,
    receipt: Receipt,
}

impl Claimed {
    /// The answer is on its way: nothing to put back.
    pub fn delivered(mut self) {
        self.receipt.scan = None;
    }
}

#[derive(Debug)]
struct Receipt {
    state: AppState,
    scan: Option<i64>,
    worker: String,
}

impl Drop for Receipt {
    fn drop(&mut self) {
        let Some(scan) = self.scan.take() else { return };
        let (state, worker) = (self.state.clone(), std::mem::take(&mut self.worker));
        // A drop cannot await: the requeue runs on its own task, which outlives the request.
        tokio::spawn(async move {
            match queue::requeue(&state.db, scan, &worker).await {
                Ok(true) => tracing::info!(
                    scan,
                    "claimed for an agent that never received it — back in the queue"
                ),
                Ok(false) => {}
                Err(error) => {
                    tracing::error!(scan, %error, "an undelivered scan could not be put back; its lease will lapse")
                }
            }
        });
    }
}

/// The scan this agent takes now, with its task, or nothing.
pub async fn claim(state: &AppState, caller: &AgentCaller) -> ApiResult<Option<Claimed>> {
    let agent = &caller.agent;
    let limit = concurrency::effective(agent.max_concurrent);
    let mut runnable = Executors::claimable(agent.executors.as_ref());
    // See the module's note: until a repository's task can be built as Java builds it.
    runnable.remove(&ExecutorTarget::Repository);
    if runnable.is_empty() {
        return Ok(None);
    }
    let worker = caller.worker();
    for _ in 0..state.queue.claim_attempts {
        // Unlocked first: a waiting poll asks every second, and taking the agent's row each time
        // would be a write per second per idle agent for an answer this read already gives.
        let now = state.clock.now();
        if queue::count_held(&state.db, &worker, now).await? >= i64::from(limit) {
            return Ok(None);
        }
        let Some(candidate) =
            first_eligible(state, agent, |c| runnable.contains(&target_of(c)), now).await?
        else {
            return Ok(None);
        };
        match queue::take_within_limit(
            &state.db,
            agent.id,
            limit,
            &[candidate],
            now,
            now + state.queue.lease,
        )
        .await?
        {
            Taken::Scan { id, attempt } => {
                let receipt = Receipt {
                    state: state.clone(),
                    scan: Some(id),
                    worker: worker.clone(),
                };
                return Ok(build(state, agent, &worker, id, attempt)
                    .await?
                    .map(|task| Claimed { task, receipt }));
            }
            Taken::Full => return Ok(None),
            Taken::Lost => {}
        }
    }
    Ok(None)
}

fn target_of(candidate: &Candidate) -> ExecutorTarget {
    if candidate.repository.is_some() {
        ExecutorTarget::Repository
    } else {
        ExecutorTarget::Container
    }
}

/// The first pending scan, in claim order, that the agent's labels and executors allow — walked a
/// page at a time, so no statement carries more than a page whatever the queue's length.
async fn first_eligible(
    state: &AppState,
    agent: &Agent,
    runs: impl Fn(&Candidate) -> bool,
    now: vectispire_domain::instant::Instant,
) -> ApiResult<Option<i64>> {
    let mut after = None;
    for _ in 0..PAGES {
        let page = queue::candidates(&state.db, &agent.labels, now, after).await?;
        if let Some(found) = page.iter().find(|c| runs(c)) {
            return Ok(Some(found.id));
        }
        if page.len() < usize::try_from(queue::PAGE).unwrap_or(usize::MAX) {
            break;
        }
        after = page.last().copied();
    }
    Ok(None)
}

/// The task of a scan just taken. A target that no longer exists fails the scan for good, with the
/// reason: no later attempt would find it.
async fn build(
    state: &AppState,
    agent: &Agent,
    worker: &str,
    scan: i64,
    attempt: i32,
) -> ApiResult<Option<AgentTask>> {
    let target = queue::scan_target(&state.db, scan).await?;
    let refused = match target {
        Some(queue::ScanTarget {
            container_id: Some(container),
            repo_id: None,
            ..
        }) => match queue::image(&state.db, container).await? {
            Some(reference) => {
                let task = ScanTask::image(reference, state.scanning.image_platform.clone());
                return Ok(Some(AgentTask {
                    scan_id: scan,
                    attempt,
                    task,
                }));
            }
            None => format!("Container {container} no longer exists."),
        },
        Some(queue::ScanTarget {
            repo_id: Some(_), ..
        }) => {
            // Not selected (see the module's note); reached only if a row changed between the
            // selection and the take. Back in the queue, its attempt kept as Java keeps it.
            queue::requeue(&state.db, scan, worker).await?;
            return Ok(None);
        }
        _ => format!("Scan {scan} names neither a repository nor a container."),
    };
    abandon(state, agent, worker, scan, attempt, &refused).await?;
    Ok(None)
}

/// Ends an attempt that could not even be handed out — permanent, by the same rule as an agent's
/// own report, the reason scrubbed before it reaches the scan's row.
async fn abandon(
    state: &AppState,
    agent: &Agent,
    worker: &str,
    scan: i64,
    attempt: i32,
    raw: &str,
) -> ApiResult<()> {
    if queue::held_attempt(&state.db, scan, worker).await? != Some(attempt) {
        return Ok(());
    }
    let now = state.clock.now();
    let done = Abandoned {
        next: state
            .queue
            .after_failure(attempt, FailureKind::Permanent, now),
        attempt,
        max_attempts: state.queue.max_attempts,
    };
    let reason = failure::scrub(raw, &[]);
    let place = format!("for agent \"{}\"", agent.name);
    let error = done.sentence(
        &place,
        if reason.is_empty() {
            "no reason was given."
        } else {
            &reason
        },
    );
    let to = if done.retried() {
        ScanStatus::Pending
    } else {
        ScanStatus::Failed
    };
    if queue::release_attempt(
        &state.db,
        scan,
        worker,
        attempt,
        to,
        &error,
        done.not_before(),
    )
    .await?
    {
        tracing::warn!(scan, agent = %agent.name, "{error}");
    }
    Ok(())
}
