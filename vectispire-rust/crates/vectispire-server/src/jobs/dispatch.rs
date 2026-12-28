//! The claim an agent's poll makes — Java's `ScanDispatcher.claimForAgent` and `ScanQueue.claimWithin`:
//! what the agent may take, taken within its limit, and the task it is handed.
//!
//! A repository's task carries what Java's carries: the URL checked again against its rules and
//! the host allow-list with Vectispire's reserved endpoints, the active rule set, the plugins of its
//! project, and its clone credential **sealed for the agent's verified key, or not sent at all**
//! (decision 0031). An agent that cannot be handed a credential is not handed the scans that carry
//! one; when that leaves it nothing, its poll answers 412 so its operator reads the missing step.

use crate::agent_auth::AgentCaller;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use axum::http::StatusCode;
use std::collections::BTreeSet;
use vectispire_crypto::sealing;
use vectispire_crypto::{self as cipher};
use vectispire_domain::agent::CredentialsMode;
use vectispire_domain::agent::{ExecutorTarget, Executors, concurrency};
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::failure::{self, FailureKind};
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::queue::Abandoned;
use vectispire_domain::repository_url;
use vectispire_domain::rules;
use vectispire_domain::scan::ScanStatus;
use vectispire_domain::target::redact_url;
use vectispire_domain::task::{AgentTask, ScanTask};
use vectispire_domain::task::{HttpsCredential, RepositoryTarget, Step, Target};
use vectispire_storage::agents::Agent;
use vectispire_storage::audit::Record;
use vectispire_storage::queue::{self, Candidate, Taken};
use vectispire_storage::tasks;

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
    pub(crate) fn delivered(mut self) {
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
        // A drop cannot await: the requeue runs on its own task, tracked on `state.work.tasks` so `pipeline::drain`
        // waits for dropped long-poll claims to go back into the queue during shutdown.
        self.state.work.tasks.spawn(async move {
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

/// The scan this agent takes now, with its task, or nothing — or 412 when the only scans left for it
/// carry a credential it cannot be handed.
pub async fn claim(state: &AppState, caller: &AgentCaller) -> ApiResult<Option<Claimed>> {
    let agent = &caller.agent;
    let limit = concurrency::effective(agent.max_concurrent);
    // Only what its executors can run now. None claims nothing, and no 412: the agent's executor is
    // down, not its key, and the agents screen says which.
    let runnable = Executors::claimable(agent.executors.as_ref());
    if runnable.is_empty() {
        return Ok(None);
    }
    let mode = CredentialsMode::read(&agent.credentials_mode);
    let seals = !mode.delivers_credentials() || sealing_key(agent).is_some();
    let worker = caller.worker();
    let mut kept = false;
    for _ in 0..state.work.queue.claim_attempts {
        // Unlocked first: a waiting poll asks every second, and taking the agent's row each time
        // would be a write per second per idle agent for an answer this read already gives.
        let now = state.clock.now();
        if queue::count_held(&state.db, &worker, now).await? >= i64::from(limit) {
            return Ok(None);
        }
        let selection = first_eligible(state, agent, &runnable, !seals, now).await?;
        kept |= selection.kept;
        let Some(candidate) = selection.found else {
            break;
        };
        match queue::take_within_limit(
            &state.db,
            agent.id,
            limit,
            &[candidate],
            now,
            now + state.work.queue.lease,
        )
        .await?
        {
            Taken::Scan { id, attempt } => {
                let receipt = Receipt {
                    state: state.clone(),
                    scan: Some(id),
                    worker: worker.clone(),
                };
                return Ok(build(state, agent, mode, &worker, id, attempt)
                    .await?
                    .map(|task| Claimed { task, receipt }));
            }
            Taken::Full => break,
            Taken::Lost => {}
        }
    }
    // Not when the agent is full: it would have been handed nothing anyway, and the answer would name
    // a missing key as the reason for a limit.
    if kept && queue::count_held(&state.db, &worker, state.clock.now()).await? < i64::from(limit) {
        return Err(withheld(agent));
    }
    Ok(None)
}

/// The key credentials are sealed for: one the agent's pinned key vouched for, and nothing else ever
/// reaches that column.
fn sealing_key(agent: &Agent) -> Option<&str> {
    agent
        .sealing_public_key
        .as_deref()
        .filter(|key| sealing::is_usable_public_key(key))
}

/// The 412 a delegated agent's poll answers when only scans carrying a credential were left for it:
/// a silent 204 would say "no work" to an agent kept from a queue of it.
fn withheld(agent: &Agent) -> ApiError {
    let detail = if agent.signing_public_key.is_none() {
        "This agent receives delegated credentials, which are only ever sealed for a sealing key signed with the \
         agent's pinned signing key — and no signing key is pinned for it. Pin one from the agents administration \
         screen and configure its private half as vectispire.agent.signing-key."
    } else {
        "This agent receives delegated credentials, which are only ever sealed for a sealing key signed with the \
         agent's pinned signing key — and it has announced none that verified. An agent announces one at start; one \
         older than this version cannot, and must be updated."
    };
    ApiError::new(
        StatusCode::PRECONDITION_FAILED,
        ProblemCode::CredentialWithheld,
        detail,
    )
}

/// The kind of target a waiting scan names: what an executor has to be able to run.
pub(crate) fn target_of(candidate: &Candidate) -> ExecutorTarget {
    if candidate.repository.is_some() {
        ExecutorTarget::Repository
    } else {
        ExecutorTarget::Container
    }
}

/// What one walk of the queue found, and whether it skipped a scan only for its credential.
struct Selection {
    found: Option<i64>,
    kept: bool,
}

/// The first pending scan, in claim order, that the agent's labels and executors allow — and, for an
/// agent that cannot be handed a credential, whose repository carries none. Walked a page at a time,
/// so no statement carries more than a page whatever the queue's length: the exclusion used to be a
/// `not in` list, one parameter per repository carrying a key, and past the engines' limits a claim
/// that failed on every poll.
async fn first_eligible(
    state: &AppState,
    agent: &Agent,
    runnable: &BTreeSet<ExecutorTarget>,
    exclude_credentials: bool,
    now: vectispire_kernel::instant::Instant,
) -> ApiResult<Selection> {
    let mut after = None;
    let mut kept = false;
    for _ in 0..PAGES {
        let page = queue::candidates(&state.db, &agent.labels, now, after).await?;
        let runs: Vec<&Candidate> = page
            .iter()
            .filter(|c| runnable.contains(&target_of(c)))
            .collect();
        let excluded = if exclude_credentials {
            let repositories = runs.iter().filter_map(|c| c.repository).collect();
            tasks::carrying_credentials(&state.db, &repositories).await?
        } else {
            BTreeSet::new()
        };
        for candidate in runs {
            // An image scan, or a repository with no key and no token, stays the agent's to take.
            match candidate.repository {
                Some(repository) if excluded.contains(&repository) => kept = true,
                _ => {
                    return Ok(Selection {
                        found: Some(candidate.id),
                        kept,
                    });
                }
            }
        }
        if page.len() < usize::try_from(queue::PAGE).unwrap_or(usize::MAX) {
            break;
        }
        after = page.last().copied();
    }
    Ok(Selection { found: None, kept })
}

/// Why a task was not handed to an agent.
enum Refusal {
    /// For a reason no later attempt changes: the target gone, its URL refused, its credential
    /// deleted or unreadable here. The scan fails for good, with the reason.
    Permanent(String),
    /// The repository gained a credential after the selection left it to this agent, which cannot
    /// be handed one: back in the queue with its attempt refunded — nothing was tried — and 412.
    Withheld,
}

/// The task of a scan just taken for an agent, or nothing when it was refused or withheld.
async fn build(
    state: &AppState,
    agent: &Agent,
    mode: CredentialsMode,
    worker: &str,
    scan: i64,
    attempt: i32,
) -> ApiResult<Option<AgentTask>> {
    let outcome = match task(state, scan, mode.delivers_credentials()).await? {
        Ok(task) => seal(state, agent, scan, task).await,
        Err(reason) => Err(Refusal::Permanent(reason)),
    };
    match outcome {
        Ok(task) => Ok(Some(AgentTask {
            scan_id: scan,
            attempt,
            task,
        })),
        Err(Refusal::Permanent(reason)) => {
            let place = format!("for agent \"{}\"", agent.name);
            end_attempt(
                state,
                &Attempt {
                    scan,
                    worker,
                    attempt,
                },
                FailureKind::Permanent,
                &place,
                &reason,
                &[],
            )
            .await?;
            Ok(None)
        }
        Err(Refusal::Withheld) => {
            queue::requeue_refunded(&state.db, scan, worker).await?;
            Err(withheld(agent))
        }
    }
}

/// The task of a claimed scan, its credentials **in the clear** when `delivers` — Java's
/// `ScanDispatcher.buildTask`, the one place every executor's task is built: the built-in worker's,
/// which runs it in this process, and every agent's, whose credential [`seal`] then seals. `Err` is a
/// refusal no later attempt changes, in the words the scan's row keeps.
///
/// # Errors
/// The database, or the key store: a failure another attempt may pass.
pub(crate) async fn task(
    state: &AppState,
    scan: i64,
    delivers: bool,
) -> ApiResult<Result<ScanTask, String>> {
    match queue::scan_target(&state.db, scan).await? {
        Some(queue::ScanTarget {
            repo_id: Some(repository),
            branch,
            ..
        }) => repository_task(state, delivers, scan, repository, branch.as_deref()).await,
        Some(queue::ScanTarget {
            container_id: Some(container),
            ..
        }) => Ok(match queue::image(&state.db, container).await? {
            // No key is ever sent with an image: it is pulled from a registry, with the scanning machine's
            // own registry credentials.
            Some(reference) => Ok(ScanTask::image(
                reference,
                state.work.scanning.image_platform.clone(),
            )),
            None => Err(format!("Container {container} no longer exists.")),
        }),
        _ => Ok(Err(format!(
            "Scan {scan} names neither a repository nor a container."
        ))),
    }
}

/// A repository's task: every refusal before the credential is read, the credential decrypted only
/// when it will be delivered.
async fn repository_task(
    state: &AppState,
    delivers: bool,
    scan: i64,
    id: i64,
    scan_branch: Option<&str>,
) -> ApiResult<Result<ScanTask, String>> {
    let Some(repository) = tasks::repository(&state.db, id).await? else {
        return Ok(Err(format!("Repository {id} no longer exists.")));
    };
    let url = &repository.url;
    // The URL's own rules first: a row registered before a rule existed is refused before its task
    // and its credential leave for an executor, not only by the clone at the other end.
    if let Err(reason) = repository_url::validate(url) {
        return Ok(Err(format!("Repository URL refused: {reason}")));
    }
    // Checked again here, not only when the URL was entered: a list tightened later, or an endpoint
    // reserved since, stops the repositories already filed. Vectispire's own endpoints — the daemon,
    // the database, the cluster's API — are refused whatever the list says.
    if let Some(reason) = state.egress.git_hosts.refusal(url).await? {
        return Ok(Err(reason));
    }

    // One does not decrypt a secret one will not send: a `local` agent's task never reads it.
    let mut https = None;
    if let (Some(token_id), true) = (&repository.https_token_id, delivers) {
        let Some(token) = tasks::git_token(&state.db, token_id).await? else {
            return Ok(Err(format!(
                "The HTTPS token of repository {} has been deleted.",
                redact_url(url)
            )));
        };
        let secret = state
            .keys
            .open(
                &token.token,
                &cipher::Context::git_token(&token.id, &token.host),
            )
            .await;
        let Some(secret) = secret.into_plain() else {
            return Ok(Err(format!(
                "The HTTPS token \"{}\" cannot be decrypted by any configured encryption key.",
                token.name
            )));
        };
        https = Some(HttpsCredential {
            host: token.host,
            username: token.username,
            token: secret,
        });
    }
    let mut private_key = None;
    if let (Some(key_id), true) = (&repository.ssh_key_id, delivers) {
        let Some(key) = tasks::ssh_key(&state.db, key_id).await? else {
            return Ok(Err(format!(
                "The SSH key of repository {} has been deleted.",
                redact_url(url)
            )));
        };
        let secret = state
            .keys
            .open(&key.private_key, &cipher::Context::ssh_private_key(&key.id))
            .await;
        let Some(secret) = secret.into_plain() else {
            // Said explicitly: without it the failure would read as the git server's refusal.
            return Ok(Err(format!(
                "The SSH key \"{}\" cannot be decrypted by any configured encryption key.",
                key.name
            )));
        };
        private_key = Some(secret);
    }

    let branch = scan_branch
        .filter(|b| !b.trim().is_empty())
        .unwrap_or(&repository.branch)
        .to_owned();
    // Semgrep on every scan, whatever `t_setting` holds: Java's `sast_enabled` was off by default, so a
    // repository's own code went unread and a checklist line on code analysis passed on no evidence. The
    // step was always in the contract, so the previous agent runs it as it did when the switch was on.
    let steps = BTreeSet::from([Step::Dependencies, Step::Secrets, Step::Iac, Step::Sast]);
    // Set here, never looked up by the executor: two executors scanning one target run the same rules.
    let active = tasks::active_rules(&state.db).await?;
    // The languages those rules read, kept on the scan from the very set its task carries.
    let languages = rules::write(&rules::languages_read(
        active.as_ref().map_or(&[], |a| a.files.as_slice()),
    ));
    tasks::record_sast_languages(&state.db, scan, &languages).await?;
    let plugins = match repository.project_id {
        Some(project) => tasks::plugins_for_project(&state.db, project).await?,
        None => Vec::new(),
    };
    // Decision 0051 §4: only a project that asked for them has its scans read excerpts for a model.
    let asvs_excerpts = match repository.project_id {
        Some(project) => {
            vectispire_storage::checklist_suggestions::excerpts_requested(&state.db, project)
                .await?
        }
        None => false,
    };
    Ok(Ok(ScanTask {
        target: Target::Repository(RepositoryTarget {
            url: repository.url.clone(),
            branch,
            sub_path: repository.sub_path.unwrap_or_default(),
            private_key,
            https,
        }),
        rules_hash: active.map(|a| a.content_hash),
        steps,
        plugins,
        asvs_excerpts,
    }))
}

/// A task's credentials **sealed for the agent's verified key, or not sent at all** (decision 0031): no
/// clear fallback, over TLS or otherwise. The rest of the task is kept whole. Each credential is sealed on
/// its own, the token under its host and user name: a proxy that rewrites the host beside the envelope no
/// longer opens it.
async fn seal(
    state: &AppState,
    agent: &Agent,
    scan: i64,
    mut task: ScanTask,
) -> Result<ScanTask, Refusal> {
    let Target::Repository(repository) = &mut task.target else {
        return Ok(task);
    };
    if repository.private_key.is_none() && repository.https.is_none() {
        return Ok(task);
    }
    let Some(recipient) = sealing_key(agent) else {
        return Err(Refusal::Withheld);
    };
    if let Some(key) = &repository.private_key {
        let envelope = sealing::seal(recipient, key.expose(), &sealing::Context::deployment_key())
            .map_err(|error| Refusal::Permanent(error.to_string()))?;
        repository.private_key = Some(envelope.into());
    }
    if let Some(credential) = &mut repository.https {
        credential.token = sealing::seal(
            recipient,
            credential.token.expose(),
            &sealing::Context::https_token(&credential.host, credential.username.as_deref()),
        )
        .map_err(|error| Refusal::Permanent(error.to_string()))?
        .into();
    }
    // Who has held this repository's key is the question an auditor asks afterwards.
    let record = Record::new(
        AuditOperation::AgentCredentialSent,
        scan.to_string(),
        format!(
            "Deployment key delegated to agent \"{}\" for scan {scan}, sealed for the agent's verified sealing key.",
            agent.name
        ),
    )
    .by(agent.name.clone());
    state.audit(record).await;
    Ok(task)
}

/// An attempt a worker holds: the scan, its claimant, and which attempt the claim counted.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Attempt<'a> {
    pub scan: i64,
    pub worker: &'a str,
    pub attempt: i32,
}

/// Ends an attempt that could not run — by the same rule as an agent's own report, whichever executor
/// it was: the kind decides between waiting and failing, the reason is scrubbed of `secrets` and of what
/// has a secret's shape before it reaches the scan's row, which every account that sees the target reads.
/// `place` says where it failed (`on agent "edge"`, `on the built-in worker`). `None` when the attempt was
/// no longer the worker's: a report about an attempt since superseded changes nothing.
pub(crate) async fn end_attempt(
    state: &AppState,
    held: &Attempt<'_>,
    kind: FailureKind,
    place: &str,
    raw: &str,
    secrets: &[&str],
) -> ApiResult<Option<Abandoned>> {
    let Attempt {
        scan,
        worker,
        attempt,
    } = *held;
    if queue::held_attempt(&state.db, scan, worker).await? != Some(attempt) {
        return Ok(None);
    }
    let now = state.clock.now();
    let done = Abandoned {
        next: state.work.queue.after_failure(attempt, kind, now),
        attempt,
        max_attempts: state.work.queue.max_attempts,
    };
    let reason = failure::scrub(raw, secrets);
    let error = done.sentence(
        place,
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
    // The statement repeats the condition read above: between the two the lease may have lapsed and
    // the scan been taken again — by this very worker, at the next attempt.
    if !queue::release_attempt(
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
        return Ok(None);
    }
    if done.permanent() {
        tracing::warn!(
            scan,
            "scan failed for good {place}: the failure is not one another attempt would pass"
        );
    } else if !done.retried() {
        tracing::warn!(scan, attempts = attempt, "scan failed for good {place}");
    } else {
        tracing::info!(scan, attempt, max_attempts = done.max_attempts, not_before = ?done.not_before(), "scan could not run {place}; back in the queue");
    }
    Ok(Some(done))
}

/// What one sweep of the lapsed leases did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reclaimed {
    pub requeued: Vec<i64>,
    pub failed: Vec<i64>,
}

/// Hands back the scans whose worker stopped renewing — Java's `ScanQueue.reclaimLapsedLeases`. A lapse
/// is a transient failure nobody reported and waits as a reported one does: a worker that dies on a
/// target every time would otherwise hand it to the next claimant at once, and the fleet would spend
/// its attempts in as many ticks. Out of attempts, the scan fails with the reason.
pub async fn reclaim_lapsed(state: &AppState) -> ApiResult<Reclaimed> {
    let as_of = state.clock.now();
    let mut reclaimed = Reclaimed::default();
    for (scan, attempts) in queue::lapsed(&state.db, as_of).await? {
        let (to, error, not_before) =
            match state
                .work
                .queue
                .after_failure(attempts, FailureKind::Transient, as_of)
            {
                vectispire_domain::queue::Next::Retry { not_before } => {
                    (ScanStatus::Pending, None, Some(not_before))
                }
                vectispire_domain::queue::Next::Fail { .. } => (
                    ScanStatus::Failed,
                    Some(vectispire_domain::queue::LEASE_EXHAUSTED),
                    None,
                ),
            };
        // Counted only when the row really changed: renewed or finished since it was read, it was not.
        if queue::release_lapsed(&state.db, scan, as_of, to, error, not_before).await? {
            match to {
                ScanStatus::Failed => reclaimed.failed.push(scan),
                _ => reclaimed.requeued.push(scan),
            }
        }
    }
    if !reclaimed.requeued.is_empty() {
        tracing::warn!(
            count = reclaimed.requeued.len(),
            "abandoned scan(s) put back in the queue"
        );
    }
    if !reclaimed.failed.is_empty() {
        tracing::error!(
            count = reclaimed.failed.len(),
            "scan(s) failed for good after too many takeovers"
        );
    }
    Ok(reclaimed)
}

/// The sweep's tick — Java's worker round, every fifteen seconds, on every instance: the release is
/// conditional, so two instances reclaim a scan once.
pub(crate) const RECLAIM_INTERVAL: std::time::Duration = std::time::Duration::from_secs(15);

pub(crate) fn spawn_reclaim(
    state: AppState,
    pulse: crate::maintenance::Pulse,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(RECLAIM_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            pulse.beat(tick.period());
            if let Err(error) = reclaim_lapsed(&state).await {
                tracing::error!(?error, "the lapsed leases could not be reclaimed");
            }
        }
    })
}
