//! The hourly housekeeping — Java's maintenance tasks that keep the database what it says it is: the
//! scans' payloads lightened past their retention (`ScanRetentionTask`), the repository rows keyed
//! (`RepositoryIdentityTask`), the authentication tables purged (`SessionCleanupTask`), the gate's verdicts
//! and the build SBOMs past the evidence window (`VerdictRetentionTask`, `BuildSbomRetentionTask`), the decided
//! account requests past it too (Rust's own: Java kept their names and addresses for ever), the rows
//! of deleted targets swept (`OrphanedTargetRowsTask`) — and the remediation deadlines passed, told to the
//! SOC (`SlaBreachTask`, run by the triage expiry's turn right after it).
//!
//! **One turn, in Java's order** (`MaintenanceTask.Sequence`): the orphans go last, after everything that
//! could still name them. **A step that fails ends its own run, not the turn**: a payload purge failing on
//! one database error must not leave the sessions unpurged for as long as the error lasts. Each step logs
//! its failure and the next hour tries again.
//!
//! **No election**: every step is idempotent or conditional — dropping a payload twice costs nothing, a key
//! or a mark is written only over the row as it was read — so every instance runs the turn.

use crate::state::AppState;
use std::time::Duration;
use vectispire_domain::retention::{RetentionPolicy, evidence_cutoff};
use vectispire_domain::settings::{Setting, Snapshot};
use vectispire_domain::sla::java_parse_int;
use vectispire_storage::orphans::{self, Swept};
use vectispire_storage::repository_identities::{self, Keyed};
use vectispire_storage::retention::{self, AuthTable};
use vectispire_storage::{StorageError, settings_admin, sla_breaches};

/// Hourly: the purges walk tables that change at the rate scans and builds happen.
pub(crate) const INTERVAL: Duration = Duration::from_secs(3600);

/// `SettingsService.asInt`: the stored value as `Integer.parseInt(value.trim())`, the catalogue's default
/// when there is no row or it does not read — never zero, which on these dials means "keep for ever".
fn as_int(snapshot: &Snapshot, setting: Setting) -> i64 {
    java_parse_int(snapshot.value(setting))
        .or_else(|| java_parse_int(setting.default_value()))
        .unwrap_or_default()
}

async fn settings(state: &AppState) -> Result<Snapshot, StorageError> {
    settings_admin::snapshot(&state.db).await
}

/// The scans' raw payloads dropped where both `retention_keep_per_target` and `retention_max_age_days` let
/// them go; how many scans. Zero on both purges nothing.
pub async fn lighten_scans(state: &AppState) -> usize {
    let outcome = async {
        let snapshot = settings(state).await?;
        let policy = RetentionPolicy::of(
            as_int(&snapshot, Setting::RetentionKeepPerTarget),
            as_int(&snapshot, Setting::RetentionMaxAgeDays),
        );
        let dropped = retention::drop_payloads(&state.db, &policy, state.clock.now()).await?;
        if dropped > 0 {
            tracing::info!(
                dropped,
                keep_per_target = policy.keep_per_target(),
                max_age_days = policy.max_age_days(),
                "retention: raw payloads dropped"
            );
        }
        Ok::<_, StorageError>(dropped)
    };
    outcome.await.unwrap_or_else(|error| {
        tracing::error!(%error, "maintenance: the scan payload purge failed, the turn goes on");
        0
    })
}

/// The repository rows holding no guard, keyed.
pub async fn key_repositories(state: &AppState) -> Keyed {
    match repository_identities::key_unkeyed(&state.db).await {
        Ok(keyed) => {
            if keyed.keyed > 0 {
                tracing::info!(
                    keyed = keyed.keyed,
                    "repository target(s) received their identity"
                );
            }
            keyed
        }
        Err(error) => {
            tracing::error!(%error, "maintenance: the repository keying failed, the turn goes on");
            Keyed::default()
        }
    }
}

/// The authentication tables' expired rows, each table on its own; how many rows went from each.
pub async fn clean_sessions(state: &AppState) -> Vec<(AuthTable, u64)> {
    let now = state.clock.now();
    let mut cleaned = Vec::with_capacity(AuthTable::ALL.len());
    for table in AuthTable::ALL {
        let known_clients = state.access.throttle.limits().known_client_retention;
        let removed = retention::purge_authentication(&state.db, table, now, known_clients)
            .await
            .unwrap_or_else(|error| {
                tracing::warn!(%error, table = table.table().0, "purge skipped");
                0
            });
        cleaned.push((table, removed));
    }
    if cleaned.iter().any(|(_, removed)| *removed > 0) {
        tracing::info!(?cleaned, "maintenance: expired authentication rows removed");
    }
    cleaned
}

/// `evidence_retention_days`: the instant before which evidence goes, or `None` to keep it for ever.
async fn evidence_window(
    state: &AppState,
) -> Result<Option<vectispire_kernel::instant::Instant>, StorageError> {
    let snapshot = settings(state).await?;
    Ok(evidence_cutoff(
        as_int(&snapshot, Setting::EvidenceRetentionDays),
        state.clock.now(),
    ))
}

/// The gate's verdict register past the evidence window — the dial of all evidence, not the payloads':
/// a verdict is tiny and nothing recreates it. How many verdicts went.
pub async fn purge_verdicts(state: &AppState) -> u64 {
    let outcome = async {
        let Some(cutoff) = evidence_window(state).await? else {
            return Ok(0);
        };
        retention::purge_verdicts_before(&state.db, cutoff).await
    };
    match outcome.await {
        Ok(purged) => {
            if purged > 0 {
                tracing::info!(purged, "maintenance: aged gate verdict(s) removed");
            }
            purged
        }
        Err(error) => {
            tracing::warn!(%error, "gate verdict purge skipped");
            0
        }
    }
}

/// The build SBOMs pipelines sent, past the evidence window; how many imports went.
pub async fn purge_build_sboms(state: &AppState) -> u64 {
    let outcome = async {
        let Some(cutoff) = evidence_window(state).await? else {
            return Ok(0);
        };
        retention::purge_build_sboms_before(&state.db, cutoff).await
    };
    match outcome.await {
        Ok(purged) => {
            if purged > 0 {
                tracing::info!(
                    purged,
                    "maintenance: build SBOM(s) past the evidence window removed"
                );
            }
            purged
        }
        Err(error) => {
            tracing::warn!(%error, "build SBOM purge skipped");
            0
        }
    }
}

/// The account requests decided before the evidence window — a person's username, address and display name
/// that only the history read; how many went.
pub async fn purge_account_requests(state: &AppState) -> u64 {
    let outcome = async {
        let Some(cutoff) = evidence_window(state).await? else {
            return Ok(0);
        };
        retention::purge_account_requests_before(&state.db, cutoff).await
    };
    match outcome.await {
        Ok(purged) => {
            if purged > 0 {
                tracing::info!(
                    purged,
                    "maintenance: decided account request(s) past the evidence window removed"
                );
            }
            purged
        }
        Err(error) => {
            tracing::warn!(%error, "account request purge skipped");
            0
        }
    }
}

/// The exchanges with a model past `checklist_suggestion_retention_days` — what was sent and what came
/// back, sealed (decision 0051 §3). An exchange behind an answer of a signed-off revision is kept: it is
/// the evidence of where that answer came from. How many went; zero or less on the dial keeps them all.
pub async fn purge_suggestion_exchanges(state: &AppState) -> u64 {
    let outcome = async {
        let snapshot = settings(state).await?;
        let Some(cutoff) = evidence_cutoff(
            as_int(&snapshot, Setting::ChecklistSuggestionRetentionDays),
            state.clock.now(),
        ) else {
            return Ok(0);
        };
        vectispire_storage::checklist_suggestions::purge_exchanges(&state.db, cutoff).await
    };
    match outcome.await {
        Ok(purged) => {
            if purged > 0 {
                tracing::info!(
                    purged,
                    "maintenance: model exchange(s) past their retention removed"
                );
            }
            purged
        }
        Err(error) => {
            tracing::warn!(%error, "model exchange purge skipped");
            0
        }
    }
}

/// The suggestion requests still running long after any model would have answered — their instance
/// stopped mid-run. Marked interrupted, so the project can ask again; how many.
pub async fn interrupt_abandoned_suggestions(state: &AppState) -> u64 {
    let now = state.clock.now();
    match vectispire_storage::checklist_suggestions::interrupt_abandoned(
        &state.db,
        now - crate::checklists::suggestions::ABANDONED_AFTER,
        now,
    )
    .await
    {
        Ok(interrupted) => {
            if interrupted > 0 {
                tracing::warn!(
                    interrupted,
                    "maintenance: abandoned suggestion request(s) marked interrupted"
                );
            }
            interrupted
        }
        Err(error) => {
            tracing::warn!(%error, "abandoned suggestion requests left as they were");
            0
        }
    }
}

/// The rows of deleted targets.
pub async fn sweep_orphans(state: &AppState) -> Swept {
    match orphans::sweep(&state.db).await {
        Ok(swept) => {
            if swept.issues > 0 {
                tracing::info!(
                    issues = swept.issues,
                    "cleaned up orphaned issues from deleted targets"
                );
            }
            if swept.scans > 0 {
                tracing::info!(
                    scans = swept.scans,
                    "cleaned up orphaned scans from deleted targets"
                );
            }
            if swept.owasp_weeks > 0 {
                tracing::info!(
                    rows = swept.owasp_weeks,
                    "cleaned up weekly OWASP coverage rows of deleted targets"
                );
            }
            swept
        }
        Err(error) => {
            tracing::error!(%error, "maintenance: the orphaned target rows sweep failed");
            Swept::default()
        }
    }
}

/// The remediation deadlines passed since the last turn, each announced once (`VECTI-SEC-030`); how many.
/// Run by the triage expiry's turn right after it: an acceptance that lapsed puts its issue back among the
/// undecided, and a deadline it passed is announced now rather than an hour later.
pub async fn signal_sla_breaches(state: &AppState) -> usize {
    let outcome = async {
        let sla = vectispire_storage::issues::remediation_sla(&state.db).await?;
        sla_breaches::signal_crossings(&state.db, &sla, state.clock.now()).await
    };
    match outcome.await {
        Ok(signalled) => {
            if signalled > 0 {
                tracing::info!(
                    signalled,
                    "maintenance: remediation deadline(s) passed and announced"
                );
            }
            signalled
        }
        Err(error) => {
            tracing::error!(%error, "maintenance: the SLA breach signals failed, the turn goes on");
            0
        }
    }
}

/// One turn, in Java's order.
pub(crate) async fn turn(state: &AppState) {
    lighten_scans(state).await;
    key_repositories(state).await;
    clean_sessions(state).await;
    purge_verdicts(state).await;
    purge_build_sboms(state).await;
    purge_account_requests(state).await;
    purge_suggestion_exchanges(state).await;
    interrupt_abandoned_suggestions(state).await;
    sweep_orphans(state).await;
}

/// The turn, hourly for the life of the process; the first at start, so the rows a deletion left while the
/// control plane was down, or a database grown past its dials, are seen to at once.
pub(crate) fn spawn(
    state: AppState,
    pulse: crate::maintenance::Pulse,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            pulse.beat(tick.period());
            turn(&state).await;
        }
    })
}
