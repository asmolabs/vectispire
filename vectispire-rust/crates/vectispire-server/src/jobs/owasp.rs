//! The OWASP grid as this deployment measures it, its weekly record, and the report a model writes —
//! Java's `OwaspCoverageService`, `OwaspWeeklyCoverageService`, `OwaspWeeklyRetentionTask`,
//! `AbandonedReviewsTask`, `OwaspReviewService` and `OwaspReportsAfterScans`.
//!
//! **The rule is the domain's** ([`vectispire_domain::owasp`]); what is here is the reading: what the newest
//! finished scan of each target examined, whether each detector is on and able to reach the estate, and the
//! open findings — read once per pass, in one grouped statement, rather than a dozen counts per target.
//!
//! **The capture and the sweeps never fail the tick**, and are started by `maintenance::spawn`, which `main`
//! starts and a test runs: a task nothing calls is the defect `MaintenanceJobsTest` exists for.

use crate::ai::{self as model, ModelError};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use axum::http::StatusCode;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration as StdDuration;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::gate::Observation;
use vectispire_domain::issue::FindingType;
use vectispire_domain::owasp::coverage::{
    self, Evidence, Grid, Measurement, Split, State, category_of,
};
use vectispire_domain::owasp::review::{self, ReviewRefused, StoredReview};
use vectispire_domain::owasp::weekly;
use vectispire_domain::owasp_tag;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::rule_set::CoverageExt;
use vectispire_domain::rule_set::{Coverage, CoverageState};
use vectispire_domain::rules::{Language, read_files};
use vectispire_domain::scan::ScanStatus;
use vectispire_domain::scan_view::examined_types;
use vectispire_domain::settings::Setting;
use vectispire_domain::target::ScanTarget;
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::ids::RepositoryId;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_kernel::text::java_trim;
use vectispire_storage::audit::Record;
use vectispire_storage::owasp::{self as store, OpenCount, Outcome, ReportedScan};
use vectispire_storage::{rule_sets, settings_admin};

impl From<vectispire_domain::owasp::review::NoDocument> for ApiError {
    fn from(refused: vectispire_domain::owasp::review::NoDocument) -> Self {
        Self::new(
            StatusCode::CONFLICT,
            ProblemCode::Conflict,
            refused.to_string(),
        )
    }
}

impl From<ReviewRefused> for ApiError {
    fn from(refused: ReviewRefused) -> Self {
        Self::new(
            StatusCode::CONFLICT,
            ProblemCode::Conflict,
            refused.to_string(),
        )
    }
}

// --------------------------------------------------------------------------------- the reading

/// What a grid reads that does not depend on whose grid it is — read once and handed to every grid of a
/// pass.
#[derive(Debug, Clone, Default)]
pub(crate) struct Reading {
    pub end_of_life: bool,
    /// More than the shipped rule installed — code analysis itself runs on every repository scan.
    pub code_analysis: bool,
    /// The categories the installed rules declare.
    pub declared: BTreeSet<String>,
    /// Every target that exists, from its newest finished scan; one with none reads never scanned.
    pub evidence: BTreeMap<ScanTarget, Evidence>,
}

impl Reading {
    /// A target's evidence; one created since the reading was taken has none, and is never scanned.
    #[must_use]
    pub(crate) fn of(&self, target: ScanTarget) -> Evidence {
        self.evidence
            .get(&target)
            .cloned()
            .unwrap_or_else(|| Evidence::never_scanned(target))
    }

    /// The evidence of the targets `visible` permits — a target a visibility names and that no longer
    /// exists adds none.
    #[must_use]
    pub(crate) fn in_view(&self, visible: &Visibility) -> Vec<Evidence> {
        self.evidence
            .values()
            .filter(|e| visible.permits(e.target))
            .cloned()
            .collect()
    }
}

/// `DetectedLanguages.read`: `None` for no column; each name trimmed, unknown ones dropped.
fn languages(column: Option<&str>) -> Option<BTreeSet<Language>> {
    column.map(|column| {
        column
            .split(',')
            .filter_map(|name| Language::from_wire(&java_trim(name).to_lowercase()))
            .collect()
    })
}

/// The reading: two settings, the installed rules, and every target's evidence.
///
/// # Errors
/// A read failed, or the active rule set's stored files no longer read back.
pub(crate) async fn reading(state: &AppState) -> ApiResult<Reading> {
    let snapshot = settings_admin::snapshot(&state.db).await?;
    let active = match rule_sets::active(&state.db).await? {
        Some(set) => read_files(&set.files)
            .ok_or_else(|| ApiError::internal(&format!("rule set {} is unreadable", set.id)))?,
        None => Vec::new(),
    };
    let installed = owasp_tag::installed(&active);
    let coverage = Coverage::assess(&active, &rule_sets::purl_types(&state.db).await?);
    let newest: BTreeMap<ScanTarget, store::NewestFinished> = store::newest_finished(&state.db)
        .await?
        .into_iter()
        .map(|row| (row.target, row))
        .collect();
    let evidence = store::targets(&state.db)
        .await?
        .into_iter()
        .map(|target| {
            let evidence = newest.get(&target).map_or_else(
                || Evidence::never_scanned(target),
                |row| {
                    let examined = examined_types(row.examined_types.as_deref()).map(|types| {
                        types
                            .iter()
                            .filter_map(|t| FindingType::from_wire(t))
                            .collect()
                    });
                    Evidence::of(
                        target,
                        Observation::of(ScanStatus::from_wire(&row.status)),
                        examined,
                        languages(row.detected_languages.as_deref()).as_ref(),
                        languages(row.sast_languages.as_deref()).as_ref(),
                        &installed.by_language,
                    )
                },
            );
            (target, evidence)
        })
        .collect();
    Ok(Reading {
        end_of_life: snapshot.value(Setting::EolDetectionEnabled) == "true",
        // Every repository scan runs Semgrep: whether it reaches anything is the rules' question alone.
        code_analysis: coverage.state != CoverageState::Unconfigured,
        declared: installed.declared,
        evidence,
    })
}

/// The counts a grid reads, from the grouped rows: settled triage left out or counted in.
fn measurement(reading: &Reading, counts: &[&OpenCount], exclude_settled: bool) -> Measurement {
    let mut open_by_type: BTreeMap<FindingType, i64> = BTreeMap::new();
    let mut open_by_category: BTreeMap<String, i64> = BTreeMap::new();
    let mut open_external_by_category: BTreeMap<String, i64> = BTreeMap::new();
    for row in counts.iter().filter(|r| !(exclude_settled && r.settled)) {
        let Some(kind) = row.kind.known() else {
            continue;
        };
        if category_of(kind).is_some() {
            *open_by_type.entry(kind).or_default() += row.count;
        }
        if kind == coverage::DECLARES_ITS_CATEGORY
            && let Some(category) = &row.category
        {
            *open_by_category.entry(category.clone()).or_default() += row.count;
        } else if matches!(kind, FindingType::Plugin | FindingType::Imported)
            && let Some(category) = &row.category
        {
            *open_external_by_category
                .entry(category.clone())
                .or_default() += row.count;
        }
    }
    Measurement {
        end_of_life_enabled: reading.end_of_life,
        code_analysis_enabled: reading.code_analysis,
        open_by_type,
        declared_by_rules: reading.declared.clone(),
        open_by_category,
        open_external_by_category,
    }
}

/// The open code findings no category holds, settled triage left out — the difference of two counts the
/// grid already reads.
fn unplaced(counts: &[&OpenCount]) -> i64 {
    let code: Vec<&&OpenCount> = counts
        .iter()
        .filter(|r| !r.settled && r.kind.is(coverage::DECLARES_ITS_CATEGORY))
        .collect();
    let mut by_category: BTreeMap<String, i64> = BTreeMap::new();
    for row in &code {
        if let Some(category) = &row.category {
            *by_category.entry(category.clone()).or_default() += row.count;
        }
    }
    coverage::unplaced_code(code.iter().map(|r| r.count).sum(), &by_category)
}

/// The grid over everything `visible` permits — every count and the evidence narrowed to it — and its
/// unplaced code findings.
///
/// # Errors
/// A read failed.
pub(crate) async fn grid(state: &AppState, visible: &Visibility) -> ApiResult<(Grid, i64)> {
    let reading = reading(state).await?;
    let counts = store::open_counts(&state.db, visible).await?;
    let rows: Vec<&OpenCount> = counts.iter().collect();
    let grid = coverage::assess(
        &measurement(&reading, &rows, true),
        &reading.in_view(visible),
    );
    Ok((grid, unplaced(&rows)))
}

/// One target's lines, its open findings counted as the grid counts them and with the settled ones — the
/// lines the weekly record keeps. `counts` are the estate's; only the target's are read.
#[must_use]
pub(crate) fn target_lines(
    reading: &Reading,
    counts: &[OpenCount],
    target: ScanTarget,
) -> Vec<Split> {
    let own: Vec<&OpenCount> = counts.iter().filter(|r| r.target == Some(target)).collect();
    let evidence = reading.of(target);
    coverage::split(
        &coverage::assess_target(&measurement(reading, &own, true), &evidence),
        &coverage::assess_target(&measurement(reading, &own, false), &evidence),
    )
}

// ------------------------------------------------------------------------------ the weekly record

/// What a capture did — logged, and what a test reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Capture {
    Captured,
    /// The week was written less than six hours ago.
    NotDue,
    /// Another instance wrote the week while this one was reading the estate.
    TakenElsewhere,
    /// Nothing written, and the committed week does not say another instance did it.
    Failed,
}

async fn due(state: &AppState, week: Instant, now: Instant) -> ApiResult<bool> {
    Ok(store::newest_capture(&state.db, week)
        .await?
        .is_none_or(|newest| newest <= now - weekly::CAPTURE_INTERVAL))
}

async fn capture_once(state: &AppState, week: Instant, now: Instant) -> ApiResult<Capture> {
    if !due(state, week, now).await? {
        return Ok(Capture::NotDue);
    }
    // The reading is outside the write, which holds the week only as long as the delete and the inserts.
    let reading = reading(state).await?;
    let counts = store::open_counts(&state.db, &Visibility::Everything).await?;
    let lines: Vec<store::WeeklyLine> = reading
        .evidence
        .keys()
        .flat_map(|target| {
            target_lines(&reading, &counts, *target)
                .into_iter()
                .map(|split| store::WeeklyLine {
                    target: *target,
                    category: split.id,
                    state: split.state,
                    open: split.open,
                    settled: split.settled,
                })
        })
        .collect();
    Ok(
        if store::replace_week(&state.db, week, now, weekly::CAPTURE_INTERVAL, &lines).await? {
            Capture::Captured
        } else {
            Capture::TakenElsewhere
        },
    )
}

/// The current week's record, written when it is six hours old — the whole estate, every target, scanned
/// or not. **A failed write is not read as "somebody else did it"**: the committed week is asked, and only
/// a fresh capture found there makes the failure the race's.
pub async fn capture(state: &AppState) -> Capture {
    let now = state.clock.now();
    let week = weekly::week_of(now);
    match capture_once(state, week, now).await {
        Ok(outcome) => outcome,
        Err(failed) => match due(state, week, now).await {
            Ok(false) => {
                tracing::info!(%week, "OWASP weekly coverage written by another instance meanwhile");
                Capture::TakenElsewhere
            }
            _ => {
                tracing::warn!(?failed, "OWASP weekly coverage capture skipped");
                Capture::Failed
            }
        },
    }
}

/// The record past the evidence window removed — `evidence_retention_days`, the dial of the verdicts and the
/// monthly captures; zero purges nothing. A week is kept while any of it lies inside the window.
pub async fn purge(state: &AppState) -> u64 {
    let snapshot = match settings_admin::snapshot(&state.db).await {
        Ok(snapshot) => snapshot,
        Err(error) => {
            tracing::warn!(%error, "weekly OWASP coverage purge skipped");
            return 0;
        }
    };
    let days = vectispire_domain::sla::java_parse_int(java_trim(
        snapshot.value(Setting::EvidenceRetentionDays),
    ))
    .unwrap_or(400);
    if days <= 0 {
        return 0;
    }
    let cutoff = state.clock.now() - Duration::days(days);
    match store::purge_weeks_before(&state.db, weekly::week_of(cutoff)).await {
        Ok(purged) => {
            if purged > 0 {
                tracing::info!(
                    purged,
                    "maintenance: weekly OWASP coverage row(s) past the evidence window removed"
                );
            }
            purged
        }
        Err(error) => {
            tracing::warn!(%error, "weekly OWASP coverage purge skipped");
            0
        }
    }
}

/// The reviews a stopped process left running, settled as failed with the reason.
pub async fn settle_abandoned(state: &AppState) -> u64 {
    match store::settle_abandoned(&state.db, state.clock.now(), review::ABANDONED).await {
        Ok(settled) => {
            if settled > 0 {
                tracing::info!(
                    settled,
                    "maintenance: model review(s) abandoned by a stopped process settled as failed"
                );
            }
            settled
        }
        Err(error) => {
            tracing::warn!(%error, "abandoned model reviews not settled");
            0
        }
    }
}

/// Hourly, as Java's maintenance tick: the review sweep, then the week's capture, then the purge.
pub(crate) const INTERVAL: StdDuration = StdDuration::from_secs(3600);

/// The hourly tick, for the life of the process; the first pass at start.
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
            settle_abandoned(&state).await;
            capture(&state).await;
            purge(&state).await;
        }
    })
}

// --------------------------------------------------------------------------------- the report

/// The repository a report is about, as its digest names it.
#[derive(Debug, Clone)]
pub(crate) struct Reviewed {
    pub id: RepositoryId,
    /// The chosen name, or the URL masked.
    pub name: String,
    pub branch: Option<String>,
}

/// The repository, whoever may see it — the route has refused a hidden one.
///
/// # Errors
/// A read failed.
pub(crate) async fn reviewed(state: &AppState, id: RepositoryId) -> ApiResult<Option<Reviewed>> {
    Ok(store::repository(&state.db, id)
        .await?
        .map(|(url, name, branch)| Reviewed {
            id,
            name: name.unwrap_or_else(|| vectispire_domain::target::redact_url(&url).into_owned()),
            branch,
        }))
}

/// Model review on and its provider too — refused before anything is read or stored, so the refusal reaches
/// the person who asked rather than a failed row they find later.
///
/// # Errors
/// 409: review switched off, or its provider disabled.
pub(crate) async fn require_review(
    state: &AppState,
) -> ApiResult<vectispire_domain::ai::ModelSettings> {
    let settings = model::settings(state).await?;
    if !settings.enabled {
        return Err(ReviewRefused::SwitchedOff.into());
    }
    if !settings.provider_enabled {
        return Err(model::unavailable(settings.integration()));
    }
    Ok(settings)
}

/// Writes the report from one scan: refused before anything is stored when review is off or its
/// provider is; recorded `running` and committed; the model asked with nothing open; its answer or its
/// failure written by a second statement. **The failure is stored, not thrown away**.
///
/// Writes the OWASP report for `scan` on `repository`, acquiring the single-lane local-LLM lock
/// so manual `POST /repositories/{id}/owasp-review` calls serialize with after-scan reports and
/// checklist suggestions.
///
/// # Errors
/// 409 when review or its provider is off; a read or a write failed.
pub(crate) async fn write_report(
    state: &AppState,
    repository: &Reviewed,
    scan: &ReportedScan,
) -> ApiResult<StoredReview> {
    let _lane = state.work.owasp_reports.lane().await;
    write_report_inner(state, repository, scan).await
}

async fn write_report_inner(
    state: &AppState,
    repository: &Reviewed,
    scan: &ReportedScan,
) -> ApiResult<StoredReview> {
    let settings = require_review(state).await?;
    let target = ScanTarget::Repository(repository.id);
    let reading = reading(state).await?;
    let counts = store::open_counts(&state.db, &Visibility::only([target])).await?;
    let coverage: Vec<(String, State)> = target_lines(&reading, &counts, target)
        .into_iter()
        .map(|line| (line.id, line.state))
        .collect();
    let mut open = vectispire_storage::issues::open_of_repository(&state.db, repository.id).await?;
    open.sort_by(review::by_risk);
    let evidence: Vec<review::Evidence> = open.iter().map(review::Evidence::from).collect();
    let digest = review::digest(
        &review::Subject {
            target_name: repository.name.clone(),
            branch: repository.branch.clone(),
            project_version: scan.version.clone(),
            open_issues: open.len(),
            coverage,
        },
        &evidence,
        review::MAX_EVIDENCE,
    );
    let identifiers =
        review::write_identifiers(&review::identifiers_shown(&evidence, review::MAX_EVIDENCE));
    let now = state.clock.now();
    let deadline = now + Duration::seconds(settings.timeout_seconds) + review::SETTLING_MARGIN;
    let id = store::request_review(
        &state.db,
        &store::Requested {
            scan_id: scan.id,
            repository: repository.id,
            model: &settings.model,
            prompt: review::PROMPT,
            inputs: &digest,
            evidence_identifiers: &identifiers,
            created_at: now,
            deadline_at: deadline,
        },
    )
    .await?;
    let messages = [
        vectispire_domain::ai::Message::system(review::PROMPT),
        vectispire_domain::ai::Message::user(review::user_message(&digest)),
    ];
    let outcome = match model::chat(state, &settings, &messages).await {
        Ok(answer) => Outcome::Answered(answer),
        Err(failure) => {
            tracing::warn!(repository = repository.id.0, %failure, "OWASP report failed");
            let reason = match failure {
                ModelError::Disabled(integration) => model::unavailable(integration).detail,
                other => other.to_string(),
            };
            Outcome::Failed(review::failure_text(&reason))
        }
    };
    store::settle_review(&state.db, id, &outcome).await?;
    // A row gone meanwhile — its scan purged while the model wrote — is not written again; the caller still
    // receives what the model said.
    Ok(match store::review(&state.db, id).await? {
        Some(row) => row,
        None => {
            let (status, response, error) = match outcome {
                Outcome::Answered(text) => (review::ReviewStatus::Completed, Some(text), None),
                Outcome::Failed(reason) => (review::ReviewStatus::Failed, None, Some(reason)),
            };
            StoredReview {
                id,
                scan_id: scan.id,
                repo_id: Some(repository.id.0),
                model: settings.model,
                inputs: Some(digest),
                evidence_identifiers: Some(identifiers),
                response,
                status: status.into(),
                error,
                created_at: now,
                deadline_at: None,
            }
        }
    })
}

// --------------------------------------------------------------------------- after a scan

/// Writes the reports completed scans asked for: **one at a time**, beside the scan and never inside it,
/// and waiting for any review still running anywhere — a local model answers one request at a time.
/// **Folded, not queued**: one request per repository, naming its newest scan. A request held and not
/// started is lost with the process; the next scan asks again, and the button is always there.
#[derive(Debug)]
pub struct AfterScans {
    /// The repository → the newest scan whose report is asked for and not started.
    held: std::sync::Mutex<BTreeMap<i64, i64>>,
    /// The repository whose report this instance is writing.
    writing: std::sync::Mutex<Option<i64>>,
    /// The single writer.
    turn: tokio::sync::Mutex<()>,
    /// How long a request waits before looking again whether the model is free.
    wait_for_the_model: StdDuration,
    /// Projects currently starting or running a checklist suggestion request (closes the
    /// `running_on_project` TOCTOU window per `AppState`).
    suggestion_projects: std::sync::Mutex<std::collections::HashSet<i64>>,
    /// Bounds how many checklist suggestion runs (and their decrypted `AsvsExcerpts`) may be
    /// queued at once waiting on `lane()`.
    suggestion_slots: std::sync::Arc<tokio::sync::Semaphore>,
}

impl Default for AfterScans {
    fn default() -> Self {
        Self::waiting(StdDuration::from_secs(60))
    }
}

/// What became of a request handed over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offer {
    /// Held: a turn of the writer will write it.
    Held,
    /// A request for the repository was held already, and now names the newer scan.
    Folded,
    /// The repository's report is being written now; nothing held.
    AlreadyRunning,
    /// One of the two switches is off.
    SwitchedOff,
    /// The configured provider is disabled — not held for later.
    ProviderDisabled,
}

impl AfterScans {
    /// A writer looking again after `wait_for_the_model` — a test's shorter wait.
    #[must_use]
    pub fn waiting(wait_for_the_model: StdDuration) -> Self {
        Self {
            held: std::sync::Mutex::default(),
            writing: std::sync::Mutex::default(),
            turn: tokio::sync::Mutex::default(),
            wait_for_the_model,
            suggestion_projects: std::sync::Mutex::default(),
            suggestion_slots: std::sync::Arc::new(tokio::sync::Semaphore::new(8)),
        }
    }

    /// Acquires a per-project guard for checklist suggestions, returning `None` if a run is
    /// already starting or running on `project_id` in this `AppState`.
    pub(crate) fn try_acquire_suggestion_project(&self, project_id: i64) -> bool {
        self.suggestion_projects
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(project_id)
    }

    /// Releases the per-project checklist suggestion guard.
    pub(crate) fn release_suggestion_project(&self, project_id: i64) {
        self.suggestion_projects
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&project_id);
    }

    /// Acquires a bounded queue slot for a checklist suggestion run before decrypting excerpts.
    pub(crate) fn try_acquire_suggestion_slot(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.suggestion_slots.clone().try_acquire_owned().ok()
    }

    /// The single lane a model is used in: the OWASP reports' writer, and a checklist's suggestion requests
    /// (decision 0051 §4) — a local model answers one request at a time.
    pub async fn lane(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.turn.lock().await
    }

    fn held(&self) -> std::sync::MutexGuard<'_, BTreeMap<i64, i64>> {
        self.held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn writing(&self) -> std::sync::MutexGuard<'_, Option<i64>> {
        self.writing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// `ai_review_owasp_after_scan` and `ai_review_enabled`, both.
async fn switched_on(state: &AppState) -> ApiResult<bool> {
    let snapshot = settings_admin::snapshot(&state.db).await?;
    Ok(snapshot.value(Setting::AiReviewOwaspAfterScan) == "true"
        && snapshot.value(Setting::AiReviewEnabled) == "true")
}

async fn is_running(state: &AppState, repository: i64) -> ApiResult<bool> {
    Ok(store::latest_review(&state.db, RepositoryId(repository))
        .await?
        .is_some_and(|r| r.running(state.clock.now())))
}

/// Takes a completed scan's request for its repository's report, and returns at once.
///
/// # Errors
/// A read failed — the relay then retries the message.
pub async fn offer(state: &AppState, repository: i64, scan: i64) -> ApiResult<Offer> {
    if !switched_on(state).await? {
        return Ok(Offer::SwitchedOff);
    }
    if !model::settings(state).await?.provider_enabled {
        tracing::info!(
            scan,
            "OWASP report after scan not asked: the AI provider is disabled on this installation"
        );
        return Ok(Offer::ProviderDisabled);
    }
    let after = &state.work.owasp_reports;
    if *after.writing() == Some(repository) || is_running(state, repository).await? {
        return Ok(Offer::AlreadyRunning);
    }
    let fresh = {
        let mut held = after.held();
        match held.get_mut(&repository) {
            Some(before) => {
                *before = (*before).max(scan);
                false
            }
            None => {
                held.insert(repository, scan);
                true
            }
        }
    };
    if !fresh {
        return Ok(Offer::Folded);
    }
    let state = state.clone();
    tokio::spawn(async move { write_after_scan(state, repository).await });
    Ok(Offer::Held)
}

/// Clears the writing mark however the turn ends.
struct Writing<'a>(&'a AfterScans);

impl Drop for Writing<'_> {
    fn drop(&mut self) {
        *self.0.writing() = None;
    }
}

/// One repository's held request, written — or put back to wait for the model, or dropped. **Never fails**:
/// a spawned task's error would vanish, and this is the only place an automatic report's failure is told.
async fn write_after_scan(state: AppState, repository: i64) {
    loop {
        let after = &state.work.owasp_reports;
        let turn = after.turn.lock().await;
        let Some(scan) = after.held().get(&repository).copied() else {
            return;
        };
        let waiting = async {
            if !switched_on(&state).await? {
                after.held().remove(&repository);
                return Ok::<_, ApiError>(Some(false));
            }
            if is_running(&state, repository).await? {
                after.held().remove(&repository);
                return Ok(Some(false));
            }
            if store::any_running(&state.db, state.clock.now()).await? {
                return Ok(None);
            }
            Ok(Some(true))
        };
        match waiting.await {
            Ok(Some(true)) => {}
            Ok(Some(false)) => return,
            // Still held, so the scans arriving meanwhile fold into it.
            Ok(None) => {
                drop(turn);
                tokio::time::sleep(after.wait_for_the_model).await;
                continue;
            }
            Err(error) => {
                after.held().remove(&repository);
                tracing::warn!(
                    repository,
                    scan,
                    ?error,
                    "OWASP report after scan not written"
                );
                return;
            }
        }
        // Marked before the request is taken, so a delivery between the two never finds it in neither.
        *after.writing() = Some(repository);
        let _writing = Writing(after);
        let scan = after.held().remove(&repository).unwrap_or(scan);
        match written_after_scan(&state, repository, scan).await {
            Ok(Some(review)) => {
                // Audited like the button's run: the repository's findings went to a host an operator
                // configured. No actor — a "system" user would put a person who does not exist in the trail.
                state
                    .audit(Record::new(
                        AuditOperation::AiReviewRequested,
                        repository.to_string(),
                        format!(
                            "OWASP report written after scan {scan} ({}, {})",
                            review.model, review.status
                        ),
                    ))
                    .await;
                tracing::info!(repository, scan, status = %review.status, "OWASP report after scan");
            }
            Ok(None) => {
                tracing::info!(
                    repository,
                    scan,
                    "OWASP report after scan not written: the repository is gone"
                );
            }
            Err(error) => {
                tracing::warn!(
                    repository,
                    scan,
                    ?error,
                    "OWASP report after scan not written"
                );
            }
        }
        return;
    }
}

async fn written_after_scan(
    state: &AppState,
    repository: i64,
    scan: i64,
) -> ApiResult<Option<StoredReview>> {
    let Some(reviewed) = reviewed(state, RepositoryId(repository)).await? else {
        return Ok(None);
    };
    // The scan is named rather than read as the latest: one queued after it has found nothing yet.
    let scan = store::scan(&state.db, scan)
        .await?
        .filter(|s| s.repository == Some(repository))
        .ok_or(ReviewRefused::ScanGone(scan))?;
    Ok(Some(write_report_inner(state, &reviewed, &scan).await?))
}

/// `OwaspReportDelivery`: the outbox's request handed to the writer — returns once it is held, never after
/// the model answered (the relay claims a message for five minutes). A payload naming no repository or no
/// scan is refused, and the relay retries then abandons it with the reason.
///
/// # Errors
/// The payload's sentence, or a read that failed.
pub(crate) async fn deliver(
    state: &AppState,
    message_id: &str,
    payload: &str,
) -> Result<Offer, String> {
    let body: serde_json::Value = serde_json::from_str(payload)
        .map_err(|_| format!("OWASP report request {message_id} has an unreadable payload"))?;
    // `canConvertToLong`: a number within a long, a fraction cut — never a text.
    let long = |name: &str| {
        let value = body.get(name)?;
        value.as_i64().or_else(|| {
            value
                .as_f64()
                .filter(|f| {
                    #[expect(clippy::cast_precision_loss)]
                    let (low, high) = (i64::MIN as f64, i64::MAX as f64);
                    (low..=high).contains(f)
                })
                .map(|f| {
                    #[expect(clippy::cast_possible_truncation)]
                    let n = f as i64;
                    n
                })
        })
    };
    let (Some(repository), Some(scan)) = (long("repository_id"), long("scan_id")) else {
        return Err(format!(
            "OWASP report request {message_id} names no repository or no scan"
        ));
    };
    offer(state, repository, scan)
        .await
        .map_err(|error| format!("OWASP report request {message_id}: {}", error.detail))
}
