//! A model suggests; a person answers — decision 0051 §3, §4, §6, §8: the application layer around the
//! domain's prompt and parser (`vectispire_domain::checklists::suggestions`).
//!
//! **Only the control plane speaks to the model**, and only through [`crate::ai::chat_fixed`]: the provider
//! the settings name, the guard asked again at every call, the pinned door, nothing else reaching the network.
//! An agent gains no model URL and no key: it reads excerpts, the control plane sends them.
//!
//! **Off by default, twice**: `checklist_ai_suggestions` and the provider's integration (decision 0040). A
//! request refused for either is a 409 before anything is read or sent.
//!
//! **Absent, never empty** (decision 0007): a chapter whose model did not answer, or whose answer did not
//! parse, has no suggestion and is recorded as failed, its exchange kept — never read as "nothing to say".
//!
//! **A person asks, chapter by chapter**, and the run takes the OWASP report's single lane: a local model
//! answers one request at a time. Each chapter's suggestions are stored with its sealed exchange in one
//! transaction, as it ends; a request the process lost is marked interrupted by the housekeeping, and what
//! it finished stays.

use super::service::{Context, Failure, Outcome, Project};
use crate::auth::Actor;
use crate::state::AppState;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use tokio::sync::OwnedSemaphorePermit;
use vectispire_crypto::Context as Sealing;
use vectispire_domain::asvs_excerpts::AsvsExcerpts;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::checklists::answers::ChecklistStatus;
use vectispire_domain::checklists::requests::{ExcerptsRequest, ExcerptsView, SuggestRequest};
use vectispire_domain::checklists::suggestions::{
    self as domain, ChapterAvailability, ChapterOutcome, ChapterResult, Exchange, Line,
    LineSuggestion, RequestRow, RequestStatus, RequestView, Source, SourceRef, SuggestionsView,
};
use vectispire_domain::checklists::views::{ChecklistRow, ItemRow, current_answers};
use vectispire_domain::checklists::{Cause, Conflict, revision};
use vectispire_domain::settings::Setting;
use vectispire_kernel::digest::sha256_hex;
use vectispire_storage::audit::Record;
use vectispire_storage::checklist_suggestions::{self as store, NewRequest, NewSuggestion};
use vectispire_storage::checklists as checklist_store;

/// How long a request may stay running before the housekeeping calls it interrupted: past any wait for a
/// model over seventeen chapters.
pub(crate) const ABANDONED_AFTER: vectispire_kernel::instant::Duration =
    vectispire_kernel::instant::Duration::hours(24);

// ------------------------------------------------------------------------------------------ availability

/// Whether a model may be asked: the setting and the provider's integration both on — read once per call.
async fn available(state: &AppState) -> Outcome<(bool, vectispire_domain::ai::ModelSettings)> {
    let snapshot = vectispire_storage::settings_admin::snapshot(&state.db).await?;
    let model = vectispire_domain::ai::ModelSettings::of(&snapshot);
    let on = snapshot.value(Setting::ChecklistAiSuggestions) == "true" && model.provider_enabled;
    Ok((on, model))
}

/// The lines a model may be asked about, by chapter: an ASVS identifier, no rule bound — a measured line's
/// measurement answers it.
fn suggestible(items: &[ItemRow]) -> BTreeMap<String, Vec<Line>> {
    let mut by_chapter: BTreeMap<String, Vec<Line>> = BTreeMap::new();
    for item in items {
        if item.bound_rule.is_some() {
            continue;
        }
        if let (Some(chapter), Some(requirement)) = (
            domain::chapter_of(&item.item_key),
            domain::requirement_of(&item.item_key),
        ) {
            // The model is shown, and cites, the ASVS identifier — never our key's form.
            by_chapter.entry(chapter).or_default().push(Line {
                item_id: item.id,
                key: requirement.to_owned(),
                text: item.control.clone(),
            });
        }
    }
    by_chapter
}

fn chapter_number(chapter: &str) -> u32 {
    chapter.trim_start_matches('V').parse().unwrap_or(u32::MAX)
}

// ------------------------------------------------------------------------------------------ excerpts

/// A completed scan's excerpts, sealed and kept for the repository — **never failing the scan**: excerpts
/// that cannot be kept are no suggestion later, said in the log, and the scan's results stand.
pub async fn keep_excerpts(state: &AppState, scan: i64, repository: i64, excerpts: &AsvsExcerpts) {
    let plain = serde_json::to_string(excerpts).unwrap_or_default();
    let sealed = match state.keys.seal(&plain, &Sealing::scan_excerpts(scan)).await {
        Ok(sealed) => sealed,
        Err(failed) => {
            tracing::warn!(scan, error = %failed, "a scan's source excerpts could not be sealed; none kept");
            return;
        }
    };
    let stored = store::StoredExcerpts {
        scan_id: scan,
        repository_id: repository,
        chapters: excerpts.chapter_names(),
        size_bytes: i64::try_from(excerpts.size()).unwrap_or(i64::MAX),
        truncated: excerpts.truncated,
        sha256: sha256_hex(&plain),
        sealed,
        created_at: state.clock.now(),
    };
    if let Err(failed) = store::store_excerpts(&state.db, &stored).await {
        tracing::warn!(scan, error = %failed, "a scan's source excerpts could not be stored");
    }
}

/// Each repository's newest excerpts, opened, labelled `R1`… in the project's order.
async fn opened_excerpts(
    state: &AppState,
    project: &Project,
) -> Outcome<Vec<(SourceRef, AsvsExcerpts)>> {
    let names = vectispire_storage::targets::names(&state.db).await?;
    let mut opened = Vec::new();
    for stored in store::latest_excerpts(&state.db, &project.repositories).await? {
        let Some(plain) = state
            .keys
            .open(&stored.sealed, &Sealing::scan_excerpts(stored.scan_id))
            .await
            .into_plain()
        else {
            tracing::warn!(
                scan = stored.scan_id,
                "a scan's excerpts cannot be opened by any configured key"
            );
            continue;
        };
        let Ok(excerpts) = serde_json::from_str::<AsvsExcerpts>(plain.expose()) else {
            continue;
        };
        let label = format!("R{}", opened.len() + 1);
        opened.push((
            SourceRef {
                label,
                repository_id: stored.repository_id,
                repository: names
                    .repositories
                    .get(&stored.repository_id)
                    .cloned()
                    .unwrap_or_else(|| format!("repository {}", stored.repository_id)),
                scan_id: stored.scan_id,
            },
            excerpts,
        ));
    }
    Ok(opened)
}

/// `PUT …/checklists/excerpts`: the project's scans read excerpts for a model, or stop.
///
/// # Errors
/// 400 without `enabled`.
pub(crate) async fn set_excerpts(
    ctx: &Context<'_>,
    actor: &Actor,
    project: &Project,
    request: &ExcerptsRequest,
) -> Outcome<ExcerptsView> {
    let enabled = request.enabled.ok_or_else(|| {
        Failure::invalid("Say whether the project's scans read excerpts (\"enabled\").")
    })?;
    if !store::request_excerpts(ctx.db, project.id, enabled).await? {
        return Err(Failure::not_found(revision::PROJECT_NOT_FOUND));
    }
    ctx.record(actor.record(
        AuditOperation::ChecklistExcerptsChanged,
        project.id.to_string(),
        format!(
            "Project \"{}\": its scans {} source excerpts for a model's checklist suggestions.",
            project.name,
            if enabled {
                "now read"
            } else {
                "no longer read"
            }
        ),
    ))
    .await;
    Ok(ExcerptsView { enabled })
}

/// `GET …/checklists/excerpts`.
///
/// # Errors
/// The storage's failure.
pub(crate) async fn excerpts(ctx: &Context<'_>, project: &Project) -> Outcome<ExcerptsView> {
    Ok(ExcerptsView {
        enabled: store::excerpts_requested(ctx.db, project.id).await?,
    })
}

// ------------------------------------------------------------------------------------------ reading

/// `GET …/checklists/{revision}/suggestions`: what may be asked, the requests made, each line's newest
/// suggestion — clearly a model's.
///
/// # Errors
/// As a revision's read.
pub(crate) async fn view(
    state: &AppState,
    project: &Project,
    number: &str,
) -> Outcome<SuggestionsView> {
    let ctx = Context::from(state);
    let checklist = require_revision(&ctx, project, number).await?;
    let (on, _) = available(state).await?;
    let items = checklist_store::items(&state.db, checklist.template_version_id).await?;
    let by_chapter = suggestible(&items);
    let with_excerpts: BTreeSet<String> = store::latest_excerpts(&state.db, &project.repositories)
        .await?
        .into_iter()
        .flat_map(|e| e.chapters)
        .collect();
    let mut chapters: Vec<ChapterAvailability> = by_chapter
        .iter()
        .map(|(chapter, lines)| ChapterAvailability {
            chapter: chapter.clone(),
            lines: i64::try_from(lines.len()).unwrap_or(i64::MAX),
            excerpts: with_excerpts.contains(chapter),
        })
        .collect();
    chapters.sort_by_key(|c| chapter_number(&c.chapter));
    let requests = store::requests(&state.db, checklist.id).await?;
    let by_request: BTreeMap<i64, &RequestRow> = requests.iter().map(|r| (r.id, r)).collect();
    let answers = checklist_store::answers(&state.db, checklist.id).await?;
    let current = current_answers(&answers);
    let mut newest: BTreeMap<i64, domain::SuggestionRow> = BTreeMap::new();
    for s in store::suggestions(&state.db, checklist.id).await? {
        newest.insert(s.item_id, s);
    }
    let lines = items
        .iter()
        .filter_map(|item| {
            let s = newest.remove(&item.id)?;
            let request = by_request.get(&s.request_id)?;
            Some(LineSuggestion {
                id: s.id,
                request_id: s.request_id,
                item_id: item.id,
                item_key: item.item_key.clone(),
                chapter: s.chapter.clone(),
                value: s.value.clone(),
                rationale: s.rationale.clone(),
                citations: s.citations.clone(),
                citations_offered: s.citations_offered,
                citations_kept: s.citations_kept,
                support: s.support.clone(),
                provider: request.provider.clone(),
                model: request.model.clone(),
                model_identity: request.model_identity.clone(),
                prompt_version: request.prompt_version.clone(),
                created_at: s.created_at,
                dismissed_by: s.dismissed_by.clone(),
                dismissed_at: s.dismissed_at,
                accepted: current
                    .get(&item.id)
                    .is_some_and(|a| a.suggestion_id == Some(s.id)),
                bound: item.bound_rule.is_some(),
            })
        })
        .collect();
    Ok(SuggestionsView {
        available: on,
        excerpts_requested: store::excerpts_requested(&state.db, project.id).await?,
        chapters,
        requests: requests.iter().map(RequestView::from).collect(),
        lines,
    })
}

async fn require_revision(
    ctx: &Context<'_>,
    project: &Project,
    raw: &str,
) -> Outcome<ChecklistRow> {
    let number = vectispire_domain::checklists::decisions::revision_number(raw)?;
    checklist_store::revision(ctx.db, project.id, number)
        .await?
        .ok_or_else(|| Failure::not_found(revision::no_revision(&project.name, number)))
}

// ------------------------------------------------------------------------------------------ asking

/// What one chapter's run is handed.
struct Chapter {
    name: String,
    lines: Vec<Line>,
}

/// `POST …/checklists/{revision}/suggestion-requests` `{chapters}`: a model asked about these chapters of a
/// draft — the request stored and audited, the run started in the single lane; answered at once.
///
/// # Errors
/// 400 for no chapter or one the revision has no line of; 409 when suggestions are off, the revision is not a
/// draft, or a request is already running on the project.
pub(crate) async fn request(
    state: &AppState,
    actor: &Actor,
    project: &Project,
    number: &str,
    request: &SuggestRequest,
) -> Outcome<RequestView> {
    let ctx = Context::from(state);
    let checklist = require_revision(&ctx, project, number).await?;
    let (on, model) = available(state).await?;
    if !on {
        return Err(Conflict::new(
            Cause::SuggestionsOff,
            "A model may not suggest checklist answers on this installation: a platform governor switches on \"checklist_ai_suggestions\" and the configured provider's integration.",
        )
        .into());
    }
    revision::require_status(
        &checklist,
        ChecklistStatus::Draft,
        Cause::NotDraft,
        "suggested on",
    )?;
    let items = checklist_store::items(&state.db, checklist.template_version_id).await?;
    let mut by_chapter = suggestible(&items);
    let asked: BTreeSet<String> = request
        .chapters
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|c| c.trim().to_uppercase())
        .collect();
    if asked.is_empty() {
        return Err(Failure::invalid(
            "Name the chapters a model is asked about (\"chapters\": V1 to V17).",
        ));
    }
    let mut chapters = Vec::new();
    for name in &asked {
        let lines = by_chapter.remove(name).ok_or_else(|| {
            Failure::invalid(format!(
                "Revision {} has no line a model may be asked about in chapter {name}: an ASVS identifier, measured by no rule.",
                checklist.revision
            ))
        })?;
        chapters.push(Chapter {
            name: name.clone(),
            lines,
        });
    }
    chapters.sort_by_key(|c| chapter_number(&c.name));
    let Some(_project_guard) = ProjectGuard::try_acquire(state, project.id) else {
        return Err(Conflict::new(
            Cause::SuggestionsRunning,
            "A request for suggestions is still running on this project: a model answers one at a time. Ask again once it ends.",
        )
        .into());
    };
    let Some(_slot) = state.work.owasp_reports.try_acquire_suggestion_slot() else {
        return Err(Conflict::new(
            Cause::SuggestionsRunning,
            "Too many suggestion requests are queued across projects: a model answers one at a time. Ask again once one ends.",
        )
        .into());
    };
    if store::running_on_project(&state.db, project.id).await? {
        return Err(Conflict::new(
            Cause::SuggestionsRunning,
            "A request for suggestions is still running on this project: a model answers one at a time. Ask again once it ends.",
        )
        .into());
    }
    let opened = opened_excerpts(state, project).await?;
    let sources: Vec<SourceRef> = opened.iter().map(|(s, _)| s.clone()).collect();
    let names: Vec<String> = chapters.iter().map(|c| c.name.clone()).collect();
    let now = state.clock.now();
    let id = store::insert_request(
        &state.db,
        &NewRequest {
            checklist_id: checklist.id,
            project_id: project.id,
            chapters: &names,
            sources: &sources,
            provider: model.provider.wire_name(),
            model: &model.model,
            prompt_version: &domain::prompt_version(),
            parameters: &domain::parameters(),
            requested_by: &actor.username,
            requested_by_id: actor.id,
            now,
        },
    )
    .await?;
    ctx.record(actor.record(
        AuditOperation::ChecklistSuggestionsRequested,
        format!("{}/{}", project.id, checklist.revision),
        format!(
            "Checklist of project \"{}\", revision {}: a model ({} {}, prompt sha256 {}) asked to suggest answers to chapters {} from the excerpts of {} repositor{} — request {id}.",
            project.name,
            checklist.revision,
            model.provider.wire_name(),
            model.model,
            &domain::prompt_version()[..12],
            names.join(", "),
            sources.len(),
            if sources.len() == 1 { "y" } else { "ies" }
        ),
    ))
    .await;
    let run = Run {
        state: state.clone(),
        request: id,
        checklist: checklist.id,
        resource: format!("{}/{}", project.id, checklist.revision),
        description: format!(
            "Checklist of project \"{}\", revision {}",
            project.name, checklist.revision
        ),
        chapters,
        sources: opened,
        project_guard: Some(_project_guard),
        slot: Some(_slot),
    };
    state.work.tasks.spawn(run.go());
    let row = store::request(&state.db, id)
        .await?
        .ok_or_else(|| Failure::defect(format!("Suggestion request {id} is gone.")))?;
    Ok(RequestView::from(&row))
}

/// Serializes starting a suggestion run per project within this `AppState`, closing the
/// `running_on_project` TOCTOU window before `opened_excerpts` and `insert_request`.
struct ProjectGuard {
    state: AppState,
    project_id: i64,
}

impl ProjectGuard {
    fn try_acquire(state: &AppState, project_id: i64) -> Option<Self> {
        if state
            .work
            .owasp_reports
            .try_acquire_suggestion_project(project_id)
        {
            Some(Self {
                state: state.clone(),
                project_id,
            })
        } else {
            None
        }
    }
}

impl Drop for ProjectGuard {
    fn drop(&mut self) {
        self.state
            .work
            .owasp_reports
            .release_suggestion_project(self.project_id);
    }
}

/// A request's run, in the background.
struct Run {
    state: AppState,
    request: i64,
    checklist: i64,
    resource: String,
    description: String,
    chapters: Vec<Chapter>,
    sources: Vec<(SourceRef, AsvsExcerpts)>,
    /// Released the moment the request is recorded as ended, not when the run's audit entry is written after it:
    /// held past the recorded end, a client that read "completed" and asked again was refused as still running.
    project_guard: Option<ProjectGuard>,
    /// Released with the guard, for the same reason: a run whose request is recorded as ended no longer
    /// takes one of the queue's places, so a full queue frees up as soon as a run ends.
    slot: Option<OwnedSemaphorePermit>,
}

impl Run {
    /// **Never fails**: a spawned task's error would vanish, so every outcome is recorded in the request.
    async fn go(mut self) {
        let _lane = self.state.work.owasp_reports.lane().await;
        let mut outcomes: BTreeMap<String, ChapterResult> = BTreeMap::new();
        let mut identity: Option<String> = None;
        let mut sent = Vec::new();
        for chapter in &self.chapters {
            let result = self.chapter(chapter, &mut identity, &mut sent).await;
            outcomes.insert(chapter.name.clone(), result);
            if let Err(failed) =
                store::record_outcomes(&self.state.db, self.request, &outcomes, identity.as_deref())
                    .await
            {
                tracing::warn!(request = self.request, error = %failed, "a suggestion request's outcome could not be recorded");
            }
        }
        let input = (!sent.is_empty()).then(|| sha256_hex(sent.join("\n")));
        let now = self.state.clock.now();
        if let Err(failed) = store::complete_request(
            &self.state.db,
            self.request,
            RequestStatus::Completed,
            input.as_deref(),
            now,
        )
        .await
        {
            tracing::warn!(request = self.request, error = %failed, "a suggestion request could not be completed");
        }
        drop(self.project_guard.take());
        drop(self.slot.take());
        let told = outcomes
            .iter()
            .map(|(c, r)| {
                format!(
                    "{c} {} ({} suggestion{})",
                    r.outcome,
                    r.suggestions,
                    if r.suggestions == 1 { "" } else { "s" }
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        self.state
            .audit
            .record(
                &self.state.db,
                Record::new(
                    AuditOperation::ChecklistSuggestionsCompleted,
                    self.resource.clone(),
                    format!(
                        "{}: suggestion request {} ended — {told}.",
                        self.description, self.request
                    ),
                ),
                now,
            )
            .await;
    }

    /// One chapter: asked, read, stored with its exchange — or recorded as why not.
    async fn chapter(
        &self,
        chapter: &Chapter,
        identity: &mut Option<String>,
        sent: &mut Vec<String>,
    ) -> ChapterResult {
        let sources: Vec<Source<'_>> = self
            .sources
            .iter()
            .filter_map(|(r, excerpts)| {
                excerpts.chapter(&chapter.name).map(|e| Source {
                    label: r.label.clone(),
                    repository_id: r.repository_id,
                    repository: r.repository.clone(),
                    scan_id: r.scan_id,
                    excerpts: e,
                })
            })
            .collect();
        if chapter.lines.is_empty() {
            return ChapterResult {
                outcome: ChapterOutcome::NothingToSuggest,
                suggestions: 0,
                error: None,
                exchange_sha256: None,
            };
        }
        if sources.is_empty() {
            // Nothing is sent: a suggestion built on no code would be the vacuous pass 0007 refuses.
            return ChapterResult {
                outcome: ChapterOutcome::NoExcerpts,
                suggestions: 0,
                error: None,
                exchange_sha256: None,
            };
        }
        // Read again per chapter: a governor switching the suggestions off stops what is not yet sent.
        let (on, model) = match available(&self.state).await {
            Ok(read) => read,
            Err(failed) => {
                tracing::warn!(error = %failed, "the model settings could not be read");
                return self
                    .failed(chapter, None, None, None, "the settings could not be read")
                    .await;
            }
        };
        let messages = domain::messages(&chapter.name, &chapter.lines, &sources);
        if !on {
            return self
                .failed(
                    chapter,
                    Some(&model),
                    None,
                    None,
                    "suggestions were switched off before this chapter was sent",
                )
                .await;
        }
        let exchanged = crate::ai::chat_fixed(
            &self.state,
            &model,
            &messages,
            (domain::TEMPERATURE, domain::SEED),
        )
        .await;
        sent.push(exchanged.request.to_string());
        if exchanged.identity.is_some() {
            identity.clone_from(&exchanged.identity);
        }
        let mut exchange = Exchange {
            chapter: chapter.name.clone(),
            prompt_version: domain::prompt_version(),
            prompt: domain::PROMPT.to_owned(),
            parameters: domain::parameters(),
            provider: model.provider.wire_name().to_owned(),
            model: model.model.clone(),
            model_identity: exchanged.identity.clone(),
            request: exchanged.request.clone(),
            response: exchanged.response.clone(),
            outcome: ChapterOutcome::Failed,
            error: None,
            parsed: None,
        };
        let text = match exchanged.outcome {
            Ok(text) => text,
            Err(failed) => {
                exchange.error = Some(failed.to_string());
                return self.keep(chapter, &exchange, &[]).await;
            }
        };
        match domain::parse(&text, &chapter.lines, &sources) {
            Ok(parsed) => {
                exchange.outcome = ChapterOutcome::Suggested;
                exchange.parsed = Some(parsed.clone());
                let rows: Vec<NewSuggestion<'_>> = parsed
                    .suggestions
                    .iter()
                    .map(|p| NewSuggestion {
                        item_id: p.item_id,
                        chapter: &chapter.name,
                        value: p.value.wire_name(),
                        rationale: &p.rationale,
                        citations: &p.citations,
                        citations_offered: i64::try_from(p.offered).unwrap_or(i64::MAX),
                        support: p.support.wire_name(),
                    })
                    .collect();
                self.keep(chapter, &exchange, &rows).await
            }
            Err(unparsable) => {
                exchange.error = Some(unparsable.to_string());
                self.keep(chapter, &exchange, &[]).await
            }
        }
    }

    /// A chapter that failed before anything was sent: its exchange states why.
    async fn failed(
        &self,
        chapter: &Chapter,
        model: Option<&vectispire_domain::ai::ModelSettings>,
        request: Option<serde_json::Value>,
        response: Option<String>,
        why: &str,
    ) -> ChapterResult {
        let exchange = Exchange {
            chapter: chapter.name.clone(),
            prompt_version: domain::prompt_version(),
            prompt: domain::PROMPT.to_owned(),
            parameters: domain::parameters(),
            provider: model
                .map(|m| m.provider.wire_name().to_owned())
                .unwrap_or_default(),
            model: model.map(|m| m.model.clone()).unwrap_or_default(),
            model_identity: None,
            request: request.unwrap_or(serde_json::Value::Null),
            response,
            outcome: ChapterOutcome::Failed,
            error: Some(why.to_owned()),
            parsed: None,
        };
        self.keep(chapter, &exchange, &[]).await
    }

    /// The exchange sealed and stored with the chapter's suggestions, in one transaction.
    async fn keep(
        &self,
        chapter: &Chapter,
        exchange: &Exchange,
        rows: &[NewSuggestion<'_>],
    ) -> ChapterResult {
        let plain = exchange.to_json();
        let sha256 = sha256_hex(&plain);
        let stored = match self
            .state
            .keys
            .seal(
                &plain,
                &Sealing::suggestion_exchange(self.request, &chapter.name),
            )
            .await
        {
            Ok(sealed) => store::store_chapter(
                &self.state.db,
                (self.request, self.checklist),
                &chapter.name,
                (&sha256, &sealed),
                rows,
                self.state.clock.now(),
            )
            .await
            .map_err(|e| e.to_string()),
            Err(failed) => Err(failed.to_string()),
        };
        match stored {
            Ok(()) => ChapterResult {
                outcome: exchange.outcome,
                suggestions: i64::try_from(rows.len()).unwrap_or(i64::MAX),
                error: exchange.error.clone(),
                exchange_sha256: Some(sha256),
            },
            // No exchange kept, no suggestion either: a suggestion is never stored without what it came from.
            Err(failed) => {
                tracing::warn!(request = self.request, chapter = %chapter.name, error = %failed,
                    "a chapter's exchange could not be kept; its suggestions are dropped");
                ChapterResult {
                    outcome: ChapterOutcome::Failed,
                    suggestions: 0,
                    error: Some("the exchange could not be kept".to_owned()),
                    exchange_sha256: None,
                }
            }
        }
    }
}

// ------------------------------------------------------------------------------------------ dismissing

/// `POST …/checklists/{revision}/suggestions/{suggestion_id}/dismissal`: a model's suggestion set aside by a
/// person — kept, dated and attributed, and no answer is written from it.
///
/// # Errors
/// 404 for a suggestion not of this revision; 409 for one dismissed already or a revision not a draft.
pub(crate) async fn dismiss(
    state: &AppState,
    actor: &Actor,
    project: &Project,
    (number, raw): (&str, &str),
) -> Outcome<SuggestionsView> {
    let ctx = Context::from(state);
    let checklist = require_revision(&ctx, project, number).await?;
    let id = vectispire_domain::checklists::decisions::path_id(raw, "suggestion")?;
    let suggestion = store::suggestion(&state.db, id)
        .await?
        .filter(|s| s.checklist_id == checklist.id)
        .ok_or_else(|| Failure::not_found(no_suggestion(checklist.revision, id)))?;
    revision::require_status(
        &checklist,
        ChecklistStatus::Draft,
        Cause::NotDraft,
        "answered and proven",
    )?;
    if !store::dismiss(
        &state.db,
        id,
        (&actor.username, actor.id),
        state.clock.now(),
    )
    .await?
    {
        return Err(Conflict::new(
            Cause::SuggestionDismissed,
            format!("Suggestion {id} was dismissed already."),
        )
        .into());
    }
    let key = checklist_store::item(&state.db, suggestion.item_id)
        .await?
        .map_or_else(|| suggestion.item_id.to_string(), |i| i.item_key);
    ctx.record(actor.record(
        AuditOperation::ChecklistSuggestionDismissed,
        format!("{}/{}", project.id, checklist.revision),
        format!(
            "Checklist of project \"{}\", revision {}, line {key}: the model's suggestion {id} ({}) dismissed.",
            project.name, checklist.revision, suggestion.value
        ),
    ))
    .await;
    view(state, project, number).await
}

/// A suggestion the revision does not have.
#[must_use]
pub(crate) fn no_suggestion(revision: i64, id: i64) -> String {
    format!("Revision {revision} has no suggestion {id}.")
}

// ------------------------------------------------------------------------------------------ the exchange

/// `GET …/checklists/{revision}/suggestion-requests/{request_id}/exchange`: the request and every chapter's
/// exchange as JSON, a manifest and its signature by the platform's key, in a zip — **source code**, so never
/// to a credential narrowed to some repositories (404), and each download audited with its reader.
///
/// # Errors
/// 404 for a request not of this revision, or a narrowed credential.
pub(crate) async fn export_exchange(
    state: &AppState,
    actor: &Actor,
    project: &Project,
    (number, raw): (&str, &str),
) -> Outcome<(String, Vec<u8>)> {
    let ctx = Context::from(state);
    if actor.narrowed_by_credential() {
        return Err(Failure::not_found(revision::PROJECT_NOT_FOUND));
    }
    let checklist = require_revision(&ctx, project, number).await?;
    let id = vectispire_domain::checklists::decisions::path_id(raw, "request")?;
    let request = store::request(&state.db, id)
        .await?
        .filter(|r| r.checklist_id == checklist.id)
        .ok_or_else(|| {
            Failure::not_found(format!(
                "Revision {} has no suggestion request {id}.",
                checklist.revision
            ))
        })?;
    let entries = exchange_entries(state, &request, None).await?;
    let (content, digest) = signed_zip(
        &ctx,
        entries,
        &[
            ("project", serde_json::json!(project.id)),
            ("revision", serde_json::json!(checklist.revision)),
            ("request", serde_json::json!(request.id)),
        ],
    )
    .await?;
    ctx.record(actor.record(
        AuditOperation::ChecklistSuggestionExchangeExported,
        format!("{}/{}", project.id, checklist.revision),
        format!(
            "Checklist of project \"{}\", revision {}: the model exchange of suggestion request {id} downloaded — source code — SHA-256 {digest}.",
            project.name, checklist.revision
        ),
    ))
    .await;
    Ok((
        format!(
            "checklist-{}-{}-suggestions-{id}.zip",
            project.id, checklist.revision
        ),
        content,
    ))
}

/// The request as JSON and each chapter's exchange opened, under `prefix`; only `chapters` when named.
pub(crate) async fn exchange_entries(
    state: &AppState,
    request: &RequestRow,
    chapters: Option<&BTreeSet<String>>,
) -> Outcome<Vec<(String, Vec<u8>)>> {
    let mut entries = vec![(
        format!("request-{}.json", request.id),
        serde_json::to_vec_pretty(&RequestView::from(request)).unwrap_or_default(),
    )];
    for exchange in store::exchanges(&state.db, request.id).await? {
        if chapters.is_some_and(|c| !c.contains(&exchange.chapter)) {
            continue;
        }
        let plain = state
            .keys
            .open(
                &exchange.sealed,
                &Sealing::suggestion_exchange(request.id, &exchange.chapter),
            )
            .await
            .into_plain()
            .ok_or_else(|| {
                Failure::defect(format!(
                    "The exchange of request {} chapter {} cannot be opened by any configured key.",
                    request.id, exchange.chapter
                ))
            })?;
        entries.push((
            format!("request-{}-{}.json", request.id, exchange.chapter),
            plain.expose().as_bytes().to_vec(),
        ));
    }
    Ok(entries)
}

/// The entries, a `manifest.json` naming each by size and SHA-256 with `fields`, and its detached signature,
/// zipped the same way every time; the zip and its SHA-256.
pub(crate) async fn signed_zip(
    ctx: &Context<'_>,
    entries: Vec<(String, Vec<u8>)>,
    fields: &[(&str, serde_json::Value)],
) -> Outcome<(Vec<u8>, String)> {
    use vectispire_domain::checklists::document_zip::{Entry, write};
    let key_id = ctx.signing.key_id(ctx.signing_store()).await?;
    let mut manifest = serde_json::Map::new();
    manifest.insert(
        "schema".to_owned(),
        serde_json::json!(vectispire_domain::checklists::document::SUGGESTIONS_SCHEMA),
    );
    manifest.insert("signingKeyId".to_owned(), serde_json::json!(key_id));
    for (name, value) in fields {
        manifest.insert((*name).to_owned(), value.clone());
    }
    manifest.insert(
        "productVersion".to_owned(),
        serde_json::json!(crate::checklist_document::PRODUCT_VERSION),
    );
    manifest.insert(
        "files".to_owned(),
        serde_json::Value::Array(
            entries
                .iter()
                .map(|(name, bytes)| {
                    serde_json::json!({"path": name, "size": bytes.len(), "sha256": sha256_hex(bytes)})
                })
                .collect(),
        ),
    );
    let manifest =
        serde_json::to_vec_pretty(&serde_json::Value::Object(manifest)).unwrap_or_default();
    let (signature, _) = ctx.signing.sign(ctx.signing_store(), &manifest).await?;
    let mut zipped: Vec<Entry> = entries.into_iter().map(|(n, b)| Entry::of(n, b)).collect();
    zipped.push(Entry::of("manifest.json", manifest));
    zipped.push(Entry::of("manifest.json.sig", signature.into_bytes()));
    let content = write(&zipped);
    let digest = sha256_hex(&content);
    Ok((content, digest))
}

/// What the document and the bundle say of an answer written from a suggestion: its model and prompt
/// version, and the digest of the exchange behind it (decision 0051 §3, §6) — by suggestion id.
/// Whether an answer keeps the model's value and rationale as they were — the one comparison the audit line,
/// the statement and the progress view make.
#[must_use]
pub(crate) fn as_suggested(
    suggestion: &domain::SuggestionRow,
    value: Option<vectispire_domain::checklists::answers::ChecklistAnswer>,
    comment: Option<&str>,
) -> bool {
    value.is_some()
        && suggestion.value.known().and_then(|v| v.answer()) == value
        && comment.map(str::trim) == Some(suggestion.rationale.trim())
}

pub(crate) async fn provenance(
    db: &vectispire_storage::Database,
    suggestion_ids: &[i64],
) -> vectispire_storage::Result<BTreeMap<i64, (domain::SuggestionRow, RequestRow)>> {
    let mut found = BTreeMap::new();
    for s in store::suggestions_by_id(db, suggestion_ids).await? {
        if let Some(request) = store::request(db, s.request_id).await? {
            found.insert(s.id, (s, request));
        }
    }
    Ok(found)
}
