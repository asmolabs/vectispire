//! A project's reports (decision 0035): the report plugins switched on for it, the runs, and the documents that
//! leave with the project's whole triaged state — a produced run's package, the signed export and the
//! CycloneDX-VEX. Angular's `project-reports`, every datum and gesture of it.
//!
//! **Only for a reader who sees the whole project**, images included: the report routes answer 404 otherwise, so
//! the page says why rather than drawing a section of refusals.
//!
//! **Who does what, as the server decides it.** A security lead switches a plugin on and off. Accounts that may
//! act and auditors request a report and take the export ([`may_export`]); the platform governor, who acts on
//! nothing a project holds, does neither — the button stays, disabled, with the reason, so that nobody goes
//! looking for a permission. Anybody here reads the runs and downloads a produced document.
//!
//! **A file is read with the session, then handed to the browser to save**: a link to the route would carry no
//! session.
//!
//! **A run under way is followed**, as Angular followed it: the list is read again every [`POLL_MILLIS`] while a
//! run is queued or running, and no longer once none is — the wait paused while the tab is hidden, picked up
//! within a second of its return ([`crate::timer`]). Each change of a run's state is said in a polite live region,
//! so a screen reader hears "produced" without the table being read again. The list is also read on request and
//! after every gesture.

use super::failure_text;
use super::project_checklist::{DownloadHref, save_href};
use super::table::{SortHeader, SortKey, TablePager, use_table};
use super::words::minute;
use super::{Load, Loaded, LoadedValue, use_api};
use crate::api::{Api, ApiFailure};
use crate::i18n::projects::ProjectWords;
use crate::i18n::{Lang, fill};
use crate::session::{Bearer, use_session};
use crate::timer::{page_hidden, sleep};
use dioxus::prelude::*;
use std::collections::BTreeSet;
use vectispire_contracts::project_export::may_export;
use vectispire_contracts::report_plugins::{ReportPluginActivationView, ReportPluginView};
use vectispire_contracts::report_runs::{RunReason, RunState, RunView};
use vectispire_contracts::role::Role;

/// Where the commands that verify a package are written, in the reader's language of the user guide.
#[must_use]
pub(super) const fn verify_doc(lang: Lang) -> &'static str {
    match lang {
        Lang::En => {
            "https://asmolabs.github.io/vectispire/administration/report-plugins/#the-document-and-how-to-verify-it"
        }
        Lang::Fr => {
            "https://asmolabs.github.io/vectispire/fr/administration/report-plugins/#le-document-et-comment-le-verifier"
        }
    }
}

/// A run's state in words; one this version does not know is shown as sent.
#[must_use]
pub fn state_words(lang: Lang, state: &str) -> String {
    match RunState::from_wire(state) {
        Some(RunState::Pending) => ProjectWords::StatePending.get(lang).to_owned(),
        Some(RunState::Running) => ProjectWords::StateRunning.get(lang).to_owned(),
        Some(RunState::Produced) => ProjectWords::StateProduced.get(lang).to_owned(),
        Some(RunState::Failed) => ProjectWords::StateFailed.get(lang).to_owned(),
        Some(RunState::Refused) => ProjectWords::StateRefused.get(lang).to_owned(),
        None => state.to_owned(),
    }
}

/// The tag a state wears: the colour repeats the word, never replaces it.
#[must_use]
pub(super) fn state_class(state: &str) -> &'static str {
    match RunState::from_wire(state) {
        Some(RunState::Produced) => "tag scan-completed",
        Some(RunState::Pending | RunState::Running) => "tag scan-pending",
        Some(RunState::Failed | RunState::Refused) => "tag scan-failed",
        None => "tag",
    }
}

/// Why a run ended without producing — never a key path, never an empty cell: a reason this client does not
/// know is shown as sent.
#[must_use]
pub fn reason_words(lang: Lang, run: &RunView) -> Option<String> {
    let reason = run.reason.as_deref()?;
    let word = match RunReason::from_wire(reason) {
        None => return Some(reason.to_owned()),
        Some(RunReason::ExitCode) => {
            return Some(fill(
                ProjectWords::ReasonExitCode.get(lang),
                &[(
                    "code",
                    &run.exit_code
                        .map_or_else(|| "—".to_owned(), |c| c.to_string()),
                )],
            ));
        }
        Some(RunReason::Unsigned) => ProjectWords::ReasonUnsigned,
        Some(RunReason::SignatureUnverified) => ProjectWords::ReasonSignatureUnverified,
        Some(RunReason::RegistryAuthenticationRequired) => {
            ProjectWords::ReasonRegistryAuthentication
        }
        Some(RunReason::ExportSchemaUnavailable) => ProjectWords::ReasonExportSchemaUnavailable,
        Some(RunReason::OutputRefused) => ProjectWords::ReasonOutputRefused,
        Some(RunReason::Timeout) => ProjectWords::ReasonTimeout,
        Some(RunReason::OutputFull) => ProjectWords::ReasonOutputFull,
        Some(RunReason::OutputMissing) => ProjectWords::ReasonOutputMissing,
        Some(RunReason::OutputNotRegular) => ProjectWords::ReasonOutputNotRegular,
        Some(RunReason::ExportTooLarge) => ProjectWords::ReasonExportTooLarge,
        Some(RunReason::RequesterNotAllowed) => ProjectWords::ReasonRequesterNotAllowed,
        Some(RunReason::PluginUnavailable) => ProjectWords::ReasonPluginUnavailable,
        Some(RunReason::ExecutorLost) => ProjectWords::ReasonExecutorLost,
        Some(RunReason::ExecutorUnavailable) => ProjectWords::ReasonExecutorUnavailable,
        Some(RunReason::ExecutorError) => ProjectWords::ReasonExecutorError,
    };
    Some(word.get(lang).to_owned())
}

/// The document's kind as its extension, from the media type the manifest declares.
#[must_use]
pub(super) fn extension(media_type: Option<&str>) -> String {
    match media_type {
        Some("application/pdf") => "PDF".to_owned(),
        Some("text/csv") => "CSV".to_owned(),
        Some("text/html") => "HTML".to_owned(),
        Some("application/json") => "JSON".to_owned(),
        Some("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet") => {
            "XLSX".to_owned()
        }
        Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document") => {
            "DOCX".to_owned()
        }
        Some(other) => other.to_owned(),
        None => String::new(),
    }
}

/// A size as a reader says it, in binary units.
#[must_use]
pub fn size_words(lang: Lang, bytes: Option<i64>) -> String {
    let Some(bytes) = bytes else {
        return "—".to_owned();
    };
    #[allow(clippy::cast_precision_loss)]
    let decimal = |value: f64| {
        let text = format!("{value:.1}");
        match lang {
            Lang::En => text,
            Lang::Fr => text.replace('.', ","),
        }
    };
    if bytes < 1024 {
        fill(
            ProjectWords::SizeBytes.get(lang),
            &[("n", &bytes.to_string())],
        )
    } else if bytes < 1024 * 1024 {
        #[allow(clippy::cast_precision_loss)]
        let n = decimal(bytes as f64 / 1024.0);
        fill(ProjectWords::SizeKib.get(lang), &[("n", &n)])
    } else {
        #[allow(clippy::cast_precision_loss)]
        let n = decimal(bytes as f64 / (1024.0 * 1024.0));
        fill(ProjectWords::SizeMib.get(lang), &[("n", &n)])
    }
}

/// The plugins a run is under way for: a second request is a 409 the button need not invite.
#[must_use]
pub fn busy_plugins(runs: &[RunView]) -> BTreeSet<String> {
    runs.iter()
        .filter(|run| RunState::from_wire(&run.state).is_some_and(|s| !s.ended()))
        .map(|run| run.plugin_id.clone())
        .collect()
}

/// How long the list waits before it is read again while a run is under way — Angular's five seconds.
pub const POLL_MILLIS: i32 = 5_000;

/// How often a hidden tab is looked at again: its return picks the reading up within this, not a whole period.
const HIDDEN_RECHECK_MILLIS: i32 = 1_000;

/// Whether the list is followed: some run is queued or running. A state this version does not know is not
/// followed — it may never end, and a timer that never stops is worse than a reload button.
#[must_use]
pub fn under_way(runs: &[RunView]) -> bool {
    !busy_plugins(runs).is_empty()
}

/// What changed between two readings of the list, one sentence a run: a run whose state moved, and a run that
/// was not there before. Nothing for the first reading — the table says it — and nothing for a run that left.
#[must_use]
pub fn run_changes(
    lang: Lang,
    before: &[RunView],
    after: &[RunView],
    activations: &[ReportPluginActivationView],
) -> Vec<String> {
    after
        .iter()
        .filter(|run| {
            before
                .iter()
                .find(|old| old.id == run.id)
                .is_none_or(|old| old.state != run.state)
        })
        .map(|run| {
            fill(
                ProjectWords::RunChanged.get(lang),
                &[
                    ("id", &run.id.to_string()),
                    ("name", &plugin_name(activations, &run.plugin_id)),
                    ("state", &state_words(lang, &run.state)),
                ],
            )
        })
        .collect()
}

/// What a security lead may switch on: approved — the server refuses the others — and not on already. A disabled
/// plugin is offered: switching it on is remembered for when the governor enables it.
#[must_use]
pub fn activatable(
    registry: &[ReportPluginView],
    activations: &[ReportPluginActivationView],
) -> Vec<(String, String)> {
    let on: BTreeSet<&str> = activations.iter().map(|a| a.plugin_id.as_str()).collect();
    registry
        .iter()
        .filter(|plugin| plugin.approved_digest.is_some() && !on.contains(plugin.id.as_str()))
        .map(|plugin| {
            (
                plugin.id.clone(),
                format!("{} ({})", plugin.name, plugin.id),
            )
        })
        .collect()
}

/// A refusal of the report routes in the reader's words: a conflict by its code, a 404 as the absence it is.
#[must_use]
pub(super) fn refusal_words(lang: Lang, failure: &ApiFailure, fallback: ProjectWords) -> String {
    let conflict = match failure.code.as_deref() {
        Some("report-plugin-disabled") => Some(ProjectWords::ConflictDisabled),
        Some("report-plugin-not-approved") => Some(ProjectWords::ConflictNotApproved),
        Some("report-run-in-progress") => Some(ProjectWords::ConflictRunInProgress),
        Some("report-executor-unavailable") => Some(ProjectWords::ConflictExecutorUnavailable),
        _ => None,
    };
    if let Some(word) = conflict {
        return word.get(lang).to_owned();
    }
    if failure.status == 404 {
        return ProjectWords::ReportsErrorNotFound.get(lang).to_owned();
    }
    if failure.status == 0 || failure.code.is_some() {
        return failure_text(lang, failure);
    }
    format!("{} {}", fallback.get(lang), failure.detail)
}

/// The name a run's plugin is shown by: the activation's when the plugin is still on, its id otherwise.
fn plugin_name(activations: &[ReportPluginActivationView], plugin: &str) -> String {
    activations
        .iter()
        .find(|a| a.plugin_id == plugin)
        .and_then(|a| a.plugin_name.clone())
        .unwrap_or_else(|| plugin.to_owned())
}

/// The runs, newest first, each with its provenance, its state and, once produced, its document — a pure
/// component.
#[component]
pub fn ReportRunsTable(
    lang: Lang,
    runs: Vec<RunView>,
    activations: Vec<ReportPluginActivationView>,
    busy: Option<i64>,
    on_download: EventHandler<RunView>,
) -> Element {
    let l = lang;
    let dash = || "—".to_owned();
    let table = use_table();
    let total = runs.len();
    let runs = table.arrange(&runs, |run, column| match column {
        "state" => SortKey::text(&state_words(l, &run.state)),
        "requested" => SortKey::instant(Some(run.requested_at)),
        _ => SortKey::text(&plugin_name(&activations, &run.plugin_id)),
    });
    rsx! {
        table { class: "report-runs",
            thead { tr {
                SortHeader { table, column: "plugin", label: ProjectWords::ColPlugin.get(l) }
                SortHeader { table, column: "state", label: ProjectWords::ColState.get(l) }
                SortHeader { table, column: "requested", label: ProjectWords::ColRequested.get(l) }
                th { {ProjectWords::ColDocument.get(l)} }
            } }
            tbody {
                if runs.is_empty() {
                    tr { td { colspan: "4", class: "muted", {ProjectWords::NoRuns.get(l)} } }
                }
                for run in runs.iter() {
                    {
                        let name = plugin_name(&activations, &run.plugin_id);
                        let produced = RunState::from_wire(&run.state) == Some(RunState::Produced);
                        let signer = run.signer_identity.clone().or_else(|| run.signer_key_sha256.clone()).unwrap_or_else(dash);
                        let export = match (&run.export_sha256, &run.export_schema_version) {
                            (Some(sha), Some(version)) => format!("{sha} ({version})"),
                            (Some(sha), None) => sha.clone(),
                            _ => dash(),
                        };
                        let row = run.clone();
                        rsx! {
                            tr { key: "{run.id}",
                                td {
                                    strong { "{name}" }
                                    details {
                                        summary { {ProjectWords::Provenance.get(l)} }
                                        dl { class: "provenance",
                                            dt { {ProjectWords::FieldManifest.get(l)} } dd { code { {run.manifest_digest.clone().unwrap_or_else(dash)} } }
                                            dt { {ProjectWords::FieldImage.get(l)} } dd { code { {run.image_digest.clone().unwrap_or_else(dash)} } }
                                            dt { {ProjectWords::FieldSigner.get(l)} } dd { code { "{signer}" } }
                                            dt { {ProjectWords::FieldExport.get(l)} } dd { code { "{export}" } }
                                            dt { {ProjectWords::FieldOutput.get(l)} } dd { code { {run.output_sha256.clone().unwrap_or_else(dash)} } }
                                            dt { {ProjectWords::FieldPackage.get(l)} } dd { code { {run.package_sha256.clone().unwrap_or_else(dash)} } }
                                            dt { {ProjectWords::FieldKey.get(l)} } dd { code { {run.signing_key_id.clone().unwrap_or_else(dash)} } }
                                        }
                                    }
                                }
                                td {
                                    span { class: state_class(&run.state), {state_words(l, &run.state)} }
                                    if let Some(reason) = reason_words(l, run) { br {} small { "{reason}" } }
                                    if let Some(detail) = &run.detail { br {} small { class: "muted", "{detail}" } }
                                }
                                td {
                                    "{run.requested_by}"
                                    br {}
                                    small { class: "muted", {minute(run.requested_at)} }
                                }
                                td {
                                    if produced {
                                        // Decision 0035 §4: a withdrawn manifest's document is still downloadable —
                                        // evidence of what was handed out — and says, before the click, that it no
                                        // longer stands.
                                        if let Some(at) = run.withdrawn_at {
                                            p { class: "warning",
                                                span { class: "tag danger", {ProjectWords::WithdrawnTag.get(l)} } " "
                                                {fill(ProjectWords::WithdrawnSince.get(l), &[
                                                    ("date", &minute(at)),
                                                    ("who", run.withdrawn_by.as_deref().unwrap_or("—")),
                                                ])}
                                                if let Some(why) = &run.withdrawal_justification { br {} small { "{why}" } }
                                            }
                                        }
                                        button { r#type: "button",
                                            disabled: busy == Some(run.id),
                                            aria_label: fill(ProjectWords::AriaDownload.get(l), &[("id", &run.id.to_string()), ("name", &name)]),
                                            onclick: move |_| on_download.call(row.clone()),
                                            {ProjectWords::DownloadBtn.get(l)}
                                        }
                                        br {}
                                        small { class: "muted",
                                            {extension(run.output_media_type.as_deref())} " · " {size_words(l, run.output_size)}
                                        }
                                    } else {
                                        span { class: "muted", "—" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        TablePager { lang: l, table, total }
    }
}

/// Whether the list is being followed, said, and the polite live region its changes are announced in — a pure
/// component. The region is there from the first render, empty until a change: one added with its text is not
/// read by every screen reader.
#[component]
pub fn RunsFollow(lang: Lang, following: bool, changes: String) -> Element {
    rsx! {
        if following { p { class: "hint", {ProjectWords::RunsAutoRefresh.get(lang)} } }
        p { class: "visually-hidden", aria_live: "polite", "{changes}" }
    }
}

/// A file read and ready to save, or being read.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Saving {
    Preparing(String),
    Ready { file: String, href: DownloadHref },
}

#[component]
pub fn ProjectReports(lang: Lang, project: i64, partial: bool) -> Element {
    let l = lang;
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session());
    let role = session().map(|s| s.role());
    let leads = role.is_some_and(Role::can_write_governance);
    let may_request = role.is_some_and(may_export);
    let activations = use_api(move |api, token| async move {
        if partial {
            Ok(Vec::new())
        } else {
            api.project_report_plugins(&token, project).await
        }
    });
    let mut runs = use_api(move |api, token| async move {
        if partial {
            Ok(Vec::new())
        } else {
            api.project_reports(&token, project).await
        }
    });
    // Governance reading, a security lead's: surfaced through `Loaded::of`, never shown as "none left".
    let registry = use_api(move |api, token| async move {
        if leads && !partial {
            api.report_plugins(&token).await
        } else {
            Ok(Vec::new())
        }
    });
    let mut error = use_signal(|| None::<String>);
    let notice = use_signal(|| None::<String>);
    let mut withdrawn_notice = use_signal(|| None::<String>);
    let mut busy = use_signal(|| None::<String>);
    let mut saving = use_signal(|| None::<Saving>);
    // The last reading, to tell what changed; `None` until the first, which announces nothing.
    let mut seen = use_signal(|| None::<Vec<RunView>>);
    let mut changes = use_signal(String::new);
    use_effect(move || {
        let Some(now) = runs.loaded() else {
            return;
        };
        let before = seen.peek().clone();
        if let Some(before) = before {
            let said = run_changes(l, &before, &now, &activations.loaded().unwrap_or_default());
            if !said.is_empty() {
                changes.set(said.join(" "));
            }
        }
        seen.set(Some(now));
    });
    // Each reading of the list cancels the wait in flight and, while a run is under way, starts the next: one
    // timer at most, whoever read the list last — this, the reload button or a gesture. A task, not a resource:
    // it reads nothing, it only asks `runs` to read again.
    let mut wait = use_signal(|| None::<dioxus::core::Task>);
    use_effect(move || {
        let follow = runs.loaded().is_some_and(|list| under_way(&list));
        if let Some(task) = wait.write().take() {
            task.cancel();
        }
        if follow {
            wait.set(Some(spawn(async move {
                sleep(POLL_MILLIS).await;
                while page_hidden() {
                    sleep(HIDDEN_RECHECK_MILLIS).await;
                }
                runs.restart();
            })));
        }
    });

    if partial {
        return rsx! {
            section { class: "card", aria_labelledby: "project-reports-heading",
                h2 { id: "project-reports-heading", {ProjectWords::ReportsTitle.get(l)} }
                p { class: "notice", {ProjectWords::ReportsPartial.get(l)} }
            }
        };
    }

    let activations_now = activations.loaded().unwrap_or_default();
    let runs_now = runs.loaded().unwrap_or_default();
    let under_way = busy_plugins(&runs_now);

    let download = {
        let api = api.clone();
        move |run: RunView| {
            let api = api.clone();
            busy.set(Some(format!("download:{}", run.id)));
            error.set(None);
            withdrawn_notice.set(None);
            let file = format!("report-{}-{}.zip", run.id, run.plugin_id);
            spawn(async move {
                match api.report_document(&token(), project, run.id).await {
                    Ok(package) => {
                        saving.set(Some(Saving::Ready {
                            file,
                            href: save_href(&package.bytes),
                        }));
                        // The header is the server's word at the instant of the download; the row may predate a
                        // withdrawal, in which case the runs are read again to show its date and reason.
                        if package.withdrawn {
                            withdrawn_notice.set(Some(
                                match (run.withdrawn_at, &run.withdrawal_justification) {
                                    (Some(at), why) => fill(
                                        ProjectWords::WithdrawnDownloadSince.get(l),
                                        &[
                                            ("date", &minute(at)),
                                            ("reason", why.as_deref().unwrap_or("—")),
                                        ],
                                    ),
                                    (None, _) => ProjectWords::WithdrawnDownload.get(l).to_owned(),
                                },
                            ));
                            if run.withdrawn_at.is_none() {
                                runs.restart();
                            }
                        }
                    }
                    Err(refused) => error.set(Some(if refused.failure.status == 404 {
                        ProjectWords::ErrorDocumentGone.get(l).to_owned()
                    } else {
                        format!(
                            "{} {}",
                            ProjectWords::ErrorDownload.get(l),
                            failure_text(l, &refused.failure)
                        )
                    })),
                }
                busy.set(None);
            });
        }
    };

    let busy_now = busy();
    let downloading = busy_now
        .as_deref()
        .and_then(|b| b.strip_prefix("download:"))
        .and_then(|id| id.parse().ok());
    rsx! {
        section { class: "project-reports", aria_labelledby: "project-reports-heading",
            h2 { id: "project-reports-heading", {ProjectWords::ReportsTitle.get(l)} }
            if let Some(message) = error() { p { class: "error", role: "alert", "{message}" } }
            if let Some(message) = withdrawn_notice() { p { class: "warning", role: "status", "{message}" } }
            if let Some(message) = notice() { p { class: "notice", role: "status", "{message}" } }
            match saving() {
                None => rsx! {},
                Some(Saving::Preparing(file)) => rsx! { p { class: "muted", role: "status", {fill(ProjectWords::Preparing.get(l), &[("file", &file)])} } },
                Some(Saving::Ready { file, href }) => rsx! {
                    p { class: "download", a { href: "{href}", download: "{file}", {fill(ProjectWords::SaveFile.get(l), &[("file", &file)])} } }
                },
            }

            ExportCard { lang: l, project, may_request, saving, error }
            PluginsCard { lang: l, project, leads, may_request, activations, registry, runs, under_way: under_way.clone(), busy, error, notice }
            div { class: "card",
                div { class: "card-head",
                    h3 { {ProjectWords::RunsTitle.get(l)} }
                    button { r#type: "button", class: "link", onclick: move |_| runs.restart(), {ProjectWords::RunsReload.get(l)} }
                }
                RunsFollow { lang: l, following: !under_way.is_empty(), changes: changes() }
                {Loaded::of(l, runs).lead(ProjectWords::ReportsErrorLoad.get(l)).show(|list| rsx! {
                    ReportRunsTable { lang: l, runs: list.clone(), activations: activations_now.clone(), busy: downloading,
                        on_download: download.clone() }
                })}
            }
            PackageCard { lang: l }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_size_is_said_in_binary_units_and_the_readers_decimals() {
        assert_eq!(size_words(Lang::En, Some(512)), "512 B");
        assert_eq!(size_words(Lang::En, Some(1536)), "1.5 KiB");
        assert_eq!(size_words(Lang::Fr, Some(3 * 1024 * 1024 / 2)), "1,5 Mio");
        assert_eq!(size_words(Lang::Fr, None), "—");
    }

    #[test]
    fn a_media_type_reads_as_its_extension_and_an_unknown_one_as_sent() {
        assert_eq!(extension(Some("application/pdf")), "PDF");
        assert_eq!(extension(Some("text/csv")), "CSV");
        assert_eq!(
            extension(Some("application/x-made-up")),
            "application/x-made-up"
        );
        assert_eq!(extension(None), "");
    }

    #[test]
    fn an_unknown_state_or_reason_is_shown_as_sent() {
        assert_eq!(state_words(Lang::Fr, "produced"), "Produit");
        assert_eq!(
            state_words(Lang::En, "queued-somewhere"),
            "queued-somewhere"
        );
    }
}

/// The project's export and its CycloneDX VEX: each read with the session, then offered to save.
#[component]
fn ExportCard(
    lang: Lang,
    project: i64,
    may_request: bool,
    saving: Signal<Option<Saving>>,
    error: Signal<Option<String>>,
) -> Element {
    let l = lang;
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session());
    // The three files a reader takes: each read with the session, then offered to save.
    let take = {
        let api = api.clone();
        move |(what, file): (&'static str, String)| {
            let api = api.clone();
            error.set(None);
            saving.set(Some(Saving::Preparing(file.clone())));
            spawn(async move {
                let read = match what {
                    "export" => api.project_export(&token(), project).await,
                    _ => api.project_cyclonedx(&token(), project).await,
                };
                match read {
                    Ok(bytes) => saving.set(Some(Saving::Ready {
                        file,
                        href: save_href(&bytes),
                    })),
                    Err(refused) => {
                        saving.set(None);
                        let failure = &refused.failure;
                        error.set(Some(match (what, failure.status) {
                            ("export", 409) => ProjectWords::ErrorExportTooLarge.get(l).to_owned(),
                            (_, 404) => ProjectWords::ReportsErrorNotFound.get(l).to_owned(),
                            ("export", _) => format!(
                                "{} {}",
                                ProjectWords::ErrorExport.get(l),
                                failure_text(l, failure)
                            ),
                            _ => format!(
                                "{} {}",
                                ProjectWords::ErrorCyclonedx.get(l),
                                failure_text(l, failure)
                            ),
                        }));
                    }
                }
            });
        }
    };

    let preparing = matches!(saving(), Some(Saving::Preparing(_)));
    let export_file = format!("vectispire-project-{project}-export.zip");
    let vex_file = format!("vectispire-project-{project}.cyclonedx-vex.json");
    rsx! {
    div { class: "card",
        h3 { {ProjectWords::ExportTitle.get(l)} }
        p { class: "muted", {ProjectWords::ExportExplain.get(l)} }
        div { class: "actions",
            button { r#type: "button", disabled: !may_request || preparing,
                onclick: { let mut take = take.clone(); let file = export_file.clone(); move |_| take(("export", file.clone())) },
                {ProjectWords::ExportBtn.get(l)}
            }
            button { r#type: "button", disabled: preparing,
                onclick: { let mut take = take.clone(); let file = vex_file.clone(); move |_| take(("vex", file.clone())) },
                {ProjectWords::CyclonedxBtn.get(l)}
            }
        }
        p { class: "hint", {ProjectWords::CyclonedxExplain.get(l)} }
        if !may_request { p { class: "hint", {ProjectWords::NotAllowed.get(l)} } }
    }
    }
}

/// The report plugins active on the project — a run requested of one, one switched off — and, for a security
/// lead, one of the registry's switched on.
#[component]
#[allow(clippy::too_many_arguments)]
fn PluginsCard(
    lang: Lang,
    project: i64,
    leads: bool,
    may_request: bool,
    activations: Load<Vec<ReportPluginActivationView>>,
    registry: Load<Vec<ReportPluginView>>,
    runs: Load<Vec<RunView>>,
    under_way: BTreeSet<String>,
    busy: Signal<Option<String>>,
    error: Signal<Option<String>>,
    notice: Signal<Option<String>>,
) -> Element {
    let l = lang;
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session());
    let mut to_activate = use_signal(String::new);
    let activations_now = activations.loaded().unwrap_or_default();
    let request = {
        let api = api.clone();
        move |activation: ReportPluginActivationView| {
            let api = api.clone();
            let name = activation
                .plugin_name
                .clone()
                .unwrap_or_else(|| activation.plugin_id.clone());
            busy.set(Some(format!("request:{}", activation.plugin_id)));
            error.set(None);
            notice.set(None);
            spawn(async move {
                match api
                    .request_report(&token(), project, &activation.plugin_id)
                    .await
                {
                    Ok(_) => {
                        notice.set(Some(fill(
                            ProjectWords::RequestedNotice.get(l),
                            &[("name", &name)],
                        )));
                        runs.restart();
                    }
                    Err(failure) => {
                        // A plugin switched off since the page loaded answers 404: said as such, not as a lost project.
                        error.set(Some(if failure.status == 404 {
                            fill(ProjectWords::ErrorNotActivated.get(l), &[("name", &name)])
                        } else {
                            refusal_words(l, &failure, ProjectWords::ErrorRequest)
                        }));
                        // A run in progress the page did not know of: show it.
                        if failure.code.as_deref() == Some("report-run-in-progress") {
                            runs.restart();
                        }
                    }
                }
                busy.set(None);
            });
        }
    };

    let deactivate = {
        let api = api.clone();
        move |activation: ReportPluginActivationView| {
            let api = api.clone();
            let name = activation
                .plugin_name
                .clone()
                .unwrap_or_else(|| activation.plugin_id.clone());
            busy.set(Some(format!("deactivate:{}", activation.plugin_id)));
            error.set(None);
            spawn(async move {
                match api
                    .deactivate_report_plugin(&token(), project, &activation.plugin_id)
                    .await
                {
                    Ok(()) => {
                        notice.set(Some(fill(
                            ProjectWords::DeactivatedNotice.get(l),
                            &[("name", &name)],
                        )));
                        activations.restart();
                    }
                    Err(failure) => error.set(Some(refusal_words(
                        l,
                        &failure,
                        ProjectWords::ErrorDeactivate,
                    ))),
                }
                busy.set(None);
            });
        }
    };

    let activate = {
        let api = api.clone();
        move |_| {
            let plugin = to_activate();
            if plugin.is_empty() {
                return;
            }
            let api = api.clone();
            busy.set(Some(format!("activate:{plugin}")));
            error.set(None);
            spawn(async move {
                match api.activate_report_plugin(&token(), project, &plugin).await {
                    Ok(activation) => {
                        to_activate.set(String::new());
                        let name = activation.plugin_name.clone().unwrap_or(plugin);
                        notice.set(Some(fill(
                            ProjectWords::ActivatedNotice.get(l),
                            &[("name", &name)],
                        )));
                        activations.restart();
                    }
                    Err(failure) => error.set(Some(refusal_words(
                        l,
                        &failure,
                        ProjectWords::ErrorActivate,
                    ))),
                }
                busy.set(None);
            });
        }
    };

    let busy_now = busy();
    rsx! {
    div { class: "card",
        h3 { {ProjectWords::PluginsTitle.get(l)} }
        {Loaded::of(l, activations).lead(ProjectWords::ReportsErrorLoad.get(l)).show(|list| rsx! {
            if list.is_empty() { p { class: "muted", {ProjectWords::NoActivations.get(l)} } }
            ul { class: "report-activations",
                for activation in list.iter() {
                    {
                        let name = activation.plugin_name.clone().unwrap_or_else(|| activation.plugin_id.clone());
                        let id = activation.plugin_id.clone();
                        let (asked, off) = (activation.clone(), activation.clone());
                        rsx! {
                            li { key: "{id}",
                                strong { "{name}" } " " small { class: "muted", code { "({id})" } }
                                br {}
                                small { class: "muted",
                                    {fill(ProjectWords::ActivatedBy.get(l), &[("who", &activation.activated_by)])} " " {minute(activation.activated_at)}
                                }
                                div { class: "actions",
                                    button { r#type: "button",
                                        disabled: !may_request || under_way.contains(&id) || busy_now.is_some(),
                                        aria_label: fill(ProjectWords::AriaRequest.get(l), &[("name", &name)]),
                                        onclick: { let mut request = request.clone(); move |_| request(asked.clone()) },
                                        {ProjectWords::RequestBtn.get(l)}
                                    }
                                    if leads {
                                        button { r#type: "button",
                                            disabled: busy_now.is_some(),
                                            aria_label: fill(ProjectWords::AriaDeactivate.get(l), &[("name", &name)]),
                                            onclick: { let mut deactivate = deactivate.clone(); move |_| deactivate(off.clone()) },
                                            {ProjectWords::DeactivateBtn.get(l)}
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if !may_request {
                p { class: "hint", {ProjectWords::NotAllowed.get(l)} }
            } else if !under_way.is_empty() {
                p { class: "hint", {ProjectWords::OneAtATime.get(l)} }
            }
        })}
        if leads {
            {Loaded::of(l, registry).lead(ProjectWords::RegistryErrorLoad.get(l)).show(|plugins| {
                let offered = activatable(plugins, &activations_now);
                rsx! {
                    div { class: "filters",
                        label { {ProjectWords::ActivateLabel.get(l)} " "
                            select { value: "{to_activate}", onchange: move |e| to_activate.set(e.value()),
                                option { value: "", {if offered.is_empty() { ProjectWords::ActivateNone } else { ProjectWords::ActivatePlaceholder }.get(l)} }
                                for (id, label) in offered.iter() { option { key: "{id}", value: "{id}", "{label}" } }
                            }
                        }
                        button { r#type: "button", disabled: to_activate().is_empty() || busy_now.is_some(), onclick: activate.clone(),
                            {ProjectWords::ActivateBtn.get(l)}
                        }
                    }
                }
            })}
        }
    }
    }
}

/// What a report package holds and how to verify it — a pure component.
#[component]
fn PackageCard(lang: Lang) -> Element {
    let l = lang;
    rsx! {
    div { class: "card",
        h3 { {ProjectWords::PackageTitle.get(l)} }
        ul {
            li { {ProjectWords::PackageFile.get(l)} }
            li { {ProjectWords::PackageSig.get(l)} }
            li { {ProjectWords::PackageProvenance.get(l)} }
        }
        p { {ProjectWords::PackageClaim.get(l)} }
        p { a { href: verify_doc(l), target: "_blank", rel: "noopener noreferrer", {ProjectWords::VerifyLink.get(l)} } }
    }
    }
}
