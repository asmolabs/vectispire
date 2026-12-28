//! The forge connections (`/forge-connections`, administrators): what the Angular connections, discovery and
//! import screens let one do, on one page — connect a GitHub or a GitLab with a read-only token, see what the
//! forge said of it, discover its repositories, tick a selection, preview the import and apply it.
//!
//! **The token is typed once**: it lives in the form's field until the form is sent, is emptied then whatever
//! the answer, and no answer carries it back. **The selection is the screen's**: a set of forge ids it holds
//! and sends with each gesture, so what is imported is what was ticked.

use super::admin::{Confirm, Dialog};
use super::failure_text;
use super::table::{SortHeader, SortKey, TablePager, use_table};
use super::words::day;
use super::{Loaded, use_api};
use crate::api::{Api, ApiFailure};
use crate::app::use_lang;
use crate::i18n::integrations::Words;
use crate::i18n::{Lang, fill};
use crate::session::Bearer;
use crate::session::use_session;
use dioxus::prelude::*;
use uuid::Uuid;
use vectispire_contracts::forges::branches::DEFAULT_WORD;
use vectispire_contracts::forges::discovery::{DiscoveryState, ForgeDiscoveryView};
use vectispire_contracts::forges::selection::{
    ForgeCandidate, ForgeCandidatePage, ForgeImportPreview, ImportRequest, ImportSchedule,
    ImportSkip, Judged, SelectionChange, SelectionFilters,
};
use vectispire_contracts::forges::{
    ConnectionState, ForgeConnectionChange, ForgeConnectionRequest, ForgeConnectionView,
};
use vectispire_kernel::encryption::EncryptionState;

/// What a row asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForgeAction {
    Discover(Uuid),
    Refresh,
    Select(Uuid, i64),
    ReplaceToken(Uuid),
    Rename(Uuid),
    Delete(Uuid),
}

#[must_use]
pub(super) fn discovery_state(lang: Lang, state: DiscoveryState) -> &'static str {
    match state {
        DiscoveryState::Pending => Words::DiscoveryPending,
        DiscoveryState::Running => Words::DiscoveryRunning,
        DiscoveryState::Completed => Words::DiscoveryCompleted,
        DiscoveryState::Partial => Words::DiscoveryPartial,
        DiscoveryState::Failed => Words::DiscoveryFailed,
    }
    .get(lang)
}

#[must_use]
pub(super) fn skip_words(lang: Lang, skip: ImportSkip) -> &'static str {
    match skip {
        ImportSkip::AlreadyImported => Words::SkipAlreadyImported,
        ImportSkip::AlreadyPresent => Words::SkipAlreadyPresent,
        ImportSkip::NoDefaultBranch => Words::SkipNoDefaultBranch,
        ImportSkip::NoCloneUrl => Words::SkipNoCloneUrl,
        ImportSkip::DuplicateInSelection => Words::SkipDuplicate,
        ImportSkip::BranchAbsent => Words::SkipBranchAbsent,
        ImportSkip::BranchUnknown => Words::SkipBranchUnknown,
    }
    .get(lang)
}

/// A run in a few words: its state, its counts, how the snapshot moved, what could not be read.
#[component]
pub fn DiscoverySummary(lang: Lang, run: ForgeDiscoveryView) -> Element {
    let l = lang;
    let counts = fill(
        Words::DiscoveryCounts.get(l),
        &[
            ("namespaces", &run.namespaces_seen.to_string()),
            ("repositories", &run.repositories_seen.to_string()),
            ("requests", &run.requests_made.to_string()),
        ],
    );
    let moves = match (run.new_count, run.changed_count, run.gone_count) {
        (Some(new), Some(changed), Some(gone)) => Some(fill(
            Words::DiscoveryMoves.get(l),
            &[
                ("new", &new.to_string()),
                ("changed", &changed.to_string()),
                ("gone", &gone.to_string()),
            ],
        )),
        (Some(_), Some(_), None) => Some(Words::DiscoveryGoneUnknown.get(l).to_owned()),
        _ => None,
    };
    rsx! {
        div { class: "discovery",
            span { class: "badge", {discovery_state(l, run.state)} }
            " "
            small { "{counts}" }
            if let Some(moves) = moves { br {} small { "{moves}" } }
            if let Some(detail) = run.detail.clone() { br {} small { "{detail}" } }
            if !run.unreadable_namespaces.is_empty() {
                p { small { {Words::DiscoveryUnreadable.get(l)} } }
                ul {
                    for (i, namespace) in run.unreadable_namespaces.iter().enumerate() {
                        li { key: "{i}",
                            code { {namespace.path.clone().unwrap_or_else(|| Words::DiscoveryWithheld.get(l).to_owned())} }
                            " — {namespace.reason}"
                        }
                    }
                }
            }
        }
    }
}

/// The connections: the forge, what it said of the token — never the token — and the latest discovery.
#[component]
pub fn ForgeConnectionTable(
    lang: Lang,
    rows: Vec<ForgeConnectionView>,
    on_action: EventHandler<ForgeAction>,
) -> Element {
    let l = lang;
    let table = use_table();
    let total = rows.len();
    let rows = table.arrange(&rows, |row, column| match column {
        "forge" => SortKey::text(&row.base_url),
        "credential" => SortKey::text(&row.credential_kind),
        "discovery" => SortKey::instant(row.last_discovery.as_ref().map(|run| run.requested_at)),
        "imported" => SortKey::number(Some(row.imported_targets)),
        _ => SortKey::text(&row.name),
    });
    rsx! {
        if rows.is_empty() {
            p { {Words::ForgesNone.get(l)} }
        } else {
            div { class: "table-scroll card flush with-menus",
            table { class: "forges",
                thead { tr {
                    SortHeader { table, column: "name", label: Words::ForgesColName.get(l) }
                    SortHeader { table, column: "forge", label: Words::ForgesColForge.get(l) }
                    SortHeader { table, column: "credential", label: Words::ForgesColCredential.get(l) }
                    SortHeader { table, column: "discovery", label: Words::ForgesColDiscovery.get(l) }
                    SortHeader { table, column: "imported", label: Words::ForgesColImported.get(l) }
                    th { class: "row-actions", span { class: "visually-hidden", {Words::ForgesColActions.get(l)} } }
                } }
                tbody {
                    for row in rows.iter() {
                        tr { key: "{row.id}",
                            td { class: "nowrap", strong { "{row.name}" }
                                if row.state == ConnectionState::Suspended {
                                    br {} span { class: "badge warning", {fill(Words::ForgesSuspended.get(l), &[("integration", &row.integration)])} }
                                }
                            }
                            td { code { "{row.base_url}" }
                                if let Some(owner) = &row.owner { " · {owner}" }
                                // One short line under the address; the certificate's subject, long, is in its title.
                                if row.internal_network || row.ca_pinned {
                                    br {}
                                    small { class: "muted",
                                        if row.internal_network { {Words::ForgesInternal.get(l)} }
                                        if row.internal_network && row.ca_pinned { " · " }
                                        if row.ca_pinned {
                                            match (&row.ca_subject, row.ca_not_after) {
                                                (Some(subject), Some(until)) => rsx! { span {
                                                    title: fill(Words::ForgesCaPinned.get(l), &[("subject", subject), ("date", &day(until))]),
                                                    {fill(Words::ForgesCaPinnedShort.get(l), &[("date", &day(until))])} } },
                                                _ => rsx! { span { class: "warning", {Words::ForgesCaUnreadable.get(l)} } },
                                            }
                                        }
                                    }
                                }
                            }
                            td {
                                code { "{row.credential_kind}" }
                                br {}
                                small { {row.scopes.as_ref().map_or_else(|| Words::ForgesScopesUnknown.get(l).to_owned(), |s| s.join(", "))} }
                                if row.can_write == Some(true) { " " span { class: "badge danger", {Words::ForgesCanWrite.get(l)} } }
                                if let Some(at) = row.token_expires_at { br {} small { {fill(Words::ForgesExpires.get(l), &[("date", &day(at))])} } }
                                match row.encryption_state {
                                    EncryptionState::Current => rsx! {},
                                    EncryptionState::PreviousKey => rsx! { br {} small { class: "warning", {Words::ForgesPreviousKey.get(l)} } },
                                    EncryptionState::Unreadable => rsx! { br {} small { class: "error", {Words::ForgesUnreadable.get(l)} } },
                                }
                            }
                            td {
                                match &row.last_discovery {
                                    Some(run) => rsx! { DiscoverySummary { lang: l, run: run.clone() } },
                                    None => rsx! { small { {Words::ForgesNeverDiscovered.get(l)} } },
                                }
                            }
                            td { class: "num", "{row.imported_targets}" }
                            td { class: "actions",
                                {
                                    let id = row.id;
                                    let selectable = row.last_discovery.as_ref().filter(|run| run.state.selectable()).map(|run| run.id);
                                    let active = row.state == ConnectionState::Active;
                                    let name = row.name.clone();
                                    // The step a reader comes for stays in sight — discovering, then importing what it
                                    // found —; the five others sit behind the row's menu.
                                    rsx! {
                                        div { class: "forge-actions",
                                            if let (Some(run), true) = (selectable, active) {
                                                button { r#type: "button", onclick: move |_| on_action.call(ForgeAction::Select(id, run)), {Words::ImportApply.get(l)} }
                                            } else if active {
                                                button { r#type: "button", class: "secondary", onclick: move |_| on_action.call(ForgeAction::Discover(id)), {Words::ForgesDiscover.get(l)} }
                                            }
                                            details { class: "row-menu",
                                                summary { aria_label: fill(Words::ForgesMenuAria.get(l), &[("name", &name)]), "\u{22ef}" }
                                                div { class: "menu-list",
                                                    if active && selectable.is_some() {
                                                        button { r#type: "button", class: "menu-item", onclick: move |_| on_action.call(ForgeAction::Discover(id)), {Words::ForgesDiscover.get(l)} }
                                                    }
                                                    button { r#type: "button", class: "menu-item", onclick: move |_| on_action.call(ForgeAction::Refresh), {Words::ForgesRefresh.get(l)} }
                                                    button { r#type: "button", class: "menu-item", onclick: move |_| on_action.call(ForgeAction::ReplaceToken(id)), {Words::ForgesReplaceToken.get(l)} }
                                                    button { r#type: "button", class: "menu-item", onclick: move |_| on_action.call(ForgeAction::Rename(id)), {Words::ForgesRename.get(l)} }
                                                    hr {}
                                                    button { r#type: "button", class: "menu-item danger", onclick: move |_| on_action.call(ForgeAction::Delete(id)), {Words::ForgesDelete.get(l)} }
                                                }
                                            }
                                        }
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
}

/// Connecting a forge: the token typed once, emptied when the form is sent.
#[component]
pub fn NewConnectionForm(lang: Lang, on_create: EventHandler<ForgeConnectionRequest>) -> Element {
    let l = lang;
    let mut name = use_signal(String::new);
    let mut kind = use_signal(|| "gitlab".to_owned());
    let mut base_url = use_signal(String::new);
    let mut owner = use_signal(String::new);
    let mut internal = use_signal(|| false);
    let mut ca = use_signal(String::new);
    let mut token = use_signal(String::new);
    let submit = move |event: FormEvent| {
        event.prevent_default();
        on_create.call(ForgeConnectionRequest {
            name: Some(name()),
            kind: Some(kind()),
            base_url: Some(base_url()),
            owner: if kind() == "github" {
                Some(owner())
            } else {
                None
            },
            internal_network: Some(internal()),
            ca_pem: Some(ca()).filter(|pem| !pem.trim().is_empty()),
            token: Some(token().into()),
        });
        // Forgotten at once, whatever the server answers: a refused token is pasted again.
        token.set(String::new());
    };
    rsx! {
        form { class: "credential", onsubmit: submit,
            h2 { {Words::ForgesFormTitle.get(l)} }
            label { {Words::ForgesColName.get(l)}
                input { value: "{name}", required: true, oninput: move |e| name.set(e.value()) } }
            label { {Words::ForgesKind.get(l)}
                select { value: "{kind}", onchange: move |e| kind.set(e.value()),
                    option { value: "gitlab", "GitLab" }
                    option { value: "github", "GitHub" }
                } }
            label { {Words::ForgesBaseUrl.get(l)}
                input { value: "{base_url}", placeholder: "https://gitlab.example.com", oninput: move |e| base_url.set(e.value()) }
                small { {Words::ForgesBaseUrlHint.get(l)} } }
            if kind() == "github" {
                label { {Words::ForgesOwner.get(l)}
                    input { value: "{owner}", oninput: move |e| owner.set(e.value()) }
                    small { {Words::ForgesOwnerHint.get(l)} } }
            }
            label {
                input { r#type: "checkbox", checked: internal(), onchange: move |e| internal.set(e.checked()) }
                {Words::ForgesInternalNetwork.get(l)}
                br {} small { {Words::ForgesInternalHint.get(l)} } }
            label { {Words::ForgesCaPem.get(l)}
                textarea { rows: "4", value: "{ca}", oninput: move |e| ca.set(e.value()) }
                small { {Words::ForgesCaPemHint.get(l)} } }
            label { {Words::ForgesToken.get(l)}
                input { r#type: "password", value: "{token}", required: true, autocomplete: "new-password",
                    oninput: move |e| token.set(e.value()) }
                small { {Words::ForgesTokenHint.get(l)} } }
            button { r#type: "submit", {Words::ForgesCreate.get(l)} }
        }
    }
}

/// The branches a row shows: the default branch first, then the tracked ones the discovery found — "unknown"
/// apart from "none", since the forge not saying is not the branch being absent.
#[must_use]
pub(super) fn branch_cell(lang: Lang, candidate: &ForgeCandidate) -> String {
    let r = &candidate.repository;
    let mut shown: Vec<String> = r.default_branch.iter().map(|b| format!("{b} ★")).collect();
    match &r.tracked_branches {
        Some(found) => shown.extend(
            found
                .iter()
                .filter(|name| r.default_branch.as_ref() != Some(*name))
                .cloned(),
        ),
        None => shown.push(format!("+ {}", Words::SelectionUnknown.get(lang))),
    }
    if shown.is_empty() {
        Words::SelectionBranchesNone.get(lang).to_owned()
    } else {
        shown.join(", ")
    }
}

/// A page of the selection table: what may be ticked, what is not and why, where each would be filed.
#[component]
pub fn CandidateTable(
    lang: Lang,
    page: ForgeCandidatePage,
    selected: Vec<String>,
    on_toggle: EventHandler<String>,
) -> Element {
    let l = lang;
    let unknown = Words::SelectionUnknown.get(l);
    rsx! {
        table {
            thead { tr {
                th {}
                th { {Words::SelectionRepository.get(l)} }
                th { {Words::SelectionVisibility.get(l)} }
                th { {Words::SelectionLanguage.get(l)} }
                th { {Words::SelectionBranches.get(l)} }
                th { {Words::SelectionActivity.get(l)} }
                th { {Words::SelectionProposed.get(l)} }
            } }
            tbody {
                for candidate in page.items.iter() {
                    tr { key: "{candidate.repository.forge_id}",
                        td {
                            if candidate.selectable {
                                {
                                    let id = candidate.repository.forge_id.clone();
                                    let ticked = selected.contains(&id);
                                    rsx! { input { r#type: "checkbox", checked: ticked, aria_label: "{candidate.repository.full_path}",
                                        onchange: move |_| on_toggle.call(id.clone()) } }
                                }
                            } else if let Some(skip) = candidate.not_selectable {
                                small { {skip_words(l, skip)} }
                            }
                        }
                        td { code { "{candidate.repository.full_path}" }
                            if candidate.repository.personal { " " span { class: "badge", {Words::SelectionPersonal.get(l)} } } }
                        td { {candidate.repository.visibility.clone().unwrap_or_else(|| unknown.to_owned())} }
                        td { {candidate.repository.language.clone().unwrap_or_else(|| unknown.to_owned())} }
                        td { {branch_cell(l, candidate)} }
                        td { {candidate.repository.last_activity_at.map_or_else(|| unknown.to_owned(), day)} }
                        td {
                            match (&candidate.proposed_solution, &candidate.proposed_project) {
                                (Some(solution), Some(project)) => rsx! { "{solution} / {project}" },
                                _ => rsx! { small { {Words::SelectionNoProject.get(l)} } },
                            }
                        }
                    }
                }
            }
        }
    }
}

/// The choice of a schedule, in words.
#[must_use]
pub fn schedule_choice(lang: Lang, schedule: ImportSchedule) -> &'static str {
    match schedule {
        ImportSchedule::Default => Words::ImportScheduleDefault.get(lang),
        ImportSchedule::Daily => Words::ImportScheduleDaily.get(lang),
        ImportSchedule::Weekly => Words::ImportScheduleWeekly.get(lang),
        ImportSchedule::Monthly => Words::ImportScheduleMonthly.get(lang),
    }
}

/// The schedule the new targets will run on, as the preview states it — the interval the request gives
/// them, else the installation's default, else none.
#[must_use]
pub fn schedule_summary(lang: Lang, preview: &ForgeImportPreview) -> String {
    match preview.schedule_interval_minutes {
        Some(1_440) => Words::ImportScheduledDaily.get(lang).to_owned(),
        Some(10_080) => Words::ImportScheduledWeekly.get(lang).to_owned(),
        Some(43_200) => Words::ImportScheduledMonthly.get(lang).to_owned(),
        Some(minutes) => fill(
            Words::ImportScheduledMinutes.get(lang),
            &[("count", &minutes.to_string())],
        ),
        None if preview.default_interval_days > 0 => fill(
            Words::ImportScheduledByDefault.get(lang),
            &[("days", &preview.default_interval_days.to_string())],
        ),
        None => Words::ImportScheduledOnRequest.get(lang).to_owned(),
    }
}

/// What an import would do, before it does it.
#[component]
pub fn PreviewSummary(lang: Lang, preview: ForgeImportPreview) -> Element {
    let l = lang;
    let line = fill(
        Words::ImportPreviewLine.get(l),
        &[
            ("targets", &preview.targets.len().to_string()),
            ("skipped", &preview.skipped.len().to_string()),
            ("refused", &preview.refused.len().to_string()),
        ],
    );
    let marked = |name: &str, existing: bool| {
        format!(
            "{name} ({})",
            if existing {
                Words::ImportReused.get(l)
            } else {
                Words::ImportNew.get(l)
            }
        )
    };
    let places = fill(
        Words::ImportPlaces.get(l),
        &[
            (
                "solutions",
                &preview
                    .solutions
                    .iter()
                    .map(|s| marked(&s.name, s.existing_id.is_some()))
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
            (
                "projects",
                &preview
                    .projects
                    .iter()
                    .map(|p| {
                        marked(
                            &format!("{} / {}", p.solution, p.name),
                            p.existing_id.is_some(),
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
        ],
    );
    rsx! {
        div { class: "preview",
            p { strong { "{line}" } }
            p { "{places}" }
            p { class: "schedule-summary", {schedule_summary(l, &preview)} }
            if let Some(first) = preview.targets.first() {
                p { small { {fill(Words::ImportVisibleTo.get(l), &[("who", &first.visible_to)])} } }
            }
            if !preview.refused.is_empty() {
                p { class: "error", {Words::ImportRefusedTitle.get(l)} }
                ul { for refused in preview.refused.iter() { li { key: "{refused.forge_id}", code { "{refused.full_path}" } " — {refused.refusal}" } } }
            }
            ul { class: "planned",
                for target in preview.targets.iter() {
                    li { key: "{target.forge_id}@{target.branch}", code { "{target.full_path}" } " — {target.branch}" }
                }
            }
            ul {
                for skip in preview.skipped.iter().filter(|s| s.branch.is_some()) {
                    li { key: "{skip.forge_id}@{skip.branch.clone().unwrap_or_default()}",
                        {fill(Words::ImportSkippedBranch.get(l), &[
                            ("path", &skip.full_path),
                            ("branch", &skip.branch.clone().unwrap_or_default()),
                            ("reason", skip_words(l, skip.reason)),
                        ])}
                    }
                }
            }
            ul {
                for target in preview.targets.iter().filter(|t| t.warning.is_some()) {
                    li { key: "{target.forge_id}@{target.branch}", class: "warning", code { "{target.full_path}" } " — " {target.warning.clone().unwrap_or_default()} }
                }
            }
        }
    }
}

/// The import under way: the connection and discovery chosen, the selection, the preview.
#[derive(Debug, Clone, PartialEq)]
struct Importing {
    connection: Uuid,
    discovery: i64,
    page: Option<ForgeCandidatePage>,
    selected: Vec<String>,
    first_scan: bool,
    schedule: ImportSchedule,
    preview: Option<ForgeImportPreview>,
    /// The branch filter: tracked names, any one of which a repository shown has.
    branch_filter: Vec<String>,
    /// The branches to import of each repository: `default` and tracked names.
    branches: Vec<String>,
}

impl Importing {
    fn filters(&self) -> SelectionFilters {
        SelectionFilters {
            branches: (!self.branch_filter.is_empty()).then(|| self.branch_filter.clone()),
            ..SelectionFilters::default()
        }
    }

    fn request(&self) -> ImportRequest {
        ImportRequest {
            discovery_id: Some(self.discovery),
            forge_ids: Some(self.selected.clone()),
            first_scan: Some(self.first_scan),
            branches: import_branches(&self.branches),
            schedule: Some(self.schedule.wire_name().to_owned()),
            ..ImportRequest::default()
        }
    }
}

/// The `branches` an import sends: none when the choice is the default branch alone — `["default"]` would judge
/// each repository's branch on its own, and change the preview's skips — or nothing at all, which the import
/// reads as the default branch too.
#[must_use]
pub(super) fn import_branches(chosen: &[String]) -> Option<Vec<String>> {
    (!chosen.is_empty() && chosen != [DEFAULT_WORD]).then(|| chosen.to_vec())
}

/// `name` added to the list, or taken from it.
fn toggled(list: &[String], name: &str) -> Vec<String> {
    if list.iter().any(|n| n == name) {
        list.iter().filter(|n| *n != name).cloned().collect()
    } else {
        let mut list = list.to_vec();
        list.push(name.to_owned());
        list
    }
}

/// A gesture asking one more value — a new token, a new name.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Asking {
    Token(Uuid),
    Name(Uuid),
    Delete(Uuid, String),
}

#[component]
pub fn ForgeConnections() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session());
    let mut rows = use_api(move |api, token| async move { api.forge_connections(&token).await });
    let mut error = use_signal(|| None::<String>);
    let mut notice = use_signal(|| None::<String>);
    let mut asking = use_signal(|| None::<Asking>);
    let mut connecting = use_signal(|| false);
    let mut answer = use_signal(String::new);
    let mut importing = use_signal(|| None::<Importing>);
    let mut refused = move |failure: &ApiFailure| {
        notice.set(None);
        error.set(Some(format!(
            "{} {}",
            Words::ForgesErrorAction.get(l),
            failure_text(l, failure)
        )));
    };
    let mut said = move |message: String| {
        error.set(None);
        notice.set(Some(message));
    };

    let create = {
        let api = api.clone();
        move |request: ForgeConnectionRequest| {
            let api = api.clone();
            spawn(async move {
                match api.create_forge_connection(&token(), &request).await {
                    Ok(created) => {
                        connecting.set(false);
                        said(fill(
                            Words::ForgesCreated.get(l),
                            &[("name", &created.name)],
                        ));
                        rows.restart();
                    }
                    Err(failure) => refused(&failure),
                }
            });
        }
    };
    let load_candidates = {
        let api = api.clone();
        move |connection: Uuid, discovery: i64| {
            let api = api.clone();
            spawn(async move {
                match api
                    .candidates(&token(), connection, discovery, 0, &[])
                    .await
                {
                    Ok(page) => {
                        let offered = page
                            .items
                            .iter()
                            .filter(|c| c.offered)
                            .map(|c| c.repository.forge_id.clone())
                            .collect();
                        importing.set(Some(Importing {
                            connection,
                            discovery,
                            page: Some(page),
                            selected: offered,
                            first_scan: false,
                            schedule: ImportSchedule::Default,
                            preview: None,
                            branch_filter: Vec::new(),
                            branches: vec![DEFAULT_WORD.to_owned()],
                        }));
                    }
                    Err(failure) => refused(&failure),
                }
            });
        }
    };
    // The table again under the branch filter; the selection is kept, as the table's filters never change it.
    let filter_branches = {
        let api = api.clone();
        move |name: String| {
            let api = api.clone();
            let Some(current) = importing() else { return };
            let branch_filter = toggled(&current.branch_filter, &name);
            spawn(async move {
                match api
                    .candidates(
                        &token(),
                        current.connection,
                        current.discovery,
                        0,
                        &branch_filter,
                    )
                    .await
                {
                    Ok(page) => importing.set(Some(Importing {
                        page: Some(page),
                        branch_filter,
                        ..current
                    })),
                    Err(failure) => refused(&failure),
                }
            });
        }
    };
    let act = {
        let api = api.clone();
        let load_candidates = load_candidates.clone();
        move |action: ForgeAction| match action {
            ForgeAction::Refresh => rows.restart(),
            ForgeAction::Discover(id) => {
                let api = api.clone();
                spawn(async move {
                    match api.request_discovery(&token(), id).await {
                        Ok(run) => {
                            said(fill(
                                Words::ForgesDiscoveryQueued.get(l),
                                &[("id", &run.id.to_string())],
                            ));
                            rows.restart();
                        }
                        Err(failure) => refused(&failure),
                    }
                });
            }
            ForgeAction::Select(id, run) => load_candidates(id, run),
            ForgeAction::ReplaceToken(id) => {
                answer.set(String::new());
                asking.set(Some(Asking::Token(id)));
            }
            ForgeAction::Rename(id) => {
                answer.set(String::new());
                asking.set(Some(Asking::Name(id)));
            }
            ForgeAction::Delete(id) => {
                let name = rows
                    .read()
                    .as_ref()
                    .and_then(|r| r.as_ref().ok())
                    .and_then(|r| r.iter().find(|c| c.id == id).map(|c| c.name.clone()))
                    .unwrap_or_default();
                asking.set(Some(Asking::Delete(id, name)));
            }
        }
    };
    let answered = {
        let api = api.clone();
        move |asked: Asking| {
            let api = api.clone();
            let value = answer();
            answer.set(String::new());
            asking.set(None);
            spawn(async move {
                let outcome = match &asked {
                    Asking::Token(id) => api
                        .replace_forge_token(&token(), *id, value.into())
                        .await
                        .map(|_| Words::ForgesTokenReplaced),
                    Asking::Name(id) => api
                        .change_forge_connection(
                            &token(),
                            *id,
                            &ForgeConnectionChange {
                                name: Some(value),
                                ..ForgeConnectionChange::default()
                            },
                        )
                        .await
                        .map(|_| Words::ForgesRenamed),
                    Asking::Delete(id, _) => api
                        .delete_forge_connection(&token(), *id)
                        .await
                        .map(|()| Words::ForgesDeleted),
                };
                match outcome {
                    Ok(word) => {
                        said(word.get(l).to_owned());
                        rows.restart();
                    }
                    Err(failure) => refused(&failure),
                }
            });
        }
    };
    let selection_change = {
        let api = api.clone();
        move |operation: &'static str| {
            let api = api.clone();
            let Some(current) = importing() else { return };
            spawn(async move {
                let change = SelectionChange {
                    selected: Some(current.selected.clone()),
                    operation: Some(operation.to_owned()),
                    filters: Some(current.filters()),
                    ..SelectionChange::default()
                };
                match api
                    .change_selection(&token(), current.connection, current.discovery, &change)
                    .await
                {
                    Ok(selection) => importing.set(Some(Importing {
                        selected: selection.selected,
                        preview: None,
                        ..current
                    })),
                    Err(failure) => refused(&failure),
                }
            });
        }
    };
    let preview = {
        let api = api.clone();
        move |()| {
            let api = api.clone();
            let Some(current) = importing() else { return };
            spawn(async move {
                match api
                    .preview_import(&token(), current.connection, &current.request())
                    .await
                {
                    Ok(preview) => importing.set(Some(Importing {
                        preview: Some(preview),
                        ..current
                    })),
                    Err(failure) => refused(&failure),
                }
            });
        }
    };
    let apply = {
        let api = api.clone();
        move |()| {
            let api = api.clone();
            let Some(current) = importing() else { return };
            spawn(async move {
                match api
                    .import(&token(), current.connection, &current.request())
                    .await
                {
                    Ok(result) => {
                        said(fill(
                            Words::ImportDone.get(l),
                            &[("count", &result.created.len().to_string())],
                        ));
                        importing.set(None);
                        rows.restart();
                    }
                    Err(failure) => refused(&failure),
                }
            });
        }
    };

    rsx! {
        section { class: "forges-page",
            div { class: "page-head with-action",
                div {
                    h1 { {Words::ForgesTitle.get(l)} }
                    p { class: "subtitle", {Words::ForgesSubtitle.get(l)} }
                }
                div { class: "head-actions",
                    button { r#type: "button", onclick: move |_| connecting.set(true), {Words::ForgesFormTitle.get(l)} }
                }
            }
            if let Some(message) = error() { p { class: "error", role: "alert", "{message}" } }
            if let Some(message) = notice() { p { class: "notice", role: "status", "{message}" } }
            match asking() {
                Some(Asking::Delete(id, name)) => rsx! {
                    Confirm { lang: l,
                        question: fill(Words::ForgesDeleteQuestion.get(l), &[("name", &name)]),
                        consequence: Words::ForgesDeleteConsequence.get(l).to_owned(),
                        action: Words::ForgesDelete.get(l).to_owned(),
                        on_confirm: { let mut answered = answered.clone(); move |()| answered(Asking::Delete(id, name.clone())) },
                        on_cancel: move |()| asking.set(None),
                    }
                },
                Some(asked) => rsx! {
                    form { class: "credential", onsubmit: { let mut answered = answered.clone(); let asked = asked.clone(); move |e: FormEvent| { e.prevent_default(); answered(asked.clone()); } },
                        label {
                            if matches!(asked, Asking::Token(_)) { {Words::ForgesNewToken.get(l)} } else { {Words::ForgesColName.get(l)} }
                            input { r#type: if matches!(asked, Asking::Token(_)) { "password" } else { "text" }, value: "{answer}", required: true,
                                autocomplete: "off", oninput: move |e| answer.set(e.value()) }
                        }
                        button { r#type: "submit", if matches!(asked, Asking::Token(_)) { {Words::ForgesReplaceToken.get(l)} } else { {Words::ForgesRename.get(l)} } }
                        button { r#type: "button", class: "secondary", onclick: move |_| asking.set(None), {crate::i18n::Text::CommonCancel.get(l)} }
                    }
                },
                None => rsx! {},
            }
            {Loaded::of(l, rows).lead(Words::ForgesErrorLoad.get(l)).show(|rows| rsx! { ForgeConnectionTable { lang: l, rows: rows.clone(), on_action: act } })}
            if let Some(current) = importing() {
                section { class: "import",
                    h2 { {fill(Words::SelectionTitle.get(l), &[("id", &current.discovery.to_string())])} }
                    if let Some(page) = current.page.clone() {
                        p { {fill(Words::SelectionCount.get(l), &[("count", &current.selected.len().to_string()), ("listed", &page.listed.to_string())])} }
                        if !page.tracked_branches.is_empty() {
                            fieldset { class: "branch-filter",
                                legend { {Words::SelectionBranchFilter.get(l)} }
                                for name in page.tracked_branches.clone() {
                                    label { key: "{name}",
                                        input { r#type: "checkbox", checked: current.branch_filter.contains(&name),
                                            onchange: { let filter = filter_branches.clone(); let name = name.clone(); move |_| filter(name.clone()) } }
                                        " {name}"
                                    }
                                }
                            }
                        }
                        if let Some(count) = page.unjudged.get(&Judged::Branch) {
                            p { small { {fill(Words::SelectionBranchUnjudged.get(l), &[("count", &count.to_string())])} } }
                        }
                        button { r#type: "button", onclick: { let change = selection_change.clone(); move |_| change("proposed") }, {Words::SelectionProposedButton.get(l)} }
                        button { r#type: "button", onclick: { let change = selection_change.clone(); move |_| change("none") }, {Words::SelectionNone.get(l)} }
                        CandidateTable { lang: l, page, selected: current.selected.clone(),
                            on_toggle: move |id: String| {
                                if let Some(mut now) = importing() {
                                    if let Some(at) = now.selected.iter().position(|s| *s == id) { now.selected.remove(at); } else { now.selected.push(id); }
                                    now.preview = None;
                                    importing.set(Some(now));
                                }
                            }
                        }
                    }
                    if let Some(page) = current.page.as_ref().filter(|p| !p.tracked_branches.is_empty()) {
                        fieldset { class: "import-branches",
                            legend { {Words::ImportBranches.get(l)} }
                            for name in std::iter::once(DEFAULT_WORD.to_owned()).chain(page.tracked_branches.iter().cloned()) {
                                label { key: "{name}",
                                    input { r#type: "checkbox", checked: current.branches.contains(&name),
                                        onchange: { let name = name.clone(); move |_| if let Some(now) = importing() {
                                            importing.set(Some(Importing { branches: toggled(&now.branches, &name), preview: None, ..now }));
                                        } } }
                                    if name == DEFAULT_WORD { " " {Words::ImportDefaultBranch.get(l)} } else { " {name}" }
                                }
                            }
                        }
                    }
                    label {
                        input { r#type: "checkbox", checked: current.first_scan,
                            onchange: move |e| if let Some(now) = importing() { importing.set(Some(Importing { first_scan: e.checked(), preview: None, ..now })) } }
                        {Words::ImportFirstScans.get(l)}
                    }
                    label { r#for: "import-schedule", {Words::ImportScheduleLabel.get(l)} }
                    select { id: "import-schedule", value: current.schedule.wire_name(), aria_describedby: "import-schedule-hint",
                        onchange: move |e| if let (Some(now), Some(schedule)) = (importing(), ImportSchedule::from_wire(&e.value())) { importing.set(Some(Importing { schedule, preview: None, ..now })) },
                        for choice in ImportSchedule::ALL.iter().copied() {
                            option { key: "{choice.wire_name()}", value: choice.wire_name(), selected: choice == current.schedule, {schedule_choice(l, choice)} }
                        }
                    }
                    small { id: "import-schedule-hint", {Words::ImportScheduleHint.get(l)} }
                    button { r#type: "button", onclick: { let preview = preview.clone(); move |_| preview(()) }, {Words::ImportPreview.get(l)} }
                    if let Some(preview) = current.preview.clone() {
                        PreviewSummary { lang: l, preview: preview.clone() }
                        if preview.refused.is_empty() && !preview.targets.is_empty() {
                            button { r#type: "button", onclick: { let apply = apply.clone(); move |_| apply(()) }, {Words::ImportApply.get(l)} }
                        }
                    }
                }
            }
            if connecting() {
                Dialog { label: Words::ForgesFormTitle.get(l).to_owned(), class: "form-dialog", on_cancel: move |()| connecting.set(false),
                    // Shown here too: the page's own line sits behind the dialog.
                    if let Some(message) = error() { p { class: "error", role: "alert", "{message}" } }
                    NewConnectionForm { lang: l, on_create: create }
                    button { r#type: "button", class: "secondary", onclick: move |_| connecting.set(false), {crate::i18n::Text::CommonCancel.get(l)} }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_import_sends_the_schedule_chosen_by_name_default_included() {
        let importing = |schedule| Importing {
            connection: Uuid::nil(),
            discovery: 7,
            page: None,
            selected: vec!["1".into()],
            first_scan: false,
            schedule,
            preview: None,
            branch_filter: Vec::new(),
            branches: vec![DEFAULT_WORD.to_owned()],
        };
        assert_eq!(
            importing(ImportSchedule::Weekly)
                .request()
                .schedule
                .as_deref(),
            Some("weekly")
        );
        assert_eq!(
            importing(ImportSchedule::Default)
                .request()
                .schedule
                .as_deref(),
            Some("default")
        );
    }
}
