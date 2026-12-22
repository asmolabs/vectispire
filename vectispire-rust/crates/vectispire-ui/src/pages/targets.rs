//! What the repositories and images screens share: the tables, the forms' drafts, and the words for a
//! schedule and a tier. Pure — rendered by the tests without a server.
//!
//! **A credential is never in the screen.** A repository shows which SSH key or HTTPS token it uses by
//! name, from `GET /repositories/credentials`, which carries no secret; and a token is offered only for
//! the host of the URL typed, so the server's refusal of a token sent elsewhere is never the first word.

use super::table::{SortHeader, SortKey, TablePager, use_table};
use crate::i18n::issue_filters::FilterWords;
use crate::i18n::projects::ProjectWords;
use crate::i18n::{Lang, Text, fill};
use dioxus::prelude::*;
use vectispire_contracts::api::RepositorySummary;
use vectispire_contracts::repository_url;
use vectispire_contracts::schedule::ScheduleMode;
use vectispire_contracts::target_admin::{
    ContainerRequest, CredentialChoices, ProjectChoice, RepositoryRequest,
};
use vectispire_contracts::target_view::{ContainerSummary, LastScan, ScheduleInForce};

/// An interval in the largest unit that divides it whole: `every week`, `every 3 days`, `every hour`, `every 90
/// min`. A reader asked to read "every 10080 min" does the division the screen should have done.
#[must_use]
pub fn every(lang: Lang, minutes: i64) -> String {
    const HOUR: i64 = 60;
    const DAY: i64 = 24 * HOUR;
    const WEEK: i64 = 7 * DAY;
    let say = |word: Text, n: i64| fill(word.get(lang), &[("n", &n.to_string())]);
    match minutes {
        m if m > 0 && m % WEEK == 0 => match m / WEEK {
            1 => Text::ScheduleEveryWeek.get(lang).to_owned(),
            n => say(Text::ScheduleEveryWeeks, n),
        },
        m if m > 0 && m % DAY == 0 => match m / DAY {
            1 => Text::ScheduleEveryDay.get(lang).to_owned(),
            n => say(Text::ScheduleEveryDays, n),
        },
        m if m > 0 && m % HOUR == 0 => match m / HOUR {
            1 => Text::ScheduleEveryHour.get(lang).to_owned(),
            n => say(Text::ScheduleEveryHours, n),
        },
        m => say(Text::ScheduleEveryMinutes, m),
    }
}

/// The schedule in force, in words: `manual only`, `cron 0 2 * * *`, `every week`, `… (default)`.
#[must_use]
pub fn schedule_label(lang: Lang, schedule: &ScheduleInForce, cron: Option<&str>) -> String {
    let every = |minutes: i64| every(lang, minutes);
    match schedule.mode {
        ScheduleMode::Manual => Text::ScheduleLabelManual.get(lang).to_owned(),
        ScheduleMode::Cron => fill(
            Text::ScheduleLabelCron.get(lang),
            &[("cron", cron.unwrap_or_default())],
        ),
        ScheduleMode::Interval => every(schedule.interval_minutes.unwrap_or_default()),
        ScheduleMode::Default => match schedule.interval_minutes {
            Some(minutes) => fill(
                Text::ScheduleLabelDefault.get(lang),
                &[("every", &every(minutes))],
            ),
            None => Text::ScheduleLabelNoDefault.get(lang).to_owned(),
        },
    }
}

/// A stored tier, in words; an unknown one as stored.
#[must_use]
pub(super) fn tier_label(lang: Lang, tier: &str) -> String {
    match tier {
        "TIER_1_MISSION_CRITICAL" => Text::RepositoriesTier1Badge.get(lang).to_owned(),
        "TIER_2_BUSINESS_OPERATIONAL" => Text::RepositoriesTier2Badge.get(lang).to_owned(),
        "TIER_3_INTERNAL" => Text::RepositoriesTier3Badge.get(lang).to_owned(),
        other => other.to_owned(),
    }
}

/// The last scan's state as its tag, in the reader's words — never the wire's `pending` —, leading to that scan as
/// Angular's did, its failure a hover away; nothing for a target never scanned.
fn last_scan(lang: Lang, scan: Option<&LastScan>) -> Element {
    rsx! {
        if let Some(scan) = scan {
            super::RouteLink { to: crate::app::Route::ScanDetail { id: scan.id },
                span { class: "tag scan-{scan.status}", title: scan.error.as_deref().map(|e| super::words::scan_error(lang, e)),
                    {super::words::scan_status(lang, &scan.status)} }
            }
        }
    }
}

/// `n outstanding`, or `nothing outstanding`.
fn outstanding(lang: Lang, count: i64) -> String {
    if count == 0 {
        Text::RepositoriesNothingOutstanding.get(lang).to_owned()
    } else {
        fill(
            Text::RepositoriesOutstanding.get(lang),
            &[("count", &count.to_string())],
        )
    }
}

/// What a deletion takes, said before it is confirmed.
#[must_use]
pub fn deletion_body(lang: Lang, name: &str, open_issues: i64) -> String {
    let template = if open_issues == 1 {
        Text::TargetsDeleteBodyOne
    } else {
        Text::TargetsDeleteBodyOther
    };
    fill(
        template.get(lang),
        &[("name", name), ("count", &open_issues.to_string())],
    )
}

/// What a row's button asks of the page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetAction {
    /// "Can I release?" — a reader's.
    Release(i64),
    Edit(i64),
    Scan(i64),
    /// Into a project, out of one, or from one to another.
    File(i64),
    Delete(i64),
    /// The repository's discovered API surface — a reader's.
    Apis(i64),
    /// The repository's OWASP report, written by a model — a reader's.
    Owasp(i64),
    /// The target's complete exports — a reader's.
    Export(i64),
    /// The repository's latest SBOM — a reader's.
    Sbom(i64),
    /// The coverage, test and SARIF reports CI deposited — a reader's.
    Imports(i64),
    /// The ready-made pipeline snippets — a reader's: they hold no secret, only where the key goes.
    Cicd(i64),
    /// The public scorecard badge, shown to a reader, published or revoked by whoever triages.
    Badge(i64),
}

/// Filing a target into a project — an access change, said as one: whoever holds a project's grant sees
/// what is filed in it. Pure: the choice is the form's, each gesture an event.
#[component]
pub fn ProjectFiling(
    lang: Lang,
    name: String,
    current: Option<i64>,
    current_name: Option<String>,
    projects: Vec<ProjectChoice>,
    on_file: EventHandler<i64>,
    on_remove: EventHandler<i64>,
    on_cancel: EventHandler<()>,
) -> Element {
    let l = lang;
    let others: Vec<ProjectChoice> = projects
        .into_iter()
        .filter(|project| Some(project.id) != current)
        .collect();
    let mut chosen = use_signal(|| others.first().map(|p| p.id));
    rsx! {
        aside { class: "filing", aria_label: fill(Text::FilingTitle.get(l), &[("name", &name)]),
            h2 { {fill(Text::FilingTitle.get(l), &[("name", &name)])} }
            p {
                match (current, current_name.as_deref()) {
                    (Some(_), Some(project)) => fill(Text::FilingCurrent.get(l), &[("project", project)]),
                    _ => Text::FilingNone.get(l).to_owned(),
                }
            }
            p { small { {Text::FilingHint.get(l)} } }
            if others.is_empty() {
                p { {Text::FilingNoProjects.get(l)} }
            } else {
                label { {Text::FilingChoose.get(l)}
                    select { onchange: move |e| chosen.set(e.value().parse().ok()),
                        for project in others.iter() {
                            option { key: "{project.id}", value: "{project.id}", selected: chosen() == Some(project.id), "{project.name}" }
                        }
                    }
                }
                button { r#type: "button", onclick: move |_| if let Some(project) = chosen() { on_file.call(project) },
                    {Text::FilingFileBtn.get(l)} }
            }
            if let (Some(project), Some(project_name)) = (current, current_name.clone()) {
                button { r#type: "button", class: "danger", onclick: move |_| on_remove.call(project),
                    {fill(Text::FilingRemoveBtn.get(l), &[("project", &project_name)])} }
            }
            button { r#type: "button", onclick: move |_| on_cancel.call(()), {Text::CommonCancel.get(l)} }
        }
    }
}

/// The repositories' table. The actions are an administrator's, and offered only to one.
#[component]
pub fn RepositoryTable(
    lang: Lang,
    rows: Vec<RepositorySummary>,
    choices: CredentialChoices,
    administers: bool,
    on_action: EventHandler<TargetAction>,
) -> Element {
    let l = lang;
    let table = use_table();
    let total = rows.len();
    let rows = table.arrange(&rows, |row, column| match column {
        "url" => SortKey::text(&row.url),
        "branch" => SortKey::text(&row.branch),
        "tier" => SortKey::text(&row.tier),
        "scan" => SortKey::instant(row.last_scan.as_ref().map(|s| s.created_at)),
        "issues" => SortKey::number(Some(row.open_issues)),
        _ => SortKey::text(&row.display_name),
    });
    let credential = move |row: &RepositorySummary| -> String {
        // The credential's name where the choices are known; its kind alone otherwise — a reader is not handed
        // the choices, and an identifier in their place told it nothing.
        let by_id = |id: &Option<String>, names: Vec<(String, String)>| {
            id.as_ref().map(|id| {
                names
                    .into_iter()
                    .find(|(known, _)| known == id)
                    .map(|(_, name)| name)
            })
        };
        let said = |kind: &str, name: Option<String>| {
            name.map_or_else(|| kind.to_owned(), |name| format!("{kind}: {name}"))
        };
        let keys = choices
            .ssh_keys
            .iter()
            .map(|k| (k.id.to_string(), k.name.clone()))
            .collect();
        let tokens = choices
            .https_tokens
            .iter()
            .map(|t| (t.id.to_string(), t.name.clone()))
            .collect();
        by_id(&row.ssh_key_id, keys)
            .map(|name| said(Text::RepositoriesCredentialSsh.get(l), name))
            .or_else(|| {
                by_id(&row.https_token_id, tokens)
                    .map(|name| said(Text::RepositoriesCredentialHttps.get(l), name))
            })
            .unwrap_or_else(|| "—".to_owned())
    };
    rsx! {
        if rows.is_empty() {
            p { class: "empty", {Text::RepositoriesNoRepo.get(l)} }
        } else {
            div { class: "table-scroll card flush with-menus", tabindex: "0", role: "region", aria_label: Text::RepositoriesTitle.get(l),
            table { class: "repositories",
                thead { tr {
                    SortHeader { table, column: "name", label: Text::CommonName.get(l), class: "grow" }
                    SortHeader { table, column: "branch", label: Text::RepositoriesBranch.get(l) }
                    SortHeader { table, column: "tier", label: Text::RepositoriesTargetTier.get(l) }
                    th { {Text::ScheduleCronLabel.get(l)} }
                    th { {Text::RepositoriesCredentialLabel.get(l)} }
                    SortHeader { table, column: "scan", label: Text::CommonStatus.get(l) }
                    SortHeader { table, column: "issues", label: Text::RepositoriesOpenIssues.get(l), class: "num" }
                    th { class: "row-actions", span { class: "visually-hidden", {Text::CommonActions.get(l)} } }
                } }
                tbody {
                    for row in rows.iter() {
                        tr { key: "{row.id}",
                            td { class: "name",
                                strong { "{row.display_name}" }
                                small { class: "muted", title: "{row.url}", {short_address(&row.url)}
                                    if let Some(sub) = &row.sub_path { " \u{b7} {sub}" } }
                                if let Some(project) = &row.project_name {
                                    span { class: "tag", span { class: "visually-hidden", {Text::RepositoriesProject.get(l)} " " } "{project}" }
                                }
                            }
                            td { class: "branch", code { "{row.branch}" } }
                            td { span { class: "tag {tier_tint(&row.tier)}", {tier_label(l, &row.tier)} } }
                            td { class: "muted", {schedule_label(l, &row.schedule, row.scan_cron.as_deref())} }
                            td { class: "muted", {credential(row)} }
                            td { class: "last-scan",
                                {last_scan(l, row.last_scan.as_ref())}
                                if let Some(scan) = &row.last_scan { small { class: "muted when", title: "{scan.created_at.display_seconds()}", {super::words::minute(scan.created_at)} } }
                            }
                            // The target's own backlog: what "n outstanding" counts.
                            td { class: "num",
                                super::BacklogLink { filter: crate::api::BacklogFilter { repository_id: Some(row.id), ..Default::default() },
                                    label: fill(FilterWords::IssuesOfNamed.get(l), &[("name", &row.display_name)]),
                                    {outstanding(l, row.open_issues)} } }
                            td { class: "row-actions",
                                {
                                    let (id, name) = (row.id, row.display_name.clone());
                                    let item = move |action: TargetAction, aria: String, word: String, danger: bool| rsx! {
                                        button { r#type: "button", class: if danger { "menu-item danger" } else { "menu-item" },
                                            aria_label: "{aria}", onclick: move |_| on_action.call(action), "{word}" }
                                    };
                                    rsx! {
                                        details { class: "row-menu",
                                            summary { aria_label: fill(Text::TargetsMenuAria.get(l), &[("name", &name)]), "\u{22ef}" }
                                            div { class: "menu-list",
                                                {item(TargetAction::Release(id), fill(crate::i18n::release::Words::OpenAria.get(l), &[("name", &name)]), crate::i18n::release::Words::Open.get(l).to_owned(), false)}
                                                {item(TargetAction::Apis(id), fill(crate::i18n::integrations::Words::ApisAria.get(l), &[("name", &name)]), crate::i18n::integrations::Words::ApisTitle.get(l).to_owned(), false)}
                                                {item(TargetAction::Owasp(id), fill(crate::i18n::owasp::Words::ReportAria.get(l), &[("name", &name)]), crate::i18n::owasp::Words::ReportTitle.get(l).to_owned(), false)}
                                                {item(TargetAction::Imports(id), fill(ProjectWords::AriaImports.get(l), &[("name", &name)]), ProjectWords::ImportsBtn.get(l).to_owned(), false)}
                                                {item(TargetAction::Cicd(id), fill(ProjectWords::AriaCicd.get(l), &[("name", &name)]), "CI/CD".to_owned(), false)}
                                                // The pages first, read at length; then the documents, saved from a dialog.
                                                hr {}
                                                {item(TargetAction::Sbom(id), fill(Text::SbomAria.get(l), &[("name", &name)]), Text::SbomOpen.get(l).to_owned(), false)}
                                                {item(TargetAction::Export(id), fill(Text::ExportsAria.get(l), &[("name", &name)]), Text::ExportsOpen.get(l).to_owned(), false)}
                                                {item(TargetAction::Badge(id), fill(ProjectWords::AriaBadge.get(l), &[("name", &name)]), ProjectWords::BadgeBtn.get(l).to_owned(), false)}
                                                if administers {
                                                    hr {}
                                                    {item(TargetAction::Scan(id), fill(Text::RepositoriesAriaScan.get(l), &[("name", &name)]), format!("\u{25b6} {}", Text::TargetsMenuScan.get(l)), false)}
                                                    {item(TargetAction::Edit(id), fill(Text::RepositoriesAriaEdit.get(l), &[("name", &name)]), format!("\u{270e} {}", Text::TargetsMenuEdit.get(l)), false)}
                                                    {item(TargetAction::File(id), fill(Text::FilingAria.get(l), &[("name", &name)]), format!("\u{21c4} {}", Text::TargetsMenuFile.get(l)), false)}
                                                    {item(TargetAction::Delete(id), fill(Text::RepositoriesAriaDelete.get(l), &[("name", &name)]), format!("\u{2715} {}", Text::TargetsMenuDelete.get(l)), true)}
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

/// An image as a reader names it: no registry host, a digest cut to twelve characters —
/// `platform/gateway@sha256:4a7d9f1b2c3d`; the full reference is its title.
pub(crate) fn short_image(reference: &str) -> String {
    let without_host = match reference.split_once('/') {
        Some((first, rest))
            if first.contains('.') || first.contains(':') || first == "localhost" =>
        {
            rest
        }
        _ => reference,
    };
    // A digest is written `@sha256:` by the registries, but some scanners and imports keep it as a tag,
    // `:sha256:`: both are cut, each keeping its own separator.
    for separator in ["@sha256:", ":sha256:"] {
        if let Some((name, digest)) = without_host.split_once(separator) {
            return format!(
                "{name}{separator}{}",
                digest.chars().take(12).collect::<String>()
            );
        }
    }
    without_host.to_owned()
}

/// A repository's address without its scheme, host or `.git`: `payments/checkout-api`; the full one is its title.
fn short_address(url: &str) -> String {
    let path = match url.split_once("://") {
        // `https://host/team/repo.git`: the path after the host.
        Some((_, rest)) => rest.split_once('/').map_or(rest, |(_, path)| path),
        // `git@host:team/repo.git`: the path after the colon.
        None => url.split_once(':').map_or(url, |(_, path)| path),
    };
    let path = path.trim_end_matches('/');
    path.strip_suffix(".git").unwrap_or(path).to_owned()
}

#[cfg(test)]
mod address_tests {
    use super::short_address;

    #[test]
    fn an_address_reads_as_its_path_whatever_its_form() {
        assert_eq!(
            short_address("https://github.com/example/payments-api.git"),
            "example/payments-api"
        );
        assert_eq!(
            short_address("git@example.com:team/ledger.git"),
            "team/ledger"
        );
        assert_eq!(short_address("ssh://git@host:22/team/x"), "team/x");
        assert_eq!(short_address("local"), "local");
    }
    #[test]
    fn an_image_drops_its_registry_and_cuts_its_digest_in_either_form() {
        use super::short_image;
        assert_eq!(short_image("registry.example/web:1.4"), "web:1.4");
        assert_eq!(
            short_image("localhost:5000/platform/gateway@sha256:4a7d9f1b2c3d4e5f6071"),
            "platform/gateway@sha256:4a7d9f1b2c3d"
        );
        assert_eq!(
            short_image("platform/gateway:sha256:4a7d9f1b2c3d4e5f6071"),
            "platform/gateway:sha256:4a7d9f1b2c3d"
        );
        assert_eq!(
            short_image("platform/worker:0.9.3"),
            "platform/worker:0.9.3"
        );
    }
}

/// A tier's tint: what the business cannot lose reads first.
fn tier_tint(tier: &str) -> &'static str {
    match tier {
        "TIER_1_MISSION_CRITICAL" => "severity-critical",
        "TIER_2_BUSINESS_OPERATIONAL" => "severity-medium",
        _ => "",
    }
}

/// The images' table.
#[component]
pub fn ContainerTable(
    lang: Lang,
    rows: Vec<ContainerSummary>,
    administers: bool,
    on_action: EventHandler<TargetAction>,
) -> Element {
    let l = lang;
    let table = use_table();
    let total = rows.len();
    let rows = table.arrange(&rows, |row, column| match column {
        "registry" => SortKey::text(row.registry.as_deref().unwrap_or_default()),
        "tier" => SortKey::text(&row.tier),
        "agent" => SortKey::text(row.required_agent_label.as_deref().unwrap_or_default()),
        "scan" => SortKey::instant(row.last_scan.as_ref().map(|s| s.created_at)),
        _ => SortKey::text(&row.reference),
    });
    rsx! {
        if rows.is_empty() {
            p { {Text::ContainersEmpty.get(l)} }
        } else {
            div { class: "table-scroll card flush with-menus", tabindex: "0", role: "region", aria_label: Text::ContainersTitle.get(l),
            table {
                thead { tr {
                    SortHeader { table, column: "name", label: Text::CommonName.get(l), class: "grow" }
                    SortHeader { table, column: "registry", label: Text::ContainersRegistry.get(l) }
                    SortHeader { table, column: "tier", label: Text::RepositoriesTargetTier.get(l) }
                    th { {Text::ScheduleCronLabel.get(l)} }
                    SortHeader { table, column: "agent", label: Text::RepositoriesAgentLabel.get(l) }
                    SortHeader { table, column: "scan", label: Text::CommonStatus.get(l) }
                    if administers { th { class: "row-actions", span { class: "visually-hidden", {Text::CommonActions.get(l)} } } }
                } }
                tbody {
                    for row in rows.iter() {
                        tr { key: "{row.id}",
                            // The registry has its own column and a digest reads as noise past twelve characters:
                            // the full reference widened the table until the row's menu left the screen.
                            td { class: "image-name", title: "{row.reference}",
                                strong { {short_image(&row.reference)} }
                                if let Some(project) = &row.project_name { br {} small { class: "muted", {Text::RepositoriesProject.get(l)} " {project}" } }
                            }
                            td { {row.registry.clone().unwrap_or_else(|| "—".to_owned())} }
                            td { {tier_label(l, &row.tier)} }
                            td { {schedule_label(l, &row.schedule, row.scan_cron.as_deref())} }
                            td { {row.required_agent_label.clone().unwrap_or_else(|| "—".to_owned())} }
                            td { class: "last-scan",
                                {last_scan(l, row.last_scan.as_ref())}
                                small { super::BacklogLink { filter: crate::api::BacklogFilter { container_id: Some(row.id), ..Default::default() },
                                    label: fill(FilterWords::IssuesOfNamed.get(l), &[("name", &row.reference)]),
                                    {outstanding(l, row.open_issues)} } }
                            }
                            // The same menu as a repository's row: what a reader opens, then what an administrator does.
                            td { class: "row-actions",
                                {
                                    let (id, name) = (row.id, row.display_name.clone());
                                    let item = move |action: TargetAction, aria: String, word: String, danger: bool| rsx! {
                                        button { r#type: "button", class: if danger { "menu-item danger" } else { "menu-item" },
                                            aria_label: "{aria}", onclick: move |_| on_action.call(action), "{word}" }
                                    };
                                    rsx! {
                                        details { class: "row-menu",
                                            summary { aria_label: fill(Text::TargetsMenuAria.get(l), &[("name", &name)]), "\u{22ef}" }
                                            div { class: "menu-list",
                                                {item(TargetAction::Release(id), fill(crate::i18n::release::Words::OpenAria.get(l), &[("name", &name)]), crate::i18n::release::Words::Open.get(l).to_owned(), false)}
                                                {item(TargetAction::Sbom(id), fill(Text::SbomAria.get(l), &[("name", &name)]), Text::SbomOpen.get(l).to_owned(), false)}
                                                {item(TargetAction::Export(id), fill(Text::ExportsAria.get(l), &[("name", &name)]), Text::ExportsOpen.get(l).to_owned(), false)}
                                                if administers {
                                                    hr {}
                                                    {item(TargetAction::Scan(id), fill(Text::ContainersAriaScan.get(l), &[("name", &name)]), format!("\u{25b6} {}", Text::TargetsMenuScan.get(l)), false)}
                                                    {item(TargetAction::Edit(id), fill(Text::ContainersAriaEdit.get(l), &[("name", &name)]), format!("\u{270e} {}", Text::TargetsMenuEdit.get(l)), false)}
                                                    {item(TargetAction::File(id), fill(Text::FilingAria.get(l), &[("name", &name)]), format!("\u{21c4} {}", Text::TargetsMenuFile.get(l)), false)}
                                                    {item(TargetAction::Delete(id), fill(Text::ContainersAriaDelete.get(l), &[("name", &name)]), format!("\u{2715} {}", Text::TargetsMenuDelete.get(l)), true)}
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

/// How a repository is cloned: no credential, a deployment key, or an HTTPS token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CredentialKind {
    #[default]
    None,
    Ssh,
    Https,
}

/// The schedule fields as typed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScheduleDraft {
    pub interval: String,
    pub cron: String,
    pub manual_only: bool,
}

impl ScheduleDraft {
    fn of(interval: Option<i32>, cron: Option<&str>, manual_only: bool) -> Self {
        Self {
            interval: interval.map(|m| m.to_string()).unwrap_or_default(),
            cron: cron.unwrap_or_default().to_owned(),
            manual_only,
        }
    }

    /// `(manual only, interval, expression)` as the routes read them. Manual only sends the clearing
    /// values beside it, which the server refuses otherwise; on a change an emptied interval is `0` —
    /// "absent" would leave it — and on a filing it is absent.
    ///
    /// # Errors
    /// An interval that is not a whole number of minutes.
    #[expect(clippy::type_complexity)]
    fn request(&self, editing: bool) -> Result<(Option<bool>, Option<i32>, Option<String>), Text> {
        if self.manual_only {
            return Ok((Some(true), editing.then_some(0), Some(String::new())));
        }
        let interval = match self.interval.trim() {
            "" => editing.then_some(0),
            typed => Some(
                typed
                    .parse::<i32>()
                    .map_err(|_| Text::ScheduleIntervalHint)?,
            ),
        };
        Ok((Some(false), interval, Some(self.cron.trim().to_owned())))
    }
}

/// A repository's form as typed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryDraft {
    pub url: String,
    pub branch: String,
    pub name: String,
    pub sub_path: String,
    pub tier: String,
    pub label: String,
    pub credential: CredentialKind,
    pub ssh_key_id: String,
    pub https_token_id: String,
    pub schedule: ScheduleDraft,
}

impl Default for RepositoryDraft {
    fn default() -> Self {
        Self {
            url: String::new(),
            branch: String::new(),
            name: String::new(),
            sub_path: String::new(),
            tier: "TIER_2_BUSINESS_OPERATIONAL".to_owned(),
            label: String::new(),
            credential: CredentialKind::None,
            ssh_key_id: String::new(),
            https_token_id: String::new(),
            schedule: ScheduleDraft::default(),
        }
    }
}

impl From<&RepositorySummary> for RepositoryDraft {
    /// The URL as the list shows it — masked when it carries an old credential, which the server keeps
    /// when the mask comes back untouched.
    fn from(row: &RepositorySummary) -> Self {
        Self {
            url: row.url.clone(),
            branch: row.branch.clone(),
            name: row.name.clone().unwrap_or_default(),
            sub_path: row.sub_path.clone().unwrap_or_default(),
            tier: row.tier.clone(),
            label: row.required_agent_label.clone().unwrap_or_default(),
            credential: if row.https_token_id.is_some() {
                CredentialKind::Https
            } else if row.ssh_key_id.is_some() {
                CredentialKind::Ssh
            } else {
                CredentialKind::None
            },
            ssh_key_id: row.ssh_key_id.clone().unwrap_or_default(),
            https_token_id: row.https_token_id.clone().unwrap_or_default(),
            schedule: ScheduleDraft::of(
                row.scan_interval_minutes,
                row.scan_cron.as_deref(),
                row.scan_manual_only,
            ),
        }
    }
}

impl RepositoryDraft {
    /// The kinds of credential the URL can use: a token only over HTTPS, a key only otherwise.
    #[must_use]
    pub fn credential_kinds(&self) -> [CredentialKind; 2] {
        if repository_url::is_https(&self.url) {
            [CredentialKind::None, CredentialKind::Https]
        } else {
            [CredentialKind::None, CredentialKind::Ssh]
        }
    }

    /// The body to send. Every field is sent — the empty string clears — and the credential the kind does
    /// not use is sent empty, so a switch from key to token is one save.
    ///
    /// # Errors
    /// An interval that is not a number.
    pub fn request(&self, editing: bool) -> Result<RepositoryRequest, Text> {
        let (manual_only, interval, cron) = self.schedule.request(editing)?;
        let kind = if self.credential_kinds().contains(&self.credential) {
            self.credential
        } else {
            CredentialKind::None
        };
        Ok(RepositoryRequest {
            url: Some(self.url.clone()),
            branch: Some(self.branch.clone()),
            name: Some(self.name.clone()),
            sub_path: Some(self.sub_path.clone()),
            scan_interval_minutes: interval,
            scan_cron: cron,
            scan_manual_only: manual_only,
            required_agent_label: Some(self.label.clone()),
            ssh_key_id: Some(if kind == CredentialKind::Ssh {
                self.ssh_key_id.clone()
            } else {
                String::new()
            }),
            https_token_id: Some(if kind == CredentialKind::Https {
                self.https_token_id.clone()
            } else {
                String::new()
            }),
            tier: Some(self.tier.clone()),
        })
    }
}

/// An image's form as typed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageDraft {
    pub registry: String,
    pub image_name: String,
    pub tag: String,
    pub tier: String,
    pub label: String,
    pub schedule: ScheduleDraft,
}

impl Default for ImageDraft {
    fn default() -> Self {
        Self {
            registry: String::new(),
            image_name: String::new(),
            tag: String::new(),
            tier: "TIER_2_BUSINESS_OPERATIONAL".to_owned(),
            label: String::new(),
            schedule: ScheduleDraft::default(),
        }
    }
}

impl From<&ContainerSummary> for ImageDraft {
    fn from(row: &ContainerSummary) -> Self {
        Self {
            registry: row.registry.clone().unwrap_or_default(),
            image_name: row.image_name.clone(),
            tag: row.tag.clone(),
            tier: row.tier.clone(),
            label: row.required_agent_label.clone().unwrap_or_default(),
            schedule: ScheduleDraft::of(
                row.scan_interval_minutes,
                row.scan_cron.as_deref(),
                row.scan_manual_only,
            ),
        }
    }
}

impl ImageDraft {
    /// # Errors
    /// An interval that is not a number.
    pub fn request(&self, editing: bool) -> Result<ContainerRequest, Text> {
        let (manual_only, interval, cron) = self.schedule.request(editing)?;
        Ok(ContainerRequest {
            registry: Some(self.registry.clone()),
            image_name: Some(self.image_name.clone()),
            tag: Some(self.tag.clone()),
            scan_interval_minutes: interval,
            scan_cron: cron,
            scan_manual_only: manual_only,
            required_agent_label: Some(self.label.clone()),
            tier: Some(self.tier.clone()),
        })
    }
}

/// The tier, the agent label and the schedule: the fields both forms share.
#[component]
pub fn CommonTargetFields(
    lang: Lang,
    tier: String,
    label: String,
    schedule: ScheduleDraft,
    on_tier: EventHandler<String>,
    on_label: EventHandler<String>,
    on_schedule: EventHandler<ScheduleDraft>,
) -> Element {
    let l = lang;
    let (s1, s2, s3) = (schedule.clone(), schedule.clone(), schedule.clone());
    rsx! {
        label { {Text::RepositoriesTargetTier.get(l)}
            select { value: "{tier}", onchange: move |e| on_tier.call(e.value()),
                option { value: "TIER_1_MISSION_CRITICAL", selected: tier == "TIER_1_MISSION_CRITICAL", {Text::RepositoriesTierOption1.get(l)} }
                option { value: "TIER_2_BUSINESS_OPERATIONAL", selected: tier == "TIER_2_BUSINESS_OPERATIONAL", {Text::RepositoriesTierOption2.get(l)} }
                option { value: "TIER_3_INTERNAL", selected: tier == "TIER_3_INTERNAL", {Text::RepositoriesTierOption3.get(l)} }
            }
        }
        label { {Text::RepositoriesAgentLabel.get(l)} " " small { "(" {Text::CommonOptional.get(l)} ")" }
            input { value: "{label}", placeholder: "customer-network", oninput: move |e| on_label.call(e.value()) }
            small { {Text::RepositoriesAgentHint.get(l)} }
        }
        label {
            input { r#type: "checkbox", checked: schedule.manual_only,
                onchange: move |e| on_schedule.call(ScheduleDraft { manual_only: e.checked(), ..s1.clone() }) }
            " " {Text::ScheduleManualOnlyLabel.get(l)}
        }
        if !schedule.manual_only {
            label { {Text::ScheduleIntervalLabel.get(l)}
                input { r#type: "number", min: "0", value: "{schedule.interval}",
                    oninput: move |e| on_schedule.call(ScheduleDraft { interval: e.value(), ..s2.clone() }) }
                small { {Text::ScheduleIntervalHint.get(l)} }
            }
            label { {Text::ScheduleCronLabel.get(l)}
                input { value: "{schedule.cron}", placeholder: "0 2 * * *",
                    oninput: move |e| on_schedule.call(ScheduleDraft { cron: e.value(), ..s3.clone() }) }
                small { {Text::ScheduleCronHint.get(l)} }
            }
            if !schedule.cron.trim().is_empty() && !schedule.interval.trim().is_empty() && schedule.interval.trim() != "0" {
                p { class: "warning", {Text::ScheduleCronWinsWarning.get(l)} }
            }
        }
    }
}

/// A repository's form — a pure component: the page holds the draft and sends it.
#[component]
pub fn RepositoryForm(
    lang: Lang,
    draft: RepositoryDraft,
    choices: CredentialChoices,
    editing: bool,
    on_change: EventHandler<RepositoryDraft>,
    on_submit: EventHandler<()>,
    on_cancel: EventHandler<()>,
) -> Element {
    let l = lang;
    let d = draft.clone();
    let tokens: Vec<(String, String)> = choices
        .tokens_for(&draft.url)
        .into_iter()
        .map(|t| (t.id.to_string(), format!("{} ({})", t.name, t.host)))
        .collect();
    let host = repository_url::host(&draft.url).unwrap_or_default();
    let field = move |set: fn(&mut RepositoryDraft, String)| {
        let d = d.clone();
        move |e: FormEvent| {
            let mut next = d.clone();
            set(&mut next, e.value());
            on_change.call(next);
        }
    };
    let kinds = draft.credential_kinds();
    let kind_value = |kind: CredentialKind| match kind {
        CredentialKind::None => "none",
        CredentialKind::Ssh => "ssh",
        CredentialKind::Https => "https",
    };
    let (dt, dl, ds) = (draft.clone(), draft.clone(), draft.clone());
    rsx! {
        form { class: "target-form", onsubmit: move |e: FormEvent| { e.prevent_default(); on_submit.call(()); },
            h2 { {if editing { Text::RepositoriesHeaderEdit.get(l) } else { Text::RepositoriesHeaderAdd.get(l) }} }
            label { {Text::RepositoriesUrlLabel.get(l)}
                input { required: true, value: "{draft.url}", placeholder: "https://github.com/org/repo.git",
                    oninput: field(|d, v| d.url = v) }
                small { {Text::RepositoriesUrlHint.get(l)} }
            }
            if repository_url::carries_credential(&draft.url) && !draft.url.contains("***@") {
                p { class: "warning", role: "alert", {Text::RepositoriesUrlCarriesSecret.get(l)} }
            }
            label { {Text::RepositoriesBranch.get(l)}
                input { value: "{draft.branch}", placeholder: "main", oninput: field(|d, v| d.branch = v) } }
            label { {Text::RepositoriesNameLabel.get(l)} " " small { "(" {Text::CommonOptional.get(l)} ")" }
                input { value: "{draft.name}", oninput: field(|d, v| d.name = v) } }
            label { {Text::RepositoriesSubpathLabel.get(l)} " " small { "(" {Text::CommonOptional.get(l)} ")" }
                input { value: "{draft.sub_path}", placeholder: "services/billing", oninput: field(|d, v| d.sub_path = v) }
                small { {Text::RepositoriesSubpathHintBefore.get(l)} } }
            label { {Text::RepositoriesCredentialLabel.get(l)}
                select {
                    onchange: field(|d, v| d.credential = match v.as_str() { "ssh" => CredentialKind::Ssh, "https" => CredentialKind::Https, _ => CredentialKind::None }),
                    for kind in kinds {
                        option { value: kind_value(kind), selected: draft.credential == kind,
                            {match kind {
                                CredentialKind::None => Text::RepositoriesCredentialNone.get(l),
                                CredentialKind::Ssh => Text::RepositoriesCredentialSsh.get(l),
                                CredentialKind::Https => Text::RepositoriesCredentialHttps.get(l),
                            }}
                        }
                    }
                }
            }
            if draft.credential == CredentialKind::Ssh && kinds.contains(&CredentialKind::Ssh) {
                label { {Text::RepositoriesSshKeyLabel.get(l)}
                    select { onchange: field(|d, v| d.ssh_key_id = v),
                        option { value: "", selected: draft.ssh_key_id.is_empty(), {Text::RepositoriesSshKeyNone.get(l)} }
                        for key in choices.ssh_keys.iter() {
                            option { value: "{key.id}", selected: draft.ssh_key_id == key.id.to_string(), "{key.name}" }
                        }
                    }
                }
            }
            if draft.credential == CredentialKind::Https && kinds.contains(&CredentialKind::Https) {
                label { {Text::RepositoriesHttpsTokenLabel.get(l)}
                    select { onchange: field(|d, v| d.https_token_id = v),
                        option { value: "", selected: draft.https_token_id.is_empty(), {Text::RepositoriesHttpsTokenPlaceholder.get(l)} }
                        for (id, name) in tokens.iter() {
                            option { value: "{id}", selected: draft.https_token_id == *id, "{name}" }
                        }
                    }
                    if tokens.is_empty() {
                        small { {fill(Text::RepositoriesHttpsTokenNoneForHost.get(l), &[("host", &host)])} }
                    } else {
                        small { {Text::RepositoriesHttpsTokenHint.get(l)} }
                    }
                }
            }
            CommonTargetFields { lang: l, tier: draft.tier.clone(), label: draft.label.clone(), schedule: draft.schedule.clone(),
                on_tier: move |tier| on_change.call(RepositoryDraft { tier, ..dt.clone() }),
                on_label: move |label| on_change.call(RepositoryDraft { label, ..dl.clone() }),
                on_schedule: move |schedule| on_change.call(RepositoryDraft { schedule, ..ds.clone() }),
            }
            button { r#type: "submit", {if editing { Text::CommonSave.get(l) } else { Text::CommonAdd.get(l) }} }
            button { r#type: "button", onclick: move |_| on_cancel.call(()), {Text::CommonCancel.get(l)} }
        }
    }
}

/// An image's form.
#[component]
pub fn ImageForm(
    lang: Lang,
    draft: ImageDraft,
    editing: bool,
    on_change: EventHandler<ImageDraft>,
    on_submit: EventHandler<()>,
    on_cancel: EventHandler<()>,
) -> Element {
    let l = lang;
    let d = draft.clone();
    let field = move |set: fn(&mut ImageDraft, String)| {
        let d = d.clone();
        move |e: FormEvent| {
            let mut next = d.clone();
            set(&mut next, e.value());
            on_change.call(next);
        }
    };
    let (dt, dl, ds) = (draft.clone(), draft.clone(), draft.clone());
    rsx! {
        form { class: "target-form", onsubmit: move |e: FormEvent| { e.prevent_default(); on_submit.call(()); },
            h2 { {if editing { Text::ContainersHeaderEdit.get(l) } else { Text::ContainersHeaderAdd.get(l) }} }
            label { {Text::ContainersRegistry.get(l)} " " small { "(" {Text::CommonOptional.get(l)} ")" }
                input { value: "{draft.registry}", placeholder: "ghcr.io", oninput: field(|d, v| d.registry = v) }
                small { {Text::ContainersRegistryHint.get(l)} } }
            label { {Text::ContainersImageNameLabel.get(l)}
                input { required: true, value: "{draft.image_name}", placeholder: "org/service", oninput: field(|d, v| d.image_name = v) } }
            label { {Text::ContainersTag.get(l)}
                input { value: "{draft.tag}", placeholder: "latest", oninput: field(|d, v| d.tag = v) }
                small { {Text::ContainersTagHint.get(l)} } }
            CommonTargetFields { lang: l, tier: draft.tier.clone(), label: draft.label.clone(), schedule: draft.schedule.clone(),
                on_tier: move |tier| on_change.call(ImageDraft { tier, ..dt.clone() }),
                on_label: move |label| on_change.call(ImageDraft { label, ..dl.clone() }),
                on_schedule: move |schedule| on_change.call(ImageDraft { schedule, ..ds.clone() }),
            }
            button { r#type: "submit", {if editing { Text::CommonSave.get(l) } else { Text::CommonAdd.get(l) }} }
            button { r#type: "button", onclick: move |_| on_cancel.call(()), {Text::CommonCancel.get(l)} }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_draft_sends_every_field_and_the_unused_credential_empty() {
        let draft = RepositoryDraft {
            url: "https://github.com/org/app.git".to_owned(),
            credential: CredentialKind::Ssh,
            ssh_key_id: "k".to_owned(),
            https_token_id: "t".to_owned(),
            ..RepositoryDraft::default()
        };
        // An SSH key over HTTPS is not a choice the URL allows: none is sent.
        let request = draft.request(true).expect("request");
        assert_eq!(request.ssh_key_id.as_deref(), Some(""));
        assert_eq!(request.https_token_id.as_deref(), Some(""));
        let https = RepositoryDraft {
            credential: CredentialKind::Https,
            ..draft
        };
        let request = https.request(true).expect("request");
        assert_eq!(request.https_token_id.as_deref(), Some("t"));
        assert_eq!(request.ssh_key_id.as_deref(), Some(""));
    }

    #[test]
    fn an_emptied_interval_clears_on_a_change_and_is_absent_on_a_filing() {
        let draft = ScheduleDraft::default();
        assert_eq!(
            draft.request(true),
            Ok((Some(false), Some(0), Some(String::new())))
        );
        assert_eq!(
            draft.request(false),
            Ok((Some(false), None, Some(String::new())))
        );
        let manual = ScheduleDraft {
            manual_only: true,
            interval: "60".to_owned(),
            cron: "0 2 * * *".to_owned(),
        };
        assert_eq!(
            manual.request(true),
            Ok((Some(true), Some(0), Some(String::new())))
        );
        let typo = ScheduleDraft {
            interval: "sixty".to_owned(),
            ..ScheduleDraft::default()
        };
        assert_eq!(typo.request(true), Err(Text::ScheduleIntervalHint));
    }
}
