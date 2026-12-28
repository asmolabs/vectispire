//! Is the perimeter complete? (lot I §2) — for every target the reader sees, when each scanner last produced a
//! result, and for every imported forge, the repositories no target files. Offered to every account and to the
//! audit reader, whose question it is; the forges' section to the roles that see every target and to the audit
//! reader, as the server serves it (`EstateInventoryReader`).
//!
//! **Three states per scanner, never two**: ran (an empty result is a result), failed — absent, never drawn as a
//! success — and never ran. A cell says which in words, its tint only repeating them. A forge whose listing failed
//! says *unknown*, never an empty list: the server answers no list for it, and the screen draws none.

use super::table::ServerPager;
use super::words::{day, minute};
use super::{Downloads, Loaded, Offer, use_api, use_api_when};
use crate::api::{COVERAGE_PAGE, CoverageQuery, forges_csv};
use crate::app::use_lang;
use crate::i18n::coverage::Words;
use crate::i18n::{Lang, fill};
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_contracts::role::Role;
use vectispire_contracts::scan_coverage::{
    CoverageCounts, Flag, ForgeInventory, ForgeInventoryReport, InventoryStatus,
    MAX_STALE_AFTER_DAYS, Outcome, Scanner, ScannerCoverage, ScannerState, StateFilter,
    TargetCoverage,
};
use vectispire_contracts::target::TargetKind;

/// The scanners, in the table's column order, with the name each is shown under.
pub const COLUMNS: [(Scanner, &str); 5] = [
    (Scanner::Syft, "Syft"),
    (Scanner::Grype, "Grype"),
    (Scanner::Gitleaks, "Gitleaks"),
    (Scanner::Semgrep, "Semgrep"),
    (Scanner::Checkov, "Checkov"),
];

/// Whether the forges' inventory is offered: the roles that see every target, and the audit reader.
#[must_use]
pub fn reads_forge_inventory(role: Option<Role>) -> bool {
    role.is_some_and(|role| role.has_global_security_scope() || role.is_confined_to_audit_log())
}

/// The window typed, read as the server reads it: a whole number of days from 1 to 3650.
#[must_use]
pub fn window_of(text: &str) -> Option<i64> {
    text.trim()
        .parse::<i64>()
        .ok()
        .filter(|days| (1..=MAX_STALE_AFTER_DAYS).contains(days))
}

const fn state_word(state: ScannerState) -> Words {
    match state {
        ScannerState::Current => Words::StateCurrent,
        ScannerState::Stale => Words::StateStale,
        ScannerState::Failing => Words::StateFailing,
        ScannerState::NeverRun => Words::StateNeverRun,
    }
}

const fn flag_word(flag: Flag) -> Words {
    match flag {
        Flag::NeverScanned => Words::FlagNeverScanned,
        Flag::ScannerNeverRun => Words::FlagScannerNeverRun,
        Flag::Failing => Words::FlagFailing,
        Flag::Stale => Words::FlagStale,
    }
}

const fn filter_word(filter: StateFilter) -> Words {
    match filter {
        StateFilter::NeverScanned => Words::FlagNeverScanned,
        StateFilter::ScannerNeverRun => Words::FlagScannerNeverRun,
        StateFilter::Failing => Words::FlagFailing,
        StateFilter::Stale => Words::FlagStale,
        StateFilter::Covered => Words::FlagCovered,
    }
}

/// An inventory's reason in the reader's language. The two sentences the server writes itself are recognised
/// and said here; anything else is the forge's own code and detail ("forge_unavailable: refused"), shown as sent.
fn reason_words(lang: Lang, reason: &str) -> String {
    if reason == "No listing of this forge has finished." {
        return Words::ReasonNoListing.get(lang).to_owned();
    }
    reason
        .strip_suffix(" namespace(s) could not be read; their repositories are not listed.")
        .filter(|count| count.parse::<usize>().is_ok())
        .map_or_else(
            || reason.to_owned(),
            |count| fill(Words::ReasonUnreadable.get(lang), &[("count", count)]),
        )
}
#[component]
pub fn ScanCoverage() -> Element {
    let l = use_lang()();
    let session = use_session();
    let role = session().map(|s| s.role());
    let mut query = use_signal(CoverageQuery::default);
    let mut days_text = use_signal(|| query.peek().stale_after_days.to_string());
    let mut state_draft = use_signal(|| None::<StateFilter>);
    let mut kind_draft = use_signal(|| None::<TargetKind>);
    let mut invalid = use_signal(|| false);
    let report = use_api(move |api, token| {
        let asked = query();
        async move { api.scan_coverage(&token, asked).await }
    });
    let inventory = use_api_when(move |api, token| {
        let days = query().stale_after_days;
        reads_forge_inventory(role)
            .then_some(async move { api.forge_inventory(&token, days).await })
    });
    let apply = move |event: FormEvent| {
        event.prevent_default();
        match window_of(&days_text()) {
            Some(days) => {
                invalid.set(false);
                query.set(CoverageQuery {
                    stale_after_days: days,
                    state: state_draft(),
                    kind: kind_draft(),
                    offset: 0,
                });
            }
            None => invalid.set(true),
        }
    };
    let asked = query();
    let mut offers = vec![Offer::new(Words::ExportCsv.get(l), asked.csv())];
    if reads_forge_inventory(role) {
        offers.push(Offer::new(
            Words::ForgesCsv.get(l),
            forges_csv(asked.stale_after_days),
        ));
    }
    rsx! {
        section { class: "scan-coverage",
            div { class: "page-head with-action",
                div {
                    h1 { {Words::Title.get(l)} }
                    p { class: "subtitle", {Words::Subtitle.get(l)} }
                }
                div { class: "head-actions", Downloads { lang: l, offers } }
            }
            form { class: "card search-bar", aria_label: Words::Filters.get(l), onsubmit: apply,
                label { class: "narrow", {Words::Window.get(l)}
                    input { id: "coverage-days", r#type: "number", min: "1", max: "{MAX_STALE_AFTER_DAYS}",
                        inputmode: "numeric", value: "{days_text}", aria_describedby: "coverage-days-help",
                        title: Words::WindowHelp.get(l),
                        aria_invalid: if invalid() { "true" } else { "false" },
                        oninput: move |event: FormEvent| days_text.set(event.value()) }
                }
                label { {Words::StateLabel.get(l)}
                    select { id: "coverage-state",
                        onchange: move |event: FormEvent| state_draft.set(StateFilter::from_wire(&event.value())),
                        option { value: "", selected: state_draft().is_none(), {Words::AllStates.get(l)} }
                        for filter in StateFilter::ALL.iter().copied() {
                            option { key: "{filter.wire_name()}", value: "{filter.wire_name()}",
                                selected: state_draft() == Some(filter), {filter_word(filter).get(l)} }
                        }
                    }
                }
                label { {Words::KindLabel.get(l)}
                    select { id: "coverage-kind",
                        onchange: move |event: FormEvent| kind_draft.set(TargetKind::from_wire(&event.value())),
                        option { value: "", selected: kind_draft().is_none(), {Words::AllKinds.get(l)} }
                        option { value: "repository", selected: kind_draft() == Some(TargetKind::Repository), {Words::Repositories.get(l)} }
                        option { value: "container", selected: kind_draft() == Some(TargetKind::Container), {Words::Images.get(l)} }
                    }
                }
                button { r#type: "submit", {Words::Apply.get(l)} }
                small { id: "coverage-days-help", class: if invalid() { "error help-line" } else { "hint help-line" },
                    {Words::WindowHelp.get(l)} }
            }
            {Loaded::of(l, report).lead(Words::LoadFailed.get(l)).show(|page| {
                let page = page.clone();
                let from = page.offset;
                let total = u32::try_from(page.total).unwrap_or(u32::MAX);
                rsx! {
                    CoverageFigures { lang: l, counts: page.counts }
                    ServerPager { lang: l, offset: from, size: COVERAGE_PAGE, shown: page.items.len(), total: Some(u64::from(total)),
                        on_offset: move |at| query.with_mut(|q| q.offset = at) }
                    CoverageTable { lang: l, items: page.items.clone() }
                    ServerPager { lang: l, offset: from, size: COVERAGE_PAGE, shown: page.items.len(), total: Some(u64::from(total)),
                        on_offset: move |at| query.with_mut(|q| q.offset = at) }
                }
            })}
            p { class: "hint", {Words::Footnote.get(l)} }
            if reads_forge_inventory(role) {
                section { class: "card", aria_labelledby: "coverage-forges",
                    h2 { id: "coverage-forges", {Words::ForgesTitle.get(l)} }
                    p { class: "hint", {Words::ForgesHint.get(l)} }
                    {Loaded::asked(l, inventory).lead(Words::ForgesLoadFailed.get(l)).show(|report| rsx! {
                        ForgeInventoryView { lang: l, report: report.clone() }
                    })}
                }
            }
        }
    }
}

/// The counts over every target the reader sees — a pure component.
#[component]
pub fn CoverageFigures(lang: Lang, counts: CoverageCounts) -> Element {
    let l = lang;
    rsx! {
        div { class: "kpis coverage-kpis",
            div { class: "card kpi", span { class: "kpi-label", {Words::Targets.get(l)} } span { class: "kpi-value", "{counts.targets}" } }
            div { class: "card kpi", span { class: "kpi-label", {Words::Covered.get(l)} } span { class: "kpi-value ok-ink", "{counts.covered}" } }
            div { class: "card kpi", span { class: "kpi-label", {Words::NeverScanned.get(l)} }
                span { class: if counts.never_scanned > 0 { "kpi-value warning-ink" } else { "kpi-value" }, "{counts.never_scanned}" } }
            div { class: "card kpi", span { class: "kpi-label", {Words::ScannerNeverRun.get(l)} }
                span { class: if counts.scanner_never_run > 0 { "kpi-value warning-ink" } else { "kpi-value" }, "{counts.scanner_never_run}" } }
            div { class: "card kpi", span { class: "kpi-label", {Words::Failing.get(l)} }
                span { class: if counts.failing > 0 { "kpi-value danger-ink" } else { "kpi-value" }, "{counts.failing}" } }
            div { class: "card kpi", span { class: "kpi-label", {Words::Stale.get(l)} }
                span { class: if counts.stale > 0 { "kpi-value warning-ink" } else { "kpi-value" }, "{counts.stale}" } }
        }
    }
}

/// One scanner's cell: its state in words, its last success, and its latest attempt when that failed.
#[component]
fn ScannerCell(lang: Lang, coverage: ScannerCoverage) -> Element {
    let l = lang;
    let success = match coverage.last_success_at {
        Some(at) => fill(Words::LastSuccess.get(l), &[("date", &day(at))]),
        None => Words::NoSuccess.get(l).to_owned(),
    };
    let failed = (coverage.last_outcome == Some(Outcome::Failed)).then(|| {
        fill(
            Words::LatestFailed.get(l),
            &[(
                "date",
                &coverage.last_failure_at.map(day).unwrap_or_default(),
            )],
        )
    });
    // The state and the day in the cell, the sentences in its title and for a screen reader: three lines a
    // cell made a table of five scanners unreadable.
    let said = failed
        .as_ref()
        .map_or_else(|| success.clone(), |failed| format!("{success} · {failed}"));
    rsx! {
        span { class: "scanner-cell", title: "{said}",
            span { class: "tag coverage-{coverage.state.wire_name()}", {state_word(coverage.state).get(l)} }
            if failed.is_some() { span { class: "failed-mark danger-ink", aria_hidden: "true", " \u{26a0}" } }
            small { class: "muted", aria_hidden: "true",
                {coverage.last_success_at.map_or_else(|| "\u{2014}".to_owned(), day)} }
            span { class: "visually-hidden", "{said}" }
        }
    }
}

/// The targets, a row each and a column per scanner — a pure component. A scanner an image is not examined by
/// says so, rather than a blank that would read as "never ran".
#[component]
pub fn CoverageTable(lang: Lang, items: Vec<TargetCoverage>) -> Element {
    let l = lang;
    rsx! {
        if items.is_empty() {
            p { class: "muted", {Words::Empty.get(l)} }
        } else {
            // A region the keyboard can reach: the cells hold no link, so without it a table wider than the
            // screen scrolls for the mouse only (axe: scrollable-region-focusable).
            div { class: "table-scroll card flush", tabindex: "0", role: "region", aria_label: Words::TableRegion.get(l),
            table { class: "coverage compact-coverage",
                thead { tr {
                    th { scope: "col", {Words::ColTarget.get(l)} }
                    th { scope: "col", {Words::ColLastScan.get(l)} }
                    th { scope: "col", {Words::ColFlags.get(l)} }
                    for (_, name) in COLUMNS { th { key: "{name}", scope: "col", "{name}" } }
                } }
                tbody {
                    for target in items.iter() {
                        tr { key: "{target.kind.wire_name()}-{target.id}",
                            th { scope: "row",
                                strong { title: "{target.name}", {super::targets::short_image(&target.name)} }
                                br {}
                                small { class: "muted location", title: "{target.location}",
                                    {match target.kind { TargetKind::Repository => Words::Repository.get(l), TargetKind::Container => Words::Image.get(l) }}
                                    " · {target.location}"
                                }
                            }
                            td { {target.last_scan_at.map_or_else(|| Words::Never.get(l).to_owned(), minute)} }
                            td {
                                if target.flags.is_empty() {
                                    span { class: "tag passed", {Words::FlagCovered.get(l)} }
                                }
                                for flag in target.flags.iter().copied() {
                                    span { key: "{flag.wire_name()}", class: "tag flag-{flag.wire_name()}", {flag_word(flag).get(l)} }
                                    " "
                                }
                            }
                            for (scanner, name) in COLUMNS {
                                td { key: "{name}",
                                    match target.scanners.iter().find(|s| s.scanner == scanner) {
                                        Some(coverage) => rsx! { ScannerCell { lang: l, coverage: coverage.clone() } },
                                        None => rsx! { span { class: "muted",
                                            span { aria_hidden: "true", "\u{2014}" }
                                            span { class: "visually-hidden", {Words::NotApplicable.get(l)} } } },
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

/// The forges' inventory — a pure component.
#[component]
pub fn ForgeInventoryView(lang: Lang, report: ForgeInventoryReport) -> Element {
    let l = lang;
    rsx! {
        if report.forges.is_empty() {
            p { class: "muted", {Words::ForgesNone.get(l)} }
        }
        for forge in report.forges.iter() {
            ForgeCard { key: "{forge.connection_id}", lang: l, forge: forge.clone() }
        }
    }
}

#[component]
fn ForgeCard(lang: Lang, forge: ForgeInventory) -> Element {
    let l = lang;
    let (status, word) = match forge.status {
        InventoryStatus::Complete => ("complete", Words::InventoryComplete),
        InventoryStatus::Incomplete => ("incomplete", Words::InventoryIncomplete),
        InventoryStatus::Unknown => ("unknown", Words::InventoryUnknown),
    };
    let heading = format!("forge-{}", forge.connection_id);
    rsx! {
        article { class: "forge-inventory", aria_labelledby: "{heading}",
            h3 { id: "{heading}", "{forge.name} " span { class: "tag inventory-{status}", {word.get(l)} } }
            p { class: "muted",
                "{forge.base_url} · "
                {match forge.listed_at {
                    Some(at) => fill(Words::ListedAt.get(l), &[("date", &minute(at))]),
                    None => Words::NeverListed.get(l).to_owned(),
                }}
                if forge.listing_stale && forge.listed_at.is_some() { " · " span { class: "warning", {Words::ListingStale.get(l)} } }
                if forge.listing_in_progress { " · " {Words::ListingRunning.get(l)} }
                if let Some(listed) = forge.listed { " · " {fill(Words::Listed.get(l), &[("count", &listed.to_string())])} }
            }
            if let Some(reason) = forge.reason.as_deref() { p { class: "muted", small { {reason_words(l, reason)} } } }
            match forge.missing.as_deref() {
                None => rsx! { p { class: "warning", {Words::UnknownHelp.get(l)} } },
                Some(missing) => rsx! {
                    if forge.status == InventoryStatus::Incomplete { p { class: "warning", {Words::IncompleteHelp.get(l)} } }
                    if missing.is_empty() {
                        p { {Words::MissingNone.get(l)} }
                    } else {
                        p { {fill(Words::MissingCount.get(l), &[("count", &missing.len().to_string())])} }
                        ul { class: "missing-repositories",
                            for repository in missing.iter() {
                                li { key: "{repository.full_path}",
                                    code { "{repository.full_path}" }
                                    if repository.archived == Some(true) { " " span { class: "tag", {Words::Archived.get(l)} } }
                                    if repository.fork == Some(true) { " " span { class: "tag", {Words::Fork.get(l)} } }
                                }
                            }
                        }
                    }
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{reads_forge_inventory, reason_words, window_of};
    use crate::i18n::Lang;

    /// The inventory's own two sentences read in French; a forge's code and detail are shown as sent.
    #[test]
    fn the_inventory_s_reasons_read_in_the_reader_s_language() {
        assert_eq!(
            reason_words(Lang::Fr, "No listing of this forge has finished."),
            "Aucun inventaire de cette forge n'est terminé."
        );
        assert_eq!(
            reason_words(
                Lang::Fr,
                "2 namespace(s) could not be read; their repositories are not listed."
            ),
            "2 espace(s) de noms illisible(s) : leurs dépôts ne sont pas listés."
        );
        assert_eq!(
            reason_words(Lang::Fr, "forge_unavailable: refused"),
            "forge_unavailable: refused"
        );
        assert_eq!(
            reason_words(Lang::En, "No listing of this forge has finished."),
            "No listing of this forge has finished."
        );
    }
    use vectispire_contracts::role::Role;

    #[test]
    fn the_inventory_is_offered_as_the_server_serves_it() {
        for role in [
            Role::Superuser,
            Role::Admin,
            Role::Ciso,
            Role::Auditor,
            Role::AuditReader,
        ] {
            assert!(reads_forge_inventory(Some(role)), "{role:?}");
        }
        for role in [Role::SecurityChampion, Role::User] {
            assert!(!reads_forge_inventory(Some(role)), "{role:?}");
        }
        assert!(!reads_forge_inventory(None));
    }

    #[test]
    fn the_window_is_read_as_the_server_reads_it() {
        assert_eq!(window_of(" 7 "), Some(7));
        assert_eq!(window_of("0"), None);
        assert_eq!(window_of("3651"), None);
        assert_eq!(window_of("a week"), None);
    }
}
