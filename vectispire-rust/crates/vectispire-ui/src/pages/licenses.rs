//! The licences: the inventory of the targets the reader sees, the estate's figures for a reader who
//! sees all of it (the server refuses the others, and the page says why), the conflicts with a
//! proprietary release, the compatibility matrix, and the policy — a security lead's to change.

use super::failure_text;
use super::table::{SortHeader, SortKey, TablePager, use_table};
use super::{Loaded, LoadedValue, use_api};
use crate::api::{Api, ApiFailure};
use crate::app::use_lang;
use crate::i18n::configuration::Words;
use crate::i18n::governance::Words as Gov;
use crate::i18n::{Lang, Text, fill};
use crate::session::Bearer;
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_contracts::license_inventory::{
    Compatibility, CompatibilityCell, ConflictVerdict, LicenseConflict, LicenseEntry,
    LicensePolicyRequest, RuleNote, TargetKind,
};
use vectispire_contracts::license_policy::LicenseRiskCategory;
use vectispire_contracts::role::Role;

/// The inventory — a pure component.
/// A risk in the reader's words.
const fn risk_word(lang: Lang, risk: LicenseRiskCategory) -> &'static str {
    match risk {
        LicenseRiskCategory::Permissive => Words::LicensesRiskPermissive,
        LicenseRiskCategory::WeakCopyleft => Words::LicensesRiskWeakCopyleft,
        LicenseRiskCategory::StrongCopyleft => Words::LicensesRiskStrongCopyleft,
        LicenseRiskCategory::Forbidden => Words::LicensesRiskForbidden,
        LicenseRiskCategory::Unknown => Words::LicensesRiskUnknown,
    }
    .get(lang)
}

/// How loud a risk is drawn: none for permissive, rising with what a licence asks of the product.
const fn risk_tint(risk: LicenseRiskCategory) -> &'static str {
    match risk {
        LicenseRiskCategory::Permissive => "verdict-passing",
        LicenseRiskCategory::WeakCopyleft => "severity-medium",
        LicenseRiskCategory::StrongCopyleft => "severity-high",
        LicenseRiskCategory::Forbidden => "severity-critical",
        LicenseRiskCategory::Unknown => "",
    }
}

/// The matrix's rows, the kinds of release a target makes, in the reader's words; the server names them in
/// capitals, and the screen showed them so.
fn release_word(lang: Lang, kind: &str) -> String {
    match kind {
        "PROPRIETARY_COMMERCIAL" => Gov::LicensesReleaseProprietary.get(lang).to_owned(),
        "OPEN_SOURCE_PERMISSIVE" => Gov::LicensesReleasePermissive.get(lang).to_owned(),
        "GPL_COMPLIANT" => Gov::LicensesReleaseGpl.get(lang).to_owned(),
        other => other.to_owned(),
    }
}

/// The matrix's columns: a dependency's licence category, as the inventory already words it.
fn category_word(lang: Lang, category: &str) -> String {
    LicenseRiskCategory::from_wire(category).map_or_else(
        || category.to_owned(),
        |risk| risk_word(lang, risk).to_owned(),
    )
}

const fn compatibility_word(lang: Lang, compatibility: Compatibility) -> &'static str {
    match compatibility {
        Compatibility::Compatible => Gov::LicensesCompatible,
        Compatibility::Conditional => Gov::LicensesConditional,
        Compatibility::IncompatibleBlocking => Gov::LicensesIncompatible,
    }
    .get(lang)
}

const fn compatibility_tint(compatibility: Compatibility) -> &'static str {
    match compatibility {
        Compatibility::Compatible => "verdict-passing",
        Compatibility::Conditional => "severity-medium",
        Compatibility::IncompatibleBlocking => "severity-critical",
    }
}

const fn note_word(lang: Lang, note: RuleNote) -> &'static str {
    match note {
        RuleNote::PermissiveInProprietary
        | RuleNote::PermissiveInPermissive
        | RuleNote::PermissiveInGpl => Gov::LicensesNotePermissive,
        RuleNote::WeakCopyleftInProprietary | RuleNote::WeakCopyleftInPermissive => {
            Gov::LicensesNoteWeak
        }
        RuleNote::StrongCopyleftInProprietary => Gov::LicensesNoteStrongProprietary,
        RuleNote::StrongCopyleftInPermissive => Gov::LicensesNoteStrongPermissive,
        RuleNote::StrongCopyleftInGpl => Gov::LicensesNoteStrongGpl,
        RuleNote::ForbiddenInProprietary => Gov::LicensesNoteForbidden,
    }
    .get(lang)
}

const fn verdict_word(lang: Lang, verdict: ConflictVerdict) -> &'static str {
    match verdict {
        ConflictVerdict::ForbiddenLicence => Gov::LicensesVerdictForbidden,
        ConflictVerdict::StrongCopyleftProprietary => Gov::LicensesVerdictStrongProprietary,
        ConflictVerdict::StrongCopyleftReciprocal => Gov::LicensesVerdictStrongReciprocal,
        ConflictVerdict::WeakCopyleft => Gov::LicensesVerdictWeak,
        ConflictVerdict::Permissive => Gov::LicensesVerdictPermissive,
        ConflictVerdict::UnknownLicence => Gov::LicensesVerdictUnknown,
    }
    .get(lang)
}

const fn verdict_tint(verdict: ConflictVerdict) -> &'static str {
    match verdict {
        ConflictVerdict::ForbiddenLicence | ConflictVerdict::StrongCopyleftProprietary => {
            "severity-critical"
        }
        ConflictVerdict::StrongCopyleftReciprocal => "severity-high",
        ConflictVerdict::WeakCopyleft => "severity-medium",
        ConflictVerdict::Permissive => "verdict-passing",
        ConflictVerdict::UnknownLicence => "",
    }
}

/// The compatibility matrix as a matrix: a row a kind of release, a column a licence category, a tag a cell
/// with its reason on hover. Listed as triples in capitals, it read as the server's tables, not an answer.
#[component]
pub fn CompatibilityMatrix(lang: Lang, cells: Vec<CompatibilityCell>) -> Element {
    let l = lang;
    let mut rows: Vec<String> = Vec::new();
    let mut columns: Vec<String> = Vec::new();
    for cell in &cells {
        if !rows.contains(&cell.target_license_type) {
            rows.push(cell.target_license_type.clone());
        }
        if !columns.contains(&cell.dependency_license_category) {
            columns.push(cell.dependency_license_category.clone());
        }
    }
    // Columns from the most open to the most restricted, as the inventory sorts its risks.
    columns.sort_by_key(|c| LicenseRiskCategory::from_wire(c).map_or(i64::MAX, |r| r as i64));
    rsx! {
        div { class: "table-scroll",
            table { class: "license-matrix",
                thead { tr {
                    th { {Gov::LicensesMatrixRelease.get(l)} }
                    for column in columns.iter() { th { key: "{column}", {category_word(l, column)} } }
                } }
                tbody {
                    for row in rows.iter() {
                        tr { key: "{row}",
                            th { scope: "row", {release_word(l, row)} }
                            for column in columns.iter() {
                                td { key: "{column}",
                                    match cells.iter().find(|c| &c.target_license_type == row && &c.dependency_license_category == column) {
                                        Some(cell) => rsx! {
                                            span { class: "tag {compatibility_tint(cell.compatibility)}", title: note_word(l, cell.note),
                                                {compatibility_word(l, cell.compatibility)} }
                                        },
                                        None => rsx! { span { class: "muted", "—" } },
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        p { class: "hint", {Gov::LicensesMatrixHint.get(l)} }
    }
}

/// Whether the inventory read no licence or no version: the scanners write `UNKNOWN`, `NOASSERTION` or nothing,
/// and the screen showed those words as they came, in capitals and in English.
fn unread(value: &str) -> bool {
    let value = value.trim();
    value.is_empty()
        || value.eq_ignore_ascii_case("unknown")
        || value.eq_ignore_ascii_case("noassertion")
}

/// How many dependencies a target's group holds, in the reader's words.
fn group_count(lang: Lang, count: usize) -> String {
    if count == 1 {
        Words::LicensesGroupCountOne.get(lang).to_owned()
    } else {
        fill(
            Words::LicensesGroupCount.get(lang),
            &[("count", &count.to_string())],
        )
    }
}

/// A target's kind in the reader's words.
fn kind_word(lang: Lang, kind: TargetKind) -> &'static str {
    if kind == TargetKind::Container {
        Text::IssuesKindImage.get(lang)
    } else {
        Text::IssuesKindRepository.get(lang)
    }
}

/// The inventory, a group a target — the target named once over its dependencies rather than on every line —,
/// narrowed by risk and by target, and, from the figures above it, to what the policy refuses. A pure component.
#[component]
pub fn LicenseTable(
    lang: Lang,
    rows: Vec<LicenseEntry>,
    #[props(default)] only_refused: bool,
) -> Element {
    let l = lang;
    let table = use_table();
    let mut risk = use_signal(|| None::<LicenseRiskCategory>);
    let mut target = use_signal(String::new);
    let mut targets: Vec<String> = rows.iter().map(|r| r.target_name.clone()).collect();
    targets.sort();
    targets.dedup();
    let mut kept: Vec<LicenseEntry> = rows
        .into_iter()
        .filter(|r| !only_refused || !r.compliant)
        .filter(|r| risk().is_none_or(|wanted| r.risk_category == wanted))
        .filter(|r| target().is_empty() || r.target_name == target())
        .collect();
    // Grouped first, sorted within: the column asked orders each target's lines, never mixes the targets.
    kept.sort_by(|a, b| a.target_name.cmp(&b.target_name));
    let total = kept.len();
    let count_of = |name: &str| kept.iter().filter(|r| r.target_name == name).count();
    let counts: Vec<(String, usize)> = targets.iter().map(|t| (t.clone(), count_of(t))).collect();
    let page = table.arrange(&kept, |entry, column| {
        let within = match column {
            "version" => entry.package_version.clone(),
            "license" => entry.license.clone(),
            // The categories are declared from the most open to the most restricted: that order, not the alphabet's.
            "risk" => format!("{:02}", entry.risk_category as i64),
            _ => entry.package_name.clone().unwrap_or_default(),
        };
        SortKey::text(&format!("{}\u{1}{within}", entry.target_name))
    });
    rsx! {
        div { class: "filters licence-filters",
            label { span { class: "visually-hidden", {Words::LicensesFilterRisk.get(l)} }
                select { onchange: move |e| risk.set(LicenseRiskCategory::from_wire(&e.value())),
                    option { value: "", selected: risk().is_none(), {Words::LicensesAllRisks.get(l)} }
                    for category in LicenseRiskCategory::ALL.iter().copied() {
                        option { key: "{category.wire_name()}", value: "{category.wire_name()}", selected: risk() == Some(category), {risk_word(l, category)} }
                    }
                } }
            label { span { class: "visually-hidden", {Words::LicensesFilterTarget.get(l)} }
                select { onchange: move |e| target.set(e.value()),
                    option { value: "", selected: target().is_empty(), {Words::LicensesAllTargets.get(l)} }
                    for name in targets.iter() {
                        option { key: "{name}", value: "{name}", selected: target() == *name, {super::targets::short_image(name)} }
                    }
                } }
        }
        if only_refused { p { class: "hint", role: "status", {Words::LicensesOnlyRefused.get(l)} } }
        if page.is_empty() {
            p { {Words::LicensesNone.get(l)} }
        } else {
            div { class: "table-scroll card flush",
            table { class: "licences",
                thead { tr {
                    SortHeader { table, column: "package", label: Words::LicensesColPackage.get(l), class: "package" }
                    SortHeader { table, column: "version", label: Words::LicensesColVersion.get(l), class: "version" }
                    SortHeader { table, column: "license", label: Words::LicensesColLicense.get(l), class: "license" }
                    SortHeader { table, column: "risk", label: Words::LicensesColRisk.get(l), class: "risk" }
                } }
                tbody {
                    for (index, entry) in page.iter().enumerate() {
                        Fragment { key: "{index}",
                        if index == 0 || page[index - 1].target_name != entry.target_name {
                            tr { class: "group",
                                th { colspan: "4", scope: "rowgroup", title: "{entry.target_name}",
                                    {super::targets::short_image(&entry.target_name)}
                                    small { class: "muted",
                                        " \u{b7} " {kind_word(l, entry.target_kind)} " \u{b7} "
                                        {group_count(l, counts.iter().find(|(t, _)| *t == entry.target_name).map_or(0, |(_, c)| *c))} } } }
                        }
                        tr { class: if entry.compliant { "" } else { "danger" },
                            td { strong { {entry.package_name.clone().unwrap_or_default()} } }
                            td { if unread(&entry.package_version) { span { class: "muted", "\u{2014}" } } else { code { "{entry.package_version}" } } }
                            td {
                                if unread(&entry.license) {
                                    // No licence read is not one allowed: said as unknown, not "Allowed" in green.
                                    span { class: "tag", {Words::LicensesRiskUnknown.get(l)} }
                                } else {
                                    code { "{entry.license}" } " "
                                    span { class: if entry.compliant { "tag verdict-passing" } else { "tag severity-critical" },
                                        {if entry.compliant { Words::LicensesCompliant.get(l) } else { Words::LicensesRefused.get(l) }} }
                                }
                            }
                            td { span { class: "tag {risk_tint(entry.risk_category)}", {risk_word(l, entry.risk_category)} } }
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

/// What the policy refuses, first on the page — a pure component; nothing when nothing is refused.
#[component]
pub fn RefusedLicences(lang: Lang, rows: Vec<LicenseEntry>) -> Element {
    let l = lang;
    let refused: Vec<&LicenseEntry> = rows.iter().filter(|r| !r.compliant).collect();
    rsx! {
        if !refused.is_empty() {
            div { class: "card refused-licences",
                h2 { {Words::LicensesKpiRefused.get(l)} }
                ul {
                    for (index, entry) in refused.iter().enumerate() {
                        li { key: "{index}",
                            code { {entry.package_name.clone().unwrap_or_default()} " {entry.package_version}" } " \u{b7} "
                            span { class: "tag severity-critical", "{entry.license}" } " \u{b7} "
                            span { title: "{entry.target_name}", {super::targets::short_image(&entry.target_name)} }
                            if let Some(reason) = &entry.violation_reason { small { class: "muted", " \u{2014} {reason}" } }
                        }
                    }
                }
            }
        }
    }
}

/// The conflicts with the release: the real ones a line each, worst first; the dependencies whose licence was not
/// read in one line that opens — twenty-five of them drowned the one that mattered. A pure component.
#[component]
pub fn LicenseConflicts(lang: Lang, found: Vec<LicenseConflict>) -> Element {
    let l = lang;
    let (mut real, unknown): (Vec<LicenseConflict>, Vec<LicenseConflict>) = found
        .into_iter()
        .filter(|c| c.verdict != ConflictVerdict::Permissive)
        .partition(|c| c.verdict != ConflictVerdict::UnknownLicence);
    real.sort_by_key(|c| std::cmp::Reverse(c.risk_category as i64));
    rsx! {
        if real.is_empty() && unknown.is_empty() { p { {Words::LicensesNoConflict.get(l)} } }
        ul { class: "conflicts",
            for (index, conflict) in real.iter().enumerate() {
                li { key: "{index}",
                    span { class: "tag {verdict_tint(conflict.verdict)}", {verdict_word(l, conflict.verdict)} } " "
                    code { {conflict.package_name.clone().unwrap_or_default()} " {conflict.package_version}" } " \u{b7} "
                    "{conflict.license_expression} \u{b7} "
                    span { title: "{conflict.target_name}", {super::targets::short_image(&conflict.target_name)} }
                }
            }
        }
        if !unknown.is_empty() {
            details { class: "unknown-licences",
                summary { {fill(Words::LicensesUnknownGroup.get(l), &[("count", &unknown.len().to_string())])} }
                ul {
                    for (index, conflict) in unknown.iter().enumerate() {
                        li { key: "{index}",
                            code { {conflict.package_name.clone().unwrap_or_default()}
                                if !unread(&conflict.package_version) { " {conflict.package_version}" } } " \u{b7} "
                            span { title: "{conflict.target_name}", {super::targets::short_image(&conflict.target_name)} }
                        }
                    }
                }
            }
        }
    }
}

/// A list typed by a person: comma-separated, each entry as typed (the server trims and upper-cases).
fn listed(text: &str) -> Option<Vec<Option<String>>> {
    Some(
        text.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| Some(s.to_owned()))
            .collect(),
    )
}

#[component]
pub fn Licenses() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session());
    let writes = session()
        .map(|s| s.role())
        .is_some_and(Role::can_write_governance);
    let mut inventory =
        use_api(move |api, token| async move { api.license_inventory(&token).await });
    let mut summary = use_api(move |api, token| async move { api.license_summary(&token).await });
    // A failure here once read "no conflict", an empty matrix, and a policy form left empty for a writer to
    // save over the stored one: each is now said, and asked again.
    // The release the conflicts are judged for — a proprietary product by default, as the server answers with
    // no `proprietary`: a strong copyleft is forbidden there, reciprocal under an open licence.
    let mut proprietary = use_signal(|| true);
    // The figures above the table narrow it: "refused" shows what the policy refuses, "dependencies" all again.
    let mut only_refused = use_signal(|| false);
    let conflicts = use_api(move |api, token| {
        let proprietary = proprietary();
        async move { api.license_conflicts_for(&token, proprietary).await }
    });
    let matrix = use_api(move |api, token| async move { api.license_matrix(&token).await });
    let policy = use_api(move |api, token| async move { api.license_policy(&token).await });
    let mut categories = use_signal(Vec::<LicenseRiskCategory>::new);
    let mut allowed = use_signal(String::new);
    let mut disallowed = use_signal(String::new);
    let mut error = use_signal(|| None::<String>);
    let mut notice = use_signal(|| None::<String>);
    let refused = move |what: Words, failure: &ApiFailure| {
        format!("{} {}", what.get(l), failure_text(l, failure))
    };

    use_effect(move || {
        if let Some(read) = policy.loaded() {
            categories.set(read.disallowed_categories.clone());
            allowed.set(read.explicitly_allowed_licenses.join(", "));
            disallowed.set(read.explicitly_disallowed_licenses.join(", "));
        }
    });

    let save_policy = {
        let api = api.clone();
        move |event: FormEvent| {
            event.prevent_default();
            let api = api.clone();
            let request = LicensePolicyRequest {
                disallowed_categories: Some(categories().into_iter().map(Some).collect()),
                explicitly_allowed_licenses: listed(&allowed()),
                explicitly_disallowed_licenses: listed(&disallowed()),
            };
            spawn(async move {
                match api.save_license_policy(&token(), &request).await {
                    Ok(_) => {
                        error.set(None);
                        notice.set(Some(Words::LicensesPolicySaved.get(l).to_owned()));
                        inventory.restart();
                        summary.restart();
                    }
                    Err(failure) => error.set(Some(refused(Words::LicensesErrorLoad, &failure))),
                }
            });
        }
    };

    rsx! {
        section {
            h1 { {Words::LicensesTitle.get(l)} }
            p { class: "subtitle", {Words::LicensesSubtitle.get(l)} }
            if let Some(message) = error() { p { class: "error", role: "alert", "{message}" } }
            if let Some(message) = notice() { p { class: "ok", role: "status", "{message}" } }
            // The estate's figures answer 404 to an account that does not see the whole estate: that is an answer.
            {Loaded::of(l, summary).pending(rsx! {}).refusal(withheld(l)).show(|figures| rsx! {
                div { class: "kpis licence-kpis",
                    button { r#type: "button", class: "card kpi kpi-filter", aria_pressed: "{!only_refused()}",
                        onclick: move |_| only_refused.set(false),
                        span { class: "kpi-label", {Words::LicensesKpiDependencies.get(l)} }
                        span { class: "kpi-value", "{figures.total_dependencies}" } }
                    div { class: "card kpi", span { class: "kpi-label", {Words::LicensesKpiLicences.get(l)} }
                        span { class: "kpi-value", "{figures.unique_licenses}" } }
                    button { r#type: "button", class: "card kpi kpi-filter", aria_pressed: "{only_refused()}",
                        disabled: figures.non_compliant_count == 0,
                        onclick: move |_| only_refused.set(true),
                        span { class: "kpi-label", {Words::LicensesKpiRefused.get(l)} }
                        span { class: if figures.non_compliant_count > 0 { "kpi-value danger-ink" } else { "kpi-value ok-ink" }, "{figures.non_compliant_count}" } }
                }
                p { class: "visually-hidden", {fill(Words::LicensesTotal.get(l), &[
                    ("total", &figures.total_dependencies.to_string()),
                    ("unique", &figures.unique_licenses.to_string()),
                    ("refused", &figures.non_compliant_count.to_string()),
                ])} }
            })}
            // The whole inventory goes to the table, which pages it: sorting one page cut beforehand would order
            // the wrong rows.
            {Loaded::of(l, inventory).worded(|failure| refused(Words::LicensesErrorLoad, failure)).show(|rows| rsx! {
                    RefusedLicences { lang: l, rows: rows.clone() }
                    LicenseTable { lang: l, rows: rows.clone(), only_refused: only_refused() }
                })}
            h2 { {if proprietary() { Words::LicensesConflicts.get(l) } else { Gov::LicensesConflictsOpen.get(l) }} }
            div { class: "switches",
                label {
                    input { r#type: "checkbox", role: "switch", checked: proprietary(),
                        onchange: move |e| proprietary.set(e.checked()) }
                    " " {Gov::LicensesProprietary.get(l)}
                }
                small { {Gov::LicensesProprietaryHint.get(l)} }
            }
            {Loaded::of(l, conflicts).refusal(withheld(l)).show(|found| rsx! {
                    LicenseConflicts { lang: l, found: found.clone() }
            })}
            h2 { {Words::LicensesMatrix.get(l)} }
            {Loaded::of(l, matrix).show(|cells| rsx! { CompatibilityMatrix { lang: l, cells: cells.clone() } })}
            h2 { {Words::LicensesPolicy.get(l)} }
            {Loaded::of(l, policy).show(|_| rsx! {
            form { class: "licence-policy", onsubmit: save_policy.clone(),
                fieldset { disabled: !writes,
                    legend { {Words::LicensesPolicyCategories.get(l)} }
                    for category in LicenseRiskCategory::ALL.iter().copied() {
                        label { key: "{category}",
                            input { r#type: "checkbox", checked: categories().contains(&category),
                                onchange: move |e| {
                                    let mut next = categories();
                                    next.retain(|c| *c != category);
                                    if e.checked() { next.push(category); }
                                    categories.set(next);
                                } }
                            " " {risk_word(l, category)}
                        }
                    }
                    label { {Words::LicensesPolicyAllowed.get(l)}
                        input { value: "{allowed}", oninput: move |e| allowed.set(e.value()) } }
                    label { {Words::LicensesPolicyDisallowed.get(l)}
                        input { value: "{disallowed}", oninput: move |e| disallowed.set(e.value()) } }
                    if writes { button { r#type: "submit", {Words::SettingsSave.get(l)} } }
                }
            }
            })}
        }
    }
}

/// The estate's figures, refused with a 404 to an account that does not see the whole estate.
fn withheld(l: Lang) -> impl Fn(&ApiFailure) -> Option<Element> {
    move |failure| {
        (failure.status == 404)
            .then(|| rsx! { p { class: "hint", {Words::LicensesSummaryWithheld.get(l)} } })
    }
}
