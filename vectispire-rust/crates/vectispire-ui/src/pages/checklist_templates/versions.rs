//! Pure template list, version facts and pairing table components.

use super::super::table::{SortHeader, SortKey, TablePager, use_table};
use super::super::words::minute;
use super::{change_words, plural, status_words};
use crate::i18n::checklists::Words;
use crate::i18n::{Lang, fill};
use dioxus::prelude::*;
use vectispire_contracts::checklists::answers::TemplateVersionStatus;
use vectispire_contracts::checklists::views::{PairingChange, TemplateView, VersionSummary};
use vectispire_kernel::lenient::Lenient;

/// Every template with its versions — a pure component.
#[component]
pub fn TemplateTable(
    lang: Lang,
    templates: Vec<TemplateView>,
    writes: bool,
    on_open: EventHandler<(String, i64)>,
    on_new_version: EventHandler<String>,
) -> Element {
    let l = lang;
    rsx! {
        if templates.is_empty() {
            p { class: "empty", {Words::TNone.get(l)} }
        }
        for template in templates {
            article { key: "{template.slug}", class: "template card",
                div { class: "section-head",
                    div {
                        h3 { "{template.name}" " " code { "{template.slug}" } }
                        p { class: "muted", {fill(Words::TCreatedBy.get(l), &[("who", &template.created_by)])} " · " {minute(template.created_at)} }
                    }
                    if writes {
                        button { r#type: "button", class: "secondary", onclick: {
                            let slug = template.slug.clone();
                            move |_| on_new_version.call(slug.clone())
                        }, {Words::TNewVersionBtn.get(l)} }
                    }
                }
                VersionTable { lang: l, slug: template.slug.clone(), versions: template.versions.clone(), on_open }
            }
        }
    }
}

/// How a version's status is drawn: the one in force green, a draft blue, a retired one grey.
const fn status_tint(status: &Lenient<TemplateVersionStatus>) -> &'static str {
    match status.known() {
        Some(TemplateVersionStatus::Published) => "verdict-passing",
        Some(TemplateVersionStatus::Draft) => "severity-low",
        _ => "",
    }
}

/// One template's versions. A component of its own so that each template's table keeps its own order.
#[component]
fn VersionTable(
    lang: Lang,
    slug: String,
    versions: Vec<VersionSummary>,
    on_open: EventHandler<(String, i64)>,
) -> Element {
    let l = lang;
    let table = use_table();
    let total = versions.len();
    let versions = table.arrange(&versions, |version, column| match column {
        "status" => SortKey::text(&status_words(l, &version.status)),
        "items" => SortKey::number(Some(version.item_count)),
        "imported" => SortKey::instant(Some(version.imported_at)),
        "published" => SortKey::instant(version.published_at),
        "retired" => SortKey::instant(version.retired_at),
        _ => SortKey::number(Some(version.ordinal)),
    });
    rsx! {
        table { class: "template-versions",
            thead { tr {
                SortHeader { table, column: "version", label: Words::TColVersion.get(l) }
                SortHeader { table, column: "status", label: Words::TColStatus.get(l) }
                SortHeader { table, column: "items", label: Words::TColItems.get(l) }
                SortHeader { table, column: "imported", label: Words::TColImported.get(l) }
                SortHeader { table, column: "published", label: Words::TColPublished.get(l) }
                SortHeader { table, column: "retired", label: Words::TColRetired.get(l) }
                th {}
            } }
            tbody {
                for version in versions {
                    tr { key: "{version.id}",
                        td { "{version.ordinal}" if let Some(label) = &version.label { " — {label}" } }
                        td { span { class: "tag {status_tint(&version.status)}", {status_words(l, &version.status)} } }
                        td { class: "num", "{version.item_count}" }
                        td { {minute(version.imported_at)} " · {version.imported_by}" }
                        td { {version.published_at.map(minute).unwrap_or_default()} }
                        td { {version.retired_at.map(minute).unwrap_or_default()} }
                        td { button { r#type: "button", class: "secondary",
                            aria_label: fill(Words::TAriaOpen.get(l), &[("ordinal", &version.ordinal.to_string()), ("slug", &slug)]),
                            onclick: {
                                let slug = slug.clone();
                                let ordinal = version.ordinal;
                                move |_| on_open.call((slug.clone(), ordinal))
                            },
                            {Words::TOpenBtn.get(l)} } }
                    }
                }
            }
        }
        TablePager { lang: l, table, total }
    }
}

/// A version's facts — a pure component.
#[component]
pub fn VersionFacts(lang: Lang, version: VersionSummary) -> Element {
    let l = lang;
    rsx! {
        dl { class: "facts",
            dt { {Words::TColStatus.get(l)} } dd { {status_words(l, &version.status)} }
            dt { {Words::TRevision.get(l)} } dd { "{version.revision}" }
            dt { {Words::TWorkbook.get(l)} }
            dd { {fill(Words::TWorkbookValue.get(l), &[("size", &version.source_size.to_string()), ("sha", &version.source_sha256)])} }
            if let Some(previous) = version.previous_ordinal {
                dt { {Words::TPrevious.get(l)} } dd { "{previous}" }
            }
            if let Some(from) = version.derived_from_ordinal {
                dt {} dd { {fill(Words::TDerivedFrom.get(l), &[("ordinal", &from.to_string())])} }
            }
            if !version.draft_authors.is_empty() {
                dt { {Words::TAuthors.get(l)} } dd { {version.draft_authors.join(", ")} }
            }
            if version.offers_not_applicable {
                dt { {Words::TOffersNa.get(l)} } dd { "✓" }
            }
        }
    }
}

/// The pairing with the previous version — a pure component.
#[component]
pub fn PairingTable(
    lang: Lang,
    pairing: Vec<PairingChange>,
    previous: Option<i64>,
    editable: bool,
    on_unpair: EventHandler<String>,
) -> Element {
    let l = lang;
    let Some(previous) = previous else {
        return rsx! { p { class: "muted", {Words::TPairingNone.get(l)} } };
    };
    let count = |change: &str| pairing.iter().filter(|p| p.change == change).count();
    let counts = [
        plural(
            count("unchanged"),
            Words::TCountUnchangedOne,
            Words::TCountUnchangedOther,
            l,
        ),
        plural(
            count("changed"),
            Words::TCountChangedOne,
            Words::TCountChangedOther,
            l,
        ),
        plural(
            count("added"),
            Words::TCountAddedOne,
            Words::TCountAddedOther,
            l,
        ),
        plural(
            count("removed"),
            Words::TCountRemovedOne,
            Words::TCountRemovedOther,
            l,
        ),
    ]
    .join(" · ");
    let table = use_table();
    let total = pairing.len();
    let pairing = table.arrange(&pairing, |pair, column| match column {
        "this" => SortKey::number(pair.row.map(i64::from)),
        "previous" => SortKey::number(pair.previous_row.map(i64::from)),
        _ => SortKey::text(&change_words(l, &pair.change)),
    });
    rsx! {
        p { {fill(Words::TPairingExplain.get(l), &[("ordinal", &previous.to_string())])} }
        p { class: "facts", "{counts}" }
        table {
            thead { tr {
                SortHeader { table, column: "change", label: Words::TColChange.get(l) }
                SortHeader { table, column: "this", label: Words::TColThisVersion.get(l) }
                SortHeader { table, column: "previous", label: Words::TColPreviousVersion.get(l) }
                th {}
            } }
            tbody {
                for (index, pair) in pairing.into_iter().enumerate() {
                    tr { key: "{index}", class: "{pair.change}",
                        td { {change_words(l, &pair.change)}
                            if pair.paired_by_hand { " · " small { {Words::TPairedByHand.get(l)} } } }
                        td { {pair.row.map(|r| format!("{r} — ")).unwrap_or_default()} {pair.control.clone().unwrap_or_default()} }
                        td { {pair.previous_row.map(|r| format!("{r} — ")).unwrap_or_default()} {pair.previous_control.clone().unwrap_or_default()} }
                        td {
                            if editable && pair.paired_by_hand {
                                if let Some(key) = pair.read_key.clone() {
                                    button { r#type: "button", onclick: move |_| on_unpair.call(key.clone()), {Words::TUnpairBtn.get(l)} }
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
