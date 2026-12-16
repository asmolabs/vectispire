//! Pure template list, version facts and pairing table components.

use super::super::words::minute;
use super::{change_words, plural, status_words};
use crate::i18n::checklists::Words;
use crate::i18n::{Lang, fill};
use dioxus::prelude::*;
use vectispire_contracts::checklists::views::{PairingChange, TemplateView, VersionSummary};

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
            article { key: "{template.slug}", class: "template",
                h3 { "{template.name}" " " small { class: "muted", "({template.slug})" } }
                p { class: "muted", {fill(Words::TCreatedBy.get(l), &[("who", &template.created_by)])} " · " {minute(template.created_at)} }
                if writes {
                    button { r#type: "button", onclick: {
                        let slug = template.slug.clone();
                        move |_| on_new_version.call(slug.clone())
                    }, {Words::TNewVersionBtn.get(l)} }
                }
                table {
                    thead { tr {
                        th { {Words::TColVersion.get(l)} }
                        th { {Words::TColStatus.get(l)} }
                        th { {Words::TColItems.get(l)} }
                        th { {Words::TColImported.get(l)} }
                        th { {Words::TColPublished.get(l)} }
                        th { {Words::TColRetired.get(l)} }
                        th {}
                    } }
                    tbody {
                        for version in template.versions.clone() {
                            tr { key: "{version.id}",
                                td { "{version.ordinal}" if let Some(label) = &version.label { " — {label}" } }
                                td { {status_words(l, &version.status)} }
                                td { "{version.item_count}" }
                                td { {minute(version.imported_at)} " · {version.imported_by}" }
                                td { {version.published_at.map(minute).unwrap_or_default()} }
                                td { {version.retired_at.map(minute).unwrap_or_default()} }
                                td { button { r#type: "button",
                                    aria_label: fill(Words::TAriaOpen.get(l), &[("ordinal", &version.ordinal.to_string()), ("slug", &template.slug)]),
                                    onclick: {
                                        let slug = template.slug.clone();
                                        let ordinal = version.ordinal;
                                        move |_| on_open.call((slug.clone(), ordinal))
                                    },
                                    {Words::TOpenBtn.get(l)} } }
                            }
                        }
                    }
                }
            }
        }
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
    rsx! {
        p { {fill(Words::TPairingExplain.get(l), &[("ordinal", &previous.to_string())])} }
        p { class: "facts", "{counts}" }
        table {
            thead { tr {
                th { {Words::TColChange.get(l)} }
                th { {Words::TColThisVersion.get(l)} }
                th { {Words::TColPreviousVersion.get(l)} }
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
    }
}
