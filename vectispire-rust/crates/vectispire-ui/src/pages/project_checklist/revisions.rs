//! Revision metadata, version choices, sign-off eligibility, and revision history table.

use super::super::checklist_templates::{cells_words, plural};
use super::super::words::minute;
use super::words::checklist_status_words;
use crate::i18n::checklists::Words;
use crate::i18n::{Lang, fill};
use dioxus::prelude::*;
use vectispire_contracts::checklists::answers::{AnswerAuthor, ChecklistStatus};
use vectispire_contracts::checklists::views::{ChecklistView, OfferedVersion, RevisionSummary};
use vectispire_kernel::instant::Instant;

/// Why the sign-off is withheld from the person on screen, if it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignOffBlock {
    NotApprover,
    FourEyes,
}

#[must_use]
pub fn sign_off_block(view: &ChecklistView, approves: bool, me: &str) -> Option<SignOffBlock> {
    if !approves {
        return Some(SignOffBlock::NotApprover);
    }
    let wrote = view
        .authors
        .iter()
        .any(|a| a.trim().eq_ignore_ascii_case(me.trim()));
    (view.four_eyes && wrote).then_some(SignOffBlock::FourEyes)
}

/// The revision's facts, its document and how to verify it — a pure component.
#[component]
pub fn RevisionHeader(lang: Lang, view: ChecklistView, latest: bool, writes: bool) -> Element {
    let l = lang;
    let c = &view.checklist;
    let by_at =
        |who: &str, at: Instant| fill(Words::PByAt.get(l), &[("who", who), ("at", &minute(at))]);
    let automatic = view
        .lines
        .iter()
        .filter(|line| {
            line.answer
                .as_ref()
                .is_some_and(|a| a.answered_by_kind.is(AnswerAuthor::System))
        })
        .count();
    let signed = c.status.is(ChecklistStatus::SignedOff);
    rsx! {
        h2 { {fill(Words::PRevisionTitle.get(l), &[("revision", &c.revision.to_string())])}
            " — " {checklist_status_words(l, &c.status)} }
        dl { class: "facts",
            dt { {Words::PFieldTemplate.get(l)} } dd { "{c.template_name} ({c.template_slug})" }
            dt { {Words::PFieldVersion.get(l)} }
            dd { {fill(Words::PVersionN.get(l), &[("ordinal", &c.version.to_string())])}
                if let Some(label) = &c.version_label { " — {label}" } }
            dt { {Words::PFieldAuthor.get(l)} } dd { "{c.author}" }
            dt { {Words::PFieldOpened.get(l)} }
            dd { {by_at(&c.opened_by, c.opened_at)}
                if let Some(from) = c.supersedes_revision { " · " {fill(Words::PMovedFrom.get(l), &[("revision", &from.to_string())])} } }
            if let (Some(at), Some(by)) = (c.submitted_at, &c.submitted_by) {
                dt { {Words::PFieldSubmitted.get(l)} } dd { {by_at(by, at)} }
            }
            if let (Some(at), Some(by)) = (c.returned_at, &c.returned_by) {
                dt { {Words::PFieldReturned.get(l)} }
                dd { {by_at(by, at)}
                    if let Some(reason) = &c.return_reason { br {} {fill(Words::ReturnReason.get(l), &[("reason", reason)])} } }
            }
            if let (Some(at), Some(by)) = (c.signed_off_at, &c.signed_off_by) {
                dt { {Words::PFieldSignedOff.get(l)} } dd { {by_at(by, at)} }
            }
            dt { {Words::PFieldFourEyes.get(l)} }
            dd { {match (signed, c.sign_off_four_eyes, view.four_eyes) {
                (true, Some(true), _) => Words::PFourEyesApplied,
                (true, _, _) => Words::PFourEyesNotApplied,
                (false, _, true) => Words::PFourEyesOn,
                (false, _, false) => Words::PFourEyesOff,
            }.get(l)} }
            if !view.authors.is_empty() {
                dt { {Words::PFieldAuthors.get(l)} } dd { {view.authors.join(", ")} }
            }
        }
        if automatic > 0 {
            p { class: "muted", {plural(automatic, Words::PAutomaticCountOne, Words::PAutomaticCountOther, l)} }
        }
        if !latest {
            p { class: "notice", {Words::PReadOnlyOld.get(l)} }
        } else if !writes {
            p { class: "muted", {Words::PReadOnlyRole.get(l)} }
        }
        h3 { {Words::PDocumentTitle.get(l)} }
        p { class: "muted", {if signed { Words::PDocumentSignedHint } else { Words::PDocumentUnsignedHint }.get(l)} }
        if signed {
            p { class: "muted", {Words::PVerifyIntro.get(l)} " "
                a { href: "/api/v1/crypto/public-key.pub", download: "vectispire-signing-key.pub", {Words::PVerifyKeyLink.get(l)} } }
            pre { class: "commands",
                "cosign verify-blob --key vectispire-signing-key.pub --signature checklist.json.sig --insecure-ignore-tlog=true checklist.json\n"
                "cosign verify-blob --key vectispire-signing-key.pub --signature checklist.xlsx.sig --insecure-ignore-tlog=true checklist.xlsx"
            }
            crate::pages::Explained { lang: l, class: "muted", text: Words::PVerifyTlog.get(l).to_owned() }
        }
    }
}

/// The revisions, newest first, each read or its document downloaded — a pure component.
#[component]
pub fn RevisionsTable(
    lang: Lang,
    revisions: Vec<RevisionSummary>,
    shown: i64,
    on_show: EventHandler<i64>,
    on_document: EventHandler<i64>,
) -> Element {
    let l = lang;
    // Folded once there is more than the one shown: every revision of a long-lived checklist, under its lines,
    // made the page thousands of pixels tall (RC 1 review, E-10).
    rsx! {
        crate::pages::Fold { title: Words::PRevisionsTitle.get(l).to_owned(), open: revisions.len() <= 1,
        table {
            thead { tr {
                th { {Words::PColRevision.get(l)} }
                th { {Words::PFieldVersion.get(l)} }
                th { {Words::PFieldStatus.get(l)} }
                th { {Words::PFieldOpened.get(l)} }
                th { {Words::PFieldSignedOff.get(l)} }
                th { {Words::CommonActions.get(l)} }
            } }
            tbody {
                for revision in revisions {
                    tr { key: "{revision.revision}",
                        td { "{revision.revision}" if revision.revision == shown { " " span { class: "tag", {Words::PShownTag.get(l)} } } }
                        td { "{revision.template_name} " {fill(Words::PVersionN.get(l), &[("ordinal", &revision.version.to_string())])} }
                        td { {checklist_status_words(l, &revision.status)} }
                        td { {minute(revision.opened_at)} }
                        td { {revision.signed_off_at.map(minute).unwrap_or_default()} }
                        td {
                            if revision.revision != shown {
                                button { r#type: "button",
                                    aria_label: fill(Words::PAriaShowRevision.get(l), &[("revision", &revision.revision.to_string())]),
                                    onclick: move |_| on_show.call(revision.revision), {Words::PShowRevisionBtn.get(l)} }
                            }
                            button { r#type: "button",
                                aria_label: fill(if revision.signed_off_at.is_some() { Words::PAriaDocumentSigned } else { Words::PAriaDocumentUnsigned }.get(l), &[("revision", &revision.revision.to_string())]),
                                onclick: move |_| on_document.call(revision.revision),
                                {if revision.signed_off_at.is_some() { Words::PDocumentSignedBtn } else { Words::PDocumentUnsignedBtn }.get(l)} }
                        }
                    }
                }
            }
        }
        }
    }
}

/// A published version as an option: one no sign-off could fill in is said so, and not offered.
#[must_use]
pub fn version_option(lang: Lang, version: &OfferedVersion) -> (String, Option<String>) {
    let named = format!(
        "{} — {}{}",
        version.template_name,
        fill(
            Words::PVersionN.get(lang),
            &[("ordinal", &version.version.to_string())]
        ),
        version
            .label
            .as_ref()
            .map(|l| format!(" ({l})"))
            .unwrap_or_default()
    );
    let Some(unrenderable) = &version.unrenderable else {
        return (named, None);
    };
    let why = if unrenderable.cells.is_empty() {
        fill(
            Words::PVersionUnrenderableOther.get(lang),
            &[("version", &named), ("detail", &unrenderable.detail)],
        )
    } else {
        fill(
            Words::PVersionUnrenderableCells.get(lang),
            &[
                ("version", &named),
                ("cells", &cells_words(lang, &unrenderable.cells)),
            ],
        )
    };
    (
        format!("{named} — {}", Words::PVersionUnrenderableSuffix.get(lang)),
        Some(why),
    )
}

/// The published versions to open — or move — the checklist on — a pure component.
#[component]
pub fn VersionChoice(
    lang: Lang,
    offered: Vec<OfferedVersion>,
    label: String,
    action: String,
    busy: bool,
    on_choose: EventHandler<(String, i64)>,
) -> Element {
    let l = lang;
    let mut chosen = use_signal(String::new);
    rsx! {
        label { "{label}"
            select { onchange: move |e| chosen.set(e.value()),
                option { value: "", "—" }
                for version in offered.clone() {
                    {
                        let (text, why) = version_option(l, &version);
                        rsx! { option { value: "{version.template_slug}/{version.version}", disabled: why.is_some(), "{text}" } }
                    }
                }
            }
        }
        button { r#type: "button", disabled: busy || chosen().is_empty(),
            onclick: move |_| {
                if let Some((slug, version)) = chosen().rsplit_once('/') && let Ok(version) = version.parse::<i64>() {
                    on_choose.call((slug.to_owned(), version));
                }
            },
            "{action}" }
        for version in offered.iter().filter(|v| v.unrenderable.is_some()) {
            p { class: "warning", {version_option(l, version).1.unwrap_or_default()} }
        }
    }
}
