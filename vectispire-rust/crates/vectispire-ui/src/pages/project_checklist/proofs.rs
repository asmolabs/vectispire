//! Evidence proofs attached to checklist lines: links, uploaded files, and their validation.

use super::super::words::{minute, safe_href};
use super::lines::LineAct;
use crate::api::{EVIDENCE_LIMIT, PickedFile};
use crate::i18n::checklists::Words;
use crate::i18n::{Lang, fill};
use dioxus::prelude::*;
use vectispire_contracts::checklists::views::EvidenceView;

/// A day as the date field gives it, `yyyy-MM-dd`.
#[must_use]
pub fn performed_day(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 10
        && bytes.iter().enumerate().all(|(i, b)| match i {
            4 | 7 => *b == b'-',
            _ => b.is_ascii_digit(),
        })
}

/// The proof form's state.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct ProofDraft {
    link: bool,
    address: String,
    day: String,
    file: Option<PickedFile>,
    problem: Option<String>,
}

impl ProofDraft {
    /// What the form sends, or the sentence it refuses with before sending. A day as the date field gives it;
    /// whether it is in the future is the server's to judge, by its clock — the browser build has none it may
    /// read (`SystemTime` is not on wasm32).
    fn checked(&self, lang: Lang) -> Result<Proof, String> {
        let refused = |words: Words| Err(words.get(lang).to_owned());
        if !performed_day(&self.day) {
            return refused(Words::PProblemDay);
        }
        if self.link {
            if safe_href(Some(&self.address)).is_none() {
                return refused(Words::PProblemLink);
            }
            return Ok(Proof::Link {
                address: self.address.trim().to_owned(),
                day: self.day.clone(),
            });
        }
        match &self.file {
            Some(file) => Ok(Proof::File {
                file: file.clone(),
                day: self.day.clone(),
            }),
            None => refused(Words::PProblemFile),
        }
    }
}

/// A proof the form checked, for the server to judge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Proof {
    Link { address: String, day: String },
    File { file: PickedFile, day: String },
}

/// One proof: a link shown only when it is http or https, a file offered for download — a pure component.
#[component]
pub fn ProofItem(
    lang: Lang,
    proof: EvidenceView,
    editable: bool,
    busy: bool,
    on_act: EventHandler<LineAct>,
) -> Element {
    let l = lang;
    let name = proof.file_name.clone().unwrap_or_default();
    let withdrawn = proof.withdrawn_at.is_some();
    rsx! {
        li { class: if withdrawn { "withdrawn" } else { "" },
            if proof.kind == "link" {
                match safe_href(proof.link.as_deref()) {
                    Some(href) => rsx! { a { href: "{href}", target: "_blank", rel: "noopener noreferrer", "{href}" } },
                    None => rsx! { span { {proof.link.clone().unwrap_or_default()} } },
                }
            } else {
                span { "{name}" }
                if let Some(size) = proof.file_size { small { " ({size} B)" } }
                " "
                button { r#type: "button",
                    aria_label: fill(Words::PAriaDownload.get(l), &[("name", &name)]),
                    onclick: {
                        let name = name.clone();
                        let id = proof.id;
                        move |_| on_act.call(LineAct::Download { evidence: id, name: name.clone() })
                    },
                    {Words::CommonDownload.get(l)} }
            }
            " · " {fill(Words::PEvidencePerformed.get(l), &[("day", &proof.performed_on)])}
            if let Some(until) = &proof.valid_until { " · " {fill(Words::PEvidenceValidUntil.get(l), &[("day", until)])} }
            " · " {fill(Words::PEvidenceAdded.get(l), &[("who", &proof.added_by), ("at", &minute(proof.added_at))])}
            if proof.carried_from_id.is_some() { " " span { class: "tag", {Words::PEvidenceCarried.get(l)} } }
            if !proof.in_date && !withdrawn { " " span { class: "tag danger", {Words::PEvidenceOutOfDate.get(l)} } }
            if let (Some(by), Some(at)) = (&proof.withdrawn_by, proof.withdrawn_at) {
                " · " {fill(Words::PEvidenceWithdrawn.get(l), &[("who", by), ("at", &minute(at))])}
            } else if editable {
                " "
                button { r#type: "button", disabled: busy,
                    aria_label: fill(Words::PAriaWithdraw.get(l), &[("name", &if name.is_empty() { proof.link.clone().unwrap_or_default() } else { name.clone() })]),
                    onclick: {
                        let id = proof.id;
                        move |_| on_act.call(LineAct::Withdraw(id))
                    },
                    {Words::PWithdrawBtn.get(l)} }
            }
        }
    }
}

/// A proof for one line: a link or a file, and the day the act it proves was performed. Owns what is typed
/// and checks it before sending; the server judges the rest.
#[component]
pub fn ProofForm(
    lang: Lang,
    item: i64,
    /// The line asks for a file: a link is still offered, with a word.
    file_asked: bool,
    busy: bool,
    on_save: EventHandler<Proof>,
    on_cancel: EventHandler<()>,
) -> Element {
    let l = lang;
    let mut proof = use_signal(|| ProofDraft {
        link: true,
        ..ProofDraft::default()
    });
    let draft = proof();
    let read_file = move |event: FormEvent| {
        let picked = event.files().into_iter().next();
        spawn(async move {
            let Some(file) = picked else { return };
            let size = file.size();
            if size > EVIDENCE_LIMIT as u64 {
                proof.with_mut(|p| {
                    p.file = None;
                    p.problem = Some(fill(
                        Words::FileTooLarge.get(l),
                        &[
                            ("name", &file.name()),
                            ("size", &size.to_string()),
                            ("limit", &EVIDENCE_LIMIT.to_string()),
                        ],
                    ));
                });
                return;
            }
            if let Ok(bytes) = file.read_bytes().await {
                proof.with_mut(|p| {
                    p.problem = None;
                    p.file = Some(PickedFile {
                        name: file.name(),
                        media_type: file.content_type().unwrap_or_default(),
                        bytes: bytes.to_vec(),
                    });
                });
            }
        });
    };
    let submit = move |e: FormEvent| {
        e.prevent_default();
        match proof().checked(l) {
            Ok(checked) => on_save.call(checked),
            Err(problem) => proof.with_mut(|p| p.problem = Some(problem)),
        }
    };
    rsx! {
        form { class: "proof", onsubmit: submit,
            label { input { r#type: "radio", name: "proof-{item}", checked: draft.link, onchange: move |_| proof.with_mut(|p| p.link = true) } {Words::PEvidenceLink.get(l)} }
            label { input { r#type: "radio", name: "proof-{item}", checked: !draft.link, onchange: move |_| proof.with_mut(|p| p.link = false) } {Words::PEvidenceFile.get(l)} }
            if draft.link {
                if file_asked { p { class: "warning", {Words::PFileAskedHint.get(l)} } }
                label { {Words::PFieldLink.get(l)} input { r#type: "url", value: "{draft.address}", oninput: move |e| proof.with_mut(|p| p.address = e.value()) } }
            } else {
                label { {Words::PFieldFile.get(l)} input { r#type: "file", onchange: read_file } }
            }
            label { {Words::PFieldPerformedOn.get(l)} input { r#type: "date", value: "{draft.day}", oninput: move |e| proof.with_mut(|p| p.day = e.value()) } }
            if let Some(problem) = &draft.problem { p { class: "error", role: "status", "{problem}" } }
            button { r#type: "submit", disabled: busy, {Words::PSaveEvidenceBtn.get(l)} }
            button { r#type: "button", onclick: move |_| on_cancel.call(()), {Words::CommonCancel.get(l)} }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Proof, ProofDraft};
    use crate::api::PickedFile;
    use crate::i18n::Lang;

    /// The proof form refuses before sending what the server would refuse anyway, in the reader's words.
    #[test]
    fn a_proof_is_checked_before_it_is_sent() {
        let link = ProofDraft {
            link: true,
            address: " https://wiki.example/pentest ".to_owned(),
            day: "2026-11-02".to_owned(),
            ..ProofDraft::default()
        };
        assert_eq!(
            link.checked(Lang::En),
            Ok(Proof::Link {
                address: "https://wiki.example/pentest".to_owned(),
                day: "2026-11-02".to_owned()
            })
        );
        let no_day = ProofDraft {
            day: String::new(),
            ..link.clone()
        };
        assert!(no_day.checked(Lang::En).is_err());
        let script = ProofDraft {
            address: "javascript:alert(1)".to_owned(),
            ..link.clone()
        };
        assert!(script.checked(Lang::Fr).is_err());
        let no_file = ProofDraft {
            link: false,
            ..link.clone()
        };
        assert!(no_file.checked(Lang::En).is_err());
        let file = PickedFile {
            name: "report.pdf".to_owned(),
            media_type: "application/pdf".to_owned(),
            bytes: vec![1, 2, 3],
        };
        let with_file = ProofDraft {
            file: Some(file.clone()),
            ..no_file
        };
        assert_eq!(
            with_file.checked(Lang::En),
            Ok(Proof::File {
                file,
                day: "2026-11-02".to_owned()
            })
        );
    }
}
