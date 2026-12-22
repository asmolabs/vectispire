//! A workbook imported as a new template, or as a template's next draft: the dialog and its form, which own
//! what is typed into them — the page only learns of the version it produced.

use super::{Act, refusal_text};
use crate::api::{Api, PickedFile, WORKBOOK_LIMIT};
use crate::i18n::checklists::Words;
use crate::i18n::{Lang, fill};
use crate::pages::admin::Dialog;
use crate::session::{Bearer, use_session};
use dioxus::prelude::*;
use vectispire_contracts::checklists::template::Slug;
use vectispire_contracts::checklists::views::VersionView;

/// The import dialog: `slug` pre-filled when it was opened from a template's row, the name asked only for a
/// slug no template has (`known`). `on_imported` receives the version made and the sentence the page says.
#[component]
pub(super) fn ImportDialog(
    lang: Lang,
    slug: String,
    known: Vec<String>,
    on_cancel: EventHandler<()>,
    on_imported: EventHandler<(VersionView, String)>,
) -> Element {
    let l = lang;
    let session = use_session();
    let api = use_context::<Api>();
    let mut slug = use_signal(move || slug);
    let mut name = use_signal(String::new);
    let mut label = use_signal(String::new);
    let mut workbook = use_signal(|| None::<PickedFile>);
    let mut error = use_signal(|| None::<String>);
    let mut busy = use_signal(|| false);
    let is_known = known.iter().any(|t| t == slug().trim());

    let read_workbook = move |event: FormEvent| {
        let picked = event.files().into_iter().next();
        error.set(None);
        workbook.set(None);
        spawn(async move {
            let Some(file) = picked else { return };
            let size = file.size();
            // Refused here, before the upload: the server's ceiling is the same, said after sending ten
            // megabytes for nothing.
            if size > WORKBOOK_LIMIT as u64 {
                error.set(Some(fill(
                    Words::FileTooLarge.get(l),
                    &[
                        ("name", &file.name()),
                        ("size", &size.to_string()),
                        ("limit", &WORKBOOK_LIMIT.to_string()),
                    ],
                )));
                return;
            }
            if let Ok(bytes) = file.read_bytes().await {
                workbook.set(Some(PickedFile {
                    name: file.name(),
                    media_type: file.content_type().unwrap_or_default(),
                    bytes: bytes.to_vec(),
                }));
            }
        });
    };
    let import = move |event: FormEvent| {
        event.prevent_default();
        // Refused here rather than by disabling the button: a button disabled under the focus drops it on the page
        // behind, and Escape no longer reaches the dialog.
        if busy() {
            return;
        }
        let Ok(parsed) = Slug::parse(&slug()) else {
            error.set(Some(Words::TSlugNewHint.get(l).to_owned()));
            return;
        };
        let Some(file) = workbook() else { return };
        let api = api.clone();
        let token = Bearer::of(&session());
        busy.set(true);
        spawn(async move {
            let answer = api
                .import_workbook(&token, parsed.as_str(), &name(), &label(), file.bytes)
                .await;
            busy.set(false);
            match answer {
                Ok(view) => {
                    workbook.set(None);
                    let said = fill(
                        Words::TImportedNotice.get(l),
                        &[
                            ("ordinal", &view.version.ordinal.to_string()),
                            ("slug", &view.template_slug),
                        ],
                    );
                    on_imported.call((view, said));
                }
                Err(refused) => error.set(Some(refusal_text(l, &refused, Act::Edit, 0, &[]))),
            }
        });
    };

    rsx! {
        Dialog { label: Words::TImportTitle.get(l).to_owned(), class: "form-dialog", on_cancel: move |()| on_cancel.call(()),
            form { class: "import stacked", onsubmit: import,
                h2 { {Words::TImportTitle.get(l)} }
                p { class: "muted", {Words::TImportExplain.get(l)} }
                label { {Words::TFieldSlug.get(l)}
                    input { value: "{slug}", placeholder: Words::TSlugPlaceholder.get(l), oninput: move |e| slug.set(e.value()) } }
                small { {if is_known { Words::TSlugExistingHint.get(l) } else { Words::TSlugNewHint.get(l) }} }
                if !is_known {
                    label { {Words::TFieldName.get(l)} input { value: "{name}", oninput: move |e| name.set(e.value()) } }
                }
                label { {Words::TFieldLabel.get(l)}
                    input { value: "{label}", placeholder: Words::TLabelPlaceholder.get(l), oninput: move |e| label.set(e.value()) } }
                label { {Words::TFieldFile.get(l)}
                    input { r#type: "file", accept: ".xlsx,application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", onchange: read_workbook } }
                small { {Words::TFileHint.get(l)} }
                if let Some(error) = error() { p { class: "error", role: "alert", "{error}" } }
                button { r#type: "submit", aria_busy: busy(), disabled: workbook().is_none() || slug().trim().is_empty(), {Words::TImportBtn.get(l)} }
                button { r#type: "button", class: "secondary", onclick: move |_| on_cancel.call(()), {crate::i18n::Text::CommonCancel.get(l)} }
            }
        }
    }
}
