//! A checklist package installed as a template's next draft: the dialog and its one file. What the package
//! says — slug, layout, proofs, rules — is read by the server alone, so there is nothing else to type here.

use super::{Act, refusal_text};
use crate::api::{Api, PACKAGE_LIMIT, PickedFile};
use crate::i18n::checklists::Words;
use crate::i18n::{Lang, fill};
use crate::pages::admin::Dialog;
use crate::session::{Bearer, use_session};
use dioxus::prelude::*;
use vectispire_contracts::checklists::views::VersionView;

/// The package dialog. `on_installed` receives the version made and the sentence the page says.
#[component]
pub(super) fn InstallDialog(
    lang: Lang,
    on_cancel: EventHandler<()>,
    on_installed: EventHandler<(VersionView, String)>,
) -> Element {
    let l = lang;
    let session = use_session();
    let api = use_context::<Api>();
    let mut package = use_signal(|| None::<PickedFile>);
    let mut error = use_signal(|| None::<String>);
    let mut busy = use_signal(|| false);

    let read_package = move |event: FormEvent| {
        let picked = event.files().into_iter().next();
        error.set(None);
        package.set(None);
        spawn(async move {
            let Some(file) = picked else { return };
            let size = file.size();
            // Refused here, before the upload, as a workbook is: the server's ceiling is the same.
            if size > PACKAGE_LIMIT as u64 {
                error.set(Some(fill(
                    Words::FileTooLarge.get(l),
                    &[
                        ("name", &file.name()),
                        ("size", &size.to_string()),
                        ("limit", &PACKAGE_LIMIT.to_string()),
                    ],
                )));
                return;
            }
            if let Ok(bytes) = file.read_bytes().await {
                package.set(Some(PickedFile {
                    name: file.name(),
                    media_type: file.content_type().unwrap_or_default(),
                    bytes: bytes.to_vec(),
                }));
            }
        });
    };
    let install = move |event: FormEvent| {
        event.prevent_default();
        // Refused here rather than by disabling the button: a button disabled under the focus drops it on the page
        // behind, and Escape no longer reaches the dialog.
        if busy() {
            return;
        }
        // Kept until the answer: a refusal names what to correct, and the same file may be sent again.
        let Some(file) = package() else { return };
        let api = api.clone();
        let token = Bearer::of(&session());
        busy.set(true);
        spawn(async move {
            let answer = api.install_package(&token, file.bytes).await;
            busy.set(false);
            match answer {
                Ok(view) => {
                    let measured = view.items.iter().filter(|i| i.bound_rule.is_some()).count();
                    let said = fill(
                        Words::TPackageInstalledNotice.get(l),
                        &[
                            ("ordinal", &view.version.ordinal.to_string()),
                            ("slug", &view.template_slug),
                            ("rules", &measured.to_string()),
                        ],
                    );
                    on_installed.call((view, said));
                }
                Err(refused) => error.set(Some(refusal_text(l, &refused, Act::Edit, 0, &[]))),
            }
        });
    };

    rsx! {
        Dialog { label: Words::TPackageTitle.get(l).to_owned(), class: "form-dialog", on_cancel: move |()| on_cancel.call(()),
            form { class: "import stacked", onsubmit: install,
                h2 { {Words::TPackageTitle.get(l)} }
                p { class: "muted", {Words::TPackageExplain.get(l)} }
                label { {Words::TPackageFile.get(l)}
                    input { r#type: "file", accept: ".json,application/json", onchange: read_package } }
                if let Some(error) = error() { p { class: "error", role: "alert", "{error}" } }
                button { r#type: "submit", aria_busy: busy(), disabled: package().is_none(), {Words::TPackageBtn.get(l)} }
                button { r#type: "button", class: "secondary", onclick: move |_| on_cancel.call(()), {crate::i18n::Text::CommonCancel.get(l)} }
            }
        }
    }
}
