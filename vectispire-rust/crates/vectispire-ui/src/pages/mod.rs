//! The screens.

mod agents;
mod audit_log;
mod auth;
mod dashboard;
mod gate_policies;
mod issues;
mod repositories;
mod scans;
mod words;

pub use agents::{AgentAction, AgentTable, Agents};
pub use audit_log::AuditLog;
pub use auth::{ChangePassword, Login};
pub use dashboard::Dashboard;
pub use gate_policies::{GatePolicies, PolicyTable};
pub use issues::{
    IssueAction, IssueDetail, IssueSheet, IssueTable, Issues, TriageDraft, TriageForm,
};
pub use repositories::Repositories;
pub use scans::{FindingTable, ScanDetail, ScanSheet, ScanTable, Scans};

use crate::api::ApiFailure;
use crate::app::{Route, use_lang};
use crate::i18n::{Lang, Text, problem};
use dioxus::prelude::*;

/// A failure in the reader's language: unreachable, or the problem by its code.
pub(crate) fn failure_text(lang: Lang, failure: &ApiFailure) -> String {
    if failure.status == 0 {
        return Text::AuthErrorServerUnreachable.get(lang).to_owned();
    }
    problem(lang, failure.code.as_deref(), &failure.detail, &[])
}

#[component]
pub fn NotFound(segments: Vec<String>) -> Element {
    let l = use_lang()();
    rsx! {
        section { class: "not-found",
            h1 { {Text::AuthNotfoundTitle.get(l)} }
            p { {Text::AuthNotfoundDesc.get(l)} }
            Link { to: Route::Dashboard {}, {Text::AuthNotfoundBackBtn.get(l)} }
        }
    }
}
