//! The screens.

mod accounts;
mod admin;
mod agents;
mod api_keys;
mod audit_log;
mod auth;
mod compliance;
mod containers;
mod credentials;
mod dashboard;
mod gate_policies;
mod issues;
mod licenses;
mod plugins;
mod project;
mod repositories;
mod rule_sets;
mod sarif_sources;
mod scans;
mod settings;
mod solutions;
mod targets;
mod teams;
mod words;

pub use accounts::{AccountAction, AccountTable, Accounts};
pub use admin::{Confirm, GrantEditor, Grantee, GrantsPanel, SecretOnce};
pub use agents::{AgentAction, AgentTable, Agents};
pub use api_keys::{ApiKeyTable, ApiKeys, IssueKeyForm};
pub use audit_log::AuditLog;
pub use auth::{ChangePassword, Login};
pub use compliance::{
    Compliance, ComplianceMatrix, FrameworkControls, StatementOfApplicability, StatementTable,
};
pub use containers::Containers;
pub use credentials::{
    AddGitTokenForm, AddSshKeyForm, Credential, Credentials, GitTokenTable, SshKeyTable,
    encryption_words,
};
pub use dashboard::Dashboard;
pub use gate_policies::{GatePolicies, PolicyTable};
pub use issues::{
    IssueAction, IssueDetail, IssueSheet, IssueTable, Issues, TriageDraft, TriageForm,
};
pub use licenses::{LicenseTable, Licenses};
pub use plugins::{PluginAction, PluginTable, Plugins, ReportAction, ReportPluginTable};
pub use project::{
    ComponentTable, ProjectHeader, ProjectPage, TargetInventoryList, filtered, inventory_words,
};
pub use repositories::Repositories;
pub use rule_sets::{RuleSetTable, RuleSets, coverage_line, impact_line};
pub use sarif_sources::{DeclareSourceForm, SarifSources, SourceAction, SourceTable, usable_keys};
pub use scans::{FindingTable, ScanDetail, ScanSheet, ScanTable, Scans};
pub use settings::{Draft, Settings, SettingsCatalogue, changes, token_health};
pub use solutions::{Listed, SolutionTreeView, Solutions, TreeAction, open_issues_line};
pub use targets::{
    ContainerTable, CredentialKind, ImageDraft, ImageForm, ProjectFiling, RepositoryDraft,
    RepositoryForm, RepositoryTable, ScheduleDraft, TargetAction, deletion_body, schedule_label,
};
pub use teams::{TeamAction, TeamTable, Teams, deletion_consequence};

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
