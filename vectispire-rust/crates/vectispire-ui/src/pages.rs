//! The screens.

mod account;
mod account_requests;
mod accounts;
mod admin;
mod adoption;
mod agents;
mod api_keys;
mod approvals;
mod asvs;
mod audit_log;
mod auth;
mod backlog_url;
mod certified_scope;
mod checklist_suggestions;
mod checklist_templates;
mod compliance;
mod compliance_history;
mod containers;
mod credentials;
mod dashboard;
mod downloads;
mod exploration;
mod fix_plan;
mod forges;
mod gate_policies;
mod gate_verdicts;
mod glossary;
mod integrations;
mod issue_tickets;
mod issues;
mod latest_sbom;
mod licenses;
mod loaded;
mod long_pages;
mod my_findings;
mod my_work;
mod one_decision;
mod one_question;
mod owasp;
mod plugins;
mod posture;
mod project;
mod project_checklist;
mod project_glance;
mod release;
mod remediation;
mod repositories;
mod repository_apis;
mod rule_sets;
mod sarif_sources;
mod scan_coverage;
mod scan_evidence;
mod scan_url;
mod scans;
mod sessions;
mod settings;
mod siem;
mod signature_check;
mod solutions;
mod state_of_security;
pub mod table;
mod target_exports;
mod targets;
mod teams;
mod threats;
mod ticket_sync;
mod transparency;
mod triage_rules;
mod who_to_ask;
mod words;
// Lot 4: a project's reports and plugins, a repository's tools, the weekly OWASP view, the endpoint filters.
mod endpoint_filter;
mod owasp_weekly;
mod project_plugins;
mod project_reports;
mod repository_tools;

pub use account::{
    Enrolment, MyAccount, ReplacementForm, RequiredSecondFactor, SecondFactorPanel, grouped,
};
pub use account_requests::{PendingRequests, RequestAction, RequestTable, described};
pub use accounts::{AccountAction, AccountTable, Accounts};
pub use admin::{Confirm, Dialog, GrantEditor, Grantee, GrantsPanel, SecretOnce};
pub use adoption::{AdoptionView, IsThisUsed};
pub use agents::{AgentAction, AgentTable, Agents, ConcurrencyForm, concurrency_of};
pub use api_keys::{ApiKeyTable, ApiKeys, IssueKeyForm};
pub use approvals::{
    Approvals, AuditDossier, Awaiting, DossierDownload, FullApprovals, PendingTable,
    acceptance_line, same_person, takes_dossier,
};
pub use asvs::{
    AsvsOverviewPage, AsvsOverviewTable, AsvsProjectBoard, DecisionSubmit, ProjectAsvs,
    RequirementFilter, decision_words, divergence_words, measured_words, suggestion_words,
};
pub use audit_log::{AuditFilters, AuditLog, filter_refusal};
pub use auth::{
    Arrival, ChangePassword, Login, LoginLanding, ProviderChoice, SecondStep, SecondStepForm,
    SessionNoticeLine, SignOnOutcome, password_offered, provider_start, refusal_words,
    second_step_refusal,
};
pub use backlog_url::{
    BacklogLink, address, backlog_address, iso_day, owasp_category, severity_filter, sunday_of,
    target_filter,
};
pub use certified_scope::{
    Candidate, CertifiedScope, ScopeChoices, ScopeSummary, fresh_share, in_scope, unaccounted,
};
pub use checklist_suggestions::{
    ProgressPanel, SuggestionAct, SuggestionCard, SuggestionsPanel, one_click, outcome_words,
    proposed_words,
};
pub use checklist_templates::{
    Act, ChecklistTemplates, EvidenceEdit, ItemsTable, LayoutDraft, LayoutProblem, PairingTable,
    RuleEditor, RuleReading, SheetGrid, TemplateTable, VersionFacts, cells_words, evidence_changes,
    read_rule, rule_changes, skeleton, status_words, template_refusal,
};
pub use compliance::{
    Compliance, ComplianceExports, ComplianceMatrix, FrameworkControls, FrameworkPicker,
    StatementOfApplicability, StatementTable,
};
pub use compliance_history::{ComplianceHistory, HistorySeries, because};
pub use containers::Containers;
pub use credentials::{
    AddGitTokenForm, AddSshKeyForm, Credential, Credentials, GitTokenTable, SshKeyTable,
    encryption_words,
};
pub use dashboard::{
    BacklogBySeverity, Dashboard, FailingTargets, FullDashboard, GradeDistribution, KeyFigures,
    PostureBanner, RecentScans, TrendChart,
};
pub use downloads::{
    Downloads, DownloadsView, Fetch, Offer, draws_scope, reads_documents, takes_bundle,
};
pub use endpoint_filter::{EndpointFilter, EndpointFilterBar, filter_endpoints};
pub use exploration::critical_nodes;
pub use exploration::{
    AttackPathCard, AttackPaths, AttackSurface, BlastRadius, BlastReportView, ComponentInventory,
    DossierView, HistoryDossier, HistoryTable, OccurrenceTable, SbomDiffView, SurfaceView,
    TopImpactTable, TriageHistory,
};
pub use fix_plan::{ACTIONS, Action, FixPlan, FixPlanView, plan};
pub use forges::{
    CandidateTable, DiscoverySummary, ForgeAction, ForgeConnectionTable, ForgeConnections,
    NewConnectionForm, PreviewSummary, schedule_choice, schedule_summary,
};
pub use gate_policies::{
    DraftError, Editing, GatePolicies, GlobalCards, NOTE_MAX, PolicyAction, PolicyDraft,
    PolicyForm, PolicyTable, THRESHOLDS, prepared, target_name, target_of,
};
pub use gate_verdicts::{GateVerdicts, VerdictFigures, VerdictTable, refusal_rate};
pub use glossary::{Glossary, GlossaryList, TermButton, in_sentence};
pub use integrations::{IntegrationTable, Integrations};
pub use issue_tickets::{IssueTickets, TicketLinkTable, TicketReference};
pub use issues::{
    IssueAction, IssueDetail, IssuePreview, IssueRawOutputCard, IssueSheet, IssueTable, Issues,
    JsonCopied, JsonCopyBar, RawOutputState, RawPreview, TriageDraft, TriageForm, View,
    deadline_share, issue_scanner_tool, latest_issue_scan, tool_mark,
};
pub use latest_sbom::{
    ImageSbomPanel, ImageWithoutSbom, LatestSbomDialog, LatestSbomPanel, SbomLooking, SbomSave,
    SbomSource,
};
pub use licenses::{LicenseConflicts, LicenseTable, Licenses, RefusedLicences};
pub use loaded::{
    Asked, Failure, Load, LoadFailed, Loaded, LoadedValue, Pending, answered, load_failure,
    restart_if_failed, use_api, use_api_when,
};
pub use long_pages::{Explained, Fold, first_sentence};
pub use my_findings::{BlocksGroup, IssuesGroup, MyFindings, to_fix, waiting};
pub use my_work::{BlockedList, LinesForYou, MyWork, WaitingOnOthers, waiting_of};
pub use one_decision::{DecisionAct, DecisionCard, DecisionsState, OneDecision, to_decide};
pub use one_question::{CardAct, OneQuestion, QuestionCard, QuestionsState, sequence, waits};
pub use owasp::{OwaspCoverage, OwaspGridTable, OwaspReport, ReportBlocks, WeeklyHeatmap};
pub use owasp_weekly::{WeeklyPanel, WeeklyView, last_weeks};
pub use plugins::{
    PluginAction, PluginTable, Plugins, ReportAction, ReportPluginTable, SchemaDownload,
    SchemaSave, schema_file,
};
pub use posture::{
    MttrBySeverity, PostureAnalytics, PostureDays, ProjectCompliance, Quality, QualityLists,
    ScopeCompliancePanel, Scoreboard, ScorecardPanel, Scorecards, Security, SecurityFigures,
    SecurityTable, SimulationTable, SolutionCompliance, ViolationGroup, recommendation_links,
    recommendations, violation_groups_in,
};
pub use project::{
    ComponentTable, ProjectHeader, ProjectPage, TargetInventoryList, filtered, inventory_words,
};
pub use project_checklist::{
    AnswerDraft, AnswerForm, AsMeasuredSummary, ChapterSummary, ChecklistProgress, ContactsPanel,
    DownloadHref, HistoryView, LineAct, LineCard, LineFilter, LineFilterBar, LineRow,
    MeasurementBox, MeasurementsLine, ProjectChecklist, Proof, ProofForm, ProofItem, Resting,
    RevisionHeader, RevisionsTable, Shortcut, SignOffBlock, VersionChoice, answer_words, by_domain,
    changed_since_submission, chapter_progress, checklist_refusal, checklist_status_words,
    filter_lines, my_profiles, next_to_fill, performed_day, problem_words, profile_options,
    reason_words, row_state, save_href, shown_line, sign_off_block, step, still_to_fill,
    version_option,
};
pub use project_glance::{
    ChecklistCard, Due, DueCard, GlanceTarget, ProfileProgress, ProjectGlance, ReleaseCard,
    ReleaseState, due, glance_targets, progress, release_state,
};
pub use project_plugins::{Fit, ProjectPluginList, ProjectPlugins, fit};
pub use project_reports::{
    POLL_MILLIS, ProjectReports, ReportRunsTable, RunsFollow, activatable, busy_plugins,
    reason_words as run_reason_words, run_changes, size_words, state_words, under_way,
};
pub use release::{
    CHECKS, CanIRelease, CheckState, ReleaseRulesList, ReleaseVerdict, ScanChecks, ScanReading,
    read_scan,
};
pub use remediation::{
    CoverageNote, DebtSummary, DistributionTable, FixesTable, FullRemediation, Remediation,
};
pub use repositories::Repositories;
pub use repository_apis::{DuplicateGroups, Duplicates, EndpointTable, RepositoryApisPage};
pub use repository_tools::{
    BadgePanel, BadgeView, CiPlatform, CicdView, ImportsView, RepositoryCicdPage,
    RepositoryImportsPage, ScanAll, badge_markdown, ci_snippet,
};
pub use rule_sets::{RuleSetTable, RuleSets, coverage_line, impact_line, uploaded_line};
pub use sarif_sources::{DeclareSourceForm, SarifSources, SourceAction, SourceTable, usable_keys};
pub use scan_coverage::{
    COLUMNS as COVERAGE_COLUMNS, CoverageFigures, CoverageTable, ForgeInventoryView, ScanCoverage,
    reads_forge_inventory, window_of,
};
pub use scan_evidence::{
    EvidenceDownload, EvidenceSave, ProvenanceCard, ScanEvidence, ScanMade, offers_evidence,
};
pub use scans::{
    FindingTable, ScanDetail, ScanDocuments, ScanFilters, ScanSheet, ScanTable, Scans,
};
pub use sessions::{MySessions, SessionTable};
pub use settings::{Draft, Settings, SettingsCatalogue, SettingsQuery, changes, token_health};
pub use siem::{
    ENDPOINT_MAX, PROTOCOLS, SEVERITIES, Siem, SiemDraft, SiemDraftError, SiemForm, SiemGesture,
    SiemState,
};
pub use signature_check::{Checking, SignatureCheck, Verdict, VerificationAnswer};
pub use solutions::{Listed, SolutionTreeView, Solutions, TreeAction, open_issues_line};
pub use state_of_security::{
    StateFigures, StateOfSecurity, WINDOW_DAYS, Worse, WorseList, decidable, verdict, worse,
    worse_words,
};
pub use target_exports::TargetExports;
pub use targets::{
    ContainerTable, CredentialKind, ImageDraft, ImageForm, ProjectFiling, RepositoryDraft,
    RepositoryForm, RepositoryTable, ScheduleDraft, TargetAction, deletion_body, every,
    schedule_label,
};
pub use teams::{ChannelPanel, TeamAction, TeamTable, Teams, deletion_consequence};
pub use threats::{
    ActivityView, AdviceView, ChannelTable, ExceptionTable, Exceptions, FeedStatusPanel,
    NotificationCenter, PrioritiesTable, ScanQueue, ThreatIntel,
};
pub use ticket_sync::{Copied, TicketCa, TicketSync, WebhookUrls};
pub use transparency::{Take as TransparencyTake, Transparency, TransparencyView};
pub use triage_rules::{
    ProposeRuleForm, RuleDraft, RuleMatches, RuleSheet, RuleTable, ScopeNames, TriageRuleDetail,
    TriageRules, gestures, rule_state,
};
pub use who_to_ask::{WhoToAsk, WhoToAskView};

use crate::api::ApiFailure;
use crate::app::{Route, use_lang};
use crate::i18n::{Lang, Text, problem};
use dioxus::prelude::*;

/// A failure in the reader's language: unreachable, or the problem by its code.
pub(crate) fn failure_text(lang: Lang, failure: &ApiFailure) -> String {
    if failure.status == 0 {
        return Text::AuthErrorServerUnreachable.get(lang).to_owned();
    }
    // What stands in front of Vectispire — an ingress, a load balancer — answers a restart or an outage with
    // its own HTML page: shown as is, the reader got nginx's markup for a message.
    if failure.code.is_none()
        && (matches!(failure.status, 502..=504) || failure.detail.trim_start().starts_with('<'))
    {
        return crate::i18n::fill(
            Text::ServerUnavailable.get(lang),
            &[("status", &failure.status.to_string())],
        );
    }
    let facts = failure.facts.named();
    let facts: Vec<(&str, &str)> = facts.iter().map(|(n, v)| (*n, v.as_str())).collect();
    problem(lang, failure.known(), &failure.detail, &facts)
}

#[component]
pub fn NotFound(segments: Vec<String>) -> Element {
    let l = use_lang()();
    // The address asked, said back: a typo is seen at once, a link that went stale is named.
    let asked = format!("/{}", segments.join("/"));
    rsx! {
        section { class: "not-found card",
            span { class: "not-found-mark", aria_hidden: "true", "404" }
            h1 { {Text::AuthNotfoundTitle.get(l)} }
            p { {Text::AuthNotfoundDesc.get(l)} }
            p { code { "{asked}" } }
            div { class: "actions",
                button { r#type: "button", class: "secondary", onclick: move |_| navigator().go_back(),
                    {Text::AuthNotfoundPrevious.get(l)} }
                Link { class: "button primary", to: Route::Dashboard {}, {Text::AuthNotfoundBackBtn.get(l)} }
            }
        }
    }
}

/// A link to a screen of this interface that also renders outside a router: the router's `Link` where there is
/// one — a click stays in the page, and the in-memory session with it — and the same `<a href>` where there is
/// none, as in a pure component's render test, where a `Link` panics and draws nothing.
#[component]
pub(crate) fn RouteLink(
    to: Route,
    #[props(default)] class: Option<String>,
    children: Element,
) -> Element {
    if try_consume_context::<dioxus::router::RouterContext>().is_some() {
        rsx! { Link { to, class, {children} } }
    } else {
        rsx! { a { href: "{to}", class, {children} } }
    }
}

#[cfg(test)]
mod failure_tests {
    use super::failure_text;
    use crate::api::ApiFailure;
    use crate::i18n::Lang;

    #[test]
    fn a_proxy_s_html_page_reads_as_the_server_restarting_never_as_markup() {
        let nginx = ApiFailure::plain(
            503,
            "<html> <head><title>503 Service Temporarily Unavailable</title>",
        );
        let said = failure_text(Lang::Fr, &nginx);
        assert!(!said.contains('<'), "{said}");
        assert!(
            said.contains("HTTP 503") && said.contains("redémarre"),
            "{said}"
        );
        // A refusal Vectispire itself words keeps its own words.
        let own = ApiFailure::plain(404, "Not found.");
        assert_eq!(failure_text(Lang::En, &own), "Not found.");
    }
}
