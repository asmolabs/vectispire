//! The backlog and one issue — what Angular's issues screen let a person do: narrow the backlog, read an
//! issue with where it was seen and what was decided, and decide — on one issue, or the same decision on
//! every issue ticked on the page.
//!
//! **The decision is the server's to judge.** The form prevents what VEX refuses (a dismissal without a
//! justification, an acceptance without a review date) because preventing beats explaining, but the
//! queue, the approval and the visibility are decided by the route, and its refusal is shown as it came.
//! The button says what most likely happens: "Triage" for an account that approves, "Send for approval"
//! for one that does not — the information arriving before the decision rather than after it.

use super::backlog_url::{iso_day, owasp_category};
use super::downloads::reads_documents;
use super::failure_text;
use super::project_checklist::{DownloadHref, save_href};
use super::scan_evidence::offers_evidence;
use super::words::{
    day, deadline, finding_type, issue_state, justification, minute, safe_href, severity,
    triage_status,
};
use super::{LoadFailed, Loaded, LoadedValue, answered, load_failure, restart_if_failed, use_api};
use crate::api::{Api, ApiFailure, BacklogFilter, scan_tool_output};
use crate::app::{Route, use_lang};
use crate::i18n::approvals::Words as ApprovalWords;
use crate::i18n::issue_filters::FilterWords;
use crate::i18n::scan_evidence::Words as ScanWords;
use crate::i18n::triage_rules::Words as RuleWords;
use crate::i18n::{Lang, Text, fill};
use crate::session::Bearer;
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_contracts::advisor::Advice;
use vectispire_contracts::exports::disposition::VexJustification;
use vectispire_contracts::issue::{FindingType, Severity, TriageStatus};
use vectispire_contracts::issue_view::{
    BacklogEntry, IssueDetail as IssueDetailView, IssueView, TriageDecision,
};
use vectispire_contracts::owasp::coverage::CATEGORIES;
use vectispire_contracts::scan_evidence::EvidenceTool;
use vectispire_contracts::scan_evidence_bundle::ScanProvenance;
use vectispire_contracts::sla::SlaState;
use vectispire_contracts::target::TargetKind;
use vectispire_contracts::triage::{Approval, BulkTriageRequest, MAX_REVIEW_DAYS, TriageRequest};
use vectispire_kernel::lenient::Lenient;

/// A page of the backlog: the server's default, well inside its ceiling.
const PAGE: u32 = 50;

/// What a row of the table asks of the page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssueAction {
    Open(i64),
    Toggle(i64),
    TogglePage,
    Triage(i64),
    /// The side preview of one row, from what the page already read — no request of its own.
    Preview(i64),
}

/// The views offered as tabs over the backlog. **Predefined filters**, since the API keeps no saved view: each is
/// a whole filter, and the tab is pressed only while the filter is exactly the view's — a filter changed by hand
/// is no view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    Open,
    Exploited,
    Overdue,
    Unsettled,
    Resolved,
    All,
}

impl View {
    pub const ALL: [Self; 6] = [
        Self::Open,
        Self::Exploited,
        Self::Overdue,
        Self::Unsettled,
        Self::Resolved,
        Self::All,
    ];

    /// The filter the view stands for.
    #[must_use]
    pub fn filter(self) -> BacklogFilter {
        let open = BacklogFilter {
            state: "open".to_owned(),
            ..BacklogFilter::default()
        };
        match self {
            Self::Open => open,
            Self::Exploited => BacklogFilter {
                only_kev: true,
                ..open
            },
            Self::Overdue => BacklogFilter {
                overdue: true,
                ..open
            },
            Self::Unsettled => BacklogFilter {
                unsettled: true,
                ..open
            },
            Self::Resolved => BacklogFilter {
                state: "resolved".to_owned(),
                ..BacklogFilter::default()
            },
            Self::All => BacklogFilter {
                state: "all".to_owned(),
                ..BacklogFilter::default()
            },
        }
    }

    /// The view within a scope — a target, a project, a solution kept: a project's "exploited" tab is that
    /// project's exploited issues, not the estate's.
    #[must_use]
    pub fn within(self, scope: &BacklogFilter) -> BacklogFilter {
        self.filter().with_scope(&scope.scope())
    }

    /// The view a filter is, if it is one.
    #[must_use]
    pub fn of(filter: &BacklogFilter) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.within(filter) == *filter)
    }

    const fn word(self) -> Text {
        match self {
            Self::Open => Text::IssuesViewOpen,
            Self::Exploited => Text::IssuesViewExploited,
            Self::Overdue => Text::IssuesViewOverdue,
            Self::Unsettled => Text::IssuesViewUnsettled,
            Self::Resolved => Text::IssuesViewResolved,
            Self::All => Text::IssuesViewAll,
        }
    }
}

/// How much of a row's remediation window has gone by, from the server's own deadline: the window runs from the
/// first sighting to the due date, and the days left are the server's count. Past the deadline the bar is full;
/// no deadline, no bar.
#[must_use]
pub fn deadline_share(entry: &BacklogEntry) -> Option<f64> {
    let (due, left) = (entry.sla_due_at?, entry.sla_days?);
    let window = (due - entry.issue.first_seen_at).whole_days();
    if window <= 0 || left < 0 {
        return Some(1.0);
    }
    #[allow(clippy::cast_precision_loss)]
    let share = (window - left) as f64 / window as f64;
    Some(share.clamp(0.0, 1.0))
}

/// A row's deadline: the server's words, and a bar of the window gone by. The bar repeats the words; it is hidden
/// from a screen reader.
fn deadline_cell(l: Lang, entry: &BacklogEntry) -> Element {
    let state = entry.sla_state.map(SlaState::wire_name).unwrap_or_default();
    rsx! {
        if let Some(text) = deadline(l, entry.sla_state, entry.sla_days) {
            span { class: "tag sla-{state}", "{text}" }
        }
        if let Some(share) = deadline_share(entry) {
            svg { class: "bar deadline", view_box: "0 0 100 4", preserve_aspect_ratio: "none", "aria-hidden": "true",
                rect { class: "track", x: "0", y: "0", width: "100", height: "4", rx: "2" }
                rect { class: "grow sla-{state}", x: "0", y: "0", width: format!("{:.1}", share * 100.0), height: "4", rx: "2" }
            }
        }
    }
}

/// The form's fields, as typed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriageDraft {
    pub status: Lenient<TriageStatus>,
    pub justification: Option<Lenient<VexJustification>>,
    pub comment: String,
    pub days: String,
    /// What the request being answered asked for, when the form opened on one.
    pub requested: Option<Lenient<TriageStatus>>,
}

impl TriageDraft {
    /// A batch has no single current status: the form opens on the defaults, never on one row's
    /// decision presented as the state of all of them.
    #[must_use]
    pub fn fresh() -> Self {
        Self {
            status: TriageStatus::UnderReview.into(),
            justification: None,
            comment: String::new(),
            days: String::new(),
            requested: None,
        }
    }

    /// On a request awaiting approval, the form opens on **what was asked** — the status and the
    /// review delay the requester proposed — since the server grants that or refuses.
    #[must_use]
    pub fn of(issue: &IssueView) -> Self {
        let pending = issue.triage_status.is(TriageStatus::PendingApproval);
        let requested = issue
            .triage_requested_status
            .as_ref()
            .filter(|_| pending)
            .cloned();
        let status = requested
            .clone()
            .unwrap_or_else(|| issue.triage_status.clone());
        let delay = match (pending, issue.triaged_at, issue.triage_expires_at) {
            (true, Some(at), Some(until)) => {
                let days = (until - at).whole_days();
                (1..=MAX_REVIEW_DAYS)
                    .contains(&days)
                    .then(|| days.to_string())
            }
            _ => None,
        };
        Self {
            justification: issue
                .triage_justification
                .as_deref()
                .map(Lenient::read)
                .filter(|_| !status.is(TriageStatus::WillNotFix)),
            comment: issue.triage_comment.clone().unwrap_or_default(),
            days: delay.unwrap_or_default(),
            requested,
            status,
        }
    }

    /// The form opened on the advisor's suggestion: its status, its justification where the status takes one, and
    /// its statement — the impact, or the summary when it states none — marked as the model's. **Nothing is decided**:
    /// the form is filled, and the reader submits it or not.
    ///
    /// The advisor answers in VEX's vocabulary, and its usual answer — every finding not on the KEV list — is
    /// `under_investigation`, which is no triage status: applied as it stood, Angular's select showed nothing and the
    /// server refused the decision for having none. An investigation is `under_review` here, and anything this
    /// screen does not know reads as that too, never as a stronger claim.
    #[must_use]
    pub fn suggested(issue: &IssueView, advice: &Advice, lang: Lang) -> Self {
        let suggestion = &advice.vex_suggestion;
        let status = match suggestion.status.trim() {
            "affected" => TriageStatus::Affected,
            "not_affected" => TriageStatus::NotAffected,
            "fixed" => TriageStatus::Fixed,
            _ => TriageStatus::UnderReview,
        };
        let statement = if suggestion.impact_statement.trim().is_empty() {
            advice.summary_explanation.trim()
        } else {
            suggestion.impact_statement.trim()
        };
        let mut draft = Self::of(issue);
        draft.status = status.into();
        // Only where the status takes one: a justification riding along a status that refuses it would be refused.
        draft.justification = suggestion
            .justification
            .as_deref()
            .and_then(VexJustification::from_wire)
            .map(Lenient::from)
            .filter(|_| draft.needs_justification());
        draft.comment = format!("{} {statement}", FilterWords::SuggestionPrefix.get(lang));
        draft
    }

    fn needs_justification(&self) -> bool {
        self.status.is(TriageStatus::NotAffected) || self.status.is(TriageStatus::PendingApproval)
    }

    fn accepts_risk(&self) -> bool {
        self.status.is(TriageStatus::WillNotFix)
    }

    fn delay(&self) -> Option<i64> {
        self.days.trim().parse().ok()
    }

    /// Preventing the submission beats explaining a refusal afterwards.
    #[must_use]
    pub fn submittable(&self) -> bool {
        if self.accepts_risk() {
            return self
                .delay()
                .is_some_and(|d| (1..=MAX_REVIEW_DAYS).contains(&d));
        }
        !self.needs_justification() || self.justification.is_some()
    }

    #[must_use]
    pub fn request(&self) -> TriageRequest {
        TriageRequest {
            status: Some(self.status.to_string()),
            // Never with an accepted risk: the server refuses a justification there.
            justification: self
                .justification
                .as_ref()
                .map(Lenient::to_string)
                .filter(|_| !self.accepts_risk()),
            comment: Some(self.comment.clone()).filter(|c| !c.trim().is_empty()),
            expires_in_days: self.delay(),
        }
    }
}

/// The triage form — one issue or the selection, the same VEX rules either way.
#[component]
pub fn TriageForm(
    lang: Lang,
    heading: String,
    draft: TriageDraft,
    can_approve: bool,
    error: Option<String>,
    on_submit: EventHandler<TriageRequest>,
    on_cancel: EventHandler<()>,
) -> Element {
    let l = lang;
    let mut form = use_signal(|| draft.clone());
    let current = form();
    // An exception always waits for a second person (lot I §4): only answering somebody else's request with
    // what it asked settles one, so the button says "request" for the rest whatever the role.
    let exception =
        TriageStatus::lenient(current.status.as_str()).is_some_and(TriageStatus::is_exception);
    let approving = current
        .requested
        .as_ref()
        .is_some_and(|requested| requested.as_str() == current.status.as_str());
    let submit_label = if can_approve && (!exception || approving) {
        Text::CommonSave.get(l)
    } else {
        Text::IssuesTriageRequest.get(l)
    };
    rsx! {
        form { class: "triage",
            onsubmit: move |event: FormEvent| {
                event.prevent_default();
                if form().submittable() {
                    on_submit.call(form().request());
                }
            },
            h2 { "{heading}" }
            label { {Text::IssuesTriageDialogTitle.get(l)}
                select { value: "{current.status}",
                    onchange: move |e| {
                        let status = Lenient::read(e.value());
                        let mut next = form();
                        // A justification left from a moment earlier must not ride along, hidden, and be refused.
                        if status.is(TriageStatus::WillNotFix) {
                            next.justification = None;
                        }
                        next.status = status;
                        form.set(next);
                    },
                    for status in TriageStatus::ALL.iter().copied() {
                        option { value: status.wire_name(), selected: current.status.is(status),
                            {triage_status(l, status.wire_name())} }
                    }
                }
            }
            if let Some(requested) = &current.requested {
                small { class: "hint", {fill(Text::IssuesTriageRequestedHint.get(l), &[("status", &triage_status(l, requested.as_str()))])} }
            }
            if exception && !approving {
                small { class: "hint", {ApprovalWords::TriageHint.get(l)} }
            }
            if current.needs_justification() {
                label { {Text::IssuesTriageReason.get(l)} " *"
                    select {
                        onchange: move |e| {
                            let mut next = form();
                            next.justification = Some(e.value()).filter(|v| !v.is_empty()).map(Lenient::read);
                            form.set(next);
                        },
                        option { value: "", selected: current.justification.is_none(), {Text::IssuesChoose.get(l)} }
                        for reason in VexJustification::ALL.iter().copied() {
                            option { value: reason.wire_name(), selected: current.justification.as_ref().is_some_and(|given| given.is(reason)),
                                {justification(l, reason)} }
                        }
                    }
                    small { {Text::IssuesJustificationHint.get(l)} }
                }
            }
            label { {Text::IssuesComment.get(l)}
                textarea { rows: "3", value: "{current.comment}",
                    oninput: move |e| { let mut next = form(); next.comment = e.value(); form.set(next); } }
            }
            if !current.status.is(TriageStatus::UnderReview) {
                label { {Text::IssuesTriageExpires.get(l)} if current.accepts_risk() { " *" }
                    input { r#type: "number", min: "1", max: "{MAX_REVIEW_DAYS}", value: "{current.days}",
                        required: current.accepts_risk(),
                        oninput: move |e| { let mut next = form(); next.days = e.value(); form.set(next); } }
                    small {
                        if current.accepts_risk() { {Text::IssuesWillNotFixHint.get(l)} } else { {Text::IssuesExpiresHint.get(l)} }
                    }
                }
            }
            if let Some(message) = &error {
                p { class: "error", role: "alert", "{message}" }
            }
            div { class: "actions",
                button { r#type: "button", onclick: move |_| on_cancel.call(()), {Text::CommonCancel.get(l)} }
                button { r#type: "submit", disabled: !current.submittable(), "{submit_label}" }
            }
        }
    }
}

/// Who asked for the exception the issue waits on or carries and who approved it, or that it predates the record
/// (lot I §4) — nothing on an issue that carries no exception.
#[must_use]
pub fn acceptance_lines(l: Lang, issue: &IssueView) -> Vec<String> {
    let status = TriageStatus::lenient(issue.triage_status.as_str());
    let carries = status.is_some_and(|s| s.is_exception() || s == TriageStatus::PendingApproval);
    if !carries {
        return Vec::new();
    }
    let mut lines = Vec::new();
    if let (Some(by), Some(at)) = (&issue.triage_requested_by, issue.triage_requested_at) {
        lines.push(fill(
            ApprovalWords::IssueRequest.get(l),
            &[("requester", by), ("at", &day(at))],
        ));
    }
    if let (Some(by), Some(at)) = (&issue.triage_approved_by, issue.triage_approved_at) {
        lines.push(fill(
            ApprovalWords::IssueApproval.get(l),
            &[("approver", by), ("at", &day(at))],
        ));
    }
    if issue.triage_approval.as_deref() == Some(Approval::Legacy.wire_name()) {
        lines.push(ApprovalWords::IssueLegacy.get(l).to_owned());
    }
    lines
}

/// The triage cell: the status, what a waiting request asks, who decided, until when, the ticket.
fn triage_cell(l: Lang, issue: &IssueView) -> Element {
    let requested = issue
        .triage_requested_status
        .as_ref()
        .map(Lenient::as_str)
        .filter(|_| issue.triage_status.is(TriageStatus::PendingApproval));
    rsx! {
        span { class: "tag triage-{issue.triage_status}", {triage_status(l, issue.triage_status.as_str())} }
        if let Some(requested) = requested {
            div { {fill(Text::IssuesRequestedStatus.get(l), &[("status", &triage_status(l, requested))])} }
        }
        if let Some(by) = &issue.triaged_by {
            div { class: "muted", {fill(Text::IssuesTriagedBy.get(l), &[("name", by)])} }
        }
        for line in acceptance_lines(l, issue) {
            div { class: "muted", "{line}" }
        }
        if let Some(until) = issue.triage_expires_at {
            div { {fill(Text::IssuesReviewOn.get(l), &[("date", &day(until))])} }
        }
        if let Some(reference) = &issue.ticket_ref {
            div {
                match safe_href(issue.ticket_url.as_deref()) {
                    Some(href) => rsx! { a { href: "{href}", target: "_blank", rel: "noopener noreferrer", "{reference}" } },
                    None => rsx! { span { class: "muted", "{reference}" } },
                }
            }
        }
    }
}

/// One row of the page beside the table, from what the page read — what it is, where, its deadline and its
/// triage — with the way to the whole issue and, for whoever decides, the decision. A pure component.
#[component]
pub fn IssuePreview(
    lang: Lang,
    entry: BacklogEntry,
    can_triage: bool,
    can_approve: bool,
    on_close: EventHandler<()>,
    on_triage: EventHandler<i64>,
    /// The whole issue, as the table's identifier opens it.
    on_open: EventHandler<i64>,
) -> Element {
    let l = lang;
    let issue = &entry.issue;
    let id = issue.id;
    let name = issue
        .identifier
        .clone()
        .unwrap_or_else(|| finding_type(l, issue.kind.as_str()));
    let level = issue
        .severity
        .as_ref()
        .map(Lenient::as_str)
        .unwrap_or_default();
    let action = if can_approve {
        Text::IssuesTriageAction
    } else {
        Text::IssuesTriageRequest
    };
    rsx! {
        aside { id: "issue-preview", class: "preview", tabindex: "-1",
            aria_label: Text::IssuesPreviewLabel.get(l),
            onkeydown: move |event: KeyboardEvent| {
                if event.key() == Key::Escape {
                    on_close.call(());
                }
            },
            div { class: "preview-head",
                h2 { "{name}" }
                button { r#type: "button", class: "secondary icon-only", aria_label: Text::IssuesPreviewClose.get(l),
                    onclick: move |_| on_close.call(()), "\u{00D7}" }
            }
            p { class: "preview-tags",
                span { class: "tag severity-{level}", {severity(l, issue.severity.as_ref().map(Lenient::as_str))} }
                if issue.is_kev { " " span { class: "tag kev", "KEV" } }
                " " span { class: "tag triage-{issue.triage_status}", {triage_status(l, issue.triage_status.as_str())} }
            }
            if let Some(description) = &issue.description {
                p { class: "preview-description", "{description}" }
            }
            dl { class: "facts",
                dt { {Text::IssuesColTarget.get(l)} }
                dd { "{entry.target_name}" }
                dt { {Text::IssuesComponent.get(l)} }
                dd {
                    {issue.package_name.clone().unwrap_or_else(|| "—".to_owned())}
                    if let Some(version) = &issue.package_version { span { class: "muted", " {version}" } }
                }
                dt { "Fix" }
                dd { {issue.fix_versions.clone().unwrap_or_else(|| Text::IssuesFixNonePublished.get(l).to_owned())} }
                if let Some(score) = issue.cvss_score {
                    dt { {Text::IssuesCvss.get(l)} } dd { "{score}" }
                }
                if let Some(score) = issue.epss_score {
                    dt { {Text::IssuesEpss.get(l)} } dd { "{score}" }
                }
                dt { {Text::IssuesColDeadline.get(l)} }
                dd { class: "deadline-cell",
                    if entry.sla_state.is_none() { "—" }
                    {deadline_cell(l, &entry)}
                }
                dt { {Text::IssuesFirstSeen.get(l)} }
                dd { {day(issue.first_seen_at)} }
            }
            div { class: "preview-actions",
                a { href: "/issues/{id}", class: "button",
                    onclick: move |event: MouseEvent| { event.prevent_default(); on_open.call(id); },
                    {Text::IssuesOpenIssue.get(l)} }
                if can_triage {
                    button { r#type: "button", class: "secondary", onclick: move |_| on_triage.call(id), {action.get(l)} }
                }
            }
        }
    }
}

/// The backlog's page — a pure component, rendered in the tests without a server.
#[component]
pub fn IssueTable(
    lang: Lang,
    rows: Vec<BacklogEntry>,
    selected: Vec<i64>,
    can_triage: bool,
    can_approve: bool,
    on_action: EventHandler<IssueAction>,
    /// The row shown in the side preview, marked in the table.
    #[props(default)]
    previewed: Option<i64>,
) -> Element {
    let l = lang;
    let action = if can_approve {
        Text::IssuesTriageAction
    } else {
        Text::IssuesTriageRequest
    };
    let all_ticked = !rows.is_empty() && rows.iter().all(|r| selected.contains(&r.issue.id));
    rsx! {
        div { class: "table-scroll",
            table {
                thead { tr {
                    if can_triage {
                        th { input { r#type: "checkbox", checked: all_ticked,
                            aria_label: Text::IssuesAriaSelectPage.get(l),
                            onchange: move |_| on_action.call(IssueAction::TogglePage) } }
                    }
                    th { {Text::IssuesColIssue.get(l)} }
                    th { {Text::IssuesColType.get(l)} }
                    th { {Text::IssuesColTool.get(l)} }
                    th { {Text::IssuesColTarget.get(l)} }
                    th { {Text::IssuesFilterSeverity.get(l)} }
                    th { {Text::IssuesComponent.get(l)} }
                    th { {Text::IssuesColHistory.get(l)} }
                    th { {Text::IssuesColDeadline.get(l)} }
                    th { {Text::IssuesColTriage.get(l)} }
                    th {}
                } }
                tbody {
                    if rows.is_empty() {
                        tr { td { colspan: "11", class: "empty", {Text::IssuesEmptyFiltered.get(l)} } }
                    }
                    for entry in rows.iter().cloned() {
                        tr { key: "{entry.issue.id}", class: if previewed == Some(entry.issue.id) { "previewed" } else { "" },
                            {
                                let issue = entry.issue.clone();
                                let id = issue.id;
                                let name = issue.identifier.clone().unwrap_or_else(|| Text::IssuesThisIssue.get(l).to_owned());
                                rsx! {
                                    if can_triage {
                                        td { input { r#type: "checkbox", checked: selected.contains(&id),
                                            aria_label: fill(Text::IssuesAriaSelect.get(l), &[("name", &name)]),
                                            onchange: move |_| on_action.call(IssueAction::Toggle(id)) } }
                                    }
                                    td {
                                        // The identifier is the handle: what somebody reads the row for opens it.
                                        a { href: "/issues/{id}",
                                            onclick: move |event: MouseEvent| { event.prevent_default(); on_action.call(IssueAction::Open(id)); },
                                            {issue.identifier.clone().unwrap_or_else(|| "—".to_owned())} }
                                        if issue.is_kev { " " span { class: "tag kev", "KEV" } }
                                        div { class: "muted path", {issue.file_path.clone().unwrap_or_else(|| "—".to_owned())} }
                                    }
                                    td { {finding_type(l, issue.kind.as_str())} }
                                    td { {issue.detected_by().unwrap_or("—").to_owned()} }
                                    td {
                                        div { "{entry.target_name}" }
                                        small { class: "muted",
                                            {if entry.target_kind == TargetKind::Container { Text::IssuesKindImage.get(l) } else { Text::IssuesKindRepository.get(l) }} }
                                    }
                                    td { span { class: "tag severity-{issue.severity.as_ref().map(Lenient::as_str).unwrap_or_default()}", {severity(l, issue.severity.as_ref().map(Lenient::as_str))} } }
                                    td {
                                        {issue.package_name.clone().unwrap_or_else(|| "—".to_owned())}
                                        if let Some(version) = &issue.package_version { span { class: "muted", " {version}" } }
                                    }
                                    td { class: "muted", {fill(Text::IssuesSeenTimes.get(l), &[("count", &issue.times_seen.to_string())])} }
                                    td { class: "deadline-cell", {deadline_cell(l, &entry)} }
                                    td { {triage_cell(l, &issue)} }
                                    td { class: "row-actions",
                                        button { r#type: "button", class: "secondary", "data-preview": "{id}",
                                            aria_label: fill(Text::IssuesPreviewOf.get(l), &[("name", &name)]),
                                            aria_pressed: if previewed == Some(id) { "true" } else { "false" },
                                            onclick: move |_| on_action.call(IssueAction::Preview(id)),
                                            {Text::IssuesPreview.get(l)} }
                                        if can_triage {
                                            button { r#type: "button", onclick: move |_| on_action.call(IssueAction::Triage(id)), {action.get(l)} }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// The target control's value: `repository:12`, `container:3`, or empty.
#[must_use]
pub fn target_value(filter: &BacklogFilter) -> String {
    match (filter.repository_id, filter.container_id) {
        (Some(id), _) => format!("repository:{id}"),
        (None, Some(id)) => format!("container:{id}"),
        (None, None) => String::new(),
    }
}

/// The target control's value read back: one of the two ids, never both.
#[must_use]
pub fn target_of(value: &str) -> (Option<i64>, Option<i64>) {
    match value.split_once(':') {
        Some(("repository", id)) => (id.parse().ok().filter(|i| *i > 0), None),
        Some(("container", id)) => (None, id.parse().ok().filter(|i| *i > 0)),
        _ => (None, None),
    }
}

/// The scope control's value: the project when there is one — the narrower —, else the solution.
#[must_use]
pub fn scope_value(filter: &BacklogFilter) -> String {
    match (filter.project_id, filter.solution_id) {
        (Some(id), _) => format!("project:{id}"),
        (None, Some(id)) => format!("solution:{id}"),
        (None, None) => String::new(),
    }
}

/// The scope control's value read back: a project or a solution — choosing one takes the other off.
#[must_use]
pub fn scope_of(value: &str) -> (Option<i64>, Option<i64>) {
    match value.split_once(':') {
        Some(("project", id)) => (id.parse().ok().filter(|i| *i > 0), None),
        Some(("solution", id)) => (None, id.parse().ok().filter(|i| *i > 0)),
        _ => (None, None),
    }
}

/// The filters above the table: each change is handed to the page, which reads the first page again
/// and drops the selection.
#[component]
fn Filters(
    lang: Lang,
    filter: Signal<BacklogFilter>,
    /// The tools that reported an issue the reader sees; none read, no choice offered.
    tools: Vec<String>,
    /// The repositories and images the reader sees, as `repository:12` or `container:3` and a name.
    #[props(default)]
    targets: Vec<(String, String)>,
    /// The solutions and projects of the tree the reader sees, as `solution:2` or `project:7` and a name.
    #[props(default)]
    scopes: Vec<(String, String)>,
    on_change: EventHandler<BacklogFilter>,
) -> Element {
    let l = lang;
    let current = filter();
    let target = target_value(&current);
    let scope = scope_value(&current);
    // A target or project the link names and the reader's lists do not hold — hidden, or the lists unread — is
    // offered under its number, so the control shows what the list is narrowed by.
    let numbered = |value: &str, listed: &[(String, String)]| {
        (!value.is_empty() && !listed.iter().any(|(v, _)| v == value)).then(|| {
            let id = value.split_once(':').map_or(value, |(_, id)| id);
            (
                value.to_owned(),
                fill(FilterWords::Numbered.get(l), &[("id", id)]),
            )
        })
    };
    let targets: Vec<(String, String)> = numbered(&target, &targets)
        .into_iter()
        .chain(targets)
        .collect();
    let scopes: Vec<(String, String)> = numbered(&scope, &scopes)
        .into_iter()
        .chain(scopes)
        .collect();
    let asks_dates = current.asks_dates();
    let date = |text: String| iso_day(&text);
    let edit = move |change: &dyn Fn(&mut BacklogFilter)| {
        let mut next = filter();
        change(&mut next);
        on_change.call(next);
    };
    let pick = |value: String| Some(value).filter(|v| !v.is_empty());
    rsx! {
        div { class: "filters",
            select { aria_label: Text::IssuesFilterState.get(l),
                onchange: move |e| edit(&|f| f.state = e.value()),
                for (value, text) in [("open", Text::IssuesStatesOpen), ("resolved", Text::IssuesStatesResolved), ("all", Text::IssuesStatesAll)] {
                    option { value, selected: current.state == value, {text.get(l)} }
                }
            }
            select { aria_label: Text::IssuesColType.get(l),
                onchange: move |e| edit(&|f| f.kind = pick(e.value())),
                option { value: "", {Text::IssuesColType.get(l)} }
                for value in FindingType::ALL.iter().map(|t| t.wire_name()) {
                    option { value, selected: current.kind.as_deref() == Some(value), {finding_type(l, value)} }
                }
            }
            select { aria_label: Text::IssuesColTriage.get(l),
                onchange: move |e| edit(&|f| f.triage_status = pick(e.value())),
                option { value: "", {Text::IssuesColTriage.get(l)} }
                for value in TriageStatus::ALL.iter().map(|t| t.wire_name()) {
                    option { value, selected: current.triage_status.as_deref() == Some(value), {triage_status(l, value)} }
                }
            }
            if !tools.is_empty() {
                select { aria_label: Text::IssuesColTool.get(l),
                    onchange: move |e| edit(&|f| f.tool = pick(e.value())),
                    option { value: "", {Text::IssuesFilterToolAny.get(l)} }
                    for value in tools.iter() {
                        option { key: "{value}", value: "{value}", selected: current.tool.as_deref() == Some(value.as_str()), "{value}" }
                    }
                }
            }
            input { r#type: "search", value: "{current.search}", maxlength: "200",
                placeholder: Text::IssuesSearchPlaceholder.get(l), aria_label: Text::IssuesSearchLabel.get(l),
                onchange: move |e| edit(&|f| f.search = e.value()) }
        }
        // Whose issues, and which: the lists offer only what the reader sees (the two target lists and the tree
        // apply the visibility), since a filter offering what its results will never contain is worse than none.
        div { class: "filters",
            select { aria_label: FilterWords::Target.get(l),
                onchange: move |e| edit(&|f| {
                    let (repository, container) = target_of(&e.value());
                    f.repository_id = repository;
                    f.container_id = container;
                }),
                option { value: "", selected: target.is_empty(), {FilterWords::TargetAny.get(l)} }
                for (value, label) in targets.iter() {
                    option { key: "{value}", value: "{value}", selected: *value == target, "{label}" }
                }
            }
            select { aria_label: FilterWords::Scope.get(l),
                onchange: move |e| edit(&|f| {
                    let (project, solution) = scope_of(&e.value());
                    f.project_id = project;
                    f.solution_id = solution;
                }),
                option { value: "", selected: scope.is_empty(), {FilterWords::ScopeAny.get(l)} }
                for (value, label) in scopes.iter() {
                    option { key: "{value}", value: "{value}", selected: *value == scope, "{label}" }
                }
            }
            select { aria_label: FilterWords::Owasp.get(l),
                onchange: move |e| edit(&|f| f.owasp_category = owasp_category(&e.value())),
                option { value: "", selected: current.owasp_category.is_none(), {FilterWords::OwaspNone.get(l)} }
                option { value: "any", selected: current.owasp_category.as_deref() == Some("any"), {FilterWords::OwaspAny.get(l)} }
                for (id, title) in CATEGORIES {
                    option { key: "{id}", value: "{id}", selected: current.owasp_category.as_deref() == Some(id), "{id} {title}" }
                }
            }
            // Named as its neighbours are — by its label to a reader, by its placeholder to the eye —, so the row keeps
            // one height; what tells it from the search box is in its title.
            input { r#type: "text", value: current.identifier.clone().unwrap_or_default(), maxlength: "255",
                aria_label: FilterWords::Identifier.get(l),
                placeholder: FilterWords::IdentifierPlaceholder.get(l), title: FilterWords::IdentifierHint.get(l),
                onchange: move |e| edit(&|f| f.identifier = Some(e.value().trim().to_owned()).filter(|v| !v.is_empty())) }
        }
        // The dates of an issue's life — the weekly OWASP view's drill-down —, folded away unless one is asked.
        details { class: "filter-dates", open: asks_dates,
            summary { {FilterWords::Dates.get(l)} }
            p { class: "hint", {FilterWords::DatesHint.get(l)} }
            div { class: "filters",
                label { {FilterWords::OpenAt.get(l)}
                    input { r#type: "date", value: current.open_at.clone().unwrap_or_default(),
                        onchange: move |e| edit(&|f| f.open_at = date(e.value())) } }
                label { {FilterWords::FirstSeenFrom.get(l)}
                    input { r#type: "date", value: current.first_seen_from.clone().unwrap_or_default(),
                        max: current.first_seen_to.clone().unwrap_or_default(),
                        onchange: move |e| edit(&|f| f.first_seen_from = date(e.value())) } }
                label { {FilterWords::FirstSeenTo.get(l)}
                    input { r#type: "date", value: current.first_seen_to.clone().unwrap_or_default(),
                        min: current.first_seen_from.clone().unwrap_or_default(),
                        onchange: move |e| edit(&|f| f.first_seen_to = date(e.value())) } }
                label { {FilterWords::ResolvedFrom.get(l)}
                    input { r#type: "date", value: current.resolved_from.clone().unwrap_or_default(),
                        max: current.resolved_to.clone().unwrap_or_default(),
                        onchange: move |e| edit(&|f| f.resolved_from = date(e.value())) } }
                label { {FilterWords::ResolvedTo.get(l)}
                    input { r#type: "date", value: current.resolved_to.clone().unwrap_or_default(),
                        min: current.resolved_from.clone().unwrap_or_default(),
                        onchange: move |e| edit(&|f| f.resolved_to = date(e.value())) } }
                label { {FilterWords::ReopenedFrom.get(l)}
                    input { r#type: "date", value: current.reopened_from.clone().unwrap_or_default(),
                        max: current.reopened_to.clone().unwrap_or_default(),
                        onchange: move |e| edit(&|f| f.reopened_from = date(e.value())) } }
                label { {FilterWords::ReopenedTo.get(l)}
                    input { r#type: "date", value: current.reopened_to.clone().unwrap_or_default(),
                        min: current.reopened_from.clone().unwrap_or_default(),
                        onchange: move |e| edit(&|f| f.reopened_to = date(e.value())) } }
                if asks_dates {
                    button { r#type: "button", class: "secondary",
                        onclick: move |_| edit(&|f| {
                            f.open_at = None;
                            f.first_seen_from = None;
                            f.first_seen_to = None;
                            f.resolved_from = None;
                            f.resolved_to = None;
                            f.reopened_from = None;
                            f.reopened_to = None;
                        }),
                        {FilterWords::ClearDates.get(l)} }
                }
            }
        }
        // The severity and the two flags as chips: each a button pressed or not, its shape ranking the severity
        // without colour, as on the tags of the table.
        div { class: "chips", role: "group", aria_label: Text::IssuesFilterSeverity.get(l),
            button { r#type: "button", class: "chip",
                aria_pressed: if current.severity.is_none() { "true" } else { "false" },
                onclick: move |_| edit(&|f| f.severity = None),
                {Text::IssuesSeverityAny.get(l)} }
            for value in Severity::ALL.iter().map(|s| s.wire_name()) {
                button { key: "{value}", r#type: "button", class: "chip severity-{value}",
                    aria_pressed: if current.severity.as_deref() == Some(value) { "true" } else { "false" },
                    onclick: move |_| edit(&|f| {
                        // Pressed again, the chip lets go: back to every severity.
                        f.severity = if f.severity.as_deref() == Some(value) { None } else { Some(value.to_owned()) };
                    }),
                    {severity(l, Some(value))} }
            }
        }
        div { class: "chips",
            button { r#type: "button", class: "chip kev",
                aria_pressed: if current.only_kev { "true" } else { "false" },
                onclick: move |_| edit(&|f| f.only_kev = !f.only_kev),
                {Text::IssuesFilterKevLabel.get(l)} }
            button { r#type: "button", class: "chip",
                aria_pressed: if current.overdue { "true" } else { "false" },
                onclick: move |_| edit(&|f| f.overdue = !f.overdue),
                {Text::IssuesFilterOverdue.get(l)} }
        }
        div { class: "switches",
            label { input { r#type: "checkbox", checked: current.unsettled,
                onchange: move |e| edit(&|f| f.unsettled = e.checked()) }
                {Text::IssuesFilterUnsettled.get(l)} " " small { {Text::IssuesFilterUnsettledHint.get(l)} } }
            label { input { r#type: "checkbox", checked: current.only_direct,
                onchange: move |e| edit(&|f| f.only_direct = e.checked()) }
                {Text::IssuesFilterDirect.get(l)} " " small { {Text::IssuesFilterDirectHint.get(l)} } }
        }
    }
}

/// What the form decides on.
#[derive(Debug, Clone, PartialEq)]
enum Deciding {
    One(Box<IssueView>),
    Selection,
}

/// A refused decision, in the reader's language — a batch says it was refused whole.
fn refused(l: Lang, failure: &ApiFailure, batch: Option<usize>) -> String {
    let lead = match batch {
        None => Text::IssuesTriageRefused.get(l).to_owned(),
        Some(1) => Text::IssuesBulkTriageRefusedOne.get(l).to_owned(),
        Some(count) => fill(
            Text::IssuesBulkTriageRefusedOther.get(l),
            &[("count", &count.to_string())],
        ),
    };
    let hidden = if batch.is_some() && failure.status == 404 {
        format!(" {}", Text::IssuesBulkTriageNotVisible.get(l))
    } else {
        String::new()
    };
    format!("{lead}{hidden} {}", failure_text(l, failure))
}

/// The repositories and images the reader sees, as the target control offers them; a list unread offers nothing
/// of itself — the backlog is what somebody came for, not being able to narrow it is a degradation, not an error.
fn target_choices(
    l: Lang,
    repositories: Option<Vec<vectispire_contracts::target_view::RepositorySummary>>,
    containers: Option<Vec<vectispire_contracts::target_view::ContainerSummary>>,
) -> Vec<(String, String)> {
    let repositories = repositories.unwrap_or_default().into_iter().map(|r| {
        (
            format!("repository:{}", r.id),
            fill(
                FilterWords::TargetRepository.get(l),
                &[("name", &r.display_name)],
            ),
        )
    });
    let containers = containers.unwrap_or_default().into_iter().map(|c| {
        (
            format!("container:{}", c.id),
            fill(FilterWords::TargetImage.get(l), &[("name", &c.reference)]),
        )
    });
    repositories.chain(containers).collect()
}

/// The solutions and their projects the reader sees, as the scope control offers them.
fn scope_choices(
    l: Lang,
    tree: Option<vectispire_contracts::solution_tree::SolutionTree>,
) -> Vec<(String, String)> {
    let mut choices = Vec::new();
    for solution in tree.map(|t| t.solutions).unwrap_or_default() {
        choices.push((
            format!("solution:{}", solution.id),
            fill(
                FilterWords::ScopeSolution.get(l),
                &[("name", &solution.name)],
            ),
        ));
        for project in &solution.projects {
            choices.push((
                format!("project:{}", project.id),
                fill(
                    FilterWords::ScopeProject.get(l),
                    &[("name", &format!("{} / {}", solution.name, project.name))],
                ),
            ));
        }
    }
    choices
}

/// The backlog. **Its filter is its address** (`backlog_url`): read from the route, and every control rewrites the
/// route rather than the filter — so a link, a copied address and the back button all land on the list they name.
#[component]
pub fn Issues(query: BacklogFilter) -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let navigator = use_navigator();
    let token = move || Bearer::of(&session());
    let can_triage = session().is_some_and(|s| s.can_triage());
    let can_approve = session().is_some_and(|s| s.can_approve_triage());
    let query = query.normalized();
    let mut filter = use_signal(|| query.clone());
    let mut offset = use_signal(|| 0_u32);
    let mut selected = use_signal(Vec::<i64>::new);
    let mut deciding = use_signal(|| None::<Deciding>);
    let mut previewing = use_signal(|| None::<i64>);
    let mut error = use_signal(|| None::<String>);
    // **The address is followed, not read once.** A second link into the open list — a back button, a pasted
    // address — changes the route and leaves the page mounted: without this, the list would stay as it was under
    // an address that says otherwise.
    use_effect(use_reactive!(|query| {
        if *filter.peek() != query {
            selected.set(Vec::new());
            previewing.set(None);
            offset.set(0);
            filter.set(query);
        }
    }));
    let mut page = use_api(move |api, token| {
        let (filter, offset) = (filter(), offset());
        async move { api.issues(&token, &filter, PAGE, offset).await }
    });
    // The filter facets: each failure is surfaced with its retry rather than passed off as an empty selector.
    let tools = use_api(move |api, token| async move { api.issue_tools(&token).await });
    // The choices of the target and scope controls: each list the server narrows to the reader.
    let repositories = use_api(move |api, token| async move { api.repositories(&token).await });
    let containers = use_api(move |api, token| async move { api.containers(&token).await });
    let tree = use_api(move |api, token| async move { api.solution_tree(&token).await });
    // What the actions look up and the pager counts: nothing to act on until the page is read. The table
    // itself is `Loaded`'s, so a failed read is said, never shown as an empty backlog.
    let (rows, total) = page
        .loaded()
        .map_or_else(|| (Vec::new(), 0), |found| (found.items, found.total));

    let act = {
        let rows = rows.clone();
        move |action: IssueAction| match action {
            IssueAction::Open(id) => {
                navigator.push(Route::IssueDetail { id });
            }
            IssueAction::Toggle(id) => {
                let mut ticked = selected();
                if let Some(at) = ticked.iter().position(|t| *t == id) {
                    ticked.remove(at);
                } else {
                    ticked.push(id);
                }
                selected.set(ticked);
            }
            IssueAction::TogglePage => {
                let page: Vec<i64> = rows.iter().map(|r| r.issue.id).collect();
                let all = page.iter().all(|id| selected().contains(id));
                selected.set(if all { Vec::new() } else { page });
            }
            IssueAction::Triage(id) => {
                error.set(None);
                deciding.set(
                    rows.iter()
                        .find(|r| r.issue.id == id)
                        .map(|r| Deciding::One(Box::new(r.issue.clone()))),
                );
            }
            IssueAction::Preview(id) => {
                // Pressed again, the preview closes.
                let open = previewing() != Some(id);
                previewing.set(open.then_some(id));
            }
        }
    };
    // The focus follows into the panel once it is drawn, so the keyboard reads what it asked for.
    use_effect(move || {
        if previewing().is_some() {
            crate::page::focus_selector("#issue-preview");
        }
    });
    let preview = previewing().and_then(|id| rows.iter().find(|r| r.issue.id == id).cloned());
    let close_preview = move |()| {
        if let Some(id) = previewing() {
            previewing.set(None);
            // Back to the row's button, as a dialog gives the focus back to what opened it.
            crate::page::focus_selector(&format!("button[data-preview=\"{id}\"]"));
        }
    };

    let submit = {
        let api = api.clone();
        move |request: TriageRequest| {
            let api = api.clone();
            let target = deciding();
            let ticked = selected();
            spawn(async move {
                let outcome = match &target {
                    Some(Deciding::One(issue)) => api
                        .triage(&token(), issue.id, &request)
                        .await
                        .map(drop)
                        .map_err(|f| refused(l, &f, None)),
                    Some(Deciding::Selection) => api
                        .triage_many(
                            &token(),
                            &BulkTriageRequest {
                                ids: ticked.clone(),
                                decision: request,
                            },
                        )
                        .await
                        .map(drop)
                        .map_err(|f| refused(l, &f, Some(ticked.len()))),
                    None => Ok(()),
                };
                match outcome {
                    Ok(()) => {
                        deciding.set(None);
                        selected.set(Vec::new());
                        error.set(None);
                        page.restart();
                    }
                    Err(message) => error.set(Some(message)),
                }
            });
        }
    };

    let heading = match deciding() {
        Some(Deciding::Selection) => {
            let count = selected().len();
            let template = if count == 1 {
                Text::IssuesTriageHeaderBulkOne
            } else {
                Text::IssuesTriageHeaderBulkOther
            };
            fill(template.get(l), &[("count", &count.to_string())])
        }
        _ => Text::IssuesTriageHeaderSingle.get(l).to_owned(),
    };
    let draft = match deciding() {
        Some(Deciding::One(issue)) => TriageDraft::of(&issue),
        _ => TriageDraft::fresh(),
    };
    let form_key = match deciding() {
        Some(Deciding::One(issue)) => format!("one-{}", issue.id),
        _ => "selection".to_owned(),
    };
    let action = if can_approve {
        Text::IssuesTriageAction
    } else {
        Text::IssuesTriageRequest
    };
    let first = if total == 0 {
        0
    } else {
        i64::from(offset()) + 1
    };
    let last = (i64::from(offset()) + i64::try_from(rows.len()).unwrap_or(0)).min(total);

    let view = View::of(&filter());
    let mut change = move |next: BacklogFilter| {
        let next = next.normalized();
        // Dropped before the request: a bulk decision taken meanwhile would land on whatever was ticked under
        // the previous filter, and a preview would describe a row no longer listed.
        selected.set(Vec::new());
        previewing.set(None);
        offset.set(0);
        filter.set(next.clone());
        // The entry is replaced, not pushed: "back" returns to the page the list was opened from, not through
        // every filter tried on the way — and an issue opened from here comes back to this list, filters and all.
        navigator.replace(NavigationTarget::Internal(super::backlog_address(&next)));
    };
    let scope = filter().scope();

    let tools_error = load_failure(l, FilterWords::ToolsLoadFailed.get(l), tools);
    let targets_error = load_failure(l, FilterWords::TargetsLoadFailed.get(l), repositories)
        .or_else(|| load_failure(l, FilterWords::TargetsLoadFailed.get(l), containers));
    let scopes_error = load_failure(l, FilterWords::ScopesLoadFailed.get(l), tree);
    let offered_targets = if targets_error.is_some() {
        Vec::new()
    } else {
        target_choices(l, repositories.loaded(), containers.loaded())
    };
    let offered_scopes = if scopes_error.is_some() {
        Vec::new()
    } else {
        scope_choices(l, tree.loaded())
    };

    rsx! {
        section { class: "issues",
            h1 { {Text::IssuesTitle.get(l)} }
            p { class: "subtitle", {Text::IssuesSubtitle.get(l)} }
            div { class: "views", role: "group", aria_label: Text::IssuesViews.get(l),
                for choice in View::ALL {
                    button { key: "{choice:?}", r#type: "button",
                        aria_pressed: if view == Some(choice) { "true" } else { "false" },
                        onclick: { let scope = scope.clone(); move |_| change(choice.within(&scope)) },
                        {choice.word().get(l)} }
                }
            }
            Filters { lang: l, filter, tools: tools.loaded().unwrap_or_default(),
                targets: offered_targets,
                scopes: offered_scopes,
                on_change: change }
            if let Some(message) = tools_error {
                LoadFailed { lang: l, message, on_retry: move |()| restart_if_failed(tools) }
            }
            if let Some(message) = targets_error {
                LoadFailed {
                    lang: l,
                    message,
                    on_retry: move |()| {
                        restart_if_failed(repositories);
                        restart_if_failed(containers);
                    },
                }
            }
            if let Some(message) = scopes_error {
                LoadFailed { lang: l, message, on_retry: move |()| restart_if_failed(tree) }
            }
            if deciding().is_some() && can_triage {
                TriageForm { key: "{form_key}", lang: l, heading, draft, can_approve, error: error(),
                    on_submit: submit, on_cancel: move |()| { deciding.set(None); error.set(None); } }
            }
            div { class: if preview.is_some() { "issues-layout with-preview" } else { "issues-layout" },
                div { class: "issues-main",
                    {Loaded::of(l, page).show(|_| rsx! {
                        IssueTable { lang: l, rows: rows.clone(), selected: selected(), can_triage, can_approve,
                            on_action: act.clone(), previewed: previewing() }
                        div { class: "pager",
                            span { {fill(Text::CommonPageRange.get(l), &[("from", &first.to_string()), ("to", &last.to_string()), ("total", &total.to_string())])} }
                            button { r#type: "button", disabled: offset() == 0,
                                onclick: move |_| { selected.set(Vec::new()); previewing.set(None); offset.set(offset().saturating_sub(PAGE)); },
                                {Text::CommonPrevious.get(l)} }
                            button { r#type: "button", disabled: i64::from(offset() + PAGE) >= total,
                                onclick: move |_| { selected.set(Vec::new()); previewing.set(None); offset.set(offset() + PAGE); },
                                {Text::CommonNext.get(l)} }
                        }
                    })}
                }
                if let Some(entry) = preview.clone() {
                    IssuePreview { key: "{entry.issue.id}", lang: l, entry, can_triage, can_approve,
                        on_close: close_preview,
                        on_triage: { let mut act = act.clone(); move |id| act(IssueAction::Triage(id)) },
                        on_open: { let mut act = act.clone(); move |id| act(IssueAction::Open(id)) } }
                }
            }
            // The selection's bar, held at the bottom of the screen while there is a selection: what is ticked,
            // what can be done with it, and the way out of it.
            if !selected().is_empty() {
                div { class: "bulk", role: "region", aria_label: fill(Text::IssuesSelectedCount.get(l), &[("count", &selected().len().to_string())]),
                    strong { {fill(Text::IssuesSelectedCount.get(l), &[("count", &selected().len().to_string())])} }
                    if can_triage {
                        span { class: "muted",
                            {if can_approve { Text::IssuesBulkHintDecide.get(l) } else { Text::IssuesBulkHintRequest.get(l) }} }
                        span { class: "bulk-actions",
                            button { r#type: "button", class: "secondary", onclick: move |_| selected.set(Vec::new()),
                                {Text::IssuesClearSelection.get(l)} }
                            button { r#type: "button",
                                onclick: move |_| { error.set(None); deciding.set(Some(Deciding::Selection)); },
                                "{action.get(l)} ({selected().len()})" }
                        }
                    } else {
                        span { class: "muted", {Text::IssuesReadsOnly.get(l)} }
                    }
                }
            }
        }
    }
}

/// One line of an issue's history: who moved it from what to what, why, and until when.
fn decision_line(l: Lang, decision: &TriageDecision) -> String {
    let to = decision.to_status.as_ref().map_or("—", Lenient::as_str);
    let mut line = format!(
        "{} → {}",
        triage_status(
            l,
            decision.from_status.as_ref().map_or("—", Lenient::as_str)
        ),
        triage_status(l, to)
    );
    match (decision.origin.as_deref(), decision.rule_id) {
        // A rule's decision has no actor by design (decision 0050 §4): read as an entry without one, it would
        // say the issue lapsed.
        (Some("rule"), Some(rule)) => line.push_str(&format!(
            " — {}",
            fill(
                RuleWords::HistoryByRule.get(l),
                &[("id", &rule.to_string())]
            )
        )),
        (Some("expiry"), _) => line.push_str(&format!(" — {}", Text::HistoryExpiredAuto.get(l))),
        (Some("reopen"), _) => line.push_str(&format!(" — {}", Text::HistoryReopened.get(l))),
        _ => {}
    }
    if let Some(actor) = &decision.actor {
        line.push_str(&format!(" {} {actor}", Text::HistoryBy.get(l)));
        // A revocation's review names the rule whose decision it took back, beside the person who revoked it.
        if let Some(rule) = decision.rule_id {
            line.push_str(&format!(
                " · {}",
                fill(
                    RuleWords::HistoryAboutRule.get(l),
                    &[("id", &rule.to_string())]
                )
            ));
        }
    }
    if let Some(reason) = decision
        .justification
        .as_deref()
        .and_then(VexJustification::from_wire)
    {
        line.push_str(&format!(" ({})", justification(l, reason)));
    }
    if let Some(until) = decision.expires_at {
        line.push_str(&format!(
            " · {}",
            fill(Text::IssuesReviewOn.get(l), &[("date", &day(until))])
        ));
    }
    line
}

/// An issue's detail — a pure component: what it is, where it was seen, what was decided.
#[component]
pub fn IssueSheet(lang: Lang, detail: IssueDetailView) -> Element {
    let l = lang;
    let issue = &detail.issue;
    let seen = if issue.times_seen == 1 {
        Text::IssuesSeenOnce.get(l).to_owned()
    } else {
        fill(
            Text::IssuesSeenMany.get(l),
            &[("count", &issue.times_seen.to_string())],
        )
    };
    let link = safe_href(issue.link.as_deref());
    let json = serde_json::to_string_pretty(&detail).unwrap_or_default();
    rsx! {
        h1 { {issue.identifier.clone().unwrap_or_else(|| issue.kind.as_str().to_owned())} }
        p { class: "muted", "{detail.target_name} · {finding_type(l, issue.kind.as_str())} · {seen}" }
        dl { class: "facts",
            dt { {Text::IssuesFilterSeverity.get(l)} } dd { {severity(l, issue.severity.as_ref().map(Lenient::as_str))} }
            dt { {Text::IssuesFilterState.get(l)} } dd { {issue_state(l, issue.state.as_str())} }
            dt { {Text::HistoryTriage.get(l)} }
            dd {
                {triage_cell(l, issue)}
                if let Some(rule) = issue.triage_rule_id {
                    br {}
                    super::RouteLink { to: Route::TriageRuleDetail { id: rule },
                        {fill(RuleWords::SettledByRule.get(l), &[("id", &rule.to_string())])} }
                }
            }
            dt { "Fix" } dd { {issue.fix_versions.clone().unwrap_or_else(|| Text::IssuesFixNonePublished.get(l).to_owned())} }
            dt { {Text::IssuesDetectedBy.get(l)} }
            dd {
                {issue.detected_by().unwrap_or("—").to_owned()}
                if let Some(version) = &issue.tool_version { span { class: "muted", " {version}" } }
                if let (Some(first), Some(last)) = (issue.first_seen_scan_id, issue.last_seen_scan_id) {
                    br {}
                    small { class: "muted", {fill(Text::IssuesScansSeen.get(l), &[("first", &first.to_string()), ("last", &last.to_string())])} }
                }
            }
        }
        h2 { {Text::IssuesWhatItIs.get(l)} }
        if let Some(description) = &issue.description { p { "{description}" } }
        ul { class: "facts",
            if let Some(name) = &issue.package_name {
                li { {Text::IssuesComponent.get(l)} " · {name} {issue.package_version.clone().unwrap_or_default()}" }
            }
            if let Some(path) = &issue.file_path {
                li { {Text::IssuesLocation.get(l)} " · {path}" if let Some(line) = issue.line { ":{line}" } }
            }
            if let Some(direct) = issue.is_direct_dependency {
                li { {Text::IssuesDependency.get(l)} " · "
                    {if direct { Text::IssuesDeclaredDirect.get(l) } else { Text::IssuesTransitiveDep.get(l) }} }
            }
            if let Some(score) = issue.cvss_score { li { {Text::IssuesCvss.get(l)} " · {score}" } }
            if let Some(score) = issue.epss_score { li { {Text::IssuesEpss.get(l)} " · {score}" } }
            if issue.is_kev { li { class: "danger", {Text::IssuesCisaKevBadge.get(l)} } }
            // What the author wrote to silence it: shown, never obeyed — the decision is the triage's.
            if let Some(waiver) = &issue.suppressed_in_source {
                li { class: "warning", {Text::IssuesSuppressedInSource.get(l)} " · {waiver}" }
            }
            li { {Text::IssuesFirstSeen.get(l)} " · {minute(issue.first_seen_at)}" }
            li { {Text::IssuesLastSeen.get(l)} " · {minute(issue.last_seen_at)}" }
        }
        if let Some(href) = link {
            p { a { href: "{href}", target: "_blank", rel: "noopener noreferrer", "{href}" } }
        }
        if issue.kind.is(FindingType::Plugin) || issue.kind.is(FindingType::Imported) {
            h2 { {Text::IssuesProvenance.get(l)} }
            p { {if issue.kind.is(FindingType::Plugin) { Text::IssuesProvenancePlugin.get(l) } else { Text::IssuesProvenanceImported.get(l) }} }
        }
        h2 { {Text::IssuesTicket.get(l)} }
        if issue.ticket_ref.is_none() { p { class: "muted", {Text::IssuesTicketNone.get(l)} } }
        h2 { {Text::IssuesSightingsTitle.get(l)} small { class: "muted", " {Text::IssuesSightingsSubtitle.get(l)}" } }
        if detail.sightings.is_empty() {
            p { class: "muted", {Text::IssuesSightingsEmpty.get(l)} }
        } else {
            table {
                thead { tr {
                    th { {Text::IssuesColScan.get(l)} }
                    th { {Text::IssuesColWhen.get(l)} }
                    th { {Text::HistoryBranch.get(l)} }
                    th { {Text::HistoryVersion.get(l)} }
                    th { {Text::IssuesFilterSeverity.get(l)} }
                } }
                tbody {
                    for sighting in detail.sightings.iter() {
                        tr { key: "{sighting.scan_id}",
                            td { "#{sighting.scan_id}" }
                            td { {minute(sighting.scanned_at)} }
                            td { "{sighting.branch}" }
                            td { {sighting.version.clone().unwrap_or_else(|| Text::HistoryUnknownVersion.get(l).to_owned())} }
                            td { {severity(l, sighting.severity.as_ref().map(Lenient::as_str))} }
                        }
                    }
                }
            }
        }
        h2 { {Text::HistoryDecisions.get(l)} }
        if detail.decisions.is_empty() {
            p { class: "muted", {Text::HistoryNoDecisionRecorded.get(l)} }
        } else {
            ol { class: "history",
                for decision in detail.decisions.iter() {
                    li {
                        span { class: "muted", {decision.occurred_at.map(minute).unwrap_or_default()} " " }
                        {decision_line(l, decision)}
                        if let Some(comment) = &decision.comment { blockquote { "{comment}" } }
                    }
                }
            }
        }
        // Everything the server answered, for whoever wants it all — text in a `pre`, never markup.
        // Focusable and named so a keyboard reader can reach and scroll long JSON (WCAG 2.1.1).
        details { class: "raw",
            summary { {Text::IssuesAllData.get(l)} }
            JsonCopy { key: "{issue.id}", lang: l, text: json.clone() }
            pre { tabindex: "0", role: "region", aria_label: Text::IssuesAllData.get(l), code { "{json}" } }
        }
    }
}

/// Inline preview ceiling: larger raw outputs stay available via the download link without freezing the tab.
const MAX_INLINE_RAW_BYTES: usize = 512 * 1024;

/// The most recent scan where `detail` appeared: `last_seen_scan_id`, falling back to its newest sighting.
#[must_use]
pub fn latest_issue_scan(detail: &IssueDetailView) -> Option<i64> {
    detail
        .issue
        .last_seen_scan_id
        .or_else(|| detail.sightings.first().map(|s| s.scan_id))
}

/// The built-in scanner (`syft`, `grype`, `gitleaks`, `semgrep`, `checkov`) that reported `issue`, if any.
#[must_use]
pub fn issue_scanner_tool(issue: &IssueView) -> Option<EvidenceTool> {
    issue.source.as_deref().and_then(EvidenceTool::from_wire)
}

/// What a fetched raw output looks like when viewed inline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawPreview {
    Text(String),
    TooLarge(usize),
    Binary,
}

impl RawPreview {
    /// Formats fetched bytes for inline display: valid UTF-8 up to [`MAX_INLINE_RAW_BYTES`], pretty-printed
    /// when valid JSON fits the same ceiling.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        if bytes.len() > MAX_INLINE_RAW_BYTES {
            return Self::TooLarge(bytes.len());
        }
        let Ok(text) = std::str::from_utf8(bytes) else {
            return Self::Binary;
        };
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(text)
            && let Ok(pretty) = serde_json::to_string_pretty(&value)
            && pretty.len() <= MAX_INLINE_RAW_BYTES
        {
            return Self::Text(pretty);
        }
        Self::Text(text.to_owned())
    }
}

/// State of viewing or downloading one scanner's raw output on an issue page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawOutputState {
    Idle,
    Loading,
    DownloadReady {
        file: String,
        href: DownloadHref,
    },
    Viewed {
        file: String,
        href: DownloadHref,
        preview: RawPreview,
    },
    Failed(String),
}

/// One scanner's raw output card for the most recent scan that detected an issue — a pure component.
///
/// An absent evidence report, an absent scanner step, or an unkept output is always shown as absent with
/// its reason, never as empty output (decision 0007).
#[component]
pub fn IssueRawOutputCard(
    lang: Lang,
    scan: i64,
    tool: EvidenceTool,
    provenance: ScanProvenance,
    can_export: bool,
    can_read_sbom: bool,
    fetch: RawOutputState,
    on_view: EventHandler<()>,
    on_download: EventHandler<()>,
    on_hide: EventHandler<()>,
) -> Element {
    let l = lang;
    let missing = ScanWords::Missing.get(l);
    let scan_str = scan.to_string();
    let tool_name = tool.wire_name();
    let scan_link = rsx! {
        p {
            super::RouteLink { to: Route::ScanDetail { id: scan },
                {fill(ScanWords::IssueRawScanLink.get(l), &[("scan", &scan_str)])} }
        }
    };
    if !provenance.reported {
        return rsx! {
            p { class: "notice", role: "status", {ScanWords::NotReported.get(l)} }
            {scan_link}
        };
    }
    let Some(record) = provenance
        .tools
        .iter()
        .rfind(|entry| entry.tool == tool_name)
    else {
        return rsx! {
            p { class: "notice", role: "status",
                {fill(ScanWords::IssueRawStepAbsent.get(l), &[("scan", &scan_str), ("tool", tool_name)])} }
            {scan_link}
        };
    };
    let busy = fetch == RawOutputState::Loading;
    let viewing = matches!(fetch, RawOutputState::Viewed { .. });
    let may_fetch = if tool == EvidenceTool::Syft {
        can_read_sbom
    } else {
        can_export && record.raw_kept
    };
    rsx! {
        p { class: "muted", {fill(ScanWords::IssueRawExplain.get(l), &[("scan", &scan_str), ("tool", &record.tool)])} }
        dl { class: "facts",
            dt { {ScanWords::ColTool.get(l)} }
            dd { "{record.tool}" }
            dt { {ScanWords::ColVersion.get(l)} }
            dd { {record.tool_version.clone().unwrap_or_else(|| missing.to_owned())} }
            dt { {ScanWords::ColExit.get(l)} }
            dd { {record.exit_code.map_or_else(|| ScanWords::Stopped.get(l).to_owned(), |code| code.to_string())} }
            if let Some(bytes) = record.raw_bytes {
                dt { {ScanWords::ColRaw.get(l)} }
                dd { {fill(ScanWords::RawKept.get(l), &[("bytes", &bytes.to_string())])} }
            }
            if let Some(sha) = &record.raw_sha256 {
                dt { "SHA-256" }
                dd { code { "{sha}" } }
            }
        }
        {scan_link}
        if tool == EvidenceTool::Syft {
            p { class: "muted", {ScanWords::IssueRawSbomHint.get(l)} }
        } else if !record.raw_kept {
            p { class: "notice", role: "status",
                {match &record.raw_absent_reason {
                    Some(reason) => fill(ScanWords::IssueRawNotKept.get(l), &[("tool", tool_name), ("scan", &scan_str), ("reason", reason)]),
                    None => fill(ScanWords::IssueRawNotKeptNoReason.get(l), &[("tool", tool_name), ("scan", &scan_str)]),
                }} }
        } else if !can_export {
            p { class: "muted", {ScanWords::IssueRawReserved.get(l)} }
        }
        if may_fetch {
            div { class: "actions",
                if viewing {
                    button { r#type: "button", class: "secondary", onclick: move |_| on_hide.call(()),
                        {ScanWords::IssueRawHide.get(l)} }
                } else {
                    button { r#type: "button", disabled: busy, onclick: move |_| on_view.call(()),
                        {ScanWords::IssueRawView.get(l)} }
                }
                button { r#type: "button", class: "secondary", disabled: busy, onclick: move |_| on_download.call(()),
                    {ScanWords::IssueRawDownload.get(l)} }
            }
            match fetch {
                RawOutputState::Idle => rsx! {},
                RawOutputState::Loading => rsx! { p { class: "muted", role: "status", {ScanWords::IssueRawLoading.get(l)} } },
                RawOutputState::Failed(message) => rsx! {
                    p { class: "error", role: "alert", {ScanWords::IssueRawLoadFailed.get(l)} " {message}" }
                },
                RawOutputState::DownloadReady { file, href } => rsx! {
                    p { class: "download", role: "status",
                        a { href: "{href}", download: "{file}", {fill(Text::ExportsSave.get(l), &[("file", &file)])} } }
                },
                RawOutputState::Viewed { file, href, preview } => rsx! {
                    p { class: "download", role: "status",
                        a { href: "{href}", download: "{file}", {fill(Text::ExportsSave.get(l), &[("file", &file)])} } }
                    match preview {
                        RawPreview::Text(text) => rsx! {
                            JsonCopy { key: "{scan}-{tool_name}", lang: l, text: text.clone() }
                            pre { tabindex: "0", role: "region", aria_label: ScanWords::IssueRawTitle.get(l), code { "{text}" } }
                        },
                        RawPreview::TooLarge(bytes) => rsx! {
                            p { class: "notice", role: "status",
                                {fill(ScanWords::IssueRawTooLargeInline.get(l), &[("bytes", &bytes.to_string())])} }
                        },
                        RawPreview::Binary => rsx! {
                            p { class: "notice", role: "status", {ScanWords::IssueRawInvalidUtf8.get(l)} }
                        },
                    }
                },
            }
        }
    }
}

/// Fetches provenance for `scan` and offers viewing or downloading `tool`'s raw output.
#[component]
fn IssueScannerOutput(lang: Lang, scan: Option<i64>, tool: EvidenceTool) -> Element {
    let l = lang;
    let Some(scan) = scan else {
        return rsx! {
            section { class: "card", aria_labelledby: "issue-scanner-output",
                h2 { id: "issue-scanner-output", {ScanWords::IssueRawTitle.get(l)} }
                p { class: "notice", role: "status", {ScanWords::IssueRawNoScan.get(l)} }
            }
        };
    };
    let session = use_session();
    let api = use_context::<Api>();
    let provenance =
        use_api(move |api, token| async move { api.scan_provenance(&token, scan).await });
    let mut fetch = use_signal(|| RawOutputState::Idle);
    let role = session().map(|s| s.role());
    let can_export = offers_evidence(role);
    let can_read_sbom = reads_documents(role);
    let document = scan_tool_output(scan, tool);
    let mut take = move |view: bool| {
        fetch.set(RawOutputState::Loading);
        let api = api.clone();
        let token = Bearer::of(&session());
        let document = document.clone();
        spawn(async move {
            match api.document(&token, &document).await {
                Ok(bytes) => {
                    let href = save_href(&bytes);
                    let file = document.file;
                    if view {
                        let preview = RawPreview::of(&bytes);
                        fetch.set(RawOutputState::Viewed {
                            file,
                            href,
                            preview,
                        });
                    } else {
                        fetch.set(RawOutputState::DownloadReady { file, href });
                    }
                }
                Err(refused) => {
                    fetch.set(RawOutputState::Failed(failure_text(l, &refused.failure)));
                }
            }
        });
    };
    rsx! {
        section { class: "card", aria_labelledby: "issue-scanner-output",
            h2 { id: "issue-scanner-output", {ScanWords::IssueRawTitle.get(l)} }
            {Loaded::of(l, provenance).lead(ScanWords::LoadFailed.get(l))
                .show(|found| rsx! {
                    IssueRawOutputCard {
                        lang: l,
                        scan,
                        tool,
                        provenance: found.clone(),
                        can_export,
                        can_read_sbom,
                        fetch: fetch(),
                        on_view: { let mut take = take.clone(); move |()| take(true) },
                        on_download: move |()| take(false),
                        on_hide: move |()| fetch.set(RawOutputState::Idle),
                    }
                })}
        }
    }
}

/// How the last copy of the JSON went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonCopied {
    Done,
    Refused,
}

/// The copy button and what it says — a pure component. **The live region is always there**, empty until a copy:
/// a region inserted with its sentence already in it is not announced by every screen reader, and the outcome is
/// the one thing a person who cannot see the clipboard needs to hear.
#[component]
pub fn JsonCopyBar(lang: Lang, copied: Option<JsonCopied>, on_copy: EventHandler<()>) -> Element {
    let l = lang;
    let (class, said) = match copied {
        Some(JsonCopied::Done) => ("ok", Text::IssuesJsonCopied.get(l)),
        Some(JsonCopied::Refused) => ("warning", Text::IssuesJsonCopyRefused.get(l)),
        None => ("", ""),
    };
    rsx! {
        div { class: "actions",
            button { r#type: "button", onclick: move |_| on_copy.call(()), {Text::IssuesCopyJson.get(l)} }
            span { class: "{class}", role: "status", aria_live: "polite", "{said}" }
        }
    }
}

/// The copy of the issue's JSON through the browser's clipboard, as the webhook addresses are copied: refused —
/// no secure context, no permission — the page says so, and the block is still there to select.
#[component]
fn JsonCopy(lang: Lang, text: String) -> Element {
    let mut copied = use_signal(|| None::<JsonCopied>);
    let mut copy_task = use_signal(|| None::<dioxus::core::Task>);
    rsx! {
        JsonCopyBar { lang, copied: copied(),
            on_copy: move |()| {
                if let Some(previous) = copy_task.write().take() {
                    previous.cancel();
                }
                let text = text.clone();
                #[cfg(target_arch = "wasm32")]
                let had_message = copied.peek().is_some();
                // Clear before copying, then yield across a browser paint on repeat clicks so the live region
                // mutates in the DOM and a screen reader announces the second copy even with the same words.
                copied.set(None);
                copy_task.set(Some(spawn(async move {
                    let ok = crate::clipboard::copy(text).await;
                    #[cfg(target_arch = "wasm32")]
                    if had_message {
                        crate::timer::sleep(50).await;
                    }
                    copied.set(Some(if ok {
                        JsonCopied::Done
                    } else {
                        JsonCopied::Refused
                    }));
                })));
            },
        }
    }
}

/// The proposed remediation, asked when the reader asks — the model's when model review is on, so not on
/// every opening of the page; this product's own otherwise. Offered to whoever may decide on the issue, as
/// the server offers it.
#[component]
fn IssueRemediation(
    lang: Lang,
    id: i64,
    /// The advice carried into the triage form, offered where the reader may triage.
    on_apply: Option<EventHandler<Advice>>,
) -> Element {
    let l = lang;
    let session = use_session();
    let api = use_context::<Api>();
    let mut advice = use_signal(|| None::<Result<Advice, String>>);
    let mut asking = use_signal(|| false);
    let language = match l {
        Lang::En => "en",
        Lang::Fr => "fr",
    };
    rsx! {
        h2 { {Text::IssuesRemediationTitle.get(l)} }
        if advice().is_none() {
            button { r#type: "button", disabled: asking(),
                onclick: move |_| {
                    asking.set(true);
                    let api = api.clone();
                    let token = Bearer::of(&session());
                    spawn(async move {
                        let answer = api.explain_issue(&token, id, language).await;
                        advice.set(Some(answer.map_err(|failure| {
                            format!("{} {}", Text::IssuesRemediationFailed.get(l), failure_text(l, &failure))
                        })));
                        asking.set(false);
                    });
                },
                {if asking() { Text::IssuesRemediationLoading.get(l) } else { Text::IssuesRemediationShow.get(l) }}
            }
        }
        {answered(advice().as_ref(), |found| rsx! {
            super::AdviceView { lang: l, advice: found.clone() }
            if let Some(apply) = on_apply {
                p {
                    button { r#type: "button", class: "secondary", "aria-describedby": "apply-vex-hint",
                        onclick: { let found = found.clone(); move |_| apply.call(found.clone()) },
                        {FilterWords::ApplyVex.get(l)} }
                    " " small { id: "apply-vex-hint", class: "hint", {FilterWords::ApplyVexHint.get(l)} }
                }
            }
        })}
    }
}

#[component]
pub fn IssueDetail(id: i64) -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session());
    let can_triage = session().is_some_and(|s| s.can_triage());
    let can_approve = session().is_some_and(|s| s.can_approve_triage());
    let mut deciding = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);
    // The advisor's suggestion carried into the form, and how many times — the form's key, so a second carry
    // fills it afresh rather than leaving what the first one put there.
    let mut suggested = use_signal(|| None::<(u32, TriageDraft)>);
    let mut detail = use_api(move |api, token| async move { api.issue(&token, id).await });
    // The form a suggestion filled is where the reader goes next — once it is drawn.
    use_effect(move || {
        if suggested().is_some() && deciding() {
            crate::page::focus_selector("form.triage select");
        }
    });
    let submit = {
        let api = api.clone();
        move |request: TriageRequest| {
            let api = api.clone();
            spawn(async move {
                match api.triage(&token(), id, &request).await {
                    Ok(_) => {
                        deciding.set(false);
                        error.set(None);
                        suggested.set(None);
                        detail.restart();
                    }
                    Err(failure) => error.set(Some(refused(l, &failure, None))),
                }
            });
        }
    };
    let action = if can_approve {
        Text::IssuesTriageAction
    } else {
        Text::IssuesTriageRequest
    };
    rsx! {
        section {
            Link { to: NavigationTarget::Internal(super::backlog_address(&BacklogFilter::default())), {Text::IssuesBackToIssues.get(l)} }
            {Loaded::of(l, detail).lead(Text::IssuesDetailLoadFailed.get(l)).show(|found| rsx! {
                    IssueSheet { lang: l, detail: found.clone() }
                    if let Some(tool) = issue_scanner_tool(&found.issue) {
                        {
                            let scan = latest_issue_scan(found);
                            let scan_key = scan.map_or_else(|| "none".to_owned(), |id| id.to_string());
                            let tool_name = tool.wire_name();
                            rsx! {
                                IssueScannerOutput {
                                    key: "{found.issue.id}-{scan_key}-{tool_name}",
                                    lang: l,
                                    scan,
                                    tool,
                                }
                            }
                        }
                    }
                    if can_triage {
                        IssueRemediation { lang: l, id,
                            on_apply: {
                                let issue = found.issue.clone();
                                move |advice: Advice| {
                                    let count = suggested.peek().as_ref().map_or(0, |(n, _)| *n) + 1;
                                    suggested.set(Some((count, TriageDraft::suggested(&issue, &advice, l))));
                                    error.set(None);
                                    deciding.set(true);
                                }
                            } }
                    }
                    super::IssueTickets { issue: id, reference: found.issue.ticket_ref.clone(), url: found.issue.ticket_url.clone(),
                        on_changed: move |()| detail.restart() }
                    if can_triage {
                        if deciding() {
                            TriageForm { key: "{found.issue.triage_status}-{found.decisions.len()}-{suggested().map_or(0, |(n, _)| n)}", lang: l,
                                heading: Text::IssuesTriageHeaderSingle.get(l).to_owned(),
                                draft: suggested().map_or_else(|| TriageDraft::of(&found.issue), |(_, draft)| draft), can_approve, error: error(),
                                on_submit: submit.clone(), on_cancel: move |()| { deciding.set(false); error.set(None); suggested.set(None); } }
                        } else {
                            button { r#type: "button", onclick: move |_| deciding.set(true), {action.get(l)} }
                        }
                    } else {
                        p { class: "muted", {Text::IssuesReadsOnly.get(l)} }
                    }
                })}
        }
    }
}
