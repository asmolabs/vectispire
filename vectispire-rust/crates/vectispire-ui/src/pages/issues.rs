//! The backlog and one issue — what Angular's issues screen let a person do: narrow the backlog, read an
//! issue with where it was seen and what was decided, and decide — on one issue, or the same decision on
//! every issue ticked on the page.
//!
//! **The decision is the server's to judge.** The form prevents what VEX refuses (a dismissal without a
//! justification, an acceptance without a review date) because preventing beats explaining, but the
//! queue, the approval and the visibility are decided by the route, and its refusal is shown as it came.
//! The button says what most likely happens: "Triage" for an account that approves, "Send for approval"
//! for one that does not — the information arriving before the decision rather than after it.

mod detail;
mod evidence;
mod filters;
mod list;

pub use detail::{IssueDetail, IssueSheet};
pub use evidence::{
    IssueRawOutputCard, JsonCopied, JsonCopyBar, RawOutputState, RawPreview, issue_scanner_tool,
    latest_issue_scan,
};
pub use filters::View;
pub(crate) use list::tool_badge;
pub use list::{IssuePreview, IssueTable, Issues, tool_mark};

use super::failure_text;
use super::words::{day, deadline, justification, triage_status};
use crate::api::ApiFailure;
use crate::i18n::approvals::Words as ApprovalWords;
use crate::i18n::issue_filters::FilterWords;
use crate::i18n::{Lang, Text, fill};
use dioxus::prelude::*;
use vectispire_contracts::advisor::Advice;
use vectispire_contracts::exports::disposition::VexJustification;
use vectispire_contracts::issue::TriageStatus;
use vectispire_contracts::issue_view::{BacklogEntry, IssueView};
use vectispire_contracts::sla::SlaState;
use vectispire_contracts::triage::{Approval, MAX_REVIEW_DAYS, TriageRequest};
use vectispire_kernel::lenient::Lenient;

/// A page of the backlog: the server's default, well inside its ceiling.
pub(super) const PAGE: u32 = 50;

/// What a row of the table asks of the page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssueAction {
    Open(i64),
    Toggle(i64),
    TogglePage,
    Triage(i64),
    /// The side preview of one row, from what the page already read — no request of its own.
    Preview(i64),
    /// The order asked of the server, `None` for its own.
    Sort(Option<String>),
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
    #[expect(clippy::cast_precision_loss)]
    let share = (window - left) as f64 / window as f64;
    Some(share.clamp(0.0, 1.0))
}

/// A row's deadline: the server's words, and a bar of the window gone by. The bar repeats the words; it is hidden
/// from a screen reader.
pub(super) fn deadline_cell(l: Lang, entry: &BacklogEntry) -> Element {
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
pub(super) fn acceptance_lines(l: Lang, issue: &IssueView) -> Vec<String> {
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

/// The triage cell's lines as one text — the row's tag carries them as its title, the preview shows them.
pub(super) fn triage_summary(l: Lang, issue: &IssueView) -> String {
    let mut lines = vec![triage_status(l, issue.triage_status.as_str())];
    if let Some(requested) = issue
        .triage_requested_status
        .as_ref()
        .map(Lenient::as_str)
        .filter(|_| issue.triage_status.is(TriageStatus::PendingApproval))
    {
        lines.push(fill(
            Text::IssuesRequestedStatus.get(l),
            &[("status", &triage_status(l, requested))],
        ));
    }
    if let Some(by) = &issue.triaged_by {
        lines.push(fill(Text::IssuesTriagedBy.get(l), &[("name", by)]));
    }
    lines.extend(acceptance_lines(l, issue));
    if let Some(until) = issue.triage_expires_at {
        lines.push(fill(Text::IssuesReviewOn.get(l), &[("date", &day(until))]));
    }
    lines.join("\n")
}

/// The triage cell: the status, what a waiting request asks, who decided, until when, the ticket.
pub(super) fn triage_cell(l: Lang, issue: &IssueView) -> Element {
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
                match super::words::safe_href(issue.ticket_url.as_deref()) {
                    Some(href) => rsx! { a { href: "{href}", target: "_blank", rel: "noopener noreferrer", "{reference}" } },
                    None => rsx! { span { class: "muted", "{reference}" } },
                }
            }
        }
    }
}

/// What the form decides on.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Deciding {
    One(Box<IssueView>),
    Selection,
}

/// A refused decision, in the reader's language — a batch says it was refused whole.
pub(super) fn refused(l: Lang, failure: &ApiFailure, batch: Option<usize>) -> String {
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
