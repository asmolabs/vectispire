//! The compliance matrix and the Statement of Applicability.
//!
//! **The matrix** is every signed-in account's (it is summarised over what each sees): the frameworks'
//! verdicts, one framework's controls with their finding and guidance, the estate's figures, and the
//! per-target table — of the whole estate, or of one target chosen from that table. **The statement**
//! is the governance readers'; a security lead declares or revises a line from it. `NO_DATA` is shown
//! as no data, never as a zero: nothing was observed for it.

use super::failure_text;
use super::signature_check::SignatureCheck;
use super::words::{day, minute};
use super::{Downloads, Offer, reads_documents, takes_bundle};
use super::{Loaded, use_api};
use crate::api::{Api, EstateExport, PUBLIC_KEY};
use crate::app::use_lang;
use crate::i18n::evidence::Words as EvidenceWords;
use crate::i18n::{Lang, Text, compliance_prose, fill};
use crate::session::Bearer;
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_contracts::compliance::soa::{
    Applicability, Declaration, DeclarationRequest, Divergence, EvidenceSource, Implementation,
    SoaLine, SoaStatement,
};
use vectispire_contracts::compliance::{
    ComplianceEvaluation, ComplianceSummary, Framework, Status, TargetCompliance,
};
use vectispire_contracts::role::Role;
use vectispire_contracts::scan::ScanStatus;
use vectispire_kernel::instant::Instant;

pub(crate) fn status_word(lang: Lang, status: Status) -> &'static str {
    match status {
        Status::Compliant => Text::SoaMeasuredCompliant,
        Status::Partial => Text::SoaMeasuredPartial,
        Status::NonCompliant => Text::SoaMeasuredNonCompliant,
        Status::NoData => Text::SoaMeasuredNoData,
    }
    .get(lang)
}

/// A score, or a dash where nothing was measured: a zero would read as a measured failure.
fn score(status: Status, percentage: i32) -> String {
    if status.measured() {
        format!("{percentage} %")
    } else {
        "—".to_owned()
    }
}

fn gate_word(lang: Lang, value: &str) -> String {
    match value {
        "PASSED" => Text::ComplianceGatePassed.get(lang).to_owned(),
        "FAILED" => Text::ComplianceGateFailed.get(lang).to_owned(),
        "SCANNING" => Text::ComplianceGateScanning.get(lang).to_owned(),
        "NEVER_SCANNED" => Text::ComplianceNeverObserved.get(lang).to_owned(),
        other => other.to_owned(),
    }
}

/// What the row is measured on: the last successful scan within the window, and — beside it, never hidden
/// behind it — a later attempt that failed or has not finished. A target measured on nothing says why.
fn observation_word(lang: Lang, row: &TargetCompliance) -> String {
    let Some(success) = row.last_success_at else {
        return Text::ComplianceObservedNothing.get(lang).to_owned();
    };
    let at = minute(success);
    if !row.observed {
        return fill(
            Text::ComplianceObservedOutsideWindow.get(lang),
            &[("at", &at)],
        );
    }
    // The newest scan's status says whether anything followed the success: completed, it is the success.
    match (row.last_scan_status, row.last_scan_at) {
        (Some(ScanStatus::Failed), Some(failed)) => fill(
            Text::ComplianceObservedThenFailed.get(lang),
            &[("at", &at), ("failed", &minute(failed))],
        ),
        (Some(status), Some(started)) if status.is_in_flight() => fill(
            Text::ComplianceObservedThenRunning.get(lang),
            &[("at", &at), ("started", &minute(started))],
        ),
        _ => fill(Text::ComplianceObservedOn.get(lang), &[("at", &at)]),
    }
}

/// A status as a tag: compliant green, partial amber, non-compliant red, no data grey.
pub(crate) fn status_tag(lang: Lang, status: Status) -> Element {
    rsx! { span { class: "tag compliance-{status.wire_name()}", {status_word(lang, status)} } }
}

/// A score as a bar tinted by its status, then its figure — nothing drawn where nothing was measured.
fn score_bar(status: Status, percentage: i32) -> Element {
    let tint = match status {
        Status::Compliant => "grow bar-ok",
        Status::Partial => "grow bar-medium",
        Status::NonCompliant => "grow bar-critical",
        Status::NoData => "grow",
    };
    rsx! {
        span { class: "score-cell",
            svg { class: "bar", view_box: "0 0 100 6", preserve_aspect_ratio: "none", "aria-hidden": "true",
                rect { class: "track", x: "0", y: "0", width: "100", height: "6", rx: "3" }
                if status.measured() && percentage > 0 {
                    rect { class: tint, x: "0", y: "0", width: "{percentage.clamp(0, 100)}", height: "6", rx: "3" }
                }
            }
            span { class: if status.measured() { "num" } else { "num muted" }, {score(status, percentage)} }
        }
    }
}

/// The frameworks as cards to choose one from: its name, its score, its status and a bar — a pure component.
#[component]
pub fn FrameworkPicker(
    lang: Lang,
    evaluations: Vec<ComplianceEvaluation>,
    chosen: Framework,
    on_choose: EventHandler<Framework>,
) -> Element {
    let l = lang;
    rsx! {
        div { class: "frameworks", role: "group", aria_label: Text::ComplianceControlsBreakdown.get(l),
            for evaluation in evaluations.iter() {
                {
                    let width = if evaluation.overall_status.measured() { evaluation.score_percentage.clamp(0, 100) } else { 0 };
                    let bar_class = match evaluation.overall_status {
                        Status::Compliant => "grow bar-ok",
                        Status::Partial => "grow bar-medium",
                        Status::NonCompliant => "grow bar-critical",
                        Status::NoData => "grow",
                    };
                    let framework = evaluation.framework;
                    rsx! {
                        button {
                            key: "{framework.wire_name()}",
                            r#type: "button",
                            class: if framework == chosen { "framework selected" } else { "framework" },
                            aria_pressed: if framework == chosen { "true" } else { "false" },
                            onclick: move |_| on_choose.call(framework),
                            span { class: "framework-head",
                                strong { "{framework.title()}" }
                                span { class: "framework-score", {score(evaluation.overall_status, evaluation.score_percentage)} }
                            }
                            span { class: "framework-status status-{evaluation.overall_status.wire_name()}",
                                {status_word(l, evaluation.overall_status)}
                            }
                            svg { class: "bar", view_box: "0 0 100 6", preserve_aspect_ratio: "none", "aria-hidden": "true",
                                rect { class: "track", x: "0", y: "0", width: "100", height: "6", rx: "3" }
                                if width > 0 {
                                    rect { class: bar_class, x: "0", y: "0", width: "{width}", height: "6", rx: "3" }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// The matrix cell: the measured scan's day, then one short line — what followed it, or why nothing is measured.
/// The whole sentence is the cell's title; a column of sentences ran every row of the table ten lines deep.
fn observation_cell(lang: Lang, row: &TargetCompliance) -> Element {
    let Some(success) = row.last_success_at else {
        return rsx! { span { class: "muted", "—" } small { class: "muted", {Text::ComplianceMeasuredNever.get(lang)} } };
    };
    if !row.observed {
        return rsx! {
            span { class: "muted", "—" }
            small { class: "muted", {fill(Text::ComplianceMeasuredOutsideWindow.get(lang), &[("day", &day(success))])} }
        };
    }
    let after = match (row.last_scan_status, row.last_scan_at) {
        (Some(ScanStatus::Failed), Some(failed)) => Some((
            "danger-ink",
            fill(
                Text::ComplianceMeasuredThenFailed.get(lang),
                &[("day", &day(failed))],
            ),
        )),
        (Some(status), Some(_)) if status.is_in_flight() => Some((
            "muted",
            Text::ComplianceMeasuredThenRunning.get(lang).to_owned(),
        )),
        _ => None,
    };
    rsx! {
        span { "{day(success)}" }
        if let Some((class, words)) = after { small { class: class, "{words}" } }
    }
}

/// One framework's controls — a pure component, rendered in the tests without a server. Its status as a tag
/// and its score as a bar; what every control says alike — before anything was scanned, the same sentence on
/// each line — is said once above the table, never repeated down it; the guidance only where a control falls
/// short, a compliant one needing none.
#[component]
pub fn FrameworkControls(lang: Lang, evaluation: ComplianceEvaluation) -> Element {
    let l = lang;
    let controls = &evaluation.controls;
    let alike = |read: fn(&vectispire_contracts::compliance::engine::ControlAssessment) -> &str| {
        controls.len() > 1 && controls.iter().all(|c| read(c) == read(&controls[0]))
    };
    let same_details = alike(|c| c.details.as_str());
    let same_guidance = alike(|c| c.remediation_guidance.as_str());
    rsx! {
        section { class: "card framework-controls", aria_label: evaluation.framework.title(),
            div { class: "card-head",
                h2 { "{evaluation.framework.title()}" }
                span { class: "head-status",
                    {status_tag(l, evaluation.overall_status)}
                    {score_bar(evaluation.overall_status, evaluation.score_percentage)} }
            }
            if same_details {
                p { class: "notice", {compliance_prose::prose(l, &controls[0].details)} }
            }
            if same_guidance && controls[0].status != Status::Compliant {
                p { class: "guidance", strong { {Text::ComplianceControlGuidance.get(l)} " " } {compliance_prose::prose(l, &controls[0].remediation_guidance)} }
            }
            div { class: "table-scroll", tabindex: "0", role: "region", aria_label: evaluation.framework.title(),
            table { class: "controls",
                thead { tr {
                    th { {Text::SoaColumnControl.get(l)} }
                    th { class: "measured", {Text::SoaColumnMeasured.get(l)} }
                    th { class: "score", {Text::ComplianceColScore.get(l)} }
                    if !same_guidance { th { {Text::ComplianceControlGuidance.get(l)} } }
                } }
                tbody {
                    for assessment in controls.iter() {
                        tr { key: "{assessment.control.id}",
                            td { class: "what",
                                code { "{assessment.control.id}" } " " strong { {compliance_prose::control_name(l, &assessment.control.id, &assessment.control.name)} }
                                if !same_details { small { class: "muted", {compliance_prose::prose(l, &assessment.details)} } } }
                            td { class: "measured", {status_tag(l, assessment.status)} }
                            td { class: "score", {score_bar(assessment.status, assessment.score_percentage)} }
                            if !same_guidance {
                                td { class: "guidance",
                                    if assessment.status == Status::Compliant { span { class: "muted", "\u{2014}" } }
                                    else { small { {compliance_prose::prose(l, &assessment.remediation_guidance)} } } }
                            }
                        }
                    }
                }
            }
            }
        }
    }
}

/// The per-target table — a pure component. A framework a target was not measured on shows a dash. The gate
/// and the overall status as tags; `on_inspect`, when given, offers each target's own view.
#[component]
pub fn ComplianceMatrix(
    lang: Lang,
    rows: Vec<TargetCompliance>,
    #[props(default)] on_inspect: Option<EventHandler<String>>,
) -> Element {
    let l = lang;
    rsx! {
        div { class: "table-scroll", tabindex: "0", role: "region", aria_label: Text::ComplianceMatrixByTarget.get(l),
        table { class: "compliance-matrix",
            thead { tr {
                th { {Text::ComplianceTarget.get(l)} }
                th { {Text::ComplianceGate.get(l)} }
                th { {Text::ComplianceObservation.get(l)} }
                th { class: "num", {Text::ComplianceOpenIssues.get(l)} }
                th { class: "num", {Text::ComplianceOverdueFindings.get(l)} }
                for framework in Framework::ALL.iter() {
                    th { key: "{framework.wire_name()}", class: "num", "{framework.title()}" }
                }
                th { {Text::ComplianceGlobalScore.get(l)} }
                if on_inspect.is_some() { th { class: "actions", span { class: "visually-hidden", {Text::SoaColumnAction.get(l)} } } }
            } }
            tbody {
                for row in rows.iter() {
                    tr { key: "{row.target_id}",
                        td { class: "what", title: "{row.name}", strong { {super::targets::short_image(&row.name)} } small { class: "muted", {kind_word(l, &row.kind)} } }
                        td { span { class: "tag {gate_tag(&row.gate_status)}", {gate_word(l, &row.gate_status)} } }
                        td { class: "observed", title: "{observation_word(l, row)}", {observation_cell(l, row)} }
                        td { class: "num", "{row.open_issues_count}" }
                        td { class: if row.overdue_count > 0 { "num danger-ink" } else { "num" }, "{row.overdue_count}" }
                        for framework in Framework::ALL.iter() {
                            td { key: "{framework.wire_name()}", class: "num",
                                {row.framework_scores.get(framework).map_or_else(|| "\u{2014}".to_owned(), |s| format!("{s} %"))}
                            }
                        }
                        td { class: "overall",
                            {status_tag(l, row.overall_status)}
                            if row.overall_status != Status::NoData { " " span { class: "num", "{row.overall_score} %" } }
                        }
                        if let Some(inspect) = on_inspect {
                            td { class: "actions",
                                button { r#type: "button", onclick: {
                                    let id = row.target_id.clone();
                                    move |_| inspect.call(id.clone())
                                }, {Text::ComplianceInspect.get(l)} }
                            }
                        }
                    }
                }
            }
        }
        }
    }
}

/// The gate's tag: passing green, failing red, scanning amber, never observed grey.
fn gate_tag(value: &str) -> &'static str {
    match value {
        "PASSED" => "verdict-passing",
        "FAILED" => "verdict-failing",
        "SCANNING" => "scan-pending",
        _ => "compliance-NO_DATA",
    }
}

/// A target's kind as the matrix sends it, in words.
fn kind_word(lang: Lang, kind: &str) -> &'static str {
    match kind.to_ascii_uppercase().as_str() {
        "CONTAINER" | "IMAGE" => Text::ComplianceKindImage.get(lang),
        _ => Text::ComplianceKindRepository.get(lang),
    }
}

/// The figures above the frameworks.
#[component]
fn Figures(lang: Lang, summary: ComplianceSummary) -> Element {
    let l = lang;
    let mttr = summary.mttr.overall_mttr_days.map_or_else(
        || Text::ComplianceNotAvailable.get(l).to_owned(),
        |days| {
            fill(
                Text::ComplianceMttrDays.get(l),
                &[("days", &days.to_string())],
            )
        },
    );
    let gate_tint = if summary.total_monitored_targets == 0 {
        ""
    } else if summary.passing_gate_targets == summary.total_monitored_targets {
        "ok-ink"
    } else {
        "warning-ink"
    };
    rsx! {
        div { class: "kpis compliance-kpis",
            div { class: "card kpi",
                span { class: "kpi-label", {Text::ComplianceMttrOverall.get(l)} }
                span { class: "kpi-value", "{mttr}" }
                span { class: "kpi-note", {fill(Text::ComplianceMttrResolved.get(l), &[("count", &summary.mttr.resolved_count.to_string())])} }
            }
            div { class: "card kpi",
                span { class: "kpi-label", {Text::ComplianceOverdueFindings.get(l)} }
                span { class: if summary.overdue_count > 0 { "kpi-value danger-ink" } else { "kpi-value" }, "{summary.overdue_count}" }
            }
            div { class: "card kpi",
                span { class: "kpi-label", {Text::ComplianceGatePassRate.get(l)} }
                span { class: "kpi-value {gate_tint}", {fill(Text::ComplianceGatePassTargets.get(l), &[("passing", &summary.passing_gate_targets.to_string()), ("total", &summary.total_monitored_targets.to_string())])} }
            }
            div { class: "card kpi",
                span { class: "kpi-label", {Text::ComplianceCoverageFreshness.get(l)} }
                span { class: "kpi-value", "{summary.fresh_targets}/{summary.total_monitored_targets}" }
                span { class: "kpi-note", {Text::ComplianceCoverageFreshnessHelp.get(l)} }
            }
        }
    }
}

/// The estate's documents and the signature check (Angular's header buttons): the report of the scope shown, the
/// three advisories, the evidence bundle for a governance reader, the platform's public key and the check.
/// Keyed by the scope by its caller, so a report prepared for one target is never offered under another.
#[component]
pub fn ComplianceExports(lang: Lang, target: Option<String>) -> Element {
    let l = lang;
    let role = use_session()().map(|s| s.role());
    let mut verifying = use_signal(|| false);
    let mut offers: Vec<Offer> = EstateExport::READ
        .into_iter()
        .map(|export| {
            let label = match export {
                EstateExport::CompliancePdf | EstateExport::EvidenceBundle => {
                    EvidenceWords::CompliancePdf
                }
                EstateExport::OpenVex => EvidenceWords::AggregateOpenVex,
                EstateExport::Csaf => EvidenceWords::AggregateCsaf,
                EstateExport::CycloneDx => EvidenceWords::AggregateCycloneDx,
            };
            Offer::new(label.get(l), export.document(target.as_deref()))
        })
        .collect();
    let bundle = takes_bundle(role);
    if bundle {
        offers.push(Offer::new(
            EvidenceWords::Bundle.get(l),
            EstateExport::EvidenceBundle.document(None),
        ));
    }
    rsx! {
        // A menu in the page's head: the documents are a gesture now and then, not the page's first content.
        details { class: "row-menu head-menu exports-menu",
            summary { {EvidenceWords::ExportsTitle.get(l)} " \u{25be}" }
            div { class: "menu-list", role: "region", aria_label: EvidenceWords::ExportsTitle.get(l),
                p { class: "menu-hint", {EvidenceWords::ExportsHint.get(l)} }
                if bundle { p { class: "menu-hint", {EvidenceWords::BundleHint.get(l)} } }
                Downloads { lang: l, offers, class: "menu-downloads" }
                hr {}
                // Served to anybody, signed in or not: a plain link carries no session because it needs none.
                a { class: "menu-item", href: PUBLIC_KEY, download: "vectispire-signing-key.pub",
                    {EvidenceWords::PublicKey.get(l)} }
                button { r#type: "button", class: "menu-item", onclick: move |_| verifying.set(true), {EvidenceWords::VerifyOpen.get(l)} }
            }
        }
        // Beside the menu, never inside it: closed, the menu would hide the dialog; and a card's hover lift is a
        // `transform`, which makes it the containing block of the dialog's fixed backdrop.
        if verifying() {
            SignatureCheck { lang: l, on_close: move |()| verifying.set(false) }
        }
    }
}

#[component]
pub fn Compliance() -> Element {
    let l = use_lang()();
    let mut target = use_signal(|| None::<String>);
    let documents = reads_documents(use_session()().map(|s| s.role()));
    let mut chosen = use_signal(|| Framework::Nis2);
    let summary = use_api(move |api, token| {
        let target = target();
        async move { api.compliance_summary(&token, target.as_deref()).await }
    });

    rsx! {
        section { class: "compliance",
            div { class: "page-head with-action",
                div {
                    h1 { {Text::ComplianceTitle.get(l)} }
                    p { class: "subtitle", {Text::ComplianceSubtitle.get(l)} }
                }
                if documents {
                    div { class: "head-actions",
                        ComplianceExports { key: "{target().unwrap_or_default()}", lang: l, target: target() }
                    }
                }
            }
            {Loaded::of(l, summary).lead(Text::ComplianceErrorLoad.get(l)).show(|summary| {
                    let selected = summary.evaluations.iter().find(|e| e.framework == chosen()).cloned();
                    rsx! {
                        label { class: "compliance-scope", {Text::ComplianceScope.get(l)} " "
                            select {
                                value: target().unwrap_or_default(),
                                onchange: move |event| {
                                    let value = event.value();
                                    target.set((!value.is_empty()).then_some(value));
                                },
                                option { value: "", {Text::ComplianceGlobalView.get(l)} }
                                for row in summary.targets.iter() {
                                    option { key: "{row.target_id}", value: "{row.target_id}", {super::targets::short_image(&row.name)} }
                                }
                            }
                        }
                        Figures { lang: l, summary: summary.clone() }
                        FrameworkPicker { lang: l, evaluations: summary.evaluations.clone(), chosen: chosen(),
                            on_choose: move |framework| chosen.set(framework) }
                        h2 { {Text::ComplianceControlsBreakdown.get(l)} }
                        if let Some(evaluation) = selected {
                            FrameworkControls { lang: l, evaluation }
                        }
                        h2 { {Text::ComplianceMatrixByTarget.get(l)} }
                        p { {Text::ComplianceMatrixByTargetHelp.get(l)} }
                        ComplianceMatrix { lang: l, rows: summary.targets.clone(), on_inspect: move |id: String| target.set(Some(id)) }
                    }
                })}
        }
    }
}

// ------------------------------------------------------------------- the Statement of Applicability

pub(crate) fn divergence_word(lang: Lang, divergence: Divergence) -> &'static str {
    match divergence {
        Divergence::Contradicted => Text::SoaDivergenceContradicted,
        Divergence::ExcludedWithoutJustification => Text::SoaDivergenceExcludedWithoutJustification,
        Divergence::Undeclared => Text::SoaDivergenceUndeclared,
        Divergence::Overstated => Text::SoaDivergenceOverstated,
        Divergence::Unevidenced => Text::SoaDivergenceUnevidenced,
        Divergence::Understated => Text::SoaDivergenceUnderstated,
        Divergence::NotMeasuredHere => Text::SoaDivergenceNotMeasuredHere,
        Divergence::NotApplicable => Text::SoaDivergenceNotApplicable,
        Divergence::Consistent => Text::SoaDivergenceConsistent,
    }
    .get(lang)
}

/// How loud a divergence is drawn: what an assessment would raise, what is not yet shown, what agrees.
const fn divergence_tint(divergence: Divergence) -> &'static str {
    match divergence {
        Divergence::Contradicted | Divergence::ExcludedWithoutJustification => "severity-critical",
        Divergence::Undeclared
        | Divergence::Unevidenced
        | Divergence::Overstated
        | Divergence::Understated => "severity-medium",
        Divergence::Consistent => "verdict-passing",
        Divergence::NotMeasuredHere | Divergence::NotApplicable => "",
    }
}

fn applicability_word(lang: Lang, value: Applicability) -> &'static str {
    match value {
        Applicability::Applicable => Text::SoaApplicabilityApplicable,
        Applicability::Excluded => Text::SoaApplicabilityExcluded,
    }
    .get(lang)
}

fn implementation_word(lang: Lang, value: Implementation) -> &'static str {
    match value {
        Implementation::Implemented => Text::SoaImplementationImplemented,
        Implementation::PartiallyImplemented => Text::SoaImplementationPartiallyImplemented,
        Implementation::Planned => Text::SoaImplementationPlanned,
        Implementation::NotImplemented => Text::SoaImplementationNotImplemented,
    }
    .get(lang)
}

fn evidence_word(lang: Lang, value: EvidenceSource) -> &'static str {
    match value {
        EvidenceSource::Vectispire => Text::SoaEvidenceVectispire,
        EvidenceSource::External => Text::SoaEvidenceExternal,
        EvidenceSource::Both => Text::SoaEvidenceBoth,
    }
    .get(lang)
}

fn declared_words(lang: Lang, declaration: &Declaration) -> String {
    let mut words = vec![applicability_word(lang, declaration.applicability).to_owned()];
    if let Some(implementation) = declaration.implementation {
        words.push(implementation_word(lang, implementation).to_owned());
    }
    words.push(evidence_word(lang, declaration.evidence_source).to_owned());
    words.join(" · ")
}

/// One framework's statement — a pure component. `on_declare` is offered to a security lead only.
#[component]
pub fn StatementTable(
    lang: Lang,
    statement: SoaStatement,
    on_declare: Option<EventHandler<SoaLine>>,
) -> Element {
    let l = lang;
    let all_declared = statement.declared == statement.total;
    rsx! {
        div { class: "kpis soa-kpis",
            div { class: "card kpi",
                span { class: "kpi-label", {Text::SoaDeclared.get(l)} }
                span { class: if all_declared { "kpi-value ok-ink" } else { "kpi-value warning-ink" }, "{statement.declared}/{statement.total}" }
            }
            div { class: "card kpi",
                span { class: "kpi-label", {Text::SoaFindings.get(l)} }
                span { class: if statement.findings > 0 { "kpi-value danger-ink" } else { "kpi-value" }, "{statement.findings}" }
            }
            div { class: "card kpi",
                span { class: "kpi-label", {Text::SoaReviewsOverdue.get(l)} }
                span { class: if statement.reviews_overdue > 0 { "kpi-value danger-ink" } else { "kpi-value" }, "{statement.reviews_overdue}" }
            }
            div { class: "card kpi",
                span { class: "kpi-label", {Text::SoaComplete.get(l)} }
                span { class: if statement.complete { "kpi-value ok-ink" } else { "kpi-value warning-ink" },
                    {if statement.complete { Text::SoaCompleteYes.get(l) } else { Text::SoaCompleteNo.get(l) }} }
            }
        }
        if !statement.complete { p { class: "notice", {Text::SoaIncompleteNotice.get(l)} } }
        div { class: "table-scroll card flush", tabindex: "0", role: "region", aria_label: statement.framework.title(),
        table { class: "soa",
            thead { tr {
                th { {Text::SoaColumnControl.get(l)} }
                th { {Text::SoaColumnDeclared.get(l)} }
                th { {Text::SoaColumnMeasured.get(l)} }
                th { {Text::SoaColumnDivergence.get(l)} }
                th { {Text::SoaColumnOwner.get(l)} }
                if on_declare.is_some() { th { {Text::SoaColumnAction.get(l)} } }
            } }
            tbody {
                for line in statement.lines.iter() {
                    tr { key: "{line.control.id}",
                        class: if line.divergence.is_finding() { "finding" } else { "" },
                        td { strong { "{line.control.id}" } " " {compliance_prose::control_name(l, &line.control.id, &line.control.name)} }
                        td {
                            match line.declaration.as_ref() {
                                Some(d) => rsx! { span { class: if d.applicability == Applicability::Excluded { "tag" } else { "tag verdict-passing" }, {declared_words(l, d)} } },
                                None => rsx! { span { class: "tag", {Text::SoaNotDeclared.get(l)} } },
                            }
                            if line.review_overdue { " " span { class: "tag severity-critical", {Text::SoaReviewLapsed.get(l)} } }
                        }
                        td { match line.measured { Some(status) => status_tag(l, status), None => rsx! { span { class: "muted", "—" } } } }
                        td { span { class: "tag {divergence_tint(line.divergence)}", {divergence_word(l, line.divergence)} } }
                        td { {line.declaration.as_ref().and_then(|d| d.owner.clone()).unwrap_or_default()} }
                        if let Some(handler) = on_declare {
                            td {
                                button { r#type: "button", onclick: {
                                    let line = line.clone();
                                    move |_| handler.call(line.clone())
                                },
                                    {if line.declaration.is_some() { Text::SoaRevise.get(l) } else { Text::SoaDeclare.get(l) }}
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

/// What the form holds while it is edited: the request the server reads, the date as the input writes it.
#[derive(Debug, Clone, PartialEq)]
struct Draft {
    framework: Framework,
    control: String,
    request: DeclarationRequest,
    review_due: String,
}

impl Draft {
    fn of(framework: Framework, line: &SoaLine) -> Self {
        let declared = line.declaration.as_ref();
        Self {
            framework,
            control: line.control.id.to_string(),
            request: DeclarationRequest {
                applicability: Some(
                    declared.map_or(Applicability::Applicable, |d| d.applicability),
                ),
                justification: declared.and_then(|d| d.justification.clone()),
                implementation: declared.and_then(|d| d.implementation),
                evidence_source: Some(
                    declared.map_or(EvidenceSource::Vectispire, |d| d.evidence_source),
                ),
                external_evidence: declared.and_then(|d| d.external_evidence.clone()),
                owner: declared.and_then(|d| d.owner.clone()),
                review_due_at: None,
            },
            review_due: declared
                .and_then(|d| d.review_due_at)
                .map(|at| at.java_string().chars().take(10).collect())
                .unwrap_or_default(),
        }
    }

    /// The request, its review date read as midnight UTC; a date the input cannot hold is sent as none
    /// and the server's sentence is the one shown for anything else.
    fn request(&self) -> DeclarationRequest {
        let review_due_at = (!self.review_due.is_empty())
            .then(|| Instant::parse(&format!("{}T00:00:00Z", self.review_due)).ok())
            .flatten();
        let text = |value: &Option<String>| value.clone().filter(|v| !v.trim().is_empty());
        DeclarationRequest {
            justification: text(&self.request.justification),
            external_evidence: text(&self.request.external_evidence),
            owner: text(&self.request.owner),
            review_due_at,
            ..self.request.clone()
        }
    }
}

#[component]
pub fn StatementOfApplicability() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    // A security lead declares; the server refuses anyone else anyway.
    let may_declare = session().is_some_and(|s| Role::can_write_governance(s.role()));
    let mut chosen = use_signal(|| Framework::Iso27001);
    let mut draft = use_signal(|| None::<Draft>);
    let mut refusal = use_signal(|| None::<String>);
    let statements = {
        use_api(move |api, token| async move {
            let statements = api.soa_statements(&token).await?;
            let overdue = api.soa_reviews_overdue(&token).await?;
            Ok::<_, crate::api::ApiFailure>((statements, overdue))
        })
    };
    let mut reload = statements;
    let record = move |_| {
        let Some(current) = draft() else { return };
        let api = api.clone();
        let token = Bearer::of(&session());
        spawn(async move {
            match api
                .declare_control(
                    &token,
                    current.framework.wire_name(),
                    &current.control,
                    &current.request(),
                )
                .await
            {
                Ok(_) => {
                    draft.set(None);
                    refusal.set(None);
                    reload.restart();
                }
                Err(failure) => refusal.set(Some(failure_text(l, &failure))),
            }
        });
    };

    rsx! {
        section { class: "soa-page",
            h1 { {Text::SoaTitle.get(l)} }
            p { class: "subtitle", {Text::SoaSubtitle.get(l)} }
            {Loaded::of(l, statements).lead(Text::SoaLoadFailed.get(l)).show(|(all, overdue)| {
                    let statement = all.iter().find(|s| s.framework == chosen()).cloned();
                    rsx! {
                        if !overdue.is_empty() {
                            div { class: "notice soa-overdue", role: "status",
                                strong { {Text::SoaOverdueTitle.get(l)} }
                                ul {
                                    for line in overdue.iter() {
                                        li { key: "{line.framework}-{line.control_id}",
                                            // The framework by the name its card carries, not the server's token (ISO_27001).
                                            span { class: "tag", {all.iter().find(|s| s.framework.wire_name() == line.framework).map_or_else(|| line.framework.clone(), |s| s.title.clone())} }
                                            " " strong { "{line.control_id}" } " — " {Text::SoaOverdueSince.get(l)} " "
                                            if let Some(at) = line.review_due_at {
                                                span { title: "{at.display_seconds()}", {super::words::day(at)} }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        div { class: "frameworks",
                            for each in all.iter() {
                                button { key: "{each.framework.wire_name()}", r#type: "button",
                                    class: if each.framework == chosen() { "framework selected" } else { "framework" },
                                    onclick: {
                                        let framework = each.framework;
                                        move |_| chosen.set(framework)
                                    },
                                    "{each.title}"
                                }
                            }
                        }
                        if let Some(statement) = statement {
                            h2 { "{statement.title}" }
                            StatementTable {
                                lang: l,
                                statement: statement.clone(),
                                on_declare: may_declare.then(|| EventHandler::new(move |line: SoaLine| {
                                    refusal.set(None);
                                    draft.set(Some(Draft::of(statement.framework, &line)));
                                })),
                            }
                        }
                    }
                })}
            if let Some(current) = draft() {
                DeclarationForm { lang: l, draft: current, on_change: move |next| draft.set(Some(next)), on_cancel: move |()| draft.set(None), on_record: record.clone(), refusal: refusal() }
            }
        }
    }
}

#[component]
fn DeclarationForm(
    lang: Lang,
    draft: Draft,
    on_change: EventHandler<Draft>,
    on_cancel: EventHandler<()>,
    on_record: EventHandler<()>,
    refusal: Option<String>,
) -> Element {
    let l = lang;
    let excluded = draft.request.applicability == Some(Applicability::Excluded);
    let external = draft.request.evidence_source != Some(EvidenceSource::Vectispire);
    let held = draft.clone();
    let edit = move |change: &dyn Fn(&mut Draft)| {
        let mut next = held.clone();
        change(&mut next);
        on_change.call(next);
    };
    rsx! {
        form { class: "dialog", onsubmit: move |event| { event.prevent_default(); on_record.call(()); },
            h2 { {Text::SoaDialogTitle.get(l)} " — {draft.control}" }
            label { {Text::SoaDialogApplicability.get(l)}
                select { onchange: {
                        let edit = edit.clone();
                        move |event: FormEvent| { let v = Applicability::from_wire(&event.value()); edit(&|d: &mut Draft| d.request.applicability = v); }
                    },
                    for value in Applicability::ALL.iter() {
                        option { key: "{value.wire_name()}", value: value.wire_name(), selected: draft.request.applicability == Some(*value), {applicability_word(l, *value)} }
                    }
                }
            }
            if !excluded {
                label { {Text::SoaDialogImplementation.get(l)}
                    select { onchange: {
                            let edit = edit.clone();
                            move |event: FormEvent| { let v = Implementation::from_wire(&event.value()); edit(&|d: &mut Draft| d.request.implementation = v); }
                        },
                        option { value: "", selected: draft.request.implementation.is_none(), "—" }
                        for value in Implementation::ALL.iter() {
                            option { key: "{value.wire_name()}", value: value.wire_name(), selected: draft.request.implementation == Some(*value), {implementation_word(l, *value)} }
                        }
                    }
                }
            }
            label { {Text::SoaDialogJustification.get(l)}
                textarea { value: draft.request.justification.clone().unwrap_or_default(), oninput: {
                    let edit = edit.clone();
                    move |event: FormEvent| { let v = Some(event.value()); edit(&|d: &mut Draft| d.request.justification = v.clone()); }
                } }
                if excluded { small { {Text::SoaDialogJustificationRequired.get(l)} } }
            }
            label { {Text::SoaDialogEvidenceSource.get(l)}
                select { onchange: {
                        let edit = edit.clone();
                        move |event: FormEvent| { let v = EvidenceSource::from_wire(&event.value()); edit(&|d: &mut Draft| d.request.evidence_source = v); }
                    },
                    for value in EvidenceSource::ALL.iter() {
                        option { key: "{value.wire_name()}", value: value.wire_name(), selected: draft.request.evidence_source == Some(*value), {evidence_word(l, *value)} }
                    }
                }
                small { {Text::SoaDialogEvidenceHelp.get(l)} }
            }
            if external {
                label { {Text::SoaDialogExternalEvidence.get(l)}
                    input { value: draft.request.external_evidence.clone().unwrap_or_default(), oninput: {
                        let edit = edit.clone();
                        move |event: FormEvent| { let v = Some(event.value()); edit(&|d: &mut Draft| d.request.external_evidence = v.clone()); }
                    } }
                }
            }
            label { {Text::SoaDialogOwner.get(l)}
                input { maxlength: "255", value: draft.request.owner.clone().unwrap_or_default(), oninput: {
                    let edit = edit.clone();
                    move |event: FormEvent| { let v = Some(event.value()); edit(&|d: &mut Draft| d.request.owner = v.clone()); }
                } }
            }
            label { {Text::SoaDialogReviewDue.get(l)}
                input { r#type: "date", value: draft.review_due.clone(), oninput: {
                    let edit = edit.clone();
                    move |event: FormEvent| { let v = event.value(); edit(&|d: &mut Draft| d.review_due = v.clone()); }
                } }
            }
            if let Some(refusal) = refusal {
                p { class: "error", role: "alert", {Text::SoaDeclareFailed.get(l)} " " "{refusal}" }
            }
            button { r#type: "submit", {Text::SoaDialogRecord.get(l)} }
            button { r#type: "button", onclick: move |_| on_cancel.call(()), {Text::CommonCancel.get(l)} }
        }
    }
}
