//! The threat screens: the two feeds and their synchronisation, a CVE looked up and explained, the fleet
//! ranked by exploitation, the VEX import; the exceptions register and its review; the notification channels
//! and their test; the scan queue and why a scan waits.
//!
//! **What a role may do is `Role`'s to say**: the synchronisation, the import, the review, the purge and the
//! test are offered to whom the server admits — and the server refuses the rest anyway.

use super::failure_text;
use super::table::{SortHeader, SortKey, TablePager, use_table};
use super::{Loaded, answered, use_api, use_api_when};
use crate::api::Api;
use crate::app::{Route, use_lang};
use crate::i18n::exploration::{self as words, Words};
use crate::i18n::triage_rules::Words as RuleWords;
use crate::i18n::{Lang, fill};
use crate::session::Bearer;
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_contracts::advisor::{Advice, percent};
use vectispire_contracts::agent_activity::{Activity, UnroutableLabel, UnservedCredentialedScans};
use vectispire_contracts::exceptions::{ExceptionEntry, Register, ReviewRequest};
use vectispire_contracts::notification_center::{ChannelStatus, NOT_DELIVERED};
use vectispire_contracts::role::Role;
use vectispire_contracts::threat_intel::{
    FeedState, FleetSummary, PrioritizedIssue, PriorityTier, ThreatIntelRecord, ThreatIntelStatus,
};
use vectispire_kernel::instant::Instant;

fn when(at: Option<Instant>) -> String {
    at.map_or_else(|| "—".to_owned(), Instant::display_seconds)
}

/// The day alone in a register's column, the second on hover: an expiry is a date, and a column of
/// `10:19:47` read as noise beside the decisions.
fn on_day(at: Option<Instant>) -> String {
    at.map_or_else(|| "—".to_owned(), super::words::day)
}

// -------------------------------------------------------------------------------------- threat feeds

/// A feed's state as a tag, tinted as a scan's would be.
fn feed_tag(l: Lang, state: FeedState) -> Element {
    let class = match state {
        FeedState::Synced => "completed",
        FeedState::Failed => "failed",
        FeedState::NeverSynced => "pending",
    };
    rsx! { span { class: "tag scan-{class}", {words::feed_state(state).get(l)} } }
}

/// When a feed was last read, as how long ago.
fn read_line(l: Lang, at: Option<Instant>, now: Option<Instant>) -> String {
    match at {
        Some(_) => fill(
            Words::FeedRead.get(l),
            &[("ago", &super::approvals::ago(l, at, now))],
        ),
        None => Words::FeedNeverRead.get(l).to_owned(),
    }
}

/// Both feeds' state, a card each — a pure component.
#[component]
pub fn FeedStatusPanel(
    lang: Lang,
    status: ThreatIntelStatus,
    /// Now, for "3 h ago"; the tests give a fixed one.
    #[props(default)]
    now: Option<Instant>,
) -> Element {
    let l = lang;
    let now = now.or_else(crate::page::now);
    let epss = status.epss.clone();
    rsx! {
        article { class: "card feed",
            h2 { {Words::KevTitle.get(l)} " " {feed_tag(l, status.status)} }
            p { {fill(Words::FeedKevLine.get(l), &[
                ("version", status.kev_catalog_version.as_deref().unwrap_or("—")),
                ("kev", &status.total_kev.to_string()),
                ("total", &status.total_cves.to_string()),
            ])} }
            p { class: "muted", title: "{when(status.last_synced_at)}", {read_line(l, status.last_synced_at, now)} }
            if let Some(error) = &status.last_error {
                p { class: "error", title: "{error}", {fill(Words::FeedError.get(l), &[("at", &when(status.last_attempt_at)), ("error", error)])} }
            }
            if status.backlog_updated_count > 0 {
                p { class: "muted", {fill(Words::FeedUpdated.get(l), &[("count", &status.backlog_updated_count.to_string())])} }
            }
        }
        article { class: "card feed",
            h2 { {Words::EpssTitle.get(l)} " " {feed_tag(l, epss.status)} }
            p { {fill(Words::FeedEpssLine.get(l), &[
                ("model", epss.model_version.as_deref().unwrap_or("—")),
                ("date", &epss.score_date.map_or_else(|| "—".to_owned(), super::words::day)),
                ("count", &epss.total_scored.to_string()),
            ])} }
            p { class: "muted", title: "{when(epss.last_synced_at)}", {read_line(l, epss.last_synced_at, now)} }
            if epss.in_progress { p { role: "status", {Words::FeedInProgress.get(l)} } }
            if let Some(error) = &epss.last_error {
                p { class: "error", title: "{error}", {fill(Words::FeedError.get(l), &[("at", &when(epss.last_attempt_at)), ("error", error)])} }
            }
            if epss.backlog_updated_count > 0 {
                p { class: "muted", {fill(Words::FeedUpdated.get(l), &[("count", &epss.backlog_updated_count.to_string())])} }
            }
        }
    }
}

/// A value nobody measured: a dash to the eye, "unknown" to a screen reader — never a zero.
fn unmeasured(l: Lang) -> Element {
    rsx! {
        span { class: "muted", title: Words::Unknown.get(l), "aria-hidden": "true", "\u{2014}" }
        span { class: "visually-hidden", {Words::Unknown.get(l)} }
    }
}

/// The ranking's narrowing: every issue, those the catalogue lists, or one tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Narrow {
    All,
    Kev,
    Tier(PriorityTier),
}

impl Narrow {
    fn holds(self, issue: &PrioritizedIssue) -> bool {
        match self {
            Self::All => true,
            Self::Kev => issue.kev,
            Self::Tier(tier) => issue.priority_tier == tier,
        }
    }
}

/// The exploitation ranking — a pure component: the fleet's four figures, then the issues narrowed by tier, one
/// line each.
#[component]
pub fn PrioritiesTable(lang: Lang, summary: FleetSummary) -> Element {
    let l = lang;
    let mut narrow = use_signal(|| Narrow::All);
    let table = use_table();
    let shown: Vec<PrioritizedIssue> = summary
        .top_priorities
        .iter()
        .filter(|issue| narrow().holds(issue))
        .cloned()
        .collect();
    let total = shown.len();
    let priorities = table.arrange(&shown, |issue, column| match column {
        "target" => SortKey::text(&issue.target_name),
        "cvss" => SortKey::decimal(issue.cvss_score),
        "epss" => SortKey::decimal(issue.epss_score),
        // Known exploited first when ascending, as the most urgent comes first in every other column.
        "kev" => SortKey::number(Some(i64::from(!issue.kev))),
        "priority" => SortKey::number(Some(-i64::from(issue.priority_score))),
        "identifier" => SortKey::text(&issue.identifier),
        // Declared most urgent first: the tier's order, not its name's.
        _ => SortKey::number(Some(issue.priority_tier as i64)),
    });
    let mut narrowings = vec![
        (Narrow::All, Words::NarrowAll.get(l).to_owned()),
        (Narrow::Kev, "KEV".to_owned()),
    ];
    for tier in [
        PriorityTier::CriticalArmed,
        PriorityTier::HighProbable,
        PriorityTier::MediumTheoretical,
        PriorityTier::LowProbability,
    ] {
        narrowings.push((Narrow::Tier(tier), words::tier(tier).get(l).to_owned()));
    }
    let mean = format!("{} %", percent(summary.average_fleet_epss));
    rsx! {
        div { class: "kpis",
            div { class: "card kpi", p { class: "kpi-label", {Words::KpiOpen.get(l)} } p { class: "kpi-value", "{summary.total_vulnerabilities}" } }
            div { class: "card kpi", p { class: "kpi-label", {Words::KpiKev.get(l)} }
                p { class: if summary.active_kev_count > 0 { "kpi-value danger-ink" } else { "kpi-value" }, "{summary.active_kev_count}" } }
            div { class: "card kpi", p { class: "kpi-label", {Words::KpiHighEpss.get(l)} } p { class: "kpi-value", "{summary.high_epss_count}" } }
            div { class: "card kpi", p { class: "kpi-label", {Words::KpiMeanEpss.get(l)} } p { class: "kpi-value", "{mean}" } }
        }
        h2 { {Words::PrioritiesTitle.get(l)} }
        if !summary.top_priorities.is_empty() {
            div { class: "chips", role: "group", aria_label: Words::ColTier.get(l),
                for (which, label) in narrowings {
                    button { key: "{label}", r#type: "button", class: "chip",
                        aria_pressed: if narrow() == which { "true" } else { "false" },
                        onclick: move |_| narrow.set(which),
                        "{label} " span { class: "count", {summary.top_priorities.iter().filter(|i| which.holds(i)).count().to_string()} } }
                }
            }
            if shown.is_empty() { p { class: "muted", {Words::NarrowNothing.get(l)} } } else {
            div { class: "table-scroll",
            table { class: "ranking",
                thead { tr {
                    SortHeader { table, column: "tier", label: Words::ColTier.get(l), class: "tier" }
                    SortHeader { table, column: "identifier", label: Words::ColIdentifier.get(l) }
                    SortHeader { table, column: "target", label: Words::ColTarget.get(l), class: "target" }
                    SortHeader { table, column: "cvss", label: Words::ColCvss.get(l), class: "num" }
                    SortHeader { table, column: "epss", label: Words::ColEpss.get(l), class: "epss" }
                    SortHeader { table, column: "kev", label: "KEV", class: "kev" }
                    SortHeader { table, column: "priority", label: Words::ColPriority.get(l), class: "num" }
                    th { class: "action", {Words::ColAction.get(l)} }
                } }
                tbody {
                    for issue in priorities.iter() {
                        tr { key: "{issue.issue_id}",
                            class: if issue.priority_tier == PriorityTier::LowProbability { "quiet" } else { "" },
                            td { class: "tier", span { class: "tag tier-{issue.priority_tier as i64}", {words::tier(issue.priority_tier).get(l)} } }
                            td { class: "what",
                                super::RouteLink { to: Route::IssueDetail { id: issue.issue_id }, code { "{issue.identifier}" } }
                                small { class: "muted", title: "{issue.title}", "{issue.title}" } }
                            td { class: "target", title: "{issue.target_name}", "{issue.target_name}" }
                            td { class: "num",
                                match issue.cvss_score { Some(c) => rsx! { "{c}" }, None => unmeasured(l) } }
                            td { class: "epss",
                                match issue.epss_score {
                                    Some(e) => rsx! {
                                        span { class: "epss-cell",
                                            svg { class: "bar", view_box: "0 0 100 6", preserve_aspect_ratio: "none", "aria-hidden": "true",
                                                rect { class: "track", x: "0", y: "0", width: "100", height: "6", rx: "3" }
                                                rect { class: if e >= 0.5 { "grow bar-critical" } else if e >= 0.2 { "grow bar-medium" } else { "grow" }, x: "0", y: "0",
                                                    width: "{(e * 100.0).clamp(0.0, 100.0)}", height: "6", rx: "3" } }
                                            span { class: "num", {format!("{} %", percent(e))} } }
                                    },
                                    None => unmeasured(l),
                                } }
                            td { class: "kev",
                                if issue.kev { span { class: "tag danger", "KEV" } }
                                else { span { class: "visually-hidden", {Words::No.get(l)} } } }
                            td { class: "num", strong { "{issue.priority_score}" } }
                            td { class: "action", {words::action(issue.recommended_action).get(l)} }
                        }
                    }
                }
            }
            }
            TablePager { lang: l, table, total }
            }
        }
    }
}

/// An explanation — this product's own, rebuilt in the reader's language from the values it was written
/// from, or a model's, shown as the model wrote it and said to be one's — a pure component. Nothing of it is
/// markup: every value is text in an element.
#[component]
pub fn AdviceView(lang: Lang, advice: Advice) -> Element {
    let l = lang;
    let unknown = Words::Unknown.get(l);
    let Some(d) = advice.deterministic.clone() else {
        return rsx! {
            article { class: "card",
                h3 { "{advice.title}" }
                p { class: "hint", {Words::AdviceWrittenByModel.get(l)} }
                p { "{advice.summary_explanation}" }
                p { "{advice.exploit_mechanics}" }
                p { "{advice.exposure_assessment}" }
                p { "{advice.remediation.fix_action}" }
                if !advice.remediation.cli_command.is_empty() {
                    p { {Words::AdviceCommand.get(l)} ": " code { "{advice.remediation.cli_command}" } }
                }
                p { {fill(Words::AdviceSuggestion.get(l), &[("status", &advice.vex_suggestion.status)])} }
                ul { for link in advice.references.iter() { li { key: "{link}", "{link}" } } }
            }
        };
    };
    rsx! {
        article { class: "card",
            h3 { {fill(Words::AdviceTitle.get(l), &[("identifier", &advice.identifier)])} }
            p { class: "hint", {Words::AdviceWrittenHere.get(l)} }
            p { {match &d.package_name {
                Some(package) => fill(Words::AdviceComponent.get(l), &[("package", package), ("version", d.current_version.as_deref().unwrap_or(unknown))]),
                None => Words::AdviceNoComponent.get(l).to_owned(),
            }} }
            p { {words::kev(d.kev).get(l)} " " {match d.exploit_probability {
                Some(p) => fill(Words::AdviceEpss.get(l), &[("percent", &percent(p))]),
                None => Words::AdviceEpssUnknown.get(l).to_owned(),
            }} }
            p { {Words::AdviceExposure.get(l)} }
            p { {match &d.target_version {
                Some(version) => fill(Words::AdviceFix.get(l), &[("version", version)]),
                None => Words::AdviceNoFix.get(l).to_owned(),
            }} }
            if !advice.remediation.cli_command.is_empty() {
                p { {Words::AdviceCommand.get(l)} ": " code { "{advice.remediation.cli_command}" } }
            }
            p { {fill(Words::AdviceSuggestion.get(l), &[("status", &advice.vex_suggestion.status)])} }
            ul { for link in advice.references.iter() { li { key: "{link}", "{link}" } } }
        }
    }
}

fn lookup_line(l: Lang, record: &ThreatIntelRecord) -> String {
    let unknown = Words::Unknown.get(l);
    fill(
        Words::LookupFigures.get(l),
        &[
            ("notes", &record.notes),
            (
                "score",
                &record
                    .epss_score
                    .map_or_else(|| unknown.to_owned(), |s| format!("{} %", percent(s))),
            ),
            (
                "percentile",
                &record
                    .epss_percentile
                    .map_or_else(|| unknown.to_owned(), |p| format!("{} %", percent(p))),
            ),
        ],
    )
}

/// What a CVE lookup came to.
#[derive(Debug, Clone, PartialEq)]
enum Lookup {
    Found(Box<ThreatIntelRecord>),
    /// The feeds do not know it: the server's 404.
    Unknown,
    Failed(String),
}

#[component]
pub fn ThreatIntel() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session());
    let role = session().map(|s| s.role());
    let reads_governance = role.is_some_and(Role::can_read_governance);
    let leads = role.is_some_and(Role::can_write_governance);
    let acts = role.is_some_and(Role::can_cause_effects);
    let mut status = use_api_when(move |api, token| {
        reads_governance.then_some(async move { api.threat_intel(&token).await })
    });
    let mut priorities =
        use_api(move |api, token| async move { api.epss_priorities(&token).await });
    let mut syncing = use_signal(|| false);
    let mut cve = use_signal(String::new);
    let mut found = use_signal(|| None::<Lookup>);
    let mut advice = use_signal(|| None::<Result<Advice, String>>);
    let mut document = use_signal(String::new);
    let mut imported = use_signal(|| None::<String>);

    let sync = {
        let api = api.clone();
        move |_| {
            let api = api.clone();
            syncing.set(true);
            spawn(async move {
                let _ = api.sync_threat_intel(&token()).await;
                syncing.set(false);
                status.restart();
                priorities.restart();
            });
        }
    };
    let lookup = {
        let api = api.clone();
        move |event: FormEvent| {
            event.prevent_default();
            let api = api.clone();
            spawn(async move {
                found.set(Some(match api.epss_lookup(&token(), &cve()).await {
                    Ok(record) => Lookup::Found(Box::new(record)),
                    Err(failure) if failure.status == 404 => Lookup::Unknown,
                    Err(failure) => Lookup::Failed(failure_text(l, &failure)),
                }));
                advice.set(None);
            });
        }
    };
    let explain = {
        let api = api.clone();
        move |_| {
            let api = api.clone();
            let language = if l == Lang::Fr { "fr" } else { "en" };
            spawn(async move {
                advice.set(Some(
                    api.explain_cve(&token(), &cve(), language)
                        .await
                        .map_err(|f| failure_text(l, &f)),
                ));
            });
        }
    };
    let import = {
        let api = api.clone();
        move |event: FormEvent| {
            event.prevent_default();
            let api = api.clone();
            let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&document()) else {
                imported.set(Some(Words::VexNotJson.get(l).to_owned()));
                return;
            };
            spawn(async move {
                imported.set(Some(match api.ingest_vex(&token(), &parsed).await {
                    Ok(result) => {
                        let mut line = fill(
                            Words::VexDone.get(l),
                            &[
                                ("statements", &result.statements_processed.to_string()),
                                ("matched", &result.matched_issues.to_string()),
                                ("triaged", &result.triaged_issues.to_string()),
                            ],
                        );
                        if result.pending_approval {
                            line = format!("{line} {}", Words::VexPending.get(l));
                        }
                        line
                    }
                    Err(failure) => failure_text(l, &failure),
                }));
                priorities.restart();
            });
        }
    };

    rsx! {
        section {
            div { class: "page-head with-action",
                div {
                    h1 { {Words::ThreatTitle.get(l)} }
                    p { class: "subtitle", {Words::ThreatSubtitle.get(l)} }
                }
                if leads {
                    button { r#type: "button", class: "secondary", disabled: syncing(), onclick: sync,
                        {if syncing() { Words::SyncRunning.get(l) } else { Words::SyncButton.get(l) }} }
                }
            }
            div { class: if reads_governance { "intel-top" } else { "intel-top lookup-only" },
                {Loaded::asked(l, status).show(|current| rsx! { FeedStatusPanel { lang: l, status: current.clone() } })}
                article { class: "card lookup",
                    h2 { {Words::LookupTitle.get(l)} }
                    form { onsubmit: lookup,
                        input { value: "{cve}", required: true, maxlength: 500, placeholder: "CVE-2021-44228",
                            aria_label: Words::LookupTitle.get(l), oninput: move |e| cve.set(e.value()) }
                        button { r#type: "submit", {Words::Search.get(l)} }
                    }
                }
            }
            match found() {
                None => rsx! {},
                Some(Lookup::Found(record)) => rsx! {
                    div { class: "card lookup-answer",
                        code { "{record.cve_id}" }
                        if record.kev { span { class: "tag danger", "KEV" } }
                        span { {lookup_line(l, &record)} }
                        if acts { button { r#type: "button", class: "secondary", onclick: explain.clone(), {Words::ExplainButton.get(l)} } }
                    }
                },
                // Unknown to the feeds is an answer; a lookup that failed is not, and is not worded as one.
                Some(Lookup::Unknown) => rsx! {
                    div { class: "card lookup-answer",
                        span { role: "status", {Words::LookupNothing.get(l)} }
                        // Unknown to the feeds is not unknown to the explanation, which reads more than they do.
                        if acts { button { r#type: "button", class: "secondary", onclick: explain.clone(), {Words::ExplainButton.get(l)} } }
                    }
                },
                Some(Lookup::Failed(message)) => rsx! { p { class: "error", role: "alert", "{message}" } },
            }
            {answered(advice().as_ref(), |explained| rsx! { AdviceView { lang: l, advice: explained.clone() } })}
            {Loaded::of(l, priorities).show(|summary| rsx! { PrioritiesTable { lang: l, summary: summary.clone() } })}
            if leads {
                details { class: "card folded-form",
                    summary { {Words::VexTitle.get(l)} }
                    p { class: "hint", {Words::VexHint.get(l)} }
                    form { onsubmit: import,
                        label { {Words::VexPaste.get(l)}
                            textarea { rows: 8, value: "{document}", oninput: move |e| document.set(e.value()) } }
                        button { r#type: "submit", {Words::VexImport.get(l)} }
                    }
                    if let Some(message) = imported() { p { role: "status", "{message}" } }
                }
            }
        }
    }
}

// ----------------------------------------------------------------------------------------- exceptions

/// The register — a pure component; `review` offers the review's three outcomes on each row.
#[component]
pub fn ExceptionTable(
    lang: Lang,
    register: Register,
    reviews: bool,
    on_review: EventHandler<(i64, String)>,
) -> Element {
    let l = lang;
    let c = register.counts;
    let table = use_table();
    let total = register.entries.len();
    let entries = table.arrange(&register.entries, |entry, column| match column {
        "target" => SortKey::text(entry.target_name.as_deref().unwrap_or_default()),
        "decision" => SortKey::text(&entry.decision),
        "expires" => SortKey::instant(entry.expires_at),
        "reviewed" => SortKey::instant(entry.last_reviewed_at),
        _ => SortKey::text(entry.identifier.as_deref().unwrap_or_default()),
    });
    let rule_table = use_table();
    let rule_total = register.rules.len();
    let rules = rule_table.arrange(&register.rules, |rule, column| match column {
        "state" => SortKey::text(&super::rule_state(l, &rule.state)),
        "decision" => SortKey::text(&rule.decision),
        "issues" => SortKey::number(Some(rule.issues)),
        "expires" => SortKey::instant(Some(rule.expires_at)),
        _ => SortKey::number(Some(rule.rule_id)),
    });
    let row_class = |entry: &ExceptionEntry| if entry.lapsed { "lapsed" } else { "" };
    let decision_tag = |value: &str| {
        rsx! { span { class: "tag triage-{value}", {super::words::triage_status(l, value)} } }
    };
    let why = |value: &str| {
        vectispire_contracts::exports::disposition::VexJustification::from_wire(value).map_or_else(
            || value.to_owned(),
            |j| super::words::justification(l, j).to_owned(),
        )
    };
    rsx! {
        p { class: "visually-hidden", {fill(Words::ExceptionsFigures.get(l), &[
            ("granted", &c.granted.to_string()), ("awaiting", &c.awaiting_approval.to_string()),
            ("lapsed", &c.lapsed.to_string()), ("never", &c.never_reviewed.to_string()),
        ])} }
        div { class: "kpis", "aria-hidden": "true",
            div { class: "card kpi", p { class: "kpi-label", {Words::ExceptionsGranted.get(l)} } p { class: "kpi-value", "{c.granted}" } }
            div { class: "card kpi", p { class: "kpi-label", {Words::ExceptionsAwaiting.get(l)} }
                p { class: if c.awaiting_approval > 0 { "kpi-value warning-ink" } else { "kpi-value" }, "{c.awaiting_approval}" } }
            div { class: "card kpi", p { class: "kpi-label", {Words::ExceptionsLapsed.get(l)} }
                p { class: if c.lapsed > 0 { "kpi-value danger-ink" } else { "kpi-value" }, "{c.lapsed}" } }
            div { class: "card kpi", p { class: "kpi-label", {Words::ExceptionsNever.get(l)} }
                p { class: if c.never_reviewed > 0 { "kpi-value warning-ink" } else { "kpi-value" }, "{c.never_reviewed}" } }
        }
        section { class: "card exceptions",
        if register.entries.is_empty() { p { class: "empty", {Words::Nothing.get(l)} } } else {
            div { class: if reviews { "table-scroll with-menus" } else { "table-scroll" }, tabindex: "0", role: "region", aria_label: Words::ExceptionsTitle.get(l),
            // Two lines an exception and four columns (RC 1 review, E-1): seven columns shared 1280 px, "Decided by"
            // ran to six lines and the buttons were cut. Who decided goes under the issue with its target, the
            // justification under the decision, and the review's two rarer outcomes behind a menu beside "Confirm".
            table { class: "exceptions",
                thead { tr {
                    SortHeader { table, column: "identifier", label: Words::ColIdentifier.get(l) }
                    SortHeader { table, column: "decision", label: Words::ColDecision.get(l) }
                    SortHeader { table, column: "expires", label: Words::ColExpires.get(l), class: "when" }
                    SortHeader { table, column: "reviewed", label: Words::ColReviewed.get(l), class: "when" }
                    if reviews { th { class: "actions", span { class: "visually-hidden", {Words::ReviewTitle.get(l)} } } }
                } }
                tbody {
                    for entry in entries.iter() {
                        tr { key: "{entry.issue_id}", class: row_class(entry),
                            td { class: "what",
                                super::RouteLink { to: Route::IssueDetail { id: entry.issue_id },
                                    {entry.identifier.clone().unwrap_or_else(|| format!("#{}", entry.issue_id))} }
                                small { class: "muted",
                                    {entry.target_name.clone().unwrap_or_else(|| "—".to_owned())}
                                    span { class: "visually-hidden", " \u{2014} {Words::ColDecidedBy.get(l)} : " }
                                    span { aria_hidden: "true", " \u{b7} " }
                                    // A rule's issue names the rule where a person's names who asked and who approved
                                    // (decision 0050 §4, lot I §4) — or that it was granted before 2.1 recorded a second person.
                                    {entry.rule_id.map_or_else(|| rsx! { {super::acceptance_line(l, entry).unwrap_or_default()} },
                                        |rule| rsx! { super::RouteLink { to: Route::TriageRuleDetail { id: rule },
                                            {fill(RuleWords::ByRule.get(l), &[("id", &rule.to_string())])} } })}
                                }
                            }
                            td { class: "decision",
                                span { class: "tags", {decision_tag(&entry.decision)}
                                    if let Some(asked) = &entry.requested_status { " \u{2192} " {decision_tag(asked)} } }
                                if let Some(justification) = entry.justification.as_deref() {
                                    small { class: "muted",
                                        span { class: "visually-hidden", "{Words::ColJustification.get(l)} : " }
                                        {why(justification)} }
                                }
                            }
                            td { class: "when", title: "{when(entry.expires_at)}", {on_day(entry.expires_at)} if entry.lapsed { " " span { class: "tag severity-critical", {Words::Lapsed.get(l)} } } }
                            td { class: if entry.last_reviewed_at.is_none() { "when muted" } else { "when" },
                                {entry.last_reviewed_at.map_or_else(|| Words::NeverReviewed.get(l).to_owned(), super::words::day)} }
                            if reviews {
                                td { class: "actions",
                                    {
                                        let id = entry.issue_id;
                                        let name = entry.identifier.clone().unwrap_or_else(|| format!("#{id}"));
                                        rsx! {
                                            button { r#type: "button", class: "small secondary",
                                                onclick: move |_| on_review.call((id, "CONFIRMED".to_owned())),
                                                {Words::ReviewConfirm.get(l)} }
                                            details { class: "row-menu",
                                                summary { aria_label: fill(Words::ReviewMenuAria.get(l), &[("name", &name)]), "\u{22ef}" }
                                                div { class: "menu-list",
                                                    button { r#type: "button", class: "menu-item",
                                                        onclick: move |_| on_review.call((id, "EXTENDED".to_owned())),
                                                        {Words::ReviewExtend.get(l)} "\u{2026}" }
                                                    hr {}
                                                    button { r#type: "button", class: "menu-item danger",
                                                        onclick: move |_| on_review.call((id, "REVOKED".to_owned())),
                                                        {Words::ReviewRevoke.get(l)} "\u{2026}" }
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
            TablePager { lang: l, table, total }
        }
        }
        if !register.rules.is_empty() {
            section { class: "card exceptions-rules",
            h2 { {RuleWords::RegisterRulesTitle.get(l)} }
            p { class: "hint", {RuleWords::RegisterRulesSubtitle.get(l)} }
            div { class: "table-scroll",
            table {
                thead { tr {
                    SortHeader { table: rule_table, column: "rule", label: RuleWords::ColRule.get(l) }
                    SortHeader { table: rule_table, column: "state", label: RuleWords::ColState.get(l) }
                    th { {RuleWords::ColMatch.get(l)} }
                    SortHeader { table: rule_table, column: "decision", label: RuleWords::ColDecision.get(l) }
                    SortHeader { table: rule_table, column: "issues", label: RuleWords::RegisterRulesIssues.get(l), class: "num" }
                    th { {RuleWords::RegisterRulesApproved.get(l)} }
                    SortHeader { table: rule_table, column: "expires", label: Words::ColExpires.get(l) }
                } }
                tbody {
                    for rule in rules.iter() {
                        tr { key: "rule-{rule.rule_id}",
                            td { super::RouteLink { to: Route::TriageRuleDetail { id: rule.rule_id },
                                {fill(RuleWords::RuleNumber.get(l), &[("id", &rule.rule_id.to_string())])} } }
                            td { span { class: "tag rule-{rule.state}", {super::rule_state(l, &rule.state)} } }
                            td { code { "{rule.finding_type} · {rule.identifier.clone().unwrap_or_else(|| RuleWords::AnyIdentifier.get(l).to_owned())} · {rule.path_glob}" } }
                            td { {decision_tag(&rule.decision)} if let Some(reason) = &rule.justification { " " small { class: "muted", {why(reason)} } } }
                            td { class: "num", "{rule.issues}" }
                            td { "{rule.proposed_by} · {rule.approved_by.clone().unwrap_or_else(|| RuleWords::NotApproved.get(l).to_owned())}"
                                if rule.approval.as_deref() == Some("legacy") { " (" {crate::i18n::approvals::Words::LegacyShort.get(l)} ")" } }
                            td { class: "when", title: "{when(Some(rule.expires_at))}", {on_day(Some(rule.expires_at))} }
                        }
                    }
                }
            }
            }
            TablePager { lang: l, table: rule_table, total: rule_total }
            }
        }
    }
}

/// `YYYY-MM-DD` as the end of that day, UTC.
fn date(text: &str) -> Option<Instant> {
    let mut parts = text.trim().split('-');
    let (y, m, d) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    Instant::utc(
        y.parse().ok()?,
        m.parse().ok()?,
        d.parse().ok()?,
        23,
        59,
        59,
    )
}

#[component]
pub fn Exceptions() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session());
    let role = session().map(|s| s.role());
    // A review is a triage decision: a security lead who approves.
    let reviews = role.is_some_and(|r| r.can_write_governance() && r.can_approve_triage());
    let mut comment = use_signal(String::new);
    let mut extend_to = use_signal(String::new);
    let mut notice = use_signal(|| None::<String>);
    let mut register =
        use_api(move |api, token| async move { api.exceptions(&token, 200, 0).await });
    // The review the reader clicked, asked in a dialog: its comment, and the new expiry where it extends.
    let mut asking = use_signal(|| None::<(i64, String)>);
    let review = {
        let api = api.clone();
        move |()| {
            let Some((issue, outcome)) = asking() else {
                return;
            };
            let api = api.clone();
            let new_expiry = if outcome == "EXTENDED" {
                match date(&extend_to()) {
                    Some(at) => Some(at),
                    None => {
                        notice.set(Some(Words::ReviewBadDate.get(l).to_owned()));
                        return;
                    }
                }
            } else {
                None
            };
            let request = ReviewRequest {
                outcome: Some(outcome),
                comment: Some(comment()).filter(|c| !c.trim().is_empty()),
                new_expiry,
            };
            spawn(async move {
                match api.review_exception(&token(), issue, &request).await {
                    Ok(_) => {
                        notice.set(Some(Words::ReviewDone.get(l).to_owned()));
                        asking.set(None);
                        comment.set(String::new());
                        extend_to.set(String::new());
                        register.restart();
                    }
                    Err(failure) => notice.set(Some(failure_text(l, &failure))),
                }
            });
        }
    };
    let close = move |()| {
        asking.set(None);
        notice.set(None);
    };
    rsx! {
        section { class: "exceptions-page",
            div { class: "page-head",
                div {
                    h1 { {Words::ExceptionsTitle.get(l)} }
                    p { class: "subtitle", {Words::ExceptionsSubtitle.get(l)} }
                }
            }
            if asking().is_none() { if let Some(message) = notice() { p { role: "status", "{message}" } } }
            if let Some((_, outcome)) = asking() {
                super::Dialog { label: Words::ReviewTitle.get(l).to_owned(), class: "form-dialog", on_cancel: close,
                    form { class: "stacked",
                        onsubmit: { let mut review = review.clone(); move |e: FormEvent| { e.prevent_default(); review(()); } },
                        h2 { {match outcome.as_str() {
                            "EXTENDED" => Words::ReviewExtend,
                            "REVOKED" => Words::ReviewRevoke,
                            _ => Words::ReviewConfirm,
                        }.get(l)} }
                        label { {Words::ReviewComment.get(l)}
                            textarea { rows: 3, value: "{comment}", maxlength: 16000, oninput: move |e| comment.set(e.value()) } }
                        if outcome == "EXTENDED" {
                            label { {Words::ReviewDate.get(l)}
                                input { value: "{extend_to}", placeholder: "2027-03-01", required: true, oninput: move |e| extend_to.set(e.value()) } }
                        }
                        if let Some(message) = notice() { p { class: "error", role: "alert", "{message}" } }
                        div { class: "actions",
                            button { r#type: "button", class: "secondary", onclick: move |_| { asking.set(None); notice.set(None); }, {crate::i18n::Text::CommonCancel.get(l)} }
                            button { r#type: "submit", class: if outcome == "REVOKED" { "danger" } else { "" },
                                {match outcome.as_str() {
                                    "EXTENDED" => Words::ReviewExtend,
                                    "REVOKED" => Words::ReviewRevoke,
                                    _ => Words::ReviewConfirm,
                                }.get(l)} }
                        }
                    }
                }
            }
            {Loaded::of(l, register).show(|found| rsx! { ExceptionTable { lang: l, register: found.clone(), reviews,
                on_review: move |pending: (i64, String)| { notice.set(None); asking.set(Some(pending)); } } })}
        }
    }
}

// -------------------------------------------------------------------------------------- notifications

/// The channels — a pure component.
#[component]
pub fn ChannelTable(
    lang: Lang,
    channels: Vec<ChannelStatus>,
    tests: bool,
    on_test: EventHandler<String>,
) -> Element {
    let l = lang;
    rsx! {
        if channels.is_empty() { p { {Words::Nothing.get(l)} } } else {
            div { class: "table-scroll card flush",
            table {
                thead { tr {
                    th { {Words::ColChannel.get(l)} } th { {Words::ColDestination.get(l)} } th { {Words::ColConfigured.get(l)} }
                    if tests { th {} }
                } }
                tbody {
                    for channel in channels.iter() {
                        tr { key: "{channel.kind}",
                            td { strong { "{channel.name}" } }
                            td { if channel.destination.is_empty() { span { class: "muted", "—" } } else { code { "{channel.destination}" } } }
                            td { span { class: if channel.configured { "tag verdict-passing" } else { "tag" },
                                {if channel.configured { Words::Yes.get(l) } else { Words::No.get(l) }} } }
                            if tests {
                                // A test of a channel nobody configured can only fail: the button says so by its state.
                                td { class: "actions", button { r#type: "button", class: "secondary", disabled: !channel.configured,
                                    onclick: { let kind = channel.kind.wire_name().to_owned(); move |_| on_test.call(kind.clone()) },
                                    {Words::TestButton.get(l)} } }
                            }
                        }
                    }
                }
            }
            }
        }
    }
}

#[component]
pub fn NotificationCenter() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session());
    let tests = session()
        .map(|s| s.role())
        .is_some_and(Role::can_write_governance);
    let mut result = use_signal(|| None::<String>);
    let channels =
        use_api(move |api, token| async move { api.notification_channels(&token).await });
    let test = {
        let api = api.clone();
        move |kind: String| {
            let api = api.clone();
            spawn(async move {
                result.set(Some(match api.test_channel(&token(), &kind).await {
                    Ok(answer) if answer.success => Words::TestDelivered.get(l).to_owned(),
                    // The server's own sentences, said in the reader's language: never the cause.
                    Ok(answer) if answer.message == NOT_DELIVERED => {
                        Words::TestNotDelivered.get(l).to_owned()
                    }
                    Ok(_) => Words::TestNotConfigured.get(l).to_owned(),
                    Err(failure) => failure_text(l, &failure),
                }));
            });
        }
    };
    rsx! {
        section {
            h1 { {Words::ChannelsTitle.get(l)} }
            p { class: "subtitle", {Words::ChannelsSubtitle.get(l)} }
            if let Some(message) = result() { p { role: "status", "{message}" } }
            {Loaded::of(l, channels).show(|found| rsx! { ChannelTable { lang: l, channels: found.clone(), tests, on_test: test } })}
        }
    }
}

// --------------------------------------------------------------------------------------------- queue

/// The queue — a pure component.
#[component]
pub fn ActivityView(
    lang: Lang,
    activity: Activity,
    unroutable: Vec<UnroutableLabel>,
    unserved: UnservedCredentialedScans,
) -> Element {
    let l = lang;
    let s = activity.stats;
    let running_table = use_table();
    let running_total = activity.running.len();
    let running = running_table.arrange(&activity.running, |scan, column| match column {
        "agent" => SortKey::text(&scan.agent_name),
        "waited" => SortKey::number(Some(scan.duration_seconds)),
        _ => SortKey::text(&scan.target_name),
    });
    let pending_table = use_table();
    let pending_total = activity.pending.len();
    let pending = pending_table.arrange(&activity.pending, |scan, column| match column {
        "label" => SortKey::text(scan.required_label.as_deref().unwrap_or_default()),
        "waited" => SortKey::number(Some(scan.wait_seconds)),
        _ => SortKey::text(&scan.target_name),
    });
    let quiet_unroutable = unroutable.is_empty();
    let quiet_unserved = unserved.scans == 0;
    #[expect(clippy::cast_precision_loss, reason = "seconds, far below 2^52")]
    let average = crate::charts::duration(s.average_duration_seconds as f64);
    rsx! {
        div { class: "kpis queue-kpis",
            div { class: "card kpi", span { class: "kpi-label", {Words::QueueKpiAgents.get(l)} }
                span { class: if s.online_agents == 0 { "kpi-value danger-ink" } else { "kpi-value" }, "{s.online_agents}/{s.total_agents}" }
                span { class: "kpi-note", {fill(Words::QueueKpiBusy.get(l), &[("busy", &s.busy_agents.to_string())])} } }
            div { class: "card kpi", span { class: "kpi-label", {Words::QueueKpiRunning.get(l)} }
                span { class: "kpi-value", "{s.running_scans}" } }
            div { class: "card kpi", span { class: "kpi-label", {Words::QueueKpiWaiting.get(l)} }
                span { class: if s.pending_scans > 0 { "kpi-value warning-ink" } else { "kpi-value" }, "{s.pending_scans}" } }
            div { class: "card kpi", span { class: "kpi-label", {Words::QueueKpiDone.get(l)} }
                span { class: "kpi-value", "{s.completed_last_24h}" }
                span { class: "kpi-note", {fill(Words::QueueKpiAverage.get(l), &[("average", &average)])} } }
        }
        p { class: "visually-hidden", {fill(Words::QueueFigures.get(l), &[
            ("online", &s.online_agents.to_string()), ("total", &s.total_agents.to_string()),
            ("busy", &s.busy_agents.to_string()), ("running", &s.running_scans.to_string()),
            ("pending", &s.pending_scans.to_string()), ("completed", &s.completed_last_24h.to_string()),
            ("average", &s.average_duration_seconds.to_string()),
        ])} }
        p { class: "hint", {Words::BuiltInAbsent.get(l)} }
        section { class: "card queue-block",
            h2 { {Words::QueueRunning.get(l)} " " span { class: "tag", "{activity.running.len()}" } }
            if activity.running.is_empty() { p { class: "muted", {Words::Nothing.get(l)} } } else {
                table {
                    thead { tr {
                        SortHeader { table: running_table, column: "target", label: Words::ColTarget.get(l) }
                        SortHeader { table: running_table, column: "agent", label: Words::ColAgent.get(l) }
                        SortHeader { table: running_table, column: "waited", label: Words::ColWaited.get(l), class: "num" }
                    } }
                    tbody {
                        for scan in running.iter() {
                            tr { key: "{scan.scan_id}", td { strong { "{scan.target_name}" } } td { code { "{scan.agent_name}" } }
                                td { class: "num", title: "{scan.duration_seconds} s", {waited(l, scan.duration_seconds)} } }
                        }
                    }
                }
                TablePager { lang: l, table: running_table, total: running_total }
            }
        }
        section { class: "card queue-block",
            h2 { {Words::QueuePending.get(l)} " " span { class: if activity.pending.is_empty() { "tag" } else { "tag severity-medium" }, "{activity.pending.len()}" } }
            if activity.pending.is_empty() { p { class: "muted", {Words::Nothing.get(l)} } } else {
                table {
                    thead { tr {
                        SortHeader { table: pending_table, column: "target", label: Words::ColTarget.get(l) }
                        SortHeader { table: pending_table, column: "label", label: Words::ColLabel.get(l) }
                        SortHeader { table: pending_table, column: "waited", label: Words::ColWaited.get(l), class: "num" }
                        th { {Words::ColWhy.get(l)} }
                    } }
                    tbody {
                        for scan in pending.iter() {
                            tr { key: "{scan.scan_id}",
                                td { class: "target", title: "{scan.target_name}", strong { "{scan.target_name}" } }
                                td { match &scan.required_label {
                                    Some(label) => rsx! { span { class: "tag", "{label}" } },
                                    None => rsx! { span { class: "muted", {Words::NoLabel.get(l)} } },
                                } }
                                td { class: "num", title: "{scan.wait_seconds} s", {waited(l, scan.wait_seconds)} }
                                td { {if !scan.routable {
                                        rsx! { span { class: "tag severity-critical", {Words::WaitNoRoute.get(l)} } }
                                    } else if !scan.executor_available {
                                        rsx! { span { class: "tag severity-high", {Words::WaitNoExecutor.get(l)} } }
                                    } else {
                                        rsx! { span { class: "muted", {fill(Words::WaitTurn.get(l), &[("position", &scan.position_in_queue.to_string())])} } }
                                    }} }
                            }
                        }
                    }
                }
                TablePager { lang: l, table: pending_table, total: pending_total }
            }
        }
        // What blocks nothing today says so on one line, beside each other: two empty headings filled the foot.
        div { class: if quiet_unroutable && quiet_unserved { "queue-quiet" } else { "queue-blocks" },
            section { class: "card queue-block",
                h3 { {Words::UnroutableTitle.get(l)} }
                if quiet_unroutable { p { class: "muted", {Words::Nothing.get(l)} } }
                ul { for label in unroutable.iter() { li { key: "{label.label}", span { class: "tag severity-critical", "{label.label} — {label.queued}" } } } }
            }
            section { class: "card queue-block",
                h3 { {Words::UnservedTitle.get(l)} }
                if quiet_unserved { p { class: "muted", {Words::Nothing.get(l)} } } else {
                    p { {fill(Words::UnservedFigures.get(l), &[
                        ("scans", &unserved.scans.to_string()),
                        ("labels", &unserved.labels.iter().map(|label| if label.is_empty() { Words::NoLabel.get(l).to_owned() } else { label.clone() }).collect::<Vec<_>>().join(", ")),
                        ("agents", &unserved.kept_agents.join(", ")),
                    ])} }
                }
            }
        }
    }
}

/// A wait as a reader says it: seconds and minutes under the hour, then hours and minutes, then days and hours —
/// `41335 s` read as nothing to anyone.
fn waited(lang: Lang, seconds: i64) -> String {
    let seconds = seconds.max(0);
    if seconds < 3600 {
        #[expect(clippy::cast_precision_loss)]
        return crate::charts::duration(seconds as f64);
    }
    let (days, hours, minutes) = (
        seconds / 86_400,
        seconds % 86_400 / 3600,
        seconds % 3600 / 60,
    );
    let day = match lang {
        Lang::En => "d",
        Lang::Fr => "j",
    };
    if days > 0 {
        format!("{days} {day} {hours} h")
    } else {
        format!("{hours} h {minutes:02} min")
    }
}

#[component]
pub fn ScanQueue() -> Element {
    let l = use_lang()();
    let read = use_api(move |api, token| async move {
        let activity = api.agent_activity(&token).await?;
        let unroutable = api.non_routables(&token).await?;
        let unserved = api.credentialed_backlog(&token).await?;
        Ok::<_, crate::api::ApiFailure>((activity, unroutable, unserved))
    });
    rsx! {
        section { class: "scan-queue",
            h1 { {Words::QueueTitle.get(l)} }
            p { class: "subtitle", {Words::QueueSubtitle.get(l)} }
            {Loaded::of(l, read).show(|(activity, unroutable, unserved)| rsx! {
                    ActivityView { lang: l, activity: activity.clone(), unroutable: unroutable.clone(), unserved: unserved.clone() }
                })}
        }
    }
}
