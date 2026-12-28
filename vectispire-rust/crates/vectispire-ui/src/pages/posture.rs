//! The posture screens: the security overview (every target judged by the gate), the quality backlog's
//! shape, the scorecards (the grades' distribution, one target's card, an administrator's simulation), the
//! posture over time with the maturity ranking, and a project's or a solution's compliance and score.
//! Every figure is the server's, narrowed to the reader; the recommendations are said in the reader's
//! language from the card's figures, in the card's order.

use super::dashboard::{GradeDistribution, grade_class, kind_word, rule_word};
use super::failure_text;
use super::table::{SortHeader, SortKey, TablePager, use_table};
use super::{BacklogLink, Loaded, LoadedValue, RouteLink, answered, use_api, use_api_when};
use super::{ComplianceMatrix, FrameworkControls, FrameworkPicker};
use crate::api::Api;
use crate::api::BacklogFilter;
use crate::app::{Route, use_lang};
use crate::i18n::posture::{self as words, Words};
use crate::i18n::{Lang, fill};
use crate::session::Bearer;
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_contracts::api::ViolationView;
use vectispire_contracts::posture::analytics::TargetMaturityScore;
use vectispire_contracts::posture::quality::{Bucket, QualityOverview};
use vectispire_contracts::posture::security::{ObservationView, PolicyView, TargetView};
use vectispire_contracts::scope::ScopeKind;
use vectispire_contracts::scope_compliance::ScopeCompliance;
use vectispire_contracts::scorecard::simulation::{ScoreSimulation, SimulationQuery};
use vectispire_contracts::scorecard::{PortfolioScorecard, SecurityGrade, SecurityScorecard};
use vectispire_contracts::target::ScanTarget;

const fn observation_word(lang: Lang, observation: ObservationView) -> &'static str {
    match observation {
        ObservationView::Ok => Words::ObservationOk,
        ObservationView::NeverScanned => Words::ObservationNeverScanned,
        ObservationView::LastScanFailed => Words::ObservationLastScanFailed,
        ObservationView::InProgress => Words::ObservationInProgress,
    }
    .get(lang)
}

fn policy_word(lang: Lang, policy: &PolicyView) -> String {
    let version = policy
        .version
        .map_or_else(|| "?".to_owned(), |v| v.to_string());
    match policy.source.as_str() {
        "built-in" => Words::PolicyBuiltIn.get(lang).to_owned(),
        "target" => fill(Words::PolicyTarget.get(lang), &[("version", &version)]),
        "global" => fill(Words::PolicyGlobal.get(lang), &[("version", &version)]),
        other => other.to_owned(),
    }
}

/// The violations of one rule, together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViolationGroup {
    pub rule: String,
    pub word: String,
    pub count: usize,
    /// The first few identifiers the rule names, in the verdict's order.
    pub identifiers: Vec<String>,
}

/// A verdict's violations by rule, in the order the rules first appear, each with its count and its first three
/// identifiers.
#[must_use]
pub fn violation_groups_in(lang: Lang, violations: &[ViolationView]) -> Vec<ViolationGroup> {
    let mut groups: Vec<ViolationGroup> = Vec::new();
    for violation in violations {
        let at = groups
            .iter()
            .position(|g| g.rule == violation.rule)
            .unwrap_or_else(|| {
                groups.push(ViolationGroup {
                    rule: violation.rule.clone(),
                    word: rule_word(lang, violation),
                    count: 0,
                    identifiers: Vec::new(),
                });
                groups.len() - 1
            });
        let group = &mut groups[at];
        group.count += 1;
        if let Some(id) = &violation.identifier
            && group.identifiers.len() < 3
            && !group.identifiers.contains(id)
        {
            group.identifiers.push(id.clone());
        }
    }
    groups
}

/// A tag's tint for one rule's violations: an exploited vulnerability reads red, a severity amber, the rest grey.
fn rule_tint(rule: &str) -> &'static str {
    match rule {
        "kev" => "tier-0",
        "severity" => "tier-1",
        _ => "tier-3",
    }
}

/// An observation as a tag: a failed last scan reads like a failed scan, one in progress like a pending one.
fn observation_tag(lang: Lang, observation: ObservationView) -> Element {
    let class = match observation {
        ObservationView::Ok => "scan-completed",
        ObservationView::NeverScanned => "tier-3",
        ObservationView::LastScanFailed => "scan-failed",
        ObservationView::InProgress => "scan-pending",
    };
    rsx! { span { class: "tag {class}", {observation_word(lang, observation)} } }
}

/// Every target the reader sees, judged by the gate — a pure component, one line a target: its name over its
/// kind and policy, the verdict and the observation as tags, how long ago its last scan ran, each rule it breaks
/// as a tag with the first identifiers it names. `on_card` opens a target's card; `chosen` marks its line.
#[component]
pub fn SecurityTable(
    lang: Lang,
    targets: Vec<TargetView>,
    on_card: EventHandler<ScanTarget>,
    #[props(default)] now: Option<vectispire_kernel::instant::Instant>,
    #[props(default)] chosen: Option<ScanTarget>,
) -> Element {
    let l = lang;
    let table = use_table();
    let total = targets.len();
    let rows = table.arrange(&targets, |row, column| match column {
        "scan" => SortKey::instant(row.last_scan_at),
        _ => SortKey::text(&row.name),
    });
    rsx! {
        div { class: "table-scroll",
        table { class: "verdicts",
            thead { tr {
                SortHeader { table, column: "target", label: Words::ColTarget.get(l) }
                th { class: "verdict", {Words::ColVerdict.get(l)} }
                th { class: "observation", {Words::ColObservation.get(l)} }
                SortHeader { table, column: "scan", label: Words::ColLastScan.get(l), class: "scan" }
                th { {Words::ColViolations.get(l)} }
                th { class: "actions", span { class: "visually-hidden", {Words::SheetTitle.get(l)} } }
            } }
            tbody {
                for row in rows.iter() {
                    tr { key: "{row.kind.wire_name()}-{row.target_id}",
                        class: if chosen == Some(ScanTarget::of(row.kind, row.target_id)) { "previewed" } else { "" },
                        td { class: "what",
                            strong { title: "{row.name}", "{row.name}" }
                            small { class: "muted", {kind_word(l, row.kind)} " \u{b7} " {policy_word(l, &row.policy)} } }
                        td { class: "verdict",
                            span { class: if row.passed { "tag verdict-passing" } else { "tag verdict-failing" },
                                {if row.passed { Words::Passed.get(l) } else { Words::Failed.get(l) }} } }
                        td { class: "observation", {observation_tag(l, row.observation)} }
                        td { class: "scan",
                            match row.last_scan_id {
                                Some(id) => rsx! { RouteLink { to: Route::ScanDetail { id }, {super::approvals::ago(l, row.last_scan_at, now)} } },
                                None => rsx! { span { class: "muted", {super::approvals::ago(l, row.last_scan_at, now)} } },
                            } }
                        td {
                            // One tag per rule, with how many times it is broken and the first identifiers it
                            // names: a rule repeated once per issue read as "Severity Severity Severity…".
                            ul { class: "violations",
                                for group in violation_groups_in(l, &row.verdict.violations) {
                                    li { key: "{group.rule}", class: "tag {rule_tint(&group.rule)} rule-{group.rule}",
                                        strong { {group.word.clone()} }
                                        if group.count > 1 { " \u{d7}{group.count}" }
                                        for id in group.identifiers.iter() {
                                            code { key: "{id}", "{id}" }
                                        }
                                        // More of the rule than the identifiers shown — but a rule that names none is no list cut short.
                                        if !group.identifiers.is_empty() && group.count > group.identifiers.len() { " \u{2026}" }
                                    }
                                }
                            }
                        }
                        td { class: "actions",
                            button { r#type: "button", class: "secondary", onclick: {
                                let target = ScanTarget::of(row.kind, row.target_id);
                                move |_| on_card.call(target)
                            }, {Words::SheetOpen.get(l)} } }
                    }
                }
            }
        }
        }
        TablePager { lang: l, table, total }
    }
}

/// The estate's four figures over the security table: targets failing, exploited and overdue issues — each
/// opening the backlog it counts — and the last scans that failed.
#[component]
pub fn SecurityFigures(
    lang: Lang,
    counts: vectispire_contracts::posture::security::OverviewCounts,
    in_progress: usize,
    overdue: Option<i64>,
) -> Element {
    let l = lang;
    let kev = BacklogFilter {
        only_kev: true,
        ..BacklogFilter::default()
    };
    let late = BacklogFilter {
        overdue: true,
        ..BacklogFilter::default()
    };
    rsx! {
        div { class: "kpis",
            div { class: "card kpi",
                p { class: "kpi-label", {Words::SecurityKpiFailing.get(l)} }
                p { class: if counts.failing_count > 0 { "kpi-value danger-ink" } else { "kpi-value" },
                    "{counts.failing_count}" span { class: "kpi-of", " / {counts.total_count}" } }
                p { class: "kpi-note", {fill(Words::SecurityKpiNever.get(l), &[("count", &counts.never_scanned_count.to_string())])} } }
            div { class: "card kpi",
                p { class: "kpi-label", {Words::PostureKev.get(l)} }
                p { class: if counts.kev_count > 0 { "kpi-value danger-ink" } else { "kpi-value" },
                    BacklogLink { filter: kev, label: Words::SecurityKpiIssues.get(l).to_owned(), "{counts.kev_count}" } }
                p { class: "kpi-note", {Words::SecurityKpiIssues.get(l)} } }
            div { class: "card kpi",
                p { class: "kpi-label", {Words::PostureLastScanFailed.get(l)} }
                p { class: "kpi-value", "{counts.last_scan_failed_count}" }
                p { class: "kpi-note", {fill(Words::SecurityKpiInProgress.get(l), &[("count", &in_progress.to_string())])} } }
            div { class: "card kpi",
                p { class: "kpi-label", {Words::PostureOverdue.get(l)} }
                match overdue {
                    Some(count) => rsx! {
                        p { class: if count > 0 { "kpi-value danger-ink" } else { "kpi-value" },
                            BacklogLink { filter: late, label: Words::SecurityKpiIssues.get(l).to_owned(), "{count}" } }
                    },
                    // Not read yet, or refused: a dash, never the zero that would say nothing is late.
                    None => rsx! { p { class: "kpi-value muted", "\u{2014}" } },
                }
                p { class: "kpi-note", {Words::SecurityKpiIssues.get(l)} } }
        }
    }
}

/// The backlog a card speaks of: its target's, its project's or its solution's — none for a card of no scope,
/// whose figures no single filter reproduces.
fn card_scope(card: &SecurityScorecard) -> Option<BacklogFilter> {
    let id = card.target_id?;
    let filter = match card.target_kind.as_deref()? {
        "repository" => BacklogFilter {
            repository_id: Some(id),
            ..BacklogFilter::default()
        },
        "container" => BacklogFilter {
            container_id: Some(id),
            ..BacklogFilter::default()
        },
        "project" => BacklogFilter {
            project_id: Some(id),
            ..BacklogFilter::default()
        },
        "solution" => BacklogFilter {
            solution_id: Some(id),
            ..BacklogFilter::default()
        },
        _ => return None,
    };
    Some(filter)
}

/// A card's recommendations in the reader's language, in the card's own order, each with the backlog it counts
/// when one filter reproduces it — a scan to run or a posture to keep opens nothing.
#[must_use]
pub fn recommendation_links(
    lang: Lang,
    card: &SecurityScorecard,
) -> Vec<(String, Option<BacklogFilter>)> {
    let count = |n: u64| n.to_string();
    let scope = card_scope(card);
    let narrowed = |change: fn(&mut BacklogFilter)| {
        scope.clone().map(|mut filter| {
            change(&mut filter);
            filter
        })
    };
    let mut said = Vec::new();
    if card.license_violation_count > 0 {
        said.push((
            fill(
                Words::RecommendLicences.get(lang),
                &[("count", &count(card.license_violation_count))],
            ),
            narrowed(|f| f.kind = Some("license".to_owned())),
        ));
    }
    if !card.has_attestation {
        said.push((Words::RecommendScan.get(lang).to_owned(), None));
    }
    if card.open_kev_count > 0 {
        said.push((
            fill(
                Words::RecommendKev.get(lang),
                &[("count", &count(card.open_kev_count))],
            ),
            narrowed(|f| f.only_kev = true),
        ));
    }
    if card.open_critical_count > 0 {
        said.push((
            fill(
                Words::RecommendCritical.get(lang),
                &[("count", &count(card.open_critical_count))],
            ),
            narrowed(|f| f.severity = Some("critical".to_owned())),
        ));
    }
    if card.open_high_count > 0 {
        said.push((
            fill(
                Words::RecommendHigh.get(lang),
                &[("count", &count(card.open_high_count))],
            ),
            narrowed(|f| f.severity = Some("high".to_owned())),
        ));
    }
    if card.overdue_count > 0 {
        said.push((
            fill(
                Words::RecommendOverdue.get(lang),
                &[("count", &card.overdue_count.to_string())],
            ),
            narrowed(|f| f.overdue = true),
        ));
    }
    let never = card.total_targets.saturating_sub(card.observed_targets);
    if card.observed_targets > 0 && never > 0 {
        said.insert(
            0,
            (
                fill(
                    Words::RecommendCoverage.get(lang),
                    &[
                        ("never", &never.to_string()),
                        ("observed", &card.observed_targets.to_string()),
                        ("total", &card.total_targets.to_string()),
                    ],
                ),
                None,
            ),
        );
    }
    if said.is_empty() {
        said.push((Words::RecommendMaintain.get(lang).to_owned(), None));
    }
    said
}

/// A card's recommendations in the reader's language, in the card's own order.
#[must_use]
pub fn recommendations(lang: Lang, card: &SecurityScorecard) -> Vec<String> {
    recommendation_links(lang, card)
        .into_iter()
        .map(|(line, _)| line)
        .collect()
}

/// One card: the grade as a badge and the score as a bar — or no data, never a hundred —, the six figures that
/// make it, the weakest link of a scope, and what to do, each line opening the issues it counts.
#[component]
pub fn ScorecardPanel(lang: Lang, card: SecurityScorecard) -> Element {
    let l = lang;
    let name = card.target_name.clone().unwrap_or_default();
    let grade = grade_class(card.grade);
    let figure = |label: Words, value: String, alarm: bool| {
        rsx! {
            div { class: "sheet-figure",
                span { class: "kpi-label", {label.get(l)} }
                strong { class: if alarm { "danger-ink" } else { "" }, "{value}" }
            }
        }
    };
    rsx! {
        article { class: "scorecard-sheet",
            div { class: "sheet-head",
                span { class: "grade-badge {grade}", "aria-hidden": "true",
                    {if card.score.is_some() { card.grade.label() } else { "\u{2014}" }} }
                div { class: "sheet-name",
                    h3 { {fill(Words::CardOf.get(l), &[("name", &name)])} }
                    p { class: "muted",
                        strong { {words::grade(l, card.grade)} }
                        if let Some(score) = card.score { " \u{2014} {score}/100" }
                        if let Some(points) = card.risk_points { " \u{b7} " {Words::ColRiskPoints.get(l)} " {points:.1}" }
                    }
                    svg { class: "bar", view_box: "0 0 100 6", preserve_aspect_ratio: "none", "aria-hidden": "true",
                        rect { class: "track", x: "0", y: "0", width: "100", height: "6", rx: "3" }
                        rect { class: "{grade}", x: "0", y: "0", height: "6", rx: "3", width: "{card.score.unwrap_or(0).clamp(0, 100)}" } }
                }
            }
            div { class: "sheet-figures",
                {figure(Words::SheetCritical, card.open_critical_count.to_string(), card.open_critical_count > 0)}
                {figure(Words::SheetHigh, card.open_high_count.to_string(), false)}
                {figure(Words::SheetKev, card.open_kev_count.to_string(), card.open_kev_count > 0)}
                {figure(Words::SheetOverdue, card.overdue_count.to_string(), card.overdue_count > 0)}
                {figure(Words::SheetLicences, card.license_violation_count.to_string(), false)}
                {figure(Words::SheetCoverage, format!("{}/{}", card.observed_targets, card.total_targets), card.observed_targets < card.total_targets)}
            }
            if let Some(weakest) = &card.weakest_target {
                p { class: "muted", {fill(Words::WeakestTarget.get(l), &[("name", &weakest.target_name), ("score", &weakest.score.to_string())])} }
            }
            h4 { {Words::Recommendations.get(l)} }
            ol { class: "recommendations",
                for (i, (line, filter)) in recommendation_links(l, &card).into_iter().enumerate() {
                    li { key: "{i}",
                        match filter {
                            Some(filter) => rsx! { BacklogLink { filter, "{line}" } },
                            None => rsx! { "{line}" },
                        }
                    }
                }
            }
        }
    }
}

/// A card in a panel over the right of the screen, as the backlog previews an issue: the list stays where it
/// was read.
#[component]
fn ScorecardDrawer(lang: Lang, card: SecurityScorecard, on_close: EventHandler<()>) -> Element {
    let l = lang;
    rsx! {
        aside { class: "preview sheet-drawer", aria_label: Words::SheetTitle.get(l),
            div { class: "sheet-drawer-head",
                span { class: "kpi-label", {Words::SheetTitle.get(l)} }
                button { r#type: "button", class: "secondary icon", aria_label: Words::SheetClose.get(l),
                    onclick: move |_| on_close.call(()), "\u{d7}" }
            }
            ScorecardPanel { lang: l, card }
        }
    }
}

/// The tabs over the security table.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Verdicts {
    Failing,
    Passing,
    All,
}

#[component]
pub fn Security() -> Element {
    let l = use_lang()();
    let overview = use_api(move |api, token| async move { api.security_overview(&token).await });
    // The overdue count is the dashboard's: the security overview carries none, and a zero written here said
    // "nothing is late" while the dashboard counted two.
    let dashboard = use_api(move |api, token| async move { api.dashboard(&token).await });
    let mut chosen = use_signal(|| None::<ScanTarget>);
    let mut tab = use_signal(|| None::<Verdicts>);
    let card = use_api_when(move |api, token| {
        chosen().map(|target| async move { api.scorecard(&token, target).await })
    });
    let now = crate::page::now();
    let overdue = dashboard.loaded().map(|d| d.posture.overdue_count);
    rsx! {
        section { class: "security",
            div { class: "page-head",
                div {
                    h1 { {Words::SecurityTitle.get(l)} }
                    p { class: "subtitle", {Words::SecuritySubtitle.get(l)} }
                }
            }
            {Loaded::of(l, overview).lead(Words::LoadFailed.get(l)).show(|overview| {
                let failing = overview.targets.iter().filter(|t| !t.passed).count();
                let passing = overview.targets.len() - failing;
                let in_progress = overview.targets.iter().filter(|t| t.observation == ObservationView::InProgress).count();
                let current = tab().unwrap_or(if failing > 0 { Verdicts::Failing } else { Verdicts::All });
                let shown: Vec<TargetView> = overview.targets.iter()
                    .filter(|t| match current { Verdicts::Failing => !t.passed, Verdicts::Passing => t.passed, Verdicts::All => true })
                    .cloned().collect();
                let tabs = [
                    (Verdicts::Failing, Words::SecurityTabFailing, failing),
                    (Verdicts::Passing, Words::SecurityTabPassing, passing),
                    (Verdicts::All, Words::SecurityTabAll, overview.targets.len()),
                ];
                rsx! {
                    SecurityFigures { lang: l, counts: overview.counts, in_progress, overdue }
                    div { class: "views", role: "group", aria_label: Words::ColVerdict.get(l),
                        for (which, word, count) in tabs {
                            button { key: "{count}-{word:?}", r#type: "button", aria_pressed: if current == which { "true" } else { "false" },
                                onclick: move |_| tab.set(Some(which)),
                                {word.get(l)} span { class: "count", "{count}" } }
                        }
                    }
                    div {
                        div {
                            if shown.is_empty() { p { class: "muted", {Words::Nothing.get(l)} } } else {
                                SecurityTable { key: "{current as u8}", lang: l, targets: shown, now, chosen: chosen(),
                                    on_card: move |target| chosen.set(Some(target)) }
                            }
                        }
                        if chosen().is_some() {
                            {Loaded::asked(l, card).show(|card| rsx! {
                                ScorecardDrawer { lang: l, card: card.clone(), on_close: move |()| chosen.set(None) }
                            })}
                        }
                    }
                }
            })}
        }
    }
}

/// One ranking of the quality backlog — by rule, by file or by repository.
#[derive(Clone, Copy, PartialEq)]
enum Ranking {
    Rule,
    File,
    Repository,
}

impl Ranking {
    const ALL: [Self; 3] = [Self::Rule, Self::File, Self::Repository];

    fn title(self) -> Words {
        match self {
            Self::Rule => Words::QualityTopRules,
            Self::File => Words::QualityTopFiles,
            Self::Repository => Words::QualityTopTargets,
        }
    }

    fn column(self) -> Words {
        match self {
            Self::Rule => Words::QualityColRule,
            Self::File => Words::QualityColFile,
            Self::Repository => Words::QualityColRepository,
        }
    }

    fn figure(self) -> Words {
        match self {
            Self::Rule => Words::QualityRuleCount,
            Self::File => Words::QualityFileCount,
            Self::Repository => Words::QualityRepositoryCount,
        }
    }

    fn total(self, overview: &QualityOverview) -> i64 {
        match self {
            Self::Rule => overview.rule_count,
            Self::File => overview.file_count,
            Self::Repository => overview.repository_count,
        }
    }

    fn rows(self, overview: &QualityOverview) -> &[Bucket] {
        match self {
            Self::Rule => &overview.top_rules,
            Self::File => &overview.top_files,
            Self::Repository => &overview.top_targets,
        }
    }

    /// The backlog a row opens: the backlog's search matches an issue's rule identifier and its file path, and
    /// a repository is taken by id — its name is not unique.
    fn filter(self, row: &Bucket) -> BacklogFilter {
        let quality = BacklogFilter {
            kind: Some("quality".to_owned()),
            ..BacklogFilter::default()
        };
        match (self, row.repository_id) {
            (Self::Repository, Some(id)) => BacklogFilter {
                repository_id: Some(id),
                ..quality
            },
            _ => BacklogFilter {
                search: row.label.clone(),
                ..quality
            },
        }
    }
}

/// A file's name, then the folder it is in: the name is what a reader looks for, and a whole path pushes it
/// out of a narrow column. The whole path stays in the row's title.
fn file_label(path: &str) -> (&str, Option<&str>) {
    match path.rsplit_once('/') {
        Some((folder, name)) if !name.is_empty() => (name, folder.rsplit('/').next()),
        _ => (path, None),
    }
}

/// A ranking's card: a header row, then one row a bucket — its label, its share of the open backlog drawn
/// as a bar, and its count — on three columns every card shares, so that the cards line up.
fn ranking(lang: Lang, ranking: Ranking, overview: &QualityOverview) -> Element {
    let l = lang;
    let open = overview.open_count.max(1);
    let rows = ranking.rows(overview);
    rsx! {
        div { class: "card ranking",
            h2 { {ranking.title().get(l)} }
            if rows.is_empty() {
                p { class: "empty", {Words::Nothing.get(l)} }
            } else {
                div { class: "ranking-row ranking-head", "aria-hidden": "true",
                    span { {ranking.column().get(l)} }
                    span { {Words::QualityColShare.get(l)} }
                    span { class: "num", {Words::ColCount.get(l)} }
                }
                ol {
                    for (i, row) in rows.iter().enumerate() {
                        li { key: "{i}", class: "ranking-row", title: "{row.label}",
                            span { class: "ranking-label",
                                BacklogLink { filter: ranking.filter(row),
                                    if ranking == Ranking::File {
                                        {
                                            let (name, folder) = file_label(&row.label);
                                            rsx! {
                                                "{name}"
                                                if let Some(folder) = folder { span { class: "ranking-folder", " · {folder}" } }
                                            }
                                        }
                                    } else if ranking == Ranking::Rule {
                                        code { "{row.label}" }
                                    } else {
                                        "{row.label}"
                                    }
                                }
                            }
                            // The count beside it says the number; the bar only draws its share.
                            svg { class: "bar", view_box: "0 0 100 6", preserve_aspect_ratio: "none", "aria-hidden": "true",
                                rect { class: "track", x: "0", y: "0", width: "100", height: "6", rx: "3" }
                                rect { class: "grow", x: "0", y: "0", width: "{(row.count * 100 / open).clamp(0, 100)}", height: "6", rx: "3" }
                            }
                            span { class: "num", "{row.count}" }
                        }
                    }
                }
            }
        }
    }
}

/// The quality backlog's shape — a pure component: three figures, each above the ranking it counts.
#[component]
pub fn QualityLists(lang: Lang, overview: QualityOverview) -> Element {
    let l = lang;
    let all = BacklogFilter {
        kind: Some("quality".to_owned()),
        ..BacklogFilter::default()
    };
    rsx! {
        div { class: "page-head",
            div {
                h1 { {Words::QualityTitle.get(l)} }
                p { class: "subtitle", {fill(Words::QualitySubtitle.get(l), &[("open", &overview.open_count.to_string())])} }
            }
            if overview.open_count > 0 {
                BacklogLink { filter: all, class: "button secondary".to_owned(),
                    {Words::QualitySeeAll.get(l)}
                }
            }
        }
        div { class: "kpis three",
            for ranking in Ranking::ALL {
                div { key: "{ranking.figure():?}", class: "card",
                    p { class: "kpi-label", {ranking.figure().get(l)} }
                    p { class: "kpi-value", "{ranking.total(&overview)}" }
                }
            }
        }
        div { class: "rankings",
            for ranking in Ranking::ALL {
                {self::ranking(l, ranking, &overview)}
            }
        }
    }
}

#[component]
pub fn Quality() -> Element {
    let l = use_lang()();
    let overview = use_api(move |api, token| async move { api.quality_overview(&token).await });
    rsx! {
        section {
            {Loaded::of(l, overview).show(|overview| rsx! { QualityLists { lang: l, overview: overview.clone() } })}
        }
    }
}

/// The target a ranking row names, as the scorecard route takes it.
fn scan_target(row: &TargetMaturityScore) -> ScanTarget {
    match row.target_kind {
        vectispire_contracts::target::TargetKind::Container => {
            ScanTarget::Container(vectispire_kernel::ids::ContainerId(row.target_id))
        }
        vectispire_contracts::target::TargetKind::Repository => {
            ScanTarget::Repository(vectispire_kernel::ids::RepositoryId(row.target_id))
        }
    }
}

/// The portfolio's key figures, aligned as the dashboard's — a pure component.
#[component]
pub fn PortfolioFigures(lang: Lang, portfolio: PortfolioScorecard) -> Element {
    let l = lang;
    let observed = portfolio.observed_targets;
    let total = portfolio.total_targets.max(1);
    rsx! {
        div { class: "kpis",
            div { class: "card kpi",
                p { class: "kpi-label", {Words::KpiObserved.get(l)} }
                div { class: "kpi-row",
                    p { class: "kpi-value", "{observed}" span { class: "kpi-of", {format!(" / {}", portfolio.total_targets)} } }
                    svg { class: "bar kpi-mark", view_box: "0 0 100 6", preserve_aspect_ratio: "none", "aria-hidden": "true",
                        rect { class: "track", x: "0", y: "0", width: "100", height: "6", rx: "3" }
                        rect { class: "grow", x: "0", y: "0", width: "{observed * 100 / total}", height: "6", rx: "3" }
                    }
                }
                p { class: "kpi-note", {fill(Words::KpiObservedNote.get(l), &[("missing", &portfolio.total_targets.saturating_sub(observed).to_string())])} }
            }
            div { class: "card kpi",
                p { class: "kpi-label", {Words::KpiRiskPoints.get(l)} }
                div { class: "kpi-row", p { class: "kpi-value", {format!("{:.1}", portfolio.risk_points)} } }
                p { class: "kpi-note", {Words::KpiRiskNote.get(l)} }
            }
            div { class: "card kpi",
                p { class: "kpi-label", {Words::KpiCritical.get(l)} }
                div { class: "kpi-row",
                    p { class: if portfolio.open_critical_count > 0 { "kpi-value late" } else { "kpi-value" }, "{portfolio.open_critical_count}" }
                    if portfolio.open_kev_count > 0 {
                        span { class: "tag severity-critical", {fill(Words::KpiKev.get(l), &[("count", &portfolio.open_kev_count.to_string())])} }
                    }
                }
                p { class: "kpi-note", {fill(Words::KpiHighNote.get(l), &[("high", &portfolio.open_high_count.to_string())])} }
            }
            div { class: "card kpi",
                p { class: "kpi-label", {Words::PostureOverdue.get(l)} }
                div { class: "kpi-row", p { class: "kpi-value", "{portfolio.overdue_count}" } }
                p { class: "kpi-note", {fill(Words::KpiLicenceNote.get(l), &[("count", &portfolio.license_violation_count.to_string())])} }
            }
        }
    }
}

/// One card a target, weakest first and the unobserved last: its grade as a badge, its score out of 100 and
/// as a bar, its open critical and high issues — the score written beside its colour. Chips narrow the cards to
/// one grade; a target's name opens its scorecard.
#[component]
pub fn TargetScores(
    lang: Lang,
    rows: Vec<TargetMaturityScore>,
    on_open: EventHandler<ScanTarget>,
) -> Element {
    let l = lang;
    let mut only = use_signal(|| None::<SecurityGrade>);
    let mut rows = rows;
    rows.sort_by_key(|r| {
        (
            r.security_score.is_none(),
            r.security_score,
            r.target_name.clone(),
        )
    });
    let mut grades: Vec<(SecurityGrade, usize)> = Vec::new();
    for row in &rows {
        match grades.iter_mut().find(|(g, _)| *g == row.maturity_grade) {
            Some((_, n)) => *n += 1,
            None => grades.push((row.maturity_grade, 1)),
        }
    }
    let total = rows.len();
    rsx! {
        if !rows.is_empty() {
            div { class: "card-head",
                h2 { {Words::ScoreTargetsTitle.get(l)} }
                span { class: "hint", {Words::ScoreOpenHint.get(l)} }
            }
            div { class: "chips", role: "group", "aria-label": Words::ScoreTargetsTitle.get(l),
                button { r#type: "button", class: "chip", "aria-pressed": if only().is_none() { "true" } else { "false" },
                    onclick: move |_| only.set(None),
                    {fill(Words::FilterAll.get(l), &[("count", &total.to_string())])} }
                for (grade, count) in grades {
                    button { key: "{grade}", r#type: "button", class: "chip {grade_class(grade)}",
                        "aria-pressed": if only() == Some(grade) { "true" } else { "false" },
                        onclick: move |_| only.set(Some(grade)),
                        {words::grade(l, grade)} " " strong { "{count}" } }
                }
            }
            div { class: "target-scores",
                for row in rows.into_iter().filter(|r| only().is_none_or(|g| g == r.maturity_grade)) {
                    div { key: "{row.target_kind.wire_name()}-{row.target_id}",
                        class: if row.security_score.is_some() { "card target-score" } else { "card target-score unobserved" },
                        div { class: "target-score-head",
                            span { class: "grade-badge {grade_class(row.maturity_grade)}", "aria-hidden": "true",
                                {if row.security_score.is_some() { row.maturity_grade.label() } else { "\u{2014}" }} }
                            div { class: "target-score-name",
                                button { r#type: "button", class: "link", title: "{row.target_name}",
                                    onclick: { let target = scan_target(&row); move |_| on_open.call(target) },
                                    {super::targets::short_image(&row.target_name)} }
                                small { {kind_word(l, row.target_kind)} " \u{b7} " {words::grade(l, row.maturity_grade)} }
                            }
                            span { class: "target-score-value",
                                match row.security_score {
                                    Some(score) => rsx! { "{score}" small { "/100" } },
                                    None => rsx! { small { {Words::ScoreNoScore.get(l)} } },
                                }
                            }
                        }
                        svg { class: "bar", view_box: "0 0 100 6", preserve_aspect_ratio: "none", "aria-hidden": "true",
                            rect { class: "track", x: "0", y: "0", width: "100", height: "6", rx: "3" }
                            rect { class: "{grade_class(row.maturity_grade)}", x: "0", y: "0", height: "6", rx: "3",
                                width: "{row.security_score.unwrap_or(0).clamp(0, 100)}" }
                        }
                        p { class: "kpi-note",
                            if row.security_score.is_some() {
                                {fill(Words::ScoreTargetCounts.get(l), &[
                                    ("critical", &row.open_critical.to_string()),
                                    ("high", &row.open_high.to_string()),
                                ])}
                            } else {
                                {Words::ScoreUnobservedNote.get(l)}
                            }
                        }
                    }
                }
            }
        }
    }
}

/// The weakest card among `targets`, by the ranking: the scope reads as its weakest target, as the estate has no
/// grade of its own.
fn weakest(
    ranking: &[TargetMaturityScore],
    targets: impl Iterator<Item = (vectispire_contracts::target::TargetKind, i64)>,
) -> Option<&TargetMaturityScore> {
    let wanted: Vec<_> = targets.collect();
    ranking
        .iter()
        .filter(|r| r.security_score.is_some() && wanted.contains(&(r.target_kind, r.target_id)))
        .min_by_key(|r| r.security_score)
}

fn project_targets(
    project: &vectispire_contracts::solution_tree::ProjectNode,
) -> Vec<(vectispire_contracts::target::TargetKind, i64)> {
    use vectispire_contracts::target::TargetKind;
    project
        .repositories
        .iter()
        .map(|r| (TargetKind::Repository, r.id))
        .chain(
            project
                .containers
                .iter()
                .map(|c| (TargetKind::Container, c.id)),
        )
        .collect()
}

/// One row of the scope tree: a name leading to its compliance, its weakest target's grade and score.
fn scope_row(
    lang: Lang,
    to: Route,
    name: &str,
    nested: bool,
    weakest: Option<&TargetMaturityScore>,
    critical: i64,
) -> Element {
    let l = lang;
    rsx! {
        li { class: if nested { "scope-row nested" } else { "scope-row" },
            span { class: "ranking-label", title: "{name}", Link { to, "{name}" } }
            match weakest {
                Some(w) => rsx! {
                    span { class: "grade-badge small {grade_class(w.maturity_grade)}", "aria-hidden": "true", {w.maturity_grade.label()} }
                    span { class: "num", {format!("{}/100", w.security_score.unwrap_or(0))} }
                },
                None => rsx! { span {} span { class: "num muted", {Words::Dash.get(l)} } },
            }
            span { class: if critical > 0 { "num late" } else { "num muted" }, {fill(Words::ScopeCritical.get(l), &[("count", &critical.to_string())])} }
        }
    }
}

/// The solutions and their projects, each with its weakest target's grade — a pure component.
#[component]
pub fn ScopeTree(
    lang: Lang,
    tree: vectispire_contracts::solution_tree::SolutionTree,
    ranking: Vec<TargetMaturityScore>,
) -> Element {
    let l = lang;
    rsx! {
        div { class: "card scope-tree",
            div { class: "card-head",
                h2 { {Words::SimulationScopes.get(l)} }
                span { class: "hint", {Words::ScopesWeakest.get(l)} }
            }
            if tree.solutions.is_empty() { p { class: "empty", {Words::Nothing.get(l)} } }
            ul {
                for solution in tree.solutions.iter() {
                    {
                        let all: Vec<_> = solution.projects.iter().flat_map(project_targets).collect();
                        rsx! {
                            {scope_row(l, Route::SolutionCompliance { id: solution.id }, &solution.name, false,
                                weakest(&ranking, all.into_iter()), solution.open_issues.critical)}
                            for project in solution.projects.iter() {
                                {scope_row(l, Route::ProjectCompliance { id: project.id }, &project.name, true,
                                    weakest(&ranking, project_targets(project).into_iter()), project.open_issues.critical)}
                            }
                        }
                    }
                }
            }
        }
    }
}

/// The maturity ranking, weakest first — a target with no score yet last —: each target's grade as a badge,
/// its score as a bar, its risk points, what it has open, what it closed and how fast — a pure component.
/// `on_open`, when given, makes each name open the target's scorecard.
#[component]
pub fn Scoreboard(
    lang: Lang,
    rows: Vec<TargetMaturityScore>,
    #[props(default)] on_open: Option<EventHandler<ScanTarget>>,
) -> Element {
    let l = lang;
    let dash = Words::Dash.get(l);
    let mut weakest_first = rows;
    weakest_first.sort_by_key(|row| (row.security_score.is_none(), row.security_score));
    let table = use_table();
    let total = weakest_first.len();
    let rows = table.arrange(&weakest_first, |row, column| match column {
        "target" => SortKey::text(&row.target_name),
        "risk" => SortKey::decimal(row.risk_points),
        "resolved" => SortKey::number(i64::try_from(row.total_resolved).ok()),
        "mttr" => SortKey::decimal(row.target_mttr_days),
        _ => SortKey::number(row.security_score),
    });
    rsx! {
        div { class: "table-scroll", tabindex: "0", role: "region", aria_label: Words::ScoreboardTitle.get(l),
        table { class: "maturity",
            thead { tr {
                th { class: "grade-col", span { class: "visually-hidden", {Words::ColGrade.get(l)} } }
                SortHeader { table, column: "target", label: Words::ColTarget.get(l) }
                SortHeader { table, column: "score", label: Words::ColScore.get(l), class: "score" }
                SortHeader { table, column: "risk", label: Words::ColRiskPoints.get(l), class: "num" }
                th { {Words::PostureColOpen.get(l)} }
                SortHeader { table, column: "resolved", label: Words::ColResolved.get(l), class: "num" }
                SortHeader { table, column: "mttr", label: Words::ColMttr.get(l), class: "num" }
            } }
            tbody {
                for row in rows.iter() {
                    tr { key: "{row.target_kind.wire_name()}-{row.target_id}",
                        td { class: "grade-col",
                            span { class: "grade-badge small {grade_class(row.maturity_grade)}", "aria-hidden": "true",
                                {if row.security_score.is_some() { row.maturity_grade.label() } else { "\u{2014}" }} }
                            span { class: "visually-hidden", {words::grade(l, row.maturity_grade)} } }
                        td { class: "what",
                            match on_open {
                                Some(open) => {
                                    let target = scan_target(row);
                                    rsx! { button { r#type: "button", class: "link-button", title: "{row.target_name}", onclick: move |_| open.call(target), {super::targets::short_image(&row.target_name)} } }
                                }
                                None => rsx! { strong { title: "{row.target_name}", {super::targets::short_image(&row.target_name)} } },
                            }
                            small { class: "muted", {kind_word(l, row.target_kind)} } }
                        td { class: "score",
                            match row.security_score {
                                Some(score) => rsx! {
                                    span { class: "score-cell",
                                        svg { class: "bar", view_box: "0 0 100 6", preserve_aspect_ratio: "none", "aria-hidden": "true",
                                            rect { class: "track", x: "0", y: "0", width: "100", height: "6", rx: "3" }
                                            rect { class: "{grade_class(row.maturity_grade)}", x: "0", y: "0", height: "6", rx: "3", width: "{score.clamp(0, 100)}" } }
                                        span { class: "num", "{score}" } }
                                },
                                None => rsx! { span { class: "muted", {Words::ScoreNoScore.get(l)} } },
                            } }
                        td { class: "num", {row.risk_points.map_or_else(|| dash.to_owned(), |p| format!("{p:.1}"))} }
                        td { class: "open",
                            if row.open_critical > 0 {
                                span { class: "tag severity-critical", {fill(Words::PostureOpenCritical.get(l), &[("count", &row.open_critical.to_string())])} } }
                            if row.open_high > 0 {
                                span { class: "tag severity-high", {fill(Words::PostureOpenHigh.get(l), &[("count", &row.open_high.to_string())])} } }
                            if row.open_critical == 0 && row.open_high == 0 { span { class: "muted", "\u{2014}" } } }
                        td { class: "num", "{row.total_resolved}" }
                        td { class: if row.target_mttr_days.is_some() { "num" } else { "num muted" },
                            {row.target_mttr_days.map_or_else(|| dash.to_owned(), |d| format!("{d:.1}"))} }
                    }
                }
            }
        }
        }
        TablePager { lang: l, table, total }
    }
}

/// The window's days: what was found and what was resolved as bars, the open backlog as a line, on one scale —
/// said in words beside it, for whoever does not see it.
#[component]
pub fn PostureDays(
    lang: Lang,
    analytics: vectispire_contracts::posture::analytics::PostureTrendAnalytics,
) -> Element {
    let l = lang;
    let points = &analytics.daily_series;
    let width = points.len().max(1) * 10;
    let top = points
        .iter()
        .map(|p| p.open_backlog.max(p.newly_discovered).max(p.newly_resolved))
        .max()
        .unwrap_or(0)
        .max(1);
    let y = |value: u64| 100 - value * 92 / top;
    let line = points
        .iter()
        .enumerate()
        .map(|(i, p)| format!("{},{}", i * 10 + 5, y(p.open_backlog)))
        .collect::<Vec<_>>()
        .join(" ");
    let from = points.first().map_or(0, |p| p.open_backlog);
    let to = points.last().map_or(0, |p| p.open_backlog);
    let said = fill(
        Words::PostureChartSaid.get(l),
        &[
            ("opened", &analytics.total_opened_in_window.to_string()),
            ("resolved", &analytics.total_resolved_in_window.to_string()),
            ("days", &analytics.window_days.to_string()),
            ("from", &from.to_string()),
            ("to", &to.to_string()),
        ],
    );
    rsx! {
        svg { class: "posture-days", view_box: "0 0 {width} 100", preserve_aspect_ratio: "none", role: "img", "aria-label": "{said}",
            line { class: "axis", x1: "0", y1: "100", x2: "{width}", y2: "100" }
            for (i, point) in points.iter().enumerate() {
                if point.newly_discovered > 0 {
                    rect { key: "o{i}", class: "opened", x: "{i * 10 + 1}", y: "{y(point.newly_discovered)}", width: "4",
                        height: "{100 - y(point.newly_discovered)}" }
                }
                if point.newly_resolved > 0 {
                    rect { key: "r{i}", class: "resolved", x: "{i * 10 + 5}", y: "{y(point.newly_resolved)}", width: "4",
                        height: "{100 - y(point.newly_resolved)}" }
                }
            }
            polyline { class: "backlog", points: "{line}" }
        }
        ul { class: "legend",
            li { span { class: "swatch opened" } {Words::PostureOpened.get(l)} }
            li { span { class: "swatch resolved" } {Words::PostureResolved.get(l)} }
            li { span { class: "swatch backlog" } {Words::PostureBacklog.get(l)} }
        }
    }
}

/// How long each severity took to resolve over the window, as bars on one scale; a severity nothing of which
/// was resolved reads a dash, never a zero — nothing resolved is no speed.
#[component]
pub fn MttrBySeverity(
    lang: Lang,
    mttr: std::collections::BTreeMap<String, Option<f64>>,
) -> Element {
    use vectispire_contracts::issue::Severity;
    let l = lang;
    let order = [
        ("CRITICAL", Severity::Critical),
        ("HIGH", Severity::High),
        ("MEDIUM", Severity::Medium),
        ("LOW", Severity::Low),
    ];
    let top = mttr
        .values()
        .flatten()
        .fold(0.0_f64, |a, b| a.max(*b))
        .max(f64::EPSILON);
    rsx! {
        ul { class: "mttr-bars",
            for (key, severity) in order {
                li { key: "{key}",
                    span { span { class: "tag severity-{severity}", {super::words::severity(l, Some(&severity.to_string()))} } }
                    svg { class: "bar", view_box: "0 0 100 6", preserve_aspect_ratio: "none", "aria-hidden": "true",
                        rect { class: "track", x: "0", y: "0", width: "100", height: "6", rx: "3" }
                        if let Some(days) = mttr.get(key).copied().flatten() {
                            rect { class: "grow", x: "0", y: "0", height: "6", rx: "3",
                                width: "{((days / top) * 100.0).round().clamp(1.0, 100.0)}" }
                        }
                    }
                    match mttr.get(key).copied().flatten() {
                        Some(days) => rsx! { span { class: "num", {fill(Words::PostureDays.get(l), &[("days", &format!("{days:.1}"))])} } },
                        None => rsx! { span { class: "num muted", "\u{2014}" } },
                    }
                }
            }
        }
        p { class: "kpi-note", {Words::PostureMttrNone.get(l)} }
    }
}

#[component]
pub fn PostureAnalytics() -> Element {
    let l = use_lang()();
    let mut days = use_signal(|| 30_u32);
    let analytics = use_api(move |api, token| {
        let days = days();
        async move { api.posture_analytics(&token, days).await }
    });
    let mut chosen = use_signal(|| None::<ScanTarget>);
    let card = use_api_when(move |api, token| {
        chosen().map(|target| async move { api.scorecard(&token, target).await })
    });
    rsx! {
        section { class: "posture",
            div { class: "page-head",
                div {
                    h1 { {Words::AnalyticsTitle.get(l)} }
                    p { class: "subtitle", {Words::PostureSubtitle.get(l)} }
                }
                div { class: "segmented text", role: "group", aria_label: Words::TrendWindow.get(l),
                    for choice in [30_u32, 90, 365] {
                        button { key: "{choice}", r#type: "button",
                            aria_pressed: if days() == choice { "true" } else { "false" },
                            onclick: move |_| days.set(choice),
                            {fill(Words::TrendDays.get(l), &[("days", &choice.to_string())])} }
                    }
                }
            }
            {Loaded::of(l, analytics).show(|a| {
                let window = fill(Words::PostureOverDays.get(l), &[("days", &a.window_days.to_string())]);
                let rate = a.net_resolution_rate_percentage.clamp(0.0, 100.0);
                let tint = if rate >= 100.0 { "grow bar-ok" } else if rate >= 50.0 { "grow bar-medium" } else { "grow bar-critical" };
                rsx! {
                    div { class: "kpis",
                        div { class: "card kpi",
                            p { class: "kpi-label", {Words::PostureOpened.get(l)} }
                            p { class: if a.total_opened_in_window > 0 { "kpi-value danger-ink" } else { "kpi-value" }, "{a.total_opened_in_window}" }
                            p { class: "kpi-note", "{window}" } }
                        div { class: "card kpi",
                            p { class: "kpi-label", {Words::PostureResolved.get(l)} }
                            p { class: "kpi-value ok-ink", "{a.total_resolved_in_window}" }
                            p { class: "kpi-note", "{window}" } }
                        div { class: "card kpi",
                            p { class: "kpi-label", {Words::PostureNetRate.get(l)} }
                            p { class: "kpi-value", {format!("{:.1} %", a.net_resolution_rate_percentage)} }
                            svg { class: "bar", view_box: "0 0 100 6", preserve_aspect_ratio: "none", "aria-hidden": "true",
                                rect { class: "track", x: "0", y: "0", width: "100", height: "6", rx: "3" }
                                rect { class: tint, x: "0", y: "0", height: "6", rx: "3", width: "{rate.round()}" } } }
                        div { class: "card kpi",
                            p { class: "kpi-label", "MTTR" }
                            p { class: "kpi-value",
                                match a.overall_mttr_days {
                                    Some(d) => rsx! { {format!("{d:.1}")} span { class: "kpi-of", " " {Words::PostureDaysUnit.get(l)} } },
                                    None => rsx! { span { class: "muted", "\u{2014}" } },
                                } }
                            p { class: "kpi-note", {fill(Words::PostureOverResolutions.get(l), &[("count", &a.total_resolved_in_window.to_string())])} } }
                    }
                    div { class: "posture-pair",
                        div { class: "card",
                            div { class: "card-head", h2 { {Words::PostureByDay.get(l)} } }
                            PostureDays { lang: l, analytics: a.clone() } }
                        div { class: "card",
                            div { class: "card-head", h2 { {Words::PostureMttrTitle.get(l)} } }
                            MttrBySeverity { lang: l, mttr: a.mttr_by_severity.clone() } }
                    }
                    div { class: "card-head ranking-head",
                        h2 { {Words::ScoreboardTitle.get(l)} }
                        span { class: "hint", {Words::PostureRankingHint.get(l)} } }
                    Scoreboard { lang: l, rows: a.target_scoreboard.clone(), on_open: move |target| chosen.set(Some(target)) }
                }
            })}
            if chosen().is_some() {
                {Loaded::asked(l, card).show(|card| rsx! {
                    ScorecardDrawer { lang: l, card: card.clone(), on_close: move |()| chosen.set(None) }
                })}
            }
        }
    }
}

/// The simulation's two columns per target and per scope — a pure component.
#[component]
pub fn SimulationTable(lang: Lang, simulation: ScoreSimulation) -> Element {
    let l = lang;
    let dash = Words::Dash.get(l);
    let score = move |s: Option<i64>| s.map_or_else(|| dash.to_owned(), |s| s.to_string());
    rsx! {
        table {
            thead { tr {
                th { {Words::ColTarget.get(l)} }
                th { {Words::SimulationCurrent.get(l)} }
                th { {Words::SimulationCandidate.get(l)} }
                th { {Words::ColRiskPoints.get(l)} }
            } }
            tbody {
                for row in simulation.targets.iter() {
                    tr { key: "{row.target_kind}-{row.target_id}",
                        td { title: "{row.target_name}", "{row.target_name}" }
                        td { {words::grade(l, row.current_grade)} " " {score(row.current_score)} }
                        td { {words::grade(l, row.candidate_grade)} " " {score(row.candidate_score)} }
                        td { {row.candidate_risk_points.map_or_else(|| dash.to_owned(), |p| format!("{p:.1}"))} }
                    }
                }
            }
        }
        h3 { {Words::SimulationScopes.get(l)} }
        table {
            thead { tr {
                th { {Words::ColTarget.get(l)} }
                th { {Words::SimulationCurrent.get(l)} }
                th { {Words::SimulationCandidate.get(l)} }
                th { {Words::SimulationWeakest.get(l)} }
            } }
            tbody {
                for row in simulation.scopes.iter() {
                    tr { key: "{row.kind}-{row.id}",
                        td { title: "{row.name}", "{row.name}" if row.partial { " (" {Words::SimulationPartial.get(l)} ")" } }
                        td { {words::grade(l, row.current_grade)} " " {score(row.current_score)} }
                        td { {words::grade(l, row.candidate_grade)} " " {score(row.candidate_score)} }
                        td { {words::grade(l, row.weakest_grade)} " " {score(row.weakest_score)} }
                    }
                }
            }
        }
    }
}

/// A weight typed by an administrator: empty is the production one; anything unreadable is sent as is
/// for the server to refuse in words.
fn weight(text: &str) -> Option<f64> {
    let text = text.trim();
    if text.is_empty() {
        None
    } else {
        Some(text.parse().unwrap_or(f64::NAN))
    }
}

#[component]
pub fn Scorecards() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session());
    let administers = session().is_some_and(|s| s.can_administer());
    let portfolio = use_api(move |api, token| async move { api.portfolio(&token).await });
    let mut fields = use_signal(|| [const { String::new() }; 7]);
    let mut simulated = use_signal(|| None::<Result<ScoreSimulation, String>>);
    let run = {
        let api = api.clone();
        move |event: FormEvent| {
            event.prevent_default();
            let api = api.clone();
            let f = fields();
            let query = SimulationQuery {
                exploited: weight(&f[0]),
                critical: weight(&f[1]),
                high: weight(&f[2]),
                medium: weight(&f[3]),
                low: weight(&f[4]),
                licence: weight(&f[5]),
                k: weight(&f[6]),
            };
            spawn(async move {
                let answer = api.simulation(&token(), &query).await;
                simulated.set(Some(answer.map_err(|failure| failure_text(l, &failure))));
            });
        }
    };
    let tree = use_api(move |api, token| async move { api.solution_tree(&token).await });
    // The maturity ranking carries each target's card grade and score; its window only shapes the curves.
    let ranking = use_api(move |api, token| async move { api.posture_analytics(&token, 30).await });
    let names = [
        "exploited",
        "critical",
        "high",
        "medium",
        "low",
        "licence",
        "k",
    ];
    let mut chosen = use_signal(|| None::<ScanTarget>);
    let card = use_api_when(move |api, token| {
        chosen().map(|target| async move { api.scorecard(&token, target).await })
    });
    let scores = ranking
        .loaded()
        .map(|a| a.target_scoreboard)
        .unwrap_or_default();
    rsx! {
        section {
            div { class: "page-head",
                div {
                    h1 { {Words::ScorecardsTitle.get(l)} }
                    p { class: "subtitle", {Words::ScorecardsSubtitle.get(l)} }
                }
            }
            {Loaded::of(l, portfolio).show(|portfolio| rsx! {
                PortfolioFigures { lang: l, portfolio: portfolio.clone() }
                div { class: "card wide-card",
                    div { class: "card-head", h2 { {Words::GradesTitle.get(l)} } }
                    GradeDistribution { lang: l, portfolio: portfolio.clone() }
                }
            })}
            if chosen().is_some() {
                {Loaded::asked(l, card).show(|card| rsx! {
                    ScorecardDrawer { lang: l, card: card.clone(), on_close: move |()| chosen.set(None) }
                })}
            }
            {Loaded::of(l, ranking).show(|analytics| rsx! {
                TargetScores { lang: l, rows: analytics.target_scoreboard.clone(), on_open: move |target| chosen.set(Some(target)) }
            })}
            div { class: "scorecards-foot",
                {Loaded::of(l, tree).show(|tree| rsx! { ScopeTree { lang: l, tree: tree.clone(), ranking: scores.clone() } })}
                if administers {
                    details { class: "card simulation",
                        summary { h2 { {Words::SimulationTitle.get(l)} } }
                        p { class: "hint", {Words::SimulationHint.get(l)} }
                        form { class: "weights", onsubmit: run,
                            for (i, name) in names.iter().enumerate() {
                                label { key: "{name}", "{name}"
                                    input { r#type: "text", inputmode: "decimal", value: "{fields()[i]}",
                                        oninput: move |e| fields.with_mut(|f| f[i] = e.value()) }
                                }
                            }
                            button { r#type: "submit", {Words::SimulationRun.get(l)} }
                        }
                        {answered(simulated().as_ref(), |simulation| rsx! { SimulationTable { lang: l, simulation: simulation.clone() } })}
                    }
                }
            }
        }
    }
}

/// A project's or a solution's compliance and score: its name with what it is and how many targets it
/// covers — partial said as a warning —, its scorecard beside its frameworks to choose from, the chosen
/// framework's controls, then each target's line — a pure component.
#[component]
pub fn ScopeCompliancePanel(lang: Lang, scope: ScopeCompliance) -> Element {
    let l = lang;
    let first = scope
        .compliance
        .evaluations
        .first()
        .map_or(vectispire_contracts::compliance::Framework::Nis2, |e| {
            e.framework
        });
    let mut chosen = use_signal(move || first);
    let selected = scope
        .compliance
        .evaluations
        .iter()
        .find(|e| e.framework == chosen())
        .cloned();
    let kind = match scope.kind {
        ScopeKind::Project => Words::ScopeKindProject.get(l),
        ScopeKind::Solution => Words::ScopeKindSolution.get(l),
    };
    rsx! {
        div { class: "page-head",
            div {
                p { class: "back", RouteLink { to: Route::Solutions {}, "\u{2190} " {crate::i18n::Text::MenuSolutions.get(l)} } }
                h1 { "{scope.name}" }
                p { class: "subtitle",
                    span { class: "tag", "{kind}" } " "
                    {fill(Words::ScopeWhole.get(l), &[("count", &scope.target_count.to_string())])}
                    " \u{b7} " {Words::ScopeSubtitle.get(l)} }
            }
        }
        if scope.partial {
            p { class: "warning", {fill(Words::ScopePartial.get(l), &[("count", &scope.target_count.to_string())])} }
        }
        div { class: "scope-grid",
            div { class: "card", ScorecardPanel { lang: l, card: scope.scorecard.clone() } }
            div { class: "card scope-frameworks",
                div { class: "card-head", h2 { {Words::ScopeFrameworks.get(l)} } }
                FrameworkPicker { lang: l, evaluations: scope.compliance.evaluations.clone(), chosen: chosen(),
                    on_choose: move |framework| chosen.set(framework) }
            }
        }
        if let Some(evaluation) = selected {
            FrameworkControls { key: "{evaluation.framework.wire_name()}", lang: l, evaluation }
        }
        section { class: "card",
            div { class: "card-head", h2 { {crate::i18n::Text::ComplianceMatrixByTarget.get(l)} } }
            ComplianceMatrix { lang: l, rows: scope.compliance.targets.clone() }
        }
    }
}

fn scope_page(kind: ScopeKind, id: i64) -> Element {
    let l = use_lang()();
    let scope =
        use_api(move |api, token| async move { api.scope_compliance(&token, kind, id).await });
    let route = match kind {
        ScopeKind::Project => Route::ProjectCompliance { id },
        ScopeKind::Solution => Route::SolutionCompliance { id },
    };
    crate::page::use_subject(route, scope.loaded().map(|s| s.name));
    rsx! {
        section { class: "scope-compliance",
            {Loaded::of(l, scope).show(|scope| rsx! { ScopeCompliancePanel { lang: l, scope: scope.clone() } })}
        }
    }
}

#[component]
pub fn ProjectCompliance(id: i64) -> Element {
    scope_page(ScopeKind::Project, id)
}

#[component]
pub fn SolutionCompliance(id: i64) -> Element {
    scope_page(ScopeKind::Solution, id)
}
