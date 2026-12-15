//! The pure components of a project's reports, a repository's imports and badge, the OWASP weekly view, the
//! surface's filters and the attack paths render in both languages with no browser (`dioxus-ssr`): a run's
//! state, reason and provenance in the reader's words, a withdrawn document said as such, what CI deposited
//! with what nothing verifies, a badge only whoever triages may publish, a week's figures and a reconstructed
//! week marked, a filter matching nothing said rather than shown empty, and the critical paths kept alone.

#![allow(clippy::expect_used)]

use dioxus::prelude::*;
use serde_json::json;
use std::collections::BTreeMap;
use vectispire_domain::api_inventory::EndpointView;
use vectispire_domain::attack_paths::AttackPathGraph;
use vectispire_domain::imports::views::{
    CoverageImportView, SarifImportView, TestReportImportView,
};
use vectispire_domain::owasp::weekly::{self, Flow};
use vectispire_domain::report_plugins::ReportPluginActivationView;
use vectispire_domain::report_runs::RunView;
use vectispire_domain::scorecard::BadgeState;
use vectispire_kernel::instant::Instant;
use vectispire_ui::clipboard::CopyOutcome;
use vectispire_ui::i18n::Lang;
use vectispire_ui::pages::{
    AttackPathCard, BadgeView, CiPlatform, CicdView, EndpointFilter, EndpointFilterBar,
    ImportsView, POLL_MILLIS, ReportRunsTable, RunsFollow, WeeklyView, critical_nodes,
    filter_endpoints, run_changes, under_way,
};

fn at(text: &str) -> Instant {
    Instant::parse(text).expect("instant")
}

fn from<T: serde::de::DeserializeOwned>(value: serde_json::Value) -> T {
    serde_json::from_value(value).expect("shape")
}

fn run(id: i64, state: &str, reason: Option<&str>, withdrawn: bool) -> RunView {
    from(json!({
        "id": id, "projectId": 4, "projectName": "Checkout", "pluginId": "acme-report",
        "state": state, "reason": reason, "detail": null,
        "requestedAt": "2026-12-01T10:00:00Z", "requestedBy": "alice",
        "startedAt": null, "exportedAt": null, "finishedAt": null,
        "manifestDigest": "sha256:m", "imageDigest": "sha256:i",
        "signerIdentity": "https://ci.example/release", "signerIssuer": null, "signerKeySha256": null,
        "exportSchemaVersion": "1", "exportSha256": "e", "exportSize": 2048, "exitCode": null,
        "outputSize": if state == "produced" { json!(3_145_728) } else { json!(null) },
        "outputSha256": null, "productVersion": null,
        "outputMediaType": if state == "produced" { json!("application/pdf") } else { json!(null) },
        "signingKeyId": null, "packageSha256": null,
        "withdrawnAt": if withdrawn { json!("2026-12-02T09:00:00Z") } else { json!(null) },
        "withdrawnBy": if withdrawn { json!("bob") } else { json!(null) },
        "withdrawalJustification": if withdrawn { json!("wrong scope") } else { json!(null) },
    }))
}

fn activation() -> ReportPluginActivationView {
    from(json!({
        "id": 1, "pluginId": "acme-report", "pluginName": "Acme <b>report</b>", "projectId": 4,
        "activatedAt": "2026-11-30T10:00:00Z", "activatedBy": "carol",
    }))
}

fn coverage() -> CoverageImportView {
    from(json!({
        "id": 1, "sourceId": 2, "sourceSlug": "ci-main", "repoId": 3, "format": "cobertura",
        "toolVersion": null, "linesCovered": 50, "linesTotal": 200,
        "branchesCovered": null, "branchesTotal": null,
        "commit": "abc123", "branch": "main", "documentSha256": "d",
        "importedAt": "2026-12-01T10:00:00Z", "importedBy": "ci", "apiKeyId": "k", "packagesState": "too_many",
    }))
}

fn sarif() -> SarifImportView {
    from(json!({
        "id": 9, "sourceId": 2, "sourceSlug": "ci-main", "repoId": 3, "tools": ["semgrep"], "toolKeys": null,
        "documentSha256": "f00d", "resultsCount": 7, "createdCount": 3, "resolvedCount": 1, "reopenedCount": 0,
        "importedAt": "2026-12-01T10:00:00Z", "importedBy": "ci", "apiKeyId": "k",
    }))
}

fn endpoint(id: i64, method: &str, path: &str) -> EndpointView {
    from(json!({
        "id": id, "scanId": 1, "repositoryId": 1, "method": method, "path": path, "authRequired": false,
        "authType": null, "visibility": "PUBLIC", "filePath": null, "lineNumber": null, "framework": null,
        "operationId": null, "summary": null, "tags": null, "shadowStatus": "DOCUMENTED",
        "createdAt": "2026-12-01T10:00:00Z",
    }))
}

fn graph() -> AttackPathGraph {
    from(json!({
        "targetId": 3, "targetName": "shop", "totalPaths": 2, "criticalExploitablePaths": 1, "riskScore": 80,
        "nodes": [
            {"id": "ingress-ext", "label": "Internet", "type": "INTERNET_INGRESS", "severity": "INFO",
             "exploitable": true, "note": "PUBLIC_INGRESS", "metadata": {}},
            {"id": "ep-1", "label": "POST /pay", "type": "API_ENDPOINT", "severity": "HIGH",
             "exploitable": true, "note": "UNAUTHENTICATED_ROUTE", "metadata": {"file": "pay.rs"}},
            {"id": "ep-2", "label": "GET /health", "type": "API_ENDPOINT", "severity": "LOW",
             "exploitable": false, "note": "AUTHENTICATED_PUBLIC_ROUTE", "metadata": {}},
        ],
        "edges": [],
        "attackPaths": [
            {"id": "p1", "scenario": "UNAUTH_RCE_CHAIN",
             "params": {"method": "POST", "path": "/pay", "identifier": "CVE-1", "package": "lib"},
             "riskLevel": "CRITICAL", "directlyExploitable": true, "nodeIds": ["ingress-ext", "ep-1"]},
            {"id": "p2", "scenario": "NO_CRITICAL_PATH", "params": {},
             "riskLevel": "LOW", "directlyExploitable": false, "nodeIds": []},
        ],
    }))
}

#[component]
fn Host(lang: Lang, screen: &'static str) -> Element {
    let l = lang;
    match screen {
        "runs" => rsx! {
            ReportRunsTable { lang: l,
                runs: vec![run(1, "produced", None, false), run(2, "refused", Some("unsigned"), false), run(3, "produced", None, true)],
                activations: vec![activation()], busy: None, on_download: |_| {} }
        },
        "imports" => {
            rsx! { ImportsView { lang: l, coverage: vec![coverage()], tests: Vec::<TestReportImportView>::new(), sarif: vec![sarif()] } }
        }
        "badge-reader" => rsx! {
            BadgeView { lang: l, state: BadgeState { published: false, token: None, url: None },
                may_change: false, busy: false, copied: None, on_publish: |()| {}, on_revoke: |()| {}, on_copy: |_| {} }
        },
        "badge-published" => rsx! {
            BadgeView { lang: l, state: BadgeState { published: true, token: Some("t".into()), url: Some("/api/v1/scorecards/badges/t.svg".into()) },
                may_change: true, busy: false, copied: None, on_publish: |()| {}, on_revoke: |()| {}, on_copy: |_| {} }
        },
        "badge-copy-refused" => rsx! {
            BadgeView { lang: l, state: BadgeState { published: true, token: Some("t".into()), url: Some("/api/v1/scorecards/badges/t.svg".into()) },
                may_change: true, busy: false, copied: Some(CopyOutcome::Refused), on_publish: |()| {}, on_revoke: |()| {}, on_copy: |_| {} }
        },
        "badge-copied" => rsx! {
            BadgeView { lang: l, state: BadgeState { published: true, token: Some("t".into()), url: Some("/api/v1/scorecards/badges/t.svg".into()) },
                may_change: true, busy: false, copied: Some(CopyOutcome::Done), on_publish: |()| {}, on_revoke: |()| {}, on_copy: |_| {} }
        },
        "cicd-idle" => rsx! {
            CicdView { lang: l, repository: 7, name: "payments", tab: CiPlatform::GitLab, copied: None,
                on_tab: |_| {}, on_copy: |_| {}, on_close: |()| {} }
        },
        "cicd-copied" => rsx! {
            CicdView { lang: l, repository: 7, name: "payments", tab: CiPlatform::GitLab, copied: Some(CopyOutcome::Done),
                on_tab: |_| {}, on_copy: |_| {}, on_close: |()| {} }
        },
        "cicd-refused" => rsx! {
            CicdView { lang: l, repository: 7, name: "payments", tab: CiPlatform::GitLab, copied: Some(CopyOutcome::Refused),
                on_tab: |_| {}, on_copy: |_| {}, on_close: |()| {} }
        },
        "filter-none" => {
            let filter = EndpointFilter {
                search: "nothing-like-this".into(),
                ..EndpointFilter::default()
            };
            rsx! { EndpointFilterBar { lang: l, filter, shown: 0, total: 2, on_change: |_| {} } }
        }
        "paths-critical" => {
            rsx! { AttackPathCard { lang: l, graph: graph(), critical_only: true } }
        }
        "paths-all" => rsx! { AttackPathCard { lang: l, graph: graph() } },
        _ => {
            let monday = at("2026-06-01T00:00:00Z");
            let recorded = weekly::StateCount {
                week_start: monday,
                category: "A06".into(),
                state: "FINDINGS".into(),
                open: 2,
                settled: 1,
                captured_at: monday,
            };
            let flows = BTreeMap::from([(
                "A06".to_owned(),
                Flow {
                    open_at_end: 2,
                    opened: 1,
                    resolved: 0,
                    reopened: 0,
                },
            )]);
            let weeks = vec![
                weekly::week(at("2026-05-25T00:00:00Z"), &[], &BTreeMap::new(), false),
                weekly::week(monday, &[&recorded], &flows, true),
            ];
            let coverage = weekly::WeeklyCoverage {
                from: "2026-05-25".into(),
                to: "2026-06-01".into(),
                scope: None,
                reopened_recorded_from: None,
                weeks,
            };
            rsx! { WeeklyView { lang: l, weekly: coverage, selected: None, curves: vec!["A06".to_owned()], flow: None,
            on_select: |_| {}, on_curves: |_| {}, on_flow: |_| {} } }
        }
    }
}

fn render(lang: Lang, screen: &'static str) -> String {
    let mut dom = VirtualDom::new_with_props(Host, HostProps { lang, screen });
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

#[test]
fn a_run_says_its_state_its_reason_and_a_withdrawn_document_in_both_languages() {
    let en = render(Lang::En, "runs");
    assert!(
        en.contains("Acme &#60;b&#62;report&#60;/b&#62;"),
        "a plugin's name is text: {en}"
    );
    assert!(!en.contains("<b>report"), "{en}");
    assert!(en.contains("3.0 MiB"), "{en}");
    assert!(
        en.contains("https://ci.example/release"),
        "the provenance is shown: {en}"
    );
    let fr = render(Lang::Fr, "runs");
    assert!(fr.contains("3,0 Mio"), "{fr}");
    assert!(
        fr.contains("wrong scope"),
        "a withdrawal keeps its reason: {fr}"
    );
    assert!(fr.contains("Retiré") || fr.contains("retiré"), "{fr}");
    assert!(
        en.contains("The image carries no signature"),
        "a refusal says why: {en}"
    );
    // Every download button names its run, for a screen reader.
    assert!(en.matches("aria-label=").count() >= 2, "{en}");
}

#[test]
fn the_imports_say_what_nothing_verifies_and_what_was_not_kept() {
    let en = render(Lang::En, "imports");
    assert!(en.contains("nothing verifies them"), "{en}");
    assert!(en.contains("more than 10,000 packages"), "{en}");
    assert!(en.contains("Not counted by the report"), "{en}");
    assert!(en.contains("No test report was imported"), "{en}");
    assert!(en.contains("semgrep") && en.contains("f00d"), "{en}");
    let fr = render(Lang::Fr, "imports");
    assert!(fr.contains("Aucun rapport de tests"), "{fr}");
}

#[test]
fn only_whoever_triages_publishes_or_revokes_a_badge() {
    let reader = render(Lang::En, "badge-reader");
    assert!(reader.contains("Not published"), "{reader}");
    assert!(
        !reader.contains("Publish badge"),
        "a reader is offered no publication: {reader}"
    );
    let published = render(Lang::Fr, "badge-published");
    assert!(published.contains("Révoquer"), "{published}");
    assert!(
        published.contains("/api/v1/scorecards/badges/t.svg"),
        "{published}"
    );
    assert!(
        published.contains("alt=\"Badge de sécurité Vectispire\""),
        "{published}"
    );
    assert!(
        published.contains(r#"role="status""#) && published.contains(r#"aria-live="polite""#),
        "live status region is present before any copy: {published}"
    );
    let badge_copied = render(Lang::En, "badge-copied");
    assert!(
        badge_copied.contains("Copied to clipboard!"),
        "{badge_copied}"
    );
    let badge_refused = render(Lang::Fr, "badge-copy-refused");
    assert!(
        badge_refused.contains("Le navigateur a refusé la copie"),
        "{badge_refused}"
    );
}

#[test]
fn cicd_panel_announces_copy_and_refusal_in_a_polite_live_region() {
    let idle = render(Lang::En, "cicd-idle");
    assert!(
        idle.contains(r#"role="status""#) && idle.contains(r#"aria-live="polite""#),
        "{idle}"
    );
    assert!(!idle.contains("browser refused"), "{idle}");

    let copied = render(Lang::En, "cicd-copied");
    assert!(copied.contains(">Copied<"), "{copied}");

    let refused_en = render(Lang::En, "cicd-refused");
    assert!(
        refused_en.contains("The browser refused the copy: select the snippet and copy it."),
        "{refused_en}"
    );
    let refused_fr = render(Lang::Fr, "cicd-refused");
    assert!(
        refused_fr
            .contains("Le navigateur a refusé la copie : sélectionnez l&#39;extrait et copiez-le."),
        "{refused_fr}"
    );
}

#[test]
fn the_weekly_view_shows_the_week_its_curves_and_a_reconstructed_week_marked() {
    let en = render(Lang::En, "weekly");
    assert!(en.contains("Weeks from 2026-05-25 to 2026-06-07"), "{en}");
    assert!(en.contains("Open findings per category"), "{en}");
    assert!(en.contains("reconstructed"), "{en}");
    assert!(en.contains("series-0"), "a chosen category is drawn: {en}");
    assert!(
        en.contains("aria-pressed"),
        "the weeks are buttons that say which is chosen: {en}"
    );
    let fr = render(Lang::Fr, "weekly");
    assert!(fr.contains("Semaines du 2026-05-25 au 2026-06-07"), "{fr}");
    assert!(fr.contains("reconstituée"), "{fr}");
}

#[test]
fn a_filter_that_matches_nothing_says_so() {
    let en = render(Lang::En, "filter-none");
    assert!(en.contains("0 of 2 routes shown"), "{en}");
    assert!(en.contains("No route matches these filters."), "{en}");
    let fr = render(Lang::Fr, "filter-none");
    assert!(fr.contains("Filtrer les routes"), "{fr}");
    let rows = vec![endpoint(1, "GET", "/a"), endpoint(2, "POST", "/pay")];
    let only_post = EndpointFilter {
        method: "post".into(),
        ..EndpointFilter::default()
    };
    assert_eq!(filter_endpoints(&rows, &only_post).len(), 1);
}

#[test]
fn the_critical_paths_alone_hide_what_cannot_be_exploited() {
    let (nodes, paths) = critical_nodes(&graph(), true);
    assert_eq!(
        nodes.iter().map(|n| n.id.as_str()).collect::<Vec<_>>(),
        ["ingress-ext", "ep-1"]
    );
    assert_eq!(paths.len(), 1);
    let all = render(Lang::En, "paths-all");
    assert!(all.contains("GET /health"), "{all}");
    let critical = render(Lang::En, "paths-critical");
    assert!(!critical.contains("GET /health"), "{critical}");
    assert!(
        critical.contains("Focus on the graph"),
        "a path offers its focus: {critical}"
    );
    assert!(
        critical.contains("aria-label=\"Inspect POST /pay\""),
        "{critical}"
    );
}

// ------------------------------------------------------------------------------- following the report runs

/// The list is followed while a run is queued or running, Angular's five seconds apart, and no longer once
/// every run has ended — nor for a state this version does not know, which may never end.
#[test]
fn the_runs_are_followed_only_while_one_is_queued_or_running() {
    assert_eq!(POLL_MILLIS, 5_000);
    assert!(under_way(&[
        run(1, "produced", None, false),
        run(2, "pending", None, false)
    ]));
    assert!(under_way(&[run(3, "running", None, false)]));
    assert!(!under_way(&[]));
    assert!(!under_way(&[
        run(1, "produced", None, false),
        run(2, "failed", Some("timeout"), false),
        run(3, "refused", Some("unsigned"), false),
    ]));
    assert!(!under_way(&[run(4, "queued-somewhere", None, false)]));
}

/// A change is said once, in the reader's words: a run whose state moved and a run that appeared; nothing for
/// a run that stayed as it was, nor for one that left the list.
#[test]
fn each_change_of_a_run_is_said_once_in_both_languages() {
    let before = [
        run(7, "running", None, false),
        run(6, "produced", None, false),
        run(5, "pending", None, false),
    ];
    let after = [
        run(8, "pending", None, false),
        run(7, "produced", None, false),
        run(6, "produced", None, false),
    ];
    let on = [activation()];
    assert_eq!(
        run_changes(Lang::En, &before, &after, &on),
        vec![
            "Report #8 from Acme <b>report</b>: Waiting.".to_owned(),
            "Report #7 from Acme <b>report</b>: Produced.".to_owned(),
        ]
    );
    let french = run_changes(Lang::Fr, &before, &after, &on);
    assert_eq!(french.len(), 2);
    assert!(
        french[1].contains("Rapport n° 7") && french[1].contains("Produit"),
        "{french:?}"
    );
    assert!(run_changes(Lang::En, &after, &after, &on).is_empty());
}

/// The live region is there whether or not the list is followed — empty, so that the first change is heard —
/// and the hint says the reading is automatic only while it is.
#[test]
fn the_changes_are_announced_in_a_polite_live_region() {
    fn host() -> Element {
        rsx! {
            RunsFollow { lang: Lang::En, following: true, changes: "Report #7 from Acme: Produced." }
            RunsFollow { lang: Lang::Fr, following: false, changes: "" }
        }
    }
    let mut dom = VirtualDom::new(host);
    dom.rebuild_in_place();
    let html = dioxus_ssr::render(&dom);
    assert_eq!(html.matches(r#"aria-live="polite""#).count(), 2, "{html}");
    assert!(html.contains("Report #7 from Acme: Produced."));
    assert!(html.contains("Read again every 5 seconds while a run is queued or running"));
    assert!(
        !html.contains("Relues toutes les 5 secondes"),
        "not followed, not said"
    );
    assert!(
        !html.contains("style="),
        "no inline style: the CSP refuses them"
    );
}
