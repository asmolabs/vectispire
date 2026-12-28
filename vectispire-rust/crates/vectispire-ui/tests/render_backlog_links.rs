//! The identifiers of the remediation plan and of a blast radius open their issues, matched exactly — `search`
//! would bring those of `CVE-2021-44228` with `CVE-2021-4428` —, and the blast radius's on the target it names.

#![expect(clippy::unwrap_used)]

use dioxus::prelude::*;
use vectispire_domain::blast_radius::BlastRadiusReport;
use vectispire_domain::posture::remediation::HighImpactFix;
use vectispire_ui::i18n::Lang;
use vectispire_ui::pages::{BlastReportView, FixesTable};

fn fixes() -> Vec<HighImpactFix> {
    serde_json::from_value(serde_json::json!([{
        "packageName": "log4j-core", "currentVersion": "2.14.0", "recommendedVersion": "2.17.1",
        "cveCountResolved": 2, "criticalCveCount": 1, "highCveCount": 1, "estimatedHours": 2.0,
        "leverageScore": 4.5, "affectedCves": ["CVE-2021-44228", "CVE-2021-45046"],
        "affectedTargetNames": ["shop"]
    }, {
        "packageName": "quiet", "currentVersion": "1", "recommendedVersion": null,
        "cveCountResolved": 0, "criticalCveCount": 0, "highCveCount": 0, "estimatedHours": 0.0,
        "leverageScore": 0.0, "affectedCves": [], "affectedTargetNames": []
    }]))
    .unwrap()
}

fn blast() -> BlastRadiusReport {
    serde_json::from_value(serde_json::json!({
        "query": "log4j-core", "queryType": "PACKAGE", "totalTargetsAffected": 2, "directUsages": 1,
        "transitiveUsages": 1, "totalAssociatedCves": 1, "blastRadiusScore": 40, "truncated": false,
        "targets": [{
            "targetId": 12, "targetKind": "REPOSITORY", "targetName": "shop", "targetContext": "main",
            "sourceFile": "pom.xml", "purl": null, "packageName": "log4j-core", "packageVersion": "2.14.0",
            "direct": true, "cves": ["CVE-2021-44228", "CVE-2021-45046"], "scanId": 5
        }, {
            "targetId": 3, "targetKind": "CONTAINER", "targetName": "shop:1.0", "targetContext": "1.0",
            "sourceFile": "maven", "purl": null, "packageName": "log4j-core", "packageVersion": "2.14.0",
            "direct": false, "cves": ["CVE-2021-44228"], "scanId": 6
        }],
        "graph": { "nodes": [], "edges": [] }
    }))
    .unwrap()
}

#[component]
fn Host(lang: Lang, screen: &'static str) -> Element {
    match screen {
        "fixes" => rsx! { FixesTable { lang, fixes: fixes() } },
        _ => rsx! { BlastReportView { lang, report: blast() } },
    }
}

fn render(lang: Lang, screen: &'static str) -> String {
    let mut dom = VirtualDom::new_with_props(Host, HostProps { lang, screen });
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

#[test]
fn each_identifier_of_the_remediation_plan_opens_its_issues() {
    let en = render(Lang::En, "fixes");
    for expected in [
        r#"<a href="/issues?identifier=CVE-2021-44228"><code>CVE-2021-44228</code><span class="visually-hidden"> — its issues</span></a>"#,
        r#"href="/issues?identifier=CVE-2021-45046""#,
        "<summary>2 — the identifiers</summary>",
    ] {
        assert!(en.contains(expected), "{expected} missing from {en}");
    }
    let fr = render(Lang::Fr, "fixes");
    assert!(
        fr.contains("2 — les identifiants")
            && fr.contains(
                "CVE-2021-44228</code><span class=\"visually-hidden\"> — ses issues</span>"
            ),
        "{fr}"
    );
}

#[test]
fn each_identifier_of_a_blast_radius_opens_its_issues_on_that_target() {
    let en = render(Lang::En, "blast");
    for expected in [
        r#"href="/issues?repository_id=12&#38;identifier=CVE-2021-44228""#,
        r#"href="/issues?repository_id=12&#38;identifier=CVE-2021-45046""#,
        r#"href="/issues?container_id=3&#38;identifier=CVE-2021-44228""#,
    ] {
        assert!(en.contains(expected), "{expected} missing from {en}");
    }
}
