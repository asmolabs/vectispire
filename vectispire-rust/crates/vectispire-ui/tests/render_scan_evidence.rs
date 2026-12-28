//! A scan's provenance and evidence download, as its page shows them (`pages::ProvenanceCard`,
//! `pages::EvidenceDownload`): what was cloned or pulled, each scanner's run, a scan whose executor reported
//! nothing said as such — never as "no scanner ran" — and the download's states, the server's refusal shown.

#![expect(clippy::expect_used)]

use dioxus::prelude::*;
use serde_json::json;
use vectispire_contracts::scan_evidence::EvidenceTool;
use vectispire_domain::scan_evidence_bundle::{ScanProvenance, file_name};
use vectispire_ui::i18n::Lang;
use vectispire_ui::pages::{
    EvidenceDownload, EvidenceSave, IssueRawOutputCard, ProvenanceCard, RawOutputState, RawPreview,
};

fn grype() -> serde_json::Value {
    json!({"tool": "grype", "imageRef": "anchore/grype:v0.87.0",
           "imageDigest": "sha256:9f1e0c", "toolVersion": "0.87.0",
           "startedAt": "2026-12-01T10:00:05Z", "endedAt": "2026-12-01T10:00:41Z", "exitCode": 1,
           "details": {"database": "5.2026-12-01", "databaseGeneration": 5},
           "rawKept": true, "rawSha256": "ab12", "rawBytes": 18432, "rawAbsentReason": null})
}

fn gitleaks() -> serde_json::Value {
    json!({"tool": "gitleaks", "imageRef": "zricethezav/gitleaks:v8.21.2",
           "imageDigest": null, "toolVersion": null,
           "startedAt": "2026-12-01T10:00:42Z", "endedAt": "2026-12-01T10:10:42Z", "exitCode": null,
           "details": {}, "rawKept": false, "rawSha256": null, "rawBytes": null,
           "rawAbsentReason": "removed by retention on 2026-12-10"})
}

fn provenance(kind: &str, reported: bool, tools: &[serde_json::Value]) -> ScanProvenance {
    serde_json::from_value(json!({
        "scanId": 42, "targetKind": kind, "targetId": 7, "targetName": "Billing", "branch": "main",
        "scannedCommit": (kind == "repository").then_some("4f2a9c1e"),
        "imageDigest": (kind == "container").then_some("sha256:77aa"),
        "reported": reported, "tools": tools,
    }))
    .expect("provenance")
}

#[derive(Props, Clone, PartialEq)]
struct CardProps {
    lang: Lang,
    provenance: ScanProvenance,
}

#[expect(non_snake_case)]
fn Card(props: CardProps) -> Element {
    rsx! { ProvenanceCard { lang: props.lang, provenance: props.provenance } }
}

fn card(lang: Lang, provenance: ScanProvenance) -> String {
    let mut dom = VirtualDom::new_with_props(Card, CardProps { lang, provenance });
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

#[derive(Props, Clone, PartialEq)]
struct DownloadProps {
    lang: Lang,
    save: EvidenceSave,
}

#[expect(non_snake_case)]
fn Download(props: DownloadProps) -> Element {
    rsx! { EvidenceDownload { lang: props.lang, save: props.save, on_take: move |()| {} } }
}

fn download(lang: Lang, save: EvidenceSave) -> String {
    let mut dom = VirtualDom::new_with_props(Download, DownloadProps { lang, save });
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

#[test]
fn each_scanner_run_is_shown_with_what_it_ran_on() {
    let en = card(
        Lang::En,
        provenance("repository", true, &[grype(), gitleaks()]),
    );
    for expected in [
        "Commit cloned",
        "4f2a9c1e",
        "grype",
        "anchore/grype:v0.87.0",
        "sha256:9f1e0c",
        "0.87.0",
        "2026-12-01 10:00:05",
        "2026-12-01 10:00:41",
        "exit 1",
        "<dd>kept, 18.0 KiB</dd>",
        "<dt>Vulnerability database</dt><dd><code>5.2026-12-01</code></dd>",
        "<dt>Database generation</dt><dd><code>5</code></dd>",
        "ab12",
        "gitleaks",
        "zricethezav/gitleaks:v8.21.2",
        "stopped before it exited",
        "not kept: removed by retention on 2026-12-10",
    ] {
        assert!(en.contains(expected), "{expected} missing from {en}");
    }
    // What the runtime did not say is said missing, once for each of gitleaks' absent digest and version.
    assert!(
        en.contains("<dt>Version</dt><dd>not reported</dd>")
            && en.contains("<dt>Image digest</dt><dd><code>not reported</code></dd>"),
        "{en}"
    );
    assert!(!en.contains("reported no evidence"), "{en}");
    assert!(
        !en.contains("Image digest pulled"),
        "a repository has no image digest to report: {en}"
    );
    let fr = card(Lang::Fr, provenance("repository", true, &[grype()]));
    for expected in [
        "Commit cloné",
        "sortie 1",
        "<dd>gardée, 18,0 Kio</dd>",
        "Base de vulnérabilités",
    ] {
        assert!(fr.contains(expected), "{expected} missing from {fr}");
    }
}

/// What a real executor records: Grype describes its database as nested objects, Syft's output is the scan's SBOM
/// and the image is named by its digest.
#[test]
fn a_real_record_is_read_as_words_not_as_json() {
    let digest = format!("sha256:{}", "1288ea4c8b38".repeat(5) + "abcd");
    let mut grype = grype();
    grype["imageRef"] = json!(format!("anchore/grype@{digest}"));
    grype["imageDigest"] = json!(digest);
    grype["details"] = json!({"database": {
        "status": {"schemaVersion": "v6.1.11", "built": "2026-12-21T06:26:26Z", "valid": true},
        "providers": {"alma": {"captured": "2026-12-21T00:21:08Z", "input": "xxh64:f135"}}}});
    let mut syft = gitleaks();
    syft["tool"] = json!("syft");
    syft["exitCode"] = json!(0);
    syft["rawAbsentReason"] = json!("Kept as the scan's SBOM, not stored twice.");
    let html = card(
        Lang::En,
        provenance("repository", true, &[syft.clone(), grype.clone()]),
    );
    for expected in [
        "<dd>kept as the scan’s SBOM</dd>",
        "<dt>Vulnerability database</dt><dd>2026-12-21</dd>",
        "<dt>Image</dt><dd>anchore/grype</dd>",
        &format!("<dt>Image digest</dt><dd><code>{digest}</code></dd>"),
        "<dt>Vulnerability database › providers › alma</dt><dd><code>captured: 2026-12-21T00:21:08Z, input: xxh64:f135</code></dd>",
    ] {
        assert!(html.contains(expected), "{expected} missing from {html}");
    }
    assert!(!html.contains("not kept"), "the SBOM is kept: {html}");
    assert!(!html.contains("{&#34;") && !html.contains("{\""), "{html}");
    let fr = card(Lang::Fr, provenance("repository", true, &[syft, grype]));
    assert!(
        fr.contains("<dd>gardée comme SBOM du scan</dd>")
            && fr.contains("<dt>Base de vulnérabilités</dt><dd>2026-12-21</dd>"),
        "{fr}"
    );
}

#[test]
fn the_timeline_draws_each_run_from_its_recorded_times_and_says_them() {
    let en = card(
        Lang::En,
        provenance("repository", true, &[grype(), gitleaks()]),
    );
    // Its name is every run with its duration and its exit, from the first start to the last end.
    assert!(
        en.contains(r#"aria-label="2 scanner run(s) over 10 min 37 s: grype 36 s, exit 1; gitleaks 10 min, stopped before it exited""#),
        "{en}"
    );
    // Another exit code is not drawn as a failure; a run stopped before it exited is.
    assert!(en.contains(r#"class="run exit-other grow""#), "{en}");
    assert!(en.contains(r#"class="run exit-stopped grow""#), "{en}");
    assert!(!en.contains("style="), "{en}");
    let fr = card(Lang::Fr, provenance("repository", true, &[grype()]));
    assert!(
        fr.contains("1 exécution(s) de scanner en 36 s : grype 36 s, sortie 1"),
        "{fr}"
    );
    // Nothing reported, no timeline drawn.
    assert!(!card(Lang::En, provenance("repository", false, &[])).contains("<svg"));
}

#[test]
fn an_image_scan_names_the_digest_pulled() {
    let en = card(Lang::En, provenance("container", true, &[grype()]));
    assert!(
        en.contains("Image digest pulled") && en.contains("sha256:77aa"),
        "{en}"
    );
    assert!(!en.contains("Commit cloned"), "{en}");
}

#[test]
fn an_executor_that_reported_nothing_is_not_a_scan_where_nothing_ran() {
    let en = card(Lang::En, provenance("repository", false, &[]));
    assert!(
        en.contains("The executor that ran this scan reported no evidence"),
        "{en}"
    );
    assert!(
        en.contains("which says nothing of whether the scanners ran"),
        "{en}"
    );
    assert!(!en.contains("none of the scanners ran"), "{en}");
    assert!(!en.contains("<ul"), "no empty list to read as no run: {en}");
    let fr = card(Lang::Fr, provenance("repository", false, &[]));
    assert!(
        fr.contains("n’a rapporté aucune preuve") && !fr.contains("aucun scanner n’a tourné"),
        "{fr}"
    );
    // Reported, and no scanner ran: then, and only then, the card says so.
    let none = card(Lang::En, provenance("repository", true, &[]));
    assert!(none.contains("none of the scanners ran"), "{none}");
    assert!(!none.contains("reported no evidence"), "{none}");
}

#[test]
fn the_download_says_where_the_zip_stands() {
    let idle = download(Lang::En, EvidenceSave::Idle);
    assert!(idle.contains("Download evidence"), "{idle}");
    assert!(!idle.contains("disabled=true"), "{idle}");
    let preparing = download(Lang::Fr, EvidenceSave::Preparing);
    assert!(
        preparing.contains("Télécharger les preuves") && preparing.contains("Préparation…"),
        "{preparing}"
    );
    assert!(
        preparing.contains("disabled=true"),
        "one zip at a time: {preparing}"
    );
    let ready = download(
        Lang::En,
        EvidenceSave::Ready {
            file: file_name(42),
            href: "data:application/octet-stream;base64,UEs=".into(),
        },
    );
    assert!(
        ready.contains(r#"download="vectispire-scan-42-evidence.zip""#),
        "{ready}"
    );
    let failed = download(
        Lang::En,
        EvidenceSave::Failed("A scan's evidence is taken by a write account or an auditor.".into()),
    );
    assert!(
        failed.contains("role=\"alert\"")
            && failed.contains(
                "The download failed: A scan&#39;s evidence is taken by a write account or an auditor."
            ),
        "{failed}"
    );
}

// ----------------------------------------------------------------------------- raw scanner output on an issue

#[derive(Props, Clone, PartialEq)]
struct IssueRawProps {
    lang: Lang,
    scan: i64,
    tool: EvidenceTool,
    provenance: ScanProvenance,
    can_export: bool,
    can_read_sbom: bool,
    fetch: RawOutputState,
}

#[expect(non_snake_case)]
fn IssueRawHost(props: IssueRawProps) -> Element {
    rsx! {
        IssueRawOutputCard {
            lang: props.lang,
            scan: props.scan,
            tool: props.tool,
            provenance: props.provenance,
            can_export: props.can_export,
            can_read_sbom: props.can_read_sbom,
            fetch: props.fetch,
            on_view: move |()| {},
            on_download: move |()| {},
            on_hide: move |()| {},
        }
    }
}

fn issue_raw(props: IssueRawProps) -> String {
    let mut dom = VirtualDom::new_with_props(IssueRawHost, props);
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

#[test]
fn issue_raw_output_shows_kept_absent_and_viewed_states() {
    // 1. Executor reported no evidence -> notice, no buttons, no <pre>.
    let unrecorded = issue_raw(IssueRawProps {
        lang: Lang::En,
        scan: 42,
        tool: EvidenceTool::Grype,
        provenance: provenance("repository", false, &[]),
        can_export: true,
        can_read_sbom: true,
        fetch: RawOutputState::Idle,
    });
    assert!(unrecorded.contains("reported no evidence"), "{unrecorded}");
    assert!(!unrecorded.contains("View raw output"), "{unrecorded}");
    assert!(!unrecorded.contains("<pre"), "{unrecorded}");

    // 2. Step absent (semgrep did not run) -> absent notice (decision 0007), no buttons.
    let absent = issue_raw(IssueRawProps {
        lang: Lang::Fr,
        scan: 42,
        tool: EvidenceTool::Semgrep,
        provenance: provenance("repository", true, &[grype()]),
        can_export: true,
        can_read_sbom: true,
        fetch: RawOutputState::Idle,
    });
    assert!(
        absent.contains("n’a consigné aucune exécution de semgrep"),
        "{absent}"
    );
    assert!(!absent.contains("Afficher la sortie brute"), "{absent}");

    // 3. Output removed by retention -> absent reason, no buttons.
    let removed = issue_raw(IssueRawProps {
        lang: Lang::En,
        scan: 42,
        tool: EvidenceTool::Gitleaks,
        provenance: provenance("repository", true, &[gitleaks()]),
        can_export: true,
        can_read_sbom: true,
        fetch: RawOutputState::Idle,
    });
    assert!(
        removed.contains("removed by retention on 2026-12-10"),
        "{removed}"
    );
    assert!(!removed.contains("Download raw output"), "{removed}");

    // 4. Kept, but governor (can_export = false) -> reserved message, no buttons.
    let governor = issue_raw(IssueRawProps {
        lang: Lang::En,
        scan: 42,
        tool: EvidenceTool::Grype,
        provenance: provenance("repository", true, &[grype()]),
        can_export: false,
        can_read_sbom: true,
        fetch: RawOutputState::Idle,
    });
    assert!(
        governor.contains("reserved for write accounts and auditors"),
        "{governor}"
    );
    assert!(!governor.contains("View raw output"), "{governor}");

    // 5. Kept and viewed -> Save link, Hide button, Copy button with live region, and <pre> content.
    let viewed = issue_raw(IssueRawProps {
        lang: Lang::En,
        scan: 42,
        tool: EvidenceTool::Grype,
        provenance: provenance("repository", true, &[grype()]),
        can_export: true,
        can_read_sbom: true,
        fetch: RawOutputState::Viewed {
            file: "vectispire-scan-42-grype.json".into(),
            href: "data:application/octet-stream;base64,e30=".into(),
            preview: RawPreview::of(br#"{"matches":["CVE-1"]}"#),
        },
    });
    assert!(viewed.contains("Hide raw output"), "{viewed}");
    assert!(
        viewed.contains(r#"download="vectispire-scan-42-grype.json""#),
        "{viewed}"
    );
    assert!(
        viewed.contains("Copy the JSON") && viewed.contains(r#"aria-live="polite""#),
        "{viewed}"
    );
    assert!(
        viewed
            .contains(r#"<pre tabindex="0" role="region" aria-label="Raw scanner output"><code>"#)
            && viewed.contains("CVE-1"),
        "{viewed}"
    );

    // 6. Oversized output -> inline ceiling notice + save link, no <pre>.
    let huge = vec![b'a'; 600 * 1024];
    assert!(matches!(RawPreview::of(&huge), RawPreview::TooLarge(_)));
    let too_large = issue_raw(IssueRawProps {
        lang: Lang::Fr,
        scan: 42,
        tool: EvidenceTool::Grype,
        provenance: provenance("repository", true, &[grype()]),
        can_export: true,
        can_read_sbom: true,
        fetch: RawOutputState::Viewed {
            file: "vectispire-scan-42-grype.json".into(),
            href: "data:application/octet-stream;base64,YQ==".into(),
            preview: RawPreview::of(&huge),
        },
    });
    assert!(too_large.contains("trop volumineuse"), "{too_large}");
    assert!(!too_large.contains("<pre"), "{too_large}");

    // 7. Failed fetch -> role="alert".
    let failed = issue_raw(IssueRawProps {
        lang: Lang::En,
        scan: 42,
        tool: EvidenceTool::Grype,
        provenance: provenance("repository", true, &[grype()]),
        can_export: true,
        can_read_sbom: true,
        fetch: RawOutputState::Failed("Access denied.".into()),
    });
    assert!(
        failed.contains(r#"role="alert""#)
            && failed.contains("Could not load the scanner output: Access denied."),
        "{failed}"
    );
}
