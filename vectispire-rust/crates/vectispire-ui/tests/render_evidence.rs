//! The evidence screens as they render: the certified scope (`ScopeSummary`, `ScopeChoices`), the gate's register
//! (`VerdictFigures`, `VerdictTable`), a signature's verdict (`VerificationAnswer`), a row of documents
//! (`DownloadsView`) and an image's latest SBOM (`SbomSource`). And the register's rows as the server writes them,
//! read back by the interface's own type — the two cannot drift apart unseen.

#![expect(clippy::expect_used)]

use dioxus::prelude::*;
use serde_json::json;
use vectispire_domain::compliance::scope::ScopeView;
use vectispire_domain::gate_register::{CountsBySeverity, RegisteredVerdict};
use vectispire_domain::scan_view::LatestSbom;
use vectispire_domain::signing::VerifyResponse;
use vectispire_domain::target::ScanTarget;
use vectispire_kernel::ids::RepositoryId;
use vectispire_kernel::instant::Instant;
use vectispire_ui::api::{Document, Verdict};
use vectispire_ui::i18n::Lang;
use vectispire_ui::pages::{
    Candidate, DownloadsView, Fetch, ImageWithoutSbom, Offer, SbomSource, ScopeChoices,
    ScopeSummary, VerdictFigures, VerdictTable, VerificationAnswer,
};

fn render(app: fn() -> Element) -> String {
    let mut dom = VirtualDom::new(app);
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

fn render_with<P: Clone + 'static>(app: fn(P) -> Element, props: P) -> String {
    let mut dom = VirtualDom::new_with_props(app, props);
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

// ------------------------------------------------------------------------------------- the certified scope

fn scope(declared: i64, in_scope: usize, fresh: usize, statement: &str) -> ScopeView {
    serde_json::from_value(json!({
        "statement": statement,
        "coverage": {"declaredAssets": declared, "inScope": in_scope, "scannedRecently": fresh,
                     "stale": 1, "neverScanned": 2, "unaccountedFor": (declared - i64::try_from(in_scope).expect("a small count")).max(0)},
        "targets": [{"kind": "REPOSITORY", "id": 3}],
    }))
    .expect("scope")
}

#[derive(Props, Clone, PartialEq)]
struct SummaryProps {
    lang: Lang,
    scope: ScopeView,
}

#[expect(non_snake_case)]
fn Summary(props: SummaryProps) -> Element {
    rsx! { ScopeSummary { lang: props.lang, scope: props.scope } }
}

/// An undeclared scope gives no percentage and says why; a declared one leads with what is missing.
#[test]
fn an_undeclared_scope_gives_no_share_and_a_declared_one_names_the_gap() {
    let undeclared = render_with(
        Summary,
        SummaryProps {
            lang: Lang::En,
            scope: scope(0, 3, 3, ""),
        },
    );
    assert!(
        undeclared.contains("Nobody has said how many assets"),
        "{undeclared}"
    );
    assert!(undeclared.contains("undeclared"));
    assert!(!undeclared.contains("% of the declared scope"));
    assert!(
        !undeclared.contains("Scope statement"),
        "no statement, no card"
    );

    let declared = render_with(
        Summary,
        SummaryProps {
            lang: Lang::Fr,
            scope: scope(40, 31, 10, "Le SI de production."),
        },
    );
    assert!(declared.contains("9 actifs revendiqués"), "{declared}");
    // 10 of the 40 declared, not of the 31 held: 25 %, never 32 %.
    assert!(declared.contains("25 % du périmètre déclaré"), "{declared}");
    assert!(declared.contains("Le SI de production."));
    assert!(!declared.contains("Personne n’a dit"));
}

#[derive(Props, Clone, PartialEq)]
struct ChoicesProps {
    editable: bool,
}

#[expect(non_snake_case)]
fn Choices(props: ChoicesProps) -> Element {
    let candidates = vec![
        Candidate {
            target: ScanTarget::Repository(RepositoryId(3)),
            name: "billing".to_owned(),
        },
        Candidate {
            target: ScanTarget::Repository(RepositoryId(4)),
            name: "ledger".to_owned(),
        },
    ];
    rsx! {
        ScopeChoices { lang: Lang::En, scope: scope(0, 1, 1, ""), candidates, editable: props.editable,
            busy: false, on_toggle: move |_| {} }
    }
}

/// The boxes say what is in scope; a reader who may not draw it sees them disabled, and no image says so.
#[test]
fn the_boxes_show_the_scope_and_are_disabled_for_a_reader() {
    let lead = render_with(Choices, ChoicesProps { editable: true });
    assert!(lead.contains("billing") && lead.contains("ledger"));
    assert_eq!(lead.matches("checked").count(), 1, "{lead}");
    assert!(!lead.contains("disabled"), "{lead}");
    assert!(lead.contains("No image is monitored."));

    let reader = render_with(Choices, ChoicesProps { editable: false });
    assert_eq!(reader.matches("disabled").count(), 2, "{reader}");
}

// ----------------------------------------------------------------------------------- the gate's register

fn registered(passed: bool, name: Option<&str>, evaluated: i32) -> RegisteredVerdict {
    RegisteredVerdict {
        id: format!("v-{passed}-{evaluated}"),
        target_kind: Some("REPOSITORY"),
        target_id: Some(3),
        target_name: name.map(str::to_owned),
        passed,
        evaluated,
        violations: if passed { 0 } else { 2 },
        counts_by_severity: CountsBySeverity {
            critical: 0,
            high: 2,
            medium: 0,
            low: 1,
        },
        // A built-in pass records no threshold.
        fail_on_severity: (!passed).then(|| "HIGH".to_owned()),
        policy_source: "global".to_owned(),
        policy_version: Some(4),
        relaxations_ignored: !passed,
        decided_at: Instant::EPOCH,
        decided_by: Some("ci-key".to_owned()),
    }
}

/// The server's own row, written and read back by the interface's type.
fn read(row: &RegisteredVerdict) -> Verdict {
    serde_json::from_value(serde_json::to_value(row).expect("written")).expect("read back")
}

#[derive(Props, Clone, PartialEq)]
struct TableProps {
    rows: Vec<Verdict>,
    refusals_only: bool,
}

#[expect(non_snake_case)]
fn Table(props: TableProps) -> Element {
    rsx! {
        VerdictFigures { lang: Lang::En, rows: props.rows.clone() }
        VerdictTable { lang: Lang::En, rows: props.rows, refusals_only: props.refusals_only }
    }
}

#[test]
fn the_register_reads_the_server_s_rows_and_says_each_verdict_with_what_it_examined() {
    let rows = vec![
        read(&registered(true, Some("billing"), 0)),
        read(&registered(false, None, 12)),
    ];
    let all = render_with(
        Table,
        TableProps {
            rows: rows.clone(),
            refusals_only: false,
        },
    );
    for expected in [
        "billing",
        "passed",
        "refused",
        "nothing to judge",
        "2 in violation",
        "Global policy",
        " · v4",
        "relaxation requested, refused",
        "ci-key",
        "50 %",
    ] {
        assert!(all.contains(expected), "{expected} in {all}");
    }
    // A target the reader may not see is its kind and number, never a name.
    assert!(all.contains("Repository 3"), "{all}");
    // The refusal's threshold said once; the pass, which recorded none, says none rather than "unknown".
    assert_eq!(all.matches("fails at").count(), 1, "{all}");
    assert!(!all.contains("Unknown"), "{all}");

    let refusals = render_with(
        Table,
        TableProps {
            rows: rows.clone(),
            refusals_only: true,
        },
    );
    assert!(!refusals.contains("billing"), "{refusals}");
    assert!(refusals.contains("2 in violation"));

    let none = render_with(
        Table,
        TableProps {
            rows: vec![read(&registered(true, Some("billing"), 3))],
            refusals_only: true,
        },
    );
    assert!(none.contains("The gate has refused nothing in this window."));
}

#[test]
fn an_empty_register_says_the_gate_has_not_answered_and_gives_no_rate() {
    let empty = render_with(
        Table,
        TableProps {
            rows: Vec::new(),
            refusals_only: false,
        },
    );
    assert!(empty.contains("The gate has not answered yet."));
    assert!(!empty.contains("0 %"), "{empty}");
}

// ------------------------------------------------------------------------------------- a signature's verdict

fn verdict(valid: bool, ours: bool) -> String {
    #[derive(Props, Clone, PartialEq)]
    struct P {
        answer: VerifyResponse,
    }
    #[expect(non_snake_case)]
    fn Host(props: P) -> Element {
        rsx! { VerificationAnswer { lang: Lang::En, answer: props.answer } }
    }
    render_with(
        Host,
        P {
            answer: VerifyResponse {
                valid,
                key_id: Some("a1b2".to_owned()),
                vectispire_key: ours,
                key_status: None,
                algorithm: "SHA256withECDSA".to_owned(),
                message: "checked".to_owned(),
            },
        },
    )
}

#[test]
fn a_signature_is_green_only_under_the_platform_s_key() {
    let authentic = verdict(true, true);
    assert!(authentic.contains("class=\"ok\"") && authentic.contains("signed by this platform"));
    let foreign = verdict(true, false);
    assert!(foreign.contains("class=\"warning\"") && foreign.contains("not that this platform"));
    let invalid = verdict(false, true);
    assert!(invalid.contains("class=\"error\"") && invalid.contains("does not match"));
    assert!(invalid.contains("Key ID: a1b2"));
}

// ------------------------------------------------------------------------------------------ a row of documents

#[derive(Props, Clone, PartialEq)]
struct RowProps {
    fetch: Fetch,
}

#[expect(non_snake_case)]
fn Row(props: RowProps) -> Element {
    let offers = vec![
        Offer::new(
            "OpenVEX",
            Document {
                path: "/api/v1/vex/scans/4/openvex.json".to_owned(),
                file: "scan-4-openvex.json".to_owned(),
            },
        )
        .named("OpenVEX of scan #4"),
    ];
    rsx! { DownloadsView { lang: Lang::En, offers, fetch: props.fetch, on_take: move |_| {} } }
}

/// The file is offered by name once read, the refusal said with the server's reason, the buttons held while it
/// is read; a button whose word is ambiguous on its page carries a full name.
#[test]
fn a_row_of_documents_says_where_its_download_stands() {
    let idle = render_with(Row, RowProps { fetch: Fetch::Idle });
    assert!(idle.contains("aria-label=\"OpenVEX of scan #4\""), "{idle}");
    assert!(!idle.contains("role=\"alert\""));

    let busy = render_with(
        Row,
        RowProps {
            fetch: Fetch::Preparing,
        },
    );
    assert!(busy.contains("disabled") && busy.contains("Preparing"));

    let ready = render_with(
        Row,
        RowProps {
            fetch: Fetch::Ready {
                file: "scan-4-openvex.json".to_owned(),
                href: "data:application/octet-stream;base64,e30=".into(),
            },
        },
    );
    assert!(
        ready.contains("download=\"scan-4-openvex.json\""),
        "{ready}"
    );
    assert!(ready.contains("Save scan-4-openvex.json"));

    let failed = render_with(
        Row,
        RowProps {
            fetch: Fetch::Failed("Scan not found.".to_owned()),
        },
    );
    assert!(
        failed.contains("role=\"alert\"")
            && failed.contains("The download failed: Scan not found.")
    );
}

// --------------------------------------------------------------------------------------- an image's latest SBOM

fn sbom(examined: i64) -> LatestSbom {
    serde_json::from_value(
        json!({"scan": null, "newerWithoutSbom": null, "completedExamined": examined}),
    )
    .expect("answer")
}

/// An image's route answers "no SBOM" with a 404 and no reason: the dialog says so of the image, in both
/// languages, where a repository's still tells its cases apart.
#[test]
fn an_image_s_sbom_dialog_speaks_of_the_image() {
    fn host() -> Element {
        rsx! {
            ImageWithoutSbom { lang: Lang::En }
            ImageWithoutSbom { lang: Lang::Fr }
            SbomSource { lang: Lang::En, answer: sbom(1), on_open: move |_| {} }
        }
    }
    let html = render(host);
    assert!(html.contains("latest 50 carries an SBOM"), "{html}");
    assert!(html.contains("Aucun scan terminé parmi les 50 derniers de cette image"));
    // The repository's dialog is unchanged.
    assert!(html.contains("The newest completed scan of this repository"));
}
