//! The checklist screens' pure parts render in both languages with no browser (`dioxus-ssr`): the templates
//! with their writes offered to a security lead alone, a sheet's cells as text, the items with their proof
//! and rule, the pairing; a project's line with its measurement, answer and proofs — a `javascript:` link
//! never a link, a write offered only where the person may write —, the history, the contacts and the
//! revisions. And the judgements behind them: a refusal read with its lines and worded by its code, the
//! layout checked before it is sent, an answer resting on a measurement only while it is the measured one,
//! the sign-off withheld from who may not give it. Events and requests are the browser build's.

#![expect(clippy::expect_used)]

use dioxus::prelude::*;
use serde_json::json;
use std::collections::BTreeMap;
use vectispire_domain::checklists::Cause;
use vectispire_domain::checklists::answers::{ChecklistAnswer, LineProblem};
use vectispire_domain::checklists::contacts::{Candidate, ContactView, ContactsView};
use vectispire_domain::checklists::items::EvidenceKind;
use vectispire_domain::checklists::rule::Kind;
use vectispire_domain::checklists::views::{
    AnswerView, AnswerWordsView, ChecklistView, EvidenceView, ItemView, LineHistory, LineView,
    MeasuredLineView, MeasurementView, MeasurementsView, OfferedVersion, PairingChange,
    PreviewCell, RevisionSummary, TemplateView, Unrenderable, VersionSummary,
};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;
use vectispire_ui::api::Refused;
use vectispire_ui::i18n::Lang;
use vectispire_ui::pages::{
    AnswerDraft, ChapterSummary, ChecklistProgress, ContactsPanel, EvidenceEdit, HistoryView,
    ItemsTable, LayoutDraft, LayoutProblem, LineCard, LineFilter, LineFilterBar, LineRow,
    MeasurementsLine, PairingTable, ProofForm, Resting, RevisionHeader, RevisionsTable,
    RuleReading, SheetGrid, Shortcut, SignOffBlock, TemplateTable, VersionChoice, by_domain,
    changed_since_submission, chapter_progress, checklist_refusal, evidence_changes, filter_lines,
    my_profiles, next_to_fill, performed_day, profile_options, read_rule, rule_changes, save_href,
    shown_line, sign_off_block, skeleton, step, still_to_fill, template_refusal, version_option,
};

fn at() -> Instant {
    Instant::utc(2026, 11, 2, 9, 30, 0).expect("instant")
}

fn summary(status: &str) -> VersionSummary {
    VersionSummary {
        id: 3,
        ordinal: 2,
        label: Some("2026 edition".into()),
        status: status.into(),
        revision: 4,
        source_sha256: "ab".repeat(32),
        source_size: 9_000,
        has_layout: true,
        offers_not_applicable: true,
        item_count: 2,
        previous_ordinal: Some(1),
        derived_from_ordinal: None,
        draft_authors: vec!["lead".into()],
        imported_at: at(),
        imported_by: "lead".into(),
        published_at: None,
        published_by: None,
        retired_at: None,
        retired_by: None,
    }
}

fn item(key: &str, row: i64, rule: Option<serde_json::Value>) -> ItemView {
    ItemView {
        id: row,
        item_key: key.into(),
        position: row - 4,
        domain: "Access".into(),
        objective: "Least privilege".into(),
        control: format!("Control of row {row}"),
        contact: "PO".into(),
        kpi: "0 secrets".into(),
        content_digest: "d".repeat(64),
        sheet_row: row,
        evidence_kind: "link_or_file".into(),
        evidence_validity_months: Some(12),
        bound_rule: rule,
    }
}

fn secrets() -> serde_json::Value {
    json!({"kind": "findings_threshold", "maxAgeDays": 7, "scopes": ["builtin:secret"], "thresholds": {"critical": {"maxOpen": 0}}})
}

fn words() -> AnswerWordsView {
    AnswerWordsView {
        yes: "Oui".into(),
        no: "Non".into(),
        not_applicable: Some("N/A".into()),
    }
}

fn revision(status: &str) -> RevisionSummary {
    RevisionSummary {
        project_id: 9,
        revision: 3,
        status: Lenient::read(status),
        edition: 11,
        template_slug: "release".into(),
        template_name: "Release checklist".into(),
        version: 2,
        version_label: None,
        author: "dev".into(),
        opened_at: at(),
        opened_by: "dev".into(),
        supersedes_revision: Some(2),
        submitted_at: Some(at()),
        submitted_by: Some("dev".into()),
        returned_at: None,
        returned_by: None,
        return_reason: None,
        signed_off_at: None,
        signed_off_by: None,
        sign_off_four_eyes: None,
        superseded_at: None,
        superseded_by: None,
    }
}

fn proof(id: i64, kind: &str, link: Option<&str>, withdrawn: bool) -> EvidenceView {
    EvidenceView {
        id,
        item_id: 5,
        kind: kind.into(),
        link: link.map(Into::into),
        file_name: (kind == "file").then(|| "pentest.pdf".into()),
        media_type: None,
        file_size: (kind == "file").then_some(2048),
        file_sha256: None,
        performed_on: "2026-10-01".into(),
        valid_until: Some("2027-10-01".into()),
        added_by: "dev".into(),
        added_at: at(),
        carried_from_id: None,
        edition: 3,
        withdrawn_by: withdrawn.then(|| "dev".into()),
        withdrawn_at: withdrawn.then(at),
        in_date: !withdrawn,
    }
}

fn line(problems: Vec<LineProblem>, evidence: Vec<EvidenceView>) -> LineView {
    LineView {
        item_id: 5,
        item_key: "id:A.1".into(),
        position: 1,
        domain: "Access".into(),
        objective: "Least privilege".into(),
        control: "No secret in configuration".into(),
        contact: "PO".into(),
        kpi: "0 secrets".into(),
        evidence_kind: "link_or_file".into(),
        evidence_validity_months: Some(12),
        rule: Some(secrets()),
        answer: Some(AnswerView {
            id: 1,
            item_id: 5,
            value: Lenient::read("no"),
            comment: Some("<b>two</b> left".into()),
            answered_by: "dev".into(),
            answered_by_kind: Lenient::read("person"),
            answered_at: at(),
            measurement_id: None,
            carried_from_id: None,
            carried_by: None,
            carried_at: None,
            needs_confirmation: false,
            withdrawn: false,
            edition: 2,
            suggestion_id: None,
        }),
        evidence,
        edition: 2,
        problems,
        profiles: vec!["PO".into()],
    }
}

/// Line 1 with no answer yet, asked of two profiles.
fn unanswered() -> LineView {
    let mut line = line(vec![LineProblem::Unanswered], Vec::new());
    line.answer = None;
    line.contact = "PO / Arch".into();
    line.profiles = vec!["PO".into(), "ARCH".into()];
    line
}

/// Line 1 as Vectispire measures it: its contact cell names no profile.
fn automatic() -> LineView {
    let mut line = unanswered();
    line.contact = "AUTO".into();
    line.profiles = Vec::new();
    line
}

/// Line 1 answered no on 11 September, by Vectispire from a measurement or by a person.
fn answered_by(author: &str) -> LineView {
    let mut line = line(Vec::new(), Vec::new());
    if let Some(given) = line.answer.as_mut() {
        given.answered_by = if author == "system" {
            "Vectispire"
        } else {
            "erin"
        }
        .into();
        given.answered_by_kind = Lenient::read(author);
        given.answered_at = Instant::utc(2026, 9, 11, 8, 0, 0).expect("instant");
    }
    line
}

fn measurement(outcome: &str, reason: Option<&str>) -> MeasurementView {
    MeasurementView {
        id: 1,
        item_id: 5,
        purpose: "read".into(),
        rule_kind: "findings_threshold".into(),
        rule_digest: "r".repeat(64),
        bound_rule: Some(secrets()),
        outcome: outcome.into(),
        reason: reason.map(Into::into),
        as_of: Some(at()),
        computed_at: at(),
        computed_by: "dev".into(),
        answer_id: None,
        answer_value: None,
        reconciliation: None,
        evidence_digest: "e".repeat(64),
        evidence: Some(json!({"repositories": [{"repositoryId": 1}]})),
    }
}

fn measured(outcome: &str, answer: Option<&str>) -> MeasuredLineView {
    MeasuredLineView {
        item_id: 5,
        position: 1,
        item_key: "id:A.1".into(),
        rule: Some(secrets()),
        answer: answer.map(Into::into),
        answer_id: None,
        measurement: Some(measurement(
            outcome,
            (outcome == "no_data").then_some("never_examined"),
        )),
        at_submission: None,
        reconciliation: "unanswered".into(),
        problems: Vec::new(),
    }
}

fn checklist(four_eyes: bool, authors: &[&str]) -> ChecklistView {
    ChecklistView {
        checklist: revision("submitted"),
        project_name: "Payments".into(),
        offers_not_applicable: true,
        answer_words: words(),
        authors: authors.iter().map(|a| (*a).to_owned()).collect(),
        four_eyes,
        ready_to_submit: true,
        lines: vec![line(Vec::new(), Vec::new())],
    }
}

#[component]
fn Host(lang: Lang, screen: &'static str, writes: bool) -> Element {
    match screen {
        "templates" => rsx! {
            TemplateTable { lang, writes, templates: vec![TemplateView {
                id: 1, slug: "release".into(), name: "Release checklist".into(), created_at: at(), created_by: "lead".into(),
                versions: vec![summary("published"), VersionSummary { ordinal: 3, status: "draft".into(), ..summary("draft") }],
            }], on_open: move |_| {}, on_new_version: move |_| {} }
        },
        "grid" => {
            let mut draft = LayoutDraft {
                sheet: "Checklist".into(),
                first_item_row: "5".into(),
                last_item_row: "6".into(),
                ..LayoutDraft::default()
            };
            draft.columns.insert(
                vectispire_domain::checklists::layout::Column::Control,
                "c".into(),
            );
            draft.header.insert(
                vectispire_domain::checklists::layout::HeaderField::Date,
                ("B2".into(), "C2".into()),
            );
            rsx! { SheetGrid { lang, draft, cells: vec![
                PreviewCell { reference: "C5".into(), row: 5, column: "C".into(), text: "<script>alert(1)</script>".into(), formula: false },
                PreviewCell { reference: "C2".into(), row: 2, column: "C".into(), text: "2026-01-01".into(), formula: true },
                PreviewCell { reference: "AA9".into(), row: 9, column: "AA".into(), text: "far".into(), formula: false },
            ] } }
        }
        "items" => rsx! {
            ItemsTable { lang, editable: writes, items: vec![item("id:A.1", 5, Some(secrets())), item("id:A.2", 6, None)],
                evidence_edits: BTreeMap::new(), rule_edits: BTreeMap::from([("id:A.2".to_owned(), Some(skeleton(Some(Kind::ChangeReview))))]),
                on_evidence: move |_| {}, on_edit_rule: move |_| {} }
        },
        "pairing" => rsx! {
            PairingTable { lang, previous: Some(1), editable: writes, on_unpair: move |_| {}, pairing: vec![
                PairingChange { change: "changed".into(), paired_by_hand: true, read_key: Some("text:new".into()), row: Some(5), control: Some("Reworded".into()), previous_key: Some("text:old".into()), previous_row: Some(5), previous_control: Some("Original".into()) },
                PairingChange { change: "added".into(), paired_by_hand: false, read_key: Some("text:x".into()), row: Some(6), control: Some("New".into()), previous_key: None, previous_row: None, previous_control: None },
            ] }
        },
        "line-unanswered" => rsx! {
            LineCard { lang, words: words(), live: true, editable: writes, busy: false,
                line: unanswered(), measured: None, refused: Vec::new(), conflict: None,
                offers_not_applicable: true, saved: true,
                on_act: move |_| {}, on_measured: move |_| {} }
        },
        "line-auto" => rsx! {
            LineCard { lang, words: words(), live: true, editable: writes, busy: false,
                line: automatic(), measured: None, refused: Vec::new(), conflict: None,
                on_act: move |_| {}, on_measured: move |_| {} }
        },
        "chapter" => rsx! {
            ChapterSummary { lang, name: "Access".to_owned(), done: 1, total: 3 }
            ChapterSummary { lang, name: String::new(), done: 0, total: 0 }
        },
        "line" => rsx! {
            LineCard { lang, words: words(), live: true, editable: writes, busy: false,
                line: line(vec![LineProblem::CommentRequired], vec![
                    proof(1, "link", Some("javascript:alert(1)"), false),
                    proof(2, "link", Some("https://wiki.example/pentest"), false),
                    proof(3, "file", None, false),
                    proof(4, "file", None, true),
                ]),
                measured: Some(measured("pass", None)),
                refused: Vec::new(), conflict: None,
                on_act: move |_| {}, on_measured: move |_| {} }
        },
        "unanswered" => rsx! {
            LineCard { lang, words: words(), live: true, editable: writes, busy: false,
                line: LineView { answer: None, ..line(vec![LineProblem::Unanswered], Vec::new()) },
                measured: Some(measured("pass", None)),
                refused: Vec::new(), conflict: None,
                on_act: move |_| {}, on_measured: move |_| {} }
        },
        "lapsed-system" | "lapsed-person" | "measured-system" => {
            let (author, outcome, reconciliation) = match screen {
                "lapsed-system" => ("system", "no_data", "declared_not_measured"),
                "lapsed-person" => ("person", "no_data", "declared_not_measured"),
                _ => ("system", "fail", "consistent"),
            };
            rsx! { LineCard { lang, words: words(), live: true, editable: writes, busy: false,
            line: answered_by(author),
            measured: Some(MeasuredLineView { answer: Some("no".into()), answer_id: Some(1),
                reconciliation: reconciliation.into(), ..measured(outcome, None) }),
            refused: Vec::new(), conflict: None,
            on_act: move |_| {}, on_measured: move |_| {} } }
        }
        "choice" => {
            let fine = OfferedVersion {
                template_slug: "release".into(),
                template_name: "Release checklist".into(),
                version: 3,
                label: None,
                item_count: 4,
                offers_not_applicable: false,
                published_at: Some(at()),
                unrenderable: None,
            };
            let broken = OfferedVersion {
                version: 2,
                unrenderable: Some(Unrenderable {
                    detail: "a formula".into(),
                    cells: Vec::new(),
                }),
                ..fine.clone()
            };
            rsx! { VersionChoice { lang, offered: vec![fine, broken], label: "Version".to_owned(), action: "Open".to_owned(), busy: false, on_choose: move |_| {} } }
        }
        "no-data" => rsx! {
            LineCard { lang, words: words(), live: true, editable: writes, busy: false,
                line: LineView { answer: None, ..line(vec![LineProblem::Unanswered], Vec::new()) },
                measured: Some(measured("no_data", None)),
                refused: vec![LineProblem::Unanswered], conflict: None,
                on_act: move |_| {}, on_measured: move |_| {} }
        },
        "measured-live" | "measured-signed" | "measured-stored" => {
            let measured = MeasurementsView {
                project_id: 9,
                revision: 3,
                status: Lenient::read(if screen == "measured-signed" {
                    "signed_off"
                } else {
                    "submitted"
                }),
                live: screen == "measured-live",
                computed_at: Some(at()),
                lines: Vec::new(),
                repository_names: BTreeMap::new(),
            };
            rsx! { MeasurementsLine { lang, measured } }
        }
        "proof" => rsx! {
            ProofForm { lang, item: 5, file_asked: writes, busy: false, on_save: move |_| {}, on_cancel: move |()| {} }
        },
        "header" => {
            rsx! { RevisionHeader { lang, view: checklist(true, &["dev"]), latest: true, writes } }
        }
        "history" => rsx! {
            HistoryView { lang, words: words(), history: LineHistory { project_id: 9, revision: 3, item_id: 5,
                answers: line(Vec::new(), Vec::new()).answer.into_iter().collect(),
                evidence: vec![proof(4, "file", None, true)] } }
        },
        "contacts" => rsx! {
            ContactsPanel { lang, writes, on_link: move |_| {},
                candidates: vec![Candidate { account_id: 7, name: Some("Dana".into()) }],
                contacts: ContactsView { project_id: 9, revision: Some(3), draft: true, profiles: vec![
                    ContactView { profile: "po".into(), label: "PO".into(), open_lines: 2, account_id: Some(7), account_name: Some("Dana".into()), warning: Some("no_email".into()), mine: false },
                    ContactView { profile: "arch".into(), label: "Arch".into(), open_lines: 0, account_id: None, account_name: None, warning: None, mine: false },
                ] } }
        },
        _ => rsx! {
            RevisionsTable { lang, shown: 3, on_show: move |_| {}, on_document: move |_| {},
                revisions: vec![revision("submitted"), RevisionSummary { revision: 2, status: Lenient::read("signed_off"), signed_off_at: Some(at()), ..revision("signed_off") }] }
        },
    }
}

fn render(lang: Lang, screen: &'static str, writes: bool) -> String {
    let mut dom = VirtualDom::new_with_props(
        Host,
        HostProps {
            lang,
            screen,
            writes,
        },
    );
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

// ---------------------------------------------------------------------------------------------- templates

#[test]
fn a_new_version_is_offered_to_a_security_lead_alone() {
    let lead = render(Lang::En, "templates", true);
    assert!(lead.contains("New version from a workbook"), "{lead}");
    assert!(
        lead.contains("Published") && lead.contains("Draft"),
        "{lead}"
    );
    assert!(lead.contains("Open version 3 of release"), "{lead}");
    let reader = render(Lang::En, "templates", false);
    assert!(!reader.contains("New version from a workbook"), "{reader}");
    assert!(reader.contains("Open version 2 of release"), "{reader}");
    let french = render(Lang::Fr, "templates", false);
    assert!(french.contains("Publiée"), "{french}");
}

#[test]
fn a_sheet_is_drawn_as_text_in_the_sheets_order_with_the_layout_marked() {
    let grid = render(Lang::En, "grid", false);
    assert!(
        grid.contains("&#60;script&#62;"),
        "a cell's text is escaped: {grid}"
    );
    assert!(!grid.contains("<script>"), "{grid}");
    assert!(grid.contains("item-cell"), "{grid}");
    assert!(grid.contains("header-cell"), "{grid}");
    assert!(grid.contains("ƒ"), "{grid}");
    let c = grid.find(">C<").expect("column C");
    let aa = grid.find(">AA<").expect("column AA");
    assert!(c < aa, "AA comes after C in a sheet, not before: {grid}");
}

#[test]
fn the_items_are_edited_only_where_the_route_allows() {
    let lead = render(Lang::En, "items", true);
    assert!(lead.contains("<select"), "{lead}");
    assert!(lead.contains("Rule of row 6"), "{lead}");
    assert!(
        lead.contains("Not saved"),
        "a rule kept and not sent is said so: {lead}"
    );
    assert!(lead.contains("Findings within thresholds"), "{lead}");
    let reader = render(Lang::En, "items", false);
    assert!(!reader.contains("<select"), "{reader}");
    assert!(!reader.contains("Rule of row"), "{reader}");
    assert!(reader.contains("valid 12 months"), "{reader}");
    assert!(render(Lang::Fr, "items", false).contains("Lien ou fichier"));
}

#[test]
fn a_pair_made_by_hand_is_undone_only_on_a_draft_a_lead_edits() {
    let lead = render(Lang::En, "pairing", true);
    assert!(lead.contains("Unpair"), "{lead}");
    assert!(
        lead.contains("1 changed") && lead.contains("1 added"),
        "{lead}"
    );
    assert!(!render(Lang::En, "pairing", false).contains("Unpair"));
}

#[test]
fn the_layout_is_checked_before_it_is_sent_and_sent_as_the_route_reads_it() {
    let mut draft = LayoutDraft {
        sheet: "Checklist".into(),
        ..LayoutDraft::default()
    };
    assert_eq!(draft.problem(), Some(LayoutProblem::Required));
    for (column, letters) in [("control", "c"), ("answer", "d"), ("comment", "e")] {
        let column =
            vectispire_domain::checklists::layout::Column::from_wire(column).expect("column");
        draft.columns.insert(column, letters.into());
    }
    assert_eq!(draft.problem(), Some(LayoutProblem::Rows));
    draft.first_item_row = "9".into();
    draft.last_item_row = "5".into();
    assert_eq!(
        draft.problem(),
        Some(LayoutProblem::Rows),
        "the first row after the last"
    );
    draft.last_item_row = "40".into();
    draft.header.insert(
        vectispire_domain::checklists::layout::HeaderField::Date,
        ("B2".into(), String::new()),
    );
    assert_eq!(
        draft.problem(),
        Some(LayoutProblem::HeaderCells),
        "one cell of two"
    );
    draft.header.insert(
        vectispire_domain::checklists::layout::HeaderField::Date,
        ("b2".into(), "c2".into()),
    );
    assert_eq!(draft.problem(), Some(LayoutProblem::Words));
    draft.yes = "Oui".into();
    draft.no = "Non".into();
    draft.offers_not_applicable = true;
    assert_eq!(draft.problem(), Some(LayoutProblem::NotApplicable));
    draft.not_applicable = "N/A".into();
    assert_eq!(draft.problem(), None);
    let form = draft.form();
    assert_eq!(form.columns.get("control").map(String::as_str), Some("C"));
    assert_eq!(form.first_item_row, Some(9));
    assert_eq!(
        form.header.get("date").and_then(|h| h.value.as_deref()),
        Some("C2")
    );
    assert_eq!(
        form.answers.and_then(|a| a.not_applicable).as_deref(),
        Some("N/A")
    );
    // What the form sends, the domain reads: the same parse the route makes.
    assert!(
        <vectispire_domain::checklists::layout::Layout as vectispire_domain::checklists::template::TryFromLayoutForm>::try_from_form(&draft.form()).is_ok(),
        "{:?}",
        draft.form()
    );
}

#[test]
fn only_the_lines_changed_are_sent_and_a_validity_out_of_bounds_is_refused() {
    let items = vec![item("id:A.1", 5, Some(secrets())), item("id:A.2", 6, None)];
    let mut edits = BTreeMap::new();
    edits.insert(
        "id:A.1".to_owned(),
        EvidenceEdit {
            kind: EvidenceKind::LinkOrFile,
            months: "12".into(),
        },
    );
    assert!(
        evidence_changes(&items, &edits).expect("read").is_empty(),
        "edited back to what it was"
    );
    edits.insert(
        "id:A.2".to_owned(),
        EvidenceEdit {
            kind: EvidenceKind::None,
            months: "999".into(),
        },
    );
    let sent = evidence_changes(&items, &edits).expect("read");
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].evidence_kind.as_deref(), Some("none"));
    assert_eq!(
        sent[0].evidence_validity_months, None,
        "none asks for no validity"
    );
    edits.insert(
        "id:A.2".to_owned(),
        EvidenceEdit {
            kind: EvidenceKind::File,
            months: "121".into(),
        },
    );
    assert_eq!(
        evidence_changes(&items, &edits).err().as_deref(),
        Some("id:A.2")
    );

    // A rule kept as it was — its keys in another order — is no change; an unbinding is one.
    let mut rules = BTreeMap::new();
    rules.insert(
        "id:A.1".to_owned(),
        Some(json!({"thresholds": {"critical": {"maxOpen": 0}}, "scopes": ["builtin:secret"], "maxAgeDays": 7, "kind": "findings_threshold"})),
    );
    assert!(rule_changes(&items, &rules).is_empty());
    rules.insert("id:A.1".to_owned(), None);
    let sent = rule_changes(&items, &rules);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].rule, None);
}

#[test]
fn a_rule_is_read_by_the_servers_own_reader_and_a_skeleton_assumes_nothing() {
    assert!(matches!(read_rule("{"), RuleReading::NotJson(_)));
    for kind in Kind::ALL {
        let typed = skeleton(Some(*kind)).to_string();
        assert!(
            matches!(read_rule(&typed), RuleReading::Refused(_)),
            "a {kind:?} skeleton states no parameter and is refused until it does"
        );
    }
    match read_rule(&skeleton(None).to_string()) {
        RuleReading::Read(rule, _) => assert_eq!(rule.kind(), Kind::FindingsThreshold),
        other => panic!("secrets at zero is whole: {other:?}"),
    }
}

#[test]
fn a_template_refusal_is_worded_by_its_code_with_its_remedy() {
    let changed = Refused::read(
        409,
        r#"{"type":"about:blank","title":"Conflict","status":409,"code":"checklist-template-changed","detail":"changed"}"#,
    );
    let (text, reload) = template_refusal(
        Lang::Fr,
        &changed,
        vectispire_ui::pages::Act::Publish,
        4,
        &[],
    )
    .expect("explained");
    assert!(reload);
    assert!(text.contains('4'), "{text}");
    let unrenderable = Refused::read(
        409,
        r#"{"status":409,"code":"checklist-template-unrenderable","detail":"x","cells":[{"cell":"F7","kind":"shared","range":"F7:F8"}]}"#,
    );
    let (text, reload) = template_refusal(
        Lang::En,
        &unrenderable,
        vectispire_ui::pages::Act::Publish,
        4,
        &[],
    )
    .expect("explained");
    assert!(
        !reload,
        "the workbook never changes: reading it again shows the same"
    );
    assert!(
        text.contains("F7 (the master of a formula shared across F7:F8)"),
        "{text}"
    );
    let four_eyes = Refused::read(
        409,
        r#"{"status":409,"code":"checklist-four-eyes","detail":"x"}"#,
    );
    let retire = template_refusal(
        Lang::En,
        &four_eyes,
        vectispire_ui::pages::Act::Retire,
        4,
        &["lead".into()],
    )
    .expect("explained")
    .0;
    assert!(retire.contains("must retire it"), "{retire}");
    let other = Refused::read(
        400,
        r#"{"status":400,"code":"invalid-request","detail":"no"}"#,
    );
    assert!(template_refusal(Lang::En, &other, vectispire_ui::pages::Act::Edit, 4, &[]).is_none());
}

// ---------------------------------------------------------------------------------------------- a project's checklist

#[test]
fn a_line_shows_its_measurement_answer_and_proofs_and_offers_writes_to_a_writer_alone() {
    let writer = render(Lang::En, "line", true);
    assert!(writer.contains("Met"), "{writer}");
    assert!(
        !writer.contains("as measured"),
        "an answered line keeps its answer: {writer}"
    );
    assert!(writer.contains("Change the answer"), "{writer}");
    assert!(writer.contains("Add evidence"), "{writer}");
    assert!(writer.contains("Withdraw the evidence"), "{writer}");
    assert!(
        writer.contains("No (the template&#39;s word: Non)"),
        "{writer}"
    );
    assert!(
        writer.contains("&#60;b&#62;two&#60;/b&#62;"),
        "a comment is text: {writer}"
    );
    // A link proof is a link only when it is http or https: `javascript:` is shown, never followed.
    assert!(
        writer.contains(r#"href="https://wiki.example/pentest""#),
        "{writer}"
    );
    assert!(!writer.contains(r#"href="javascript:"#), "{writer}");
    assert!(writer.contains("rel=\"noopener noreferrer\""), "{writer}");
    assert!(writer.contains("Download pentest.pdf"), "{writer}");
    assert!(writer.contains("withdrawn by dev"), "{writer}");
    assert!(writer.contains("Comment required"), "{writer}");

    let reader = render(Lang::En, "line", false);
    for write in [
        "as measured",
        "Change the answer",
        "Add evidence",
        "Withdraw the evidence",
    ] {
        assert!(
            !reader.contains(write),
            "{write} offered to a reader: {reader}"
        );
    }
    assert!(
        reader.contains("Download pentest.pdf"),
        "a reader still downloads: {reader}"
    );
    assert!(render(Lang::Fr, "line", false).contains("Atteint"));
}

#[test]
fn an_unanswered_line_met_is_answered_as_measured_by_a_writer_alone() {
    let writer = render(Lang::En, "unanswered", true);
    assert!(writer.contains("Answer line 1 as measured"), "{writer}");
    assert!(writer.contains("Answer yes, as measured"), "{writer}");
    let reader = render(Lang::En, "unanswered", false);
    assert!(!reader.contains("as measured"), "{reader}");
    assert!(render(Lang::Fr, "unanswered", true).contains("Répondre oui, comme mesuré"));
}

#[test]
fn a_line_without_data_says_why_and_offers_no_measured_answer() {
    let line = render(Lang::En, "no-data", true);
    assert!(line.contains("No data"), "{line}");
    assert!(line.contains("never been examined"), "{line}");
    assert!(!line.contains("as measured"), "{line}");
    assert!(line.contains("Refused for this line:"), "{line}");
}

/// An answer Vectispire recorded from a measurement, read once that measurement has no data, used to say
/// "Declared, not measured" beside "Automatic — measured by Vectispire": a person's declaration and a
/// current measurement, neither true (`f7e9b9dc4`). The answer is dated and the measurement lapsed.
#[test]
fn a_lapsed_automatic_answer_is_dated_and_never_read_as_declared() {
    let lapsed = render(Lang::En, "lapsed-system", true);
    assert!(
        lapsed.contains("Automatic — measured by Vectispire on 2026-09-11, no data since"),
        "{lapsed}"
    );
    assert!(lapsed.contains("Measured before, no data now"), "{lapsed}");
    assert!(!lapsed.contains("Declared, not measured"), "{lapsed}");

    let french = render(Lang::Fr, "lapsed-system", false);
    assert!(
        french.contains("Automatique — mesuré par Vectispire le 2026-09-11, sans données depuis"),
        "{french}"
    );
    assert!(
        french.contains("Mesuré auparavant, sans données aujourd’hui"),
        "{french}"
    );

    // A person's answer without data is still declared, and carries no automatic badge.
    let person = render(Lang::En, "lapsed-person", true);
    assert!(person.contains("Declared, not measured"), "{person}");
    assert!(!person.contains("Automatic"), "{person}");
    assert!(!person.contains("Measured before"), "{person}");

    // Measured now, an automatic answer keeps its plain badge.
    let current = render(Lang::En, "measured-system", true);
    assert!(
        current.contains("Automatic — measured by Vectispire</span>"),
        "{current}"
    );
    assert!(!current.contains("no data since"), "{current}");
    assert!(!current.contains("Measured before"), "{current}");
}

#[test]
fn the_header_says_four_eyes_the_authors_and_the_document() {
    let header = render(Lang::En, "header", true);
    assert!(header.contains("Revision 3"), "{header}");
    assert!(header.contains("opened from revision 2"), "{header}");
    assert!(header.contains("On: whoever signs it off"), "{header}");
    assert!(header.contains("rendered now and not signed"), "{header}");
    assert!(render(Lang::Fr, "header", false).contains("Révision 3"));
}

#[test]
fn the_history_contacts_and_revisions_render() {
    let history = render(Lang::En, "history", false);
    assert!(history.contains("Answers, oldest first"), "{history}");
    assert!(history.contains("withdrawn by dev"), "{history}");
    let writer = render(Lang::En, "contacts", true);
    assert!(writer.contains("Account linked to PO"), "{writer}");
    assert!(writer.contains("No e-mail address"), "{writer}");
    let reader = render(Lang::En, "contacts", false);
    assert!(!reader.contains("<select"), "{reader}");
    assert!(reader.contains("Reminded to the CISOs"), "{reader}");
    let revisions = render(Lang::En, "revisions", false);
    assert!(revisions.contains("Read revision 2"), "{revisions}");
    assert!(
        !revisions.contains("Read revision 3"),
        "the one shown: {revisions}"
    );
    assert!(
        revisions.contains("Download the signed package of revision 2"),
        "{revisions}"
    );
    assert!(
        revisions.contains("Download an unsigned rendering of revision 3"),
        "{revisions}"
    );
}

#[test]
fn a_refusal_is_read_with_its_lines_and_worded_by_its_code() {
    let incomplete = Refused::read(
        409,
        r#"{"status":409,"code":"checklist-incomplete","detail":"x","lines":[{"itemId":5,"position":3,"problems":["comment_required"]},{"itemId":6,"position":1,"problems":["unanswered"]}]}"#,
    );
    assert_eq!(incomplete.cause, Some(Cause::Incomplete));
    assert_eq!(incomplete.incomplete.len(), 2);
    let (text, reload) = checklist_refusal(Lang::En, &incomplete, &[]).expect("explained");
    assert_eq!(
        text,
        "Not every line is ready: lines 1, 3 still need attention."
    );
    assert!(!reload);

    // The answer resting on a measurement that moved: read again and explained, not the server's English.
    let answer = Refused::read(
        409,
        r#"{"status":409,"code":"checklist-measurement-changed","detail":"x"}"#,
    );
    let (text, reload) = checklist_refusal(Lang::Fr, &answer, &[]).expect("explained");
    assert!(reload);
    assert!(text.starts_with("La mesure a changé"), "{text}");
    // At a sign-off, the lines it names: the revision goes back to its authors.
    let sign_off = Refused::read(
        409,
        r#"{"status":409,"code":"checklist-measurement-changed","detail":"x","lines":[{"itemId":5,"position":2,"answer":"yes","outcome":"fail","reason":null,"submittedOutcome":"pass","submittedReason":null}]}"#,
    );
    assert_eq!(sign_off.measured.len(), 1);
    let (text, reload) = checklist_refusal(Lang::En, &sign_off, &[]).expect("explained");
    assert!(
        text.contains("line 2") && text.contains("return the revision"),
        "{text}"
    );
    assert!(!reload);

    let four_eyes = Refused::read(
        409,
        r#"{"status":409,"code":"checklist-four-eyes","detail":"x"}"#,
    );
    let text = checklist_refusal(Lang::En, &four_eyes, &["dev".into(), "ops".into()])
        .expect("explained")
        .0;
    assert!(text.ends_with("Written by: dev, ops."), "{text}");

    let unreadable = Refused::read(502, "<html>bad gateway</html>");
    assert_eq!(unreadable.cause, None);
    assert!(checklist_refusal(Lang::En, &unreadable, &[]).is_none());
}

#[test]
fn the_sign_off_is_withheld_from_who_may_not_give_it() {
    assert_eq!(
        sign_off_block(&checklist(false, &[]), false, "lead"),
        Some(SignOffBlock::NotApprover)
    );
    assert_eq!(
        sign_off_block(&checklist(true, &["Dev"]), true, "dev"),
        Some(SignOffBlock::FourEyes),
        "an author, whatever the case of the name"
    );
    assert_eq!(
        sign_off_block(&checklist(false, &["dev"]), true, "dev"),
        None,
        "four-eyes off"
    );
    assert_eq!(
        sign_off_block(&checklist(true, &["dev"]), true, "lead"),
        None
    );

    let mut then = measurement("pass", None);
    then.purpose = "submission".into();
    let mut line = measured("fail", Some("yes"));
    line.at_submission = Some(then.clone());
    let mut view = MeasurementsView {
        project_id: 9,
        revision: 3,
        status: Lenient::read("submitted"),
        live: true,
        computed_at: Some(at()),
        lines: vec![line.clone()],
        repository_names: BTreeMap::new(),
    };
    assert_eq!(changed_since_submission(&view), vec![1]);
    view.lines[0].measurement = Some(then);
    assert!(changed_since_submission(&view).is_empty());
    view.live = false;
    view.lines = vec![line];
    assert!(
        changed_since_submission(&view).is_empty(),
        "frozen measurements are not judged again"
    );
}

#[test]
fn an_answer_rests_on_its_measurement_only_while_it_is_the_measured_one() {
    let mut draft = AnswerDraft {
        item: 5,
        value: Some(ChecklistAnswer::No),
        comment: String::new(),
        resting: Some(Resting {
            digest: "e".repeat(64),
            offered: ChecklistAnswer::No,
            read_at: Some(at()),
        }),
        suggestion: None,
    };
    assert!(draft.problem().is_some(), "a no needs its reason");
    draft.comment = "two secrets left in the chart".into();
    assert!(draft.problem().is_none());
    let request = draft.request(11);
    assert_eq!(request.measurement_digest, Some("e".repeat(64)));
    assert_eq!(request.edition, Some(11));
    draft.value = Some(ChecklistAnswer::Yes);
    assert_eq!(
        draft.request(11).measurement_digest,
        None,
        "another answer rests on nothing"
    );
}

#[test]
fn a_version_no_sign_off_could_fill_in_is_said_so_and_not_offered() {
    let choice = render(Lang::En, "choice", true);
    let broken = choice
        .find(r#"value="release/2""#)
        .expect("the version is listed");
    let tag = &choice[choice[..broken].rfind("<option").expect("option")..];
    let tag = &tag[..tag.find('>').expect("tag")];
    assert!(tag.contains("disabled"), "{tag}");
    let fine = choice.find(r#"value="release/3""#).expect("listed");
    let tag = &choice[choice[..fine].rfind("<option").expect("option")..];
    assert!(
        !tag[..tag.find('>').expect("tag")].contains("disabled"),
        "{choice}"
    );
    assert!(
        choice.contains("cannot be chosen: no sign-off could fill its workbook in. a formula"),
        "{choice}"
    );
}

#[test]
fn a_file_is_offered_to_save_never_to_open_and_an_unrenderable_version_is_not_offered() {
    let href = save_href(b"PK\x03\x04");
    assert!(
        href.starts_with("data:application/octet-stream;base64,"),
        "{href}"
    );
    let version = OfferedVersion {
        template_slug: "release".into(),
        template_name: "Release checklist".into(),
        version: 2,
        label: None,
        item_count: 4,
        offers_not_applicable: false,
        published_at: Some(at()),
        unrenderable: Some(Unrenderable {
            detail: "x".into(),
            cells: vec![vectispire_domain::checklists::UnrenderableCell {
                cell: "F7".into(),
                kind: "array".into(),
                range: "F7:G9".into(),
            }],
        }),
    };
    let (label, why) = version_option(Lang::En, &version);
    assert!(label.ends_with("cannot be signed off"), "{label}");
    assert!(
        why.expect("why")
            .contains("F7 (an array formula over F7:G9)")
    );
}

#[test]
fn a_proof_day_is_read_as_the_date_field_gives_it_and_lines_keep_the_sheets_groups() {
    assert!(performed_day("2026-10-01"));
    for wrong in ["", "2026-1-01", "01/10/2026", "2026-10-01T00", "2026x10-01"] {
        assert!(!performed_day(wrong), "{wrong}");
    }
    let mut lines = vec![line(Vec::new(), Vec::new()); 3];
    lines[1].objective = "Secrets".into();
    lines[2].domain = "Supply chain".into();
    let groups = by_domain(&lines);
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0].1.len(), 2, "two objectives in the first domain");
    assert_eq!(groups[1].0, "Supply chain");
}

/// The measurements' line and the proof form left the screen as components of their own: each says the same
/// thing on its own.
#[test]
fn the_measurements_say_how_they_were_read() {
    let live = render(Lang::En, "measured-live", false);
    assert!(
        live.contains("Measurements computed now") && live.contains("2026"),
        "{live}"
    );
    let signed = render(Lang::Fr, "measured-signed", false);
    assert!(
        signed.contains("Mesures figées par la validation"),
        "{signed}"
    );
    let stored = render(Lang::En, "measured-stored", false);
    assert!(stored.contains("last stored for this revision"), "{stored}");
}

#[test]
fn the_proof_form_opens_on_a_link_and_warns_when_the_line_asks_for_a_file() {
    let asked = render(Lang::En, "proof", true);
    assert!(
        asked.contains(r#"type="url""#) && asked.contains(r#"type="date""#),
        "{asked}"
    );
    assert!(asked.contains("This line asks for a file"), "{asked}");
    assert!(
        asked.contains("Attach") && !asked.contains(r#"type="file""#),
        "{asked}"
    );
    let free = render(Lang::Fr, "proof", false);
    assert!(
        free.contains("Un lien") && !free.contains("Cette ligne demande un fichier"),
        "{free}"
    );
}

// ---------------------------------------------------------------------------------------------- the lines' filter

/// Five lines as the server splits their contact cells: `PO`, `PO / BA`, `Arch`, `AUTO`, `ARCH`.
fn asked_lines() -> Vec<LineView> {
    let cells: [(&[&str], Vec<LineProblem>); 5] = [
        (&["PO"], vec![LineProblem::Unanswered]),
        (&["PO", "BA"], Vec::new()),
        (&["ARCH"], vec![LineProblem::AwaitingConfirmation]),
        (&[], vec![LineProblem::Unanswered]),
        (&["ARCH"], vec![LineProblem::EvidenceRequired]),
    ];
    cells
        .into_iter()
        .zip(1..)
        .map(|((profiles, problems), n)| LineView {
            item_id: n,
            position: n,
            profiles: profiles.iter().map(|p| (*p).to_owned()).collect(),
            ..line(problems, Vec::new())
        })
        .collect()
}

fn contact(key: &str, label: &str, mine: bool) -> ContactView {
    ContactView {
        profile: key.into(),
        label: label.into(),
        open_lines: 0,
        account_id: mine.then_some(7),
        account_name: None,
        warning: None,
        mine,
    }
}

fn asked_contacts() -> ContactsView {
    ContactsView {
        project_id: 9,
        revision: Some(1),
        draft: true,
        profiles: vec![
            contact("PO", "PO", false),
            contact("ARCH", "Arch", true),
            contact("OPS", "Ops", true),
        ],
    }
}

fn kept(filter: &LineFilter) -> Vec<i64> {
    filter_lines(&asked_lines(), filter)
        .iter()
        .map(|line| line.item_id)
        .collect()
}

#[test]
fn the_filter_keeps_the_lines_of_the_profiles_chosen_and_those_still_to_fill_in() {
    let profiles = |keys: &[&str]| LineFilter {
        profiles: keys.iter().map(|k| (*k).to_owned()).collect(),
        ..LineFilter::default()
    };
    assert_eq!(kept(&LineFilter::default()), vec![1, 2, 3, 4, 5]);
    assert!(!LineFilter::default().active());
    // A line of `PO / BA` is both profiles'; a line of `AUTO` is nobody's, hidden once a profile is chosen.
    assert_eq!(kept(&profiles(&["BA"])), vec![2]);
    assert_eq!(kept(&profiles(&["PO"])), vec![1, 2]);
    assert_eq!(kept(&profiles(&["BA", "ARCH"])), vec![2, 3, 5]);
    // Still to fill in: unanswered or awaiting its confirmation — a line kept back for a proof has its answer.
    let to_fill = LineFilter {
        to_fill: true,
        ..LineFilter::default()
    };
    assert!(to_fill.active());
    assert_eq!(kept(&to_fill), vec![1, 3, 4]);
    assert_eq!(
        kept(&LineFilter {
            to_fill: true,
            ..profiles(&["ARCH"])
        }),
        vec![3]
    );
    assert!(still_to_fill(&asked_lines()[2]) && !still_to_fill(&asked_lines()[4]));
    // The shortcuts: a proof owed (missing or expired), and the reader's own profiles.
    assert_eq!(kept(&Shortcut::AwaitingProof.filter(&[])), vec![5]);
    assert_eq!(kept(&Shortcut::Contradicted.filter(&[])), Vec::<i64>::new());
    assert_eq!(
        kept(&Shortcut::Mine.filter(&["ARCH".to_owned()])),
        vec![3, 5]
    );
    assert_eq!(Shortcut::All.filter(&[]), LineFilter::default());
    assert!(Shortcut::AwaitingProof.filter(&[]).active());
}

#[test]
fn the_line_shown_follows_the_choice_while_the_filter_keeps_it_and_j_k_stop_at_either_end() {
    let lines = asked_lines();
    // Nothing chosen: the first still to fill in, then the first of all.
    assert_eq!(shown_line(&lines, None), Some(1));
    assert_eq!(shown_line(&lines, Some(4)), Some(4));
    let proofs = filter_lines(&lines, &Shortcut::AwaitingProof.filter(&[]));
    // Chosen, then hidden by the filter: the detail moves to a line the rows list.
    assert_eq!(shown_line(&proofs, Some(1)), Some(5));
    assert_eq!(shown_line(&[], Some(1)), None);
    let answered: Vec<LineView> = lines
        .iter()
        .filter(|l| !still_to_fill(l))
        .cloned()
        .collect();
    assert_eq!(shown_line(&answered, None), Some(2));

    assert_eq!(step(&lines, Some(2), true), Some(3));
    assert_eq!(step(&lines, Some(2), false), Some(1));
    assert_eq!(step(&lines, Some(5), true), None);
    assert_eq!(step(&lines, Some(1), false), None);
    assert_eq!(step(&lines, Some(9), true), None);

    // The next to fill: after the line shown, round to the top, never the line shown itself.
    assert_eq!(next_to_fill(&lines, None), Some(1));
    assert_eq!(next_to_fill(&lines, Some(1)), Some(3));
    assert_eq!(next_to_fill(&lines, Some(4)), Some(1));
    assert_eq!(next_to_fill(&answered, None), None);
    let only = vec![lines[0].clone()];
    assert_eq!(next_to_fill(&only, Some(1)), None);
}

#[test]
fn the_profiles_offered_are_the_lines_own_in_the_column_s_spelling_and_mine_are_linked_to_me() {
    let lines = asked_lines();
    let pairs = |options: Vec<(String, String)>| {
        options
            .into_iter()
            .map(|(key, label)| format!("{key}={label}"))
            .collect::<Vec<_>>()
    };
    // In the order the lines first name them; the key itself while the contacts are not read.
    assert_eq!(
        pairs(profile_options(&lines, Some(&asked_contacts()))),
        vec!["PO=PO", "BA=BA", "ARCH=Arch"]
    );
    assert_eq!(
        pairs(profile_options(&lines, None)),
        vec!["PO=PO", "BA=BA", "ARCH=ARCH"]
    );
    // OPS is linked to me but no line names it: nothing of mine to show for it.
    assert_eq!(my_profiles(&lines, Some(&asked_contacts())), vec!["ARCH"]);
    assert!(my_profiles(&lines, None).is_empty());
}

#[component]
fn FilterHost(lang: Lang, filter: LineFilter, contacts: Option<ContactsView>) -> Element {
    rsx! { LineFilterBar { lang, lines: asked_lines(), contacts, filter, on_change: move |_| {} } }
}

fn render_filter(lang: Lang, filter: LineFilter, contacts: Option<ContactsView>) -> String {
    let mut dom = VirtualDom::new_with_props(
        FilterHost,
        FilterHostProps {
            lang,
            filter,
            contacts,
        },
    );
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

#[test]
fn the_filter_bar_says_how_many_lines_it_shows_and_offers_mine_only_when_linked() {
    let idle = render_filter(Lang::En, LineFilter::default(), Some(asked_contacts()));
    assert!(
        idle.contains("Asked of") && idle.contains("Arch") && idle.contains("BA"),
        "{idle}"
    );
    // One chip a shortcut, each with the count it would show.
    assert!(idle.contains("My lines"), "{idle}");
    for (chip, count) in [
        ("To fill", 3),
        ("My lines", 2),
        ("Awaiting proof", 1),
        ("Measurement contradicted", 0),
        ("All", 5),
    ] {
        assert!(
            idle.contains(&format!("{chip} <span class=\"chip-count\">{count}</span>")),
            "{chip}: {idle}"
        );
    }
    // Every line shown: "All" is the chip pressed, and only it.
    assert_eq!(idle.matches(r#"aria-pressed="true""#).count(), 1, "{idle}");
    assert!(
        !idle.contains("lines shown") && !idle.contains("Show every line"),
        "{idle}"
    );

    let unlinked = render_filter(Lang::En, LineFilter::default(), None);
    assert!(!unlinked.contains("My lines"), "{unlinked}");

    let narrowed = LineFilter {
        profiles: vec!["ARCH".into()],
        ..LineFilter::default()
    };
    let shown = render_filter(Lang::En, narrowed, Some(asked_contacts()));
    assert!(shown.contains("2 of 5 lines shown"), "{shown}");
    assert!(shown.contains("Show every line"), "{shown}");
    assert!(!shown.contains("No line matches"), "{shown}");

    let nothing = LineFilter {
        profiles: vec!["BA".into()],
        to_fill: true,
        ..LineFilter::default()
    };
    let none = render_filter(Lang::Fr, nothing, Some(asked_contacts()));
    assert!(none.contains("0 lignes sur 5 affichées"), "{none}");
    assert!(
        none.contains("Aucune ligne ne correspond à ce filtre."),
        "{none}"
    );
    assert!(
        none.contains("Demandé à") && none.contains("Mes lignes"),
        "{none}"
    );
}

// ------------------------------------------------------------------------------- cards, chapters, direct answers

#[test]
fn a_card_reads_as_a_question_with_whom_it_is_asked_of_and_what_it_is_judged_on() {
    let card = render(Lang::En, "line-unanswered", true);
    assert!(card.contains("No secret in configuration"), "{card}");
    assert!(card.contains("Judged on:"), "{card}");
    assert!(card.contains("0 secrets"), "{card}");
    // One chip a profile, by the server's split: `PO / Arch` is two, never the cell as one.
    assert!(card.contains("Asked of PO"), "{card}");
    assert!(card.contains("Asked of ARCH"), "{card}");
    assert!(!card.contains("PO / Arch"), "{card}");
    assert!(render(Lang::Fr, "line-unanswered", true).contains("Demandé à PO"));

    // A cell naming no profile (`AUTO`) is shown as written, and is nobody's chip.
    let automatic = render(Lang::En, "line-auto", true);
    assert!(automatic.contains("Contact:"), "{automatic}");
    assert!(automatic.contains("AUTO"), "{automatic}");
    assert!(!automatic.contains("Asked of"), "{automatic}");
}

#[test]
fn an_unanswered_line_is_answered_on_its_card_by_a_writer_alone_and_an_answered_one_is_not() {
    let writer = render(Lang::En, "line-unanswered", true);
    for answer in [
        "Answer Yes (the template&#39;s word: Oui) on line 1",
        "Answer No (the template&#39;s word: Non) on line 1",
        "on line 1",
    ] {
        assert!(writer.contains(answer), "{answer}: {writer}");
    }
    assert_eq!(
        writer.matches("class=\"answer-now\"").count(),
        3,
        "{writer}"
    );
    assert!(!writer.contains("Change the answer"), "{writer}");
    assert!(writer.contains("Saved"), "{writer}");

    let reader = render(Lang::En, "line-unanswered", false);
    assert!(
        !reader.contains("answer-now"),
        "offered to a reader: {reader}"
    );

    // "Not applicable" only where the version offers it.
    let without = render(Lang::En, "line-auto", true);
    assert_eq!(
        without.matches("class=\"answer-now\"").count(),
        2,
        "{without}"
    );
    assert!(!without.contains("Saved"), "{without}");

    // An answer given is changed behind its own button, never by a click on the card.
    let answered = render(Lang::En, "line", true);
    assert!(!answered.contains("answer-now"), "{answered}");
    assert!(answered.contains("Change the answer"), "{answered}");
    assert!(!answered.contains("Saved"), "{answered}");
}

#[test]
fn a_yes_chosen_on_the_card_is_sent_and_a_no_still_owes_its_reason() {
    let yes = AnswerDraft::direct(5, ChecklistAnswer::Yes);
    assert_eq!(yes.problem(), None);
    assert_eq!(yes.request(4).value.as_deref(), Some("yes"));
    assert_eq!(yes.request(4).comment, None);
    assert_eq!(yes.request(4).measurement_digest, None);
    for value in [ChecklistAnswer::No, ChecklistAnswer::NotApplicable] {
        assert!(
            AnswerDraft::direct(5, value).problem().is_some(),
            "{value} sent without its reason"
        );
    }
}

#[test]
fn a_chapter_counts_the_lines_that_have_their_answer_and_the_first_with_work_left_is_unfolded() {
    let answered = || line(Vec::new(), Vec::new());
    let mut awaiting = answered();
    awaiting.problems = vec![LineProblem::AwaitingConfirmation];
    // A proof missing keeps the line from the submission, not from having its answer.
    let mut unproved = answered();
    unproved.problems = vec![LineProblem::EvidenceRequired];
    let mut done = answered();
    done.domain = "Done".into();
    let mut second = unanswered();
    second.domain = "Second".into();
    let mut third = unanswered();
    third.domain = "Third".into();

    let chapters = by_domain(&[done, second.clone(), awaiting.clone(), unproved, third]);
    assert_eq!(chapters.len(), 4, "{chapters:?}");
    assert_eq!(chapter_progress(&chapters[0].1), (1, 1));
    assert_eq!(chapter_progress(&chapters[1].1), (0, 1));
    // Carried and awaiting its confirmation: an answer, not yet the line's.
    assert_eq!(chapter_progress(&chapters[2].1), (1, 2));

    let bar = render(Lang::En, "chapter", false);
    assert!(bar.contains("Access"), "{bar}");
    assert!(bar.contains("1 / 3"), "{bar}");
    assert!(bar.contains("1 of 3 lines answered"), "{bar}");
    assert!(
        bar.contains(r#"max="3""#) && bar.contains(r#"value="1""#),
        "{bar}"
    );
    assert!(render(Lang::Fr, "chapter", false).contains("1 lignes sur 3 ont leur réponse"));
}

// ------------------------------------------------------------------------------ rows and the header's progress

#[component]
fn RowHost(lang: Lang, line: LineView, chosen: bool) -> Element {
    rsx! { LineRow { lang, line, words: words(), chosen, on_choose: move |_| {} } }
}

fn render_row(lang: Lang, line: LineView, chosen: bool) -> String {
    let mut dom = VirtualDom::new_with_props(RowHost, RowHostProps { lang, line, chosen });
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

#[test]
fn a_row_says_at_a_glance_what_its_line_still_asks_or_how_it_was_answered() {
    let todo = render_row(Lang::En, unanswered(), true);
    assert!(todo.contains("No secret in configuration"), "{todo}");
    assert!(
        todo.contains("row-tag todo") && todo.contains("To fill"),
        "{todo}"
    );
    assert!(
        todo.contains(r#"aria-current="true""#) && todo.contains("line-row chosen"),
        "{todo}"
    );
    assert!(render_row(Lang::Fr, unanswered(), false).contains("À remplir"));

    // Answered "no" and nothing owed: the answer is the tag, in the template's word, marked as a "no".
    let no = render_row(Lang::En, line(Vec::new(), Vec::new()), false);
    assert!(
        no.contains("row-tag bad") && no.contains("the template&#39;s word: Non"),
        "{no}"
    );
    assert!(no.contains(r#"aria-current="false""#), "{no}");

    let proof = render_row(
        Lang::En,
        line(vec![LineProblem::EvidenceRequired], Vec::new()),
        false,
    );
    assert!(proof.contains("row-tag warn"), "{proof}");

    let contradicted = render_row(
        Lang::En,
        line(vec![LineProblem::MeasurementContradicted], Vec::new()),
        false,
    );
    assert!(contradicted.contains("row-tag bad"), "{contradicted}");
}

#[component]
fn ProgressHost(lang: Lang, lines: Vec<LineView>) -> Element {
    let view = ChecklistView {
        lines,
        ..checklist(false, &[])
    };
    rsx! { ChecklistProgress { lang, checklist: view, current: None, on_next: move |_| {} } }
}

fn render_progress(lang: Lang, lines: Vec<LineView>) -> String {
    let mut dom = VirtualDom::new_with_props(ProgressHost, ProgressHostProps { lang, lines });
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

#[test]
fn the_header_counts_the_lines_that_have_their_answer_and_leads_to_the_next_to_fill() {
    let open = render_progress(Lang::En, asked_lines());
    // Lines 2 and 5 have their answer (a proof owed is not an answer missing); 1, 3 and 4 do not.
    assert!(open.contains("2 / 5 answered"), "{open}");
    assert!(
        open.contains(r#"max="5""#) && open.contains(r#"value="2""#),
        "{open}"
    );
    assert!(open.contains("Next to fill"), "{open}");
    assert!(render_progress(Lang::Fr, asked_lines()).contains("2 / 5 répondues"));

    let done = render_progress(Lang::En, vec![line(Vec::new(), Vec::new())]);
    assert!(done.contains("Every line has its answer"), "{done}");
    assert!(!done.contains("Next to fill"), "{done}");
}
