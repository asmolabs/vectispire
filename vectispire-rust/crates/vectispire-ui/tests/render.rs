//! The screens render, in both languages, with no browser: `dioxus-ssr` runs the components and
//! prints their HTML. What it cannot show — events, requests, routing — is the browser build's.

// The issue fixture is one `json!` of fifty members.
#![recursion_limit = "256"]
#![expect(clippy::expect_used)]

use dioxus::prelude::*;
use vectispire_domain::api::UserSummary;
use vectispire_domain::view::ViewMode;
use vectispire_ui::api::Api;
use vectispire_ui::i18n::Lang;
use vectispire_ui::pages::{ChangePassword, Login, RequiredSecondFactor};
use vectispire_ui::session::{NoticeSignal, Session, SessionNotice, SessionSignal};

#[derive(Props, Clone, PartialEq)]
struct HostProps {
    lang: Lang,
    signed_in: bool,
    screen: &'static str,
}

#[expect(non_snake_case)]
fn Host(props: HostProps) -> Element {
    let session = props.signed_in.then(|| Session {
        token: "t".into(),
        user: UserSummary {
            username: "admin".into(),
            display_name: None,
            role: vectispire_domain::role::Role::Superuser,
            must_change_password: props.screen != "enrol",
            mfa_enabled: false,
            second_factor_required: props.screen == "enrol",
            view: vectispire_domain::view::ViewMode::Normal,
            language: None,
        },
    });
    use_context_provider::<SessionSignal>(|| Signal::new(session));
    let saving = use_signal(|| false);
    let unsaved = use_signal(|| false);
    let notice = match props.screen {
        "expired" => Some(SessionNotice::Expired),
        "again" => Some(SessionNotice::SignInAgain),
        _ => None,
    };
    use_context_provider::<NoticeSignal>(|| Signal::new(notice));
    use_context_provider(|| Signal::new(props.lang));
    use_context_provider(Api::default);
    match props.screen {
        "login" | "expired" | "again" => rsx! { Login {} },
        "enrol" => rsx! { RequiredSecondFactor {} },
        "view-simplified" | "view-normal" => rsx! {
            vectispire_ui::app::ViewSwitch {
                view: if props.screen == "view-simplified" { ViewMode::Simplified } else { ViewMode::Normal },
                lang: props.lang,
                token: vectispire_ui::session::Bearer::SignedOut,
                saving,
                unsaved,
            }
        },
        _ => rsx! { ChangePassword {} },
    }
}

fn render(lang: Lang, signed_in: bool, screen: &'static str) -> String {
    let mut dom = VirtualDom::new_with_props(
        Host,
        HostProps {
            lang,
            signed_in,
            screen,
        },
    );
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

/// The session the server stopped accepting: the sign-in says why it is there, in both languages, and only then.
#[test]
fn the_sign_in_says_the_session_expired_when_it_did() {
    let en = render(Lang::En, false, "expired");
    assert!(en.contains("Your session has expired"), "{en}");
    assert!(en.contains(r#"type="password""#), "{en}");
    let fr = render(Lang::Fr, false, "expired");
    assert!(fr.contains("Votre session a expiré"), "{fr}");
    let plain = render(Lang::En, false, "login");
    assert!(!plain.contains("expired"), "{plain}");
}

/// An account that owes a second factor, signed in without one, sees its enrolment and the sign-out, nothing else, in
/// both languages; once it is on, the sign-in says to come back with the code.
#[test]
fn an_account_owing_a_second_factor_is_taken_to_its_enrolment() {
    let en = render(Lang::En, true, "enrol");
    assert!(
        en.contains("A second factor is required")
            && en.contains("Every role but a plain user signs in with a second factor")
            && en.contains("Turn on the second factor")
            && en.contains("Sign out"),
        "{en}"
    );
    // Whose account owes it, under the brand: a reader on the wrong one sees it, and signs out.
    assert!(
        en.contains("Signed in as admin") && en.contains("Vectispire"),
        "{en}"
    );
    let fr = render(Lang::Fr, true, "enrol");
    assert!(
        fr.contains("Un second facteur est requis") && fr.contains("Activer le second facteur"),
        "{fr}"
    );
    let again = render(Lang::En, false, "again");
    assert!(
        again.contains("Your second factor is on. Sign in again with its code."),
        "{again}"
    );
    let encore = render(Lang::Fr, false, "again");
    assert!(
        encore.contains("Votre second facteur est activé"),
        "{encore}"
    );
}

#[test]
fn the_sign_in_renders_in_both_languages_with_a_password_field() {
    let en = render(Lang::En, false, "login");
    assert!(en.contains("Sign in") && en.contains("Username"), "{en}");
    assert!(
        en.contains(r#"type="password""#) && en.contains(r#"autocomplete="current-password""#),
        "{en}"
    );
    let fr = render(Lang::Fr, false, "login");
    assert!(fr.contains("Se connecter"), "{fr}");
    assert!(
        fr.contains("Nom d&#39;utilisateur") || fr.contains("Nom d'utilisateur"),
        "{fr}"
    );
}

#[test]
fn the_password_change_asks_for_the_current_one() {
    let fr = render(Lang::Fr, true, "change");
    assert!(
        fr.contains("Mot de passe actuel")
            && fr.contains("Au moins 12 caractères")
            && fr.contains("mots de passe les plus courants"),
        "{fr}"
    );
    assert_eq!(fr.matches(r#"type="password""#).count(), 3);
    // A temporary password is not a trap: whose it is is said, and the way out is offered.
    assert!(
        fr.contains("Connecté comme admin") && fr.contains("Déconnexion"),
        "{fr}"
    );
}

#[test]
fn the_policy_table_reads_the_rules_in_both_languages() {
    use vectispire_domain::api::GatePolicyView;
    use vectispire_ui::pages::PolicyTable;

    fn row() -> GatePolicyView {
        GatePolicyView {
            kind: vectispire_domain::api::PolicyKind::Global,
            target_id: None,
            target_name: None,
            version: 3,
            fail_on_severity: Some("medium".into()),
            fail_on_kev: true,
            fixable_only: false,
            include_triaged: false,
            include_ai_review: false,
            fail_on_uncovered_languages: false,
            include_plugins: true,
            note: None,
            created_by: Some("ciso".into()),
            created_at: vectispire_kernel::instant::Instant::utc(2026, 6, 1, 12, 0, 0),
        }
    }
    let render =
        |lang| dioxus_ssr::render_element(rsx! { PolicyTable { lang, rows: vec![row()] } });
    let en = render(Lang::En);
    assert!(
        en.contains("Global policy") && en.contains("version 3") && en.contains("Medium and above"),
        "{en}"
    );
    assert!(en.contains("Set by ciso on 2026-06-01 12:00:00"), "{en}");
    let fr = render(Lang::Fr);
    assert!(
        fr.contains("Politique globale")
            && fr.contains("Moyenne et au-dessus")
            && fr.contains("non compté"),
        "{fr}"
    );
}

#[test]
fn the_agent_table_reads_the_fleet_in_both_languages() {
    use vectispire_domain::agent_admin::AgentSummary;
    use vectispire_ui::pages::AgentTable;

    // As the server sends it: a delegated agent with no verified sealing key, and one never heard from.
    let rows: Vec<AgentSummary> = serde_json::from_value(serde_json::json!([
        {"id": "6f1c1a52-6a0e-4a35-9a43-0d3c2b1a0001", "name": "edge-7", "description": null, "kind": "remote",
         "enabled": true, "credentialsMode": "delegated", "labels": "gpu", "sealsCredentials": false,
         "signsResults": true, "maxConcurrent": 2, "hostname": "runner-7", "platform": null, "version": null,
         "contractVersion": "1", "lastSeenAt": "2026-06-01T12:00:00Z", "online": true, "runningScans": 1,
         "executors": null, "executorsReportedAt": null},
        {"id": "6f1c1a52-6a0e-4a35-9a43-0d3c2b1a0002", "name": "spare", "description": "Secondary runner", "kind": "remote",
         "enabled": false, "credentialsMode": "local", "labels": null, "sealsCredentials": false,
         "signsResults": false, "maxConcurrent": 1, "hostname": null, "platform": null, "version": null,
         "contractVersion": null, "lastSeenAt": null, "online": false, "runningScans": 0,
         "executors": null, "executorsReportedAt": null}
    ]))
    .expect("rows");
    #[derive(Props, Clone, PartialEq)]
    struct FleetProps {
        lang: Lang,
        rows: Vec<AgentSummary>,
    }
    // Inside a component: an event handler is made in a Dioxus runtime.
    #[expect(non_snake_case)]
    fn Fleet(props: FleetProps) -> Element {
        rsx! { AgentTable { lang: props.lang, rows: props.rows, on_action: move |_| {} } }
    }
    let render = |lang| {
        let mut dom = VirtualDom::new_with_props(
            Fleet,
            FleetProps {
                lang,
                rows: rows.clone(),
            },
        );
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    };
    let en = render(Lang::En);
    for expected in [
        "edge-7",
        "runner-7 · Seen 2026-06-01 12:00:00",
        "Scanning — 1 running, 2 allowed at once",
        "Delegated keys",
        "No verified sealing key: credentials withheld",
        "Results attested",
        "Never announced",
        "Disabled",
        "Local keys",
        "Results unsigned",
        "Disable edge-7",
        "Re-enable spare",
    ] {
        assert!(en.contains(expected), "{expected} missing from {en}");
    }
    let fr = render(Lang::Fr);
    for expected in [
        "Vu le 2026-06-01 12:00:00",
        "En cours d&#39;analyse — 1 en cours, 2 autorisées en parallèle",
        "Clés déléguées",
        "Jamais annoncé",
        "Désactivé",
    ] {
        assert!(fr.contains(expected), "{expected} missing from {fr}");
    }
}

/// An issue as the server sends it, `overrides` laid over a plain open vulnerability.
fn issue_json(overrides: serde_json::Value) -> serde_json::Value {
    let mut issue = serde_json::json!({
        "id": 7, "repoId": 1, "containerId": null, "fingerprint": "f", "type": "vulnerability",
        "identifier": "CVE-2026-1", "packageName": "openssl", "packageVersion": "3.0.1", "purl": null,
        "filePath": "go.sum", "owaspCategory": null, "source": "grype", "tool": null, "toolName": null,
        "toolVersion": null, "importSource": null, "severity": "high", "epssScore": null, "isKev": false,
        "cvssScore": 7.5, "cvssVector": null, "fixState": null, "fixVersions": null, "link": null,
        "description": "A flaw.", "state": "open", "firstSeenAt": "2026-05-01T08:00:00Z",
        "lastSeenAt": "2026-06-01T08:00:00Z", "resolvedAt": null, "resolutionSeconds": null,
        "firstSeenScanId": 1, "lastSeenScanId": 2, "timesSeen": 3, "triageStatus": "under_review",
        "triageJustification": null, "triageComment": null, "triagedBy": null, "triagedAt": null,
        "triageExpiresAt": null, "triageRequestedStatus": null, "isDirectDependency": null, "line": null,
        "ticketRef": null, "ticketAttachedBy": null, "ticketUrl": null,
        "targetKind": "repository", "targetName": "payments", "slaDueAt": null, "slaState": null, "slaDays": null
    });
    if let (Some(base), Some(more)) = (issue.as_object_mut(), overrides.as_object()) {
        for (key, value) in more {
            base.insert(key.clone(), value.clone());
        }
    }
    issue
}

fn backlog_rows() -> Vec<vectispire_domain::issue_view::BacklogEntry> {
    serde_json::from_value(serde_json::json!([
        issue_json(serde_json::json!({
            "isKev": true, "slaState": "overdue", "slaDays": -3, "slaDueAt": "2026-05-29T08:00:00Z",
            "triageStatus": "pending_approval", "triageRequestedStatus": "will_not_fix",
            "triagedBy": "dev", "triagedAt": "2026-06-01T12:00:00Z", "triageExpiresAt": "2026-08-30T12:00:00Z",
            "ticketRef": "SEC-12", "ticketUrl": "javascript:alert(1)"
        })),
        issue_json(serde_json::json!({
            "id": 8, "identifier": null, "type": "imported", "containerId": 4, "repoId": null,
            "targetKind": "container", "targetName": "nginx:1.27", "severity": "critical",
            "triageStatus": "fixed", "ticketRef": "SEC-13", "ticketUrl": "https://tracker.example/SEC-13"
        }))
    ]))
    .expect("rows")
}

#[derive(Props, Clone, PartialEq)]
struct BacklogProps {
    lang: Lang,
    can_triage: bool,
    can_approve: bool,
}

#[expect(non_snake_case)]
fn Backlog(props: BacklogProps) -> Element {
    use vectispire_ui::pages::IssueTable;
    rsx! {
        IssueTable { lang: props.lang, rows: backlog_rows(), selected: vec![8], can_triage: props.can_triage,
            can_approve: props.can_approve, on_action: move |_| {} }
    }
}

fn backlog(lang: Lang, can_triage: bool, can_approve: bool) -> String {
    let mut dom = VirtualDom::new_with_props(
        Backlog,
        BacklogProps {
            lang,
            can_triage,
            can_approve,
        },
    );
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

#[test]
fn the_backlog_reads_in_both_languages_and_offers_what_the_role_may_do() {
    let en = backlog(Lang::En, true, false);
    for expected in [
        "CVE-2026-1",
        "KEV",
        "Vulnerability",
        "Imported (declared by CI)",
        "payments",
        "image",
        "repository",
        "High",
        "Critical",
        "openssl",
        "3 days late",
        "Pending approval",
        // The triage's story rides on its tag, as a title; the preview shows it in full.
        "asks for: Will not fix — risk accepted",
        "by dev",
        "review 2026-08-30",
        "Fixed",
        "Send for approval",
        "Select every issue on this page",
        // A row without an identifier is named by its kind.
        "Select Imported (declared by CI)",
        r#"href="https://tracker.example/SEC-13""#,
        // The tool that reported each issue is a square of two letters, its name in the title and for a reader.
        // Sorted by the server: the severity, the default, reads ascending; the tool is offered.
        r#"<th class="severity" aria-sort="ascending">"#,
        r#"<th class="tool" aria-sort="none"><button type="button" class="sort">Tool"#,
        r#"title="grype""#,
        ">Gr<",
    ] {
        assert!(en.contains(expected), "{expected} missing from {en}");
    }
    // A link the API handed over is followed only when it is a web link.
    assert!(!en.contains("javascript:"), "{en}");
    assert!(en.contains("SEC-12"), "{en}");
    // The ticked row is ticked.
    assert_eq!(en.matches("checked").count(), 1, "{en}");

    let approver = backlog(Lang::En, true, true);
    assert!(approver.contains(">Triage<") && !approver.contains("Send for approval"));

    // An account that decides nothing is offered nothing to decide with — only the preview, which reads.
    let reader = backlog(Lang::En, false, false);
    assert!(
        !reader.contains(r#"type="checkbox""#)
            && !reader.contains("Send for approval")
            && !reader.contains(">Triage</button>"),
        "{reader}"
    );
    // Nothing to press but the three sorting headers: the identifier is a link to the issue, which a plain click
    // opens as the preview.
    assert_eq!(reader.matches("<button").count(), 3, "{reader}");
    assert!(
        reader.contains(r#"href="/issues/7" data-preview="7""#),
        "{reader}"
    );
    // The overdue row's deadline bar is full: the window is gone.
    assert!(
        reader.contains(r#"class="grow sla-overdue" x="0" y="0" width="100.0""#),
        "{reader}"
    );

    let fr = backlog(Lang::Fr, true, false);
    for expected in [
        "En attente d&#39;approbation",
        "Élevée",
        "3 jours de retard",
        "Envoyer pour approbation",
    ] {
        assert!(fr.contains(expected), "{expected} missing from {fr}");
    }
}

#[derive(Props, Clone, PartialEq)]
struct PreviewProps {
    lang: Lang,
    can_triage: bool,
}

#[expect(non_snake_case)]
fn Preview(props: PreviewProps) -> Element {
    use vectispire_ui::pages::IssuePreview;
    let entry = backlog_rows().remove(0);
    rsx! {
        IssuePreview { lang: props.lang, entry, can_triage: props.can_triage, can_approve: false,
            on_close: move |()| {}, on_triage: move |_| {}, on_open: move |_| {} }
    }
}

fn preview(lang: Lang, can_triage: bool) -> String {
    let mut dom = VirtualDom::new_with_props(Preview, PreviewProps { lang, can_triage });
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

#[test]
fn the_preview_says_the_row_and_leads_to_the_whole_issue() {
    let en = preview(Lang::En, true);
    for expected in [
        r#"aria-label="Issue preview""#,
        "CVE-2026-1",
        "KEV",
        "High",
        "A flaw.",
        "payments",
        "openssl",
        "3.0.1",
        "none published",
        "3 days late",
        r#"href="/issues/7""#,
        "Open the issue",
        "Send for approval",
        r#"aria-label="Close the preview""#,
    ] {
        assert!(en.contains(expected), "{expected} missing from {en}");
    }
    // What left the row is here: how often it was seen, by which tool, and the triage's whole story.
    for expected in [
        "seen 3×",
        "grype",
        "asks for: Will not fix — risk accepted",
        "by dev",
    ] {
        assert!(en.contains(expected), "{expected} missing from {en}");
    }
    // Whoever does not decide reads it, and is offered no decision.
    assert!(!preview(Lang::En, false).contains("Send for approval"));
    let fr = preview(Lang::Fr, true);
    assert!(
        fr.contains("Aperçu du constat") && fr.contains("Ouvrir le constat"),
        "{fr}"
    );
}

#[test]
fn a_tool_reads_as_the_letters_it_is_known_by() {
    use vectispire_ui::pages::tool_mark;
    assert_eq!(tool_mark("grype"), "Gr");
    assert_eq!(tool_mark("Gitleaks"), "GL");
    assert_eq!(tool_mark("endoflife.date"), "EL");
    // Any other takes its own first two letters, and a name without one still reads as something.
    assert_eq!(tool_mark("my-scanner"), "My");
    assert_eq!(tool_mark("x"), "X");
    assert_eq!(tool_mark("--"), "?");
}

#[test]
fn a_view_is_a_whole_filter_and_a_filter_changed_by_hand_is_none() {
    use vectispire_ui::pages::View;
    for view in View::ALL {
        assert_eq!(View::of(&view.filter()), Some(view));
    }
    let mut hand = View::Open.filter();
    hand.severity = Some("critical".into());
    assert_eq!(View::of(&hand), None);
    assert!(View::Exploited.filter().only_kev && View::Exploited.filter().state == "open");
}

#[test]
fn the_deadline_bar_is_the_window_gone_by() {
    use vectispire_ui::pages::deadline_share;
    let mut row = backlog_rows().remove(1);
    // First seen on 1 May, due on 31 May, ten days left: two thirds of the window gone.
    row.sla_due_at =
        Some(vectispire_kernel::instant::Instant::parse("2026-05-31T08:00:00Z").expect("due"));
    row.sla_days = Some(10);
    let share = deadline_share(&row).expect("a deadline");
    assert!((share - 20.0 / 30.0).abs() < 1e-9, "{share}");
    row.sla_days = Some(-2);
    assert_eq!(deadline_share(&row), Some(1.0));
    row.sla_due_at = None;
    assert_eq!(deadline_share(&row), None);
}

#[derive(Props, Clone, PartialEq)]
struct FormProps {
    lang: Lang,
    draft: vectispire_ui::pages::TriageDraft,
    can_approve: bool,
}

#[expect(non_snake_case)]
fn Form(props: FormProps) -> Element {
    use vectispire_ui::pages::TriageForm;
    rsx! {
        TriageForm { lang: props.lang, heading: "Triage".to_owned(), draft: props.draft, can_approve: props.can_approve,
            error: Some("refused".to_owned()), on_submit: move |_| {}, on_cancel: move |()| {} }
    }
}

fn form(lang: Lang, draft: vectispire_ui::pages::TriageDraft, can_approve: bool) -> String {
    let mut dom = VirtualDom::new_with_props(
        Form,
        FormProps {
            lang,
            draft,
            can_approve,
        },
    );
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

#[test]
fn the_triage_form_opens_a_request_on_what_was_asked() {
    use vectispire_domain::issue_view::IssueView;
    use vectispire_ui::pages::TriageDraft;

    let waiting: IssueView = serde_json::from_value(issue_json(serde_json::json!({
        "triageStatus": "pending_approval", "triageRequestedStatus": "will_not_fix",
        "triagedAt": "2026-06-01T12:00:00Z", "triageExpiresAt": "2026-08-30T12:00:00Z",
        "triageComment": "Legacy, replaced in Q3."
    })))
    .expect("issue");
    let draft = TriageDraft::of(&waiting);
    // The status and the delay asked for, so the approver grants them or turns them down.
    assert_eq!(
        (
            draft.status.as_str(),
            draft.days.as_str(),
            draft
                .requested
                .as_ref()
                .map(vectispire_kernel::lenient::Lenient::as_str)
        ),
        ("will_not_fix", "90", Some("will_not_fix"))
    );
    assert!(draft.submittable());
    let request = draft.request();
    assert_eq!(
        (
            request.status.as_deref(),
            request.expires_in_days,
            request.justification
        ),
        (Some("will_not_fix"), Some(90), None)
    );

    let en = form(Lang::En, draft.clone(), true);
    for expected in [
        "This request asks for “Will not fix — risk accepted”",
        "Accepting a risk needs a review date",
        r#"value="90""#,
        "Legacy, replaced in Q3.",
        "refused",
        ">Save<",
    ] {
        assert!(en.contains(expected), "{expected} missing from {en}");
    }
    let fr = form(Lang::Fr, draft, false);
    assert!(
        fr.contains("Cette demande porte sur") && fr.contains("Envoyer pour approbation"),
        "{fr}"
    );

    // "Not affected" asks for its justification, and cannot be sent without one.
    let dismissal = TriageDraft {
        status: "not_affected".into(),
        ..TriageDraft::fresh()
    };
    assert!(!dismissal.submittable());
    let en = form(Lang::En, dismissal, true);
    assert!(
        en.contains("Justification Rationale") && en.contains("Component not present"),
        "{en}"
    );
    assert!(en.contains("disabled"), "{en}");
    // Under review: no review date offered — it would fire on nothing.
    let fresh = form(Lang::En, TriageDraft::fresh(), true);
    assert!(!fresh.contains("Review Expiry"), "{fresh}");
}

#[test]
fn an_issue_reads_with_its_sightings_and_its_history() {
    use vectispire_domain::issue_view::IssueDetail;
    use vectispire_ui::pages::IssueSheet;

    let mut detail = issue_json(serde_json::json!({
        "link": "javascript:alert(document.cookie)", "isDirectDependency": false, "triageStatus": "under_review",
        "triageJustification": "component_not_present", "triagedBy": "admin",
        "suppressedInSource": "checkov:skip: <b>logged elsewhere</b>"
    }));
    detail["sightings"] = serde_json::json!([
        {"scanId": 2, "status": "completed", "branch": "main", "version": "2.4.1",
         "scannedAt": "2026-06-01T08:00:00Z", "severity": "high"}
    ]);
    detail["decisions"] = serde_json::json!([
        {"fromStatus": "under_review", "toStatus": "not_affected", "justification": "component_not_present",
         "comment": "Not shipped.", "actor": "admin", "origin": "manual", "occurredAt": "2026-05-01T09:00:00Z",
         "expiresAt": "2026-05-31T09:00:00Z", "scanId": 2, "version": null, "previousResolvedAt": null,
         "requestedStatus": null},
        {"fromStatus": "not_affected", "toStatus": "under_review", "justification": "component_not_present",
         "comment": null, "actor": null, "origin": "expiry", "occurredAt": "2026-05-31T10:00:00Z",
         "expiresAt": null, "scanId": 2, "version": null, "previousResolvedAt": null, "requestedStatus": null}
    ]);
    let detail: IssueDetail = serde_json::from_value(detail).expect("detail");
    let render =
        |lang| dioxus_ssr::render_element(rsx! { IssueSheet { lang, detail: detail.clone() } });
    let en = render(Lang::En);
    for expected in [
        "CVE-2026-1",
        "<span class=\"tag\">Vulnerability</span>",
        "href=\"/issues?repository_id=1\">payments</a> · seen 3 times",
        "pulled in by something else",
        "#2",
        "2.4.1",
        "Under review → Not affected by admin (Component not present) · review 2026-05-31",
        "Not affected → Under review — expired automatically",
        "Not shipped.",
        // The author's waiver, shown as text: it comes from the scanned tree.
        "Suppressed in source — still open until someone triages it · <code>checkov:skip: &#60;b&#62;logged elsewhere&#60;/b&#62;</code>",
        // The tool that reported it, and the scans that saw it first and last.
        "<dt>Detected by</dt><dd>grype",
        "href=\"/scans/1\">#1</a>",
        "href=\"/scans/2\">#2</a>",
        // Everything the server answered, as text in a folded block.
        "<details class=\"raw\"><summary>All the data (JSON)</summary><div class=\"actions\"><button type=\"button\">Copy the JSON</button>",
        "<pre tabindex=\"0\" role=\"region\" aria-label=\"All the data (JSON)\"><code>{",
    ] {
        assert!(en.contains(expected), "{expected} missing from {en}");
    }
    // The link is never followed when it is a script: the JSON block may quote it, as text, never as a link.
    assert!(!en.contains("href=\"javascript:"), "{en}");
    assert!(!en.contains("<b>"), "{en}");
    let fr = render(Lang::Fr);
    assert!(
        fr.contains("expiré automatiquement") || fr.contains("expir"),
        "{fr}"
    );
}

#[test]
fn an_issue_a_standing_rule_settled_names_the_rule_never_a_lapse() {
    use vectispire_domain::issue_view::IssueDetail;
    use vectispire_ui::pages::IssueSheet;

    let mut detail = issue_json(serde_json::json!({
        "triageStatus": "not_affected", "triageJustification": "component_not_present", "triageRuleId": 42,
        "triageExpiresAt": "2026-09-01T00:00:00Z"
    }));
    detail["sightings"] = serde_json::json!([]);
    detail["decisions"] = serde_json::json!([
        {"fromStatus": "under_review", "toStatus": "not_affected", "justification": "component_not_present",
         "comment": "Shaded out.", "actor": null, "origin": "rule", "occurredAt": "2026-06-01T09:00:00Z",
         "expiresAt": "2026-09-01T00:00:00Z", "scanId": 2, "version": null, "previousResolvedAt": null,
         "requestedStatus": null, "ruleId": 42},
        {"fromStatus": "not_affected", "toStatus": "under_review", "justification": null,
         "comment": "Standing rule 42 revoked", "actor": "carol", "origin": "review",
         "occurredAt": "2026-06-02T10:00:00Z", "expiresAt": null, "scanId": null, "version": null,
         "previousResolvedAt": null, "requestedStatus": null, "ruleId": 42}
    ]);
    let detail: IssueDetail = serde_json::from_value(detail).expect("detail");
    let render =
        |lang| dioxus_ssr::render_element(rsx! { IssueSheet { lang, detail: detail.clone() } });
    let en = render(Lang::En);
    for expected in [
        "Settled by standing rule #42",
        "href=\"/triage-rules/42\"",
        "Under review → Not affected — by standing rule #42 — nobody looked at this issue (Component not present)",
        "Not affected → Under review by carol · standing rule #42",
    ] {
        assert!(en.contains(expected), "{expected} missing from {en}");
    }
    // Nobody decided it, and nothing lapsed: the rule's entry is never read as an expiry.
    assert!(!en.contains("expired automatically"), "{en}");
    let fr = render(Lang::Fr);
    assert!(
        fr.contains("Tranchée par la règle permanente n° 42")
            && fr.contains(
                "par la règle permanente n° 42 — personne n’a examiné cette vulnérabilité"
            ),
        "{fr}"
    );
}

#[test]
fn a_scan_reads_what_it_observed_in_both_languages() {
    use vectispire_domain::scan_view::{ScanDetail, ScanSummary};
    use vectispire_ui::pages::{ScanSheet, ScanTable};

    let summary = serde_json::json!({
        "id": 41, "status": "pending", "branch": "main", "createdAt": "2026-06-01T08:00:00Z", "durationMs": null,
        "findingsCount": 0, "newIssuesCount": 0, "resolvedIssuesCount": 0, "error": null, "claimedBy": null,
        "attempts": 1, "notBefore": "2026-06-01T08:05:00Z", "targetKind": "repository", "targetId": 1,
        "targetName": "payments"
    });
    let rows: Vec<ScanSummary> =
        serde_json::from_value(serde_json::json!([summary])).expect("rows");
    #[derive(Props, Clone, PartialEq)]
    struct HistoryProps {
        lang: Lang,
        rows: Vec<ScanSummary>,
    }
    #[expect(non_snake_case)]
    fn History(props: HistoryProps) -> Element {
        rsx! { ScanTable { lang: props.lang, rows: props.rows, on_open: move |_| {} } }
    }
    let table = |lang| {
        let mut dom = VirtualDom::new_with_props(
            History,
            HistoryProps {
                lang,
                rows: rows.clone(),
            },
        );
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    };
    let en = table(Lang::En);
    assert!(
        en.contains("#41") && en.contains("Queued") && en.contains("payments"),
        "{en}"
    );
    let fr = table(Lang::Fr);
    assert!(fr.contains("Analyse") || fr.contains("Scan"), "{fr}");

    let detail = serde_json::json!({
        "scan": summary, "subPath": null, "projectType": null, "projectVersion": "2.4.1", "hasSbom": false,
        "findings": [{"id": 1, "type": "secret", "severity": "critical", "identifier": "aws-key",
                      "packageName": null, "packageVersion": null, "fixVersions": null, "filePath": "config.yml",
                      "line": 12, "description": null, "link": null, "tool": null, "toolName": "gitleaks",
                      "toolVersion": null}],
        "findingsTotal": 1, "findingsTruncated": false,
        "plugins": [{"pluginId": "lint", "state": "not_applicable", "languages": ["go"]}],
        "examinedTypes": null
    });
    let detail: ScanDetail = serde_json::from_value(detail).expect("detail");
    let render =
        |lang| dioxus_ssr::render_element(rsx! { ScanSheet { lang, detail: detail.clone() } });
    let en = render(Lang::En);
    for expected in [
        "Scan",
        "#41",
        "2.4.1",
        "Exposed secret",
        "aws-key",
        "reported by gitleaks",
        "config.yml",
        ":12",
        "lint: Not applicable — looked for go, none present",
        "Not recorded: this scan predates",
        "2026-06-01 08:05",
    ] {
        assert!(en.contains(expected), "{expected} missing from {en}");
    }
    let fr = render(Lang::Fr);
    assert!(
        fr.contains("Secret exposé") || fr.contains("secret"),
        "{fr}"
    );
}

/// Renders a component taking only the language, in a runtime — an event handler is made in one.
fn render_with(lang: Lang, component: fn(LangProps) -> Element) -> String {
    let mut dom = VirtualDom::new_with_props(component, LangProps { lang });
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

#[derive(Props, Clone, PartialEq)]
struct LangProps {
    lang: Lang,
}

fn accounts_listing() -> vectispire_domain::account_admin::AccountListing {
    // As the server sends it: the caller (id 1, an administrator), a governor, and a federated account
    // owing a password change with a second factor enrolled.
    serde_json::from_value(serde_json::json!({
        "accounts": [
            {"id": 1, "username": "alice", "email": "alice@corp.example", "displayName": "Alice A.", "role": "ADMIN",
             "active": true, "mustChangePassword": false, "federated": false, "createdAt": "2026-01-02T03:04:05Z",
             "activeSessions": 2, "mfaEnabled": false, "scimManaged": false},
            {"id": 2, "username": "root", "email": null, "displayName": null, "role": "SUPERUSER",
             "active": true, "mustChangePassword": false, "federated": false, "createdAt": "2026-01-01T00:00:00Z",
             "activeSessions": 0, "mfaEnabled": false, "scimManaged": false},
            {"id": 3, "username": "bob", "email": "bob@corp.example", "displayName": null, "role": "USER",
             "active": false, "mustChangePassword": true, "federated": true, "createdAt": "2026-03-04T00:00:00Z",
             "activeSessions": 0, "mfaEnabled": true, "scimManaged": true}
        ],
        "currentAccountId": 1,
        "total": 3
    }))
    .expect("listing")
}

#[test]
fn the_accounts_offer_only_what_the_caller_may_do() {
    use vectispire_domain::role::Role;
    use vectispire_ui::pages::AccountTable;

    #[expect(non_snake_case)]
    fn AsAdmin(props: LangProps) -> Element {
        rsx! { AccountTable { lang: props.lang, listing: accounts_listing(), caller: Some(Role::Admin), on_action: move |_| {} } }
    }
    #[expect(non_snake_case)]
    fn AsGovernor(props: LangProps) -> Element {
        rsx! { AccountTable { lang: props.lang, listing: accounts_listing(), caller: Some(Role::Superuser), on_action: move |_| {} } }
    }
    let en = render_with(Lang::En, AsAdmin);
    for expected in [
        "alice",
        "(you)",
        "Alice A.",
        "Must change its password",
        "Signs in through the identity provider",
        "Second factor enrolled",
        "Written by the SCIM directory",
        "Re-enable bob",
        "Lift the password-change requirement of bob",
        "Reset the second factor of bob",
        "Delete bob",
        "2026-03-04",
    ] {
        assert!(en.contains(expected), "{expected} missing from {en}");
    }
    // One's own account and a governor's (to an administrator) offer no gesture.
    for absent in [
        "Delete alice",
        "Disable alice",
        "Delete root",
        "Disable root",
        "Reset the password of root",
    ] {
        assert!(!en.contains(absent), "{absent} offered in {en}");
    }
    // The governor's role is listed on the governor's row, and offered nowhere else to an administrator.
    assert_eq!(
        en.matches(r#"<option value="SUPERUSER""#).count(),
        1,
        "{en}"
    );
    // An address the directory writes is not edited here.
    assert!(
        en.contains(r#"aria-label="Change the e-mail address of bob" disabled=true"#),
        "{en}"
    );
    // The roles of one's own account and of a governor's are shown, not changed.
    assert!(
        en.contains(r#"<select aria-label="Role — alice" disabled=true"#)
            && en.contains(r#"<select aria-label="Role — root" disabled=true"#)
            && en.contains(r#"<select aria-label="Role — bob" value"#),
        "{en}"
    );

    // A governor administers the governor's account — still never its own.
    let governor = render_with(Lang::En, AsGovernor);
    assert!(
        governor.contains("Delete root") && !governor.contains("Delete alice"),
        "{governor}"
    );
    assert_eq!(governor.matches(r#"<option value="SUPERUSER""#).count(), 3);

    let fr = render_with(Lang::Fr, AsAdmin);
    for expected in [
        "(vous)",
        "Doit changer son mot de passe",
        "Réactiver bob",
        "Administrateur",
        "Utilisateur",
    ] {
        assert!(fr.contains(expected), "{expected} missing from {fr}");
    }
}

fn team() -> vectispire_domain::team::TeamSummary {
    serde_json::from_value(serde_json::json!({
        "id": 4, "name": "Backend", "description": "Payments and ledger", "createdAt": "2026-02-01T00:00:00Z",
        "memberCount": 3, "targetCount": 1, "notified": true
    }))
    .expect("team")
}

#[test]
fn the_teams_read_in_both_languages_and_a_deletion_says_what_it_takes() {
    use vectispire_ui::pages::{TeamTable, deletion_consequence};

    #[expect(non_snake_case)]
    fn Table(props: LangProps) -> Element {
        let mut idle = team();
        idle.id = 5;
        idle.name = "Ops".into();
        idle.description = None;
        idle.target_count = 0;
        idle.notified = false;
        rsx! { TeamTable { lang: props.lang, rows: vec![team(), idle], on_action: move |_| {} } }
    }
    let en = render_with(Lang::En, Table);
    for expected in [
        "Backend",
        "Payments and ledger",
        "own channel",
        "global webhook",
        "grants nothing",
        "Rename Backend",
        "Delete Ops",
    ] {
        assert!(en.contains(expected), "{expected} missing from {en}");
    }
    let fr = render_with(Lang::Fr, Table);
    assert!(
        fr.contains("canal propre") && fr.contains("Supprimer Ops"),
        "{fr}"
    );

    assert_eq!(
        deletion_consequence(Lang::En, &team()),
        "Backend and its access go together: its 3 members immediately lose the 1 target it owned, \
         unless something else grants that access."
    );
    let mut one = team();
    one.member_count = 1;
    one.target_count = 2;
    assert!(
        deletion_consequence(Lang::Fr, &one)
            .contains("1 membre perd immédiatement l'accès aux 2 cibles qu'elle possédait")
    );
}

fn keys() -> Vec<vectispire_domain::api_key_admin::ApiKeySummary> {
    serde_json::from_value(serde_json::json!([
        {"id": "1b4e28ba-2fa1-11d2-883f-0016d3cca427", "name": "ci-runner", "prefix": "vsk_ab12", "scopes": ["read", "scan"],
         "targetKind": null, "targetId": null, "targetLabel": null, "owner": "alice",
         "createdAt": "2026-01-01T00:00:00Z", "lastUsedAt": null, "expiresAt": "2026-02-01T00:00:00Z", "expired": true},
        {"id": "1b4e28ba-2fa1-11d2-883f-0016d3cca428", "name": "sonar", "prefix": "vsk_cd34", "scopes": ["sarif_import", "quantum"],
         "targetKind": "repository", "targetId": 4, "targetLabel": "payments", "owner": null,
         "createdAt": "2026-01-01T00:00:00Z", "lastUsedAt": "2026-03-05T10:00:00Z", "expiresAt": null, "expired": false}
    ]))
    .expect("keys")
}

#[test]
fn the_keys_read_in_both_languages_with_no_secret_anywhere() {
    use vectispire_ui::pages::ApiKeyTable;

    #[expect(non_snake_case)]
    fn Table(props: LangProps) -> Element {
        rsx! { ApiKeyTable { lang: props.lang, rows: keys(), on_revoke: move |_| {} } }
    }
    let en = render_with(Lang::En, Table);
    for expected in [
        "ci-runner",
        "vsk_ab12",
        "Read",
        "Trigger a scan",
        "SARIF import",
        "quantum",
        "All targets",
        "payments",
        "No account — inactive",
        "Never",
        "Expired",
        "2026-03-05",
        "Revoke sonar",
    ] {
        assert!(en.contains(expected), "{expected} missing from {en}");
    }
    let fr = render_with(Lang::Fr, Table);
    assert!(
        fr.contains("Toutes les cibles") && fr.contains("Expirée") && fr.contains("Révoquer sonar"),
        "{fr}"
    );
}

#[test]
fn the_issue_form_never_offers_the_agent_scope_and_starts_on_the_defaults() {
    use vectispire_domain::api_key_admin::{KeyTargetOption, KeyTargets};
    use vectispire_ui::pages::IssueKeyForm;

    #[expect(non_snake_case)]
    fn Form(props: LangProps) -> Element {
        let targets = KeyTargets {
            repositories: vec![KeyTargetOption {
                id: 4,
                label: "payments".into(),
            }],
            containers: vec![KeyTargetOption {
                id: 9,
                label: "nginx:1.27".into(),
            }],
        };
        rsx! { IssueKeyForm { lang: props.lang, targets, on_issue: move |_| {} } }
    }
    let en = render_with(Lang::En, Form);
    assert!(!en.contains("Agent"), "{en}");
    for expected in [
        "Read",
        "Trigger a scan",
        "Export",
        "SARIF import",
        "Report import",
        r#"value="repository:4""#,
        "Repository — payments",
        r#"value="container:9""#,
        "Container — nginx:1.27",
        "Issue a key",
    ] {
        assert!(en.contains(expected), "{expected} missing from {en}");
    }
    // Read, scan and export ticked; the two imports not.
    assert_eq!(en.matches("checked=true").count(), 3, "{en}");
    let fr = render_with(Lang::Fr, Form);
    assert!(
        fr.contains("Émettre une clé") && fr.contains("Lecture"),
        "{fr}"
    );
}

#[test]
fn a_secret_is_shown_once_behind_its_warning() {
    use vectispire_ui::pages::SecretOnce;

    #[expect(non_snake_case)]
    fn Shown(props: LangProps) -> Element {
        rsx! { SecretOnce { lang: props.lang, title: "API Key Created".to_owned(),
        warning: "Save this token now.".to_owned(), secret: "vsk_ab12.secret".into(), on_dismiss: move |()| {} } }
    }
    let en = render_with(Lang::En, Shown);
    assert!(
        en.contains(r#"role="alert""#)
            && en.contains("Save this token now.")
            && en.contains("vsk_ab12.secret")
            && en.contains("Close"),
        "{en}"
    );
    assert!(render_with(Lang::Fr, Shown).contains("Fermer"));
}

fn sources() -> Vec<vectispire_domain::sarif_sources::SarifSourceView> {
    serde_json::from_value(serde_json::json!([
        {"id": 1, "slug": "team-ci", "name": "Team CI", "apiKeyId": "1b4e28ba-2fa1-11d2-883f-0016d3cca428",
         "apiKeyName": "sonar", "projectId": null, "repositoryId": 4, "tools": ["semgrep oss"],
         "kinds": ["sarif", "coverage"], "enabled": true, "createdAt": "2026-04-01T00:00:00Z", "createdBy": "root"},
        {"id": 2, "slug": "old-ci", "name": "Old CI", "apiKeyId": "1b4e28ba-2fa1-11d2-883f-0016d3cca429",
         "apiKeyName": null, "projectId": 7, "repositoryId": null, "tools": [],
         "kinds": ["test_report"], "enabled": false, "createdAt": "2026-04-02T00:00:00Z", "createdBy": "root"}
    ]))
    .expect("sources")
}

#[test]
fn the_sources_offer_their_actions_to_the_governor_alone() {
    use std::collections::BTreeMap;
    use vectispire_ui::pages::SourceTable;

    fn table(lang: Lang, governs: bool) -> String {
        #[derive(Props, Clone, PartialEq)]
        struct P {
            lang: Lang,
            governs: bool,
        }
        #[expect(non_snake_case)]
        fn T(props: P) -> Element {
            let names = BTreeMap::from([(4, "payments".to_owned())]);
            rsx! { SourceTable { lang: props.lang, rows: sources(), repositories: names, governs: props.governs, on_action: move |_| {} } }
        }
        let mut dom = VirtualDom::new_with_props(T, P { lang, governs });
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    }
    let reader = table(Lang::En, false);
    for expected in [
        "team-ci",
        "SARIF",
        "Coverage",
        "semgrep",
        "Repository payments",
        "Project #7",
        "sonar",
        "Key revoked",
        "Enabled",
        "Disabled",
        "Test reports",
    ] {
        assert!(
            reader.contains(expected),
            "{expected} missing from {reader}"
        );
    }
    assert!(
        !reader.contains("Remove source") && !reader.contains(">Disable<"),
        "{reader}"
    );
    let governor = table(Lang::En, true);
    assert!(
        governor.contains("Remove source team-ci")
            && governor.contains(">Disable<")
            && governor.contains(">Enable<"),
        "{governor}"
    );
    let fr = table(Lang::Fr, true);
    assert!(
        fr.contains("Clé révoquée") && fr.contains("Retirer la source old-ci"),
        "{fr}"
    );
}

#[test]
fn a_source_is_declared_only_with_a_key_that_can_upload_its_kinds() {
    use vectispire_domain::imports::source::SourceKind;
    use vectispire_ui::pages::usable_keys;

    let mut all = keys();
    // The first key acts for alice and now holds sarif_import too — but it has expired: refused for
    // that alone. The second holds it and acts for alice.
    all[0].scopes.push("sarif_import".into());
    all[1].owner = Some("alice".into());
    let names = |keys: &[vectispire_domain::api_key_admin::ApiKeySummary], kinds: &[SourceKind]| {
        usable_keys(keys, kinds)
            .into_iter()
            .map(|k| k.name)
            .collect::<Vec<_>>()
    };
    assert_eq!(names(&all, &[SourceKind::Sarif]), ["sonar"]);
    // Coverage needs report_import too, which no key holds.
    assert!(names(&all, &[SourceKind::Sarif, SourceKind::Coverage]).is_empty());
    // Acting for nobody: refused by the server, so not offered.
    all[1].owner = None;
    assert!(names(&all, &[SourceKind::Sarif]).is_empty());
}

#[test]
fn the_grant_editor_keeps_what_no_list_names() {
    use vectispire_domain::api_key_admin::{KeyTargetOption, KeyTargets};
    use vectispire_domain::grants::{Grant, GrantKind, TargetGrant};
    use vectispire_ui::pages::GrantEditor;

    #[expect(non_snake_case)]
    fn Editor(props: LangProps) -> Element {
        let options = KeyTargets {
            repositories: vec![
                KeyTargetOption {
                    id: 4,
                    label: "payments".into(),
                },
                KeyTargetOption {
                    id: 5,
                    label: "ledger".into(),
                },
            ],
            containers: Vec::new(),
        };
        let held = vec![
            TargetGrant {
                kind: GrantKind::Repository,
                id: 4,
                name: "payments".into(),
            },
            TargetGrant {
                kind: GrantKind::Project,
                id: 7,
                name: "Billing".into(),
            },
            TargetGrant {
                kind: GrantKind::Repository,
                id: 99,
                name: "deleted target".into(),
            },
        ];
        let chosen = held.iter().map(Grant::from).collect();
        rsx! { GrantEditor { lang: props.lang, options, held, chosen, on_toggle: move |_| {} } }
    }
    let en = render_with(Lang::En, Editor);
    for expected in [
        "payments",
        "ledger",
        "Project — Billing",
        "Repository — deleted target",
        "Project id",
    ] {
        assert!(en.contains(expected), "{expected} missing from {en}");
    }
    // payments, the project and the deleted target ticked; ledger not.
    assert_eq!(en.matches("checked=true").count(), 3, "{en}");
    let fr = render_with(Lang::Fr, Editor);
    assert!(
        fr.contains("Projet — Billing") && fr.contains("Identifiant du projet"),
        "{fr}"
    );
}

/// A user's authorized projects are picked by name (Java `5b085ff99`: the users and teams dialogs offered every
/// project in a multiselect clipped inside the dialog, so none could be ticked). Here each project is a checkbox
/// in the editor's own flow — no drop-down to clip —, ticked when held, and a project held is listed once, under
/// its name, not again among the other grants.
#[test]
fn the_grant_editor_offers_every_project_by_name() {
    use vectispire_domain::api_key_admin::KeyTargets;
    use vectispire_domain::grants::{Grant, GrantKind, TargetGrant};
    use vectispire_domain::target_admin::ProjectChoice;
    use vectispire_ui::pages::GrantEditor;

    #[expect(non_snake_case)]
    fn Editor(props: LangProps) -> Element {
        let projects = vec![
            ProjectChoice {
                id: 7,
                name: "Payments / Checkout".into(),
            },
            ProjectChoice {
                id: 8,
                name: "Payments / Ledger".into(),
            },
        ];
        let held = vec![TargetGrant {
            kind: GrantKind::Project,
            id: 7,
            name: "Checkout".into(),
        }];
        let chosen = held.iter().map(Grant::from).collect();
        rsx! { GrantEditor { lang: props.lang, options: KeyTargets::default(), projects, held, chosen, on_toggle: move |_| {} } }
    }
    let en = render_with(Lang::En, Editor);
    assert!(en.contains("<legend>Project</legend>"), "{en}");
    for name in ["Payments / Checkout", "Payments / Ledger"] {
        assert!(en.contains(name), "{name} missing from {en}");
    }
    // Checkout ticked, Ledger offered; no <select> anywhere in the editor.
    assert_eq!(en.matches("checked=true").count(), 1, "{en}");
    assert_eq!(en.matches(r#"type="checkbox""#).count(), 2, "{en}");
    assert!(!en.contains("<select"), "{en}");
    assert!(!en.contains("Project — Checkout"), "listed twice: {en}");
    let fr = render_with(Lang::Fr, Editor);
    assert!(
        fr.contains("<legend>Projet</legend>") && fr.contains("Autres accès"),
        "{fr}"
    );
}

fn repository_rows() -> Vec<vectispire_domain::api::RepositorySummary> {
    serde_json::from_value(serde_json::json!([
        {"id": 7, "url": "https://***@github.com/org/private.git", "branch": "main", "name": "Billing",
         "subPath": "services/billing", "displayName": "Billing", "scanIntervalMinutes": null, "scanCron": "0 2 * * *",
         "scanManualOnly": false, "schedule": {"mode": "cron", "intervalMinutes": null}, "requiredAgentLabel": null,
         "sshKeyId": null, "httpsTokenId": "22222222-2222-4222-8222-222222222222", "lastScheduledScanAt": null,
         "lastScan": null, "openIssues": 1, "tier": "TIER_1_MISSION_CRITICAL", "projectId": null, "projectName": null,
         "detectedLanguages": null},
        {"id": 8, "url": "git@example.com:team/api.git", "branch": "develop", "name": null, "subPath": null,
         "displayName": "team/api", "scanIntervalMinutes": null, "scanCron": null, "scanManualOnly": true,
         "schedule": {"mode": "manual", "intervalMinutes": null}, "requiredAgentLabel": "linux",
         "sshKeyId": "11111111-1111-4111-8111-111111111111", "httpsTokenId": null, "lastScheduledScanAt": null,
         "lastScan": null, "openIssues": 0, "tier": "TIER_3_INTERNAL", "projectId": null, "projectName": null,
         "detectedLanguages": null}
    ]))
    .expect("rows")
}

fn credential_choices() -> vectispire_domain::target_admin::CredentialChoices {
    serde_json::from_value(serde_json::json!({
        "sshKeys": [{"id": "11111111-1111-4111-8111-111111111111", "name": "deploy"}],
        "httpsTokens": [
            {"id": "22222222-2222-4222-8222-222222222222", "name": "forge", "host": "github.com"},
            {"id": "33333333-3333-4333-8333-333333333333", "name": "corp", "host": "gitlab.corp.example"}
        ]
    }))
    .expect("choices")
}

#[derive(Props, Clone, PartialEq)]
struct RepositoriesProps {
    lang: Lang,
    administers: bool,
}

#[expect(non_snake_case)]
fn RepositoriesHost(props: RepositoriesProps) -> Element {
    use vectispire_ui::pages::RepositoryTable;
    rsx! { RepositoryTable { lang: props.lang, rows: repository_rows(), choices: credential_choices(), administers: props.administers, on_action: move |_| {} } }
}

fn repositories(lang: Lang, administers: bool) -> String {
    let mut dom =
        VirtualDom::new_with_props(RepositoriesHost, RepositoriesProps { lang, administers });
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

#[test]
fn the_repository_table_names_credentials_and_offers_actions_to_an_administrator_only() {
    let en = repositories(Lang::En, true);
    for expected in [
        "Billing",
        "services/billing",
        "https://***@github.com/org/private.git",
        "cron 0 2 * * *",
        "manual only",
        "HTTPS token: forge",
        "SSH key: deploy",
        "Tier 1 · Mission Critical",
        "1 outstanding",
        "nothing outstanding",
        // Each figure opens the repository's own backlog.
        r#"href="/issues?repository_id="#,
        "Edit Billing",
        "Delete team/api",
        "Run a scan of Billing",
        "Latest SBOM of Billing",
        "Latest SBOM of team/api",
    ] {
        assert!(en.contains(expected), "{expected} missing from {en}");
    }
    let fr = repositories(Lang::Fr, true);
    for expected in [
        "manuel uniquement",
        "Jeton HTTPS : forge",
        "Palier 1 · Vital",
        "1 en cours",
        "Modifier Billing",
        "Dernier SBOM de Billing",
    ] {
        let expected = expected.replace(" : ", ": ");
        assert!(fr.contains(&expected), "{expected} missing from {fr}");
    }
    let reader = repositories(Lang::En, false);
    assert!(reader.contains("Billing"));
    // The SBOM is a reader's: it is offered on every row, to whoever sees the repository.
    assert!(reader.contains("Latest SBOM of team/api"), "{reader}");
    for absent in ["Edit Billing", "Delete team/api", "Run a scan of Billing"] {
        assert!(!reader.contains(absent), "{absent} offered to a reader");
    }
}

#[derive(Props, Clone, PartialEq)]
struct RepositoryFormProps {
    lang: Lang,
    draft: vectispire_ui::pages::RepositoryDraft,
}

#[expect(non_snake_case)]
fn RepositoryFormHost(props: RepositoryFormProps) -> Element {
    use vectispire_ui::pages::RepositoryForm;
    rsx! { RepositoryForm { lang: props.lang, draft: props.draft, choices: credential_choices(), editing: true,
    on_change: move |_| {}, on_submit: move |()| {}, on_cancel: move |()| {} } }
}

fn repository_form(lang: Lang, draft: vectispire_ui::pages::RepositoryDraft) -> String {
    let mut dom =
        VirtualDom::new_with_props(RepositoryFormHost, RepositoryFormProps { lang, draft });
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

#[test]
fn the_repository_form_offers_only_the_credentials_the_url_can_carry() {
    use vectispire_ui::pages::{CredentialKind, RepositoryDraft};
    let rows = repository_rows();
    let https = RepositoryDraft::from(&rows[0]);
    assert_eq!(https.credential, CredentialKind::Https);
    let html = repository_form(Lang::En, https.clone());
    assert!(html.contains("forge (github.com)"), "{html}");
    // A token bound to another host is not offered, and an SSH key is not a choice over HTTPS.
    assert!(!html.contains("corp (gitlab.corp.example)"), "{html}");
    assert!(!html.contains(">SSH key<"), "{html}");
    // The masked URL is the one shown, and sent back as it is.
    assert!(html.contains("https://***@github.com/org/private.git"));
    assert_eq!(
        https.request(true).expect("request").url.as_deref(),
        Some("https://***@github.com/org/private.git")
    );
    // No token for the URL's host: said, with the host.
    let elsewhere = RepositoryDraft {
        url: "https://bitbucket.org/a/b.git".to_owned(),
        ..https
    };
    let html = repository_form(Lang::Fr, elsewhere);
    assert!(
        html.contains("Aucun jeton HTTPS n’est lié à bitbucket.org"),
        "{html}"
    );

    let ssh = RepositoryDraft::from(&rows[1]);
    let html = repository_form(Lang::En, ssh);
    assert!(html.contains("deploy"), "{html}");
    assert!(!html.contains(">HTTPS token<"), "{html}");
    assert!(html.contains("Manual only"), "{html}");
}

#[test]
fn the_image_table_reads_in_both_languages() {
    use vectispire_domain::target_view::ContainerSummary;
    use vectispire_ui::pages::ContainerTable;
    let rows: Vec<ContainerSummary> = serde_json::from_value(serde_json::json!([
        {"id": 3, "registry": "ghcr.io", "imageName": "org/app", "tag": "1.0", "reference": "ghcr.io/org/app:1.0",
         "displayName": "org/app:1.0", "scanIntervalMinutes": 60, "scanCron": null, "scanManualOnly": false,
         "schedule": {"mode": "interval", "intervalMinutes": 60}, "requiredAgentLabel": null, "lastScheduledScanAt": null,
         "lastScan": {"id": 9, "status": "pending", "createdAt": "2026-06-01T08:00:00Z", "error": null},
         "openIssues": 2, "tier": "TIER_2_BUSINESS_OPERATIONAL", "projectId": null, "projectName": null}
    ]))
    .expect("rows");
    #[derive(Props, Clone, PartialEq)]
    struct ImagesProps {
        lang: Lang,
        rows: Vec<ContainerSummary>,
        administers: bool,
    }
    #[expect(non_snake_case)]
    fn Images(props: ImagesProps) -> Element {
        rsx! { ContainerTable { lang: props.lang, rows: props.rows, administers: props.administers, on_action: move |_| {} } }
    }
    let render = |lang, administers| {
        let mut dom = VirtualDom::new_with_props(
            Images,
            ImagesProps {
                lang,
                rows: rows.clone(),
                administers,
            },
        );
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    };
    let en = render(Lang::En, true);
    for expected in [
        "ghcr.io/org/app:1.0",
        "every hour",
        "2 outstanding",
        // The last scan's state in words, as a tag, in a cell that does not wrap — never the wire's `pending`.
        // The tag leads to that scan; the figure opens the image's own backlog.
        r#"<td class="last-scan"><a href="/scans/9"><span class="tag scan-pending">Queued</span></a><small><a href="/issues?container_id=3">2 outstanding<span class="visually-hidden"> — issues of ghcr.io/org/app:1.0</span></a></small></td>"#,
        "Edit org/app:1.0",
        "Tier 2 · Operational",
    ] {
        assert!(en.contains(expected), "{expected} missing from {en}");
    }
    let fr = render(Lang::Fr, false);
    for expected in ["chaque heure", "2 en cours", "Palier 2 · Opérationnel"] {
        assert!(fr.contains(expected), "{expected} missing from {fr}");
    }
    assert!(!fr.contains("Modifier org/app:1.0"));
    assert!(
        vectispire_ui::pages::deletion_body(Lang::En, "org/app:1.0", 1)
            .contains("1 outstanding issue —")
    );
}

#[test]
fn an_interval_is_said_in_the_largest_unit_that_divides_it() {
    use vectispire_ui::pages::every;
    let en: Vec<String> = [10_080, 20_160, 1_440, 4_320, 60, 180, 90, 5]
        .into_iter()
        .map(|m| every(Lang::En, m))
        .collect();
    assert_eq!(
        en,
        [
            "every week",
            "every 2 weeks",
            "every day",
            "every 3 days",
            "every hour",
            "every 3 hours",
            "every 90 min",
            "every 5 min"
        ]
    );
    assert_eq!(every(Lang::Fr, 10_080), "chaque semaine");
    assert_eq!(every(Lang::Fr, 2_880), "tous les 2 jours");
}

#[test]
fn a_verdict_s_violations_are_grouped_by_rule_with_their_count() {
    use vectispire_domain::api::ViolationView;
    use vectispire_ui::pages::violation_groups_in;
    let violation = |rule: &str, id: Option<&str>| ViolationView {
        rule: rule.into(),
        issue_id: None,
        identifier: id.map(Into::into),
        severity: None,
        package_name: None,
        fix_versions: None,
        reason: String::new(),
    };
    let groups = violation_groups_in(
        Lang::En,
        &[
            violation("severity", Some("CVE-1")),
            violation("kev", Some("CVE-9")),
            violation("severity", Some("CVE-2")),
            violation("severity", Some("CVE-3")),
            violation("severity", Some("CVE-4")),
            violation("coverage", None),
        ],
    );
    let said: Vec<(&str, usize, Vec<String>)> = groups
        .iter()
        .map(|g| (g.word.as_str(), g.count, g.identifiers.clone()))
        .collect();
    assert_eq!(
        said,
        [
            (
                "Severity",
                4,
                vec!["CVE-1".into(), "CVE-2".into(), "CVE-3".into()]
            ),
            ("KEV", 1, vec!["CVE-9".into()]),
            ("Coverage", 1, vec![]),
        ]
    );
}

fn ssh_keys() -> Vec<vectispire_domain::credentials::SshKeySummary> {
    serde_json::from_value(serde_json::json!([
        {"id": "1b4e28ba-2fa1-11d2-883f-0016d3cca427", "name": "deploy-github", "publicKey": "ssh-ed25519 AAAA deploy",
         "createdAt": "2026-03-01T10:00:00Z", "encryptionState": "current", "usedByRepositories": 2},
        {"id": "1b4e28ba-2fa1-11d2-883f-0016d3cca428", "name": "old-ci", "publicKey": null,
         "createdAt": "2025-11-02T10:00:00Z", "encryptionState": "previous_key", "usedByRepositories": 0}
    ]))
    .expect("keys")
}

fn git_tokens() -> Vec<vectispire_domain::credentials::GitTokenSummary> {
    serde_json::from_value(serde_json::json!([
        {"id": "7c9e6679-7425-40de-944b-e07fc1f90ae7", "name": "gitlab-ci-read", "host": "gitlab.example.com",
         "username": null, "createdAt": "2026-03-01T10:00:00Z", "encryptionState": "unreadable", "usedByRepositories": 0}
    ]))
    .expect("tokens")
}

#[test]
fn the_credentials_read_in_both_languages_and_offer_deletion_only_when_unused() {
    use vectispire_ui::pages::{GitTokenTable, SshKeyTable};

    #[expect(non_snake_case)]
    fn Tables(props: LangProps) -> Element {
        rsx! {
            SshKeyTable { lang: props.lang, rows: ssh_keys(), on_delete: move |_| {} }
            GitTokenTable { lang: props.lang, rows: git_tokens(), on_delete: move |_| {} }
        }
    }
    let en = render_with(Lang::En, Tables);
    for expected in [
        "deploy-github",
        "ssh-ed25519 AAAA deploy",
        "2026-03-01",
        "OK",
        "Rotate",
        "Used by 2 repository(ies): detach it from them before deleting it.",
        "Delete old-ci",
        "gitlab.example.com",
        "Unreadable",
        "VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS",
        "Delete gitlab-ci-read",
    ] {
        assert!(en.contains(expected), "{expected} missing from {en}");
    }
    // A key in use offers no deletion: the server would refuse it.
    assert!(!en.contains("Delete deploy-github"), "{en}");
    let fr = render_with(Lang::Fr, Tables);
    for expected in [
        "À faire tourner",
        "Illisible",
        "Utilisé par 2 dépôt(s)",
        "Supprimer old-ci",
    ] {
        assert!(fr.contains(expected), "{expected} missing from {fr}");
    }
}

#[test]
fn a_credential_is_typed_once_in_its_form() {
    use vectispire_ui::pages::{AddGitTokenForm, AddSshKeyForm};

    #[expect(non_snake_case)]
    fn Forms(props: LangProps) -> Element {
        rsx! {
            AddSshKeyForm { lang: props.lang, on_add: move |_| {} }
            AddGitTokenForm { lang: props.lang, on_add: move |_| {} }
        }
    }
    let en = render_with(Lang::En, Forms);
    for expected in [
        "Add an SSH key",
        "Private key (OpenSSH format)",
        "never returned over this API",
        "Add an HTTPS token",
        r#"type="password""#,
        r#"autocomplete="new-password""#,
        "never shown again",
    ] {
        assert!(en.contains(expected), "{expected} missing from {en}");
    }
    let fr = render_with(Lang::Fr, Forms);
    assert!(
        fr.contains("Ajouter une clé SSH") && fr.contains("Ajouter un jeton HTTPS"),
        "{fr}"
    );
}

#[test]
fn filing_says_where_the_target_is_and_offers_the_other_projects() {
    use vectispire_domain::target_admin::ProjectChoice;
    use vectispire_ui::pages::ProjectFiling;

    fn projects() -> Vec<ProjectChoice> {
        vec![
            ProjectChoice {
                id: 1,
                name: "Payments / API".into(),
            },
            ProjectChoice {
                id: 2,
                name: "Payments / Web".into(),
            },
        ]
    }
    #[expect(non_snake_case)]
    fn Filed(props: LangProps) -> Element {
        rsx! { ProjectFiling { lang: props.lang, name: "org/app".to_owned(), current: Some(1),
        current_name: Some("Payments / API".to_owned()), projects: projects(),
        on_file: move |_| {}, on_remove: move |_| {}, on_cancel: move |()| {} } }
    }
    #[expect(non_snake_case)]
    fn Unfiled(props: LangProps) -> Element {
        rsx! { ProjectFiling { lang: props.lang, name: "org/app".to_owned(), current: None,
        current_name: None, projects: Vec::new(),
        on_file: move |_| {}, on_remove: move |_| {}, on_cancel: move |()| {} } }
    }
    let en = render_with(Lang::En, Filed);
    for expected in [
        "Project of org/app",
        "Filed in Payments / API.",
        "Remove from Payments / API",
        r#"value="2""#,
        "File here",
        "changes who sees it",
    ] {
        assert!(en.contains(expected), "{expected} missing from {en}");
    }
    // The project it is in is not offered again.
    assert!(!en.contains(r#"value="1""#), "{en}");
    let none = render_with(Lang::En, Unfiled);
    assert!(
        none.contains("In no project.") && none.contains("No project exists yet."),
        "{none}"
    );
    assert!(!none.contains("Remove from"), "{none}");
    let fr = render_with(Lang::Fr, Filed);
    assert!(
        fr.contains("Classé dans Payments / API.") && fr.contains("Retirer de Payments / API"),
        "{fr}"
    );
}

/// The view's switch says both views and which one is on — two pressed-or-not buttons a screen reader announces
/// as a group — in both languages, and that the choice is kept.
#[test]
fn the_view_switch_names_both_views_and_presses_the_current_one() {
    let simplified = render(Lang::En, true, "view-simplified");
    assert!(
        simplified.contains(r#"role="group""#) && simplified.contains(r#"aria-label="View""#),
        "{simplified}"
    );
    let pressed = |html: &str, word: &str| {
        let button = html
            .split("<button")
            .find(|button| button.contains(&format!(">{word}<")))
            .unwrap_or_else(|| panic!("no button says {word}: {html}"))
            .to_owned();
        button.contains(r#"aria-pressed="true""#)
    };
    assert!(pressed(&simplified, "Simplified") && !pressed(&simplified, "Normal"));
    assert!(
        simplified.contains("kept for your next sign-in"),
        "{simplified}"
    );
    let normal = render(Lang::Fr, true, "view-normal");
    assert!(pressed(&normal, "Normale") && !pressed(&normal, "Simplifiée"));
    assert!(normal.contains(r#"aria-label="Vue""#), "{normal}");
}
