//! The screens render, in both languages, with no browser: `dioxus-ssr` runs the components and
//! prints their HTML. What it cannot show — events, requests, routing — is the browser build's.

// The issue fixture is one `json!` of fifty members.
#![recursion_limit = "256"]
#![allow(clippy::expect_used)]

use dioxus::prelude::*;
use vectispire_domain::api::UserSummary;
use vectispire_ui::api::Api;
use vectispire_ui::i18n::Lang;
use vectispire_ui::pages::{ChangePassword, Login};
use vectispire_ui::session::{Session, SessionSignal};

#[derive(Props, Clone, PartialEq)]
struct HostProps {
    lang: Lang,
    signed_in: bool,
    screen: &'static str,
}

#[allow(non_snake_case)]
fn Host(props: HostProps) -> Element {
    let session = props.signed_in.then(|| Session {
        token: "t".into(),
        user: UserSummary {
            username: "admin".into(),
            display_name: None,
            role: "SUPERUSER".into(),
            must_change_password: true,
            mfa_enabled: false,
        },
    });
    use_context_provider::<SessionSignal>(|| Signal::new(session));
    use_context_provider(|| Signal::new(props.lang));
    use_context_provider(Api::default);
    match props.screen {
        "login" => rsx! { Login {} },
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
        fr.contains("Mot de passe actuel") && fr.contains("Au moins 12 caractères."),
        "{fr}"
    );
    assert_eq!(fr.matches(r#"type="password""#).count(), 3);
}

#[test]
fn the_policy_table_reads_the_rules_in_both_languages() {
    use vectispire_domain::api::GatePolicyView;
    use vectispire_ui::pages::PolicyTable;

    fn row() -> GatePolicyView {
        GatePolicyView {
            kind: "global".into(),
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
            created_at: vectispire_domain::instant::Instant::utc(2026, 6, 1, 12, 0, 0),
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
    #[allow(non_snake_case)]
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
            "isKev": true, "slaState": "overdue", "slaDays": -3,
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

#[allow(non_snake_case)]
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
        "seen 3×",
        "3 days late",
        "Pending approval",
        "asks for: Will not fix — risk accepted",
        "by dev",
        "review 2026-08-30",
        "Fixed",
        "Send for approval",
        "Select every issue on this page",
        "Select this issue",
        r#"href="https://tracker.example/SEC-13""#,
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

    // An account that decides nothing is offered nothing to decide with.
    let reader = backlog(Lang::En, false, false);
    assert!(
        !reader.contains(r#"type="checkbox""#) && !reader.contains("<button"),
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
struct FormProps {
    lang: Lang,
    draft: vectispire_ui::pages::TriageDraft,
    can_approve: bool,
}

#[allow(non_snake_case)]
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
            draft.requested.as_deref()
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
        status: "not_affected".to_owned(),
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
        "triageJustification": "component_not_present", "triagedBy": "admin"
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
        "payments · Vulnerability · seen 3 times",
        "pulled in by something else",
        "#2",
        "2.4.1",
        "Under review → Not affected by admin (Component not present) · review 2026-05-31",
        "Not affected → Under review — expired automatically",
        "Not shipped.",
        "No ticket attached.",
    ] {
        assert!(en.contains(expected), "{expected} missing from {en}");
    }
    assert!(!en.contains("javascript:"), "{en}");
    let fr = render(Lang::Fr);
    assert!(
        fr.contains("expiré automatiquement") || fr.contains("expir"),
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
    #[allow(non_snake_case)]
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
