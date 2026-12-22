//! The integrations screens' pure components render in both languages with no browser (`dioxus-ssr`): the
//! registry with its switch offered to the governor alone, the forge connections — never a token, a writing
//! token flagged, a suspended one said so —, the selection table, the import's preview, an issue's links, a
//! repository's endpoints and the repositories filed twice. Events and requests are the browser build's.

#![expect(clippy::expect_used)]

use dioxus::prelude::*;
use vectispire_domain::api_inventory::{EndpointView, ShadowStatus};
use vectispire_domain::duplicates::DuplicateTarget;
use vectispire_domain::forges::discovery::UnreadableNamespaceExt;
use vectispire_domain::forges::discovery::{
    DiscoveryState, ForgeDiscoveryView, ForgeRepositoryView, UnreadableNamespace,
};
use vectispire_domain::forges::selection::{
    ForgeCandidate, ForgeCandidatePage, ForgeImportPreview, ForgeRefusedImport, ImportSchedule,
    ImportSkip,
};
use vectispire_domain::forges::{ConnectionState, ForgeConnectionView, ForgeEdition, ForgeKind};
use vectispire_domain::integrations::{Integration, IntegrationRow, IntegrationView};
use vectispire_domain::tickets::links::IssueTicketView;
use vectispire_kernel::encryption::EncryptionState;
use vectispire_kernel::instant::Instant;
use vectispire_ui::i18n::Lang;
use vectispire_ui::pages::{
    CandidateTable, DuplicateGroups, EndpointTable, ForgeConnectionTable, IntegrationTable,
    PreviewSummary, TicketLinkTable, TicketReference, schedule_choice, schedule_summary,
};

fn at() -> Instant {
    Instant::utc(2026, 9, 26, 10, 0, 0).expect("instant")
}

fn connection(state: ConnectionState) -> ForgeConnectionView {
    ForgeConnectionView {
        id: uuid::Uuid::nil(),
        name: "Corp GitLab".into(),
        kind: ForgeKind::Gitlab,
        edition: ForgeEdition::GitlabSelfManaged,
        base_url: "https://gitlab.corp".into(),
        owner: None,
        internal_network: true,
        ca_pinned: false,
        ca_subject: None,
        ca_not_after: None,
        credential_kind: "github_classic".into(),
        scopes: Some(vec!["repo".into()]),
        can_write: Some(true),
        token_expires_at: Some(at()),
        forge_version: Some("17.2.0".into()),
        probed_at: at(),
        encryption_state: EncryptionState::PreviousKey,
        state,
        integration: "forge.gitlab".into(),
        created_at: at(),
        created_by: "admin".into(),
        updated_at: at(),
        updated_by: "admin".into(),
        last_discovery: Some(ForgeDiscoveryView {
            id: 7,
            connection_id: uuid::Uuid::nil(),
            state: DiscoveryState::Completed,
            reason: None,
            detail: None,
            requested_at: at(),
            requested_by: "admin".into(),
            attempts: 1,
            started_at: Some(at()),
            finished_at: Some(at()),
            namespaces_seen: 2,
            repositories_seen: 3,
            repositories_skipped: 0,
            requests_made: 5,
            rate_limit_wait_seconds: 0,
            rate_limit_reset_at: None,
            new_count: Some(3),
            changed_count: Some(0),
            gone_count: Some(1),
            unreadable_namespaces: vec![UnreadableNamespace::new(
                Some("acme-sso"),
                "single sign-on",
            )],
        }),
        imported_targets: 2,
    }
}

fn repository(forge_id: &str, path: &str, personal: bool) -> ForgeRepositoryView {
    ForgeRepositoryView {
        id: 1,
        connection_id: uuid::Uuid::nil(),
        forge_id: forge_id.into(),
        full_path: path.into(),
        namespace_path: "acme".into(),
        personal,
        name: "api".into(),
        default_branch: Some("main".into()),
        archived: Some(false),
        fork: None,
        visibility: Some("private".into()),
        last_activity_at: Some(at()),
        language: None,
        tracked_branches: None,
        branches_asked: None,
        branches_read_activity_at: None,
        size_bytes: None,
        http_url: None,
        ssh_url: None,
        web_url: None,
        first_seen_by: 7,
        first_seen_at: at(),
        last_seen_by: 7,
        last_seen_at: at(),
        changed_by: None,
        change_summary: None,
        gone_by: None,
        gone_at: None,
    }
}

#[derive(Props, Clone, PartialEq)]
struct HostProps {
    lang: Lang,
    screen: &'static str,
    governs: bool,
}

#[expect(non_snake_case)]
fn Host(props: HostProps) -> Element {
    let lang = props.lang;
    match props.screen {
        "integrations" => {
            let rows = IntegrationView::registry(
                &[IntegrationRow {
                    key: "forge.gitlab".into(),
                    enabled: false,
                    updated_at: Some(at()),
                    updated_by: Some("gov".into()),
                }],
                props.governs,
            );
            rsx! { IntegrationTable { lang, rows, may_switch: props.governs, on_switch: move |_| {} } }
        }
        "forges" => rsx! {
            ForgeConnectionTable { lang, rows: vec![
                ForgeConnectionView {
                    ca_pinned: true,
                    ca_subject: Some("CN=Corp Root".into()),
                    ca_not_after: Some(at()),
                    ..connection(ConnectionState::Active)
                },
                ForgeConnectionView { id: uuid::Uuid::from_u128(1), ca_pinned: true, ..connection(ConnectionState::Suspended) },
            ], on_action: move |_| {} }
        },
        "candidates" => {
            let page = ForgeCandidatePage {
                discovery_id: 7,
                items: vec![
                    ForgeCandidate {
                        repository: ForgeRepositoryView {
                            tracked_branches: Some(vec!["develop".into(), "main".into()]),
                            ..repository("1", "acme/api", false)
                        },
                        present_as: vec![],
                        imported_as: None,
                        imported_targets: vec![],
                        selectable: true,
                        not_selectable: None,
                        offered: true,
                        proposed_solution: Some("acme".into()),
                        proposed_project: Some("api".into()),
                    },
                    ForgeCandidate {
                        repository: repository("2", "acme/old", false),
                        present_as: vec![4],
                        imported_as: None,
                        imported_targets: vec![],
                        selectable: false,
                        not_selectable: Some(ImportSkip::AlreadyPresent),
                        offered: false,
                        proposed_solution: None,
                        proposed_project: None,
                    },
                ],
                total: 2,
                limit: 100,
                offset: 0,
                listed: 2,
                unjudged: Default::default(),
                tracked_branches: vec!["main".into(), "master".into(), "develop".into()],
            };
            rsx! { CandidateTable { lang, page, selected: vec!["1".into()], on_toggle: move |_| {} } }
        }
        "preview" => {
            let preview = ForgeImportPreview {
                connection_id: uuid::Uuid::nil(),
                discovery_id: 7,
                targets: vec![],
                skipped: vec![],
                refused: vec![ForgeRefusedImport {
                    forge_id: "9".into(),
                    full_path: "acme/elsewhere".into(),
                    refusal: "The forge gives a clone URL on evil.example".into(),
                }],
                solutions: vec![],
                projects: vec![],
                credentials: vec![],
                default_interval_days: 7,
                schedule_interval_minutes: Some(10_080),
                visibility_mode: "assigned".into(),
                first_scans: None,
            };
            rsx! { PreviewSummary { lang, preview } }
        }
        "links" => rsx! {
            TicketLinkTable { lang, rows: vec![IssueTicketView { id: 1, issue_id: 2, provider: "JIRA".into(), ticket_key: "SEC-1".into(), ticket_url: "https://jira/browse/SEC-1".into(), status: "OPEN".into(), created_at: at(), updated_at: at() }] }
        },
        "script links" => rsx! {
            TicketLinkTable { lang, rows: vec![IssueTicketView { id: 1, issue_id: 2, provider: "JIRA".into(), ticket_key: "SEC-1".into(), ticket_url: " JavaScript:alert(document.cookie)".into(), status: "OPEN".into(), created_at: at(), updated_at: at() }] }
        },
        "markup" => rsx! {
            TicketLinkTable { lang, rows: vec![IssueTicketView { id: 1, issue_id: 2, provider: "<b>JIRA</b>".into(), ticket_key: "<script>alert(1)</script>".into(), ticket_url: "https://jira/\"><script>alert(2)</script>".into(), status: "OPEN".into(), created_at: at(), updated_at: at() }] }
        },
        "reference" => rsx! {
            TicketReference { lang, reference: Some("SEC-2".into()), url: Some("https://jira/browse/SEC-2".into()) }
        },
        "script reference" => rsx! {
            TicketReference { lang, reference: Some("SEC-2".into()), url: Some("javascript:alert(document.cookie)".into()) }
        },
        "endpoints" => rsx! {
            EndpointTable { lang, rows: vec![EndpointView { id: 1, scan_id: 1, repository_id: Some(1), method: "GET".into(), path: "/admin".into(), auth_required: false, auth_type: None, visibility: "PUBLIC".into(), file_path: Some("app.py".into()), line_number: Some(3), framework: None, operation_id: None, summary: None, tags: None, shadow_status: ShadowStatus::ShadowApi, created_at: at() }] }
        },
        _ => {
            rsx! { DuplicateGroups { lang, groups: vec![DuplicateTarget { repository: "github.com/acme/api".into(), branch: "main".into(), sub_path: "svc".into(), targets: vec![] }] } }
        }
    }
}

fn render(lang: Lang, screen: &'static str, governs: bool) -> String {
    let mut dom = VirtualDom::new_with_props(
        Host,
        HostProps {
            lang,
            screen,
            governs,
        },
    );
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

#[test]
fn the_registry_offers_its_switch_to_the_governor_alone() {
    let governor = render(Lang::En, "integrations", true);
    // The product's name, the registry's key on hover.
    assert!(governor.contains(r#"title="forge.gitlab""#), "{governor}");
    assert!(governor.contains(">GitLab<"), "{governor}");
    assert!(governor.contains("Enable"), "{governor}");
    assert!(governor.contains("gov"));
    let reader = render(Lang::Fr, "integrations", false);
    assert!(!reader.contains("Activer"), "{reader}");
    assert!(
        !reader.contains("gov"),
        "who switched it is governance's trail: {reader}"
    );
    assert!(reader.contains("Désactivée"));
    assert_eq!(Integration::ALL.len(), reader.matches("<tr").count() - 1);
}

#[test]
fn a_connection_says_what_the_forge_said_never_the_token() {
    let en = render(Lang::En, "forges", false);
    assert!(en.contains("Corp GitLab"));
    assert!(en.contains("can write"), "a writing token is flagged: {en}");
    assert!(en.contains("sealed under a previous key"));
    assert!(en.contains("suspended — forge.gitlab is disabled"));
    assert!(
        en.contains("acme-sso"),
        "an unreadable namespace is named: {en}"
    );
    assert!(en.contains("3 new, 0 changed, 1 gone"));
    // A pinned CA by its subject and expiry; one that no longer reads, said so.
    assert!(
        en.contains("CA pinned: CN=Corp Root, valid until 2026-09-26"),
        "{en}"
    );
    assert!(en.contains("a CA is pinned and no longer reads: replace it"));
    let fr = render(Lang::Fr, "forges", false);
    assert!(fr.contains("AC épinglée : CN=Corp Root"));
    assert!(fr.contains("peut écrire"));
    assert!(fr.contains("Découvrir"));
}

#[test]
fn the_selection_says_why_a_repository_may_not_be_ticked() {
    let en = render(Lang::En, "candidates", false);
    assert!(en.contains("already a target"));
    assert!(en.contains("acme / api"));
    assert_eq!(en.matches("type=\"checkbox\"").count(), 1, "{en}");
    // The default branch marked, the tracked ones found beside it, and a reading the forge never gave said so.
    assert!(en.contains("main ★, develop"), "{en}");
    assert!(en.contains("main ★, + unknown"), "{en}");
    let fr = render(Lang::Fr, "candidates", false);
    assert!(fr.contains("déjà une cible"));
    assert!(
        fr.contains("inconnu"),
        "unknown is said, never left blank: {fr}"
    );
    let preview = render(Lang::En, "preview", false);
    assert!(preview.contains("acme/elsewhere"));
    assert!(preview.contains("0 target(s) to create, 0 skipped, 1 refused."));
    assert!(preview.contains("Rescanned every week, each target on its own schedule."));
}

#[test]
fn the_import_states_the_schedule_its_targets_will_run_on() {
    let preview = |minutes: Option<i32>, days: i64| ForgeImportPreview {
        connection_id: uuid::Uuid::nil(),
        discovery_id: 7,
        targets: vec![],
        skipped: vec![],
        refused: vec![],
        solutions: vec![],
        projects: vec![],
        credentials: vec![],
        default_interval_days: days,
        schedule_interval_minutes: minutes,
        visibility_mode: "everyone".into(),
        first_scans: None,
    };
    let en = |minutes, days| schedule_summary(Lang::En, &preview(minutes, days));
    assert_eq!(
        en(Some(1_440), 7),
        "Rescanned every day, each target on its own schedule."
    );
    assert_eq!(
        en(Some(10_080), 7),
        "Rescanned every week, each target on its own schedule."
    );
    assert_eq!(
        en(Some(43_200), 7),
        "Rescanned every 30 days, each target on its own schedule."
    );
    assert_eq!(
        en(Some(90), 7),
        "Rescanned every 90 minute(s), each target on its own schedule."
    );
    assert_eq!(
        en(None, 7),
        "No schedule of their own: the installation's default, every 7 day(s), each target at its own slot."
    );
    assert_eq!(
        en(None, 0),
        "No schedule of their own, and the installation has no default: each target is scanned only on request."
    );
    assert_eq!(
        schedule_summary(Lang::Fr, &preview(Some(10_080), 7)),
        "Réanalysées chaque semaine, chaque cible selon son propre calendrier."
    );
    let choices: Vec<&str> = ImportSchedule::ALL
        .iter()
        .map(|s| schedule_choice(Lang::En, *s))
        .collect();
    assert_eq!(
        choices,
        [
            "Installation default",
            "Daily",
            "Weekly",
            "Monthly (every 30 days)"
        ]
    );
    assert_eq!(
        schedule_choice(Lang::Fr, ImportSchedule::Monthly),
        "Chaque mois (tous les 30 jours)"
    );
}

#[test]
fn an_issues_links_an_endpoint_and_a_duplicate_render_in_both_languages() {
    let links = render(Lang::En, "links", false);
    assert!(links.contains("SEC-1"));
    assert!(links.contains("noopener"));
    let endpoints = render(Lang::Fr, "endpoints", false);
    assert!(endpoints.contains("API fantôme"));
    assert!(endpoints.contains("aucune"));
    let duplicates = render(Lang::En, "duplicates", false);
    assert!(duplicates.contains("github.com/acme/api — branch main, under svc"));
    let french = render(Lang::Fr, "duplicates", false);
    assert!(french.contains("branche main, sous svc"));
}

#[test]
fn a_ticket_url_becomes_a_link_only_when_it_is_a_web_address() {
    let links = render(Lang::En, "links", false);
    assert!(
        links.contains("href=\"https://jira/browse/SEC-1\""),
        "{links}"
    );
    let reference = render(Lang::En, "reference", false);
    assert!(
        reference.contains("href=\"https://jira/browse/SEC-2\""),
        "{reference}"
    );
    // A row stored before the server checked, or carried from Java, is shown and never followed.
    for screen in ["script links", "script reference"] {
        let page = render(Lang::En, screen, false);
        assert!(page.contains("SEC-"), "{page}");
        assert!(!page.contains("href"), "{screen}: {page}");
        assert!(
            !page.to_ascii_lowercase().contains("javascript"),
            "{screen}: {page}"
        );
    }
}

/// ASVS V3.2.2: what the API hands over is text — a text node, an attribute value escaped — and no component
/// of the interface writes markup it was given.
#[test]
fn api_text_is_rendered_as_text_and_no_component_injects_markup() {
    let page = render(Lang::En, "markup", false);
    assert!(!page.contains("<script"), "{page}");
    assert!(!page.contains("<b>"), "{page}");
    assert!(
        page.contains("&#60;script&#62;alert(1)&#60;/script&#62;"),
        "{page}"
    );
    assert!(
        page.contains("href=\"https://jira/&#34;&#62;"),
        "the attribute is escaped too: {page}"
    );
    fn sources(dir: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("the interface's source") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                sources(&path, found);
            } else if path.extension().is_some_and(|e| e == "rs") {
                found.push(path);
            }
        }
    }
    let mut files = Vec::new();
    sources(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    assert!(files.len() > 20, "{} files read", files.len());
    for file in files {
        let source = std::fs::read_to_string(&file).expect("a source file");
        assert!(
            !source.contains("dangerous_inner_html"),
            "{} writes markup",
            file.display()
        );
        // The policy is `style-src 'self'` (`http::headers`): an inline `style:` attribute is dropped by the
        // browser, silently, and the day somebody answers that with `'unsafe-inline'` every injected
        // attribute can restyle the page. A component is styled by a class of the stylesheet.
        // Comments may name it; code may not.
        let inline_style = source
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .any(|line| {
                line.match_indices("style:").any(|(at, _)| {
                    !line[..at]
                        .chars()
                        .next_back()
                        .is_some_and(|c| c.is_alphanumeric() || c == '_')
                })
            });
        assert!(
            !inline_style,
            "{} gives an element an inline style",
            file.display()
        );
    }
}
