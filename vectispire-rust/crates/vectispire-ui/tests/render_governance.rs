//! The governance and administration screens' pure parts, with no browser: the gate's policy form — what it
//! refuses before the server does, and what it sends —, the actions offered to a security lead alone, the audit
//! log's filters, the SIEM form and state, the trackers' webhook addresses and CA, an agent's concurrency, and
//! the export schema's download. The requests themselves are checked on the wire (`api::governance::tests`).

#![allow(clippy::expect_used, clippy::unwrap_used)]

use dioxus::prelude::*;
use vectispire_domain::api::{GatePolicyView, PolicyKind};
use vectispire_domain::settings::TicketCaState;
use vectispire_domain::siem::{SiemConfigView, TestResult};
use vectispire_kernel::instant::Instant;
use vectispire_ui::api::{AuditFilter, PolicyTarget};
use vectispire_ui::i18n::Lang;
use vectispire_ui::pages::{
    AuditFilters, ConcurrencyForm, DraftError, Editing, GlobalCards, NOTE_MAX, PolicyDraft,
    PolicyForm, PolicyTable, SchemaDownload, SchemaSave, SiemDraft, SiemDraftError, SiemForm,
    SiemState, TicketCa, WebhookUrls, concurrency_of, filter_refusal, prepared, schema_file,
    target_name,
};

/// The element to render, taken once: a component's props are cloned, the closure is not.
type Once = std::cell::RefCell<Option<Box<dyn FnOnce() -> Element>>>;

/// Renders `make` inside a virtual DOM, once: an event handler is only made within a Dioxus runtime.
#[derive(Clone)]
struct Make(std::rc::Rc<Once>);

impl PartialEq for Make {
    fn eq(&self, _: &Self) -> bool {
        false
    }
}

#[component]
fn Host(make: Make) -> Element {
    let made = make.0.borrow_mut().take();
    made.map_or_else(|| rsx! {}, |make| make())
}

fn html(make: impl FnOnce() -> Element + 'static) -> String {
    let make = Make(std::rc::Rc::new(std::cell::RefCell::new(Some(Box::new(
        make,
    )))));
    let mut dom = VirtualDom::new_with_props(Host, HostProps { make });
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

fn at() -> Instant {
    Instant::utc(2027, 3, 1, 9, 30, 0).expect("instant")
}

fn policy(kind: PolicyKind, target_id: Option<i64>, name: Option<&str>) -> GatePolicyView {
    GatePolicyView {
        kind,
        target_id,
        target_name: name.map(str::to_owned),
        version: 2,
        fail_on_severity: Some("critical".into()),
        fail_on_kev: true,
        fixable_only: true,
        include_triaged: false,
        include_ai_review: false,
        fail_on_uncovered_languages: true,
        include_plugins: false,
        note: Some("release freeze".into()),
        created_by: Some("ciso".into()),
        created_at: Some(at()),
    }
}

fn built_in() -> GatePolicyView {
    GatePolicyView {
        kind: PolicyKind::BuiltIn,
        target_id: None,
        target_name: None,
        version: 0,
        fail_on_severity: Some("high".into()),
        fail_on_kev: true,
        fixable_only: false,
        include_triaged: false,
        include_ai_review: false,
        fail_on_uncovered_languages: false,
        include_plugins: false,
        note: None,
        created_by: None,
        created_at: None,
    }
}

// ---------------------------------------------------------------------------------------------- gate policies

#[test]
fn a_draft_starts_from_what_applies_and_sends_every_flag() {
    let mut draft = PolicyDraft::of(&policy(PolicyKind::Global, None, None));
    assert_eq!(draft.fail_on_severity, "critical");
    // The note says why *this* version was set: never carried into the next.
    assert!(draft.note.is_empty());
    draft.note = "  tightened for the audit  ".into();
    let request = draft.request().unwrap();
    assert_eq!(request.fail_on_severity.as_deref(), Some("critical"));
    assert_eq!(request.note.as_deref(), Some("tightened for the audit"));
    for flag in [
        request.fail_on_kev,
        request.fixable_only,
        request.include_triaged,
        request.include_ai_review,
        request.include_plugins,
        request.fail_on_uncovered_languages,
    ] {
        assert!(flag.is_some(), "a flag left out reads as off on the server");
    }
    // Blank is no note at all, not an empty one.
    draft.note = "   ".into();
    assert_eq!(draft.request().unwrap().note, None);
}

#[test]
fn no_threshold_travels_as_the_word_none_never_as_a_blank() {
    let mut off = built_in();
    off.fail_on_severity = None;
    let draft = PolicyDraft::of(&off);
    assert_eq!(draft.fail_on_severity, "none");
    assert_eq!(
        draft.request().unwrap().fail_on_severity.as_deref(),
        Some("none")
    );
}

#[test]
fn the_form_refuses_what_the_server_would_before_asking_it() {
    let mut draft = PolicyDraft::of(&built_in());
    draft.fail_on_severity = "unknown".into();
    assert_eq!(draft.request().unwrap_err(), DraftError::Threshold);
    draft.fail_on_severity = String::new();
    assert_eq!(draft.request().unwrap_err(), DraftError::Threshold);

    let mut draft = PolicyDraft::of(&built_in());
    draft.note = "é".repeat(NOTE_MAX);
    assert!(draft.request().is_ok(), "the bound itself is accepted");
    draft.note.push('x');
    assert_eq!(draft.request().unwrap_err(), DraftError::NoteTooLong);
    // Counted in UTF-16 units, as the server counts: one emoji is two.
    draft.note = "😀".repeat(NOTE_MAX / 2 + 1);
    assert_eq!(draft.request().unwrap_err(), DraftError::NoteTooLong);
    assert!(DraftError::NoteTooLong.text(Lang::Fr).contains("16000"));
}

#[test]
fn each_scope_is_saved_where_it_belongs_and_a_new_override_needs_its_target() {
    let draft = PolicyDraft::of(&built_in());
    assert_eq!(
        prepared(&Editing::Global, "repository:4", &draft)
            .unwrap()
            .0,
        PolicyTarget::Global
    );
    let existing = policy(PolicyKind::Container, Some(9), Some("registry/app:1"));
    assert_eq!(
        prepared(&Editing::Override(existing), "", &draft)
            .unwrap()
            .0,
        PolicyTarget::Container(9)
    );
    assert_eq!(
        prepared(&Editing::New, "", &draft).unwrap_err(),
        DraftError::NoTarget
    );
    assert_eq!(
        prepared(&Editing::New, "repository:4", &draft).unwrap().0,
        PolicyTarget::Repository(4)
    );
    assert_eq!(
        DraftError::NoTarget.text(Lang::En),
        "Choose the repository or container this policy is for."
    );
}

#[test]
fn an_unnamed_target_is_said_in_the_readers_language() {
    let orphan = policy(PolicyKind::Repository, Some(12), None);
    assert_eq!(target_name(Lang::En, &orphan), "repository #12");
    assert_eq!(target_name(Lang::Fr, &orphan), "dépôt n° 12");
}

#[test]
fn the_override_actions_are_offered_only_when_the_page_hands_them() {
    let rows = vec![policy(PolicyKind::Repository, Some(3), Some("payments"))];
    let shown = rows.clone();
    let reader = html(move || rsx! { PolicyTable { lang: Lang::En, rows: shown } });
    assert!(!reader.contains("Edit the override"), "{reader}");
    assert!(
        reader.contains("payments") && reader.contains("“release freeze”"),
        "{reader}"
    );
    let lead = html(move || rsx! { PolicyTable { lang: Lang::Fr, rows, on_action: move |_| {} } });
    assert!(
        lead.contains(r#"aria-label="Modifier la dérogation de payments""#)
            && lead.contains(r#"aria-label="Retirer la dérogation de payments""#),
        "{lead}"
    );
}

#[test]
fn the_global_card_says_not_set_beside_the_built_in_and_offers_its_edit_to_a_writer() {
    let render = |global: Option<GatePolicyView>, writes: bool| {
        html(move || {
            rsx! {
                GlobalCards { lang: Lang::En, global, built_in: built_in(), writes, on_edit: move |()| {} }
            }
        })
    };
    let unset = render(None, false);
    assert!(
        unset.contains("not set") && unset.contains("fail at High and above"),
        "{unset}"
    );
    assert!(!unset.contains("Edit the global policy"), "{unset}");
    let set = render(Some(policy(PolicyKind::Global, None, None)), true);
    assert!(
        set.contains("version 2") && set.contains("Edit the global policy"),
        "{set}"
    );
    assert!(
        set.contains("fail the build"),
        "the coverage rule is said: {set}"
    );
}

#[test]
fn the_policy_form_labels_every_control_and_offers_targets_for_a_new_override_only() {
    let form = |candidates: Option<Vec<(String, String)>>, loading: bool| {
        html(move || {
            rsx! {
                PolicyForm { lang: Lang::En, scope: "a new override".to_owned(), draft: PolicyDraft::of(&built_in()),
                    candidates, loading, error: Some("The policy was refused. Unknown severity.".to_owned()), saving: false,
                    on_save: move |_| {}, on_cancel: move |()| {} }
            }
        })
    };
    let new = form(
        Some(vec![("repository:4".into(), "payments".into())]),
        false,
    );
    assert!(
        new.contains(r#"value="repository:4""#) && new.contains("payments"),
        "{new}"
    );
    assert!(
        new.contains(r#"role="alert""#) && new.contains("Unknown severity"),
        "{new}"
    );
    // Six switches and the threshold, each inside its label.
    assert_eq!(new.matches(r#"type="checkbox""#).count(), 6, "{new}");
    assert!(new.contains("Fail the build at"), "{new}");
    let waiting = form(Some(Vec::new()), true);
    assert!(
        waiting.contains("Loading") && !waiting.contains("already has an override"),
        "{waiting}"
    );
    let global = form(None, false);
    assert!(
        !global.contains("Choose a repository or container"),
        "{global}"
    );
}

// ---------------------------------------------------------------------------------------------- audit log

#[test]
fn a_search_past_the_servers_bound_is_refused_in_words() {
    let mut filter = AuditFilter::default();
    assert!(!filter.narrows());
    filter.search = "x".repeat(AuditFilter::SEARCH_MAX);
    assert_eq!(filter_refusal(Lang::En, &filter), None);
    filter.search.push('x');
    assert_eq!(
        filter_refusal(Lang::En, &filter).as_deref(),
        Some("The search is at most 200 characters.")
    );
    assert!(filter.narrows());
}

#[test]
fn the_audit_filters_offer_the_operations_and_say_when_their_list_is_missing() {
    let render = |operations: Option<Vec<String>>, applied: AuditFilter| {
        html(move || {
            rsx! {
                AuditFilters { lang: Lang::Fr, operations, applied, on_apply: move |_| {} }
            }
        })
    };
    let listed = render(
        Some(vec!["GATE_POLICY_UPDATED".into(), "LOGIN_SUCCESS".into()]),
        AuditFilter::default(),
    );
    assert!(
        listed.contains(r#"value="GATE_POLICY_UPDATED""#)
            && listed.contains("Toutes les opérations"),
        "{listed}"
    );
    // Read in words and ordered as they read, filtered by the code: « Connexion réussie » before « Politique… »,
    // where the codes put GATE_ before LOGIN_. A code this build does not know is offered as it came.
    let connexion = listed
        .find(">Connexion réussie<")
        .expect("LOGIN_SUCCESS in words");
    let politique = listed
        .find(">Politique de barrière modifiée<")
        .expect("GATE_POLICY_UPDATED in words");
    assert!(connexion < politique, "{listed}");
    assert!(!listed.contains(">GATE_POLICY_UPDATED<"), "{listed}");
    let unknown = render(
        Some(vec!["SOMETHING_NEW_LATER".into()]),
        AuditFilter::default(),
    );
    assert!(
        unknown.contains(r#"value="SOMETHING_NEW_LATER""#)
            && unknown.contains(">SOMETHING_NEW_LATER<"),
        "{unknown}"
    );
    assert!(listed.contains(r#"role="search""#), "{listed}");
    assert!(
        !listed.contains("Effacer les filtres"),
        "nothing to clear: {listed}"
    );
    let unread = render(
        None,
        AuditFilter {
            user: "ciso".into(),
            ..AuditFilter::default()
        },
    );
    assert!(
        unread.contains("pas pu être lue") && unread.contains("disabled"),
        "{unread}"
    );
    assert!(unread.contains("Effacer les filtres"), "{unread}");
}

// ---------------------------------------------------------------------------------------------- SIEM

fn siem(protocol: &str) -> SiemConfigView {
    SiemConfigView {
        enabled: true,
        protocol: protocol.into(),
        endpoint: Some("collector.corp:6514".into()),
        has_auth_header: true,
        min_severity: "HIGH".into(),
        tls_ca_pem: Some("-----BEGIN CERTIFICATE-----".into()),
        tls_ca_subject: None,
        tls_ca_not_after: None,
        updated_at: Some(at()),
    }
}

#[test]
fn an_enabled_export_needs_an_endpoint_and_a_test_always_does() {
    let mut draft = SiemDraft::of(&SiemConfigView::default());
    assert!(!draft.enabled && draft.protocol == "WEBHOOK" && draft.min_severity == "HIGH");
    assert!(
        draft.request().is_ok(),
        "off and empty is a valid configuration"
    );
    assert_eq!(draft.test_request(), Err(SiemDraftError::EndpointRequired));
    draft.enabled = true;
    assert_eq!(draft.request(), Err(SiemDraftError::EnabledNeedsEndpoint));
    draft.endpoint = "h".repeat(1025);
    assert_eq!(draft.request(), Err(SiemDraftError::EndpointTooLong));
    assert!(
        SiemDraftError::EndpointTooLong
            .text(Lang::En)
            .contains("1024")
    );
}

#[test]
fn the_header_goes_with_the_webhook_and_the_ca_with_tls_only() {
    let mut draft = SiemDraft::of(&siem("WEBHOOK"));
    assert!(
        draft.auth_header.is_empty(),
        "the stored header is never shown"
    );
    let kept = draft.request().unwrap();
    assert!(kept.auth_header.is_none(), "blank keeps the stored header");
    assert_eq!(kept.tls_ca_pem, None, "no CA is sent with a webhook");
    draft.auth_header = " Bearer x ".into();
    assert_eq!(
        draft.request().unwrap().auth_header.unwrap().expose(),
        "Bearer x"
    );

    draft.protocol = "SYSLOG_TCP".into();
    assert!(
        draft.request().unwrap().auth_header.is_none(),
        "a syslog frame carries no header"
    );
    assert!(draft.test_request().unwrap().auth_header.is_none());

    draft.protocol = "SYSLOG_TLS".into();
    draft.tls_ca_pem = "   ".into();
    // Blank under TLS removes the pinned CA: sent, as an empty text.
    assert_eq!(draft.request().unwrap().tls_ca_pem.as_deref(), Some(""));
    assert_eq!(
        draft.test_request().unwrap().protocol.as_deref(),
        Some("SYSLOG_TLS")
    );
}

#[test]
fn the_state_says_an_unreadable_ca_and_a_saved_header_without_showing_it() {
    let tls = html(move || rsx! { SiemState { lang: Lang::En, config: siem("SYSLOG_TLS") } });
    assert!(
        tls.contains("Streaming is on") && tls.contains("collector.corp:6514"),
        "{tls}"
    );
    assert!(tls.contains("no longer reads as a CA certificate"), "{tls}");
    let mut pinned = siem("WEBHOOK");
    pinned.tls_ca_subject = Some("CN=Corp Root".into());
    pinned.tls_ca_not_after = Some(at());
    let webhook = html(move || rsx! { SiemState { lang: Lang::Fr, config: pinned } });
    assert!(
        webhook.contains("autorisation est enregistré."),
        "{webhook}"
    );
    assert!(webhook.contains("CN=Corp Root"), "{webhook}");
    let never =
        html(move || rsx! { SiemState { lang: Lang::En, config: SiemConfigView::default() } });
    assert!(
        never.contains("Never saved") && never.contains("Streaming is off"),
        "{never}"
    );
}

#[test]
fn the_siem_form_shows_each_protocols_fields_and_the_tests_outcome() {
    let render = |config: SiemConfigView, outcome: Option<TestResult>| {
        html(move || {
            rsx! {
                SiemForm { lang: Lang::En, config, busy: false, error: None, outcome, on_gesture: move |_| {} }
            }
        })
    };
    let webhook = render(siem("WEBHOOK"), None);
    assert!(
        webhook.contains(r#"type="password""#) && !webhook.contains("<textarea"),
        "{webhook}"
    );
    // The stored header is never in the form: only whether one is saved, on the state's card.
    assert!(webhook.contains(r#"type="password" value="""#), "{webhook}");
    let tls = render(
        siem("SYSLOG_TLS"),
        Some(TestResult {
            success: false,
            message: "Connection refused.".into(),
            status_code: 0,
        }),
    );
    assert!(
        tls.contains("<textarea") && !tls.contains(r#"type="password""#),
        "{tls}"
    );
    assert!(tls.contains("Not delivered: Connection refused."), "{tls}");
}

// ---------------------------------------------------------------------------------------------- tickets

#[test]
fn every_tracker_has_its_address_and_a_labelled_copy_button() {
    let html = html(move || {
        rsx! {
            WebhookUrls { lang: Lang::En, origin: "https://vs.example".to_owned(), copied: None, on_copy: move |_| {} }
        }
    });
    for provider in ["jira", "gitlab", "github", "servicenow"] {
        assert!(
            html.contains(&format!(
                "https://vs.example/api/v1/tickets/webhook/{provider}"
            )),
            "{provider}: {html}"
        );
    }
    assert!(
        html.contains(r#"aria-label="Copy the URL of the Jira webhook""#),
        "{html}"
    );
}

#[test]
fn the_tracker_ca_is_said_none_pinned_or_unreadable() {
    let render = |state: TicketCaState| html(move || rsx! { TicketCa { lang: Lang::En, state } });
    let none = render(TicketCaState {
        pinned: false,
        subject: None,
        not_after: None,
    });
    assert!(none.contains("No CA pinned"), "{none}");
    let pinned = render(TicketCaState {
        pinned: true,
        subject: Some("CN=Tracker CA".into()),
        not_after: Some(at()),
    });
    assert!(
        pinned.contains("Pinned: CN=Tracker CA, valid until"),
        "{pinned}"
    );
    let broken = render(TicketCaState {
        pinned: true,
        subject: None,
        not_after: None,
    });
    assert!(
        broken.contains(r#"role="alert""#) && broken.contains("no ticket is opened"),
        "{broken}"
    );
}

// ---------------------------------------------------------------------------------------------- agents, schema

#[test]
fn a_concurrency_outside_one_to_sixteen_is_refused_before_it_is_sent() {
    assert_eq!(concurrency_of(" 4 "), Some(4));
    assert_eq!(concurrency_of("1"), Some(1));
    assert_eq!(concurrency_of("16"), Some(16));
    for refused in ["0", "17", "-1", "2.5", "", "four"] {
        assert_eq!(concurrency_of(refused), None, "{refused}");
    }
    let form = html(move || {
        rsx! {
            ConcurrencyForm { lang: Lang::Fr, name: "runner-1".to_owned(), current: 3, error: None,
                on_save: move |_| {}, on_cancel: move |()| {} }
        }
    });
    assert!(
        form.contains("Analyses simultanées — runner-1") && form.contains(r#"value="3""#),
        "{form}"
    );
    assert!(
        form.contains(r#"min="1""#) && form.contains(r#"max="16""#),
        "{form}"
    );
}

#[test]
fn the_schema_is_saved_under_angulars_name_and_a_failure_is_said() {
    assert_eq!(schema_file(1), "vectispire-project-export-v1.schema.json");
    let render = |save: SchemaSave| {
        html(
            move || rsx! { SchemaDownload { lang: Lang::En, major: 1, save, on_fetch: move |()| {} } },
        )
    };
    let ready = render(SchemaSave::Ready {
        file: schema_file(1),
        href: "data:application/octet-stream;base64,e30=".into(),
    });
    assert!(
        ready.contains(r#"download="vectispire-project-export-v1.schema.json""#),
        "{ready}"
    );
    let failed = render(SchemaSave::Failed("Not found.".into()));
    assert!(
        failed.contains("could not be downloaded") && failed.contains(r#"role="alert""#),
        "{failed}"
    );
}

// ---------------------------------------------------------------------------------- an issue's JSON copied

/// The copy button says its outcome in a live region that is there before any copy — empty, then the sentence —
/// so a screen reader hears it; refused, it says what to do instead.
#[test]
fn the_json_copy_says_its_outcome_in_a_live_region() {
    use vectispire_ui::pages::{JsonCopied, JsonCopyBar};
    let render = |lang: Lang, copied: Option<JsonCopied>| {
        html(move || {
            rsx! {
                JsonCopyBar { lang, copied, on_copy: move |()| {} }
            }
        })
    };
    let before = render(Lang::Fr, None);
    assert!(
        before.contains(r#"<button type="button">Copier le JSON</button>"#),
        "{before}"
    );
    assert!(
        before.contains(r#"role="status""#) && before.contains(r#"aria-live="polite""#),
        "the region is there before a copy: {before}"
    );
    assert!(!before.contains("presse-papiers"), "{before}");
    let done = render(Lang::Fr, Some(JsonCopied::Done));
    assert!(
        done.contains(r#"class="ok""#) && done.contains("Le JSON est dans le presse-papiers."),
        "{done}"
    );
    let refused = render(Lang::En, Some(JsonCopied::Refused));
    assert!(
        refused.contains(r#"class="warning""#)
            && refused.contains("The browser refused the copy: select the block and copy it."),
        "{refused}"
    );
}
