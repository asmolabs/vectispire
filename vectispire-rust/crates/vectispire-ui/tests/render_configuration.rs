//! The configuration screens' pure components render in both languages with no browser
//! (`dioxus-ssr`): the settings catalogue with who may edit what, the rule sets, the plugins'
//! registries, the licence inventory. Events and requests are the browser build's.

#![expect(clippy::expect_used)]

use dioxus::prelude::*;
use vectispire_domain::license_inventory::{
    Compatibility, ConflictVerdict, LicenseConflict, LicenseEntry, TargetKind,
};
use vectispire_domain::license_policy::LicenseRiskCategory;
use vectispire_domain::plugins::PluginView;
use vectispire_domain::role::Role;
use vectispire_domain::rule_set::CoverageExt;
use vectispire_domain::rule_set::{Coverage, RuleSetSummary, TriageImpact, Uploaded};
use vectispire_domain::settings::{Catalogue, Setting, Snapshot};
use vectispire_kernel::instant::Instant;
use vectispire_ui::i18n::Lang;
use vectispire_ui::pages::{
    Draft, LicenseConflicts, LicenseTable, PluginTable, RefusedLicences, RuleSetTable,
    SettingsCatalogue, changes, coverage_line, impact_line, uploaded_line,
};

fn at() -> Instant {
    Instant::utc(2026, 9, 26, 10, 0, 0).expect("instant")
}

fn catalogue(reader: Role) -> (Catalogue, Draft) {
    let mut snapshot = Snapshot::default();
    snapshot.stored.insert(
        "notification_webhook_url".into(),
        "https://hooks.example/x".into(),
    );
    let catalogue = Catalogue::for_reader(&snapshot, reader);
    let draft = catalogue
        .settings
        .iter()
        .filter_map(|s| s.value.clone().map(|v| (s.key, v)))
        .collect();
    (catalogue, draft)
}

#[derive(Props, Clone, PartialEq)]
struct HostProps {
    lang: Lang,
    screen: &'static str,
    role: Role,
}

/// Inside a component: an event handler is made in a Dioxus runtime.
#[expect(non_snake_case)]
fn Host(props: HostProps) -> Element {
    let lang = props.lang;
    let governs = props.role.governs_platform();
    match props.screen {
        "settings" => {
            let (read, draft) = catalogue(props.role);
            rsx! { SettingsCatalogue { lang, settings: read.settings, draft, role: Some(props.role), on_edit: move |_| {} } }
        }
        "rule-sets" => {
            rsx! { RuleSetTable { lang, rows: vec![rule_set()], writes: props.role.can_write_governance(), on_preview: move |_| {} } }
        }
        "plugins" => {
            rsx! { PluginTable { lang, rows: vec![plugin()], governs, reads_projects: governs, on_action: move |_| {} } }
        }
        "licences-grouped" => {
            rsx! { LicenseTable { lang, rows: vec![entry(), unknown("ledger"), unknown("payments")] } }
        }
        "licences-refused" => {
            rsx! { RefusedLicences { lang, rows: vec![entry(), unknown("ledger")] } }
        }
        "conflicts" => {
            rsx! { LicenseConflicts { lang, found: vec![conflict("ledger", ConflictVerdict::UnknownLicence),
            conflict("payments", ConflictVerdict::StrongCopyleftProprietary), conflict("payments", ConflictVerdict::UnknownLicence)] } }
        }
        _ => rsx! { LicenseTable { lang, rows: vec![entry()] } },
    }
}

fn render(lang: Lang, screen: &'static str, role: Role) -> String {
    let mut dom = VirtualDom::new_with_props(Host, HostProps { lang, screen, role });
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

fn render_settings(lang: Lang, role: Role) -> String {
    render(lang, "settings", role)
}

#[test]
fn the_settings_speak_both_languages_and_offer_only_what_the_reader_may_change() {
    let english = render_settings(Lang::En, Role::Ciso);
    assert!(
        english.contains("Default rescan interval (days)"),
        "{english}"
    );
    assert!(english.contains("Remediation deadlines"));
    // A rule is the governor's: shown to a CISO, not offered.
    assert!(english.contains("Only a platform governor may change this rule."));
    // A secret is withheld from a CISO, offered to nobody's view.
    assert!(english.contains("Withheld: only an administrator reads it."));
    assert!(!english.contains("https://hooks.example/x"));
    let french = render_settings(Lang::Fr, Role::Ciso);
    assert!(french.contains("Délais de remédiation"), "{french}");
    assert!(!french.contains("Remediation deadlines"));
    let administrator = render_settings(Lang::En, Role::Admin);
    assert!(administrator.contains("https://hooks.example/x"));
    assert!(Setting::SlaHighDays.writable_by(Role::Ciso));
    assert!(!Setting::TargetVisibility.writable_by(Role::Admin));
    assert!(!Setting::TicketToken.writable_by(Role::Superuser));
}

#[test]
fn a_save_sends_only_what_changed() {
    let (read, mut draft) = catalogue(Role::Admin);
    assert!(changes(&read.settings, &draft).is_empty());
    draft.insert(Setting::SlaHighDays, "10".into());
    let sent = changes(&read.settings, &draft);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent["sla_high_days"], "10");
}

fn rule_set() -> RuleSetSummary {
    RuleSetSummary {
        id: 3,
        name: "Java rules".into(),
        content_hash: "89852dc332becdbdd640866585f1f2ec984403c681d78ae76e164624024ed305".into(),
        rule_count: 12,
        file_count: 4,
        size_bytes: 400,
        active: false,
        uploaded_by: Some("ciso".into()),
        uploaded_at: at(),
        activation_note: None,
    }
}

fn plugin() -> PluginView {
    serde_json::from_value(serde_json::json!({
        "id": "acme-lint", "name": "ACME", "manifestDigest": "d", "enabled": true,
        "manifest": {"id": "acme-lint", "name": "ACME", "image": "acme/lint@sha256:aa", "languages": ["java"]},
        "createdAt": "2026-09-26T10:00:00Z", "createdBy": "governor", "updatedAt": "2026-09-26T10:00:00Z",
        "updatedBy": "governor", "unsignedWaiver": {"justification": "vendor signs next quarter", "waivedBy": "governor", "waivedAt": null}
    }))
    .expect("view")
}

fn entry() -> LicenseEntry {
    LicenseEntry {
        package_name: Some("gpl-lib".into()),
        package_version: "1.0".into(),
        purl: None,
        license: "GPL-3.0-only".into(),
        risk_category: LicenseRiskCategory::StrongCopyleft,
        compliant: false,
        violation_reason: None,
        target_id: Some(7),
        target_kind: TargetKind::Repository,
        target_name: "payments".into(),
    }
}

#[test]
fn the_rule_sets_say_their_cost_before_the_button() {
    for (lang, preview) in [
        (Lang::En, "Preview activation"),
        (Lang::Fr, "Prévoir l&#39;activation"),
    ] {
        let html = render(lang, "rule-sets", Role::Ciso);
        assert!(
            html.contains("Java rules") && html.contains("89852dc332be") && html.contains(preview),
            "{html}"
        );
    }
    assert!(!render(Lang::En, "rule-sets", Role::Auditor).contains("Preview activation"));
    let impact = TriageImpact {
        losing_issues: vec!["java.sqli".into()],
        affected_issues: 3,
        added_rules: 1,
        removed_rules: 2,
    };
    assert!(impact_line(Lang::Fr, &impact).starts_with("3 constat(s) ouvert(s)"));
    assert!(coverage_line(Lang::En, &Coverage::assess(&[], &[])).is_some());
    // What the filters left out is said, and nothing is said when they left nothing out.
    let mut uploaded = Uploaded {
        id: 1,
        content_hash: String::new(),
        rule_count: 4,
        file_count: 2,
        audit_rules_left_out: 0,
        low_confidence_rules_left_out: 0,
    };
    assert_eq!(
        uploaded_line(Lang::En, &uploaded),
        "Uploaded: 4 rule(s) in 2 file(s)."
    );
    uploaded.low_confidence_rules_left_out = 3;
    assert_eq!(
        uploaded_line(Lang::Fr, &uploaded),
        "Chargé : 4 règle(s) dans 2 fichier(s). Écartées : 0 règle(s) d'audit et 3 règle(s) de faible confiance."
    );
}

#[test]
fn the_plugin_registry_offers_the_governors_gestures_to_the_governor_alone() {
    let governor = render(Lang::Fr, "plugins", Role::Superuser);
    assert!(
        governor.contains("Retirer la dérogation") && governor.contains("aucun signataire déclaré"),
        "{governor}"
    );
    let reader = render(Lang::En, "plugins", Role::User);
    assert!(
        !reader.contains("Disable") && reader.contains("vendor signs next quarter"),
        "{reader}"
    );
}

#[test]
fn the_licence_inventory_says_what_the_policy_refuses() {
    for (lang, word) in [(Lang::En, "Refused"), (Lang::Fr, "Refusée")] {
        let html = render(lang, "licences", Role::User);
        assert!(
            html.contains("gpl-lib") && html.contains("payments") && html.contains(word),
            "{html}"
        );
    }
}

/// An inventory line whose licence and version the scanner did not read.
fn unknown(target: &str) -> LicenseEntry {
    LicenseEntry {
        package_name: Some("jackson-databind".into()),
        package_version: "UNKNOWN".into(),
        license: "UNKNOWN".into(),
        risk_category: LicenseRiskCategory::Unknown,
        compliant: true,
        target_name: target.into(),
        ..entry()
    }
}

fn conflict(target: &str, verdict: ConflictVerdict) -> LicenseConflict {
    LicenseConflict {
        package_name: Some(
            if verdict == ConflictVerdict::UnknownLicence {
                "lodash"
            } else {
                "pdf-writer-ext"
            }
            .into(),
        ),
        package_version: "1.2.0".into(),
        license_expression: if verdict == ConflictVerdict::UnknownLicence {
            "UNKNOWN"
        } else {
            "AGPL-3.0-only"
        }
        .into(),
        risk_category: if verdict == ConflictVerdict::UnknownLicence {
            LicenseRiskCategory::Unknown
        } else {
            LicenseRiskCategory::StrongCopyleft
        },
        target_kind: TargetKind::Repository,
        target_name: target.into(),
        compatibility: Compatibility::IncompatibleBlocking,
        verdict,
    }
}

/// A licence not read is said "Unknown", never "Allowed" in green and never the scanner's `UNKNOWN`; each target
/// is named once, over its dependencies, with their count.
#[test]
fn the_inventory_names_a_target_once_and_an_unread_licence_as_unknown() {
    let html = render(Lang::Fr, "licences-grouped", Role::User);
    let body = &html[html.find("<tbody").expect("a body")..];
    assert!(!body.contains("UNKNOWN"), "{html}");
    assert!(html.contains(">Inconnue<"), "{html}");
    assert!(
        !html.contains("Autorisée"),
        "an unread licence is not allowed: {html}"
    );
    assert_eq!(html.matches("class=\"group\"").count(), 2, "{html}");
    assert!(
        html.contains("2 dépendances") && html.contains("1 dépendance<"),
        "{html}"
    );
}

/// What the policy refuses opens the page; what it allows is not listed there.
#[test]
fn the_refused_dependencies_come_first() {
    let html = render(Lang::Fr, "licences-refused", Role::User);
    assert!(
        html.contains("Refusées par la politique") && html.contains("gpl-lib"),
        "{html}"
    );
    assert!(!html.contains("jackson-databind"), "{html}");
}

/// The conflict that matters is a line of its own; the unread licences fold into one line that opens.
#[test]
fn a_real_conflict_stands_apart_from_the_unread_licences() {
    let html = render(Lang::Fr, "conflicts", Role::User);
    assert!(
        html.contains("pdf-writer-ext")
            && html.contains("Copyleft fort dans un produit propriétaire"),
        "{html}"
    );
    assert!(
        html.contains("<details") && html.contains("2 dépendances sans licence déclarée"),
        "{html}"
    );
    assert!(
        html.find("pdf-writer-ext") < html.find("<details"),
        "{html}"
    );
}
