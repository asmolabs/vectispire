use super::*;
use std::collections::BTreeSet;

/// The test authority of the server's real-socket tests: a P-256 CA valid until 2126.
const CA: &str = "-----BEGIN CERTIFICATE-----
MIIBtTCCAVugAwIBAgIUBr9L9NF99NuHUtPpqjILwDDP53owCgYIKoZIzj0EAwIw
JzElMCMGA1UEAwwcVmVjdGlzcGlyZSB0ZXN0IGNvbGxlY3RvciBDQTAgFw0yNjEy
MDQxNjA5NDFaGA8yMTI2MTExMDE2MDk0MVowJzElMCMGA1UEAwwcVmVjdGlzcGly
ZSB0ZXN0IGNvbGxlY3RvciBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABFjy
zHrEyPFATsSFZEFmrZ9L5SxHgB8gDzZt4PiZhJcSQu5XywlfJs+HV+wURVpLEdeE
I9Aucg4x3P4gWTOY5ZajYzBhMB0GA1UdDgQWBBSuN4lOBGnavFxVyLuLxJTJ76Dr
5TAfBgNVHSMEGDAWgBSuN4lOBGnavFxVyLuLxJTJ76Dr5TAPBgNVHRMBAf8EBTAD
AQH/MA4GA1UdDwEB/wQEAwIBBjAKBggqhkjOPQQDAgNIADBFAiEA13PGDpCeGNGc
MpVC/exIQhoo2KI8HbWAOrAU2jJnCrsCIDauUakqTULrp47pdqcBGc2XPW9AXSM5
emOR9QkSkuGj
-----END CERTIFICATE-----";

fn now() -> Instant {
    Instant::utc(2026, 12, 8, 10, 0, 0).unwrap_or(Instant::EPOCH)
}

fn snapshot() -> Snapshot {
    Snapshot {
        approvers: 2,
        publishers: 2,
        ..Snapshot::default()
    }
}

fn body(pairs: &[(&str, Option<&str>)]) -> Vec<(String, Option<String>)> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), v.map(str::to_owned)))
        .collect()
}

fn refusal(pairs: &[(&str, Option<&str>)], writer: Role, snapshot: &Snapshot) -> SaveRefusal {
    match plan(&body(pairs), writer, snapshot, now()) {
        Err(refusal) => refusal,
        Ok(plan) => panic!("accepted: {plan:?}"),
    }
}

#[test]
fn the_catalogue_has_every_java_key_once_but_semgrep_s_switch() {
    // Java's 55, less `sast_enabled`: Semgrep runs on every scan; and Rust's own — the two of a model's
    // checklist suggestions (decision 0051), the champion's scope and the interface's default language.
    assert_eq!(Setting::ALL.len(), 58);
    let keys: BTreeSet<&str> = Setting::ALL.iter().map(|s| s.key()).collect();
    assert_eq!(keys.len(), 58);
}

#[test]
fn a_credential_leaves_for_nobody_and_a_secret_only_for_an_administrator() {
    let mut snapshot = snapshot();
    snapshot
        .stored
        .insert("notification_webhook_url".into(), "https://hooks/x".into());
    snapshot
        .stored
        .insert("ticket_token".into(), "v2:sealed".into());
    let value = |catalogue: &Catalogue, key: Setting| {
        catalogue
            .settings
            .iter()
            .find(|s| s.key == key)
            .and_then(|s| s.value.clone())
    };
    let admin = Catalogue::for_reader(&snapshot, Role::Admin);
    let ciso = Catalogue::for_reader(&snapshot, Role::Ciso);
    assert_eq!(
        value(&admin, Setting::NotificationWebhookUrl).as_deref(),
        Some("https://hooks/x")
    );
    assert_eq!(value(&ciso, Setting::NotificationWebhookUrl), None);
    assert_eq!(value(&admin, Setting::TicketToken), None);
    // The default stands in for an absent row; configured says which.
    assert_eq!(value(&ciso, Setting::SlaHighDays).as_deref(), Some("30"));
    let token = admin
        .settings
        .iter()
        .find(|s| s.key == Setting::TicketToken)
        .map(|s| s.configured);
    assert_eq!(token, Some(true));
}

#[test]
fn the_view_is_camel_case_and_names_the_default() {
    let catalogue = Catalogue::for_reader(&snapshot(), Role::Admin);
    let json = serde_json::to_value(&catalogue.settings[0]).unwrap_or_default();
    assert_eq!(json["key"], "enrichment_enabled");
    assert_eq!(json["type"], "boolean");
    assert_eq!(json["section"], "enrichment");
    assert_eq!(json["default"], "true");
    assert_eq!(json["governorOnly"], false);
    assert_eq!(json["administratorOnly"], false);
}

#[test]
fn an_empty_body_and_an_unknown_key_are_refused() {
    assert_eq!(
        refusal(&[], Role::Admin, &snapshot()),
        SaveRefusal::Invalid("No setting supplied.".into())
    );
    assert_eq!(
        refusal(&[("nope", Some("1"))], Role::Admin, &snapshot()),
        SaveRefusal::Invalid("Unknown setting: \"nope\".".into())
    );
}

#[test]
fn the_acknowledgement_is_the_servers_to_write() {
    let refused = refusal(
        &[("ai_review_risk_acknowledged_by", Some("me"))],
        Role::Admin,
        &snapshot(),
    );
    assert_eq!(
        refused,
        SaveRefusal::Invalid("Data-leak risk accepted by is recorded by the server when the public endpoint is turned on, and cannot be set here.".into())
    );
}

#[test]
fn a_rule_is_the_governors_alone() {
    let refused = refusal(
        &[("triage_four_eyes_required", Some("false"))],
        Role::Admin,
        &snapshot(),
    );
    assert_eq!(
        refused,
        SaveRefusal::Forbidden("Require double validation (Four-Eyes approval) for VEX triage decides a rule rather than a setting: only a platform governor may change it, because it is the one role that cannot act under it.".into())
    );
    assert!(
        plan(
            &body(&[("triage_four_eyes_required", Some("false"))]),
            Role::Superuser,
            &snapshot(),
            now()
        )
        .is_ok()
    );
    assert!(matches!(
        refusal(
            &[("evidence_retention_days", Some("1"))],
            Role::Ciso,
            &snapshot()
        ),
        SaveRefusal::Forbidden(_)
    ));
}

#[test]
fn a_credentials_destination_moves_in_an_administrators_hands_only_when_it_moves() {
    let mut snapshot = snapshot();
    snapshot
        .stored
        .insert("ticket_project".into(), "SEC".into());
    assert_eq!(
        refusal(&[("ticket_project", Some("OTHER"))], Role::Ciso, &snapshot),
        SaveRefusal::Forbidden("Project decides where access token is sent, and only an administrator — who alone may set that credential — may change it.".into())
    );
    // Sent back unchanged by a screen saving the section: accepted.
    assert!(
        plan(
            &body(&[("ticket_project", Some(" SEC "))]),
            Role::Ciso,
            &snapshot,
            now()
        )
        .is_ok()
    );
    // A secret one is refused whatever it holds — no guess can be tested.
    assert!(matches!(
        refusal(&[("ticket_base_url", Some(""))], Role::Ciso, &snapshot),
        SaveRefusal::Forbidden(_)
    ));
    assert_eq!(
        refusal(&[("ai_review_ollama_url", Some("http://x"))], Role::Ciso, &snapshot),
        SaveRefusal::Forbidden("Ollama service URL decides which host receives the findings sent for review, and only an administrator may change it.".into())
    );
    assert_eq!(
        refusal(&[("notification_allow_private_url", Some("true"))], Role::Ciso, &snapshot),
        SaveRefusal::Forbidden("Allow a private webhook URL decides how far a channel configured by a security lead may reach, and only an administrator may change it.".into())
    );
}

#[test]
fn four_eyes_is_switched_on_only_where_it_can_be_honoured() {
    let mut lonely = snapshot();
    lonely.approvers = 0;
    assert!(matches!(
        refusal(&[("triage_four_eyes_required", Some("TRUE"))], Role::Superuser, &lonely),
        SaveRefusal::Invalid(m) if m.starts_with("No active account can approve a triage")
    ));
    let mut one_publisher = snapshot();
    one_publisher.publishers = 1;
    assert!(matches!(
        refusal(&[("triage_four_eyes_required", Some("1"))], Role::Superuser, &one_publisher),
        SaveRefusal::Invalid(m) if m.starts_with("Fewer than two active accounts can publish")
    ));
    let mut one_approver = snapshot();
    one_approver.approvers = 1;
    assert!(matches!(
        refusal(&[("triage_four_eyes_required", Some("true"))], Role::Superuser, &one_approver),
        SaveRefusal::Invalid(m) if m.starts_with("Fewer than two active accounts can sign off")
    ));
    // Switching it off needs nobody.
    assert!(
        plan(
            &body(&[("triage_four_eyes_required", Some("false"))]),
            Role::Superuser,
            &lonely,
            now()
        )
        .is_ok()
    );
}

#[test]
fn a_credential_has_its_own_door() {
    assert_eq!(
        refusal(&[("ticket_token", Some("t"))], Role::Admin, &snapshot()),
        SaveRefusal::Invalid("Access token is a credential and is written by its own route, which encrypts it. Setting it here would store it in the clear.".into())
    );
}

#[test]
fn semgrep_cannot_be_switched_off_nor_listed() {
    // Off or on, whoever asks: the switch is gone, and saying so beats "unknown setting".
    for (value, role) in [
        (Some("false"), Role::Superuser),
        (Some("true"), Role::Admin),
        (None, Role::Superuser),
    ] {
        assert_eq!(
            refusal(&[("sast_enabled", value)], role, &snapshot()),
            SaveRefusal::Invalid("Semgrep runs on every scan; it cannot be switched off.".into())
        );
    }
    // Refused whole: an accepted neighbour is not written either.
    assert_eq!(
        refusal(
            &[
                ("eol_warn_days", Some("45")),
                ("sast_enabled", Some("false"))
            ],
            Role::Superuser,
            &snapshot()
        ),
        SaveRefusal::Invalid("Semgrep runs on every scan; it cannot be switched off.".into())
    );
    assert_eq!(Setting::from_wire("sast_enabled"), None);
    assert!(Setting::ALL.iter().all(|s| s.key() != "sast_enabled"));
}

#[test]
fn values_are_held_to_their_type() {
    let invalid = |key: &str, value: &str| refusal(&[(key, Some(value))], Role::Admin, &snapshot());
    assert_eq!(
        invalid("enrichment_enabled", "yes"),
        SaveRefusal::Invalid(
            "Apply the EPSS scores and the KEV catalog — Expected value: \"true\" or \"false\"."
                .into()
        )
    );
    assert_eq!(
        invalid("sla_high_days", "-1"),
        SaveRefusal::Invalid(
            "High: days to remediate — Expected value: a positive integer or zero.".into()
        )
    );
    assert!(matches!(
        invalid("sla_high_days", "٣"),
        SaveRefusal::Invalid(_)
    ));
    assert!(matches!(
        invalid("notification_min_severity", "unknown"),
        SaveRefusal::Invalid(_)
    ));
    assert!(matches!(
        invalid("license_blocklist", &"x".repeat(16_001)),
        SaveRefusal::Invalid(m) if m.ends_with("The value is longer than 16000 characters.")
    ));
    assert!(matches!(
        invalid("ticket_base_url", "https://user:tok@jira.example"),
        SaveRefusal::Invalid(m) if m.contains("carries a user name")
    ));
    assert!(matches!(
        invalid("ticket_base_url", "https://tok@jira.example"),
        SaveRefusal::Invalid(_)
    ));
    assert!(matches!(
        invalid("ai_review_openai_url", "https://api/v1?x=1"),
        SaveRefusal::Invalid(m) if m.contains("query or a fragment")
    ));
    assert!(matches!(
        invalid("ticket_token_expires_on", "31/01/2027"),
        SaveRefusal::Invalid(m) if m == "Token expiry date — a date, written as 2027-01-31."
    ));
    assert!(
        plan(
            &body(&[("sla_high_days", Some(" +7 "))]),
            Role::Admin,
            &snapshot(),
            now()
        )
        .is_ok()
    );
    let days = refusal(
        &[("four_eyes_independence_days", Some("3651"))],
        Role::Superuser,
        &snapshot(),
    );
    assert_eq!(
        days,
        SaveRefusal::Invalid("Approver independence window (days) — at most 3650 days.".into())
    );
}

#[test]
fn a_new_tracker_ca_is_read_as_pasted_and_an_unchanged_one_is_not_read_again() {
    let mut snapshot = snapshot();
    snapshot
        .stored
        .insert("ticket_ca_pem".into(), "-----BEGIN CERTIFICATE-----".into());
    // `TicketService.caToPin`: the CA's own sentence, a 400.
    assert_eq!(
        refusal(&[("ticket_ca_pem", Some("other"))], Role::Admin, &snapshot),
        SaveRefusal::Invalid(
            "The tracker CA holds no certificate. Paste it in PEM form, -----BEGIN CERTIFICATE----- included."
                .into()
        )
    );
    let pinned = plan(
        &body(&[("ticket_ca_pem", Some(&format!("  {CA}\n")))]),
        Role::Admin,
        &snapshot,
        now(),
    )
    .unwrap_or_else(|refusal| panic!("{refusal}"));
    // Stored trimmed, as Java stores every value.
    assert_eq!(pinned.changes, vec![(Setting::TicketCaPem, CA.to_owned())]);
    // Unchanged — even unreadable — is not this save's to refuse; empty clears the pin.
    for unchanged in ["-----BEGIN CERTIFICATE-----", ""] {
        assert!(
            plan(
                &body(&[("ticket_ca_pem", Some(unchanged))]),
                Role::Admin,
                &snapshot,
                now()
            )
            .is_ok()
        );
    }
}

#[test]
fn a_switched_off_integration_is_not_chosen() {
    assert_eq!(
        refusal(
            &[("ticket_provider", Some("jira"))],
            Role::Admin,
            &snapshot()
        ),
        SaveRefusal::IntegrationDisabled("tracker.jira".into())
    );
    let mut on = snapshot();
    on.enabled_integrations.insert("tracker.jira".into());
    assert!(
        plan(
            &body(&[("ticket_provider", Some("Jira"))]),
            Role::Admin,
            &on,
            now()
        )
        .is_ok()
    );
    // The configured tracker sent back unchanged: suspended, not refused.
    let mut suspended = snapshot();
    suspended
        .stored
        .insert("ticket_provider".into(), "jira".into());
    assert!(
        plan(
            &body(&[("ticket_provider", Some("jira"))]),
            Role::Admin,
            &suspended,
            now()
        )
        .is_ok()
    );
    assert_eq!(
        refusal(
            &[("ai_review_enabled", Some("true"))],
            Role::Ciso,
            &snapshot()
        ),
        SaveRefusal::IntegrationDisabled("ai.ollama".into())
    );
}

#[test]
fn a_github_project_is_owner_and_repository() {
    let mut github = snapshot();
    github.enabled_integrations.insert("tracker.github".into());
    let refused = refusal(
        &[
            ("ticket_provider", Some("github")),
            ("ticket_project", Some("o/r/issues/1#")),
        ],
        Role::Admin,
        &github,
    );
    assert!(
        matches!(refused, SaveRefusal::Invalid(m) if m.starts_with("Project — a GitHub repository"))
    );
    assert!(is_github_repository("acme-co/repo.name_1"));
    assert!(!is_github_repository("acme/.."));
    assert!(!is_github_repository("acme"));
}

#[test]
fn the_plan_holds_the_channels_it_starts_and_checks_the_model_endpoint() {
    let mut ollama = snapshot();
    ollama.enabled_integrations.insert("ai.ollama".into());
    let plan = plan(
        &body(&[
            ("notification_slack_url", Some("https://hooks.slack/x")),
            ("notification_teams_enabled", Some("false")),
            ("notification_mail_to", Some("")),
            ("isms_scope_statement", None),
        ]),
        Role::Admin,
        &ollama,
        now(),
    )
    .unwrap_or_else(|refusal| panic!("{refusal}"));
    assert_eq!(plan.channels, vec![ChannelKind::Slack]);
    assert_eq!(
        plan.internal_destination,
        Some((AiProvider::Ollama, DEFAULT_OLLAMA_URL.to_owned()))
    );
    assert_eq!(
        plan.keys(),
        "notification_slack_url,notification_teams_enabled,notification_mail_to,isms_scope_statement"
    );
    assert_eq!(
        plan.description(),
        "notification_slack_url changed; notification_teams_enabled = false; notification_mail_to = (empty); isms_scope_statement = (empty)"
    );
    assert!(!plan.governs_security());
}

#[test]
fn the_acknowledgement_is_recorded_on_its_transition_and_a_withdrawal_is_never_refused() {
    let turned_on = plan(
        &body(&[("ai_review_allow_remote_url", Some("true"))]),
        Role::Admin,
        &snapshot(),
        now(),
    )
    .unwrap_or_else(|refusal| panic!("{refusal}"));
    assert_eq!(turned_on.acknowledgement, Some(Acknowledgement::Recorded));
    assert_eq!(turned_on.internal_destination, None);
    assert!(turned_on.governs_security());

    let mut on = snapshot();
    on.stored
        .insert("ai_review_allow_remote_url".into(), "true".into());
    on.stored
        .insert("ai_review_provider".into(), "openai".into());
    let withdrawn = plan(
        &body(&[("ai_review_allow_remote_url", Some("false"))]),
        Role::Admin,
        &on,
        now(),
    )
    .unwrap_or_else(|refusal| panic!("{refusal}"));
    assert_eq!(withdrawn.acknowledgement, Some(Acknowledgement::Cleared));
    assert_eq!(withdrawn.internal_destination, None);

    let unrelated = plan(
        &body(&[("sla_high_days", Some("10"))]),
        Role::Admin,
        &on,
        now(),
    )
    .unwrap_or_else(|refusal| panic!("{refusal}"));
    assert_eq!(unrelated.acknowledgement, None);

    let at = Instant::utc(2026, 12, 7, 10, 0, 0).unwrap_or(Instant::EPOCH);
    let rows = acknowledgement_rows(&Acknowledgement::Recorded, " alice ", at);
    assert_eq!(rows[0].1, "alice");
    assert_eq!(rows[1].1, "2026-12-07T10:00:00Z");
}

#[test]
fn four_eyes_reads_in_the_audit_entry_as_java_writes_it() {
    let plan = plan(
        &body(&[("triage_four_eyes_required", Some("true"))]),
        Role::Superuser,
        &snapshot(),
        now(),
    )
    .unwrap_or_else(|refusal| panic!("{refusal}"));
    // A boolean is exactly "true" or "false": four-eyes' looser reading of "TRUE" is never reached.
    assert!(matches!(
        refusal(
            &[("triage_four_eyes_required", Some("TRUE"))],
            Role::Superuser,
            &snapshot()
        ),
        SaveRefusal::Invalid(_)
    ));
    assert_eq!(
        plan.description(),
        "Double validation (Four-Eyes Approval) for VEX triage set to ENABLED"
    );
}

#[test]
fn a_credential_is_trimmed_bounded_and_blank_means_clear() {
    let cleared = NewCredential::parse(Credential::TicketToken, Some("   "));
    assert_eq!(cleared.map(|c| c.value), Ok(None));
    let kept = NewCredential::parse(Credential::OpenaiKey, Some(" sk-1 "));
    assert_eq!(kept.map(|c| c.value), Ok(Some("sk-1".to_owned())));
    let long = "x".repeat(MAX_SECRET_LENGTH + 1);
    assert_eq!(
        NewCredential::parse(Credential::TicketWebhookSecret, Some(&long))
            .map_err(|e| e.to_string()),
        Err("The inbound webhook secret is longer than 8192 characters.".to_owned())
    );
}

#[test]
fn the_token_state_reads_reported_then_declared_and_the_trackers_standing() {
    let mut snapshot = snapshot();
    snapshot
        .stored
        .insert("ticket_token_expires_on".into(), "2027-01-31".into());
    snapshot
        .stored
        .insert("ticket_provider".into(), "gitlab".into());
    let declared = TicketTokenState::read(true, &TokenRows::default(), &snapshot);
    assert_eq!(declared.expiry_source, ExpirySource::Declared);
    assert_eq!(declared.expires_at, token_expiry("2027-01-31"));
    assert_eq!(declared.state, Some(TrackerState::Suspended));
    assert_eq!(declared.integration.as_deref(), Some("tracker.gitlab"));
    let rows = TokenRows {
        reported_expiry: "2027-03-01T00:00:00Z".into(),
        refused: "401 2026-12-01T08:00:00Z".into(),
        checked_at: "garbage".into(),
    };
    let reported = TicketTokenState::read(true, &rows, &snapshot);
    assert_eq!(reported.expiry_source, ExpirySource::Reported);
    assert_eq!(reported.refused_status, Some(401));
    assert_eq!(reported.checked_at, None);
    let json = serde_json::to_value(&reported).unwrap_or_default();
    assert_eq!(json["expirySource"], "reported");
    assert_eq!(json["state"], "suspended");
    let none = TicketTokenState::read(false, &TokenRows::default(), &Snapshot::default());
    assert_eq!(none.state, None);
    assert_eq!(none.expiry_source, ExpirySource::Unknown);
}

#[test]
fn the_champion_s_scope_is_one_of_three_words_the_governor_s_and_needs_somebody_above() {
    let key = "four_eyes_champion_approves";
    let mut seniors = snapshot();
    seniors.senior_approvers = 1;
    // Absent, it is today's rule: nothing changes on an upgrade.
    assert_eq!(
        seniors.value(Setting::FourEyesChampionApproves),
        "any_request"
    );
    assert!(Setting::FourEyesChampionApproves.governs_security());
    for value in [
        "any_request",
        "developers_only",
        " developers_only ",
        "developers_endorsed",
    ] {
        let saved = plan(
            &body(&[(key, Some(value))]),
            Role::Superuser,
            &seniors,
            now(),
        )
        .unwrap_or_else(|refused| panic!("{value}: {refused:?}"));
        assert_eq!(
            saved.changes,
            vec![(Setting::FourEyesChampionApproves, value.trim().to_owned())]
        );
    }
    // Anything else is refused at the save, in the setting's words: stored, it would be read as the
    // narrower scope by the approval and shown as neither by the screen.
    for value in ["", "everyone", "DEVELOPERS_ONLY", "true"] {
        assert_eq!(
            refusal(&[(key, Some(value))], Role::Superuser, &seniors),
            SaveRefusal::Invalid(
                "Requests a security champion may approve — Expected value: any_request or developers_only or developers_endorsed."
                    .into()
            ),
            "{value:?}"
        );
    }
    // A rule, not a setting: only the governor, who decides under none of them — not the champions'
    // own hierarchy, and not a champion.
    for writer in [Role::Admin, Role::Ciso, Role::SecurityChampion] {
        assert!(matches!(
            refusal(&[(key, Some("developers_only"))], writer, &seniors),
            SaveRefusal::Forbidden(m) if m.starts_with("Requests a security champion may approve decides a rule")
        ));
    }
    // With no administrator and no CISO, a champion's request would wait for nobody — whatever the
    // number of champions.
    let mut champions_only = snapshot();
    champions_only.approvers = 5;
    // Endorsing hands every developer's exception to them as well.
    for value in ["developers_only", "developers_endorsed"] {
        assert!(
            matches!(
                refusal(&[(key, Some(value))], Role::Superuser, &champions_only),
                SaveRefusal::Invalid(m) if m.starts_with("No active account is an administrator or a CISO")
            ),
            "{value}"
        );
    }
    // Going back to any request needs nobody.
    assert!(
        plan(
            &body(&[(key, Some("any_request"))]),
            Role::Superuser,
            &champions_only,
            now()
        )
        .is_ok()
    );
}
