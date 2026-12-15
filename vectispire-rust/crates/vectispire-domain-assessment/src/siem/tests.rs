//! Java's `CefEventTest`, `SyslogMessageTest`, `SiemSeverityFilterTest`, `SiemEndpointTest` and
//! `SecurityEventTypeTest`, and the save's checks from `SiemRoutesTest`, `SiemExportRoutesTest` and
//! `SiemCollectorCaRoutesTest` that need no database.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::cef::{escape_extension_value, escape_header};
use super::*;
use crate::audit::AuditOperation;
use crate::issue::Severity;
use crate::siem::SiemConfigRequestExt;
use std::collections::HashSet;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::secret::Secret;

fn ts() -> Instant {
    Instant::parse("2026-09-26T10:00:00Z").unwrap()
}

fn event(event_type: SecurityEventType) -> CefEvent {
    CefEvent::builder(event_type, Instant::EPOCH).build()
}

// ---- CefEventTest ----

#[test]
fn formats_the_header_and_the_standard_extension_fields() {
    let cef = CefEvent::builder(SecurityEventType::ApiKeyIssued, ts())
        .message(Some("API key issued: ci-pipeline"))
        .user(Some("alice"))
        .source_ip(Some("203.0.113.7"))
        .action(Some("API_KEY_CREATED"))
        .target(Some("42"))
        .build()
        .to_cef_string(Some("2.3.0"));
    assert!(cef.starts_with("CEF:0|Vectispire|ASPM|2.3.0|VECTI-SEC-012|API key issued|5|"));
    assert!(cef.contains(&format!("rt={}", ts().unix_millis())));
    for field in [
        "outcome=success",
        "suser=alice",
        "src=203.0.113.7",
        "act=API_KEY_CREATED",
        "cs1Label=Target cs1=42",
    ] {
        assert!(cef.contains(field), "{field}");
    }
    assert!(cef.ends_with("msg=API key issued: ci-pipeline"));
}

#[test]
fn a_deadline_breach_states_its_issues_severity_any_other_event_its_types() {
    let breach = |severity: Option<Severity>| {
        let builder = CefEvent::builder(SecurityEventType::SlaBreached, ts());
        match severity {
            Some(s) => builder.issue_severity(s).unwrap(),
            None => builder,
        }
        .build()
        .to_cef_string(Some("1"))
    };
    assert!(
        breach(Some(Severity::Critical))
            .starts_with("CEF:0|Vectispire|ASPM|1|VECTI-SEC-030|Remediation deadline passed|8|")
    );
    assert!(breach(Some(Severity::Low)).contains("|Remediation deadline passed|3|"));
    // Without an issue's severity — an event queued before it was stored — the type's.
    assert!(breach(None).contains("|Remediation deadline passed|6|"));
}

#[test]
fn a_fixed_severity_stays_fixed_and_no_severity_leaves_the_cef_scale() {
    assert_eq!(
        CefEvent::builder(SecurityEventType::SecretLeakDetected, ts())
            .issue_severity(Severity::Low)
            .err(),
        Some(FixedSeverity(SecurityEventType::SecretLeakDetected))
    );
    for severity in [11, -1] {
        assert_eq!(
            CefEvent::new(
                SecurityEventType::SlaBreached,
                ts(),
                None,
                Extensions::default(),
                severity
            ),
            Err(InvalidEvent::Severity(severity))
        );
    }
}

#[test]
fn no_version_is_an_empty_field() {
    assert!(
        event(SecurityEventType::PingTest)
            .to_cef_string(None)
            .starts_with("CEF:0|Vectispire|ASPM||VECTI-SEC-999|")
    );
}

#[test]
fn escapes_backslash_and_equals_in_values_and_leaves_a_pipe_alone_there() {
    let cef = CefEvent::builder(SecurityEventType::SecurityGateFailed, ts())
        .message(Some("Policy failed: Rule|A=B \\ end"))
        .build()
        .to_cef_string(Some("1"));
    assert!(
        cef.contains("msg=Policy failed: Rule|A\\=B \\\\ end"),
        "{cef}"
    );
}

#[test]
fn an_attacker_chosen_username_cannot_forge_a_second_event_or_a_new_field() {
    let typed =
        "mallory\nCEF:0|Vectispire|ASPM|1|VECTI-SEC-018|forged|10|suser=admin\r\nsrc=1.2.3.4 act=x";
    let cef = CefEvent::builder(SecurityEventType::SignInThrottled, ts())
        .user(Some(typed))
        .build()
        .to_cef_string(Some("1"));
    assert!(!cef.contains('\n') && !cef.contains('\r'));
    assert!(cef.contains(
        "suser=mallory\\nCEF:0|Vectispire|ASPM|1|VECTI-SEC-018|forged|10|suser\\=admin\\r\\nsrc\\=1.2.3.4 act\\=x"
    ));
    // Exactly one unescaped `suser=` and no unescaped `src=`.
    let unescaped = |field: &str| {
        cef.match_indices(field)
            .filter(|(at, _)| !cef[..*at].ends_with('\\'))
            .count()
    };
    assert_eq!(unescaped("suser="), 1);
    assert_eq!(unescaped("src="), 0);
}

#[test]
fn control_characters_and_unicode_line_separators_become_spaces() {
    let cef = CefEvent::builder(SecurityEventType::SignInThrottled, ts())
        .user(Some("a\u{0}b\u{1b}[31mc d\u{85}e\u{7f}"))
        .build()
        .to_cef_string(Some("1"));
    assert!(cef.contains("suser=a b [31mc d e "), "{cef}");
    assert_eq!(escape_extension_value(Some("x\u{2028}y\u{2029}")), "x y ");
}

#[test]
fn the_header_escapes_a_pipe_and_folds_a_line_break() {
    assert_eq!(escape_header(Some("1.0|evil\\x\ny")), "1.0\\|evil\\\\x y");
}

#[test]
fn an_extension_key_that_is_not_alphanumeric_is_refused() {
    let extensions: Extensions = [("a=b".to_owned(), "c".to_owned())].into_iter().collect();
    assert_eq!(
        CefEvent::new(SecurityEventType::PingTest, ts(), None, extensions, 1),
        Err(InvalidEvent::Key("a=b".to_owned()))
    );
    let spaced: Extensions = [("with space".to_owned(), "v".to_owned())]
        .into_iter()
        .collect();
    assert!(CefEvent::new(SecurityEventType::PingTest, ts(), None, spaced, 1).is_err());
}

#[test]
fn an_audit_entry_becomes_the_event_it_signals_and_says_what_the_entry_says() {
    let entry = AuditedEntry {
        operation: AuditOperation::ApiKeyCreated,
        resource_id: Some("42"),
        description: Some("API key issued: ci-pipeline"),
        user_id: Some("admin"),
        ip_address: Some("10.0.0.7"),
        user_agent: Some("curl/8"),
    };
    let signalled = CefEvent::of_audit_entry(&entry, None, ts()).expect("signals");
    assert_eq!(signalled.event_type(), SecurityEventType::ApiKeyIssued);
    let cef = signalled.to_cef_string(Some("1"));
    for field in [
        "suser=admin",
        "src=10.0.0.7",
        "act=API_KEY_CREATED",
        "cs1Label=Target cs1=42",
        "cs2Label=UserAgent cs2=curl/8",
        "msg=API key issued: ci-pipeline",
    ] {
        assert!(cef.contains(field), "{field}: {cef}");
    }
    // An ambiguous operation signals only what its writer names.
    let blocked = AuditedEntry {
        operation: AuditOperation::LoginBlocked,
        ..entry
    };
    assert_eq!(CefEvent::of_audit_entry(&blocked, None, ts()), None);
    assert_eq!(
        CefEvent::of_audit_entry(&blocked, Some(SecurityEventType::SignInThrottled), ts())
            .map(|e| e.event_type()),
        Some(SecurityEventType::SignInThrottled)
    );
    // No resource: no `cs1`, never the column's text "null".
    let without = AuditedEntry {
        resource_id: None,
        ..entry
    };
    let cef = CefEvent::of_audit_entry(&without, None, ts())
        .unwrap()
        .to_cef_string(None);
    assert!(!cef.contains("cs1"), "{cef}");
}

#[test]
fn an_audit_description_is_bounded() {
    let long = "x".repeat(2_000);
    let entry = AuditedEntry {
        operation: AuditOperation::ApiKeyCreated,
        resource_id: None,
        description: Some(&long),
        user_id: None,
        ip_address: None,
        user_agent: None,
    };
    let signalled = CefEvent::of_audit_entry(&entry, None, ts()).unwrap();
    assert_eq!(signalled.message().map(str::len), Some(1_024));
}

// ---- SyslogMessageTest ----

#[test]
fn the_header_carries_priority_version_utc_timestamp_host_app_and_the_signature_as_msgid() {
    let at = Instant::parse("2026-09-26T10:00:00.123Z").unwrap();
    let throttled = CefEvent::builder(SecurityEventType::SignInThrottled, at).build();
    // Facility 10 × 8 + severity 3 (CEF 7 is "high", syslog "error") = 83.
    assert_eq!(
        syslog_message(&throttled, Some("vectispire-1"), "CEF:0|x"),
        "<83>1 2026-09-26T10:00:00.123Z vectispire-1 vectispire - VECTI-SEC-007 - CEF:0|x"
    );
}

#[test]
fn the_priority_follows_the_event_not_its_type() {
    let breach = CefEvent::builder(SecurityEventType::SlaBreached, ts())
        .issue_severity(Severity::Critical)
        .unwrap()
        .build();
    assert!(syslog_message(&breach, Some("h"), "CEF").starts_with("<83>1 "));
}

#[test]
fn the_cef_band_decides_the_syslog_severity_and_nothing_pages() {
    assert_eq!(
        [10, 9, 8, 7, 6, 4, 3, 1].map(syslog_severity),
        [2, 2, 3, 3, 4, 4, 5, 5]
    );
    assert_eq!(
        priority(SecurityEventType::AuditChainBroken.cef_severity()),
        82
    );
    assert_eq!(priority(SecurityEventType::PingTest.cef_severity()), 85);
}

#[test]
fn a_hostname_with_a_space_or_a_control_cannot_shift_the_header() {
    let at = Instant::parse("2026-09-26T10:00:00.123Z").unwrap();
    let ping = CefEvent::builder(SecurityEventType::PingTest, at).build();
    assert!(
        syslog_message(&ping, Some("my host\n"), "CEF")
            .starts_with("<85>1 2026-09-26T10:00:00.123Z myhost vectispire - VECTI-SEC-999 - ")
    );
    assert!(syslog_message(&ping, Some(" "), "CEF").contains(".123Z - vectispire "));
    assert!(syslog_message(&ping, None, "CEF").contains(".123Z - vectispire "));
}

#[test]
fn no_byte_order_mark() {
    let message = syslog_message(
        &event(SecurityEventType::PingTest),
        Some("h"),
        "CEF:0|Vectispire",
    );
    assert!(!message.contains('\u{feff}') && message.ends_with(" - CEF:0|Vectispire"));
}

#[test]
fn octet_counting_counts_bytes_and_a_line_break_does_not_end_the_frame() {
    assert_eq!(octet_counted("café"), "5 café".as_bytes());
    assert_eq!(octet_counted("café").len(), 7);
    assert_eq!(octet_counted("a\nb"), b"3 a\nb");
}

// ---- SiemSeverityFilterTest ----

fn admitted(event_type: SecurityEventType, minimum: Option<&str>) -> bool {
    admits(&event(event_type), minimum)
}

fn breach_of(severity: Severity) -> CefEvent {
    CefEvent::builder(SecurityEventType::SlaBreached, Instant::EPOCH)
        .issue_severity(severity)
        .unwrap()
        .build()
}

#[test]
fn critical_forwards_the_very_high_band_only() {
    use SecurityEventType as T;
    assert!(admitted(T::AuditChainBroken, Some("CRITICAL")));
    assert!(admitted(T::CriticalKevDetected, Some("CRITICAL")));
    assert!(!admitted(T::AgentResultRefused, Some("CRITICAL")));
    assert!(!admitted(T::SignInThrottled, Some("CRITICAL")));
}

#[test]
fn high_forwards_seven_and_above_and_not_a_medium() {
    use SecurityEventType as T;
    assert!(admitted(T::SignInThrottled, Some("HIGH")));
    assert!(admitted(T::SecurityGateFailed, Some("HIGH")));
    assert!(!admitted(T::AccountChanged, Some("HIGH")));
    assert!(!admitted(T::ApiKeyRevoked, Some("HIGH")));
}

#[test]
fn medium_forwards_four_and_above_low_everything() {
    use SecurityEventType as T;
    assert!(admitted(T::ApiKeyRevoked, Some("MEDIUM")));
    assert!(admitted(T::ApiKeyRevoked, Some("medium")));
    assert!(admitted(T::ApiKeyRevoked, Some("LOW")));
}

#[test]
fn no_or_an_unreadable_threshold_sends_everything() {
    for stored in [None, Some(""), Some("   "), Some("SEVERE"), Some("UNKNOWN")] {
        for event_type in SecurityEventType::ALL {
            assert!(
                admitted(*event_type, stored),
                "{event_type} under {stored:?}"
            );
        }
    }
}

#[test]
fn the_connection_test_goes_through_whatever_the_threshold() {
    assert!(admitted(SecurityEventType::PingTest, Some("CRITICAL")));
}

#[test]
fn breaches_at_the_default_and_at_medium() {
    assert!(admits(&breach_of(Severity::Critical), Some("HIGH")));
    assert!(admits(&breach_of(Severity::High), Some("HIGH")));
    assert!(!admits(&breach_of(Severity::Medium), Some("HIGH")));
    assert!(!admits(&breach_of(Severity::Low), Some("HIGH")));
    assert!(admits(&breach_of(Severity::Medium), Some("MEDIUM")));
    assert!(!admits(&breach_of(Severity::Low), Some("MEDIUM")));
    assert!(admits(&breach_of(Severity::Low), Some("LOW")));
}

// ---- SiemEndpointTest ----

fn syslog(protocol: SiemProtocol, host: &str, port: u16) -> SiemEndpoint {
    SiemEndpoint::Syslog {
        protocol,
        host: host.to_owned(),
        port,
    }
}

#[test]
fn a_webhook_is_an_http_url() {
    assert_eq!(
        SiemEndpoint::parse(SiemProtocol::Webhook, " https://siem.example.com/cef "),
        Ok(SiemEndpoint::Webhook {
            url: "https://siem.example.com/cef".to_owned()
        })
    );
    for refused in ["collector.example.com:514", "ftp://x/"] {
        assert_eq!(
            SiemEndpoint::parse(SiemProtocol::Webhook, refused),
            Err(InvalidEndpoint::NotHttp)
        );
    }
}

#[test]
fn a_syslog_endpoint_is_host_and_port_and_ipv6_in_brackets() {
    use SiemProtocol::{SyslogTcp, SyslogTls, SyslogUdp};
    assert_eq!(
        SiemEndpoint::parse(SyslogTls, "collector.example.com:6514"),
        Ok(syslog(SyslogTls, "collector.example.com", 6514))
    );
    assert_eq!(
        SiemEndpoint::parse(SyslogUdp, "10.0.0.5:514"),
        Ok(syslog(SyslogUdp, "10.0.0.5", 514))
    );
    assert_eq!(
        SiemEndpoint::parse(SyslogTcp, "[2001:db8::1]:514"),
        Ok(syslog(SyslogTcp, "2001:db8::1", 514))
    );
    assert_eq!(
        SiemEndpoint::parse(SyslogTcp, "2001:db8::1:514"),
        Err(InvalidEndpoint::Ipv6Form)
    );
    assert_eq!(
        SiemEndpoint::parse(SyslogTcp, "[not-v6]:514"),
        Err(InvalidEndpoint::NotIpv6("not-v6".to_owned()))
    );
    assert_eq!(
        SiemEndpoint::parse(SyslogTcp, "collector.example.com:00514"),
        Ok(syslog(SyslogTcp, "collector.example.com", 514))
    );
}

#[test]
fn refuses_malformed_syslog() {
    for endpoint in [
        "syslog+tls://collector.example.com:6514",
        "tcp://collector:514",
        "collector.example.com",
        "collector.example.com:",
        "collector.example.com:0",
        "collector.example.com:65536",
        "collector.example.com:５１４",
        "collector.example.com:514/path",
        ":514",
        "bad_host!:514",
        "host name:514",
        "999.999.999.999:514",
        "4294967296:514",
    ] {
        assert!(
            SiemEndpoint::parse(SiemProtocol::SyslogTls, endpoint).is_err(),
            "{endpoint}"
        );
    }
    for endpoint in [
        "10.1:514",
        "010.0.0.1:514",
        "16909060:514",
        "1.2.3.4.:514",
        "255.255.255.255:514",
    ] {
        assert!(
            SiemEndpoint::parse(SiemProtocol::SyslogUdp, endpoint).is_ok(),
            "{endpoint}"
        );
    }
}

#[test]
fn an_empty_endpoint_is_refused_for_every_protocol() {
    for protocol in SiemProtocol::ALL {
        assert_eq!(
            SiemEndpoint::parse(*protocol, "  "),
            Err(InvalidEndpoint::Required)
        );
    }
}

#[test]
fn a_protocol_is_named_case_aside_and_has_its_integration_key() {
    assert_eq!(
        SiemProtocol::by_name(" syslog_udp "),
        Some(SiemProtocol::SyslogUdp)
    );
    assert_eq!(SiemProtocol::by_name("SYSLOG"), None);
    assert_eq!(
        SiemProtocol::ALL
            .iter()
            .map(|p| p.integration_key())
            .collect::<Vec<_>>(),
        [
            "siem.webhook",
            "siem.syslog_udp",
            "siem.syslog_tcp",
            "siem.syslog_tls"
        ]
    );
    assert!(SiemProtocol::Webhook.carries_headers());
    assert!(!SiemProtocol::SyslogTls.carries_headers());
}

// ---- SecurityEventTypeTest ----

#[test]
fn the_signature_identifiers_are_frozen() {
    let expected = [
        ("CRITICAL_KEV_DETECTED", "VECTI-SEC-002"),
        ("SECURITY_GATE_FAILED", "VECTI-SEC-003"),
        ("TRIAGE_SETTLED", "VECTI-SEC-005"),
        ("MFA_BACKUP_CODE_USED", "VECTI-SEC-006"),
        ("SIGN_IN_THROTTLED", "VECTI-SEC-007"),
        ("MFA_FAILURE_CEILING", "VECTI-SEC-008"),
        ("BEARER_TOKEN_THROTTLED", "VECTI-SEC-009"),
        ("ACCOUNT_CHANGED", "VECTI-SEC-010"),
        ("ACCESS_GRANT_CHANGED", "VECTI-SEC-011"),
        ("API_KEY_ISSUED", "VECTI-SEC-012"),
        ("API_KEY_REVOKED", "VECTI-SEC-013"),
        ("AGENT_CHANGED", "VECTI-SEC-014"),
        ("AGENT_RESULT_REFUSED", "VECTI-SEC-015"),
        ("TRIAGE_APPROVED", "VECTI-SEC-016"),
        ("TRIAGE_REFUSED", "VECTI-SEC-017"),
        ("AUDIT_CHAIN_BROKEN", "VECTI-SEC-018"),
        ("SECURITY_SETTING_CHANGED", "VECTI-SEC-019"),
        ("AGENT_SEALING_KEY_REFUSED", "VECTI-SEC-020"),
        ("PLUGIN_CHANGED", "VECTI-SEC-021"),
        ("SARIF_SOURCE_CHANGED", "VECTI-SEC-022"),
        ("SARIF_IMPORT_REFUSED", "VECTI-SEC-023"),
        ("CHECKLIST_TEMPLATE_CHANGED", "VECTI-SEC-024"),
        ("CHECKLIST_SIGNED_OFF", "VECTI-SEC-025"),
        ("CHECKLIST_SIGN_OFF_REFUSED", "VECTI-SEC-026"),
        ("REPORT_IMPORT_REFUSED", "VECTI-SEC-027"),
        ("SIEM_EXPORT_STOPPED", "VECTI-SEC-028"),
        ("SECRET_LEAK_DETECTED", "VECTI-SEC-029"),
        ("SLA_BREACHED", "VECTI-SEC-030"),
        ("REPORT_PLUGIN_CHANGED", "VECTI-SEC-031"),
        ("PROJECT_EXPORTED", "VECTI-SEC-032"),
        ("REPORT_PLUGIN_REFUSED", "VECTI-SEC-033"),
        ("FORGE_CONNECTION_CHANGED", "VECTI-SEC-034"),
        ("FORGE_IMPORT_APPLIED", "VECTI-SEC-035"),
        ("FORGE_CONNECTION_REFUSED", "VECTI-SEC-036"),
        ("TRACKER_CONTRADICTS_TRIAGE", "VECTI-SEC-037"),
        ("INTEGRATION_TOKEN_EXPIRING", "VECTI-SEC-038"),
        ("INTEGRATION_TOKEN_STOPPED", "VECTI-SEC-039"),
        ("INTEGRATION_TOKEN_RESTORED", "VECTI-SEC-040"),
        ("SCAN_EVIDENCE_EXPORTED", "VECTI-SEC-041"),
        ("TRIAGE_RULE_ACTIVATED", "VECTI-SEC-042"),
        ("TRIAGE_RULE_ENDED", "VECTI-SEC-043"),
        ("MALWARE_UPLOAD_REFUSED", "VECTI-SEC-044"),
        ("PING_TEST", "VECTI-SEC-999"),
    ];
    let actual: Vec<(&str, &str)> = SecurityEventType::ALL
        .iter()
        .map(|t| (t.wire_name(), t.signature_id()))
        .collect();
    assert_eq!(actual, expected);
}

#[test]
fn identifiers_are_unique_and_the_retired_ones_stay_retired() {
    let ids: HashSet<&str> = SecurityEventType::ALL
        .iter()
        .map(|t| t.signature_id())
        .collect();
    assert_eq!(ids.len(), SecurityEventType::ALL.len());
    assert!(!ids.contains("VECTI-SEC-001") && !ids.contains("VECTI-SEC-004"));
    assert!(
        SecurityEventType::ALL
            .iter()
            .all(|t| t.cef_severity() <= 10)
    );
}

#[test]
fn an_issues_severity_as_an_events() {
    assert_eq!(
        [
            Severity::Critical,
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Negligible,
            Severity::Unknown
        ]
        .map(cef_severity_of),
        [8, 7, 5, 3, 3, 3]
    );
    let following: Vec<_> = SecurityEventType::ALL
        .iter()
        .filter(|t| t.follows_issue_severity())
        .collect();
    assert_eq!(following, [&SecurityEventType::SlaBreached]);
}

#[test]
fn the_unambiguous_operations_signal_their_event_on_their_own() {
    use AuditOperation as Op;
    use SecurityEventType as T;
    let cases = [
        (Op::ApiKeyCreated, Some(T::ApiKeyIssued)),
        (Op::ApiKeyDeleted, Some(T::ApiKeyRevoked)),
        (Op::TeamAccessChanged, Some(T::AccessGrantChanged)),
        (Op::UserUpdated, Some(T::AccountChanged)),
        (Op::ProjectRepositoriesChanged, Some(T::AccessGrantChanged)),
        (Op::ProjectContainersChanged, Some(T::AccessGrantChanged)),
        (Op::ProjectUpdated, None),
        (Op::AgentUpdated, Some(T::AgentChanged)),
        (Op::AgentSigningKeyPinned, Some(T::AgentChanged)),
        (Op::AgentSealingKeyReset, Some(T::AgentChanged)),
        (Op::AgentSealingKeyRefused, Some(T::AgentSealingKeyRefused)),
        (Op::AgentSealingKeyAccepted, None),
        (Op::AgentResultRefused, Some(T::AgentResultRefused)),
        (Op::GatePolicyUpdated, Some(T::SecuritySettingChanged)),
        (
            Op::IntegrationEnabledChanged,
            Some(T::SecuritySettingChanged),
        ),
        (Op::PluginRegistered, Some(T::PluginChanged)),
        (Op::PluginActivated, Some(T::PluginChanged)),
        (Op::PluginSignatureWaived, Some(T::PluginChanged)),
        (Op::PluginSignatureWaiverRevoked, Some(T::PluginChanged)),
        (Op::SarifSourceChanged, Some(T::SarifSourceChanged)),
        (Op::SarifImportRefused, Some(T::SarifImportRefused)),
        (Op::ProjectExported, Some(T::ProjectExported)),
        (Op::ScanEvidenceExported, Some(T::ScanEvidenceExported)),
        (Op::ForgeConnectionRefused, Some(T::ForgeConnectionRefused)),
        (
            Op::TriageContradictedByTracker,
            Some(T::TrackerContradictsTriage),
        ),
        (Op::SarifImported, None),
        (Op::ReportImportRefused, Some(T::ReportImportRefused)),
        (Op::CoverageImported, None),
        (Op::TestReportImported, None),
        (
            Op::ChecklistTemplatePublished,
            Some(T::ChecklistTemplateChanged),
        ),
        (Op::ChecklistTemplateImported, None),
        (Op::ChecklistTemplateLayoutConfirmed, None),
        (Op::ChecklistTemplateItemsPaired, None),
        (Op::ChecklistTemplateDerived, None),
        (Op::ChecklistSignedOff, Some(T::ChecklistSignedOff)),
        (
            Op::ChecklistSignOffRefused,
            Some(T::ChecklistSignOffRefused),
        ),
        (Op::ChecklistReturned, Some(T::ChecklistSignOffRefused)),
        (Op::ReportRefused, Some(T::ReportPluginRefused)),
        (Op::ReportFailed, None),
        (Op::ReportRequested, None),
        (Op::ReportProduced, None),
        (Op::ForgeImportApplied, None),
        (
            Op::IntegrationTokenExpiring,
            Some(T::IntegrationTokenExpiring),
        ),
        (
            Op::IntegrationTokenStopped,
            Some(T::IntegrationTokenStopped),
        ),
        (
            Op::IntegrationTokenRestored,
            Some(T::IntegrationTokenRestored),
        ),
        (Op::UploadInfected, Some(T::MalwareUploadRefused)),
        (Op::TriageRuleApproved, Some(T::TriageRuleActivated)),
        (Op::TriageRuleRetired, Some(T::TriageRuleEnded)),
        (Op::TriageRuleRevoked, Some(T::TriageRuleEnded)),
        (Op::TriageRuleProposed, None),
        (Op::TriageRuleRefused, None),
        (Op::TriageRuleLapsed, None),
        (Op::TriageRuleApplied, None),
    ];
    for (operation, expected) in cases {
        assert_eq!(signalled_by(operation), expected, "{operation}");
    }
    for operation in [
        Op::ReportPluginRegistered,
        Op::ReportPluginUpdated,
        Op::ReportPluginApproved,
        Op::ReportPluginEnabledChanged,
        Op::ReportPluginActivated,
        Op::ReportPluginDeactivated,
        Op::ReportPluginWithdrawn,
    ] {
        assert_eq!(
            signalled_by(operation),
            Some(T::ReportPluginChanged),
            "{operation}"
        );
    }
    for work in [
        Op::ChecklistOpened,
        Op::ChecklistMovedToVersion,
        Op::ChecklistAnswered,
        Op::ChecklistEvidenceAdded,
        Op::ChecklistEvidenceWithdrawn,
        Op::ChecklistSubmitted,
        Op::ChecklistReopened,
    ] {
        assert_eq!(signalled_by(work), None, "{work}");
    }
}

#[test]
fn the_ambiguous_operations_signal_nothing_by_themselves() {
    use AuditOperation as Op;
    for operation in [
        Op::LoginBlocked,
        Op::SettingUpdated,
        Op::IssueTriaged,
        Op::AccessDenied,
        Op::LoginSuccess,
        Op::ChecklistTemplateRetired,
        Op::ForgeConnectionChanged,
    ] {
        assert_eq!(signalled_by(operation), None, "{operation}");
    }
}

// ---- the save's checks ----

fn request(protocol: &str, endpoint: &str) -> SiemConfigRequest {
    SiemConfigRequest {
        enabled: true,
        protocol: Some(protocol.to_owned()),
        endpoint: Some(endpoint.to_owned()),
        min_severity: Some("HIGH".to_owned()),
        ..SiemConfigRequest::default()
    }
}

fn checked(request: &SiemConfigRequest) -> Result<CheckedConfig, InvalidConfig> {
    request.check(
        request.protocol()?,
        Instant::utc(2026, 12, 8, 10, 0, 0).unwrap_or(Instant::EPOCH),
    )
}

/// The server tests' authority: a P-256 CA valid until 2126.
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

#[test]
fn the_endpoint_is_read_for_its_protocol_at_the_save() {
    for (protocol, endpoint) in [
        ("SYSLOG_TLS", "https://collector.example.com/cef"),
        ("SYSLOG_TCP", "syslog+tls://collector.example.com:6514"),
        ("SYSLOG_UDP", "collector.example.com"),
        ("WEBHOOK", "collector.example.com:514"),
    ] {
        assert!(
            matches!(
                checked(&request(protocol, endpoint)),
                Err(InvalidConfig::Endpoint(_))
            ),
            "{protocol} {endpoint}"
        );
    }
    assert_eq!(
        checked(&request("SYSLOG_TLS", "")),
        Err(InvalidConfig::EndpointRequired)
    );
    assert!(checked(&request("SYSLOG_TLS", "collector.example.com:6514")).is_ok());
    assert!(checked(&request("SYSLOG_UDP", "[2001:db8::1]:514")).is_ok());
    // Off, an export needs no endpoint: switching it off must never be refused for one.
    let off = SiemConfigRequest {
        enabled: false,
        ..request("SYSLOG_TLS", "")
    };
    assert!(checked(&off).is_ok());
}

#[test]
fn the_protocol_and_the_minimum_are_named_or_refused_with_the_list() {
    assert_eq!(
        request(" syslog_udp ", "x:1").protocol(),
        Ok(SiemProtocol::SyslogUdp)
    );
    assert_eq!(request("", "x:1").protocol(), Ok(SiemProtocol::Webhook));
    assert_eq!(
        request(" SYSLOG ", "x:1")
            .protocol()
            .unwrap_err()
            .to_string(),
        "Unknown SIEM protocol \"SYSLOG\". Expected one of: WEBHOOK, SYSLOG_UDP, SYSLOG_TCP, SYSLOG_TLS."
    );
    let severe = SiemConfigRequest {
        min_severity: Some(" severe ".to_owned()),
        ..request("WEBHOOK", "https://siem.example.com/e")
    };
    assert_eq!(
        checked(&severe).unwrap_err().to_string(),
        "Unknown minimum severity \"severe\". Expected one of: CRITICAL, HIGH, MEDIUM, LOW."
    );
    let lower = SiemConfigRequest {
        min_severity: Some("medium".to_owned()),
        ..request("WEBHOOK", "https://siem.example.com/e")
    };
    assert_eq!(checked(&lower).unwrap().minimum, MinimumSeverity::Medium);
    let blank = SiemConfigRequest {
        min_severity: None,
        ..request("WEBHOOK", "https://siem.example.com/e")
    };
    assert_eq!(checked(&blank).unwrap().minimum, MinimumSeverity::High);
}

#[test]
fn the_endpoint_is_bounded_once_trimmed_and_stored_trimmed() {
    let base = "https://siem.example.com/";
    let fits = format!("{base}{}", "a".repeat(1_024 - base.len()));
    let spaced = request("WEBHOOK", &format!(" {fits} "));
    assert_eq!(checked(&spaced).unwrap().endpoint.as_deref(), Some(&*fits));
    let over = request("WEBHOOK", &format!("{fits}a"));
    assert_eq!(checked(&over), Err(InvalidConfig::EndpointTooLong));
}

#[test]
fn the_header_is_webhook_only_printable_and_bounded() {
    let with = |protocol: &str, endpoint: &str, header: &str| SiemConfigRequest {
        auth_header: Some(header.into()),
        ..request(protocol, endpoint)
    };
    let refused = checked(&with(
        "SYSLOG_TCP",
        "collector.example.com:514",
        "Bearer never-sent",
    ))
    .unwrap_err();
    assert!(refused.to_string().contains("webhook protocol only"));
    let webhook = "https://siem.example.com/e";
    assert_eq!(
        checked(&with("WEBHOOK", webhook, "Bearer a\nX-Injected: 1")),
        Err(InvalidConfig::HeaderNotPrintable)
    );
    assert_eq!(
        checked(&with("WEBHOOK", webhook, "Bearer é")),
        Err(InvalidConfig::HeaderNotPrintable)
    );
    assert_eq!(
        checked(&with("WEBHOOK", webhook, &"x".repeat(1_501))),
        Err(InvalidConfig::HeaderTooLong)
    );
    assert_eq!(
        checked(&with("WEBHOOK", webhook, "  Bearer t  "))
            .unwrap()
            .header
            .as_ref()
            .map(vectispire_kernel::secret::Secret::expose),
        Some("Bearer t")
    );
    // Blank: keep the stored one, so nothing is typed.
    assert_eq!(
        checked(&with("WEBHOOK", webhook, "   ")).unwrap().header,
        None
    );
}

#[test]
fn a_collector_ca_is_for_tls_only_and_read_as_pasted() {
    let with = |protocol: &str, endpoint: &str, ca: Option<&str>| SiemConfigRequest {
        tls_ca_pem: ca.map(str::to_owned),
        ..request(protocol, endpoint)
    };
    let pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----";
    assert_eq!(
        checked(&with("SYSLOG_TCP", "c.example:514", Some(pem))),
        Err(InvalidConfig::CaForOtherProtocol)
    );
    // `CollectorCa.parsePasted`'s sentence, a 400.
    assert_eq!(
        checked(&with("SYSLOG_TLS", "c.example:6514", Some(pem)))
            .unwrap_err()
            .to_string(),
        "The collector CA is not a readable PEM certificate."
    );
    // Stored as read: trimmed.
    assert_eq!(
        checked(&with(
            "SYSLOG_TLS",
            "c.example:6514",
            Some(&format!("\n{CA}  "))
        ))
        .unwrap()
        .ca,
        CaChange::Pin(CA.to_owned())
    );
    // Absent keeps, blank removes; leaving TLS always removes.
    assert_eq!(
        checked(&with("SYSLOG_TLS", "c.example:6514", None))
            .unwrap()
            .ca,
        CaChange::Keep
    );
    assert_eq!(
        checked(&with("SYSLOG_TLS", "c.example:6514", Some(" ")))
            .unwrap()
            .ca,
        CaChange::Remove
    );
    assert_eq!(
        checked(&with("SYSLOG_TCP", "c.example:514", None))
            .unwrap()
            .ca,
        CaChange::Remove
    );
}

fn stored(endpoint: &str, header: Option<&str>) -> StoredConfig {
    StoredConfig {
        enabled: true,
        protocol: "WEBHOOK".to_owned(),
        endpoint: Some(endpoint.to_owned()),
        auth_header: header.map(Secret::new),
        tls_ca_pem: None,
        min_severity: "HIGH".to_owned(),
        created_at: Instant::EPOCH,
        updated_at: Instant::EPOCH,
    }
}

#[test]
fn a_save_keeps_the_header_unless_the_destination_moves() {
    let now = ts();
    let before = stored("https://siem.example.com/e", Some("v2:sealed"));
    let same = checked(&request("WEBHOOK", "https://siem.example.com/e")).unwrap();
    let kept = StoredConfig::next(Some(&before), &same, None, now);
    assert_eq!(kept.auth_header, Some(Secret::new("v2:sealed")));
    assert_eq!(kept.created_at, Instant::EPOCH);
    assert_eq!(kept.updated_at, now);

    let moved = checked(&request("WEBHOOK", "https://collector.attacker.example/e")).unwrap();
    assert_eq!(
        StoredConfig::next(Some(&before), &moved, None, now).auth_header,
        None
    );
    assert_eq!(
        StoredConfig::next(Some(&before), &moved, Some("v2:new".to_owned()), now).auth_header,
        Some(Secret::new("v2:new"))
    );
    let first = StoredConfig::next(None, &same, None, now);
    assert_eq!(first.created_at, now);
    assert_eq!(first.min_severity, "HIGH");
}

#[test]
fn what_is_queued_and_which_transport_is_in_use() {
    let mut row = stored("https://siem.example.com/e", None);
    assert!(row.queues(&event(SecurityEventType::SignInThrottled)));
    assert!(
        !row.queues(&event(SecurityEventType::ApiKeyIssued)),
        "below HIGH"
    );
    assert!(!row.queues(&event(SecurityEventType::PingTest)));
    assert!(!row.queues(&event(SecurityEventType::SiemExportStopped)));
    assert!(row.uses_transport("siem.webhook"));
    assert!(!row.uses_transport("siem.syslog_udp"));
    row.endpoint = Some("  ".to_owned());
    assert!(!row.queues(&event(SecurityEventType::AuditChainBroken)));
    row.enabled = false;
    row.endpoint = Some("https://siem.example.com/e".to_owned());
    assert!(!row.queues(&event(SecurityEventType::AuditChainBroken)));
    assert!(
        !row.uses_transport("siem.webhook"),
        "a disabled export uses no transport"
    );
}

#[test]
fn the_collector_being_left_and_the_same_destination() {
    let row = stored(" https://siem.example.com/e ", Some("v2:x"));
    let collector = Collector::of(&row, ts()).unwrap().unwrap();
    assert_eq!(collector.written, "https://siem.example.com/e");
    assert_eq!(collector.sealed_header, Some(Secret::new("v2:x")));
    assert!(collector.same_destination_as(&stored("https://siem.example.com/e", None)));
    assert!(!collector.same_destination_as(&stored("https://siem.example.com/f", None)));
    let off = StoredConfig {
        enabled: false,
        ..row.clone()
    };
    assert_eq!(Collector::of(&off, ts()), Ok(None));
    let broken = StoredConfig {
        protocol: "SYSLOG_UDP".to_owned(),
        ..row
    };
    assert!(Collector::of(&broken, ts()).is_err());
}

#[test]
fn the_view_says_whether_a_header_is_set_never_the_header() {
    let view = SiemConfigView::from(&stored("https://siem.example.com/e", Some("v2:secret")));
    let json = serde_json::to_value(&view).unwrap();
    assert_eq!(json["hasAuthHeader"], true);
    assert!(!json.to_string().contains("v2:secret"));
    assert_eq!(
        serde_json::to_value(SiemConfigView::default()).unwrap(),
        serde_json::json!({
            "enabled": false, "protocol": "WEBHOOK", "endpoint": null, "hasAuthHeader": false,
            "minSeverity": "HIGH", "tlsCaPem": null, "tlsCaSubject": null, "tlsCaNotAfter": null,
            "updatedAt": null
        })
    );
}

#[test]
fn the_audit_description_and_the_stop_notice() {
    let row = stored("https://siem.example.com/e", None);
    assert_eq!(
        audit_description(&row, "; stop notice delivered to the previous collector"),
        "SIEM configuration updated (enabled=true, protocol=WEBHOOK, minimum severity=HIGH); stop notice delivered to the previous collector"
    );
    let notice = stop_notice(true, Some("admin"), Some("10.0.0.7"), None, ts());
    assert_eq!(notice.event_type(), SecurityEventType::SiemExportStopped);
    let cef = notice.to_cef_string(None);
    assert!(cef.contains("pointed at another collector"), "{cef}");
    assert!(
        cef.contains("act=SETTING_UPDATED cs1Label=Target cs1=1"),
        "{cef}"
    );
}

#[test]
fn a_queued_row_of_an_unknown_type_or_without_a_severity() {
    let row = r#"{"eventType":"FUTURE_EVENT","timestamp":0,"message":null,"extensions":{},"cefSeverity":3}"#;
    let queued: QueuedEvent = serde_json::from_str(row).unwrap();
    assert_eq!(
        queued.to_event("m-9"),
        Err(UnreadableEvent::UnknownType("m-9".to_owned()))
    );
    // Queued before the severity was stored: the type's.
    let old = r#"{"eventType":"SLA_BREACHED","timestamp":0,"message":null,"extensions":{"cs1":"x"},"message_id":"m"}"#;
    let event = serde_json::from_str::<QueuedEvent>(old)
        .unwrap()
        .to_event("m")
        .unwrap();
    assert_eq!(event.cef_severity(), 6);
    assert_eq!(event.extensions().get("externalId"), Some("m"));
    let bad_key = r#"{"eventType":"PING_TEST","timestamp":0,"extensions":{"a b":"c"}}"#;
    assert!(matches!(
        serde_json::from_str::<QueuedEvent>(bad_key)
            .unwrap()
            .to_event("m"),
        Err(UnreadableEvent::Invalid { .. })
    ));
}

#[test]
fn a_gate_refusal_names_the_policy_and_the_target() {
    let cef = gate_refused(
        3,
        crate::gate::PolicySource::BuiltIn,
        Some("ci-bot"),
        Some("10.0.0.7"),
        crate::target::ScanTarget::Repository(vectispire_kernel::ids::RepositoryId(4)),
        ts(),
    )
    .to_cef_string(Some("1"));
    assert!(
        cef.starts_with("CEF:0|Vectispire|ASPM|1|VECTI-SEC-003|Security gate refused a build|7|")
    );
    assert!(
        cef.ends_with("suser=ci-bot src=10.0.0.7 act=GATE_EVALUATED cs1Label=Target cs1=repository 4 msg=3 violation(s) against the built_in policy"),
        "{cef}"
    );
}
