//! The SIEM export's strings against values the JVM computed — `parity/Siem.java` (JDK only), whose output is
//! pasted below as it printed it: the CEF line, the syslog message and its octet-counted frame, the queued row
//! as `t_outbox_message` holds it, the minimum-severity filter and the endpoint's reading. Regenerate with
//! `java vectispire-rust/parity/Siem.java` and paste over the `golden` module.
//!
//! The cases are built here by the same name and the same steps as in `Siem.java`'s `cases()`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::issue::Severity;
use vectispire_kernel::instant::Instant;

#[rustfmt::skip]
#[expect(clippy::all)]
mod golden {
    /// `(case, device version, hostname, CEF line, syslog message, octet-counted frame)`.
    pub(super) const RENDERED: &[(&str, Option<&str>, Option<&str>, &str, &str, &str)] = &[
        ("api_key", Some("2.3.0"), Some("vectispire-1"), "CEF:0|Vectispire|ASPM|2.3.0|VECTI-SEC-012|API key issued|5|rt=1790416800000 outcome=success suser=alice src=203.0.113.7 act=API_KEY_CREATED cs1Label=Target cs1=42 msg=API key issued: ci-pipeline", "<84>1 2026-09-26T10:00:00.000Z vectispire-1 vectispire - VECTI-SEC-012 - CEF:0|Vectispire|ASPM|2.3.0|VECTI-SEC-012|API key issued|5|rt=1790416800000 outcome=success suser=alice src=203.0.113.7 act=API_KEY_CREATED cs1Label=Target cs1=42 msg=API key issued: ci-pipeline", "267 <84>1 2026-09-26T10:00:00.000Z vectispire-1 vectispire - VECTI-SEC-012 - CEF:0|Vectispire|ASPM|2.3.0|VECTI-SEC-012|API key issued|5|rt=1790416800000 outcome=success suser=alice src=203.0.113.7 act=API_KEY_CREATED cs1Label=Target cs1=42 msg=API key issued: ci-pipeline"),
        ("injection", Some("1"), Some("my host\n"), "CEF:0|Vectispire|ASPM|1|VECTI-SEC-007|Sign-in failure ceiling reached|7|rt=1790416800000 outcome=failure suser=mallory\\nCEF:0|Vectispire|ASPM|1|VECTI-SEC-018|forged|10|suser\\=admin\\r\\nsrc\\=1.2.3.4 act\\=x", "<83>1 2026-09-26T10:00:00.000Z myhost vectispire - VECTI-SEC-007 - CEF:0|Vectispire|ASPM|1|VECTI-SEC-007|Sign-in failure ceiling reached|7|rt=1790416800000 outcome=failure suser=mallory\\nCEF:0|Vectispire|ASPM|1|VECTI-SEC-018|forged|10|suser\\=admin\\r\\nsrc\\=1.2.3.4 act\\=x", "270 <83>1 2026-09-26T10:00:00.000Z myhost vectispire - VECTI-SEC-007 - CEF:0|Vectispire|ASPM|1|VECTI-SEC-007|Sign-in failure ceiling reached|7|rt=1790416800000 outcome=failure suser=mallory\\nCEF:0|Vectispire|ASPM|1|VECTI-SEC-018|forged|10|suser\\=admin\\r\\nsrc\\=1.2.3.4 act\\=x"),
        ("controls", Some("1.0|evil\\x\ny"), None, "CEF:0|Vectispire|ASPM|1.0\\|evil\\\\x y|VECTI-SEC-007|Sign-in failure ceiling reached|7|rt=1790416800123 outcome=failure suser=a b [31mc d e  cs2Label=UserAgent cs2=curl/8  msg=line sep x|\\=\\\\  tab", "<83>1 2026-09-26T10:00:00.123Z - vectispire - VECTI-SEC-007 - CEF:0|Vectispire|ASPM|1.0\\|evil\\\\x y|VECTI-SEC-007|Sign-in failure ceiling reached|7|rt=1790416800123 outcome=failure suser=a b [31mc d e  cs2Label=UserAgent cs2=curl/8  msg=line sep x|\\=\\\\  tab", "256 <83>1 2026-09-26T10:00:00.123Z - vectispire - VECTI-SEC-007 - CEF:0|Vectispire|ASPM|1.0\\|evil\\\\x y|VECTI-SEC-007|Sign-in failure ceiling reached|7|rt=1790416800123 outcome=failure suser=a b [31mc d e  cs2Label=UserAgent cs2=curl/8  msg=line sep x|\\=\\\\  tab"),
        ("ping", None, Some(" "), "CEF:0|Vectispire|ASPM||VECTI-SEC-999|SIEM connector health check|1|rt=1790416800999 outcome=success msg=Vectispire SIEM health check", "<85>1 2026-09-26T10:00:00.999Z - vectispire - VECTI-SEC-999 - CEF:0|Vectispire|ASPM||VECTI-SEC-999|SIEM connector health check|1|rt=1790416800999 outcome=success msg=Vectispire SIEM health check", "194 <85>1 2026-09-26T10:00:00.999Z - vectispire - VECTI-SEC-999 - CEF:0|Vectispire|ASPM||VECTI-SEC-999|SIEM connector health check|1|rt=1790416800999 outcome=success msg=Vectispire SIEM health check"),
        ("sla_critical", Some("1"), Some("h"), "CEF:0|Vectispire|ASPM|1|VECTI-SEC-030|Remediation deadline passed|8|rt=1790416800000 outcome=detected cs1Label=Target cs1=repository 12 cs3Label=Identifier cs3=CVE-2026-1 cs4Label=Component cs4=openssl msg=CRITICAL issue 7 (CVE-2026-1) passed its 7-day remediation deadline, open since 2026-09-19T10:00:00Z", "<83>1 2026-09-26T10:00:00.000Z h vectispire - VECTI-SEC-030 - CEF:0|Vectispire|ASPM|1|VECTI-SEC-030|Remediation deadline passed|8|rt=1790416800000 outcome=detected cs1Label=Target cs1=repository 12 cs3Label=Identifier cs3=CVE-2026-1 cs4Label=Component cs4=openssl msg=CRITICAL issue 7 (CVE-2026-1) passed its 7-day remediation deadline, open since 2026-09-19T10:00:00Z", "368 <83>1 2026-09-26T10:00:00.000Z h vectispire - VECTI-SEC-030 - CEF:0|Vectispire|ASPM|1|VECTI-SEC-030|Remediation deadline passed|8|rt=1790416800000 outcome=detected cs1Label=Target cs1=repository 12 cs3Label=Identifier cs3=CVE-2026-1 cs4Label=Component cs4=openssl msg=CRITICAL issue 7 (CVE-2026-1) passed its 7-day remediation deadline, open since 2026-09-19T10:00:00Z"),
        ("sla_low", Some("1"), Some("h"), "CEF:0|Vectispire|ASPM|1|VECTI-SEC-030|Remediation deadline passed|3|rt=1790416800000 outcome=detected", "<85>1 2026-09-26T10:00:00.000Z h vectispire - VECTI-SEC-030 - CEF:0|Vectispire|ASPM|1|VECTI-SEC-030|Remediation deadline passed|3|rt=1790416800000 outcome=detected", "163 <85>1 2026-09-26T10:00:00.000Z h vectispire - VECTI-SEC-030 - CEF:0|Vectispire|ASPM|1|VECTI-SEC-030|Remediation deadline passed|3|rt=1790416800000 outcome=detected"),
        ("sla_default", Some("1"), Some("h"), "CEF:0|Vectispire|ASPM|1|VECTI-SEC-030|Remediation deadline passed|6|rt=1790416800000 outcome=detected", "<84>1 2026-09-26T10:00:00.000Z h vectispire - VECTI-SEC-030 - CEF:0|Vectispire|ASPM|1|VECTI-SEC-030|Remediation deadline passed|6|rt=1790416800000 outcome=detected", "163 <84>1 2026-09-26T10:00:00.000Z h vectispire - VECTI-SEC-030 - CEF:0|Vectispire|ASPM|1|VECTI-SEC-030|Remediation deadline passed|6|rt=1790416800000 outcome=detected"),
        ("unicode", Some("1.0.0"), Some("\u{e9}-host"), "CEF:0|Vectispire|ASPM|1.0.0|VECTI-SEC-029|Secret leaked in source code|8|rt=1767323045006 outcome=detected cs1Label=Target cs1=repository 3 cs3Label=Identifier cs3=aws-key msg=Secret matching rule aws-key found in src/\u{e9}/\u{6587}\u{4ef6}.py (issue 9) \u{1f600}", "<83>1 2026-01-02T03:04:05.006Z -host vectispire - VECTI-SEC-029 - CEF:0|Vectispire|ASPM|1.0.0|VECTI-SEC-029|Secret leaked in source code|8|rt=1767323045006 outcome=detected cs1Label=Target cs1=repository 3 cs3Label=Identifier cs3=aws-key msg=Secret matching rule aws-key found in src/\u{e9}/\u{6587}\u{4ef6}.py (issue 9) \u{1f600}", "311 <83>1 2026-01-02T03:04:05.006Z -host vectispire - VECTI-SEC-029 - CEF:0|Vectispire|ASPM|1.0.0|VECTI-SEC-029|Secret leaked in source code|8|rt=1767323045006 outcome=detected cs1Label=Target cs1=repository 3 cs3Label=Identifier cs3=aws-key msg=Secret matching rule aws-key found in src/\u{e9}/\u{6587}\u{4ef6}.py (issue 9) \u{1f600}"),
        ("blank_message", Some(""), Some("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"), "CEF:0|Vectispire|ASPM||VECTI-SEC-018|Audit log integrity verification failed|10|rt=0 outcome=failure act=AUDIT_VERIFIED cs1Label=Target cs1=abc", "<82>1 1970-01-01T00:00:00.000Z xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx vectispire - VECTI-SEC-018 - CEF:0|Vectispire|ASPM||VECTI-SEC-018|Audit log integrity verification failed|10|rt=0 outcome=failure act=AUDIT_VERIFIED cs1Label=Target cs1=abc", "459 <82>1 1970-01-01T00:00:00.000Z xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx vectispire - VECTI-SEC-018 - CEF:0|Vectispire|ASPM||VECTI-SEC-018|Audit log integrity verification failed|10|rt=0 outcome=failure act=AUDIT_VERIFIED cs1Label=Target cs1=abc"),
        ("gate", Some("1.0.0"), Some("vectispire"), "CEF:0|Vectispire|ASPM|1.0.0|VECTI-SEC-003|Security gate refused a build|7|rt=2147483648500 outcome=failure suser=ci-bot src=10.0.0.7 act=GATE_EVALUATED cs1Label=Target cs1=repository 4 msg=3 violation(s) against the built_in policy", "<83>1 2038-01-19T03:14:08.500Z vectispire vectispire - VECTI-SEC-003 - CEF:0|Vectispire|ASPM|1.0.0|VECTI-SEC-003|Security gate refused a build|7|rt=2147483648500 outcome=failure suser=ci-bot src=10.0.0.7 act=GATE_EVALUATED cs1Label=Target cs1=repository 4 msg=3 violation(s) against the built_in policy", "302 <83>1 2038-01-19T03:14:08.500Z vectispire vectispire - VECTI-SEC-003 - CEF:0|Vectispire|ASPM|1.0.0|VECTI-SEC-003|Security gate refused a build|7|rt=2147483648500 outcome=failure suser=ci-bot src=10.0.0.7 act=GATE_EVALUATED cs1Label=Target cs1=repository 4 msg=3 violation(s) against the built_in policy"),
        ("kev", Some("1"), Some("h"), "CEF:0|Vectispire|ASPM|1|VECTI-SEC-002|Actively exploited vulnerability (KEV) detected|10|rt=1790416800000 outcome=detected cs3Label=Identifier cs3=CVE-2026-0001", "<82>1 2026-09-26T10:00:00.000Z h vectispire - VECTI-SEC-002 - CEF:0|Vectispire|ASPM|1|VECTI-SEC-002|Actively exploited vulnerability (KEV) detected|10|rt=1790416800000 outcome=detected cs3Label=Identifier cs3=CVE-2026-0001", "222 <82>1 2026-09-26T10:00:00.000Z h vectispire - VECTI-SEC-002 - CEF:0|Vectispire|ASPM|1|VECTI-SEC-002|Actively exploited vulnerability (KEV) detected|10|rt=1790416800000 outcome=detected cs3Label=Identifier cs3=CVE-2026-0001"),
        ("stopped", Some("1"), Some("h"), "CEF:0|Vectispire|ASPM|1|VECTI-SEC-028|SIEM export switched off or redirected|7|rt=1790416800000 outcome=success suser=admin src=10.0.0.7 act=SETTING_UPDATED cs1Label=Target cs1=1 cs2Label=UserAgent cs2=Mozilla/5.0 (X11) msg=The SIEM export was switched off: no further events will be sent until it is switched back on.", "<83>1 2026-09-26T10:00:00.000Z h vectispire - VECTI-SEC-028 - CEF:0|Vectispire|ASPM|1|VECTI-SEC-028|SIEM export switched off or redirected|7|rt=1790416800000 outcome=success suser=admin src=10.0.0.7 act=SETTING_UPDATED cs1Label=Target cs1=1 cs2Label=UserAgent cs2=Mozilla/5.0 (X11) msg=The SIEM export was switched off: no further events will be sent until it is switched back on.", "380 <83>1 2026-09-26T10:00:00.000Z h vectispire - VECTI-SEC-028 - CEF:0|Vectispire|ASPM|1|VECTI-SEC-028|SIEM export switched off or redirected|7|rt=1790416800000 outcome=success suser=admin src=10.0.0.7 act=SETTING_UPDATED cs1Label=Target cs1=1 cs2Label=UserAgent cs2=Mozilla/5.0 (X11) msg=The SIEM export was switched off: no further events will be sent until it is switched back on."),
    ];
    /// `(case, the row t_outbox_message holds for message id m-1, the CEF line once read back)`.
    pub(super) const QUEUED: &[(&str, &str, &str)] = &[
        ("api_key", "{\"eventType\":\"API_KEY_ISSUED\",\"timestamp\":1790416800000,\"message\":\"API key issued: ci-pipeline\",\"extensions\":{\"suser\":\"alice\",\"src\":\"203.0.113.7\",\"act\":\"API_KEY_CREATED\",\"cs1Label\":\"Target\",\"cs1\":\"42\"},\"cefSeverity\":5,\"message_id\":\"m-1\"}", "CEF:0|Vectispire|ASPM|1.0.0|VECTI-SEC-012|API key issued|5|rt=1790416800000 outcome=success suser=alice src=203.0.113.7 act=API_KEY_CREATED cs1Label=Target cs1=42 externalId=m-1 msg=API key issued: ci-pipeline"),
        ("injection", "{\"eventType\":\"SIGN_IN_THROTTLED\",\"timestamp\":1790416800000,\"message\":null,\"extensions\":{\"suser\":\"mallory\\nCEF:0|Vectispire|ASPM|1|VECTI-SEC-018|forged|10|suser=admin\\r\\nsrc=1.2.3.4 act=x\"},\"cefSeverity\":7,\"message_id\":\"m-1\"}", "CEF:0|Vectispire|ASPM|1.0.0|VECTI-SEC-007|Sign-in failure ceiling reached|7|rt=1790416800000 outcome=failure suser=mallory\\nCEF:0|Vectispire|ASPM|1|VECTI-SEC-018|forged|10|suser\\=admin\\r\\nsrc\\=1.2.3.4 act\\=x externalId=m-1"),
        ("controls", "{\"eventType\":\"SIGN_IN_THROTTLED\",\"timestamp\":1790416800123,\"message\":\"line\u{2028}sep\u{2029}x|=\\\\ \\ttab\",\"extensions\":{\"suser\":\"a\\u0000b\\u001B[31mc d\u{85}e\u{7f}\",\"cs2Label\":\"UserAgent\",\"cs2\":\"curl/8\\u0001\"},\"cefSeverity\":7,\"message_id\":\"m-1\"}", "CEF:0|Vectispire|ASPM|1.0.0|VECTI-SEC-007|Sign-in failure ceiling reached|7|rt=1790416800123 outcome=failure suser=a b [31mc d e  cs2Label=UserAgent cs2=curl/8  externalId=m-1 msg=line sep x|\\=\\\\  tab"),
        ("ping", "{\"eventType\":\"PING_TEST\",\"timestamp\":1790416800999,\"message\":\"Vectispire SIEM health check\",\"extensions\":{},\"cefSeverity\":1,\"message_id\":\"m-1\"}", "CEF:0|Vectispire|ASPM|1.0.0|VECTI-SEC-999|SIEM connector health check|1|rt=1790416800999 outcome=success externalId=m-1 msg=Vectispire SIEM health check"),
        ("sla_critical", "{\"eventType\":\"SLA_BREACHED\",\"timestamp\":1790416800000,\"message\":\"CRITICAL issue 7 (CVE-2026-1) passed its 7-day remediation deadline, open since 2026-09-19T10:00:00Z\",\"extensions\":{\"cs1Label\":\"Target\",\"cs1\":\"repository 12\",\"cs3Label\":\"Identifier\",\"cs3\":\"CVE-2026-1\",\"cs4Label\":\"Component\",\"cs4\":\"openssl\"},\"cefSeverity\":8,\"message_id\":\"m-1\"}", "CEF:0|Vectispire|ASPM|1.0.0|VECTI-SEC-030|Remediation deadline passed|8|rt=1790416800000 outcome=detected cs1Label=Target cs1=repository 12 cs3Label=Identifier cs3=CVE-2026-1 cs4Label=Component cs4=openssl externalId=m-1 msg=CRITICAL issue 7 (CVE-2026-1) passed its 7-day remediation deadline, open since 2026-09-19T10:00:00Z"),
        ("sla_low", "{\"eventType\":\"SLA_BREACHED\",\"timestamp\":1790416800000,\"message\":null,\"extensions\":{},\"cefSeverity\":3,\"message_id\":\"m-1\"}", "CEF:0|Vectispire|ASPM|1.0.0|VECTI-SEC-030|Remediation deadline passed|3|rt=1790416800000 outcome=detected externalId=m-1"),
        ("sla_default", "{\"eventType\":\"SLA_BREACHED\",\"timestamp\":1790416800000,\"message\":null,\"extensions\":{},\"cefSeverity\":6,\"message_id\":\"m-1\"}", "CEF:0|Vectispire|ASPM|1.0.0|VECTI-SEC-030|Remediation deadline passed|6|rt=1790416800000 outcome=detected externalId=m-1"),
        ("unicode", "{\"eventType\":\"SECRET_LEAK_DETECTED\",\"timestamp\":1767323045006,\"message\":\"Secret matching rule aws-key found in src/\u{e9}/\u{6587}\u{4ef6}.py (issue 9) \u{1f600}\",\"extensions\":{\"cs1Label\":\"Target\",\"cs1\":\"repository 3\",\"cs3Label\":\"Identifier\",\"cs3\":\"aws-key\"},\"cefSeverity\":8,\"message_id\":\"m-1\"}", "CEF:0|Vectispire|ASPM|1.0.0|VECTI-SEC-029|Secret leaked in source code|8|rt=1767323045006 outcome=detected cs1Label=Target cs1=repository 3 cs3Label=Identifier cs3=aws-key externalId=m-1 msg=Secret matching rule aws-key found in src/\u{e9}/\u{6587}\u{4ef6}.py (issue 9) \u{1f600}"),
        ("blank_message", "{\"eventType\":\"AUDIT_CHAIN_BROKEN\",\"timestamp\":0,\"message\":\" \\t \",\"extensions\":{\"act\":\"AUDIT_VERIFIED\",\"cs1Label\":\"Target\",\"cs1\":\"abc\"},\"cefSeverity\":10,\"message_id\":\"m-1\"}", "CEF:0|Vectispire|ASPM|1.0.0|VECTI-SEC-018|Audit log integrity verification failed|10|rt=0 outcome=failure act=AUDIT_VERIFIED cs1Label=Target cs1=abc externalId=m-1"),
        ("gate", "{\"eventType\":\"SECURITY_GATE_FAILED\",\"timestamp\":2147483648500,\"message\":\"3 violation(s) against the built_in policy\",\"extensions\":{\"suser\":\"ci-bot\",\"src\":\"10.0.0.7\",\"act\":\"GATE_EVALUATED\",\"cs1Label\":\"Target\",\"cs1\":\"repository 4\"},\"cefSeverity\":7,\"message_id\":\"m-1\"}", "CEF:0|Vectispire|ASPM|1.0.0|VECTI-SEC-003|Security gate refused a build|7|rt=2147483648500 outcome=failure suser=ci-bot src=10.0.0.7 act=GATE_EVALUATED cs1Label=Target cs1=repository 4 externalId=m-1 msg=3 violation(s) against the built_in policy"),
        ("kev", "{\"eventType\":\"CRITICAL_KEV_DETECTED\",\"timestamp\":1790416800000,\"message\":null,\"extensions\":{\"cs3Label\":\"Identifier\",\"cs3\":\"CVE-2026-0001\"},\"cefSeverity\":10,\"message_id\":\"m-1\"}", "CEF:0|Vectispire|ASPM|1.0.0|VECTI-SEC-002|Actively exploited vulnerability (KEV) detected|10|rt=1790416800000 outcome=detected cs3Label=Identifier cs3=CVE-2026-0001 externalId=m-1"),
        ("stopped", "{\"eventType\":\"SIEM_EXPORT_STOPPED\",\"timestamp\":1790416800000,\"message\":\"The SIEM export was switched off: no further events will be sent until it is switched back on.\",\"extensions\":{\"suser\":\"admin\",\"src\":\"10.0.0.7\",\"act\":\"SETTING_UPDATED\",\"cs1Label\":\"Target\",\"cs1\":\"1\",\"cs2Label\":\"UserAgent\",\"cs2\":\"Mozilla/5.0 (X11)\"},\"cefSeverity\":7,\"message_id\":\"m-1\"}", "CEF:0|Vectispire|ASPM|1.0.0|VECTI-SEC-028|SIEM export switched off or redirected|7|rt=1790416800000 outcome=success suser=admin src=10.0.0.7 act=SETTING_UPDATED cs1Label=Target cs1=1 cs2Label=UserAgent cs2=Mozilla/5.0 (X11) externalId=m-1 msg=The SIEM export was switched off: no further events will be sent until it is switched back on."),
    ];
    /// `(case, minimum, admitted)`, every case under every stored minimum.
    pub(super) const ADMITTED: &[(&str, Option<&str>, bool)] = &[
        ("api_key", None, true),
        ("api_key", Some(""), true),
        ("api_key", Some("   "), true),
        ("api_key", Some("CRITICAL"), false),
        ("api_key", Some("high"), false),
        ("api_key", Some(" Medium "), true),
        ("api_key", Some("LOW"), true),
        ("api_key", Some("SEVERE"), true),
        ("api_key", Some("UNKNOWN"), true),
        ("api_key", Some("NEGLIGIBLE"), true),
        ("api_key", Some("cr\u{131}tical"), false),
        ("injection", None, true),
        ("injection", Some(""), true),
        ("injection", Some("   "), true),
        ("injection", Some("CRITICAL"), false),
        ("injection", Some("high"), true),
        ("injection", Some(" Medium "), true),
        ("injection", Some("LOW"), true),
        ("injection", Some("SEVERE"), true),
        ("injection", Some("UNKNOWN"), true),
        ("injection", Some("NEGLIGIBLE"), true),
        ("injection", Some("cr\u{131}tical"), false),
        ("controls", None, true),
        ("controls", Some(""), true),
        ("controls", Some("   "), true),
        ("controls", Some("CRITICAL"), false),
        ("controls", Some("high"), true),
        ("controls", Some(" Medium "), true),
        ("controls", Some("LOW"), true),
        ("controls", Some("SEVERE"), true),
        ("controls", Some("UNKNOWN"), true),
        ("controls", Some("NEGLIGIBLE"), true),
        ("controls", Some("cr\u{131}tical"), false),
        ("ping", None, true),
        ("ping", Some(""), true),
        ("ping", Some("   "), true),
        ("ping", Some("CRITICAL"), true),
        ("ping", Some("high"), true),
        ("ping", Some(" Medium "), true),
        ("ping", Some("LOW"), true),
        ("ping", Some("SEVERE"), true),
        ("ping", Some("UNKNOWN"), true),
        ("ping", Some("NEGLIGIBLE"), true),
        ("ping", Some("cr\u{131}tical"), true),
        ("sla_critical", None, true),
        ("sla_critical", Some(""), true),
        ("sla_critical", Some("   "), true),
        ("sla_critical", Some("CRITICAL"), false),
        ("sla_critical", Some("high"), true),
        ("sla_critical", Some(" Medium "), true),
        ("sla_critical", Some("LOW"), true),
        ("sla_critical", Some("SEVERE"), true),
        ("sla_critical", Some("UNKNOWN"), true),
        ("sla_critical", Some("NEGLIGIBLE"), true),
        ("sla_critical", Some("cr\u{131}tical"), false),
        ("sla_low", None, true),
        ("sla_low", Some(""), true),
        ("sla_low", Some("   "), true),
        ("sla_low", Some("CRITICAL"), false),
        ("sla_low", Some("high"), false),
        ("sla_low", Some(" Medium "), false),
        ("sla_low", Some("LOW"), true),
        ("sla_low", Some("SEVERE"), true),
        ("sla_low", Some("UNKNOWN"), true),
        ("sla_low", Some("NEGLIGIBLE"), true),
        ("sla_low", Some("cr\u{131}tical"), false),
        ("sla_default", None, true),
        ("sla_default", Some(""), true),
        ("sla_default", Some("   "), true),
        ("sla_default", Some("CRITICAL"), false),
        ("sla_default", Some("high"), false),
        ("sla_default", Some(" Medium "), true),
        ("sla_default", Some("LOW"), true),
        ("sla_default", Some("SEVERE"), true),
        ("sla_default", Some("UNKNOWN"), true),
        ("sla_default", Some("NEGLIGIBLE"), true),
        ("sla_default", Some("cr\u{131}tical"), false),
        ("unicode", None, true),
        ("unicode", Some(""), true),
        ("unicode", Some("   "), true),
        ("unicode", Some("CRITICAL"), false),
        ("unicode", Some("high"), true),
        ("unicode", Some(" Medium "), true),
        ("unicode", Some("LOW"), true),
        ("unicode", Some("SEVERE"), true),
        ("unicode", Some("UNKNOWN"), true),
        ("unicode", Some("NEGLIGIBLE"), true),
        ("unicode", Some("cr\u{131}tical"), false),
        ("blank_message", None, true),
        ("blank_message", Some(""), true),
        ("blank_message", Some("   "), true),
        ("blank_message", Some("CRITICAL"), true),
        ("blank_message", Some("high"), true),
        ("blank_message", Some(" Medium "), true),
        ("blank_message", Some("LOW"), true),
        ("blank_message", Some("SEVERE"), true),
        ("blank_message", Some("UNKNOWN"), true),
        ("blank_message", Some("NEGLIGIBLE"), true),
        ("blank_message", Some("cr\u{131}tical"), true),
        ("gate", None, true),
        ("gate", Some(""), true),
        ("gate", Some("   "), true),
        ("gate", Some("CRITICAL"), false),
        ("gate", Some("high"), true),
        ("gate", Some(" Medium "), true),
        ("gate", Some("LOW"), true),
        ("gate", Some("SEVERE"), true),
        ("gate", Some("UNKNOWN"), true),
        ("gate", Some("NEGLIGIBLE"), true),
        ("gate", Some("cr\u{131}tical"), false),
        ("kev", None, true),
        ("kev", Some(""), true),
        ("kev", Some("   "), true),
        ("kev", Some("CRITICAL"), true),
        ("kev", Some("high"), true),
        ("kev", Some(" Medium "), true),
        ("kev", Some("LOW"), true),
        ("kev", Some("SEVERE"), true),
        ("kev", Some("UNKNOWN"), true),
        ("kev", Some("NEGLIGIBLE"), true),
        ("kev", Some("cr\u{131}tical"), true),
        ("stopped", None, true),
        ("stopped", Some(""), true),
        ("stopped", Some("   "), true),
        ("stopped", Some("CRITICAL"), false),
        ("stopped", Some("high"), true),
        ("stopped", Some(" Medium "), true),
        ("stopped", Some("LOW"), true),
        ("stopped", Some("SEVERE"), true),
        ("stopped", Some("UNKNOWN"), true),
        ("stopped", Some("NEGLIGIBLE"), true),
        ("stopped", Some("cr\u{131}tical"), false),
    ];
    /// `(type, minimum, admitted)`: every type at its own severity.
    pub(super) const ADMITTED_BY_TYPE: &[(&str, &str, bool)] = &[
        ("CRITICAL_KEV_DETECTED", "CRITICAL", true),
        ("CRITICAL_KEV_DETECTED", "HIGH", true),
        ("CRITICAL_KEV_DETECTED", "MEDIUM", true),
        ("CRITICAL_KEV_DETECTED", "LOW", true),
        ("SECURITY_GATE_FAILED", "CRITICAL", false),
        ("SECURITY_GATE_FAILED", "HIGH", true),
        ("SECURITY_GATE_FAILED", "MEDIUM", true),
        ("SECURITY_GATE_FAILED", "LOW", true),
        ("TRIAGE_SETTLED", "CRITICAL", false),
        ("TRIAGE_SETTLED", "HIGH", false),
        ("TRIAGE_SETTLED", "MEDIUM", true),
        ("TRIAGE_SETTLED", "LOW", true),
        ("MFA_BACKUP_CODE_USED", "CRITICAL", false),
        ("MFA_BACKUP_CODE_USED", "HIGH", false),
        ("MFA_BACKUP_CODE_USED", "MEDIUM", true),
        ("MFA_BACKUP_CODE_USED", "LOW", true),
        ("SIGN_IN_THROTTLED", "CRITICAL", false),
        ("SIGN_IN_THROTTLED", "HIGH", true),
        ("SIGN_IN_THROTTLED", "MEDIUM", true),
        ("SIGN_IN_THROTTLED", "LOW", true),
        ("MFA_FAILURE_CEILING", "CRITICAL", false),
        ("MFA_FAILURE_CEILING", "HIGH", true),
        ("MFA_FAILURE_CEILING", "MEDIUM", true),
        ("MFA_FAILURE_CEILING", "LOW", true),
        ("BEARER_TOKEN_THROTTLED", "CRITICAL", false),
        ("BEARER_TOKEN_THROTTLED", "HIGH", true),
        ("BEARER_TOKEN_THROTTLED", "MEDIUM", true),
        ("BEARER_TOKEN_THROTTLED", "LOW", true),
        ("ACCOUNT_CHANGED", "CRITICAL", false),
        ("ACCOUNT_CHANGED", "HIGH", false),
        ("ACCOUNT_CHANGED", "MEDIUM", true),
        ("ACCOUNT_CHANGED", "LOW", true),
        ("ACCESS_GRANT_CHANGED", "CRITICAL", false),
        ("ACCESS_GRANT_CHANGED", "HIGH", false),
        ("ACCESS_GRANT_CHANGED", "MEDIUM", true),
        ("ACCESS_GRANT_CHANGED", "LOW", true),
        ("API_KEY_ISSUED", "CRITICAL", false),
        ("API_KEY_ISSUED", "HIGH", false),
        ("API_KEY_ISSUED", "MEDIUM", true),
        ("API_KEY_ISSUED", "LOW", true),
        ("API_KEY_REVOKED", "CRITICAL", false),
        ("API_KEY_REVOKED", "HIGH", false),
        ("API_KEY_REVOKED", "MEDIUM", true),
        ("API_KEY_REVOKED", "LOW", true),
        ("AGENT_CHANGED", "CRITICAL", false),
        ("AGENT_CHANGED", "HIGH", false),
        ("AGENT_CHANGED", "MEDIUM", true),
        ("AGENT_CHANGED", "LOW", true),
        ("AGENT_RESULT_REFUSED", "CRITICAL", false),
        ("AGENT_RESULT_REFUSED", "HIGH", true),
        ("AGENT_RESULT_REFUSED", "MEDIUM", true),
        ("AGENT_RESULT_REFUSED", "LOW", true),
        ("TRIAGE_APPROVED", "CRITICAL", false),
        ("TRIAGE_APPROVED", "HIGH", false),
        ("TRIAGE_APPROVED", "MEDIUM", true),
        ("TRIAGE_APPROVED", "LOW", true),
        ("TRIAGE_REFUSED", "CRITICAL", false),
        ("TRIAGE_REFUSED", "HIGH", false),
        ("TRIAGE_REFUSED", "MEDIUM", true),
        ("TRIAGE_REFUSED", "LOW", true),
        ("AUDIT_CHAIN_BROKEN", "CRITICAL", true),
        ("AUDIT_CHAIN_BROKEN", "HIGH", true),
        ("AUDIT_CHAIN_BROKEN", "MEDIUM", true),
        ("AUDIT_CHAIN_BROKEN", "LOW", true),
        ("SECURITY_SETTING_CHANGED", "CRITICAL", false),
        ("SECURITY_SETTING_CHANGED", "HIGH", false),
        ("SECURITY_SETTING_CHANGED", "MEDIUM", true),
        ("SECURITY_SETTING_CHANGED", "LOW", true),
        ("AGENT_SEALING_KEY_REFUSED", "CRITICAL", false),
        ("AGENT_SEALING_KEY_REFUSED", "HIGH", true),
        ("AGENT_SEALING_KEY_REFUSED", "MEDIUM", true),
        ("AGENT_SEALING_KEY_REFUSED", "LOW", true),
        ("PLUGIN_CHANGED", "CRITICAL", false),
        ("PLUGIN_CHANGED", "HIGH", false),
        ("PLUGIN_CHANGED", "MEDIUM", true),
        ("PLUGIN_CHANGED", "LOW", true),
        ("SARIF_SOURCE_CHANGED", "CRITICAL", false),
        ("SARIF_SOURCE_CHANGED", "HIGH", false),
        ("SARIF_SOURCE_CHANGED", "MEDIUM", true),
        ("SARIF_SOURCE_CHANGED", "LOW", true),
        ("SARIF_IMPORT_REFUSED", "CRITICAL", false),
        ("SARIF_IMPORT_REFUSED", "HIGH", false),
        ("SARIF_IMPORT_REFUSED", "MEDIUM", true),
        ("SARIF_IMPORT_REFUSED", "LOW", true),
        ("CHECKLIST_TEMPLATE_CHANGED", "CRITICAL", false),
        ("CHECKLIST_TEMPLATE_CHANGED", "HIGH", false),
        ("CHECKLIST_TEMPLATE_CHANGED", "MEDIUM", true),
        ("CHECKLIST_TEMPLATE_CHANGED", "LOW", true),
        ("CHECKLIST_SIGNED_OFF", "CRITICAL", false),
        ("CHECKLIST_SIGNED_OFF", "HIGH", false),
        ("CHECKLIST_SIGNED_OFF", "MEDIUM", true),
        ("CHECKLIST_SIGNED_OFF", "LOW", true),
        ("CHECKLIST_SIGN_OFF_REFUSED", "CRITICAL", false),
        ("CHECKLIST_SIGN_OFF_REFUSED", "HIGH", false),
        ("CHECKLIST_SIGN_OFF_REFUSED", "MEDIUM", true),
        ("CHECKLIST_SIGN_OFF_REFUSED", "LOW", true),
        ("REPORT_IMPORT_REFUSED", "CRITICAL", false),
        ("REPORT_IMPORT_REFUSED", "HIGH", false),
        ("REPORT_IMPORT_REFUSED", "MEDIUM", true),
        ("REPORT_IMPORT_REFUSED", "LOW", true),
        ("SIEM_EXPORT_STOPPED", "CRITICAL", false),
        ("SIEM_EXPORT_STOPPED", "HIGH", true),
        ("SIEM_EXPORT_STOPPED", "MEDIUM", true),
        ("SIEM_EXPORT_STOPPED", "LOW", true),
        ("SECRET_LEAK_DETECTED", "CRITICAL", false),
        ("SECRET_LEAK_DETECTED", "HIGH", true),
        ("SECRET_LEAK_DETECTED", "MEDIUM", true),
        ("SECRET_LEAK_DETECTED", "LOW", true),
        ("SLA_BREACHED", "CRITICAL", false),
        ("SLA_BREACHED", "HIGH", false),
        ("SLA_BREACHED", "MEDIUM", true),
        ("SLA_BREACHED", "LOW", true),
        ("REPORT_PLUGIN_CHANGED", "CRITICAL", false),
        ("REPORT_PLUGIN_CHANGED", "HIGH", false),
        ("REPORT_PLUGIN_CHANGED", "MEDIUM", true),
        ("REPORT_PLUGIN_CHANGED", "LOW", true),
        ("PROJECT_EXPORTED", "CRITICAL", false),
        ("PROJECT_EXPORTED", "HIGH", false),
        ("PROJECT_EXPORTED", "MEDIUM", true),
        ("PROJECT_EXPORTED", "LOW", true),
        ("REPORT_PLUGIN_REFUSED", "CRITICAL", false),
        ("REPORT_PLUGIN_REFUSED", "HIGH", false),
        ("REPORT_PLUGIN_REFUSED", "MEDIUM", true),
        ("REPORT_PLUGIN_REFUSED", "LOW", true),
        ("FORGE_CONNECTION_CHANGED", "CRITICAL", false),
        ("FORGE_CONNECTION_CHANGED", "HIGH", false),
        ("FORGE_CONNECTION_CHANGED", "MEDIUM", true),
        ("FORGE_CONNECTION_CHANGED", "LOW", true),
        ("FORGE_IMPORT_APPLIED", "CRITICAL", false),
        ("FORGE_IMPORT_APPLIED", "HIGH", false),
        ("FORGE_IMPORT_APPLIED", "MEDIUM", true),
        ("FORGE_IMPORT_APPLIED", "LOW", true),
        ("FORGE_CONNECTION_REFUSED", "CRITICAL", false),
        ("FORGE_CONNECTION_REFUSED", "HIGH", false),
        ("FORGE_CONNECTION_REFUSED", "MEDIUM", true),
        ("FORGE_CONNECTION_REFUSED", "LOW", true),
        ("TRACKER_CONTRADICTS_TRIAGE", "CRITICAL", false),
        ("TRACKER_CONTRADICTS_TRIAGE", "HIGH", false),
        ("TRACKER_CONTRADICTS_TRIAGE", "MEDIUM", true),
        ("TRACKER_CONTRADICTS_TRIAGE", "LOW", true),
        ("INTEGRATION_TOKEN_EXPIRING", "CRITICAL", false),
        ("INTEGRATION_TOKEN_EXPIRING", "HIGH", false),
        ("INTEGRATION_TOKEN_EXPIRING", "MEDIUM", true),
        ("INTEGRATION_TOKEN_EXPIRING", "LOW", true),
        ("INTEGRATION_TOKEN_STOPPED", "CRITICAL", false),
        ("INTEGRATION_TOKEN_STOPPED", "HIGH", true),
        ("INTEGRATION_TOKEN_STOPPED", "MEDIUM", true),
        ("INTEGRATION_TOKEN_STOPPED", "LOW", true),
        ("INTEGRATION_TOKEN_RESTORED", "CRITICAL", false),
        ("INTEGRATION_TOKEN_RESTORED", "HIGH", false),
        ("INTEGRATION_TOKEN_RESTORED", "MEDIUM", false),
        ("INTEGRATION_TOKEN_RESTORED", "LOW", true),
        ("SCAN_EVIDENCE_EXPORTED", "CRITICAL", false),
        ("SCAN_EVIDENCE_EXPORTED", "HIGH", false),
        ("SCAN_EVIDENCE_EXPORTED", "MEDIUM", true),
        ("SCAN_EVIDENCE_EXPORTED", "LOW", true),
        ("PING_TEST", "CRITICAL", true),
        ("PING_TEST", "HIGH", true),
        ("PING_TEST", "MEDIUM", true),
        ("PING_TEST", "LOW", true),
    ];
    /// `(protocol, endpoint, reading)`: `webhook <url>`, `syslog <protocol> <host> <port>`, or the refusal.
    pub(super) const ENDPOINTS: &[(&str, &str, &str)] = &[
        ("WEBHOOK", " https://siem.example.com/cef ", "webhook https://siem.example.com/cef"),
        ("WEBHOOK", "collector.example.com:514", "refused: A webhook endpoint is an http(s) URL, for example https://collector.example.com/cef."),
        ("WEBHOOK", "ftp://x/", "refused: A webhook endpoint is an http(s) URL, for example https://collector.example.com/cef."),
        ("WEBHOOK", "https://siem.example.com:65535/cef", "webhook https://siem.example.com:65535/cef"),
        ("WEBHOOK", "https://siem.example.com:99999/cef", "refused: The webhook endpoint's port must be a number between 1 and 65535."),
        ("WEBHOOK", "https://siem.example.com:0/cef", "refused: The webhook endpoint's port must be a number between 1 and 65535."),
        ("WEBHOOK", "https://siem.example.com:/cef", "webhook https://siem.example.com:/cef"),
        ("WEBHOOK", "https://[::1]:8443/x", "webhook https://[::1]:8443/x"),
        ("WEBHOOK", "HTTPS://user@Host.Example/", "webhook HTTPS://user@Host.Example/"),
        ("WEBHOOK", "https://git_lab.example/x", "refused: The webhook endpoint names no host."),
        ("WEBHOOK", "https:///path", "refused: The webhook endpoint names no host."),
        ("WEBHOOK", "https://exa mple.com/", "refused: The webhook endpoint is not a readable URL."),
        ("WEBHOOK", "https://h:99999999999/", "refused: The webhook endpoint names no host."),
        ("WEBHOOK", "http://127.0.0.1:59999/events", "webhook http://127.0.0.1:59999/events"),
        ("WEBHOOK", "  ", "refused: The endpoint is required."),
        ("WEBHOOK", "https:x", "refused: The webhook endpoint names no host."),
        ("SYSLOG_TLS", "collector.example.com:6514", "syslog SYSLOG_TLS collector.example.com 6514"),
        ("SYSLOG_UDP", "10.0.0.5:514", "syslog SYSLOG_UDP 10.0.0.5 514"),
        ("SYSLOG_TCP", "[2001:db8::1]:514", "syslog SYSLOG_TCP 2001:db8::1 514"),
        ("SYSLOG_TCP", "2001:db8::1:514", "refused: An IPv6 syslog endpoint is written [address]:port."),
        ("SYSLOG_TCP", "[not-v6]:514", "refused: \"not-v6\" is not an IPv6 address."),
        ("SYSLOG_TLS", "syslog+tls://collector.example.com:6514", "refused: A syslog endpoint is host:port, for example collector.example.com:6514 \u{2014} no scheme and no path: the protocol field already says how events travel."),
        ("SYSLOG_TLS", "tcp://collector:514", "refused: A syslog endpoint is host:port, for example collector.example.com:6514 \u{2014} no scheme and no path: the protocol field already says how events travel."),
        ("SYSLOG_TLS", "collector.example.com", "refused: A syslog endpoint needs its port, for example collector.example.com:6514."),
        ("SYSLOG_UDP", "collector.example.com", "refused: A syslog endpoint needs its port, for example collector.example.com:514."),
        ("SYSLOG_TLS", "collector.example.com:", "refused: The port must be a number between 1 and 65535."),
        ("SYSLOG_TLS", "collector.example.com:0", "refused: The port must be a number between 1 and 65535."),
        ("SYSLOG_TLS", "collector.example.com:65536", "refused: The port must be a number between 1 and 65535."),
        ("SYSLOG_TLS", "collector.example.com:\u{ff15}\u{ff11}\u{ff14}", "refused: The port must be a number between 1 and 65535."),
        ("SYSLOG_TLS", "collector.example.com:514/path", "refused: A syslog endpoint is host:port, for example collector.example.com:6514 \u{2014} no scheme and no path: the protocol field already says how events travel."),
        ("SYSLOG_TLS", ":514", "refused: \"\" is not a host name or an IPv4 address."),
        ("SYSLOG_TLS", "bad_host!:514", "refused: \"bad_host!\" is not a host name or an IPv4 address."),
        ("SYSLOG_TLS", "host name:514", "refused: \"host name\" is not a host name or an IPv4 address."),
        ("SYSLOG_UDP", "10.1:514", "syslog SYSLOG_UDP 10.1 514"),
        ("SYSLOG_UDP", "010.0.0.1:514", "syslog SYSLOG_UDP 010.0.0.1 514"),
        ("SYSLOG_UDP", "16909060:514", "syslog SYSLOG_UDP 16909060 514"),
        ("SYSLOG_UDP", "1.2.3.4.:514", "syslog SYSLOG_UDP 1.2.3.4. 514"),
        ("SYSLOG_UDP", "255.255.255.255:514", "syslog SYSLOG_UDP 255.255.255.255 514"),
        ("SYSLOG_UDP", "999.999.999.999:514", "refused: \"999.999.999.999\" is not a host name or an IPv4 address."),
        ("SYSLOG_UDP", "256.0.0.1:514", "refused: \"256.0.0.1\" is not a host name or an IPv4 address."),
        ("SYSLOG_UDP", "1.2.3.4.5:514", "refused: \"1.2.3.4.5\" is not a host name or an IPv4 address."),
        ("SYSLOG_UDP", "1.2.3.4..:514", "refused: \"1.2.3.4..\" is not a host name or an IPv4 address."),
        ("SYSLOG_UDP", "4294967296:514", "refused: \"4294967296\" is not a host name or an IPv4 address."),
        ("SYSLOG_TCP", "collector.example.com:00514", "syslog SYSLOG_TCP collector.example.com 514"),
        ("SYSLOG_TCP", "[::1]", "refused: An IPv6 syslog endpoint is written [address]:port."),
        ("SYSLOG_TCP", "[::1]:", "refused: The port must be a number between 1 and 65535."),
        ("SYSLOG_TCP", "[::1", "refused: An IPv6 syslog endpoint is written [address]:port."),
        ("SYSLOG_TCP", "[::ffff:1.2.3.4]:514", "refused: \"::ffff:1.2.3.4\" is not an IPv6 address."),
        ("SYSLOG_TCP", "[1.2.3.4]:514", "refused: \"1.2.3.4\" is not an IPv6 address."),
        ("SYSLOG_TCP", "a..b:514", "refused: \"a..b\" is not a host name or an IPv4 address."),
        ("SYSLOG_TCP", "-a:514", "refused: \"-a\" is not a host name or an IPv4 address."),
        ("SYSLOG_TCP", "a-:514", "refused: \"a-\" is not a host name or an IPv4 address."),
        ("SYSLOG_TCP", "x.:514", "syslog SYSLOG_TCP x. 514"),
        ("SYSLOG_TCP", ".:514", "refused: \".\" is not a host name or an IPv4 address."),
        ("SYSLOG_TCP", "\u{212a}elvin.example:514", "refused: \"\u{212a}elvin.example\" is not a host name or an IPv4 address."),
        ("SYSLOG_TCP", "\u{ff}.example:514", "refused: \"\u{ff}.example\" is not a host name or an IPv4 address."),
        ("SYSLOG_TCP", "0x7f.0.0.1:514", "syslog SYSLOG_TCP 0x7f.0.0.1 514"),
        ("SYSLOG_TCP", "host:+514", "refused: The port must be a number between 1 and 65535."),
        ("SYSLOG_TCP", "host: 514", "refused: The port must be a number between 1 and 65535."),
        ("SYSLOG_TCP", "host:065535", "refused: The port must be a number between 1 and 65535."),
        ("SYSLOG_TCP", "LOCALHOST:65535", "syslog SYSLOG_TCP LOCALHOST 65535"),
        ("SYSLOG_TCP", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example:514", "syslog SYSLOG_TCP aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example 514"),
        ("SYSLOG_TCP", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example:514", "refused: \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example\" is not a host name or an IPv4 address."),
        ("SYSLOG_UDP", "  collector.example.com:514\u{9}", "syslog SYSLOG_UDP collector.example.com 514"),
    ];
}

const INJECTED: &str =
    "mallory\nCEF:0|Vectispire|ASPM|1|VECTI-SEC-018|forged|10|suser=admin\r\nsrc=1.2.3.4 act=x";

fn at(text: &str) -> Instant {
    Instant::parse(text).unwrap()
}

/// `Siem.java`'s `cases()`, step for step.
fn case(name: &str) -> CefEvent {
    use SecurityEventType as T;
    let ts = at("2026-09-26T10:00:00Z");
    match name {
        "api_key" => CefEvent::builder(T::ApiKeyIssued, ts)
            .message(Some("API key issued: ci-pipeline"))
            .user(Some("alice"))
            .source_ip(Some("203.0.113.7"))
            .action(Some("API_KEY_CREATED"))
            .target(Some("42"))
            .build(),
        "injection" => CefEvent::builder(T::SignInThrottled, ts)
            .user(Some(INJECTED))
            .build(),
        "controls" => CefEvent::builder(T::SignInThrottled, at("2026-09-26T10:00:00.123Z"))
            .user(Some("a\u{0}b\u{1b}[31mc d\u{85}e\u{7f}"))
            .message(Some("line\u{2028}sep\u{2029}x|=\\ \ttab"))
            .user_agent(Some("curl/8\u{1}"))
            .build(),
        "ping" => CefEvent::builder(T::PingTest, at("2026-09-26T10:00:00.999Z"))
            .message(Some("Vectispire SIEM health check"))
            .build(),
        "sla_critical" => CefEvent::builder(T::SlaBreached, ts)
            .issue_severity(Severity::Critical)
            .unwrap()
            .message(Some(
                "CRITICAL issue 7 (CVE-2026-1) passed its 7-day remediation deadline, open since 2026-09-19T10:00:00Z",
            ))
            .target(Some("repository 12"))
            .identifier(Some("CVE-2026-1"))
            .component(Some("openssl"))
            .build(),
        "sla_low" => CefEvent::builder(T::SlaBreached, ts)
            .issue_severity(Severity::Low)
            .unwrap()
            .build(),
        "sla_default" => CefEvent::builder(T::SlaBreached, ts).build(),
        "unicode" => CefEvent::builder(T::SecretLeakDetected, at("2026-01-02T03:04:05.006Z"))
            .message(Some(
                "Secret matching rule aws-key found in src/é/文件.py (issue 9) 😀",
            ))
            .target(Some("repository 3"))
            .identifier(Some("aws-key"))
            .build(),
        "blank_message" => CefEvent::builder(T::AuditChainBroken, Instant::EPOCH)
            .message(Some(" \t "))
            .action(Some("AUDIT_VERIFIED"))
            .target(Some("abc"))
            .user(Some("   "))
            .build(),
        "gate" => CefEvent::builder(T::SecurityGateFailed, at("2038-01-19T03:14:08.5Z"))
            .message(Some("3 violation(s) against the built_in policy"))
            .user(Some("ci-bot"))
            .source_ip(Some("10.0.0.7"))
            .action(Some("GATE_EVALUATED"))
            .target(Some("repository 4"))
            .build(),
        "kev" => CefEvent::builder(T::CriticalKevDetected, ts)
            .identifier(Some("CVE-2026-0001"))
            .build(),
        "stopped" => CefEvent::builder(T::SiemExportStopped, ts)
            .message(Some(
                "The SIEM export was switched off: no further events will be sent until it is switched back on.",
            ))
            .user(Some("admin"))
            .source_ip(Some("10.0.0.7"))
            .action(Some("SETTING_UPDATED"))
            .target(Some("1"))
            .user_agent(Some("Mozilla/5.0 (X11)"))
            .build(),
        other => panic!("no case {other}"),
    }
}

#[test]
fn the_cef_line_the_syslog_message_and_the_frame_are_the_jvms() {
    for (name, version, hostname, cef, message, frame) in golden::RENDERED {
        let event = case(name);
        assert_eq!(event.to_cef_string(*version), *cef, "{name}: CEF");
        assert_eq!(
            syslog_message(&event, *hostname, cef),
            *message,
            "{name}: syslog"
        );
        assert_eq!(octet_counted(message), frame.as_bytes(), "{name}: frame");
    }
}

#[test]
fn the_queued_row_is_jacksons_and_reads_back_as_the_jvm_reads_it() {
    for (name, stored, read_back) in golden::QUEUED {
        let event = case(name);
        let row = QueuedEvent::outgoing(&event).unwrap().stamped("m-1");
        // The same document, byte for byte once written as Jackson writes a control character
        // (`\u001B`, where serde writes `\u001b`) — the only spelling the two writers disagree on.
        let value: serde_json::Value = serde_json::from_str(&row).unwrap();
        assert_eq!(
            vectispire_kernel::jackson_json::to_jackson_string(&value),
            *stored,
            "{name}: as Jackson writes it"
        );
        if !stored.contains("\\u00") {
            assert_eq!(row, *stored, "{name}: the bytes");
        }
        // Java's row, read here, renders what Java's relay sends.
        let java: QueuedEvent = serde_json::from_str(stored).unwrap();
        let sent = java.to_event("m-1").unwrap();
        assert_eq!(
            sent.to_cef_string(Some("1.0.0")),
            *read_back,
            "{name}: read back"
        );
    }
}

#[test]
fn the_minimum_severity_admits_what_the_jvm_admits() {
    for (name, minimum, admitted) in golden::ADMITTED {
        assert_eq!(
            admits(&case(name), *minimum),
            *admitted,
            "{name} under {minimum:?}"
        );
    }
    for (type_name, minimum, admitted) in golden::ADMITTED_BY_TYPE {
        let event_type = SecurityEventType::from_wire(type_name).unwrap();
        let event = CefEvent::builder(event_type, Instant::EPOCH).build();
        assert_eq!(
            admits(&event, Some(minimum)),
            *admitted,
            "{type_name} under {minimum}"
        );
    }
}

#[test]
fn an_endpoint_reads_as_the_jvm_reads_it() {
    for (protocol, endpoint, reading) in golden::ENDPOINTS {
        let protocol = SiemProtocol::from_wire(protocol).unwrap();
        let read = match SiemEndpoint::parse(protocol, endpoint) {
            Ok(SiemEndpoint::Webhook { url }) => format!("webhook {url}"),
            Ok(SiemEndpoint::Syslog {
                protocol,
                host,
                port,
            }) => format!("syslog {protocol} {host} {port}"),
            Err(refused) => format!("refused: {refused}"),
        };
        assert_eq!(read, *reading, "{protocol} {endpoint:?}");
    }
}
