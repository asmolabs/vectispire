//! Whole per-target documents against the bytes Java writes for the same issues: `SarifExport`,
//! `CsafExport`, `OpenVexExport` and `IssueCsv` of `vectispire-common`, serialised by Jackson 3.1.5's
//! default `JsonMapper` (the one Spring Boot 4 hands Spring MVC), run once on 2026-12-05 and pasted below.
//!
//! The run needs a classpath, which `parity/` does not take: compile those classes with
//! `javac -sourcepath vectispire-java/vectispire-common/src/main/java` against `jackson-databind` 3.1,
//! `jackson-annotations` 2.21 and `bcprov`, build the six issues below with `ExportableIssue.builder()`,
//! and print the four documents. **One substitution**: CSAF's `cvss_v3` is `Map.of("version", …,
//! "baseScore", …)` in Java, whose order is drawn at each JVM start — the run kept is one where Java wrote
//! `version` first, which is the order written here (`ARCHITECTURE.md`, differences).

#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::too_many_lines)]

use super::csaf::{CsafDocument, CsafOptions};
use super::exportable::{Directness, ExportableIssue, FixState};
use super::openvex::{OpenVexDocument, OpenVexOptions};
use super::sarif::{SarifLog, SarifOptions};
use crate::issue::{FindingType, Severity, TriageStatus};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::jackson_json::to_jackson_vec;

fn at(text: &str) -> Option<Instant> {
    Some(Instant::parse(text).unwrap())
}

fn text(value: &str) -> Option<String> {
    Some(value.to_owned())
}

fn issues() -> Vec<ExportableIssue> {
    vec![
        ExportableIssue {
            id: 11,
            fingerprint: text("fp-11"),
            kind: Some(FindingType::Vulnerability),
            identifier: text("CVE-2021-44228"),
            severity: Severity::Critical,
            cvss_score: Some(10.0),
            epss_score: Some(0.00043),
            kev: true,
            package_name: text("org.apache.logging.log4j:log4j-core"),
            package_version: text("2.14.1"),
            purl: text("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"),
            directness: Directness::Transitive,
            file_path: text("pom.xml"),
            line: Some(42),
            fix_state: FixState::Fixed,
            fix_versions: text("2.17.1"),
            link: text("https://nvd.nist.gov/vuln/detail/CVE-2021-44228"),
            description: text("Remote code execution, \"Log4Shell\".\nSecond line"),
            triage_status: TriageStatus::NotAffected,
            triage_justification: text("vulnerable_code_not_in_execute_path"),
            triage_comment: text("JNDI disabled"),
            triaged_by: text("alice"),
            triaged_at: at("2026-07-01T10:00:00.123456Z"),
            triage_expires_at: at("2026-09-30T00:00:00Z"),
            first_seen_at: at("2026-06-01T08:00:00Z"),
            last_seen_at: at("2026-08-01T08:00:00.500Z"),
            times_seen: Some(4),
            ..ExportableIssue::default()
        },
        ExportableIssue {
            id: 12,
            fingerprint: text("fp-12"),
            kind: Some(FindingType::Vulnerability),
            identifier: text("CVE-2022-22965"),
            severity: Severity::High,
            cvss_score: Some(9.8),
            package_name: text("spring-beans"),
            package_version: text("5.3.17"),
            directness: Directness::Direct,
            fix_state: FixState::NotFixed,
            triage_status: TriageStatus::WillNotFix,
            triage_comment: text("Isolated, behind the gateway"),
            triaged_by: text("bob"),
            triage_expires_at: at("2026-12-31T23:59:59.999Z"),
            first_seen_at: at("2026-05-01T00:00:00Z"),
            last_seen_at: at("2026-08-02T00:00:00Z"),
            times_seen: Some(0),
            ..ExportableIssue::default()
        },
        ExportableIssue {
            id: 13,
            fingerprint: text("fp-13"),
            kind: Some(FindingType::Secret),
            identifier: text("aws-access-key"),
            severity: Severity::Medium,
            file_path: text("src/config.js"),
            line: Some(0),
            package_name: text("=cmd|'/c calc'!A1"),
            triage_status: TriageStatus::UnderReview,
            description: text("x"),
            first_seen_at: at("2026-08-01T00:00:00Z"),
            last_seen_at: at("2026-08-01T00:00:00Z"),
            times_seen: Some(1),
            ..ExportableIssue::default()
        },
        ExportableIssue {
            id: 14,
            fingerprint: text("fp-14"),
            kind: Some(FindingType::Quality),
            identifier: text("long method"),
            severity: Severity::Low,
            file_path: text("src/A.java"),
            line: Some(7),
            triage_status: TriageStatus::Affected,
            triage_comment: text("Scheduled"),
            first_seen_at: at("2026-08-01T00:00:00Z"),
            last_seen_at: at("2026-08-01T00:00:00Z"),
            times_seen: Some(2),
            ..ExportableIssue::default()
        },
        ExportableIssue {
            id: 15,
            fingerprint: text("fp-15"),
            kind: Some(FindingType::Vulnerability),
            identifier: text("CVE-2020-0001"),
            severity: Severity::Unknown,
            resolved: true,
            package_name: text("lodash"),
            package_version: text("4.17.20"),
            purl: text("pkg:npm/lodash@4.17.20"),
            triage_status: TriageStatus::Fixed,
            first_seen_at: at("2026-01-01T00:00:00Z"),
            last_seen_at: at("2026-02-01T00:00:00Z"),
            times_seen: Some(3),
            ..ExportableIssue::default()
        },
        ExportableIssue {
            id: 16,
            fingerprint: text("fp-16"),
            severity: Severity::Negligible,
            description: text("\u{1f}ctl"),
            triage_status: TriageStatus::PendingApproval,
            triage_justification: text("component_not_present"),
            epss_score: Some(0.5),
            cvss_score: Some(7.0),
            first_seen_at: at("2026-08-01T00:00:00Z"),
            last_seen_at: at("2026-08-01T00:00:00Z"),
            times_seen: Some(1),
            ..ExportableIssue::default()
        },
    ]
}

fn now() -> Instant {
    Instant::parse("2026-08-10T08:00:00.120400Z").unwrap()
}

fn written<T: serde::Serialize>(document: &T) -> String {
    String::from_utf8(to_jackson_vec(document).unwrap()).unwrap()
}

const SARIF: &str = r#"{"$schema":"https://json.schemastore.org/sarif-2.1.0.json","version":"2.1.0","runs":[{"tool":{"driver":{"name":"Vectispire","version":"1.0.0","informationUri":"https://vectispire.example","rules":[{"id":"vectispire/vulnerability/CVE-2021-44228","name":"CVE-2021-44228","shortDescription":{"text":"Vulnerability: CVE-2021-44228"},"fullDescription":{"text":"Remote code execution, \"Log4Shell\".\nSecond line"},"helpUri":"https://nvd.nist.gov/vuln/detail/CVE-2021-44228","properties":{"security-severity":"9.5","tags":["security","vulnerability"]}},{"id":"vectispire/vulnerability/CVE-2022-22965","name":"CVE-2022-22965","shortDescription":{"text":"Vulnerability: CVE-2022-22965"},"properties":{"security-severity":"8.0","tags":["security","vulnerability"]}},{"id":"vectispire/secret/aws-access-key","name":"aws-access-key","shortDescription":{"text":"Exposed secret: aws-access-key"},"fullDescription":{"text":"x"},"properties":{"security-severity":"5.5","tags":["security","secret"]}},{"id":"vectispire/quality/long method","name":"longmethod","shortDescription":{"text":"Code quality: long method"},"properties":{"security-severity":"3.0","tags":["quality","quality"]}},{"id":"vectispire/unspecified/unspecified","name":"","shortDescription":{"text":"Issue: unidentified"},"fullDescription":{"text":"\u001Fctl"},"properties":{"security-severity":"1.0","tags":["security"]}}]}},"results":[{"ruleId":"vectispire/vulnerability/CVE-2021-44228","ruleIndex":0,"level":"error","message":{"text":"org.apache.logging.log4j:log4j-core 2.14.1 — CVE-2021-44228 — fixed in 2.17.1 — known active exploitation (CISA KEV) — transitive dependency"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"pom.xml"},"region":{"startLine":42}},"logicalLocations":[{"name":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1","kind":"package"}]}],"partialFingerprints":{"vectispireIssueFingerprint":"fp-11"},"properties":{"vectispireIssueId":11,"type":"vulnerability","firstSeen":"2026-06-01T08:00:00.000Z","timesSeen":4,"dependency":"transitive"},"suppressions":[{"kind":"external","justification":"not_affected — vulnerable_code_not_in_execute_path — JNDI disabled — decided by alice — to review on 2026-09-30"}]},{"ruleId":"vectispire/vulnerability/CVE-2022-22965","ruleIndex":1,"level":"error","message":{"text":"spring-beans 5.3.17 — CVE-2022-22965 — no published fix"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"."}}}],"partialFingerprints":{"vectispireIssueFingerprint":"fp-12"},"properties":{"vectispireIssueId":12,"type":"vulnerability","firstSeen":"2026-05-01T00:00:00.000Z","timesSeen":1,"dependency":"direct"},"suppressions":[{"kind":"external","justification":"will_not_fix — Isolated, behind the gateway — decided by bob — to review on 2026-12-31"}]},{"ruleId":"vectispire/secret/aws-access-key","ruleIndex":2,"level":"warning","message":{"text":"=cmd|'/c calc'!A1 — aws-access-key"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/config.js"}}}],"partialFingerprints":{"vectispireIssueFingerprint":"fp-13"},"properties":{"vectispireIssueId":13,"type":"secret","firstSeen":"2026-08-01T00:00:00.000Z","timesSeen":1}},{"ruleId":"vectispire/quality/long method","ruleIndex":3,"level":"note","message":{"text":"long method"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/A.java"},"region":{"startLine":7}}}],"partialFingerprints":{"vectispireIssueFingerprint":"fp-14"},"properties":{"vectispireIssueId":14,"type":"quality","firstSeen":"2026-08-01T00:00:00.000Z","timesSeen":2}},{"ruleId":"vectispire/unspecified/unspecified","ruleIndex":4,"level":"note","message":{"text":"Issue"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"."}}}],"partialFingerprints":{"vectispireIssueFingerprint":"fp-16"},"properties":{"vectispireIssueId":16,"type":null,"firstSeen":"2026-08-01T00:00:00.000Z","timesSeen":1}}],"properties":{"target":"corp/backend"}}]}"#;

const CSAF: &str = r#"{"document":{"category":"csaf_vex","csaf_version":"2.0","title":"VEX Security Advisory for corp/backend","publisher":{"category":"vendor","name":"Security Team","namespace":"https://vectispire.example"},"tracking":{"current_release_date":"2026-08-10T08:00:00.120400Z","initial_release_date":"2026-08-10T08:00:00.120400Z","id":"CSAF-1786348800-757508399","status":"final","version":"1.0.0","revision_history":[{"number":"1.0.0","date":"2026-08-10T08:00:00.120400Z","summary":"Generated from the current triage state."}],"generator":{"engine":{"name":"Vectispire","version":"1.0.0"},"date":"2026-08-10T08:00:00.120400Z"}},"notes":[{"category":"summary","title":"Summary","text":"Security and triage assessment for corp/backend"}]},"product_tree":{"full_product_names":[{"name":"corp/backend","product_id":"CSAFPID-0000"},{"name":"org.apache.logging.log4j:log4j-core 2.14.1","product_id":"CSAFPID-0001","product_identification_helper":{"purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}},{"name":"spring-beans 5.3.17","product_id":"CSAFPID-0002"},{"name":"=cmd|'/c calc'!A1","product_id":"CSAFPID-0003"},{"name":"package","product_id":"CSAFPID-0004"},{"name":"lodash 4.17.20","product_id":"CSAFPID-0005","product_identification_helper":{"purl":"pkg:npm/lodash@4.17.20"}}]},"vulnerabilities":[{"cve":"CVE-2021-44228","title":"CVE-2021-44228 in org.apache.logging.log4j:log4j-core","notes":[{"category":"description","title":"Vulnerability Details","text":"Remote code execution, \"Log4Shell\".\nSecond line"},{"category":"details","title":"Triage Justification Comment","text":"JNDI disabled"}],"product_status":{"known_not_affected":["CSAFPID-0001"]},"flags":[{"label":"vulnerable_code_not_in_execute_path","product_ids":["CSAFPID-0001"],"date":"2026-08-10T08:00:00.120400Z"}],"remediations":[{"category":"vendor_fix","details":"Upgrade to: 2.17.1","product_ids":["CSAFPID-0001"]}],"scores":[{"cvss_v3":{"version":"3.1","baseScore":10.0}}]},{"cve":"CVE-2022-22965","title":"CVE-2022-22965 in spring-beans","notes":[{"category":"details","title":"Triage Justification Comment","text":"Isolated, behind the gateway"}],"product_status":{"known_affected":["CSAFPID-0002"]},"remediations":[{"category":"no_fix_planned","details":"Will not fix: the risk was accepted — Isolated, behind the gateway","product_ids":["CSAFPID-0002"]}],"scores":[{"cvss_v3":{"version":"3.1","baseScore":9.8}}]},{"cve":"aws-access-key","title":"aws-access-key in =cmd|'/c calc'!A1","notes":[{"category":"description","title":"Vulnerability Details","text":"x"}],"product_status":{"under_investigation":["CSAFPID-0003"]}},{"cve":"long method","title":"long method in corp/backend","notes":[{"category":"details","title":"Triage Justification Comment","text":"Scheduled"}],"product_status":{"known_affected":["CSAFPID-0004"]}},{"cve":"CVE-2020-0001","title":"CVE-2020-0001 in lodash","product_status":{"fixed":["CSAFPID-0005"]}},{"title":"null in corp/backend","notes":[{"category":"description","title":"Vulnerability Details","text":"\u001Fctl"}],"product_status":{"under_investigation":["CSAFPID-0004"]},"scores":[{"cvss_v3":{"version":"3.1","baseScore":7.0}}]}]}"#;

const OPENVEX: &str = r#"{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://vectispire.example/vex/repository/7","author":"Security Team","role":null,"timestamp":"2026-08-10T08:00:00.120400Z","version":1,"tooling":"Vectispire","statements":[{"vulnerability":{"name":"CVE-2021-44228"},"products":[{"@id":"corp/backend","identifiers":{"purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}}],"status":"not_affected","justification":"vulnerable_code_not_in_execute_path","impact_statement":"JNDI disabled","timestamp":"2026-07-01T10:00:00.123456Z"},{"vulnerability":{"name":"CVE-2022-22965"},"products":[{"@id":"corp/backend"}],"status":"affected","action_statement":"Will not fix: the risk was accepted — Isolated, behind the gateway","timestamp":"2026-08-02T00:00:00Z"},{"vulnerability":{"name":"CVE-2020-0001"},"products":[{"@id":"corp/backend","identifiers":{"purl":"pkg:npm/lodash@4.17.20"}}],"status":"fixed","timestamp":"2026-02-01T00:00:00Z"}]}"#;

/// `\\r\\n` and `\\t` as printed by the run, unescaped by the test.
const CSV: &str = r#"id,type,identifier,severity,cvss_score,epss_score,is_kev,package_name,package_version,purl,dependency,file_path,line,fix_state,fix_versions,state,triage_status,triage_justification,triaged_by,triaged_at,triage_expires_at,first_seen_at,last_seen_at,times_seen,link\r\n11,vulnerability,CVE-2021-44228,critical,10,4.3E-4,true,org.apache.logging.log4j:log4j-core,2.14.1,pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1,transitive,pom.xml,42,fixed,2.17.1,open,not_affected,vulnerable_code_not_in_execute_path,alice,2026-07-01T10:00:00.123Z,2026-09-30T00:00:00.000Z,2026-06-01T08:00:00.000Z,2026-08-01T08:00:00.500Z,4,https://nvd.nist.gov/vuln/detail/CVE-2021-44228\r\n12,vulnerability,CVE-2022-22965,high,9.8,,false,spring-beans,5.3.17,,direct,,,not-fixed,,open,will_not_fix,,bob,,2026-12-31T23:59:59.999Z,2026-05-01T00:00:00.000Z,2026-08-02T00:00:00.000Z,1,\r\n13,secret,aws-access-key,medium,,,false,'=cmd|'/c calc'!A1,,,,src/config.js,,unknown,,open,under_review,,,,,2026-08-01T00:00:00.000Z,2026-08-01T00:00:00.000Z,1,\r\n14,quality,long method,low,,,false,,,,,src/A.java,7,unknown,,open,affected,,,,,2026-08-01T00:00:00.000Z,2026-08-01T00:00:00.000Z,2,\r\n15,vulnerability,CVE-2020-0001,unknown,,,false,lodash,4.17.20,pkg:npm/lodash@4.17.20,,,,unknown,,resolved,fixed,,,,,2026-01-01T00:00:00.000Z,2026-02-01T00:00:00.000Z,3,\r\n16,,,negligible,7,0.5,false,,,,,,,unknown,,open,pending_approval,component_not_present,,,,2026-08-01T00:00:00.000Z,2026-08-01T00:00:00.000Z,1,\r\n"#;

#[test]
fn sarif_is_written_as_java_writes_it() {
    let log = SarifLog::build(
        &issues(),
        SarifOptions {
            target_name: "corp/backend",
            tool_version: Some("1.0.0"),
            information_uri: Some("https://vectispire.example"),
        },
    );
    assert_eq!(written(&log), SARIF);
}

#[test]
fn csaf_is_written_as_java_writes_it() {
    let document = CsafDocument::for_target(
        &issues(),
        CsafOptions {
            target_name: "corp/backend",
            author: "Security Team",
            tool_version: Some("1.0.0"),
            namespace: Some("https://vectispire.example"),
            generated_at: now(),
        },
    );
    assert_eq!(written(&document), CSAF);
}

#[test]
fn openvex_is_written_as_java_writes_it() {
    let document = OpenVexDocument::for_target(
        &issues(),
        OpenVexOptions {
            author: "Security Team",
            product_id: "corp/backend",
            document_id: "https://vectispire.example/vex/repository/7",
            timestamp: now(),
        },
    );
    assert_eq!(written(&document), OPENVEX);
}

#[test]
fn csv_is_written_as_java_writes_it() {
    let expected = CSV.replace("\\r\\n", "\r\n").replace("\\t", "\t");
    assert_eq!(super::csv::build(&issues()), expected);
}
