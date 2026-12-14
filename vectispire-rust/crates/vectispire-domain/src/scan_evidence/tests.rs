use super::gzip::{self, NotGzip};
use super::*;
use crate::scan_evidence_bundle::ToolProvenanceExt;
use crate::scan_evidence_bundle::{
    self as bundle, ScanFacts, ScanProvenance, StoredRecord, ToolProvenance,
};
use serde_json::json;

fn at(text: &str) -> Instant {
    Instant::parse(text).expect("instant")
}

fn inflated(member: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    gzip::inflate(member, u64::MAX, |chunk| out.extend_from_slice(chunk)).expect("gzip");
    out
}

// ------------------------------------------------------------------------------------------ gzip

#[test]
fn a_member_inflates_to_what_was_compressed_and_says_where_its_stream_lies() {
    let content = "grype says ".repeat(10_000);
    let member = gzip::compress(content.as_bytes());
    let mut out = Vec::new();
    let read =
        gzip::inflate(&member, u64::MAX, |chunk| out.extend_from_slice(chunk)).expect("read");
    assert_eq!(out, content.as_bytes());
    assert_eq!(read.bytes, content.len() as u64);
    assert_eq!(
        read.sha256,
        vectispire_kernel::digest::sha256_hex(content.as_bytes())
    );
    assert_eq!(read.crc32, crc32fast::hash(content.as_bytes()));
    assert_eq!(read.deflate, 10..member.len() - 8);
    // The stream alone inflates to the content: what a zip entry carries.
    let raw = miniz_oxide::inflate::decompress_to_vec(&member[read.deflate]).expect("raw deflate");
    assert_eq!(raw, content.as_bytes());
}

#[test]
fn a_member_with_a_name_a_comment_and_an_extra_field_is_read() {
    let content = b"{\"matches\":[]}";
    let mut member = vec![
        0x1f,
        0x8b,
        8,
        0x04 | 0x08 | 0x10,
        0,
        0,
        0,
        0,
        0,
        3,
        2,
        0,
        b'x',
        b'y',
    ];
    member.extend_from_slice(b"name\0comment\0");
    let compressed = gzip::compress(content);
    member.extend_from_slice(&compressed[10..]);
    assert_eq!(inflated(&member), content);
}

#[test]
fn a_member_that_lies_is_refused() {
    let member = gzip::compress(&vec![b'a'; 100_000]);
    // A bomb: past the ceiling, the reading stops.
    assert_eq!(
        gzip::inflate(&member, 99_999, |_| {}),
        Err(NotGzip::TooLarge(99_999))
    );
    assert!(gzip::inflate(&member, 100_000, |_| {}).is_ok());

    let mut wrong_crc = member.clone();
    let crc_at = wrong_crc.len() - 8;
    wrong_crc[crc_at] ^= 1;
    assert_eq!(
        gzip::inflate(&wrong_crc, u64::MAX, |_| {}),
        Err(NotGzip::Trailer)
    );
    let mut wrong_size = member.clone();
    let size_at = wrong_size.len() - 4;
    wrong_size[size_at] ^= 1;
    assert_eq!(
        gzip::inflate(&wrong_size, u64::MAX, |_| {}),
        Err(NotGzip::Trailer)
    );

    let mut followed = member.clone();
    followed.push(0);
    assert_eq!(
        gzip::inflate(&followed, u64::MAX, |_| {}),
        Err(NotGzip::Trailing)
    );
    assert_eq!(
        gzip::inflate(b"not gzip at all", u64::MAX, |_| {}),
        Err(NotGzip::Header)
    );
    assert_eq!(
        gzip::inflate(&[0x1f, 0x8b, 8, 0xe0, 0, 0, 0, 0, 0, 0], u64::MAX, |_| {}),
        Err(NotGzip::Header)
    );
    assert_eq!(
        gzip::inflate(&[0x1f, 0x8b, 8], u64::MAX, |_| {}),
        Err(NotGzip::Header)
    );
}

#[test]
fn a_member_cut_short_is_refused() {
    let member = gzip::compress(&b"0123456789".repeat(5_000));
    for cut in [11, member.len() / 2, member.len() - 9, member.len() - 1] {
        assert!(
            gzip::inflate(&member[..cut], u64::MAX, |_| {}).is_err(),
            "cut at {cut} of {}",
            member.len()
        );
    }
}

// ------------------------------------------------------------------------------------------ keep

#[test]
fn the_matcher_s_report_is_kept_as_printed() {
    let output = "{\"matches\":[],\"descriptor\":{\"version\":\"0.87.0\"}}\n";
    let kept = keep(EvidenceTool::Grype, output, DEFAULT_RAW_CAP_BYTES);
    assert_eq!(kept.absent_reason, None);
    assert_eq!(
        inflated(kept.gzip.as_deref().expect("kept")),
        output.as_bytes()
    );
    assert_eq!(
        kept.sha256.as_deref(),
        Some(vectispire_kernel::digest::sha256_hex(output).as_str())
    );
    assert_eq!(kept.bytes, Some(output.len() as u64));
    assert!(kept.removed.is_empty());
}

#[test]
fn the_cataloguer_s_output_is_the_sbom_and_a_blank_output_is_none() {
    let syft = keep(
        EvidenceTool::Syft,
        "{\"artifacts\":[]}",
        DEFAULT_RAW_CAP_BYTES,
    );
    assert_eq!(syft.gzip, None);
    assert_eq!(syft.sha256, None);
    assert_eq!(
        syft.absent_reason.as_deref(),
        Some("Kept as the scan's SBOM, not stored twice.")
    );
    let blank = keep(EvidenceTool::Grype, " \n", DEFAULT_RAW_CAP_BYTES);
    assert_eq!(
        blank.absent_reason.as_deref(),
        Some("The tool wrote no output.")
    );
    assert_eq!(blank.gzip, None);
}

#[test]
fn an_output_over_the_cap_keeps_its_digest_and_size_and_never_a_part() {
    // Incompressible enough: a counter's decimal digits, compressed past 64 bytes.
    let output: String = (0..2_000).map(|n| format!("{n} ")).collect();
    let kept = keep(EvidenceTool::Grype, &output, 64);
    assert_eq!(kept.gzip, None);
    assert_eq!(
        kept.sha256.as_deref(),
        Some(vectispire_kernel::digest::sha256_hex(&output).as_str())
    );
    assert_eq!(kept.bytes, Some(output.len() as u64));
    let reason = kept.absent_reason.expect("reason");
    assert!(
        reason.contains("over the 64 a tool's output is kept to"),
        "{reason}"
    );
    // At the cap exactly, kept.
    let exactly = gzip::compress(output.as_bytes()).len() as u64;
    assert!(keep(EvidenceTool::Grype, &output, exactly).gzip.is_some());
    assert!(
        keep(EvidenceTool::Grype, &output, exactly - 1)
            .gzip
            .is_none()
    );
}

#[test]
fn a_report_the_redaction_cannot_read_is_not_kept() {
    for (tool, output) in [
        (EvidenceTool::Gitleaks, "not json"),
        (EvidenceTool::Gitleaks, "{\"Secret\":\"x\"}"),
        (
            EvidenceTool::Gitleaks,
            "[{\"Secret\":\"x\"}] [{\"Secret\":\"y\"}]",
        ),
        (EvidenceTool::Semgrep, "[]"),
        (EvidenceTool::Checkov, "\"text\""),
    ] {
        let kept = keep(tool, output, DEFAULT_RAW_CAP_BYTES);
        assert_eq!(kept.gzip, None, "{tool} {output}");
        assert_eq!(kept.sha256, None, "{tool} {output}");
        assert!(
            kept.absent_reason
                .as_deref()
                .is_some_and(|r| r.contains("redaction can read")),
            "{tool} {output}"
        );
    }
}

#[test]
fn a_redacted_report_is_kept_redacted_and_says_what_was_removed() {
    let output = r#"[{"RuleID":"aws","Secret":"AKIAXXXXXXXXXXXXXXXX","Match":"key=AKIA","File":"a.env","StartLine":3}]"#;
    let kept = keep(EvidenceTool::Gitleaks, output, DEFAULT_RAW_CAP_BYTES);
    let text = String::from_utf8(inflated(kept.gzip.as_deref().expect("kept"))).expect("utf-8");
    assert!(!text.contains("AKIA"), "{text}");
    assert_eq!(text, r#"[{"RuleID":"aws","File":"a.env","StartLine":3}]"#);
    assert_eq!(
        kept.sha256.as_deref(),
        Some(vectispire_kernel::digest::sha256_hex(&text).as_str())
    );
    assert_eq!(
        kept.removed,
        BTreeSet::from(["Match".to_owned(), "Secret".to_owned()])
    );
}

// ------------------------------------------------------------------------------------------ redaction

#[test]
fn gitleaks_keeps_its_allowlist_of_the_right_shapes_and_nothing_else() {
    let report = json!([{
        "RuleID": "generic-api-key", "Description": "d", "File": "f", "SymlinkFile": "",
        "StartLine": 1, "EndLine": 2, "StartColumn": 3, "EndColumn": 4, "Entropy": 3.5,
        "Tags": ["t"], "Fingerprint": "f:generic-api-key:1",
        "Secret": "s3cr3t", "Match": "m", "Line": "the whole line", "Commit": "c", "Author": "a",
        "Email": "e", "Date": "d", "Message": "m",
    }, {
        "RuleID": 7, "StartLine": "1", "Tags": {"secret": "s3cr3t"}, "Entropy": "high",
        "Fingerprint": null, "x-secret value": "s3cr3t",
    }]);
    let redacted = redaction::gitleaks(&report).expect("read");
    assert_eq!(
        redacted.document,
        json!([{
            "RuleID": "generic-api-key", "Description": "d", "File": "f", "SymlinkFile": "",
            "StartLine": 1, "EndLine": 2, "StartColumn": 3, "EndColumn": 4, "Entropy": 3.5,
            "Tags": ["t"], "Fingerprint": "f:generic-api-key:1",
        }, {}])
    );
    let removed: Vec<&str> = redacted.removed.iter().map(String::as_str).collect();
    assert_eq!(
        removed,
        [
            "(a field whose name is not an identifier)",
            "Author",
            "Commit",
            "Date",
            "Email",
            "Entropy",
            "Fingerprint",
            "Line",
            "Match",
            "Message",
            "RuleID",
            "Secret",
            "StartLine",
            "Tags",
        ]
    );
    assert!(!redacted.document.to_string().contains("s3cr3t"));
    assert_eq!(
        redaction::gitleaks(&json!([])).map(|r| r.document),
        Some(json!([]))
    );
    assert_eq!(redaction::gitleaks(&json!({})), None);
    assert_eq!(redaction::gitleaks(&json!([1])), None);
}

#[test]
fn semgrep_loses_the_source_it_quotes_and_the_digests_of_it() {
    let report = json!({
        "version": "1.99.0",
        "results": [{
            "check_id": "r", "path": "p",
            "extra": {
                "message": "kept", "lines": "password = 's3cr3t'", "fix": "x", "fixed_lines": ["x"],
                "rendered_fix": "x", "dataflow_trace": {"taint_source": "s3cr3t"}, "fingerprint": "h",
                "match_based_id": "h", "syntactic_id": "h", "severity": "ERROR",
                "metavars": {"$X": {"abstract_content": "s3cr3t", "start": {"line": 1},
                                    "propagated_value": {"svalue_abstract_content": "s3cr3t"},
                                    "unique_id": {"type": "AST", "md5sum": "h"}}},
            },
        }, {"check_id": "r2", "extra": {"metavars": "s3cr3t"}}, {"check_id": "r3"}],
        "errors": [{"type": "Syntax error", "message": "unexpected s3cr3t", "long_msg": "x", "short_msg": "x", "level": "warn"}],
    });
    let redacted = redaction::semgrep(&report).expect("read");
    assert!(
        !redacted.document.to_string().contains("s3cr3t"),
        "{}",
        redacted.document
    );
    assert_eq!(redacted.document["results"][0]["extra"]["message"], "kept");
    assert_eq!(
        redacted.document["results"][0]["extra"]["severity"],
        "ERROR"
    );
    assert_eq!(
        redacted.document["results"][0]["extra"]["metavars"]["$X"]["start"],
        json!({"line": 1})
    );
    assert_eq!(
        redacted.document["results"][0]["extra"]["metavars"]["$X"]["unique_id"],
        json!({"type": "AST"})
    );
    assert_eq!(
        redacted.document["errors"][0],
        json!({"type": "Syntax error", "level": "warn"})
    );
    assert_eq!(redacted.document["version"], "1.99.0");
    let removed: Vec<&str> = redacted.removed.iter().map(String::as_str).collect();
    assert_eq!(
        removed,
        [
            "errors.long_msg",
            "errors.message",
            "errors.short_msg",
            "results.extra.dataflow_trace",
            "results.extra.fingerprint",
            "results.extra.fix",
            "results.extra.fixed_lines",
            "results.extra.lines",
            "results.extra.match_based_id",
            "results.extra.metavars",
            "results.extra.metavars.*.abstract_content",
            "results.extra.metavars.*.md5sum",
            "results.extra.metavars.*.svalue_abstract_content",
            "results.extra.rendered_fix",
            "results.extra.syntactic_id",
        ]
    );
    // The field order is the tool's: the report is the same document, less what was removed.
    let keys: Vec<&String> = redacted
        .document
        .as_object()
        .expect("object")
        .keys()
        .collect();
    assert_eq!(keys, ["version", "results", "errors"]);
    assert_eq!(redaction::semgrep(&json!([])), None);
    assert_eq!(redaction::semgrep(&json!({"results": {}})), None);
    assert_eq!(redaction::semgrep(&json!({"results": [1]})), None);
    assert_eq!(redaction::semgrep(&json!({"errors": "x"})), None);
    assert_eq!(redaction::semgrep(&json!({"results": null})), None);
    assert!(redaction::semgrep(&json!({})).is_some_and(|r| r.removed.is_empty()));
}

#[test]
fn checkov_loses_every_code_block_at_any_depth() {
    let report = json!([{"check_type": "secrets", "results": {"failed_checks": [
        {"check_id": "CKV_SECRET_2", "code_block": [[1, "key = 's3cr3t'"]], "nested": {"code_block": "s3cr3t"}},
    ]}, "summary": {"checkov_version": "3.2.0"}}]);
    let redacted = redaction::checkov(&report).expect("read");
    assert!(!redacted.document.to_string().contains("s3cr3t"));
    assert_eq!(redacted.document[0]["summary"]["checkov_version"], "3.2.0");
    assert_eq!(
        redacted.removed,
        BTreeSet::from(["**.code_block".to_owned()])
    );
    assert!(redaction::checkov(&json!({"passed": 0})).is_some_and(|r| r.removed.is_empty()));
    assert_eq!(redaction::checkov(&json!("x")), None);
    assert_eq!(redaction::checkov(&json!(3)), None);
}

// ------------------------------------------------------------------------------------------ wire

fn run(tool: &str) -> ToolRun {
    ToolRun {
        tool: tool.to_owned(),
        image_ref: "anchore/grype:v0.87.0".to_owned(),
        image_digest: Some(format!("sha256:{}", "b".repeat(64))),
        tool_version: Some("0.87.0".to_owned()),
        started_at: at("2026-12-01T10:00:00.123456Z"),
        ended_at: at("2026-12-01T10:00:09Z"),
        exit_code: Some(0),
        details: json!({"databaseGeneration": "g"})
            .as_object()
            .cloned()
            .expect("object"),
        raw: Some(vec![31, 139, 8, 0, 1, 2, 3]),
        raw_sha256: Some("c".repeat(64)),
        raw_bytes: Some(42),
        raw_absent_reason: None,
    }
}

#[test]
fn evidence_leaves_with_its_instants_as_text_and_its_output_as_base64_and_reads_back() {
    let evidence = ScanEvidence {
        scanned_commit: Some("a".repeat(40)),
        image_digest: None,
        tools: vec![
            run("grype"),
            ToolRun {
                exit_code: None,
                raw: None,
                raw_sha256: None,
                raw_bytes: None,
                raw_absent_reason: Some("The run did not complete; no output was read.".to_owned()),
                details: Map::new(),
                ..run("checkov")
            },
        ],
    };
    let written = write(&evidence);
    assert_eq!(written["scannedCommit"], "a".repeat(40));
    assert_eq!(written["imageDigest"], Value::Null);
    assert_eq!(
        written["tools"][0]["startedAt"],
        "2026-12-01T10:00:00.123456Z"
    );
    assert_eq!(written["tools"][0]["endedAt"], "2026-12-01T10:00:09Z");
    assert_eq!(written["tools"][0]["raw"], "H4sIAAECAw==");
    assert_eq!(written["tools"][0]["rawBytes"], 42);
    assert_eq!(written["tools"][1]["exitCode"], Value::Null);
    assert_eq!(written["tools"][1]["details"], json!({}));
    assert_eq!(read(Some(&written)), Ok(Some(evidence)));
}

#[test]
fn an_executor_that_reports_none_is_read_as_none() {
    assert_eq!(read(None), Ok(None));
    assert_eq!(read(Some(&Value::Null)), Ok(None));
    // An evidence with no list of runs is one that recorded none — not the same as none reported.
    assert_eq!(read(Some(&json!({}))), Ok(Some(ScanEvidence::default())));
    let blank = read(Some(&json!({"scannedCommit": " ", "tools": null}))).expect("read");
    assert_eq!(blank, Some(ScanEvidence::default()));
}

#[test]
fn a_member_of_the_wrong_type_is_refused() {
    let good = write(&ScanEvidence {
        tools: vec![run("grype")],
        ..ScanEvidence::default()
    });
    let with = |path: &str, value: Value| {
        let mut document = good.clone();
        document["tools"][0][path] = value;
        document
    };
    for refused in [
        json!([]),
        json!("evidence"),
        json!({"tools": {}}),
        json!({"tools": [1]}),
        json!({"scannedCommit": 3}),
        with("tool", Value::Null),
        with("startedAt", Value::Null),
        with("endedAt", json!("yesterday")),
        with("exitCode", json!("0")),
        with("exitCode", json!(4_294_967_296_i64)),
        with("details", json!([])),
        with("raw", json!("not base64!")),
        with("raw", json!([1, 2])),
        with("rawBytes", json!(-1)),
        with("rawBytes", json!("42")),
        with("rawSha256", json!(1)),
    ] {
        assert!(read(Some(&refused)).is_err(), "{refused}");
    }
}

#[test]
fn a_result_carries_its_evidence_and_an_older_agent_s_none() {
    use crate::scan_artifacts::ScanArtifacts;
    let older = ScanArtifacts::read(br#"{"failures":[],"duration":"PT1S"}"#).expect("read");
    assert_eq!(older.evidence, None);
    let mut with = older.clone();
    with.evidence = Some(ScanEvidence {
        tools: vec![run("grype")],
        ..ScanEvidence::default()
    });
    let body = with.to_body();
    assert!(
        body.contains("\"evidence\":{\"scannedCommit\":null"),
        "{body}"
    );
    assert_eq!(ScanArtifacts::read(body.as_bytes()).expect("read"), with);
    assert!(
        older.to_body().ends_with("\"evidence\":null}"),
        "{}",
        older.to_body()
    );
    let refused = ScanArtifacts::read(br#"{"failures":[],"evidence":[]}"#).expect_err("refused");
    assert_eq!(refused.reason(), "evidence: evidence: not an object");
}

// ------------------------------------------------------------------------------------------ values

#[test]
fn a_commit_a_digest_and_a_sha256_are_recognised_and_nothing_else() {
    assert!(is_commit(&"a".repeat(40)) && is_commit(&"0".repeat(64)));
    assert!(!is_commit(&"A".repeat(40)) && !is_commit(&"a".repeat(41)) && !is_commit("main"));
    assert!(is_registry_digest(&format!("sha256:{}", "a".repeat(64))));
    assert!(is_registry_digest(&format!(
        "sha512:{}",
        "F".repeat(128 - 7)
    )));
    assert!(is_registry_digest(&format!(
        "multihash+base58.v1:{}",
        "a".repeat(32)
    )));
    assert!(
        !is_registry_digest(&format!("sha512:{}", "a".repeat(128))),
        "past its column"
    );
    assert!(!is_registry_digest(&format!("sha256:{}", "a".repeat(31))));
    assert!(!is_registry_digest(&format!("SHA256:{}", "a".repeat(64))));
    assert!(!is_registry_digest(&format!(":{}", "a".repeat(64))));
    assert!(!is_registry_digest(&format!("sha256:{}g", "a".repeat(64))));
    assert!(!is_registry_digest(&format!("sha256-:{}", "a".repeat(64))));
    assert!(
        is_sha256_hex(&"f".repeat(64)) && !is_sha256_hex(&"F".repeat(64)) && !is_sha256_hex("f")
    );
}

#[test]
fn a_resolved_digest_is_the_reference_s_own_or_the_one_all_agree_on() {
    let d = |c: char| format!("sha256:{}", c.to_string().repeat(64));
    let entries = |list: &[String]| list.to_vec();
    let both = entries(&[
        format!("mirror.example/anchore/grype@{}", d('a')),
        format!("anchore/grype@{}", d('b')),
    ]);
    assert_eq!(digest_of("anchore/grype:v0.87.0", &both), Some(d('b')));
    assert_eq!(
        digest_of("docker.io/anchore/grype:v0.87.0", &both),
        Some(d('b'))
    );
    assert_eq!(
        digest_of("mirror.example/anchore/grype", &both),
        Some(d('a'))
    );
    assert_eq!(
        digest_of("other/image:1", &both),
        None,
        "two that disagree: none"
    );
    let agree = entries(&[
        format!("a.example/x@{}", d('c')),
        format!("b.example/x@{}", d('c')),
    ]);
    assert_eq!(digest_of("other/image:1", &agree), Some(d('c')));
    assert_eq!(
        digest_of("library/alpine", &entries(&[format!("alpine@{}", d('e'))])),
        Some(d('e'))
    );
    assert_eq!(
        digest_of(
            "localhost:5000/team/x:1",
            &entries(&[format!("localhost:5000/team/x@{}", d('f'))])
        ),
        Some(d('f'))
    );
    assert_eq!(
        digest_of(
            "x",
            &entries(&["no digest".to_owned(), format!("@{}", d('a'))])
        ),
        None
    );
    assert_eq!(digest_of("x", &[]), None);

    assert_eq!(
        digest_of_image_id(&format!("docker.io/anchore/syft@{}", d('a'))),
        Some(d('a'))
    );
    assert_eq!(
        digest_of_image_id(&format!("docker-pullable://anchore/syft@{}", d('a'))),
        Some(d('a'))
    );
    assert_eq!(
        digest_of_image_id(&d('a')),
        None,
        "a local configuration id is no registry digest"
    );
    assert_eq!(digest_of_image_id("x@y"), None);
}

#[test]
fn every_tool_has_its_file_and_only_the_cataloguer_s_output_is_not_kept() {
    let files: Vec<&str> = EvidenceTool::ALL.iter().map(|t| t.file_name()).collect();
    assert_eq!(
        files,
        [
            "syft.json",
            "grype.json",
            "gitleaks.redacted.json",
            "semgrep.json",
            "checkov.json"
        ]
    );
    let kept: Vec<bool> = EvidenceTool::ALL.iter().map(|t| t.keeps_raw()).collect();
    assert_eq!(kept, [false, true, true, true, true]);
}

// ------------------------------------------------------------------------------------------ bundle

fn record(id: i64, tool: &str, output: Option<&str>) -> StoredRecord {
    let kept = output.map(|o| {
        keep(
            EvidenceTool::from_wire(tool).expect("tool"),
            o,
            DEFAULT_RAW_CAP_BYTES,
        )
    });
    StoredRecord {
        id,
        tool: tool.to_owned(),
        image_ref: format!("{tool}:1"),
        image_digest: None,
        tool_version: Some("1".to_owned()),
        started_at: at("2026-12-01T10:00:00Z"),
        ended_at: at("2026-12-01T10:00:01Z"),
        exit_code: Some(0),
        details: Some("{\"databaseGeneration\":\"g\"}".to_owned()),
        raw: kept.as_ref().and_then(|k| k.gzip.clone()),
        raw_sha256: kept.as_ref().and_then(|k| k.sha256.clone()),
        raw_bytes: kept
            .as_ref()
            .and_then(|k| k.bytes)
            .map(|b| i64::try_from(b).expect("size")),
        raw_absent_reason: match &kept {
            Some(k) => k.absent_reason.clone(),
            None => Some("Removed by retention on 2026-12-02.".to_owned()),
        },
    }
}

fn provenance(records: &[StoredRecord], reported: bool) -> ScanProvenance {
    ScanProvenance {
        scan_id: 7,
        target_kind: "repository".to_owned(),
        target_id: Some(3),
        target_name: "api".to_owned(),
        branch: "main".to_owned(),
        scanned_commit: Some("a".repeat(40)),
        image_digest: None,
        reported,
        tools: records.iter().map(ToolProvenance::of).collect(),
    }
}

#[test]
fn the_bundle_carries_the_sbom_and_each_kept_output_whole_under_a_signed_manifest() {
    let grype = "{\"matches\":[]}".repeat(1000);
    let records = vec![
        record(10, "syft", Some("{}")),
        record(11, "grype", Some(&grype)),
        record(12, "grype", Some("{\"second\":true}")),
        record(13, "checkov", None),
    ];
    let parts = bundle::parts(Some("{\"artifacts\":[]}"), &records).expect("parts");
    let paths: Vec<&str> = parts.iter().map(|p| p.path.as_str()).collect();
    assert_eq!(
        paths,
        ["raw/syft.json", "raw/grype.json", "raw/grype-2.json"]
    );
    let facts = ScanFacts {
        status: "completed",
        created_at: at("2026-12-01T09:59:00Z"),
        sub_path: None,
    };
    let provenance = provenance(&records, true);
    let manifest = bundle::manifest(
        &provenance,
        facts,
        &records,
        &parts,
        at("2026-12-03T00:00:00Z"),
        "2.0.0",
        "k1",
    )
    .expect("manifest");
    let document: Value = serde_json::from_slice(&manifest).expect("json");
    assert_eq!(document["schema"], "vectispire-scan-evidence");
    assert_eq!(document["executor_reported"], true);
    assert_eq!(document["statement"], Value::Null);
    assert_eq!(
        document["scan"]["target"],
        json!({"kind": "repository", "id": 3, "name": "api"})
    );
    assert_eq!(document["tools"][0]["raw_file"], Value::Null);
    assert_eq!(document["tools"][1]["raw_file"], "raw/grype.json");
    assert_eq!(document["tools"][2]["raw_file"], "raw/grype-2.json");
    assert_eq!(
        document["tools"][3]["raw_absent_reason"],
        "Removed by retention on 2026-12-02."
    );
    assert_eq!(
        document["tools"][1]["details"],
        json!({"databaseGeneration": "g"})
    );
    assert_eq!(document["files"].as_array().map(Vec::len), Some(3));
    assert!(
        String::from_utf8_lossy(&manifest).contains("\"schema\" : \"vectispire-scan-evidence\"")
    );

    let archive = bundle::zip(&manifest, "MEUCIQ==", parts);
    let entries = crate::checklists::document_zip::entries(&archive).expect("a zip");
    let names: Vec<&str> = entries.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        [
            "evidence.json",
            "evidence.json.sig",
            "raw/syft.json",
            "raw/grype.json",
            "raw/grype-2.json",
            "VERIFY.txt"
        ]
    );
    assert_eq!(
        entries[3].1,
        grype.as_bytes(),
        "the stored stream, inflated by the reader"
    );
    assert_eq!(entries[4].1, b"{\"second\":true}");
    let verify = String::from_utf8(entries[5].1.clone()).expect("text");
    for file in document["files"].as_array().expect("files") {
        let line = format!(
            "   {}  {}\n",
            file["sha256"].as_str().expect("sha"),
            file["path"].as_str().expect("path")
        );
        assert!(verify.contains(&line), "{verify}");
        let (_, content) = entries
            .iter()
            .find(|(n, _)| n == file["path"].as_str().expect("path"))
            .expect("entry");
        assert_eq!(
            vectispire_kernel::digest::sha256_hex(content),
            file["sha256"].as_str().expect("sha")
        );
    }
}

#[test]
fn a_scan_whose_executor_reported_nothing_says_so_in_words() {
    let parts = bundle::parts(None, &[]).expect("parts");
    let facts = ScanFacts {
        status: "completed",
        created_at: at("2026-12-01T09:59:00Z"),
        sub_path: Some("api"),
    };
    let manifest = bundle::manifest(
        &provenance(&[], false),
        facts,
        &[],
        &parts,
        at("2026-12-03T00:00:00Z"),
        "2.0.0",
        "k1",
    )
    .expect("manifest");
    let document: Value = serde_json::from_slice(&manifest).expect("json");
    assert_eq!(document["executor_reported"], false);
    assert_eq!(document["statement"], bundle::NOT_REPORTED);
    assert_eq!(document["tools"], json!([]));
    assert_eq!(document["scan"]["sub_path"], "api");
    assert!(bundle::verify(&parts).contains("no raw file in this bundle"));
}

#[test]
fn a_stored_output_that_no_longer_matches_its_digest_is_not_served() {
    let mut altered = record(11, "grype", Some("{\"matches\":[]}"));
    altered.raw_sha256 = Some("0".repeat(64));
    let refused = bundle::parts(None, &[altered]).expect_err("refused");
    assert_eq!(refused.path, "raw/grype.json");
    let mut resized = record(11, "grype", Some("{\"matches\":[]}"));
    resized.raw_bytes = Some(3);
    assert!(bundle::parts(None, &[resized]).is_err());
    let mut corrupt = record(11, "grype", Some("{\"matches\":[]}"));
    if let Some(raw) = corrupt.raw.as_mut() {
        raw.truncate(raw.len() - 1);
    }
    assert!(bundle::parts(None, &[corrupt]).is_err());
    // A record of a tool this build does not know, or with no output, carries no file.
    let mut unknown = record(11, "grype", Some("{}"));
    unknown.tool = "trivy".to_owned();
    assert_eq!(bundle::parts(None, &[unknown]).expect("parts"), Vec::new());
}

#[test]
fn a_provenance_reads_its_details_and_whether_its_output_is_kept() {
    let mut row = record(1, "grype", Some("{}"));
    let tool = ToolProvenance::of(&row);
    assert!(tool.raw_kept);
    assert_eq!(tool.details.get("databaseGeneration"), Some(&json!("g")));
    row.details = Some("[1]".to_owned());
    row.raw_absent_reason = Some("why".to_owned());
    let tool = ToolProvenance::of(&row);
    assert!(!tool.raw_kept);
    assert!(tool.details.is_empty());
    let serialized = serde_json::to_value(&tool).expect("json");
    assert_eq!(serialized["rawKept"], false);
    assert_eq!(serialized["startedAt"], "2026-12-01T10:00:00Z");
}

// ------------------------------------------------------------------------------------------ admission

/// A grype run whose output is what `keep` made of `content`.
fn kept_run(content: &str) -> ToolRun {
    let kept = keep(EvidenceTool::Grype, content, DEFAULT_RAW_CAP_BYTES);
    ToolRun {
        raw: kept.gzip,
        raw_sha256: kept.sha256,
        raw_bytes: kept.bytes,
        raw_absent_reason: kept.absent_reason,
        ..run("grype")
    }
}

fn reported(tools: Vec<ToolRun>) -> ScanEvidence {
    ScanEvidence {
        scanned_commit: Some("a".repeat(40)),
        image_digest: Some(format!("sha256:{}", "d".repeat(64))),
        tools,
    }
}

#[test]
fn an_output_that_is_what_its_executor_declared_is_kept_whole() {
    let run = kept_run("NAME INSTALLED FIXED-IN\nopenssl 3.0.1 3.0.2\n");
    let admission = admit(&reported(vec![run.clone()]), DEFAULT_RAW_CAP_BYTES);
    assert_eq!(admission.dropped, 0);
    assert_eq!(admission.scanned_commit, Some("a".repeat(40)));
    assert_eq!(
        admission.image_digest,
        Some(format!("sha256:{}", "d".repeat(64)))
    );
    let [record] = admission.records.as_slice() else {
        panic!("one record")
    };
    assert_eq!(record.tool, EvidenceTool::Grype);
    assert_eq!(record.raw, run.raw);
    assert_eq!(record.raw_sha256, run.raw_sha256);
    assert_eq!(record.raw_bytes, Some(44));
    assert_eq!(record.raw_absent_reason, None);
    assert_eq!(record.details, r#"{"databaseGeneration":"g"}"#);
    assert_eq!(record.image_ref, "anchore/grype:v0.87.0");
    assert_eq!(record.tool_version.as_deref(), Some("0.87.0"));
}

#[test]
fn an_output_that_does_not_match_its_declaration_keeps_the_declaration_and_not_the_bytes() {
    let honest = kept_run("openssl 3.0.1\n");
    for lying in [
        ToolRun {
            raw_sha256: Some("e".repeat(64)),
            ..honest.clone()
        },
        ToolRun {
            raw_bytes: Some(13),
            ..honest.clone()
        },
        ToolRun {
            raw_sha256: None,
            ..honest.clone()
        },
        ToolRun {
            raw: Some(vec![31, 139, 8, 0, 0]),
            ..honest.clone()
        },
    ] {
        let admission = admit(&reported(vec![lying.clone()]), DEFAULT_RAW_CAP_BYTES);
        let record = &admission.records[0];
        assert_eq!(record.raw, None);
        assert_eq!(
            record.raw_sha256,
            lying.raw_sha256.filter(|s| is_sha256_hex(s))
        );
        assert!(
            record
                .raw_absent_reason
                .as_deref()
                .is_some_and(|r| r.contains("not kept")),
            "{record:?}"
        );
    }
}

#[test]
fn the_control_plane_s_own_cap_decides_not_the_executor_s() {
    let run = kept_run(&"line\n".repeat(1000));
    let size = run.raw.as_ref().map_or(0, Vec::len) as u64;
    let refused = admit(&reported(vec![run.clone()]), size - 1);
    assert_eq!(refused.records[0].raw, None);
    assert!(
        refused.records[0]
            .raw_absent_reason
            .as_deref()
            .is_some_and(|r| r.contains(&format!("over the {}", size - 1)))
    );
    assert!(admit(&reported(vec![run]), size).records[0].raw.is_some());
}

#[test]
fn the_cataloguer_s_output_is_never_stored_twice() {
    let run = ToolRun {
        raw_absent_reason: None,
        ..kept_run("{}")
    };
    let admission = admit(
        &reported(vec![ToolRun {
            tool: "syft".to_owned(),
            ..run
        }]),
        DEFAULT_RAW_CAP_BYTES,
    );
    assert_eq!(admission.records[0].raw, None);
    assert_eq!(
        admission.records[0].raw_absent_reason.as_deref(),
        Some("Kept as the scan's SBOM, not stored twice.")
    );
}

#[test]
fn an_unknown_tool_an_unstorable_time_and_runs_past_the_limit_are_dropped() {
    let mut tools = vec![
        run("trivy"),
        ToolRun {
            started_at: at("1969-12-31T23:59:59Z"),
            ..run("grype")
        },
        ToolRun {
            ended_at: at("9999-12-31T23:59:59.5Z"),
            ..run("grype")
        },
    ];
    tools.extend((0..MAX_RECORDS).map(|_| run("checkov")));
    let admission = admit(&reported(tools), DEFAULT_RAW_CAP_BYTES);
    // The three refused are among the first MAX_RECORDS; the three past the limit are dropped unread.
    assert_eq!(admission.records.len(), MAX_RECORDS - 3);
    assert_eq!(admission.dropped, 6);
}

#[test]
fn a_value_that_is_not_of_its_kind_is_left_absent_never_cut() {
    let admission = admit(
        &ScanEvidence {
            scanned_commit: Some("main".to_owned()),
            image_digest: Some("sha256:short".to_owned()),
            tools: vec![
                ToolRun {
                    image_ref: "  ".to_owned(),
                    image_digest: Some("latest".to_owned()),
                    tool_version: Some("v".repeat(129)),
                    raw: None,
                    raw_absent_reason: Some(format!("  {}  ", "r".repeat(600))),
                    ..run("checkov")
                },
                ToolRun {
                    image_ref: "i".repeat(513),
                    tool_version: Some("   ".to_owned()),
                    raw: None,
                    raw_absent_reason: Some("   ".to_owned()),
                    ..run("semgrep")
                },
                ToolRun {
                    image_ref: "i".repeat(512),
                    tool_version: Some("v".repeat(128)),
                    ..run("gitleaks")
                },
            ],
        },
        DEFAULT_RAW_CAP_BYTES,
    );
    assert_eq!(
        (admission.scanned_commit, admission.image_digest),
        (None, None)
    );
    let [first, second, third] = admission.records.as_slice() else {
        panic!("three records")
    };
    assert_eq!(first.image_ref, "(not reported)");
    assert_eq!(first.image_digest, None);
    assert_eq!(first.tool_version, None);
    assert_eq!(
        first.raw_absent_reason,
        Some(format!("{}...", "r".repeat(509)))
    );
    assert_eq!(
        second.image_ref,
        "(not kept: the reference ran past 512 characters)"
    );
    assert_eq!(second.tool_version, None);
    assert_eq!(
        second.raw_absent_reason.as_deref(),
        Some("The executor kept no output, and did not say why.")
    );
    assert_eq!(third.image_ref, "i".repeat(512));
    assert_eq!(third.tool_version, Some("v".repeat(128)));
}

#[test]
fn details_past_their_bound_are_replaced_by_a_sentence_saying_so() {
    let mut details = Map::new();
    details.insert(
        "k".to_owned(),
        Value::String("x".repeat(MAX_DETAILS_CHARACTERS)),
    );
    let admission = admit(
        &reported(vec![ToolRun {
            details,
            ..run("grype")
        }]),
        DEFAULT_RAW_CAP_BYTES,
    );
    let kept: Value = serde_json::from_str(&admission.records[0].details).expect("json");
    assert!(
        kept["notKept"]
            .as_str()
            .is_some_and(|s| s.contains("over the 65536 kept")),
        "{kept}"
    );
    let mut details = Map::new();
    details.insert(
        "k".to_owned(),
        Value::String("x".repeat(MAX_DETAILS_CHARACTERS - 8)),
    );
    let fits = admit(
        &reported(vec![ToolRun {
            details,
            ..run("grype")
        }]),
        DEFAULT_RAW_CAP_BYTES,
    );
    assert_eq!(
        fits.records[0].details.chars().count(),
        MAX_DETAILS_CHARACTERS
    );
}
