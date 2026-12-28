//! The bundle of one scan's evidence, built from what `scan_evidence` keeps — moved here from its tests, which
//! sit below this module.

use super::ToolProvenanceExt;
use super::{self as bundle, ScanFacts, ScanProvenance, StoredRecord, ToolProvenance};
use crate::scan_evidence::*;
use serde_json::{Value, json};
use vectispire_kernel::instant::Instant;

fn at(text: &str) -> Instant {
    Instant::parse(text).expect("instant")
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
    let entries = crate::document_zip::entries(&archive).expect("a zip");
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

#[test]
fn inflate_record_verifies_the_output_and_leaves_absent_or_syft_as_none() {
    let grype = record(11, "grype", Some("{\"matches\":[1]}"));
    assert_eq!(
        bundle::inflate_record(&grype).expect("ok").as_deref(),
        Some(b"{\"matches\":[1]}".as_slice())
    );
    let syft = record(10, "syft", Some("{}"));
    assert_eq!(bundle::inflate_record(&syft).expect("syft"), None);
    let absent = record(13, "checkov", None);
    assert_eq!(bundle::inflate_record(&absent).expect("absent"), None);

    let mut altered = grype;
    altered.raw_sha256 = Some("0".repeat(64));
    assert!(bundle::inflate_record(&altered).is_err());
}
