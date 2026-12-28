//! Every document the verifier reads, valid, then altered the ways an auditor must see: one byte of a package,
//! of an export, of a dossier, of a chain row; a row moved, a row deleted, the newest rows deleted after an anchor, an anchor
//! forged or edited. Each alteration has to change the verdict — a verifier that says "valid" to a tampered
//! file is worse than none.

#![expect(clippy::expect_used, clippy::unwrap_used)]

use base64::Engine as _;
use sha2::{Digest, Sha256};
use vectispire_crypto::cosign::SigningKey;
use vectispire_crypto::timestamp::authority::Authority;
use vectispire_domain::audit::{Entry, VerifiableEntry, rebuild_chain};
use vectispire_domain::audit_anchor::{self, Anchor, AnchorsDocument};
use vectispire_domain::audit_dossier::{self, Part};
use vectispire_domain::checklists::document_zip::{Entry as ZipEntry, entries, write};
use vectispire_domain::evidence_bundle::{self, AuditLine, Bundle};
use vectispire_domain::transparency_dossier;
use vectispire_kernel::instant::Instant;
use vectispire_verify::{AnchorStatus, Inputs, Kind, Verdict, verify};

const GEN_TIME: &str = "20261214100000Z";

struct Fixture {
    key: SigningKey,
    tsa: Authority,
}

impl Fixture {
    fn new() -> Self {
        Self {
            key: SigningKey::generate().expect("key"),
            tsa: Authority::new("Fixture").expect("tsa"),
        }
    }

    fn inputs(&self) -> Inputs {
        Inputs {
            public_key: Some(self.key.public().to_pem()),
            tsa_certificates: vec![self.tsa.ca_certificate().to_vec()],
            ..Inputs::default()
        }
    }
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

// ------------------------------------------------------------------------------------------ the scan's evidence

fn scan_evidence(key: &SigningKey, raw: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let manifest = serde_json::to_vec_pretty(&serde_json::json!({
        "schema": "vectispire-scan-evidence",
        "schema_version": "1.0",
        "signing_key_id": key.key_id(),
        "files": [{ "path": "raw/trivy.json", "sha256": sha256(raw), "bytes": raw.len(), "source": "trivy" }],
    }))
    .expect("json");
    let signature = key.sign(&manifest);
    let entries = vec![
        ZipEntry::of("evidence.json", manifest.clone()),
        ZipEntry::of("evidence.json.sig", signature.into_bytes()),
        ZipEntry::of("raw/trivy.json", raw.to_vec()),
        ZipEntry::of("VERIFY.txt", b"cosign verify-blob ...".to_vec()),
    ];
    (write(&entries), manifest)
}

#[test]
fn a_scan_evidence_package_verifies() {
    let fixture = Fixture::new();
    let (zip, _) = scan_evidence(&fixture.key, br#"{"Results":[]}"#);
    let report = verify("evidence.zip", &zip, &fixture.inputs());
    assert_eq!(report.kind, Kind::ScanEvidence);
    assert_eq!(report.verdict, Verdict::Valid, "{report:#?}");
}

#[test]
fn one_byte_of_a_packaged_output_changed_is_seen() {
    let fixture = Fixture::new();
    let (_, manifest) = scan_evidence(&fixture.key, br#"{"Results":[]}"#);
    // The archive rebuilt around the altered file, its CRC right: what someone who meant it would do.
    let zip = write(&[
        ZipEntry::of("evidence.json", manifest.clone()),
        ZipEntry::of(
            "evidence.json.sig",
            fixture.key.sign(&manifest).into_bytes(),
        ),
        ZipEntry::of("raw/trivy.json", br#"{"Results":{}}"#.to_vec()),
    ]);
    let report = verify("evidence.zip", &zip, &fixture.inputs());
    assert_eq!(report.verdict, Verdict::Invalid);
    assert!(
        report
            .checks
            .iter()
            .any(|c| !c.ok && c.name == "raw/trivy.json"),
        "{report:#?}"
    );
}

#[test]
fn one_byte_of_the_archive_flipped_is_seen() {
    let fixture = Fixture::new();
    let (zip, _) = scan_evidence(&fixture.key, br#"{"Results":[]}"#);
    // The first byte of the raw output's data, just past its local header's name (deflated or not).
    let name = b"raw/trivy.json";
    let raw_at = zip
        .windows(name.len())
        .position(|w| w == name)
        .expect("its header")
        + name.len();
    let mut flipped = zip.clone();
    flipped[raw_at + 1] ^= 0x20;
    let report = verify("evidence.zip", &flipped, &fixture.inputs());
    assert_eq!(report.verdict, Verdict::Invalid, "{report:#?}");
    assert!(report.checks[0].detail.contains("altered or is damaged"));
}

#[test]
fn a_manifest_edited_no_longer_verifies() {
    let fixture = Fixture::new();
    let raw = br#"{"Results":[]}"#;
    let (_, manifest) = scan_evidence(&fixture.key, raw);
    let signature = fixture.key.sign(&manifest);
    let mut edited = manifest.clone();
    let at = edited.iter().position(|b| *b == b'1').expect("a version");
    edited[at] = b'2';
    let zip = write(&[
        ZipEntry::of("evidence.json", edited),
        ZipEntry::of("evidence.json.sig", signature.into_bytes()),
        ZipEntry::of("raw/trivy.json", raw.to_vec()),
    ]);
    let report = verify("evidence.zip", &zip, &fixture.inputs());
    assert_eq!(report.verdict, Verdict::Invalid);
    assert!(
        report
            .checks
            .iter()
            .any(|c| !c.ok && c.name == "signature of evidence.json")
    );
}

#[test]
fn a_file_added_or_doubled_is_seen() {
    let fixture = Fixture::new();
    let raw = br#"{"Results":[]}"#;
    let (_, manifest) = scan_evidence(&fixture.key, raw);
    let signed = |extra: ZipEntry| {
        write(&[
            ZipEntry::of("evidence.json", manifest.clone()),
            ZipEntry::of(
                "evidence.json.sig",
                fixture.key.sign(&manifest).into_bytes(),
            ),
            ZipEntry::of("raw/trivy.json", raw.to_vec()),
            extra,
        ])
    };
    let added = verify(
        "e.zip",
        &signed(ZipEntry::of("raw/extra.json", b"{}".to_vec())),
        &fixture.inputs(),
    );
    assert_eq!(added.verdict, Verdict::Invalid);
    assert!(
        added
            .checks
            .iter()
            .any(|c| !c.ok && c.name == "raw/extra.json")
    );
    let doubled = verify(
        "e.zip",
        &signed(ZipEntry::of("raw/trivy.json", b"{}".to_vec())),
        &fixture.inputs(),
    );
    assert_eq!(doubled.verdict, Verdict::Invalid);
    assert!(
        doubled.checks[0].detail.contains("two entries"),
        "{doubled:#?}"
    );
}

/// Where the central directory starts and where its end record does, in an archive `write` made.
fn directory_of(archive: &[u8]) -> (usize, usize) {
    let end = archive.len() - 22;
    assert_eq!(&archive[end..end + 4], b"PK\x05\x06", "an end record");
    let start = u32::from_le_bytes(archive[end + 16..end + 20].try_into().unwrap()) as usize;
    (start, end)
}

/// **What the verifier says is valid is what another tool opens.** This reader walks the local headers;
/// `unzip`, a file manager and every library walk the central directory. Each archive below keeps the signed
/// entries intact at the front — so the manifest, its signature and every digest still hold — and makes the
/// directory say something else.
#[test]
fn a_central_directory_that_names_other_bytes_is_seen() {
    let fixture = Fixture::new();
    let raw = br#"{"Results":[]}"#;
    let (authentic, _) = scan_evidence(&fixture.key, raw);
    assert_eq!(
        verify("e.zip", &authentic, &fixture.inputs()).verdict,
        Verdict::Valid
    );
    let (start, end) = directory_of(&authentic);
    let refused = |archive: &[u8], words: &str| {
        let report = verify("e.zip", archive, &fixture.inputs());
        assert_eq!(report.verdict, Verdict::Invalid, "{words}: {report:#?}");
        assert!(
            report
                .checks
                .iter()
                .any(|c| !c.ok && c.detail.contains(words)),
            "{words}: {report:#?}"
        );
    };

    // The attack: the authentic entries, a few bytes that are no local header — where this reader stops —
    // then a forged archive whole: its entries, and a directory and end record that know only those. Every
    // other tool extracts the forgery. (Without the bytes between, the forged entries are read here too, and
    // refused as doubled or as files the manifest does not list.)
    let forged = write(&[ZipEntry::of(
        "raw/trivy.json",
        br#"{"Results":["forged"]}"#.to_vec(),
    )]);
    let (forged_start, forged_end) = directory_of(&forged);
    let mut hidden = authentic[..start].to_vec();
    hidden.extend_from_slice(b"stop");
    let base = hidden.len();
    hidden.extend_from_slice(&forged);
    // The forged offsets, moved to where the forgery now sits: a directory a real tool would follow.
    let central = base + forged_start;
    let at = central + 42;
    let offset =
        u32::from_le_bytes(hidden[at..at + 4].try_into().unwrap()) + u32::try_from(base).unwrap();
    hidden[at..at + 4].copy_from_slice(&offset.to_le_bytes());
    let at = base + forged_end + 16;
    hidden[at..at + 4].copy_from_slice(&u32::try_from(central).unwrap().to_le_bytes());
    refused(&hidden, "follow the last entry");

    // Bytes that are no entry between the last one and the directory.
    let mut gap = authentic[..start].to_vec();
    gap.extend_from_slice(b"not an entry");
    gap.extend_from_slice(&authentic[start..]);
    refused(&gap, "follow the last entry");

    // The directory points an entry somewhere else.
    let mut moved = authentic.clone();
    moved[start + 42] ^= 0x01;
    refused(&moved, "otherwise than the archive holds it");

    // The directory gives an entry another size: a stored entry would be cut there.
    let mut resized = authentic.clone();
    resized[start + 24] ^= 0x01;
    refused(&resized, "otherwise than the archive holds it");

    // The directory names an entry otherwise.
    let mut renamed = authentic.clone();
    renamed[start + 46] ^= 0x01;
    refused(&renamed, "central directory names");

    // An entry dropped from the directory: verified here, invisible elsewhere.
    let first = 46 + "evidence.json".len();
    let mut dropped = authentic[..start].to_vec();
    dropped.extend_from_slice(&authentic[start + first..]);
    refused(&dropped, "central directory");

    // Bytes after the end record, and a comment declared in it.
    let mut trailing = authentic.clone();
    trailing.extend_from_slice(b"appended");
    refused(&trailing, "follow the end of the archive");
    let mut commented = authentic.clone();
    commented[end + 20] = 8;
    commented.extend_from_slice(b"appended");
    refused(&commented, "follow the end of the archive");

    // The end record cut off.
    refused(&authentic[..end], "cut short");
}

#[test]
fn another_key_is_named_and_refused() {
    let fixture = Fixture::new();
    let (zip, _) = scan_evidence(&fixture.key, b"{}");
    let other = SigningKey::generate().expect("key");
    let report = verify(
        "e.zip",
        &zip,
        &Inputs {
            public_key: Some(other.public().to_pem()),
            ..Inputs::default()
        },
    );
    assert_eq!(report.verdict, Verdict::Invalid);
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.detail.contains(&fixture.key.key_id())),
        "{report:#?}"
    );
}

// ---------------------------------------------------------------------------------------- the project export

#[test]
fn a_project_export_verifies_and_one_changed_byte_does_not() {
    let fixture = Fixture::new();
    let export =
        br#"{"schema":"vectispire-project-export","schema_version":"1.1","issues":[]}"#.to_vec();
    let signature = fixture.key.sign(&export);
    let zip = |json: Vec<u8>| {
        write(&[
            ZipEntry::of("export.json", json),
            ZipEntry::of("export.json.sig", signature.clone().into_bytes()),
        ])
    };
    let valid = verify("p.zip", &zip(export.clone()), &fixture.inputs());
    assert_eq!(
        (valid.kind, valid.verdict),
        (Kind::ProjectExport, Verdict::Valid),
        "{valid:#?}"
    );
    for at in 0..export.len() {
        let mut altered = export.clone();
        altered[at] ^= 0x01;
        assert_ne!(
            verify("p.zip", &zip(altered), &fixture.inputs()).verdict,
            Verdict::Valid,
            "byte {at} altered and accepted"
        );
    }
}

// ---------------------------------------------------------------------------------------------- the dossiers

/// A dossier's parts, as the two routes make them: JSON documents and, for the transparency dossier, SBOMs.
fn dossier_parts() -> Vec<Part> {
    vec![
        Part::json(
            "transparency.json",
            "What the installation runs",
            &serde_json::json!({ "schemaVersion": 19, "database": { "engine": "postgresql" } }),
        )
        .expect("json"),
        Part {
            path: "vectispire-control-plane.cdx.json",
            description: "The control plane's SBOM",
            bytes: br#"{"bomFormat":"CycloneDX","components":[]}"#.to_vec(),
        },
    ]
}

/// The transparency dossier, written by the functions the route calls: manifest, signature, zip.
fn transparency_dossier(key: &SigningKey, parts: &[Part]) -> (Vec<u8>, Vec<u8>) {
    let key_id = key.key_id();
    let manifest = transparency_dossier::manifest(
        &transparency_dossier::Facts {
            generated_at: Instant::utc(2026, 12, 14, 10, 0, 0).expect("instant"),
            generated_by: "reader",
            product_version: "2.0.0",
            commit: Some("0123abc"),
            signing_key_id: &key_id,
        },
        parts,
    )
    .expect("manifest");
    let zip = transparency_dossier::zip(&manifest, &key.sign(&manifest), parts);
    (zip, manifest)
}

/// The audit dossier, likewise.
fn audit_dossier(key: &SigningKey, parts: &[Part]) -> (Vec<u8>, Vec<u8>) {
    let key_id = key.key_id();
    let manifest = audit_dossier::manifest(
        &audit_dossier::Facts {
            period: audit_dossier::Period::parse(Some("2026-05-01"), Some("2026-06-30"))
                .expect("period"),
            generated_at: Instant::utc(2026, 12, 14, 10, 0, 0).expect("instant"),
            generated_by: "auditor",
            product_version: "2.0.0",
            signing_key_id: &key_id,
            audit_chain: serde_json::json!({ "status": "VALID", "entries": 3 }),
            counts: serde_json::json!({ "exceptions": 0 }),
            coverage_source: audit_dossier::COVERAGE_LAST_SCAN,
        },
        parts,
    )
    .expect("manifest");
    let zip = audit_dossier::zip(&manifest, &key.sign(&manifest), parts);
    (zip, manifest)
}

/// The archive of a dossier rebuilt entry by entry, one of them replaced, added or dropped — its CRCs right.
fn rebuilt(zip: &[u8], change: impl Fn(&str, Vec<u8>) -> Option<Vec<u8>>) -> Vec<u8> {
    let entries: Vec<ZipEntry> = entries(zip)
        .expect("a zip")
        .into_iter()
        .filter_map(|(name, bytes)| change(&name, bytes).map(|bytes| ZipEntry::of(&name, bytes)))
        .collect();
    write(&entries)
}

#[test]
fn both_dossiers_verify_and_are_told_apart() {
    let fixture = Fixture::new();
    let parts = dossier_parts();
    for (kind, (zip, _)) in [
        (
            Kind::TransparencyDossier,
            transparency_dossier(&fixture.key, &parts),
        ),
        (Kind::AuditDossier, audit_dossier(&fixture.key, &parts)),
    ] {
        let report = verify("dossier.zip", &zip, &fixture.inputs());
        assert_eq!(
            (report.kind, report.verdict),
            (kind, Verdict::Valid),
            "{report:#?}"
        );
        // The signature, the schema, and each listed file by name.
        for name in [
            "signature of dossier.json",
            "schema",
            "transparency.json",
            "vectispire-control-plane.cdx.json",
        ] {
            assert!(
                report.checks.iter().any(|c| c.ok && c.name == name),
                "{name}: {report:#?}"
            );
        }
        // Asked for the other dossier, it is not what was expected.
        let other = if kind == Kind::AuditDossier {
            Kind::TransparencyDossier
        } else {
            Kind::AuditDossier
        };
        let refused = verify(
            "dossier.zip",
            &zip,
            &Inputs {
                expected: Some(other),
                ..fixture.inputs()
            },
        );
        assert_eq!(refused.verdict, Verdict::Unreadable, "{refused:#?}");
        // Without the key nothing is vouched for.
        let keyless = verify("dossier.zip", &zip, &Inputs::default());
        assert_eq!(keyless.verdict, Verdict::Unreadable, "{keyless:#?}");
    }
}

#[test]
fn the_audit_dossier_s_chain_verdict_is_reported_as_the_installation_s() {
    let fixture = Fixture::new();
    let (zip, _) = audit_dossier(&fixture.key, &dossier_parts());
    let report = verify("dossier.zip", &zip, &fixture.inputs());
    let said = report
        .checks
        .iter()
        .find(|c| c.name == "installation's own verdict")
        .expect("the installation's verdict is named as such");
    assert!(
        said.detail.contains("VALID") && said.detail.contains("not rechecked here"),
        "{said:?}"
    );
    // No chain was verified, and the report does not say one was.
    assert_eq!(report.audit_log, None);
}

#[test]
fn one_byte_of_a_dossier_s_file_or_manifest_changed_is_seen() {
    let fixture = Fixture::new();
    let parts = dossier_parts();
    for (zip, _) in [
        transparency_dossier(&fixture.key, &parts),
        audit_dossier(&fixture.key, &parts),
    ] {
        // Every entry in turn, one byte of it: the manifest and its signature included. `VERIFY.txt` alone is
        // vouched for by nothing — it is a convenience, and the verifier relies on nothing in it.
        for (target, original) in entries(&zip).expect("a zip") {
            if target == "VERIFY.txt" {
                continue;
            }
            for at in [0, original.len() / 2, original.len() - 1] {
                let altered = rebuilt(&zip, |name, mut bytes| {
                    if name == target {
                        bytes[at] ^= 0x01;
                    }
                    Some(bytes)
                });
                let report = verify("dossier.zip", &altered, &fixture.inputs());
                assert_ne!(
                    report.verdict,
                    Verdict::Valid,
                    "byte {at} of {target} altered and accepted: {report:#?}"
                );
            }
        }
        // A listed file altered is named.
        let altered = rebuilt(&zip, |name, bytes| {
            Some(if name == "transparency.json" {
                b"{}".to_vec()
            } else {
                bytes
            })
        });
        let report = verify("dossier.zip", &altered, &fixture.inputs());
        assert_eq!(report.verdict, Verdict::Invalid);
        assert!(
            report
                .checks
                .iter()
                .any(|c| !c.ok && c.name == "transparency.json" && c.detail.contains("altered")),
            "{report:#?}"
        );
    }
}

#[test]
fn a_dossier_with_a_file_dropped_or_added_is_seen() {
    let fixture = Fixture::new();
    let parts = dossier_parts();
    for (zip, _) in [
        transparency_dossier(&fixture.key, &parts),
        audit_dossier(&fixture.key, &parts),
    ] {
        let dropped = rebuilt(&zip, |name, bytes| {
            (name != "vectispire-control-plane.cdx.json").then_some(bytes)
        });
        let report = verify("dossier.zip", &dropped, &fixture.inputs());
        assert_eq!(report.verdict, Verdict::Invalid);
        assert!(
            report.checks.iter().any(|c| !c.ok
                && c.name == "vectispire-control-plane.cdx.json"
                && c.detail.contains("missing")),
            "{report:#?}"
        );

        let mut added: Vec<ZipEntry> = entries(&zip)
            .expect("a zip")
            .into_iter()
            .map(|(name, bytes)| ZipEntry::of(&name, bytes))
            .collect();
        added.push(ZipEntry::of("extra.json", b"{}".to_vec()));
        let report = verify("dossier.zip", &write(&added), &fixture.inputs());
        assert_eq!(report.verdict, Verdict::Invalid);
        assert!(
            report
                .checks
                .iter()
                .any(|c| !c.ok && c.name == "extra.json"),
            "{report:#?}"
        );
    }
}

#[test]
fn a_dossier_signed_by_another_key_or_renamed_to_the_other_schema_is_refused() {
    let fixture = Fixture::new();
    let parts = dossier_parts();
    let (zip, manifest) = transparency_dossier(&fixture.key, &parts);

    // Another installation's key: refused, and the key the document names is said.
    let other = Fixture::new();
    let report = verify("dossier.zip", &zip, &other.inputs());
    assert_eq!(report.verdict, Verdict::Invalid);
    assert!(
        report
            .checks
            .iter()
            .any(|c| !c.ok && c.detail.contains(&fixture.key.key_id())),
        "{report:#?}"
    );

    // The manifest edited to name the audit dossier's schema, its signature left: the signature refuses it.
    let renamed = String::from_utf8(manifest.clone())
        .expect("utf-8")
        .replace(transparency_dossier::SCHEMA, audit_dossier::SCHEMA);
    let altered = rebuilt(&zip, |name, bytes| {
        Some(if name == "dossier.json" {
            renamed.clone().into_bytes()
        } else {
            bytes
        })
    });
    let report = verify("dossier.zip", &altered, &fixture.inputs());
    assert_eq!(
        (report.kind, report.verdict),
        (Kind::AuditDossier, Verdict::Invalid),
        "{report:#?}"
    );

    // A schema nobody knows is not a document this verifier reads — and is not called valid.
    let unknown = String::from_utf8(manifest)
        .expect("utf-8")
        .replace(transparency_dossier::SCHEMA, "vectispire-something-else");
    let signature = fixture.key.sign(unknown.as_bytes());
    let resigned = rebuilt(&zip, |name, bytes| {
        Some(match name {
            "dossier.json" => unknown.clone().into_bytes(),
            "dossier.json.sig" => signature.clone().into_bytes(),
            _ => bytes,
        })
    });
    let report = verify("dossier.zip", &resigned, &fixture.inputs());
    assert_eq!(report.verdict, Verdict::Unreadable, "{report:#?}");
}

// ------------------------------------------------------------------------------------------- the audit chain

fn chain(count: u128) -> Vec<VerifiableEntry> {
    let rows: Vec<VerifiableEntry> = (1..=count)
        .map(|n| VerifiableEntry {
            id: uuid::Uuid::from_u128(n).to_string(),
            entry_hash: None,
            entry: Entry {
                previous_hash: None,
                timestamp: Instant::from_unix_millis(
                    1_765_000_000_000 + i64::try_from(n).expect("a small count") * 1000,
                ),
                operation_type: "LOGIN_SUCCESS".into(),
                resource_id: Some(format!("account-{n}")),
                user_id: Some("alice@example.test".into()),
                ip_address: Some("192.0.2.1".into()),
                user_agent: None,
                description: Some(format!("Signed in, {n}")),
            },
            erased_by: None,
        })
        .collect();
    rebuild_chain(&rows)
}

fn exported(entries: &[VerifiableEntry]) -> Vec<u8> {
    let lines: Vec<AuditLine> = entries
        .iter()
        .map(|e| AuditLine {
            id: uuid::Uuid::parse_str(&e.id).expect("uuid"),
            description: e.entry.description.clone().unwrap_or_default(),
            operation_type: e.entry.operation_type.clone(),
            resource_id: e.entry.resource_id.clone().unwrap_or_default(),
            timestamp: e.entry.timestamp.expect("dated"),
            user_id: e.entry.user_id.clone(),
            ip_address: e.entry.ip_address.clone(),
            user_agent: e.entry.user_agent.clone(),
            previous_hash: e.entry.previous_hash.clone(),
            entry_hash: e.entry_hash.clone(),
            erased_by: e.erased_by.clone(),
        })
        .collect();
    evidence_bundle::audit_lines(&lines).expect("lines")
}

fn anchor(tsa: &Authority, entries: &[VerifiableEntry], id: i64) -> Anchor {
    let heads = audit_anchor::heads(entries);
    let chained_entries = audit_anchor::chained(entries);
    let statement = audit_anchor::statement(&heads, chained_entries);
    let token = tsa.stamp(&audit_anchor::imprint(&statement), None, GEN_TIME);
    Anchor {
        id,
        anchored_at: Instant::from_unix_millis(1_765_700_000_000).expect("instant"),
        chained_entries,
        heads,
        imprint: hex::encode(audit_anchor::imprint(&statement)),
        statement,
        tsa_url: "http://tsa.test/".into(),
        gen_time: "2026-12-14T10:00:00Z".into(),
        token: base64::engine::general_purpose::STANDARD.encode(token),
    }
}

fn anchors(list: Vec<Anchor>) -> Vec<u8> {
    serde_json::to_vec(&AnchorsDocument::of(list)).expect("json")
}

fn with_anchors(fixture: &Fixture, document: Vec<u8>) -> Inputs {
    Inputs {
        anchors: Some(document),
        ..fixture.inputs()
    }
}

#[test]
fn an_anchored_log_verifies_end_to_end() {
    let fixture = Fixture::new();
    let log = chain(6);
    let document = anchors(vec![
        anchor(&fixture.tsa, &log[..3], 1),
        anchor(&fixture.tsa, &log, 2),
    ]);
    let report = verify(
        "audit.jsonl",
        &exported(&log),
        &with_anchors(&fixture, document),
    );
    assert_eq!(
        (report.kind, report.verdict),
        (Kind::AuditLog, Verdict::Valid),
        "{report:#?}"
    );
    assert!(
        report
            .anchors
            .iter()
            .all(|a| a.status == AnchorStatus::Verified)
    );
    assert_eq!(report.audit_log.as_ref().map(|l| l.verified), Some(6));
}

#[test]
fn one_byte_of_a_chain_row_changed_is_the_first_broken_link() {
    let fixture = Fixture::new();
    let log = chain(5);
    let text = exported(&log);
    let at = text
        .windows(b"Signed in, 3".len())
        .position(|w| w == b"Signed in, 3")
        .expect("row 3");
    let mut altered = text.clone();
    altered[at] = b's';
    let report = verify("audit.jsonl", &altered, &fixture.inputs());
    assert_eq!(report.verdict, Verdict::Invalid);
    let link = report.first_broken_link.expect("a broken link");
    assert_eq!((link.position, link.entry), (3, log[2].id.clone()));
}

#[test]
fn a_row_moved_is_seen() {
    let fixture = Fixture::new();
    let mut log = chain(5);
    log.swap(1, 3);
    let report = verify("audit.jsonl", &exported(&log), &fixture.inputs());
    assert_eq!(report.verdict, Verdict::Invalid);
    assert_eq!(report.first_broken_link.map(|l| l.position), Some(2));
}

#[test]
fn a_row_deleted_is_seen() {
    let fixture = Fixture::new();
    let mut log = chain(5);
    log.remove(2);
    let report = verify("audit.jsonl", &exported(&log), &fixture.inputs());
    assert_eq!(report.verdict, Verdict::Invalid);
    let link = report.first_broken_link.expect("broken");
    assert!(link.reason.contains("vanished"), "{link:?}");
}

#[test]
fn the_newest_rows_deleted_after_an_anchor_are_seen() {
    let fixture = Fixture::new();
    let log = chain(5);
    let document = anchors(vec![anchor(&fixture.tsa, &log, 1)]);
    // Without its anchor, a log cut short is a valid log: the reason anchors exist.
    assert_eq!(
        verify("a.jsonl", &exported(&log[..4]), &fixture.inputs()).verdict,
        Verdict::Valid
    );
    let report = verify(
        "a.jsonl",
        &exported(&log[..4]),
        &with_anchors(&fixture, document),
    );
    assert_eq!(report.verdict, Verdict::Invalid);
    assert_eq!(report.anchors[0].status, AnchorStatus::Failed);
}

/// An exported log carries its erasures and their seal: the offline verifier reads the same rule as the
/// control plane, and an entry hidden behind an erasure is seen without it.
#[test]
fn an_entry_hidden_behind_an_erasure_is_seen_offline() {
    use vectispire_domain::audit::{ERASURE_OPERATION, erased_state_seal, sealed};
    let fixture = Fixture::new();
    let mut log = chain(4);
    let erasure = log[3].id.clone();
    log[1].entry.user_id = Some("erased:7".into());
    log[1].entry.ip_address = None;
    log[1].erased_by = Some(erasure.clone());
    log[3].entry.operation_type = ERASURE_OPERATION.wire_name().to_owned();
    log[3].entry.description = Some(sealed(
        "Account deleted: erased:7",
        &erased_state_seal(&log),
        255,
    ));
    // The seal is taken over content, not links: re-linking the log after it leaves it true.
    let log = rebuild_chain(&log);
    let report = verify(
        "a.jsonl",
        &exported(&log),
        &with_anchors(&fixture, anchors(vec![])),
    );
    assert_eq!(report.verdict, Verdict::Valid, "{report:#?}");

    let mut hidden = log.clone();
    hidden[0].entry.description = Some("nothing happened".into());
    hidden[0].erased_by = Some(erasure);
    let report = verify(
        "a.jsonl",
        &exported(&hidden),
        &with_anchors(&fixture, anchors(vec![])),
    );
    assert_eq!(report.verdict, Verdict::Invalid, "{report:#?}");
    assert!(
        report
            .first_broken_link
            .is_some_and(|link| link.reason.contains("no longer what it sealed")),
    );
}

#[test]
fn a_chain_rewritten_whole_is_seen_by_its_anchor() {
    let fixture = Fixture::new();
    let log = chain(4);
    let document = anchors(vec![anchor(&fixture.tsa, &log, 1)]);
    let mut rewritten = log.clone();
    rewritten[1].entry.description = Some("nothing happened".into());
    let rewritten = rebuild_chain(&rewritten);
    let report = verify(
        "a.jsonl",
        &exported(&rewritten),
        &with_anchors(&fixture, document),
    );
    assert_eq!(report.verdict, Verdict::Invalid, "{report:#?}");
    assert!(report.first_broken_link.is_none(), "the chain itself holds");
}

#[test]
fn a_forged_anchor_is_seen() {
    let fixture = Fixture::new();
    let log = chain(4);
    // Stamped by an authority the auditor did not pin.
    let forger = Authority::new("Fixture").expect("forger");
    let report = verify(
        "a.jsonl",
        &exported(&log),
        &with_anchors(&fixture, anchors(vec![anchor(&forger, &log, 1)])),
    );
    assert_eq!(report.verdict, Verdict::Invalid);
    assert!(
        report.anchors[0].detail.contains("not a pinned one"),
        "{report:#?}"
    );
    // A token borrowed from another statement.
    let mut borrowed = anchor(&fixture.tsa, &log, 1);
    borrowed.token = anchor(&fixture.tsa, &log[..2], 2).token;
    let report = verify(
        "a.jsonl",
        &exported(&log),
        &with_anchors(&fixture, anchors(vec![borrowed])),
    );
    assert_eq!(report.verdict, Verdict::Invalid);
    // Its stated time edited.
    let mut redated = anchor(&fixture.tsa, &log, 1);
    redated.gen_time = "2026-01-01T00:00:00Z".into();
    let report = verify(
        "a.jsonl",
        &exported(&log),
        &with_anchors(&fixture, anchors(vec![redated])),
    );
    assert_eq!(report.verdict, Verdict::Invalid);
    // One byte of its token.
    let mut flipped = anchor(&fixture.tsa, &log, 1);
    let mut token = base64::engine::general_purpose::STANDARD
        .decode(&flipped.token)
        .expect("b64");
    let last = token.len() - 3;
    token[last] ^= 0x01;
    flipped.token = base64::engine::general_purpose::STANDARD.encode(token);
    let report = verify(
        "a.jsonl",
        &exported(&log),
        &with_anchors(&fixture, anchors(vec![flipped])),
    );
    assert_eq!(report.verdict, Verdict::Invalid);
}

#[test]
fn an_anchor_without_a_pinned_tsa_is_held_but_not_vouched_for() {
    let fixture = Fixture::new();
    let log = chain(3);
    let inputs = Inputs {
        tsa_certificates: Vec::new(),
        ..with_anchors(&fixture, anchors(vec![anchor(&fixture.tsa, &log, 1)]))
    };
    let report = verify("a.jsonl", &exported(&log), &inputs);
    assert_eq!(report.verdict, Verdict::Valid);
    assert_eq!(report.anchors[0].status, AnchorStatus::Unchecked);
}

// ------------------------------------------------------------------------------------- the evidence bundle

fn bundle(fixture: &Fixture, log: &[VerifiableEntry], anchored: &[Anchor]) -> Vec<u8> {
    let mut bundle = Bundle::default();
    bundle.add(evidence_bundle::AUDIT_LOG, "the audit trail", exported(log));
    bundle.add(
        audit_anchor::SECTION,
        "the anchors",
        anchors(anchored.to_vec()),
    );
    let vex = b"{\"@context\":\"https://openvex.dev/ns\"}".to_vec();
    bundle.add("05_openvex_advisory.json", "VEX", vex.clone());
    bundle.add(
        "05_openvex_advisory.json.sig",
        "its signature",
        fixture.key.sign(&vex).into_bytes(),
    );
    let manifest = bundle.manifest(
        Instant::from_unix_millis(1_765_700_000_000).expect("instant"),
        None,
        true,
        Some(log.len() as u64),
    );
    let manifest = vectispire_kernel::jackson_json::to_jackson_pretty_vec(&manifest).expect("json");
    let signature = fixture.key.sign(&manifest);
    bundle.zip(&manifest, &signature)
}

#[test]
fn an_evidence_bundle_verifies_its_files_its_chain_and_its_anchors() {
    let fixture = Fixture::new();
    let log = chain(4);
    let zip = bundle(&fixture, &log, &[anchor(&fixture.tsa, &log, 1)]);
    let report = verify("bundle.zip", &zip, &fixture.inputs());
    assert_eq!(
        (report.kind, report.verdict),
        (Kind::EvidenceBundle, Verdict::Valid),
        "{report:#?}"
    );
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.ok && c.name == "signature of 05_openvex_advisory.json")
    );
    assert_eq!(report.anchors[0].status, AnchorStatus::Verified);
}

#[test]
fn a_bundle_signed_over_a_broken_chain_still_fails() {
    // The installation's own signature does not make a broken chain whole: the verifier rechecks it.
    let fixture = Fixture::new();
    let mut log = chain(4);
    log[2].entry.user_id = Some("mallory@example.test".into());
    let report = verify(
        "bundle.zip",
        &bundle(&fixture, &log, &[]),
        &fixture.inputs(),
    );
    assert_eq!(report.verdict, Verdict::Invalid);
    assert_eq!(report.first_broken_link.map(|l| l.position), Some(3));
}

// ------------------------------------------------------------------------------- signed checklist archives

fn checklist_zip_with_manifest(
    fixture: &Fixture,
    schema: &str,
    entries: &[(&str, &[u8])],
    extra: Option<(&str, &[u8])>,
) -> Vec<u8> {
    let files: Vec<_> = entries
        .iter()
        .map(|(path, bytes)| {
            serde_json::json!({
                "path": path,
                "size": bytes.len(),
                "sha256": sha256(bytes),
            })
        })
        .collect();
    let manifest = serde_json::to_vec_pretty(&serde_json::json!({
        "schema": schema,
        "signingKeyId": fixture.key.public().key_id(),
        "files": files,
    }))
    .expect("manifest");
    let sig = fixture.key.sign(&manifest);
    let mut all: Vec<ZipEntry> = entries
        .iter()
        .map(|(name, bytes)| ZipEntry::of(*name, bytes.to_vec()))
        .collect();
    all.push(ZipEntry::of("manifest.json", manifest));
    all.push(ZipEntry::of("manifest.json.sig", sig.into_bytes()));
    if let Some((name, bytes)) = extra {
        all.push(ZipEntry::of(name, bytes.to_vec()));
    }
    write(&all)
}

#[test]
fn both_checklist_manifest_archives_verify_and_catch_tampering() {
    use vectispire_domain::checklists::document as checklist_doc;
    let fixture = Fixture::new();
    for (schema, expected_kind) in [
        (checklist_doc::BUNDLE_SCHEMA, Kind::ChecklistBundle),
        (
            checklist_doc::SUGGESTIONS_SCHEMA,
            Kind::ChecklistSuggestions,
        ),
    ] {
        let valid = checklist_zip_with_manifest(&fixture, schema, &[("a.json", b"{}")], None);
        let report = verify("checklist.zip", &valid, &fixture.inputs());
        assert_eq!(
            (report.kind, report.verdict),
            (expected_kind, Verdict::Valid),
            "{report:#?}"
        );

        let altered = checklist_zip_with_manifest(
            &fixture,
            schema,
            &[("a.json", b"{}")],
            Some(("extra", b"x")),
        );
        let report = verify("checklist.zip", &altered, &fixture.inputs());
        assert_eq!(report.verdict, Verdict::Invalid, "extra file must fail");

        let mut tampered = entries(&valid).expect("entries");
        for (name, bytes) in &mut tampered {
            if name == "a.json" {
                *bytes = b"[]".to_vec();
            }
        }
        let wrong_bytes = write(
            &tampered
                .into_iter()
                .map(|(name, bytes)| ZipEntry::of(name, bytes))
                .collect::<Vec<_>>(),
        );
        let report = verify("checklist.zip", &wrong_bytes, &fixture.inputs());
        assert_eq!(report.verdict, Verdict::Invalid, "altered byte must fail");
    }
}

#[test]
fn a_signed_checklist_document_verifies_both_signatures_and_refuses_extras() {
    use vectispire_domain::checklists::document as checklist_doc;
    let fixture = Fixture::new();
    let xlsx = b"fake-workbook-bytes";
    let stmt = br#"{"status":"signed_off"}"#;
    let xlsx_sig = fixture.key.sign(xlsx);
    let stmt_sig = fixture.key.sign(stmt);
    let build = |entries: &[(&str, &[u8])]| {
        let all: Vec<ZipEntry> = entries
            .iter()
            .map(|(name, bytes)| ZipEntry::of(*name, bytes.to_vec()))
            .collect();
        write(&all)
    };
    let valid = build(&[
        (checklist_doc::WORKBOOK, xlsx.as_slice()),
        (checklist_doc::STATEMENT, stmt.as_slice()),
        (checklist_doc::WORKBOOK_SIGNATURE, xlsx_sig.as_bytes()),
        (checklist_doc::STATEMENT_SIGNATURE, stmt_sig.as_bytes()),
    ]);
    let report = verify("doc.zip", &valid, &fixture.inputs());
    assert_eq!(
        (report.kind, report.verdict),
        (Kind::ChecklistDocument, Verdict::Valid),
        "{report:#?}"
    );

    let extra = build(&[
        (checklist_doc::WORKBOOK, xlsx.as_slice()),
        (checklist_doc::STATEMENT, stmt.as_slice()),
        (checklist_doc::WORKBOOK_SIGNATURE, xlsx_sig.as_bytes()),
        (checklist_doc::STATEMENT_SIGNATURE, stmt_sig.as_bytes()),
        ("smuggled.txt", b"extra".as_slice()),
    ]);
    assert_eq!(
        verify("doc.zip", &extra, &fixture.inputs()).verdict,
        Verdict::Invalid
    );

    let bad_stmt = build(&[
        (checklist_doc::WORKBOOK, xlsx.as_slice()),
        (
            checklist_doc::STATEMENT,
            br#"{"status":"draft"}"#.as_slice(),
        ),
        (checklist_doc::WORKBOOK_SIGNATURE, xlsx_sig.as_bytes()),
        (checklist_doc::STATEMENT_SIGNATURE, stmt_sig.as_bytes()),
    ]);
    assert_eq!(
        verify("doc.zip", &bad_stmt, &fixture.inputs()).verdict,
        Verdict::Invalid
    );
}

// --------------------------------------------------------------------------------------- the command line

#[test]
fn the_exit_codes_tell_valid_invalid_unreadable_and_usage_apart() {
    let fixture = Fixture::new();
    let dir = std::env::temp_dir().join(format!("vectispire-verify-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let path = |name: &str| dir.join(name).to_string_lossy().into_owned();
    let (zip, _) = scan_evidence(&fixture.key, b"{}");
    std::fs::write(path("valid.zip"), &zip).expect("write");
    let mut altered = zip.clone();
    let at = altered.len() / 3;
    altered[at] ^= 0xFF;
    std::fs::write(path("altered.zip"), &altered).expect("write");
    std::fs::write(path("key.pem"), fixture.key.public().to_pem()).expect("write");
    std::fs::write(path("notes.txt"), b"nothing signed here").expect("write");
    let run = |args: &[&str]| {
        let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = vectispire_verify::cli::run(&args, &mut out, &mut err);
        (code, String::from_utf8_lossy(&out).into_owned())
    };
    let key = path("key.pem");
    assert_eq!(run(&[&path("valid.zip"), "--key", &key]).0, 0);
    assert_eq!(run(&[&path("altered.zip"), "--key", &key]).0, 1);
    assert_eq!(run(&[&path("notes.txt"), "--key", &key]).0, 2);
    assert_eq!(run(&[&path("missing.zip"), "--key", &key]).0, 2);
    assert_eq!(
        run(&[&path("valid.zip")]).0,
        2,
        "a signed document without the key"
    );
    assert_eq!(
        run(&[
            &path("valid.zip"),
            "--key",
            &key,
            "--kind",
            "project-export"
        ])
        .0,
        2
    );
    let (dossier, _) = transparency_dossier(&fixture.key, &dossier_parts());
    std::fs::write(path("dossier.zip"), &dossier).expect("write");
    let named = |kind: &str| run(&[&path("dossier.zip"), "--key", &key, "--kind", kind]).0;
    assert_eq!(named("transparency-dossier"), 0);
    assert_eq!(named("audit-dossier"), 2);
    assert_eq!(run(&["--frobnicate"]).0, 64);
    assert_eq!(run(&[]).0, 64);
    let (code, json) = run(&[&path("valid.zip"), "--key", &key, "--json"]);
    assert_eq!(code, 0);
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("json");
    assert_eq!(parsed["verdict"], "valid");
    assert_eq!(parsed["kind"], "scan-evidence");
    let (_, human) = run(&[&path("altered.zip"), "--key", &key]);
    assert!(human.ends_with("INVALID\n"), "{human}");
    let _ = std::fs::remove_dir_all(&dir);
}
