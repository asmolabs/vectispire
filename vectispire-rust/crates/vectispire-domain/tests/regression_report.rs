//! A report's package against the JVM (decision 0035 §3): the in-toto statement the platform's key signs, the
//! DSSE envelope written as `provenance.json`, and the package's entries, byte for byte as Java's own
//! `ReportProvenance` and `ReportPackage` write them through the control plane's mapper.
//!
//! The constants below were printed by `parity/ReportPackages.java` (Java's classes compiled from
//! vectispire-common, Jackson 2.22.3, `-Duser.language=en -Duser.country=US`) and pasted unchanged. Its signer is a
//! fixed one — ECDSA is randomized on the JVM — so the envelope carries the statement's base64 and a fixed
//! signature; the zip around the entries is not compared (zlib and miniz_oxide deflate differently).

#![expect(clippy::expect_used)]

use vectispire_domain::checklists::document_zip;
use vectispire_domain::report_package::{
    CLAIM, Export, Output, PAYLOAD_TYPE, Plugin, Predicate, Producer, Project, Provenance,
    Requester, Run, Signer, package,
};
use vectispire_kernel::digest::sha256_hex;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::signing::{DsseEnvelope, DsseSignature};

pub const KEYLESS_STATEMENT: &str = r#"{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"summary.csv","digest":{"sha256":"588da354aaf5a9528aaa0b2e07656c2e3291faa6e13ceb7979f7d0e18b1697cb"}}],"predicateType":"https://vectispire.dev/report-provenance/v1","predicate":{"run":{"id":7,"requestedAt":"2026-06-01T12:00:00.123456Z","startedAt":"2026-06-01T12:00:01Z","exportedAt":"2026-06-01T12:00:02.500Z","finishedAt":"2026-06-01T12:00:09.000001Z"},"project":{"id":12,"name":"Caisse « Été » \"v2\""},"requester":{"accountId":3,"displayName":"Ada Lovelace"},"plugin":{"id":"acme-csv","manifestDigest":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","image":"ghcr.io/acme/reports@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","imageDigest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","signer":{"identity":"https://github.com/acme/reports/.github/workflows/release.yml@refs/tags/v1","issuer":"https://token.actions.githubusercontent.com","publicKeySha256":null}},"export":{"schema":"vectispire-project-export","schemaVersion":"1.1","id":"export-1","sha256":"87c3a83f6b8b6117aa4374f9f279d4d771ad84ba8d06d8355c8bebfc7a0fa6a5","size":38},"output":{"name":"summary.csv","mediaType":"text/csv","sha256":"588da354aaf5a9528aaa0b2e07656c2e3291faa6e13ceb7979f7d0e18b1697cb","size":18},"producer":{"productVersion":"1.0.0","signingKeyId":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"},"claim":"This installation gave this export, of this project, at this instant, to this image, verified as built by this signer, at the request of this account, and these are the bytes the image wrote. It does not claim the document is a true rendering of the export: the export is kept, and rendering it again with the same image checks that."}}"#;
pub const KEYLESS_ENTRY_0_NAME: &str = r#"summary.csv"#;
pub const KEYLESS_ENTRY_0: &str = r#"export_sha256
abc
"#;
pub const KEYLESS_ENTRY_1_NAME: &str = r#"provenance.json"#;
pub const KEYLESS_ENTRY_1: &str = r#"{
  "payloadType" : "application/vnd.in-toto+json",
  "payload" : "eyJfdHlwZSI6Imh0dHBzOi8vaW4tdG90by5pby9TdGF0ZW1lbnQvdjEiLCJzdWJqZWN0IjpbeyJuYW1lIjoic3VtbWFyeS5jc3YiLCJkaWdlc3QiOnsic2hhMjU2IjoiNTg4ZGEzNTRhYWY1YTk1MjhhYWEwYjJlMDc2NTZjMmUzMjkxZmFhNmUxM2NlYjc5NzlmN2QwZTE4YjE2OTdjYiJ9fV0sInByZWRpY2F0ZVR5cGUiOiJodHRwczovL3ZlY3Rpc3BpcmUuZGV2L3JlcG9ydC1wcm92ZW5hbmNlL3YxIiwicHJlZGljYXRlIjp7InJ1biI6eyJpZCI6NywicmVxdWVzdGVkQXQiOiIyMDI2LTA2LTAxVDEyOjAwOjAwLjEyMzQ1NloiLCJzdGFydGVkQXQiOiIyMDI2LTA2LTAxVDEyOjAwOjAxWiIsImV4cG9ydGVkQXQiOiIyMDI2LTA2LTAxVDEyOjAwOjAyLjUwMFoiLCJmaW5pc2hlZEF0IjoiMjAyNi0wNi0wMVQxMjowMDowOS4wMDAwMDFaIn0sInByb2plY3QiOnsiaWQiOjEyLCJuYW1lIjoiQ2Fpc3NlIMKrIMOJdMOpIMK7IFwidjJcIiJ9LCJyZXF1ZXN0ZXIiOnsiYWNjb3VudElkIjozLCJkaXNwbGF5TmFtZSI6IkFkYSBMb3ZlbGFjZSJ9LCJwbHVnaW4iOnsiaWQiOiJhY21lLWNzdiIsIm1hbmlmZXN0RGlnZXN0IjoiY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjYyIsImltYWdlIjoiZ2hjci5pby9hY21lL3JlcG9ydHNAc2hhMjU2OmFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWEiLCJpbWFnZURpZ2VzdCI6InNoYTI1NjphYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhIiwic2lnbmVyIjp7ImlkZW50aXR5IjoiaHR0cHM6Ly9naXRodWIuY29tL2FjbWUvcmVwb3J0cy8uZ2l0aHViL3dvcmtmbG93cy9yZWxlYXNlLnltbEByZWZzL3RhZ3MvdjEiLCJpc3N1ZXIiOiJodHRwczovL3Rva2VuLmFjdGlvbnMuZ2l0aHVidXNlcmNvbnRlbnQuY29tIiwicHVibGljS2V5U2hhMjU2IjpudWxsfX0sImV4cG9ydCI6eyJzY2hlbWEiOiJ2ZWN0aXNwaXJlLXByb2plY3QtZXhwb3J0Iiwic2NoZW1hVmVyc2lvbiI6IjEuMSIsImlkIjoiZXhwb3J0LTEiLCJzaGEyNTYiOiI4N2MzYTgzZjZiOGI2MTE3YWE0Mzc0ZjlmMjc5ZDRkNzcxYWQ4NGJhOGQwNmQ4MzU1YzhiZWJmYzdhMGZhNmE1Iiwic2l6ZSI6Mzh9LCJvdXRwdXQiOnsibmFtZSI6InN1bW1hcnkuY3N2IiwibWVkaWFUeXBlIjoidGV4dC9jc3YiLCJzaGEyNTYiOiI1ODhkYTM1NGFhZjVhOTUyOGFhYTBiMmUwNzY1NmMyZTMyOTFmYWE2ZTEzY2ViNzk3OWY3ZDBlMThiMTY5N2NiIiwic2l6ZSI6MTh9LCJwcm9kdWNlciI6eyJwcm9kdWN0VmVyc2lvbiI6IjEuMC4wIiwic2lnbmluZ0tleUlkIjoiZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZCJ9LCJjbGFpbSI6IlRoaXMgaW5zdGFsbGF0aW9uIGdhdmUgdGhpcyBleHBvcnQsIG9mIHRoaXMgcHJvamVjdCwgYXQgdGhpcyBpbnN0YW50LCB0byB0aGlzIGltYWdlLCB2ZXJpZmllZCBhcyBidWlsdCBieSB0aGlzIHNpZ25lciwgYXQgdGhlIHJlcXVlc3Qgb2YgdGhpcyBhY2NvdW50LCBhbmQgdGhlc2UgYXJlIHRoZSBieXRlcyB0aGUgaW1hZ2Ugd3JvdGUuIEl0IGRvZXMgbm90IGNsYWltIHRoZSBkb2N1bWVudCBpcyBhIHRydWUgcmVuZGVyaW5nIG9mIHRoZSBleHBvcnQ6IHRoZSBleHBvcnQgaXMga2VwdCwgYW5kIHJlbmRlcmluZyBpdCBhZ2FpbiB3aXRoIHRoZSBzYW1lIGltYWdlIGNoZWNrcyB0aGF0LiJ9fQ==",
  "signatures" : [ {
    "keyid" : "fixed-key-id",
    "sig" : "c2lnbmF0dXJl"
  } ]
}"#;
pub const BY_KEY_STATEMENT: &str = r#"{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"summary.txt","digest":{"sha256":"f0d1e226b6333d72f3722c1d8c7c30d99415159dbb15835b57f92365de9f756f"}}],"predicateType":"https://vectispire.dev/report-provenance/v1","predicate":{"run":{"id":8,"requestedAt":"2026-06-01T12:00:00Z","startedAt":"2026-06-01T12:00:00Z","exportedAt":"2026-06-01T12:00:00Z","finishedAt":"2026-06-01T12:00:00Z"},"project":{"id":13,"name":"Payments"},"requester":{"accountId":4,"displayName":null},"plugin":{"id":"acme-text","manifestDigest":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","image":"ghcr.io/acme/reports@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","imageDigest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","signer":{"identity":null,"issuer":null,"publicKeySha256":"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"}},"export":{"schema":"vectispire-project-export","schemaVersion":"1.1","id":"export-2","sha256":"87c3a83f6b8b6117aa4374f9f279d4d771ad84ba8d06d8355c8bebfc7a0fa6a5","size":38},"output":{"name":"summary.txt","mediaType":"text/plain","sha256":"f0d1e226b6333d72f3722c1d8c7c30d99415159dbb15835b57f92365de9f756f","size":22},"producer":{"productVersion":null,"signingKeyId":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"},"claim":"This installation gave this export, of this project, at this instant, to this image, verified as built by this signer, at the request of this account, and these are the bytes the image wrote. It does not claim the document is a true rendering of the export: the export is kept, and rendering it again with the same image checks that."}}"#;
pub const BY_KEY_ENTRY_0_NAME: &str = r#"summary.txt"#;
pub const BY_KEY_ENTRY_0: &str = r#"Checkout: 2 critical.
"#;
pub const BY_KEY_ENTRY_1_NAME: &str = r#"provenance.json"#;
pub const BY_KEY_ENTRY_1: &str = r#"{
  "payloadType" : "application/vnd.in-toto+json",
  "payload" : "eyJfdHlwZSI6Imh0dHBzOi8vaW4tdG90by5pby9TdGF0ZW1lbnQvdjEiLCJzdWJqZWN0IjpbeyJuYW1lIjoic3VtbWFyeS50eHQiLCJkaWdlc3QiOnsic2hhMjU2IjoiZjBkMWUyMjZiNjMzM2Q3MmYzNzIyYzFkOGM3YzMwZDk5NDE1MTU5ZGJiMTU4MzViNTdmOTIzNjVkZTlmNzU2ZiJ9fV0sInByZWRpY2F0ZVR5cGUiOiJodHRwczovL3ZlY3Rpc3BpcmUuZGV2L3JlcG9ydC1wcm92ZW5hbmNlL3YxIiwicHJlZGljYXRlIjp7InJ1biI6eyJpZCI6OCwicmVxdWVzdGVkQXQiOiIyMDI2LTA2LTAxVDEyOjAwOjAwWiIsInN0YXJ0ZWRBdCI6IjIwMjYtMDYtMDFUMTI6MDA6MDBaIiwiZXhwb3J0ZWRBdCI6IjIwMjYtMDYtMDFUMTI6MDA6MDBaIiwiZmluaXNoZWRBdCI6IjIwMjYtMDYtMDFUMTI6MDA6MDBaIn0sInByb2plY3QiOnsiaWQiOjEzLCJuYW1lIjoiUGF5bWVudHMifSwicmVxdWVzdGVyIjp7ImFjY291bnRJZCI6NCwiZGlzcGxheU5hbWUiOm51bGx9LCJwbHVnaW4iOnsiaWQiOiJhY21lLXRleHQiLCJtYW5pZmVzdERpZ2VzdCI6ImVlZWVlZWVlZWVlZWVlZWVlZWVlZWVlZWVlZWVlZWVlZWVlZWVlZWVlZWVlZWVlZWVlZWVlZWVlZWVlZWVlZWUiLCJpbWFnZSI6ImdoY3IuaW8vYWNtZS9yZXBvcnRzQHNoYTI1NjphYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhIiwiaW1hZ2VEaWdlc3QiOiJzaGEyNTY6YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYSIsInNpZ25lciI6eyJpZGVudGl0eSI6bnVsbCwiaXNzdWVyIjpudWxsLCJwdWJsaWNLZXlTaGEyNTYiOiJmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmIn19LCJleHBvcnQiOnsic2NoZW1hIjoidmVjdGlzcGlyZS1wcm9qZWN0LWV4cG9ydCIsInNjaGVtYVZlcnNpb24iOiIxLjEiLCJpZCI6ImV4cG9ydC0yIiwic2hhMjU2IjoiODdjM2E4M2Y2YjhiNjExN2FhNDM3NGY5ZjI3OWQ0ZDc3MWFkODRiYThkMDZkODM1NWM4YmViZmM3YTBmYTZhNSIsInNpemUiOjM4fSwib3V0cHV0Ijp7Im5hbWUiOiJzdW1tYXJ5LnR4dCIsIm1lZGlhVHlwZSI6InRleHQvcGxhaW4iLCJzaGEyNTYiOiJmMGQxZTIyNmI2MzMzZDcyZjM3MjJjMWQ4YzdjMzBkOTk0MTUxNTlkYmIxNTgzNWI1N2Y5MjM2NWRlOWY3NTZmIiwic2l6ZSI6MjJ9LCJwcm9kdWNlciI6eyJwcm9kdWN0VmVyc2lvbiI6bnVsbCwic2lnbmluZ0tleUlkIjoiZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZCJ9LCJjbGFpbSI6IlRoaXMgaW5zdGFsbGF0aW9uIGdhdmUgdGhpcyBleHBvcnQsIG9mIHRoaXMgcHJvamVjdCwgYXQgdGhpcyBpbnN0YW50LCB0byB0aGlzIGltYWdlLCB2ZXJpZmllZCBhcyBidWlsdCBieSB0aGlzIHNpZ25lciwgYXQgdGhlIHJlcXVlc3Qgb2YgdGhpcyBhY2NvdW50LCBhbmQgdGhlc2UgYXJlIHRoZSBieXRlcyB0aGUgaW1hZ2Ugd3JvdGUuIEl0IGRvZXMgbm90IGNsYWltIHRoZSBkb2N1bWVudCBpcyBhIHRydWUgcmVuZGVyaW5nIG9mIHRoZSBleHBvcnQ6IHRoZSBleHBvcnQgaXMga2VwdCwgYW5kIHJlbmRlcmluZyBpdCBhZ2FpbiB3aXRoIHRoZSBzYW1lIGltYWdlIGNoZWNrcyB0aGF0LiJ9fQ==",
  "signatures" : [ {
    "keyid" : "fixed-key-id",
    "sig" : "c2lnbmF0dXJl"
  } ]
}"#;

fn at(text: &str) -> Instant {
    Instant::parse(text).expect("instant")
}

fn fixed_envelope(statement: &[u8]) -> DsseEnvelope {
    use base64::Engine as _;
    DsseEnvelope {
        payload_type: PAYLOAD_TYPE.to_owned(),
        payload: base64::engine::general_purpose::STANDARD.encode(statement),
        signatures: vec![DsseSignature {
            keyid: "fixed-key-id".to_owned(),
            sig: "c2lnbmF0dXJl".to_owned(),
        }],
    }
}

fn check(
    output_name: &str,
    output: &[u8],
    predicate: Predicate,
    statement: &str,
    entries: [(&str, &str); 2],
) {
    let provenance = Provenance::of(predicate);
    let written = provenance.statement().expect("statement");
    assert_eq!(
        String::from_utf8(written.clone()).expect("utf-8"),
        statement
    );
    let packed =
        package(output_name, output, &provenance, &fixed_envelope(&written)).expect("package");
    assert_eq!(packed.sha256, sha256_hex(&packed.content));
    let read = document_zip::entries(&packed.content).expect("entries");
    let read: Vec<(String, String)> = read
        .into_iter()
        .map(|(name, bytes)| (name, String::from_utf8(bytes).expect("utf-8")))
        .collect();
    let expected: Vec<(String, String)> = entries
        .iter()
        .map(|(name, content)| ((*name).to_owned(), (*content).to_owned()))
        .collect();
    assert_eq!(read, expected);
}

const EXPORT: &[u8] = b"{\"schema\":\"vectispire-project-export\"}";
const IMAGE: &str =
    "ghcr.io/acme/reports@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[test]
fn a_keyless_signer_s_statement_envelope_and_entries_are_java_s() {
    let csv = b"export_sha256\nabc\n";
    check(
        "summary.csv",
        csv,
        Predicate {
            run: Run {
                id: 7,
                requested_at: at("2026-06-01T12:00:00.123456Z"),
                started_at: Some(at("2026-06-01T12:00:01Z")),
                exported_at: Some(at("2026-06-01T12:00:02.5Z")),
                finished_at: at("2026-06-01T12:00:09.000001Z"),
            },
            project: Project {
                id: 12,
                name: "Caisse « Été » \"v2\"".to_owned(),
            },
            requester: Requester {
                account_id: 3,
                display_name: Some("Ada Lovelace".to_owned()),
            },
            plugin: Plugin {
                id: "acme-csv".to_owned(),
                manifest_digest: "c".repeat(64),
                image: IMAGE.to_owned(),
                image_digest: format!("sha256:{}", "a".repeat(64)),
                signer: Signer {
                    identity: Some(
                        "https://github.com/acme/reports/.github/workflows/release.yml@refs/tags/v1"
                            .to_owned(),
                    ),
                    issuer: Some("https://token.actions.githubusercontent.com".to_owned()),
                    public_key_sha256: None,
                },
            },
            export: Export {
                schema: "vectispire-project-export".to_owned(),
                schema_version: "1.1".to_owned(),
                id: "export-1".to_owned(),
                sha256: sha256_hex(EXPORT),
                size: 38,
            },
            output: Output {
                name: "summary.csv".to_owned(),
                media_type: "text/csv".to_owned(),
                sha256: sha256_hex(csv),
                size: 18,
            },
            producer: Producer {
                product_version: Some("1.0.0".to_owned()),
                signing_key_id: "d".repeat(64),
            },
            claim: CLAIM,
        },
        KEYLESS_STATEMENT,
        [
            (KEYLESS_ENTRY_0_NAME, KEYLESS_ENTRY_0),
            (KEYLESS_ENTRY_1_NAME, KEYLESS_ENTRY_1),
        ],
    );
}

#[test]
fn a_signer_by_key_and_the_nulls_are_written_as_java_writes_them() {
    let text = b"Checkout: 2 critical.\n";
    let noon = at("2026-06-01T12:00:00Z");
    check(
        "summary.txt",
        text,
        Predicate {
            run: Run {
                id: 8,
                requested_at: noon,
                started_at: Some(noon),
                exported_at: Some(noon),
                finished_at: noon,
            },
            project: Project {
                id: 13,
                name: "Payments".to_owned(),
            },
            requester: Requester {
                account_id: 4,
                display_name: None,
            },
            plugin: Plugin {
                id: "acme-text".to_owned(),
                manifest_digest: "e".repeat(64),
                image: IMAGE.to_owned(),
                image_digest: format!("sha256:{}", "a".repeat(64)),
                signer: Signer {
                    identity: None,
                    issuer: None,
                    public_key_sha256: Some("f".repeat(64)),
                },
            },
            export: Export {
                schema: "vectispire-project-export".to_owned(),
                schema_version: "1.1".to_owned(),
                id: "export-2".to_owned(),
                sha256: sha256_hex(EXPORT),
                size: 38,
            },
            output: Output {
                name: "summary.txt".to_owned(),
                media_type: "text/plain".to_owned(),
                sha256: sha256_hex(text),
                size: 22,
            },
            producer: Producer {
                product_version: None,
                signing_key_id: "d".repeat(64),
            },
            claim: CLAIM,
        },
        BY_KEY_STATEMENT,
        [
            (BY_KEY_ENTRY_0_NAME, BY_KEY_ENTRY_0),
            (BY_KEY_ENTRY_1_NAME, BY_KEY_ENTRY_1),
        ],
    );
}

#[test]
fn a_package_is_refused_for_a_statement_about_another_file() {
    let text = b"Checkout: 2 critical.\n";
    let noon = at("2026-06-01T12:00:00Z");
    let predicate = Predicate {
        run: Run {
            id: 8,
            requested_at: noon,
            started_at: None,
            exported_at: None,
            finished_at: noon,
        },
        project: Project {
            id: 13,
            name: "P".to_owned(),
        },
        requester: Requester {
            account_id: 4,
            display_name: None,
        },
        plugin: Plugin {
            id: "p".to_owned(),
            manifest_digest: "e".repeat(64),
            image: IMAGE.to_owned(),
            image_digest: String::new(),
            signer: Signer {
                identity: None,
                issuer: None,
                public_key_sha256: None,
            },
        },
        export: Export {
            schema: String::new(),
            schema_version: String::new(),
            id: String::new(),
            sha256: String::new(),
            size: 0,
        },
        output: Output {
            name: "summary.txt".to_owned(),
            media_type: "text/plain".to_owned(),
            sha256: sha256_hex(text),
            size: 22,
        },
        producer: Producer {
            product_version: None,
            signing_key_id: String::new(),
        },
        claim: CLAIM,
    };
    let provenance = Provenance::of(predicate);
    let statement = provenance.statement().expect("statement");
    assert!(
        package(
            "summary.txt",
            b"another file",
            &provenance,
            &fixed_envelope(&statement)
        )
        .is_err()
    );
    assert!(
        package(
            "summary.txt",
            text,
            &provenance,
            &fixed_envelope(b"another statement")
        )
        .is_err(),
        "the envelope signs this statement and no other"
    );
    assert!(
        package(
            "summary.txt",
            text,
            &provenance,
            &fixed_envelope(&statement)
        )
        .is_ok()
    );
}
