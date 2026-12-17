//! Golden values the JVM computed for the configuration modules — pasted from `java vectispire-rust/parity/…`
//! (OpenJDK 25.0.4), never derived from the Rust formulas they check.

use vectispire_domain::report_plugins::ReportPluginManifestExt;
use vectispire_domain::rule_set::{AcceptedSet, UploadRequest, UploadedFile};

type Upload = &'static [(&'static str, &'static str)];
type Accepted = (
    &'static [&'static str],
    &'static str,
    &'static [&'static str],
    i64,
);

/// Uploads read, renamed, hashed and counted by the JVM: `parity/RuleSets.java`, which copies
/// `RuleSet.accept`, `ruleIdsIn`, `ruleIdsOf` and `contentHash`.
// Pasted from `java vectispire-rust/parity/RuleSets.java` (OpenJDK 25.0.4).
const RULE_SETS: &[(Upload, Result<Accepted, &str>)] = &[
    (
        &[(
            "java/sqli.yaml",
            "rules:\u{a}  - id: java.sqli\u{a}    pattern: x\u{a}",
        )],
        Ok((
            &["rule-0001.yaml"],
            "89852dc332becdbdd640866585f1f2ec984403c681d78ae76e164624024ed305",
            &["java.sqli"],
            40,
        )),
    ),
    (
        &[
            (
                "a.yml",
                "rules:\u{a}- id: \"quoted.one\"\u{a}- id: 'single/slash'\u{a}  - id:tight\u{a}",
            ),
            (
                "B.YAML",
                "rules:\u{d}\u{a}  - id: crlf.rule\u{d}\u{a}  - id: quoted.one\u{a}",
            ),
        ],
        Ok((
            &["rule-0001.yaml", "rule-0002.yaml"],
            "3f82cf7b79e16130b0fa155d7be9a081b5843388bfa9b2c5fa3c61aacc4cc8f9",
            &["quoted.one", "single/slash", "tight", "crlf.rule"],
            106,
        )),
    ),
    (
        &[(
            "x.yaml",
            "\u{9}-\u{9}id:\u{9}tabs\u{b}\u{a} - id: bad id\u{a} - id: ok-\u{e9}\u{a}  -  id: \"half\u{a} id: dash-_./ok   \u{a}",
        )],
        Ok((
            &["rule-0001.yaml"],
            "fd684381374a2fd93d158200af79d364e4c1ba64280d175292bfa078d49bbc0b",
            &["tabs", "half", "dash-_./ok"],
            74,
        )),
    ),
    (
        &[(
            "unicode.yaml",
            "# r\u{e8}gles \u{2014} na\u{ef}ve \u{65e5}\u{672c}\u{a}rules:\u{a}  - id: uni.code\u{a}    message: \"\u{2028}\"\u{a}",
        )],
        Ok((
            &["rule-0001.yaml"],
            "44e24f098a5a080d3e64b6468c5e807086a098adc995cc967f63b129711ac850",
            &["uni.code"],
            71,
        )),
    ),
    (
        &[
            ("  padded.yaml  ", "id: one\u{a}"),
            ("second.YML", "- id: two\u{a}- id: one\u{a}"),
        ],
        Ok((
            &["rule-0001.yaml", "rule-0002.yaml"],
            "b1277d697d0268ae2d012e4bb3b5a599863ca335e8132ad817da64206a2cafda",
            &["one", "two"],
            28,
        )),
    ),
    (
        &[("nul.yaml", "a\u{0}b\u{a}- id: nul.rule\u{a}")],
        Ok((
            &["rule-0001.yaml"],
            "e8b5f9d82797469049be8432eb7941eb73277e09fc5a3c52f9da4a06925cd8f8",
            &["nul.rule"],
            19,
        )),
    ),
    (
        &[("sep.yml\u{2028}", "- id: after.separator\u{a}")],
        Ok((
            &["rule-0001.yaml"],
            "b16f69c29aa54154221206a2737a33596adb067b1a49c7687fbd8ac0b1fa1cea",
            &["after.separator"],
            22,
        )),
    ),
    (
        &[("readme.md", "rules: []\u{a}")],
        Err("\"readme.md\" is not a YAML file. Semgrep rules are .yaml or .yml."),
    ),
    (
        &[("", "rules: []\u{a}")],
        Err("\"(unnamed)\" is not a YAML file. Semgrep rules are .yaml or .yml."),
    ),
    (&[("empty.yaml", "")], Err("\"empty.yaml\" is empty.")),
    (
        &[("cr.yaml", "- id: lone\u{d}- id: cr\u{d}")],
        Ok((
            &["rule-0001.yaml"],
            "cc068cbf03ff8d3d361c1db33cfa29eff0a7c179b338bb33fbcaeb2a54242d3c",
            &[],
            20,
        )),
    ),
    (&[], Err("No file was uploaded.")),
];

#[test]
fn an_uploaded_rule_set_is_named_hashed_and_counted_as_the_jvm_does() {
    for (upload, expected) in RULE_SETS {
        let request = UploadRequest {
            name: Some("set".to_owned()),
            files: Some(
                upload
                    .iter()
                    .map(|(name, content)| UploadedFile {
                        name: Some((*name).to_owned()),
                        content: Some((*content).to_owned()),
                    })
                    .collect(),
            ),
            ..UploadRequest::default()
        };
        let accepted = AcceptedSet::try_from(&request);
        match (expected, accepted) {
            (Ok((paths, hash, ids, size)), Ok(set)) => {
                let stored: Vec<&str> = set.files.iter().map(|f| f.path.as_str()).collect();
                assert_eq!(&stored, paths, "{upload:?}");
                assert_eq!(set.content_hash, *hash, "{upload:?}");
                assert_eq!(
                    set.rule_count,
                    i32::try_from(ids.len()).unwrap_or(-1),
                    "{upload:?}"
                );
                let read = vectispire_domain::rule_set::rule_ids_of(&set.files);
                assert_eq!(read, ids.to_vec(), "{upload:?}");
                assert_eq!(set.size_bytes, *size, "{upload:?}");
            }
            (Err(message), Err(refused)) => assert_eq!(refused.to_string(), *message, "{upload:?}"),
            (expected, actual) => panic!("{upload:?}: expected {expected:?}, got {actual:?}"),
        }
    }
}

/// Report plugin manifests normalized and hashed by the JVM: `parity/ReportPlugins.java`, which copies
/// `ReportPluginManifest`'s compact constructor and `digest()`, `PluginSignature`'s and
/// `Digests.sha256Fields`.
// Pasted from `java vectispire-rust/parity/ReportPlugins.java` (OpenJDK 25.0.4).
const REPORT_PLUGINS: &[(&str, &str)] = &[
    (
        r#"{"id":"acme-xlsx","name":"ACME workbook","image":"registry.acme.internal/reports/xlsx@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","export_schema":1,"arguments":["--in","{input}/export.json","--out","{output}/r.xlsx"],"output":"r.xlsx","media_type":"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet","signature":{"identity":"https://github.com/acme/r/.github/workflows/release.yml@refs/tags/v1","issuer":"https://token.actions.githubusercontent.com","public_key":null}}"#,
        "9422c79b47e02c3c21a7c1aeebb04da28ddb3355548a4c43b70e45ae6b6cb702",
    ),
    (
        r#"{"id":"  acme-pdf ","name":" Rapport \u2014 s\u00e9curit\u00e9 ","image":"registry.acme.internal/reports/xlsx@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","export_schema":1,"output":" report.PDF ","media_type":" Application/PDF ","max_output_bytes":1024,"timeout_seconds":300,"signature":{"identity":null,"issuer":null,"public_key":"-----BEGIN PUBLIC KEY-----\r\nMCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\r\n-----END PUBLIC KEY-----\r\n"}}"#,
        "20aeebdffb7bfdf9961afefa454ab13cc7497785d22050792e1ed057e27728d3",
    ),
    (
        r#"{"id":"multi-line","name":"Lines","image":"registry.acme.internal/reports/xlsx@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","export_schema":2,"arguments":["sh","-c","echo a\n\tb"],"output":"out.txt","media_type":"text/plain","max_output_bytes":52428800,"timeout_seconds":10,"signature":{"identity":"me@example.com","issuer":"https://issuer.example","public_key":null}}"#,
        "813b3266ae30dc44202f8cd8d7a54f5b0ec14e0e0ae4dad87998405d96f490a9",
    ),
];

#[test]
fn a_report_plugin_manifest_hashes_as_the_jvm_hashes_it() {
    for (members, digest) in REPORT_PLUGINS {
        let manifest: vectispire_domain::report_plugins::ReportPluginManifest =
            serde_json::from_str(members).unwrap_or_else(|e| panic!("{members}: {e}"));
        assert_eq!(manifest.digest(), *digest, "{members}");
        // Written and read back, the manifest keeps its digest: the stored row hashes to its key.
        let stored = serde_json::to_string(&manifest).unwrap_or_default();
        let read = vectispire_domain::report_plugins::ReportPluginManifest::read(&stored)
            .unwrap_or_else(|e| panic!("{stored}: {e}"));
        assert_eq!(read.digest(), *digest, "{stored}");
    }
}
