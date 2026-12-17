//! A checklist's document against the JVM — `parity/Renderer.java` (OpenJDK 25.0.4, vectispire-common's
//! `ChecklistRenderer` and `ChecklistStatement` on Jackson 2.21.5 with `JavaTimeModule`), its output pasted
//! below unchanged; the template is `parity/Checklists.java`'s workbook (`tests/java_parity_checklists.rs`'s
//! `WORKBOOK_BASE64`, the same bytes: its SHA-256 is the statement's `sourceSha256`).
//!
//! **`checklist.json` byte for byte**: the statement the JVM wrote with `writerWithDefaultPrettyPrinter` reads
//! here and is written back to the same bytes — the members, their order, the `null`s, the instants, the
//! pretty printer. **The workbook entry by entry**: every part of the package the JVM rendered has the same
//! content here — the checklist sheet with its cells spliced, the content types, the relationships, the
//! workbook part and the added `Evidence` sheet. The archive around them is not compared: zlib's deflate and
//! miniz_oxide's are different, equally valid streams (`checklists::document_zip`).

#![allow(clippy::expect_used, clippy::unwrap_used)]

use base64::Engine as _;
use vectispire_domain::checklists::layout::AnswerWordsExt;
use vectispire_domain::checklists::layout::{AnswerWords, Proposal};
use vectispire_domain::checklists::render::render;
use vectispire_domain::checklists::statement::Statement;
use vectispire_domain::checklists::workbook::Workbook;
use vectispire_kernel::jackson_json::to_jackson_pretty_vec;

const WORKBOOK_BASE64: &str = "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";

pub const STATEMENT_JSON: &str = "{\u{a}  \"form\" : 2,\u{a}  \"status\" : \"signed_off\",\u{a}  \"signed\" : true,\u{a}  \"project\" : {\u{a}    \"id\" : 7,\u{a}    \"name\" : \"Payments \u{2014} \u{e9}t\u{e9}\"\u{a}  },\u{a}  \"revision\" : 3,\u{a}  \"template\" : {\u{a}    \"slug\" : \"release\",\u{a}    \"name\" : \"Release checklist\",\u{a}    \"version\" : 2,\u{a}    \"label\" : \"v2 (2026)\",\u{a}    \"sourceSha256\" : \"f80004591ded9c295dd1d4d12250a02c2dfcdcd08d6697ff58af0ead632c0762\"\u{a}  },\u{a}  \"header\" : {\u{a}    \"product\" : \"Payments \u{2014} \u{e9}t\u{e9}\",\u{a}    \"author\" : \"alice\",\u{a}    \"date\" : \"2026-06-01T12:00:00Z\"\u{a}  },\u{a}  \"opened\" : {\u{a}    \"by\" : \"alice\",\u{a}    \"at\" : \"2026-05-02T08:00:00Z\"\u{a}  },\u{a}  \"submitted\" : {\u{a}    \"by\" : \"bob\",\u{a}    \"at\" : \"2026-05-03T09:30:15.123456Z\"\u{a}  },\u{a}  \"signedOff\" : {\u{a}    \"by\" : \"erin\",\u{a}    \"at\" : \"2026-06-01T12:00:00Z\"\u{a}  },\u{a}  \"fourEyesRequired\" : true,\u{a}  \"productVersion\" : \"1.0.0\",\u{a}  \"producedAt\" : \"2026-06-01T12:00:00Z\",\u{a}  \"lines\" : [ {\u{a}    \"itemId\" : 100,\u{a}    \"key\" : \"text:6fdeb390bf9766a51308a9ab57b1f281403cfbefc11149ff7189176961613719\",\u{a}    \"position\" : 1,\u{a}    \"row\" : 7,\u{a}    \"domain\" : \"Identity\",\u{a}    \"objective\" : \"1. Accounts are personal\",\u{a}    \"control\" : \"Every account belongs to one named person.\",\u{a}    \"contact\" : \"Security officer\",\u{a}    \"kpi\" : \"\",\u{a}    \"contentDigest\" : \"5c7c098b75e428de13d39de5bf6fe788c25e362c46c342b2caa399f2b7dbbd15\",\u{a}    \"evidenceRequired\" : \"none\",\u{a}    \"evidenceValidityMonths\" : null,\u{a}    \"answer\" : {\u{a}      \"id\" : 10,\u{a}      \"value\" : \"yes\",\u{a}      \"word\" : \"Done\",\u{a}      \"comment\" : \"Directory checked\",\u{a}      \"answeredBy\" : \"alice\",\u{a}      \"answeredByKind\" : \"person\",\u{a}      \"answeredAt\" : \"2026-05-03T09:30:15.123456Z\",\u{a}      \"carriedFrom\" : null,\u{a}      \"carriedBy\" : null,\u{a}      \"carriedAt\" : null,\u{a}      \"needsConfirmation\" : false,\u{a}      \"withdrawn\" : false\u{a}    },\u{a}    \"history\" : [ {\u{a}      \"id\" : 10,\u{a}      \"value\" : \"yes\",\u{a}      \"word\" : \"Done\",\u{a}      \"comment\" : \"Directory checked\",\u{a}      \"answeredBy\" : \"alice\",\u{a}      \"answeredByKind\" : \"person\",\u{a}      \"answeredAt\" : \"2026-05-03T09:30:15.123456Z\",\u{a}      \"carriedFrom\" : null,\u{a}      \"carriedBy\" : null,\u{a}      \"carriedAt\" : null,\u{a}      \"needsConfirmation\" : false,\u{a}      \"withdrawn\" : false\u{a}    } ],\u{a}    \"measurement\" : null,\u{a}    \"reconciliation\" : \"not_measured_here\",\u{a}    \"evidence\" : [ {\u{a}      \"id\" : 1,\u{a}      \"kind\" : \"file\",\u{a}      \"link\" : null,\u{a}      \"fileName\" : \"report.pdf\",\u{a}      \"mediaType\" : \"application/pdf\",\u{a}      \"size\" : 1234,\u{a}      \"sha256\" : \"aa\",\u{a}      \"performedOn\" : \"2026-05-01\",\u{a}      \"validUntil\" : \"2027-05-01\",\u{a}      \"addedBy\" : \"alice\",\u{a}      \"addedAt\" : \"2026-05-03T09:30:15.123456Z\",\u{a}      \"withdrawnBy\" : null,\u{a}      \"withdrawnAt\" : null\u{a}    }, {\u{a}      \"id\" : 2,\u{a}      \"kind\" : \"link\",\u{a}      \"link\" : \"https://wiki.example/x\",\u{a}      \"fileName\" : null,\u{a}      \"mediaType\" : null,\u{a}      \"size\" : null,\u{a}      \"sha256\" : null,\u{a}      \"performedOn\" : \"2026-04-01\",\u{a}      \"validUntil\" : null,\u{a}      \"addedBy\" : \"alice\",\u{a}      \"addedAt\" : \"2026-05-03T09:30:15.123456Z\",\u{a}      \"withdrawnBy\" : null,\u{a}      \"withdrawnAt\" : null\u{a}    }, {\u{a}      \"id\" : 3,\u{a}      \"kind\" : \"link\",\u{a}      \"link\" : \"https://old.example\",\u{a}      \"fileName\" : null,\u{a}      \"mediaType\" : null,\u{a}      \"size\" : null,\u{a}      \"sha256\" : null,\u{a}      \"performedOn\" : \"2026-03-01\",\u{a}      \"validUntil\" : null,\u{a}      \"addedBy\" : \"alice\",\u{a}      \"addedAt\" : \"2026-05-03T09:30:15.123456Z\",\u{a}      \"withdrawnBy\" : \"bob\",\u{a}      \"withdrawnAt\" : \"2026-06-01T12:00:00Z\"\u{a}    } ]\u{a}  }, {\u{a}    \"itemId\" : 101,\u{a}    \"key\" : \"text:fe131e1113cd3fd8222ba657da59d20ae6282b519d39394f6a052d71b2a6a506\",\u{a}    \"position\" : 2,\u{a}    \"row\" : 8,\u{a}    \"domain\" : \"Identity\",\u{a}    \"objective\" : \"1. Accounts are personal\",\u{a}    \"control\" : \"Shared accounts are disabled.\",\u{a}    \"contact\" : \"Security officer\",\u{a}    \"kpi\" : \"No shared account in the directory\",\u{a}    \"contentDigest\" : \"08bf954c6bd59e20c5410e1012061037f7daef9e3dca8938b0dd3d2884901ced\",\u{a}    \"evidenceRequired\" : \"none\",\u{a}    \"evidenceValidityMonths\" : null,\u{a}    \"answer\" : {\u{a}      \"id\" : 11,\u{a}      \"value\" : \"no\",\u{a}      \"word\" : \"Not done\",\u{a}      \"comment\" : \"Pending <review> & \\\"sign\\\"\\nsecond line\",\u{a}      \"answeredBy\" : \"bob\",\u{a}      \"answeredByKind\" : \"person\",\u{a}      \"answeredAt\" : \"2026-05-03T09:30:15.123456Z\",\u{a}      \"carriedFrom\" : null,\u{a}      \"carriedBy\" : null,\u{a}      \"carriedAt\" : null,\u{a}      \"needsConfirmation\" : false,\u{a}      \"withdrawn\" : false\u{a}    },\u{a}    \"history\" : [ {\u{a}      \"id\" : 11,\u{a}      \"value\" : \"no\",\u{a}      \"word\" : \"Not done\",\u{a}      \"comment\" : \"Pending <review> & \\\"sign\\\"\\nsecond line\",\u{a}      \"answeredBy\" : \"bob\",\u{a}      \"answeredByKind\" : \"person\",\u{a}      \"answeredAt\" : \"2026-05-03T09:30:15.123456Z\",\u{a}      \"carriedFrom\" : null,\u{a}      \"carriedBy\" : null,\u{a}      \"carriedAt\" : null,\u{a}      \"needsConfirmation\" : false,\u{a}      \"withdrawn\" : false\u{a}    } ],\u{a}    \"measurement\" : null,\u{a}    \"reconciliation\" : \"not_measured_here\",\u{a}    \"evidence\" : [ ]\u{a}  }, {\u{a}    \"itemId\" : 102,\u{a}    \"key\" : \"text:cd36bbedf0f51daf1e4807dc602a097c7e734490ce82678694d6760a5c210d69\",\u{a}    \"position\" : 3,\u{a}    \"row\" : 9,\u{a}    \"domain\" : \"Identity\",\u{a}    \"objective\" : \"2. Sessions expire\",\u{a}    \"control\" : \"Idle sessions close after 15 minutes.\",\u{a}    \"contact\" : \"Development lead\",\u{a}    \"kpi\" : \"\",\u{a}    \"contentDigest\" : \"b7cd5e1ae1036caa60d3a4d60df89856ebd6d5899ee216dbbcf549f3c504d347\",\u{a}    \"evidenceRequired\" : \"none\",\u{a}    \"evidenceValidityMonths\" : null,\u{a}    \"answer\" : null,\u{a}    \"history\" : [ ],\u{a}    \"measurement\" : {\u{a}      \"purpose\" : \"sign_off\",\u{a}      \"ruleKind\" : \"coverage\",\u{a}      \"ruleDigest\" : \"d2\",\u{a}      \"rule\" : \"{}\",\u{a}      \"outcome\" : \"no_data\",\u{a}      \"reason\" : \"never_scanned\",\u{a}      \"asOf\" : null,\u{a}      \"computedAt\" : \"2026-06-01T12:00:00Z\",\u{a}      \"summary\" : \"nothing measured\",\u{a}      \"evidenceDigest\" : \"e2\",\u{a}      \"evidence\" : \"{}\"\u{a}    },\u{a}    \"reconciliation\" : \"declared_not_measured\",\u{a}    \"evidence\" : [ ]\u{a}  }, {\u{a}    \"itemId\" : 103,\u{a}    \"key\" : \"text:66a3fca2563b9140f0d486cd4c77a7d9e05364a773a326653e74db18bac5d448\",\u{a}    \"position\" : 4,\u{a}    \"row\" : 10,\u{a}    \"domain\" : \"Supply chain\",\u{a}    \"objective\" : \"3. Dependencies are known\",\u{a}    \"control\" : \"Every build publishes an SBOM.\",\u{a}    \"contact\" : \"Development lead\",\u{a}    \"kpi\" : \"SBOM on every release\",\u{a}    \"contentDigest\" : \"d5ea831c86cd1b67dbf2dac76f9a70795548c35888b38ff29a4874364ab416f1\",\u{a}    \"evidenceRequired\" : \"none\",\u{a}    \"evidenceValidityMonths\" : null,\u{a}    \"answer\" : {\u{a}      \"id\" : 13,\u{a}      \"value\" : \"yes\",\u{a}      \"word\" : \"Done\",\u{a}      \"comment\" : null,\u{a}      \"answeredBy\" : \"Vectispire\",\u{a}      \"answeredByKind\" : \"system\",\u{a}      \"answeredAt\" : \"2026-05-03T09:30:15.123456Z\",\u{a}      \"carriedFrom\" : null,\u{a}      \"carriedBy\" : null,\u{a}      \"carriedAt\" : null,\u{a}      \"needsConfirmation\" : false,\u{a}      \"withdrawn\" : false\u{a}    },\u{a}    \"history\" : [ {\u{a}      \"id\" : 13,\u{a}      \"value\" : \"yes\",\u{a}      \"word\" : \"Done\",\u{a}      \"comment\" : null,\u{a}      \"answeredBy\" : \"Vectispire\",\u{a}      \"answeredByKind\" : \"system\",\u{a}      \"answeredAt\" : \"2026-05-03T09:30:15.123456Z\",\u{a}      \"carriedFrom\" : null,\u{a}      \"carriedBy\" : null,\u{a}      \"carriedAt\" : null,\u{a}      \"needsConfirmation\" : false,\u{a}      \"withdrawn\" : false\u{a}    } ],\u{a}    \"measurement\" : {\u{a}      \"purpose\" : \"sign_off\",\u{a}      \"ruleKind\" : \"sbom_published\",\u{a}      \"ruleDigest\" : \"d1\",\u{a}      \"rule\" : \"{\\\"kind\\\":\\\"sbom_published\\\"}\",\u{a}      \"outcome\" : \"satisfied\",\u{a}      \"reason\" : null,\u{a}      \"asOf\" : \"2026-05-03T09:30:15.123456Z\",\u{a}      \"computedAt\" : \"2026-06-01T12:00:00Z\",\u{a}      \"summary\" : \"2 repositories publish an SBOM\",\u{a}      \"evidenceDigest\" : \"e1\",\u{a}      \"evidence\" : \"{}\"\u{a}    },\u{a}    \"reconciliation\" : \"declared_not_measured\",\u{a}    \"evidence\" : [ ]\u{a}  }, {\u{a}    \"itemId\" : 104,\u{a}    \"key\" : \"text:62f5be9ea2743686147e8b5e22ebc9760581c73cbe89c62608ef11533775618e\",\u{a}    \"position\" : 5,\u{a}    \"row\" : 11,\u{a}    \"domain\" : \"Supply chain\",\u{a}    \"objective\" : \"3. Dependencies are known\",\u{a}    \"control\" : \"Licences are \u{a0} reviewed\u{200b}.\",\u{a}    \"contact\" : \"Development lead\",\u{a}    \"kpi\" : \"\",\u{a}    \"contentDigest\" : \"4e8c4956bd782cbe1bc4d48cce28c0729dbe2d193ff1c76cac7e0f857ad8f7ac\",\u{a}    \"evidenceRequired\" : \"none\",\u{a}    \"evidenceValidityMonths\" : null,\u{a}    \"answer\" : {\u{a}      \"id\" : 14,\u{a}      \"value\" : \"yes\",\u{a}      \"word\" : \"Done\",\u{a}      \"comment\" : \"  \",\u{a}      \"answeredBy\" : \"carol\",\u{a}      \"answeredByKind\" : \"person\",\u{a}      \"answeredAt\" : \"2026-05-03T09:30:15.123456Z\",\u{a}      \"carriedFrom\" : 4,\u{a}      \"carriedBy\" : \"dave\",\u{a}      \"carriedAt\" : \"2026-05-02T08:00:00Z\",\u{a}      \"needsConfirmation\" : true,\u{a}      \"withdrawn\" : false\u{a}    },\u{a}    \"history\" : [ {\u{a}      \"id\" : 14,\u{a}      \"value\" : \"yes\",\u{a}      \"word\" : \"Done\",\u{a}      \"comment\" : \"  \",\u{a}      \"answeredBy\" : \"carol\",\u{a}      \"answeredByKind\" : \"person\",\u{a}      \"answeredAt\" : \"2026-05-03T09:30:15.123456Z\",\u{a}      \"carriedFrom\" : 4,\u{a}      \"carriedBy\" : \"dave\",\u{a}      \"carriedAt\" : \"2026-05-02T08:00:00Z\",\u{a}      \"needsConfirmation\" : true,\u{a}      \"withdrawn\" : false\u{a}    } ],\u{a}    \"measurement\" : null,\u{a}    \"reconciliation\" : \"not_measured_here\",\u{a}    \"evidence\" : [ ]\u{a}  } ]\u{a}}";
// ChecklistRenderer.render: name, SHA-256 of the content, stored
pub const RENDERED: &[(&str, &str, bool)] = &[
    (
        "[Content_Types].xml",
        "7867ba0ab49e039961594e14bb542e83e649b1197fe83bea910752a114474ab5",
        false,
    ),
    (
        "_rels/.rels",
        "0b3936235a1f7b4ea68da3a54b7748f7f03f10be6cc5f25e5a3ffaca5039bfc5",
        false,
    ),
    (
        "xl/workbook.xml",
        "e8a929b6dedb382d2a05c8bcc21f521eaeeb017f785867df8bab768249c5730a",
        false,
    ),
    (
        "xl/_rels/workbook.xml.rels",
        "d626a79bedf2eacda92023478fe545ac55d153b61f1c6cf63f61914818511d33",
        false,
    ),
    (
        "xl/sharedStrings.xml",
        "a9aca3420878dd8de525f27f6c9c0d422343977372570d30e52caef22ca817ec",
        false,
    ),
    (
        "xl/worksheets/sheet1.xml",
        "6b471dbfa36a5f27c2c5dc99ef30dbf636c283728159c8cda8c9ca3106225d42",
        false,
    ),
    (
        "xl/worksheets/sheet2.xml",
        "70e299304e0be1385eda0e83bc8177e2d70141d077c70e74d8779958d40e9be3",
        false,
    ),
    (
        "xl/worksheets/sheet3.xml",
        "56fa1da21994f4090bdaf5400b05510f1c9162e20c6641da1fb46eddf46a3874",
        false,
    ),
    (
        "xl/worksheets/sheet4.xml",
        "a33bd8388cddfc4c9c626a974dd55fe9a1ad0d105272ea6df87f7106152ab2e9",
        false,
    ),
];

fn statement() -> Statement {
    serde_json::from_str(STATEMENT_JSON).expect("the JVM's statement reads")
}

#[test]
fn the_statement_is_written_back_to_the_jvms_bytes() {
    let written = to_jackson_pretty_vec(&statement()).unwrap();
    assert_eq!(String::from_utf8(written).unwrap(), STATEMENT_JSON);
}

#[test]
fn every_part_of_the_rendered_workbook_is_the_jvms() {
    let template = base64::engine::general_purpose::STANDARD
        .decode(WORKBOOK_BASE64)
        .unwrap();
    let workbook = Workbook::read(&template, 10 * 1024 * 1024).unwrap();
    let layout = Proposal::of(&workbook)
        .confirm(AnswerWords::new(Some("Done"), Some("Not done"), None).unwrap())
        .unwrap();
    let rendered = render(&template, &layout, &statement()).expect("rendered");
    let entries = Workbook::entries(&rendered, 10 * 1024 * 1024).unwrap();
    let got: Vec<(String, String, bool)> = entries
        .iter()
        .map(|e| {
            (
                e.name.clone(),
                vectispire_kernel::digest::sha256_hex(&e.bytes),
                e.stored,
            )
        })
        .collect();
    let want: Vec<(String, String, bool)> = RENDERED
        .iter()
        .map(|(n, d, s)| ((*n).to_owned(), (*d).to_owned(), *s))
        .collect();
    assert_eq!(got, want);
}
