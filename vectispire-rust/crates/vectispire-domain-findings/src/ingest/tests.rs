//! `ScanIngestorTest`'s cases, through the agent's body as the route receives it.

use super::*;
use vectispire_kernel::ids::RepositoryId;

const TARGET: ScanTarget = ScanTarget::Repository(RepositoryId(3));

fn observed(body: &str) -> Observed {
    observed_with(body, None)
}

fn observed_with(body: &str, enrichment: Option<&Enrichment>) -> Observed {
    let artifacts =
        ScanArtifacts::read(body.as_bytes()).unwrap_or_else(|e| panic!("{}", e.reason()));
    observe(7, TARGET, &artifacts, enrichment)
}

fn types(body: &str) -> Vec<FindingType> {
    observed(body)
        .observation
        .scanned_types
        .into_iter()
        .collect()
}

const DIGEST: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

#[test]
fn a_step_that_did_not_run_declares_nothing() {
    let observed = observed("{}");
    assert!(observed.observation.scanned_types.is_empty());
    assert!(observed.observation.scanned_tools.is_empty());
    assert_eq!(
        observed.examined_types(),
        "",
        "recorded, and empty: NULL is 'unrecorded'"
    );
}

#[test]
fn a_plugin_declares_its_tool_never_its_type_and_only_when_it_produced() {
    let observed = observed(&format!(
        r#"{{"plugins":[
            {{"state":"produced","pluginId":"ran","manifestDigest":"{DIGEST}","toolName":"t","toolVersion":"1","findings":[]}},
            {{"state":"not_applicable","pluginId":"elsewhere","manifestDigest":"{DIGEST}","languages":["go"]}},
            {{"state":"absent","pluginId":"broken","manifestDigest":"{DIGEST}","reason":"exit 2"}}]}}"#
    ));
    assert!(observed.observation.scanned_types.is_empty());
    assert_eq!(
        observed
            .observation
            .scanned_tools
            .into_iter()
            .collect::<Vec<_>>(),
        ["plugin:ran"]
    );
}

#[test]
fn a_step_that_ran_and_found_nothing_declares_its_type() {
    assert_eq!(types(r#"{"secrets":[]}"#), [FindingType::Secret]);
}

#[test]
fn an_absent_step_declares_nothing_beside_one_that_ran() {
    // Absent is not empty: one type's silence must not resolve its backlog.
    assert_eq!(
        types(r#"{"secrets":[],"dependencies":null}"#),
        [FindingType::Secret]
    );
    assert_eq!(
        types(r#"{"dependencies":[],"secrets":null}"#),
        [FindingType::Vulnerability]
    );
}

#[test]
fn source_analysis_declares_both_of_its_types_together() {
    assert_eq!(
        types(r#"{"sast":[]}"#),
        [FindingType::Sast, FindingType::Quality]
    );
}

#[test]
fn an_sbom_declares_neither_licences_nor_end_of_life_without_their_sources() {
    // `endOfLifeNeedsItsSource`: "we stopped looking" is not "it is fixed" — `observe` hands neither
    // source, and declaring either type would resolve its whole history.
    assert!(types(r#"{"sbom":{"artifacts":[]}}"#).is_empty());
}

#[test]
fn the_examined_types_are_the_set_the_backlog_was_handed() {
    let observed = observed(&format!(
        r#"{{"secrets":[],
            "iac":[{{"checkId":"CKV_AWS_20","checkName":"S3 not public","file":"main.tf","line":4,"resource":"x"}}],
            "sbom":{{"artifacts":[]}},
            "plugins":[{{"state":"produced","pluginId":"ran","manifestDigest":"{DIGEST}","toolName":"t","toolVersion":"1","findings":[]}}]}}"#
    ));
    // With no licence source (`observe`); Java's test, with one, is `examined_types_with_both_sources`.
    assert_eq!(observed.examined_types(), "iac,secret");
    assert_eq!(
        self::observed(r#"{"sast":[],"dependencies":[]}"#).examined_types(),
        "quality,sast,vulnerability"
    );
}

#[test]
fn a_hardcoded_secret_is_always_serious() {
    let observed = observed(
        r#"{"secrets":[{"rule":"aws-key","description":"AWS token","file":"app.py","line":12,"fingerprint":"abc"}]}"#,
    );
    let [row] = observed.rows.as_slice() else {
        panic!()
    };
    assert_eq!(row.severity, Severity::High);
    assert_eq!(row.file_path.as_deref(), Some("app.py"));
    assert_eq!(row.scan_id, 7);
    assert_eq!(row.source, "gitleaks");
    assert_eq!(row.identifier.as_deref(), Some("aws-key"));
    assert_eq!(row.line, Some(12));
    assert_eq!(row.description.as_deref(), Some("AWS token"));
    assert!(!row.is_kev);
}

#[test]
fn a_secret_seen_twice_in_one_place_is_one_finding() {
    let observed = observed(
        r#"{"secrets":[
            {"rule":"aws-key","file":"app.py","line":12},
            {"rule":"generic-api-key","file":"app.py","line":12},
            {"rule":"aws-key","file":"app.py","line":13},
            {"rule":"aws-key","line":1},
            {"rule":"other","file":"","line":1}]}"#,
    );
    let places: Vec<_> = observed
        .rows
        .iter()
        .map(|row| {
            (
                row.identifier.as_deref(),
                row.file_path.as_deref(),
                row.line,
            )
        })
        .collect();
    // The first rule at a place wins; a missing file and an empty one are the same place.
    assert_eq!(
        places,
        [
            (Some("aws-key"), Some("app.py"), Some(12)),
            (Some("aws-key"), Some("app.py"), Some(13)),
            (Some("aws-key"), None, Some(1)),
        ]
    );
}

#[test]
fn the_rules_category_decides_which_backlog_it_lands_in() {
    let observed = observed(
        r#"{"sast":[
            {"ruleId":"r1","category":"security","severity":"HIGH","file":"a.py","line":1,"message":"eval","owaspCategory":"A03"},
            {"ruleId":"r2","category":"maintainability","severity":"LOW","file":"b.py","line":2,"message":"long"},
            {"ruleId":"r3","severity":"LOW","file":"c.py","line":3},
            {"ruleId":"r4","category":"Security","severity":"LOW","file":"d.py","line":4}]}"#,
    );
    let kinds: Vec<_> = observed.rows.iter().map(|row| row.kind).collect();
    assert_eq!(
        kinds,
        [
            FindingType::Sast,
            FindingType::Quality,
            FindingType::Quality,
            FindingType::Quality
        ]
    );
    // The category the rule declares travels; an absent one stays absent.
    let owasp: Vec<_> = observed
        .rows
        .iter()
        .map(|row| row.owasp_category.as_deref())
        .collect();
    assert_eq!(owasp, [Some("A03"), None, None, None]);
    assert_eq!(observed.rows[0].source, "semgrep");
    assert_eq!(observed.rows[0].description.as_deref(), Some("eval"));
}

#[test]
fn a_low_confidence_finding_drops_one_rank() {
    for (from, to) in [
        (Severity::Critical, Severity::High),
        (Severity::High, Severity::Medium),
        (Severity::Medium, Severity::Low),
        (Severity::Low, Severity::Low),
        (Severity::Negligible, Severity::Negligible),
        (Severity::Unknown, Severity::Unknown),
    ] {
        assert_eq!(downgrade_low_confidence(from, Some("LOW")), to, "{from}");
    }
    assert_eq!(
        downgrade_low_confidence(Severity::Critical, Some("HIGH")),
        Severity::Critical
    );
    assert_eq!(
        downgrade_low_confidence(Severity::Critical, Some("low")),
        Severity::Critical
    );
    assert_eq!(
        downgrade_low_confidence(Severity::Critical, None),
        Severity::Critical
    );
    let observed = observed(
        r#"{"sast":[{"ruleId":"r","category":"security","severity":"CRITICAL","confidence":"LOW"}]}"#,
    );
    assert_eq!(observed.rows[0].severity, Severity::High);
}

#[test]
fn an_iac_check_keeps_its_documentation_link() {
    let observed = observed(
        r#"{"iac":[{"checkId":"CKV_AWS_20","checkName":"S3 not public","file":"main.tf","line":4,
                     "guideline":"https://docs/CKV_AWS_20","resource":"aws_s3_bucket.x"}]}"#,
    );
    let [row] = observed.rows.as_slice() else {
        panic!()
    };
    assert_eq!(row.link.as_deref(), Some("https://docs/CKV_AWS_20"));
    assert_eq!(row.description.as_deref(), Some("S3 not public"));
    assert_eq!(row.severity, Severity::Medium);
    assert_eq!(row.source, "checkov");
}

#[test]
fn directness_stays_unknown_rather_than_claiming_transitive() {
    let observed = observed(r#"{"secrets":[{"rule":"r","description":"d","file":"f","line":1}]}"#);
    assert_eq!(observed.rows[0].is_direct_dependency, None);
}

#[test]
fn a_vulnerability_carries_its_package_and_its_directness() {
    let observed = observed(
        r#"{"sbom":{"artifacts":[{"id":"a1","name":"openssl","version":"1.1.1","purl":"pkg:generic/openssl@1.1.1"},
                                 {"id":"b1","name":"zlib","version":"1.3","purl":"pkg:generic/zlib@1.3"}],
                   "artifactRelationships":[{"type":"dependency-of","parent":"b1","child":"a1"}]},
            "dependencies":[
              {"identifier":"CVE-2024-1","severity":"HIGH","packageName":"openssl","installedVersion":"1.1.1",
               "fixVersions":"","description":"Heap overflow","referenceUrl":"https://nvd/CVE-2024-1",
               "purl":"pkg:generic/openssl@1.1.1"},
              {"identifier":"CVE-2024-2","severity":"LOW","packageName":"zlib","installedVersion":"1.3",
               "purl":"pkg:generic/zlib@1.3"},
              {"identifier":"CVE-2024-3","severity":"LOW","packageName":"elsewhere"}]}"#,
    );
    let first = &observed.rows[0];
    assert_eq!(first.source, "grype");
    assert_eq!(first.severity, Severity::High);
    assert_eq!(first.package_name.as_deref(), Some("openssl"));
    assert_eq!(first.package_version.as_deref(), Some("1.1.1"));
    assert_eq!(first.fix_versions.as_deref(), Some(""));
    assert_eq!(first.link.as_deref(), Some("https://nvd/CVE-2024-1"));
    assert_eq!(first.purl.as_deref(), Some("pkg:generic/openssl@1.1.1"));
    let directness: Vec<_> = observed
        .rows
        .iter()
        .map(|row| row.is_direct_dependency)
        .collect();
    assert_eq!(directness, [Some(true), Some(false), None]);
    assert_eq!(
        observed
            .observation
            .descriptions
            .get("CVE-2024-1")
            .map(String::as_str),
        Some("Heap overflow")
    );
    assert_eq!(observed.observation.descriptions.len(), 1);
}

#[test]
fn a_plugins_findings_carry_its_tool_and_default_to_medium() {
    let observed = observed(&format!(
        r#"{{"plugins":[{{"state":"produced","pluginId":"acme-lint","manifestDigest":"{DIGEST}","toolName":"acme","toolVersion":"4.2",
             "findings":[{{"ruleId":"ACME001","severity":"HIGH","file":"src/a.py","line":3,"message":"m","owaspCategory":"A01"}},
                         {{"ruleId":"ACME002"}}]}}]}}"#
    ));
    let [high, bare] = observed.rows.as_slice() else {
        panic!()
    };
    assert_eq!(high.kind, FindingType::Plugin);
    assert_eq!(high.source, "acme-lint");
    assert_eq!(high.tool.as_deref(), Some("plugin:acme-lint"));
    assert_eq!(high.tool_name.as_deref(), Some("acme"));
    assert_eq!(high.tool_version.as_deref(), Some("4.2"));
    assert_eq!(high.owasp_category.as_deref(), Some("A01"));
    assert_eq!((high.severity, high.line), (Severity::High, Some(3)));
    assert_eq!((bare.severity, bare.line), (Severity::Medium, None));
    assert_eq!(bare.owasp_category, None);
    assert_eq!(
        observed.observation.findings[1].tool.as_deref(),
        Some("plugin:acme-lint")
    );
}

#[test]
fn enrichment_applies_known_scores_and_the_exploited_flag() {
    let enrichment = Enrichment {
        epss_scores: [("CVE-2024-1".to_owned(), 0.42)].into(),
        exploited: ["CVE-2024-1".to_owned()].into(),
    };
    let body = r#"{"dependencies":[
        {"identifier":"CVE-2024-1","severity":"HIGH","packageName":"openssl","installedVersion":"1.1.1","purl":"pkg:generic/openssl@1.1.1"},
        {"identifier":"CVE-2024-2","severity":"HIGH","packageName":"openssl","installedVersion":"1.1.1","purl":"pkg:generic/openssl@1.1.1"}],
        "secrets":[{"rule":"CVE-2024-1","file":"a","line":1}]}"#;
    let observed = observed_with(body, Some(&enrichment));
    let findings = &observed.observation.findings;
    assert_eq!(
        (findings[0].epss_score, findings[0].kev),
        (Some(0.42), true)
    );
    // A CVE enrichment does not know keeps no score and is not exploited.
    assert_eq!((findings[1].epss_score, findings[1].kev), (None, false));
    // Only vulnerabilities are enriched, whatever their identifier.
    assert_eq!((findings[2].epss_score, findings[2].kev), (None, false));
    assert!(observed.rows[0].is_kev);
    assert_eq!(observed.rows[0].epss_score, Some(0.42));
}

#[test]
fn only_vulnerabilities_are_looked_up_sorted_and_distinct() {
    let artifacts = ScanArtifacts::read(
        br#"{"dependencies":[
            {"identifier":"CVE-2024-3","severity":"HIGH"},{"identifier":"CVE-2024-3","severity":"HIGH"},
            {"identifier":"CVE-2024-1","severity":"HIGH"},{"identifier":"  ","severity":"HIGH"},{"severity":"HIGH"}],
            "secrets":[{"rule":"generic-api-key","file":"app.py","line":1}]}"#,
    )
    .unwrap();
    assert_eq!(
        vulnerability_identifiers(&artifacts),
        ["CVE-2024-1", "CVE-2024-3"]
    );
    let secrets_only = ScanArtifacts::read(
        br#"{"secrets":[{"rule":"generic-api-key","file":"app.py","line":1}]}"#,
    )
    .unwrap();
    assert!(vulnerability_identifiers(&secrets_only).is_empty());
}

#[test]
fn the_backlog_folds_the_whole_values_and_only_the_rows_are_clipped() {
    let path = format!("src/{}Main.java", "d/".repeat(400));
    let long = "x".repeat(300);
    let body = format!(
        r#"{{"secrets":[{{"rule":"{long}","description":"AWS token","file":"{path}","line":12}}],
            "plugins":[{{"state":"produced","pluginId":"{long}","toolName":"{long}","findings":[{{"ruleId":"r"}}]}}]}}"#
    );
    let observed = observed(&body);
    let whole = &observed.observation.findings[0];
    assert_eq!(whole.file_path.as_deref(), Some(path.as_str()));
    assert_eq!(whole.identifier.as_deref(), Some(long.as_str()));
    let row = &observed.rows[0];
    assert_eq!(row.file_path.as_ref().map(String::len), Some(500));
    assert_eq!(row.identifier.as_ref().map(String::len), Some(255));
    let plugin = &observed.rows[1];
    assert_eq!(plugin.source.len(), 50);
    assert_eq!(plugin.tool.as_ref().map(String::len), Some(200));
    assert_eq!(plugin.tool_name.as_ref().map(String::len), Some(100));
    assert_eq!(observed.observation.findings[1].source, long);
    // Never half a surrogate pair: 499 units of `a`, then an emoji of two.
    let emoji = format!("{}😀", "a".repeat(499));
    let observed = self::observed(&format!(
        r#"{{"secrets":[{{"rule":"r","file":"{emoji}","line":1}}]}}"#
    ));
    assert_eq!(
        observed.rows[0].file_path.as_deref(),
        Some("a".repeat(499).as_str())
    );
}

#[test]
fn a_finding_without_an_identifier_stores_null_and_folds_as_empty() {
    let observed = observed(
        r#"{"secrets":[{"file":"a","line":1}],"dependencies":[{"severity":"LOW","description":"d"}]}"#,
    );
    assert_eq!(observed.rows[1].identifier, None);
    // Absent on the issue too, as Java's `NULL`; the fingerprint reads it as `""`.
    assert_eq!(observed.observation.findings[1].identifier, None);
    assert_eq!(
        observed
            .observation
            .descriptions
            .get("")
            .map(String::as_str),
        Some("d")
    );
}

#[test]
fn rows_and_findings_come_in_the_same_order() {
    let observed = observed(&format!(
        r#"{{"plugins":[{{"state":"produced","pluginId":"p","findings":[{{"ruleId":"P"}}]}}],
            "sast":[{{"ruleId":"S","severity":"LOW"}}],
            "iac":[{{"checkId":"I"}}],
            "secrets":[{{"rule":"K","line":1}}],
            "dependencies":[{{"identifier":"V","severity":"LOW"}}],
            "failures":[{{"step":"x","reason":"{DIGEST}"}}]}}"#
    ));
    let rows: Vec<_> = observed
        .rows
        .iter()
        .map(|row| row.identifier.clone().unwrap())
        .collect();
    let whole: Vec<_> = observed
        .observation
        .findings
        .iter()
        .map(|f| f.identifier.clone().unwrap())
        .collect();
    assert_eq!(rows, ["V", "K", "I", "S", "P"]);
    assert_eq!(rows, whole);
    assert_eq!(observed.observation.scan_id, 7);
    assert_eq!(observed.observation.target, TARGET);
}

// ---- licences and end of life (`ScanIngestorTest.ScannedTypes`, `Examined`)

use crate::end_of_life::EndOfLifeFinding;
use crate::licenses::Blocklist;

fn observed_extra(body: &str, extra: Extra<'_>) -> Observed {
    let artifacts =
        ScanArtifacts::read(body.as_bytes()).unwrap_or_else(|e| panic!("{}", e.reason()));
    observe_with(7, TARGET, &artifacts, None, extra)
}

fn types_extra(body: &str, extra: Extra<'_>) -> Vec<FindingType> {
    observed_extra(body, extra)
        .observation
        .scanned_types
        .into_iter()
        .collect()
}

const CATALOGUE: &str = r#"{"sbom":{"artifacts":[]}}"#;

fn eol(product: &str, cycle: &str, purl: Option<&str>) -> EndOfLifeFinding {
    EndOfLifeFinding {
        product: product.into(),
        cycle: cycle.into(),
        severity: Severity::High,
        label: format!("{product} label"),
        version: format!("{cycle}.1"),
        purl: purl.map(str::to_owned),
        recommended: Some("12.5".into()),
    }
}

#[test]
fn end_of_life_is_not_declared_when_its_step_did_not_run() {
    // Off, failed, or no catalogue: `prepare` hands `None`, and nothing is declared.
    let licenses = Blocklist::parse("");
    let extra = Extra {
        licenses: Some(&licenses),
        end_of_life: None,
    };
    assert_eq!(types_extra(CATALOGUE, extra), [FindingType::License]);
}

#[test]
fn end_of_life_is_declared_when_its_lookup_ran_even_with_nothing_found() {
    let extra = Extra {
        licenses: None,
        end_of_life: Some(&[]),
    };
    assert_eq!(types_extra(CATALOGUE, extra), [FindingType::Eol]);
}

#[test]
fn licences_are_declared_as_soon_as_a_catalogue_exists_even_with_an_empty_list() {
    // Nothing remote to reach: "no finding" is "no forbidden licence", and with no list configured the
    // old findings indeed resolve.
    let empty = Blocklist::parse("");
    let extra = Extra {
        licenses: Some(&empty),
        end_of_life: None,
    };
    assert_eq!(types_extra(CATALOGUE, extra), [FindingType::License]);
}

#[test]
fn licences_are_not_declared_without_an_sbom_or_with_one_that_is_not_a_catalogue() {
    let list = Blocklist::parse("MIT");
    let extra = Extra {
        licenses: Some(&list),
        end_of_life: None,
    };
    assert!(types_extra("{}", extra).is_empty());
    assert!(types_extra(r#"{"sbom":null}"#, extra).is_empty());
    // `aDocumentThatIsNotACatalogueDeclaresNothing`: a cataloguer's other shape is no catalogue of nothing.
    assert!(types_extra(r#"{"sbom":{"descriptor":{"name":"syft"}}}"#, extra).is_empty());
    assert!(types_extra(r#"{"sbom":{"artifacts":"unexpected"}}"#, extra).is_empty());
}

#[test]
fn examined_types_with_both_sources() {
    // `ScanIngestorTest.absentStepsAreLeftOut`: secrets clean, one IaC finding, end of life's lookup failed,
    // a licence source wired, a plugin produced — only the built-in types that ran.
    let licenses = Blocklist::parse("");
    let observed = observed_extra(
        &format!(
            r#"{{"secrets":[],
                "iac":[{{"checkId":"CKV_AWS_20","checkName":"S3 not public","file":"main.tf","line":4,"resource":"x"}}],
                "sbom":{{"artifacts":[]}},
                "plugins":[{{"state":"produced","pluginId":"ran","manifestDigest":"{DIGEST}","toolName":"t","toolVersion":"1","findings":[]}}]}}"#
        ),
        Extra {
            licenses: Some(&licenses),
            end_of_life: None,
        },
    );
    assert_eq!(observed.examined_types(), "iac,license,secret");
}

#[test]
fn a_forbidden_licence_is_a_medium_finding_with_its_package_and_directness() {
    let list = Blocklist::parse("gpl-3.0-only");
    let observed = observed_extra(
        r#"{"sbom":{"artifacts":[
              {"id":"a1","name":"lib-a","version":"1.0","purl":"pkg:npm/lib-a@1.0","licenses":["GPL-3.0-only"]},
              {"id":"b1","name":"lib-b","version":"2.0","purl":"pkg:npm/lib-b@2.0","licenses":[{"value":"GPL-3.0-only"}]},
              {"id":"c1","name":"lib-c","version":"3.0","licenses":["MIT"]}],
            "artifactRelationships":[{"type":"dependency-of","parent":"b1","child":"a1"}]}}"#,
        Extra {
            licenses: Some(&list),
            end_of_life: None,
        },
    );
    assert_eq!(observed.rows.len(), 2);
    let first = &observed.observation.findings[0];
    assert_eq!(first.kind, FindingType::License);
    assert_eq!(first.source, "syft");
    assert_eq!(
        first.identifier.as_deref(),
        Some("GPL-3.0-only"),
        "the SBOM's spelling"
    );
    assert_eq!(first.severity, Severity::Medium);
    assert_eq!(first.package_name.as_deref(), Some("lib-a"));
    assert_eq!(first.package_version.as_deref(), Some("1.0"));
    assert_eq!(first.purl.as_deref(), Some("pkg:npm/lib-a@1.0"));
    assert_eq!(first.description, None);
    assert!(!first.kev);
    let directness: Vec<_> = observed
        .rows
        .iter()
        .map(|row| row.is_direct_dependency)
        .collect();
    // `a1` is nobody's parent: declared. `b1` is `a1`'s: dragged in.
    assert_eq!(directness, [Some(true), Some(false)]);
    assert!(observed.observation.descriptions.is_empty());
}

#[test]
fn an_end_of_life_finding_carries_its_cycle_its_fix_and_its_sentence() {
    let found = [
        eol("debian", "10", None),
        eol("python", "3.9", Some("pkg:generic/python@3.9.1")),
    ];
    let observed = observed_extra(
        CATALOGUE,
        Extra {
            licenses: None,
            end_of_life: Some(&found),
        },
    );
    let row = &observed.rows[0];
    assert_eq!(row.kind, FindingType::Eol);
    assert_eq!(row.source, "endoflife.date");
    assert_eq!(row.identifier.as_deref(), Some("EOL-debian-10"));
    assert_eq!(row.severity, Severity::High);
    assert_eq!(row.package_name.as_deref(), Some("debian label"));
    assert_eq!(row.package_version.as_deref(), Some("10.1"));
    assert_eq!(row.purl, None);
    assert_eq!(row.fix_state.as_deref(), Some("fixed"));
    assert_eq!(row.fix_versions.as_deref(), Some("12.5"));
    assert_eq!(row.link.as_deref(), Some("https://endoflife.date/debian"));
    assert_eq!(
        row.description, None,
        "the sentence is the issue's, through the descriptions"
    );
    assert_eq!(row.is_direct_dependency, None);
    assert_eq!(
        observed.observation.findings[1].purl.as_deref(),
        Some("pkg:generic/python@3.9.1")
    );
    assert_eq!(
        observed.observation.findings[0].fix_state.as_deref(),
        Some("fixed")
    );
    assert!(
        observed.observation.descriptions["EOL-debian-10"]
            .starts_with("debian label 10.1 belongs to a cycle")
    );
    assert_eq!(observed.observation.descriptions.len(), 2);
}

#[test]
fn end_of_life_then_licences_come_after_the_plugins() {
    let list = Blocklist::parse("MIT");
    let found = [eol("debian", "10", None)];
    let observed = observed_extra(
        &format!(
            r#"{{"plugins":[{{"state":"produced","pluginId":"p","manifestDigest":"{DIGEST}","findings":[{{"ruleId":"P"}}]}}],
                "dependencies":[{{"identifier":"V","severity":"LOW"}}],
                "sbom":{{"artifacts":[{{"name":"x","licenses":["MIT"]}}]}}}}"#
        ),
        Extra {
            licenses: Some(&list),
            end_of_life: Some(&found),
        },
    );
    let order: Vec<_> = observed
        .rows
        .iter()
        .map(|row| row.identifier.clone().unwrap())
        .collect();
    assert_eq!(order, ["V", "P", "EOL-debian-10", "MIT"]);
    assert_eq!(observed.examined_types(), "eol,license,vulnerability");
}
