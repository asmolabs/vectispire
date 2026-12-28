//! `ScanArtifactsTest`, `AgentResultWireTest` and `PluginStepsTest`'s wire cases, and the readings
//! Jackson 2.22.4 gave on the Java records themselves (the control plane's mapper: `Jdk8Module`,
//! `JavaTimeModule`, unknown fields ignored). "Accepted" and "refused" below are the JVM's answers.

use super::*;
use crate::issue::Severity;

fn read(body: &str) -> ScanArtifacts {
    ScanArtifacts::read(body.as_bytes()).unwrap_or_else(|e| panic!("{body}: {}", e.reason()))
}

fn refused(body: &str) -> bool {
    ScanArtifacts::read(body.as_bytes()).is_err()
}

/// What the agent writes today, as `AgentWireFormatTest` pins it.
const AGENT_BODY: &str = r#"
    {"sbom":null,"project":null,"dependencies":[],"secrets":null,"iac":null,"sast":null,
     "apiEndpoints":null,"apiContracts":null,
     "failures":[{"step":"secrets","reason":"gitleaks exited 2"}],
     "duration":"PT12.345S"}"#;

#[test]
fn empty_stays_ran_found_nothing_and_null_stays_did_not_look() {
    let read = read(AGENT_BODY);
    assert_eq!(read.dependencies, Some(vec![]));
    assert_eq!(read.secrets, None);
    // A JSON null into a `JsonNode` was a present `NullNode`: "no SBOM" arrived as one.
    assert_eq!(read.sbom, None);
    assert_eq!(
        read.failures,
        vec![Failure {
            step: Some("secrets".into()),
            reason: Some("gitleaks exited 2".into())
        }]
    );
    assert_eq!(read.duration, Some(ScanDuration::from_millis(12_345)));
}

#[test]
fn a_field_an_older_agent_leaves_out_reads_as_did_not_look() {
    let read = read(r#"{"dependencies":[],"failures":[],"duration":"PT1S"}"#);
    assert_eq!(read.sast, None);
    assert_eq!(read.api_contracts, None);
    let nothing = self::read("{}");
    assert!(nothing.plugins.is_empty() && nothing.failures.is_empty());
    assert_eq!(nothing.duration, None);
}

#[test]
fn the_trees_languages_cross_as_names() {
    assert_eq!(read(AGENT_BODY).languages, None, "an older agent: unknown");
    assert_eq!(
        read(r#"{"languages":[],"failures":[]}"#).languages,
        Some(BTreeSet::new())
    );
    assert_eq!(
        read(r#"{"languages":["java",null,"zig"],"failures":[]}"#).languages,
        Some(["java", "zig"].map(String::from).into()),
        "a newer agent's language is carried, not a 400"
    );
    // Scalars are coerced to their text, as Jackson coerces them into a `Set<String>`.
    assert_eq!(
        read(r#"{"languages":[1,true]}"#).languages,
        Some(["1", "true"].map(String::from).into())
    );
    assert!(refused(r#"{"languages":"java"}"#));
    assert!(refused(r#"{"languages":""}"#));
    assert!(refused(r#"{"languages":[["java"]]}"#));
}

#[test]
fn a_legacy_numeric_duration_is_seconds() {
    let millis = |body: &str| read(body).duration.map(ScanDuration::millis);
    assert_eq!(
        millis(r#"{"failures":[],"duration":12.345000000}"#),
        Some(12_345)
    );
    // The rest, as Jackson 2.22.4 read them. Past fifteen significant digits the double `serde_json`
    // keeps is not the decimal Jackson kept: `9223372036854775.807` is `i64::MAX` milliseconds to the
    // JVM and overflows here — no agent writes a duration of 292 000 years.
    for (duration, expected) in [
        ("12.345", Some(12_345)),
        ("12", Some(12_000)),
        ("-3", Some(-3_000)),
        ("0", Some(0)),
        ("-0", Some(0)),
        ("-0.0", Some(0)),
        ("1e3", Some(1_000_000)),
        ("1E-3", Some(1)),
        ("2.5e-3", Some(2)),
        ("1.5E+2", Some(150_000)),
        ("0.0005", Some(0)),
        ("-0.0005", Some(0)),
        ("1.9999", Some(1_999)),
        ("-12.345", Some(-12_345)),
        ("-1.5", Some(-1_500)),
        ("1e-10", Some(0)),
        ("0.0000000019", Some(0)),
        ("1.0000000009", Some(1_000)),
        ("9.9999999999", Some(9_999)),
        ("123456.123456789", Some(123_456_123)),
        ("\"\"", None),
        ("\" \"", None),
        ("null", None),
    ] {
        assert_eq!(
            millis(&format!(r#"{{"duration":{duration}}}"#)),
            expected,
            "{duration}"
        );
    }
    // Refused by Jackson — or read, and then `toMillis` threw: a 500 there.
    for duration in [
        "\"12\"",
        "\"1.5\"",
        "true",
        "{}",
        "[]",
        "9223372036854775808",
        "9223372036854775807",
        "1e30",
        "9223372036854775.808",
        "92233720368547758.07",
    ] {
        assert!(
            refused(&format!(r#"{{"duration":{duration}}}"#)),
            "{duration}"
        );
    }
}

#[test]
fn an_iso_duration_is_read_as_duration_parse_reads_it() {
    let millis = |text: &str| {
        read(&format!(r#"{{"duration":"{text}"}}"#))
            .duration
            .map(ScanDuration::millis)
    };
    // Jackson trims the text before `Duration.parse`.
    assert_eq!(millis(" PT1S "), Some(1_000));
    assert_eq!(millis("PT1,5S"), Some(1_500));
    assert_eq!(millis("P1Dt"), Some(86_400_000));
    assert!(refused(r#"{"duration":"P1DT"}"#));
    assert!(refused(r#"{"duration":"PT1.0000000001S"}"#));
}

#[test]
fn every_step_absent_means_nothing_was_examined() {
    let artifacts = read(
        r#"{"failures":[{"step":"dependencies","reason":"pull access denied for temurin"}],"duration":"PT3S"}"#,
    );
    assert!(artifacts.observed_nothing());
}

#[test]
fn one_step_that_ran_and_found_nothing_is_still_an_observation() {
    assert!(!read(r#"{"secrets":[]}"#).observed_nothing());
}

#[test]
fn an_sbom_alone_is_not_an_observation() {
    let artifacts =
        read(r#"{"sbom":{},"failures":[{"step":"dependencies","reason":"grype timed out"}]}"#);
    assert!(artifacts.sbom.is_some());
    assert!(artifacts.observed_nothing());
}

#[test]
fn a_plugin_with_nothing_to_look_at_looked_at_nothing() {
    let not_applicable =
        read(r#"{"plugins":[{"state":"not_applicable","pluginId":"a","languages":["java"]}]}"#);
    assert!(not_applicable.failures.is_empty());
    assert!(not_applicable.observed_nothing());
    assert!(
        !read(r#"{"plugins":[{"state":"produced","pluginId":"a","findings":[]}]}"#)
            .observed_nothing()
    );
}

#[test]
fn a_plugins_three_states_cross_the_wire_and_a_lost_list_arrives_absent() {
    let read = read(
        r#"{"plugins":[
          {"state":"produced","pluginId":"acme-lint","manifestDigest":"d1","toolName":"acme","toolVersion":"4.2",
           "findings":[{"ruleId":"ACME001","severity":"HIGH","file":"src/a.py","line":3,"message":"m"}]},
          {"state":"produced","pluginId":"clean","manifestDigest":"d2","toolName":"acme","findings":[]},
          {"state":"not_applicable","pluginId":"java-only","manifestDigest":"d3","languages":["java"]},
          {"state":"absent","pluginId":"broken","manifestDigest":"d4","reason":"exited with 2"},
          {"state":"produced","pluginId":"lost","manifestDigest":"d5","toolName":"acme"}],
         "failures":[],"duration":"PT1S"}"#,
    );
    let kinds: Vec<&str> = read
        .plugins
        .iter()
        .map(|step| match step {
            PluginStep::Produced(_) => "Produced",
            PluginStep::NotApplicable { .. } => "NotApplicable",
            PluginStep::Absent { .. } => "Absent",
            PluginStep::Refused { .. } => "Refused",
        })
        .collect();
    assert_eq!(
        kinds,
        ["Produced", "Produced", "NotApplicable", "Absent", "Absent"]
    );
    let PluginStep::Produced(first) = &read.plugins[0] else {
        panic!()
    };
    assert_eq!(first.tool.as_str(), "plugin:acme-lint");
    assert_eq!(
        first.findings,
        vec![SarifFinding {
            rule_id: Some("ACME001".into()),
            severity: Some(Severity::High),
            file: Some("src/a.py".into()),
            line: Some(3),
            message: Some("m".into()),
            owasp_category: None,
            cwes: None,
            asvs_refs: None,
        }]
    );
    let PluginStep::Produced(clean) = &read.plugins[1] else {
        panic!()
    };
    assert!(
        clean.findings.is_empty(),
        "an empty list stays \"ran, found nothing\""
    );
    assert_eq!(
        read.plugins[4],
        PluginStep::Absent {
            plugin_id: Some("lost".into()),
            manifest_digest: Some("d5".into()),
            reason: Some(
                "the executor reported the plugin as run without a list of findings".into()
            ),
        }
    );
}

#[test]
fn a_refused_plugin_arrives_refused_and_a_waived_one_with_its_footing() {
    let read = read(
        r#"{"plugins":[
          {"state":"refused","pluginId":"u","manifestDigest":"d","refusal":"unsigned","reason":"no signer"},
          {"state":"produced","pluginId":"w","manifestDigest":"d","findings":[],"signature":"waived"}],
         "failures":[],"duration":"PT1S"}"#,
    );
    assert_eq!(
        read.plugins[0],
        PluginStep::Refused {
            plugin_id: Some("u".into()),
            manifest_digest: Some("d".into()),
            refusal: Some(Refusal::Unsigned),
            reason: Some("no signer".into()),
        }
    );
    let PluginStep::Produced(waived) = &read.plugins[1] else {
        panic!()
    };
    assert_eq!(waived.signature, Some(Signature::Waived));
}

#[test]
fn plugin_steps_are_read_as_jackson_reads_them() {
    let step = |json: &str| {
        let mut plugins = read(&format!(r#"{{"plugins":[{json}]}}"#)).plugins;
        assert!(plugins.len() <= 1);
        plugins.pop()
    };
    // A `null` step is dropped, and so is a `null` list.
    assert!(read(r#"{"plugins":[null]}"#).plugins.is_empty());
    assert!(read(r#"{"plugins":null}"#).plugins.is_empty());
    // A signature or a refusal this version does not know is no signature, no refusal — still read.
    for signature in [r#""later""#, r#""WAIVED""#, "null", "5", "true"] {
        let Some(PluginStep::Produced(produced)) = step(&format!(
            r#"{{"state":"produced","pluginId":"a","findings":[],"signature":{signature}}}"#
        )) else {
            panic!("{signature}")
        };
        assert_eq!(produced.signature, None, "{signature}");
    }
    assert!(matches!(
        step(r#"{"state":"refused","pluginId":"a","refusal":"later","reason":"r"}"#),
        Some(PluginStep::Refused { refusal: None, .. })
    ));
    // Languages: trimmed and lower-cased, as `Language.fromJson` reads them; a `null` list is none.
    assert_eq!(
        step(r#"{"state":"not_applicable","pluginId":"a","languages":[" JAVA ","go","go"]}"#),
        Some(PluginStep::NotApplicable {
            plugin_id: Some("a".into()),
            manifest_digest: None,
            languages: [Language::Go, Language::Java].into(),
        })
    );
    assert!(matches!(
        step(r#"{"state":"not_applicable","pluginId":"a","languages":null}"#),
        Some(PluginStep::NotApplicable { languages, .. }) if languages.is_empty()
    ));
    // The Kelvin sign lower-cases to `k` on both sides.
    assert!(matches!(
        step(r#"{"state":"not_applicable","languages":["Kotlin"]}"#),
        Some(PluginStep::NotApplicable { languages, .. }) if languages == [Language::Kotlin].into()
    ));
    assert!(matches!(
        step(r#"{"state":"absent"}"#),
        Some(PluginStep::Absent {
            plugin_id: None,
            manifest_digest: None,
            reason: None
        })
    ));
    for refused_step in [
        r#"{"state":"later","pluginId":"a"}"#,
        r#"{"pluginId":"a"}"#,
        r#"{"state":null,"pluginId":"a"}"#,
        r#"{"state":"PRODUCED","pluginId":"a","findings":[]}"#,
        r#"{"state":" produced","pluginId":"a","findings":[]}"#,
        r#"{"state":"","pluginId":"a"}"#,
        r#"{"state":5,"pluginId":"a"}"#,
        r#"{"state":true}"#,
        r#"{"state":{}}"#,
        r#""produced""#,
        r#""""#,
        r#"{"state":"not_applicable","pluginId":"a","languages":["zig"]}"#,
        r#"{"state":"not_applicable","pluginId":"a","languages":[null]}"#,
        r#"{"state":"not_applicable","pluginId":"a","languages":[5]}"#,
        r#"{"state":"not_applicable","languages":"go"}"#,
        r#"{"state":"refused","refusal":{}}"#,
        r#"{"state":"produced","findings":[],"toolName":{}}"#,
    ] {
        assert!(
            refused(&format!(r#"{{"plugins":[{refused_step}]}}"#)),
            "{refused_step}"
        );
    }
    assert!(refused(r#"{"plugins":{}}"#));
}

#[test]
fn what_the_jvm_read_and_then_failed_on_is_refused() {
    // Each of these was read by Jackson and failed while the scan was written — a 500 after the read.
    for body in [
        "null",
        r#"{"dependencies":[null]}"#,
        r#"{"dependencies":[{"identifier":"C"}]}"#,
        r#"{"dependencies":[{"identifier":"C","severity":null}]}"#,
        r#"{"sast":[{"ruleId":"r","severity":null}]}"#,
        r#"{"secrets":[null]}"#,
        r#"{"iac":[null]}"#,
        r#"{"failures":[null]}"#,
        r#"{"apiEndpoints":[null]}"#,
        r#"{"apiContracts":[null]}"#,
        r#"{"plugins":[{"state":"produced","pluginId":"a","findings":[null]}]}"#,
        r#"{"plugins":[{"state":"produced","findings":[]}]}"#,
        r#"{"plugins":[{"state":"produced","pluginId":"  ","findings":[]}]}"#,
    ] {
        assert!(refused(body), "{body}");
    }
    // A blank id is a failure only for a plugin that ran: an absent one has no tool key to build.
    assert!(!refused(
        r#"{"plugins":[{"state":"produced","pluginId":" ","findings":null}]}"#
    ));
}

#[test]
fn the_document_is_read_as_jackson_reads_it() {
    // Unknown fields ignored, the last of a repeated field kept, what follows the document never read,
    // a UTF-8 byte-order mark skipped.
    assert_eq!(
        read(r#"{"dependencies":[],"secrets":null,"unknown":{"a":1}}"#).dependencies,
        Some(vec![])
    );
    assert_eq!(
        read(r#"{"dependencies":[],"dependencies":null}"#).dependencies,
        None
    );
    assert_eq!(
        read(r#"{"dependencies":null,"dependencies":[]}"#).dependencies,
        Some(vec![])
    );
    assert_eq!(read(r#"{"secrets":[]} trailing"#).secrets, Some(vec![]));
    assert_eq!(read(r#"{"secrets":[]} // c"#).secrets, Some(vec![]));
    assert_eq!(read("{}{}").secrets, None);
    assert_eq!(
        read(r#"{"duration":"PT1S"} {"#).duration,
        Some(ScanDuration::from_millis(1_000))
    );
    assert_eq!(
        read("\u{feff}{\"dependencies\":[]}").dependencies,
        Some(vec![])
    );
    assert_eq!(
        read("  \n {\"dependencies\":[]}  ").dependencies,
        Some(vec![])
    );
    let twice = read(r#"{"secrets":[{"rule":"a","rule":"b","line":1,"line":2}]}"#);
    assert_eq!(twice.secrets.unwrap()[0].rule.as_deref(), Some("b"));
    for body in [
        "",
        "   ",
        "[]",
        "\"x\"",
        "5",
        r#"{"dependencies":{}}"#,
        r#"{"dependencies":"x"}"#,
        r#"{"dependencies":""}"#,
        r#"{"dependencies":[""]}"#,
        r#"{"failures":["x"]}"#,
        r#"{"failures":[""]}"#,
        r#"{"failures":{}}"#,
        r#"{"project":"maven"}"#,
        r#"{"project":""}"#,
        r#"{"project":[]}"#,
        r#"{"secrets":[{"rule":"r","line":01}]}"#,
        r#"{"secrets":[{"rule":"r","line":1.}]}"#,
        r#"{"secrets":[{"rule":"r","line":NaN}]}"#,
        r#"{"secrets":[{"rule":"r",}]}"#,
        r"{'secrets':[]}",
        r#"{"secrets":[{"rule":"a"}],}"#,
        r#"{"dependencies":[{"identifier":"C","severity":"HIGH","packageName":{}}]}"#,
        "{\"secrets\":[{\"rule\":\"\u{1f}\"}]}",
    ] {
        assert!(refused(body), "{body:?}");
    }
}

#[test]
fn a_severity_is_read_by_its_constant_or_its_ordinal() {
    let severity = |value: &str| {
        ScanArtifacts::read(
            format!(r#"{{"dependencies":[{{"identifier":"C","severity":{value}}}]}}"#).as_bytes(),
        )
        .ok()
        .and_then(|read| read.dependencies)
        .map(|dependencies| dependencies[0].severity)
    };
    for (value, expected) in [
        (r#""HIGH""#, Severity::High),
        (r#"" HIGH""#, Severity::High),
        (r#""HIGH ""#, Severity::High),
        (r#""CRITICAL""#, Severity::Critical),
        (r#""MEDIUM""#, Severity::Medium),
        (r#""LOW""#, Severity::Low),
        (r#""NEGLIGIBLE""#, Severity::Negligible),
        (r#""UNKNOWN""#, Severity::Unknown),
        ("0", Severity::Critical),
        ("5", Severity::Unknown),
        (r#""0""#, Severity::Critical),
        (r#""5""#, Severity::Unknown),
        (r#"" 5""#, Severity::Unknown),
        (r#""5 ""#, Severity::Unknown),
    ] {
        assert_eq!(severity(value), Some(expected), "{value}");
    }
    // `-0` is the ordinal 0 to Jackson; `serde_json` reads it as the double -0.0, which Jackson refuses
    // as an ordinal, and so it is refused here: no executor writes a severity as a number.
    for value in [
        "-0",
        r#""high""#,
        r#""High""#,
        r#""""#,
        r#""  ""#,
        "6",
        "-1",
        r#""6""#,
        r#""05""#,
        r#""+5""#,
        r#""-0""#,
        r#""1e0""#,
        r#""0000000000005""#,
        r#""99999999999""#,
        r#"" HIGH""#,
        r#""bogus""#,
        "true",
        "1.5",
        "0.0",
        "{}",
        "[]",
        r#"["HIGH"]"#,
    ] {
        assert_eq!(severity(value), None, "{value}");
    }
}

#[test]
fn a_line_is_read_as_a_java_int() {
    let line = |value: &str| {
        ScanArtifacts::read(format!(r#"{{"secrets":[{{"rule":"r","line":{value}}}]}}"#).as_bytes())
            .ok()
            .and_then(|read| read.secrets)
            .map(|secrets| secrets[0].line)
    };
    for (value, expected) in [
        ("null", 0),
        (r#""12""#, 12),
        ("12.7", 12),
        ("-12.7", -12),
        ("2147483647", i32::MAX),
        ("-2147483648", i32::MIN),
        ("1e2", 100),
        ("1E2", 100),
        (r#""""#, 0),
        (r#""  ""#, 0),
        (r#"" 12 ""#, 12),
        (r#""+5""#, 5),
        (r#""null""#, 0),
        ("12.0", 12),
        ("-0", 0),
        ("-0.9", 0),
        ("1.0e0", 1),
        ("2147483647.0", i32::MAX),
        (r#""0000000000012""#, 12),
        (r#""-0""#, 0),
        (r#""00000000002147483647""#, i32::MAX),
    ] {
        assert_eq!(line(value), Some(expected), "{value}");
    }
    assert_eq!(
        read(r#"{"secrets":[{"rule":"r"}]}"#).secrets.unwrap()[0].line,
        0
    );
    for value in [
        r#""12.7""#,
        "true",
        "false",
        "3000000000",
        "-2147483649",
        r#""0x10""#,
        "{}",
        "[]",
        "[5]",
        "1e400",
        "99999999999999999999",
        r#""abc""#,
        "2147483647.9",
        "2147483648.0",
        "1e10",
        r#""- 1""#,
        r#""1 2""#,
        r#""2147483648""#,
        r#""7.""#,
        r#""NaN""#,
        r#""Infinity""#,
        "-2147483648.5",
        "-2147483649.0",
    ] {
        assert_eq!(line(value), None, "{value}");
    }
}

#[test]
fn a_plugin_findings_line_is_a_java_integer() {
    let line = |value: &str| {
        let body = format!(
            r#"{{"plugins":[{{"state":"produced","pluginId":"p","findings":[{{"ruleId":"r","line":{value}}}]}}]}}"#
        );
        ScanArtifacts::read(body.as_bytes())
            .ok()
            .map(|read| match &read.plugins[0] {
                PluginStep::Produced(produced) => produced.findings[0].line,
                _ => panic!(),
            })
    };
    for (value, expected) in [
        ("null", None),
        (r#""""#, None),
        (r#"" ""#, None),
        (r#""null""#, None),
        (r#""7""#, Some(7)),
        ("7.9", Some(7)),
    ] {
        assert_eq!(line(value), Some(expected), "{value}");
    }
    for value in ["true", "3000000000", "[]"] {
        assert_eq!(line(value), None, "{value}");
    }
}

#[test]
fn a_string_field_takes_a_scalars_text() {
    let rule = |value: &str| {
        ScanArtifacts::read(format!(r#"{{"secrets":[{{"rule":{value}}}]}}"#).as_bytes())
            .ok()
            .and_then(|read| read.secrets)
            .map(|secrets| secrets[0].rule.clone())
    };
    assert_eq!(rule("123"), Some(Some("123".into())));
    assert_eq!(rule("true"), Some(Some("true".into())));
    assert_eq!(rule(r#""""#), Some(Some(String::new())));
    assert_eq!(rule("null"), Some(None));
    for value in ["{}", "[]", r#"["a"]"#] {
        assert_eq!(rule(value), None, "{value}");
    }
}

#[test]
fn an_endpoint_is_normalised_as_its_constructor_does() {
    let endpoint = |json: &str| {
        ScanArtifacts::read(format!(r#"{{"apiEndpoints":[{json}]}}"#).as_bytes())
            .ok()
            .and_then(|read| read.api_endpoints)
            .map(|mut endpoints| endpoints.remove(0))
    };
    let get = endpoint(r#"{"method":"get","path":"x","authRequired":"TRUE"}"#).unwrap();
    assert_eq!(get.method.as_deref(), Some("GET"));
    assert_eq!(get.path, "/x");
    assert!(get.auth_required);
    assert_eq!(get.visibility, ApiVisibility::Unknown);
    let bare = endpoint("{}").unwrap();
    assert_eq!((bare.path.as_str(), bare.method), ("/", None));
    for (value, expected) in [
        ("true", true),
        ("false", false),
        ("null", false),
        (r#""true""#, true),
        (r#"" true""#, true),
        (r#""False""#, false),
        (r#""""#, false),
        (r#""  ""#, false),
        (r#""null""#, false),
        ("1", true),
        ("2", true),
        ("0", false),
    ] {
        assert_eq!(
            endpoint(&format!(r#"{{"authRequired":{value}}}"#)).map(|e| e.auth_required),
            Some(expected),
            "{value}"
        );
    }
    for value in [r#""yes""#, r#""1""#, "1.5", "{}"] {
        assert!(
            endpoint(&format!(r#"{{"authRequired":{value}}}"#)).is_none(),
            "{value}"
        );
    }
    for (value, expected) in [
        (r#""PUBLIC""#, ApiVisibility::Public),
        ("null", ApiVisibility::Unknown),
        ("0", ApiVisibility::Public),
        ("2", ApiVisibility::Unknown),
    ] {
        assert_eq!(
            endpoint(&format!(r#"{{"visibility":{value}}}"#)).map(|e| e.visibility),
            Some(expected),
            "{value}"
        );
    }
    for value in [r#""public""#, r#""bogus""#, "3", r#""""#] {
        assert!(
            endpoint(&format!(r#"{{"visibility":{value}}}"#)).is_none(),
            "{value}"
        );
    }
    assert!(endpoint(r#"{"lineNumber":"x"}"#).is_none());
}

#[test]
fn a_contract_keeps_its_declared_paths_nulls_included() {
    let contracts = read(
        r#"{"apiContracts":[{"contractPath":"a","endpointsCount":null,"declaredPaths":null},
                            {"declaredPaths":["a",null,1]}]}"#,
    )
    .api_contracts
    .unwrap();
    assert_eq!(contracts[0].endpoints_count, 0);
    assert!(contracts[0].declared_paths.is_empty());
    assert_eq!(
        contracts[1].declared_paths,
        [Some("a".into()), None, Some("1".into())]
    );
    assert!(refused(r#"{"apiContracts":[{"declaredPaths":"a"}]}"#));
}

#[test]
fn a_project_and_an_sbom_are_present_whatever_they_hold() {
    assert_eq!(
        read(r#"{"project":{"type":1,"version":2.5}}"#).project,
        Some(Project {
            kind: Some("1".into()),
            version: Some("2.5".into())
        })
    );
    assert_eq!(
        read(r#"{"project":{}}"#).project,
        Some(Project {
            kind: None,
            version: None
        })
    );
    assert_eq!(read(r#"{"project":null}"#).project, None);
    for sbom in ["{}", "[]", "\"x\"", "5", "true", "\"\""] {
        assert!(
            read(&format!(r#"{{"sbom":{sbom}}}"#)).sbom.is_some(),
            "{sbom}"
        );
    }
    assert!(
        read(r#"{"sbom":{"artifacts":[]}}"#)
            .sbom
            .unwrap()
            .is_catalogue()
    );
    assert!(
        !read(r#"{"sbom":{"descriptor":{"name":"syft"}}}"#)
            .sbom
            .unwrap()
            .is_catalogue()
    );
    assert!(!read(r#"{"sbom":[]}"#).sbom.unwrap().is_catalogue());
}

#[test]
fn the_sbom_column_is_written_as_jackson_writes_the_tree() {
    // `JsonNode.toString()` on what Jackson 2.22.4 read, members here in sorted order.
    let column = |json: &str| {
        read(&format!(r#"{{"sbom":{json}}}"#))
            .sbom
            .unwrap()
            .column()
    };
    assert_eq!(
        column(
            r#"{"a":[true,false,null,1.5,1E7,-0.0,1e-4,0.001,1234567.0,"x\u0000\u001f\n"],"c":{}}"#
        ),
        r#"{"a":[true,false,null,1.5,1.0E7,-0.0,1.0E-4,0.001,1234567.0,"x\u0000\u001F\n"],"c":{}}"#
    );
    assert_eq!(
        column(r#"{"artifacts":[{"id":"a","name":"n","version":2.50}]}"#),
        r#"{"artifacts":[{"id":"a","name":"n","version":2.5}]}"#
    );
    assert_eq!(column("1E7"), "1.0E7");
    assert_eq!(column("123456789.0"), "1.23456789E8");
    assert_eq!(column("1e-4"), "1.0E-4");
    assert_eq!(column("0.1"), "0.1");
    assert_eq!(column(r#""é \u001f/""#), "\"é\u{2028}\\u001F/\"");
}

#[test]
fn the_unreadable_reason_says_where() {
    let error = ScanArtifacts::read(br#"{"dependencies":[{"identifier":"C","severity":"high"}]}"#)
        .unwrap_err();
    assert_eq!(
        error.reason(),
        "dependencies[0].severity: not one of the values accepted for the enum"
    );
    assert_eq!(
        error.to_string(),
        "The result body is not a readable ScanArtifacts document."
    );
}

/// A reader that hands over one byte at a time: the byte-order mark and every token arrive in pieces.
struct ByteByByte<'a>(&'a [u8]);

impl std::io::Read for ByteByByte<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        match (self.0.split_first(), buffer.first_mut()) {
            (Some((first, rest)), Some(slot)) => {
                *slot = *first;
                self.0 = rest;
                Ok(1)
            }
            _ => Ok(0),
        }
    }
}

/// The control plane reads a result from the file it spooled it to: the same answer as from the bytes,
/// for every leniency and every refusal — or an agent's result would be read one way under 256 MiB of
/// memory and another without.
#[test]
fn the_two_readings_agree() {
    let bodies: &[&[u8]] = &[
        AGENT_BODY.as_bytes(),
        br#"{"dependencies":[],"secrets":[]}"#,
        // A byte-order mark, skipped; alone, or cut short, it is no content or not JSON.
        b"\xEF\xBB\xBF{\"dependencies\":[],\"secrets\":[]}",
        b"\xEF\xBB\xBF",
        b"\xEF\xBB",
        b"\xEF\xBB{}",
        // Whatever follows the document is never read.
        br#"{"dependencies":[],"secrets":[]} trailing"#,
        br#"{"dependencies":[],"secrets":[]}{"dependencies":"none"}"#,
        // A field given twice keeps its last value.
        br#"{"dependencies":"none","dependencies":[],"secrets":[]}"#,
        b"",
        b" ",
        b"{",
        b"{}",
        b"n",
        b"null",
        b"[]",
        b"12",
        b"not json",
        br#"{"dependencies":"none"}"#,
        br#"{"dependencies":[],"secrets":[],"sbom":{"bomFormat":"CycloneDX","components":[]}}"#,
        // Not UTF-8 inside a string.
        b"{\"dependencies\":[],\"secrets\":[],\"x\":\"\xFF\"}",
    ];
    for body in bodies {
        let from_bytes = ScanArtifacts::read(body);
        let whole = ScanArtifacts::read_from(*body).expect("a slice does not fail");
        let in_pieces = ScanArtifacts::read_from(ByteByByte(body)).expect("nor does this");
        let shown = String::from_utf8_lossy(body);
        assert_eq!(whole, from_bytes, "{shown}");
        assert_eq!(in_pieces, from_bytes, "{shown}");
    }
    // Both an accepted and a refused document were among them.
    assert!(ScanArtifacts::read(bodies[1]).is_ok() && ScanArtifacts::read(bodies[18]).is_err());
}

/// The file failing is this side's failure, and is not told to the agent as a document it sent wrong.
#[test]
fn a_reader_that_fails_is_an_error_of_its_own() {
    struct Failing;
    impl std::io::Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("the disk"))
        }
    }
    assert!(ScanArtifacts::read_from(Failing).is_err());
    let after_a_start = std::io::Read::chain(&b"{\"dependencies\":["[..], Failing);
    assert!(ScanArtifacts::read_from(after_a_start).is_err());
}
