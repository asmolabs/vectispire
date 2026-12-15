//! `ScanDispatcher.write`'s columns, `ExaminedTypesTest` and `DetectedLanguagesTest`. The
//! `plugin_steps` texts are what `PluginOutcome.write` printed on Jackson 2.22.4 for the same bodies.

use super::*;

fn read(body: &str) -> ScanArtifacts {
    ScanArtifacts::read(body.as_bytes()).unwrap_or_else(|e| panic!("{}", e.reason()))
}

#[test]
fn a_scan_that_observed_nothing_and_failed_is_failed() {
    let failed = r#"{"failures":[{"step":"dependencies","reason":"pull access denied"}]}"#;
    assert_eq!(status(&read(failed)), ScanStatus::Failed);
    // Nothing observed and nothing failed: a task asked to run no step stays completed.
    assert_eq!(status(&read("{}")), ScanStatus::Completed);
    // One step that ran and found nothing is an observation, whatever else failed.
    assert_eq!(
        status(&read(
            r#"{"secrets":[],"failures":[{"step":"sast","reason":"timeout"}]}"#
        )),
        ScanStatus::Completed
    );
    assert_eq!(
        status(&read(
            r#"{"plugins":[{"state":"produced","pluginId":"p","findings":[]}],"failures":[{"step":"a","reason":"b"}]}"#
        )),
        ScanStatus::Completed
    );
    // An SBOM, a manifest and a not-applicable plugin observe nothing.
    assert_eq!(
        status(&read(
            r#"{"sbom":{"artifacts":[]},"project":{"type":"npm"},"apiEndpoints":[],
                "plugins":[{"state":"not_applicable","pluginId":"p"}],"failures":[{"step":"a","reason":"b"}]}"#
        )),
        ScanStatus::Failed
    );
}

#[test]
fn the_failures_are_joined_and_cut() {
    assert_eq!(failure_summary(&read("{}")), None);
    assert_eq!(
        failure_summary(&read(
            r#"{"failures":[{"step":"secrets","reason":"gitleaks exited 2"},{"step":null},{"reason":"r"}]}"#
        ))
        .as_deref(),
        Some("secrets: gitleaks exited 2 | null: null | null: r")
    );
    let long = "x".repeat(1_992);
    let summary = failure_summary(&read(&format!(
        r#"{{"failures":[{{"step":"a","reason":"{long}"}},{{"step":"b","reason":"c"}}]}}"#
    )))
    .unwrap();
    assert_eq!(summary.len(), FAILURE_SUMMARY_MAX);
    assert!(summary.starts_with("a: x") && summary.ends_with(" | b:"));
}

#[test]
fn the_examined_types_are_sorted_wire_names() {
    assert_eq!(examined_types(&BTreeSet::new()), "");
    assert_eq!(
        examined_types(
            &[
                FindingType::Secret,
                FindingType::Iac,
                FindingType::Vulnerability
            ]
            .into()
        ),
        "iac,secret,vulnerability"
    );
}

#[test]
fn the_detected_languages_keep_their_three_answers() {
    assert_eq!(detected_languages(None), None, "no census: unknown");
    assert_eq!(
        detected_languages(Some(&BTreeSet::new())).as_deref(),
        Some("")
    );
    let names = ["typescript", " Java ", "zig", "java"]
        .map(String::from)
        .into();
    assert_eq!(
        detected_languages(Some(&names)).as_deref(),
        Some("java,typescript")
    );
}

#[test]
fn the_plugin_steps_are_written_as_jackson_wrote_them() {
    assert_eq!(plugin_steps(&read(r#"{"plugins":[]}"#).plugins), None);
    let steps = read(
        r#"{"plugins":[{"state":"produced","pluginId":"acme-lint","manifestDigest":"d1","toolName":"acme","toolVersion":"4.2","findings":[{"ruleId":"A","severity":"HIGH"},{"ruleId":"B"}],"signature":"verified"},{"state":"not_applicable","pluginId":"java-only","manifestDigest":"d3","languages":["typescript","java","go"]},{"state":"absent","pluginId":"broken","manifestDigest":"d4","reason":"exited with 2"},{"state":"refused","pluginId":"u","manifestDigest":"d","refusal":"registry_authentication_required","reason":"no signer"},{"state":"produced","pluginId":"lost","manifestDigest":"d5"}]}"#,
    )
    .plugins;
    assert_eq!(
        plugin_steps(&steps).as_deref(),
        Some(
            r#"[{"pluginId":"acme-lint","manifestDigest":"d1","state":"produced","findings":2,"languages":[],"reason":null,"refusal":null,"signature":"verified"},{"pluginId":"java-only","manifestDigest":"d3","state":"not_applicable","findings":null,"languages":["go","java","typescript"],"reason":null,"refusal":null,"signature":null},{"pluginId":"broken","manifestDigest":"d4","state":"absent","findings":null,"languages":[],"reason":"exited with 2","refusal":null,"signature":null},{"pluginId":"u","manifestDigest":"d","state":"refused","findings":null,"languages":[],"reason":"no signer","refusal":"registry_authentication_required","signature":null},{"pluginId":"lost","manifestDigest":"d5","state":"absent","findings":null,"languages":[],"reason":"the executor reported the plugin as run without a list of findings","refusal":null,"signature":null}]"#
        )
    );
    let escaped = read(
        r#"{"plugins":[{"state":"refused","refusal":"later"},{"state":"produced","pluginId":"x","findings":[],"signature":"not_required"},{"state":"absent","pluginId":"q\"\\\u0001\u001f\b\f\n\r\t\u007fé /😀</script>&<>'","reason":"r"}]}"#,
    )
    .plugins;
    assert_eq!(
        plugin_steps(&escaped).as_deref(),
        Some(
            "[{\"pluginId\":null,\"manifestDigest\":null,\"state\":\"refused\",\"findings\":null,\"languages\":[],\"reason\":null,\"refusal\":null,\"signature\":null},{\"pluginId\":\"x\",\"manifestDigest\":null,\"state\":\"produced\",\"findings\":0,\"languages\":[],\"reason\":null,\"refusal\":null,\"signature\":\"not_required\"},{\"pluginId\":\"q\\\"\\\\\\u0001\\u001F\\b\\f\\n\\r\\t\u{7f}é\u{2028}/😀</script>&<>'\",\"manifestDigest\":null,\"state\":\"absent\",\"findings\":null,\"languages\":[],\"reason\":\"r\",\"refusal\":null,\"signature\":null}]"
        )
    );
    assert_eq!(
        plugin_steps(&read(r#"{"plugins":[{"state":"not_applicable","pluginId":"n"}]}"#).plugins)
            .as_deref(),
        Some(
            r#"[{"pluginId":"n","manifestDigest":null,"state":"not_applicable","findings":null,"languages":[],"reason":null,"refusal":null,"signature":null}]"#
        )
    );
}

#[test]
fn the_columns_of_an_accepted_result() {
    let artifacts = read(
        r#"{"sbom":{"artifacts":[]},"project":{"type":"maven"},"languages":["java","zig"],
            "secrets":[],"failures":[{"step":"sast","reason":"semgrep timed out"}],"duration":"PT1M30S"}"#,
    );
    let reconciliation = Reconciliation {
        created: 2,
        resolved: 5,
        reopened: 1,
        still_open: 3,
        issue_ids: Vec::new(),
    };
    let columns = ResultColumns::of(&artifacts, &[FindingType::Secret].into(), &reconciliation);
    assert_eq!(
        columns,
        ResultColumns {
            status: ScanStatus::Completed,
            findings_count: 6,
            new_issues_count: 2,
            resolved_issues_count: 5,
            duration_ms: Some(90_000),
            sbom: Some(r#"{"artifacts":[]}"#.into()),
            project: Some(Project {
                kind: Some("maven".into()),
                version: None
            }),
            error: Some("sast: semgrep timed out".into()),
            plugin_steps: None,
            examined_types: "secret".into(),
            detected_languages: Some("java".into()),
        }
    );
    let nothing = ResultColumns::of(&read("{}"), &BTreeSet::new(), &Reconciliation::default());
    assert_eq!(
        (
            nothing.duration_ms,
            nothing.sbom,
            nothing.project,
            nothing.detected_languages
        ),
        (None, None, None, None)
    );
}
