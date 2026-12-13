use super::*;

fn file(content: &str) -> StoredFile {
    StoredFile {
        path: "rule-0001.yaml".into(),
        original_name: Some("x.yaml".into()),
        content: Some(content.into()),
    }
}

#[test]
fn a_name_is_required_and_bounded_before_any_file_is_read() {
    let refuse = |name: Option<&str>| {
        AcceptedSet::try_from(&UploadRequest {
            name: name.map(Into::into),
            files: None,
            ..UploadRequest::default()
        })
        .err()
        .map(|e| e.to_string())
    };
    assert_eq!(refuse(None).as_deref(), Some("A rule set needs a name."));
    assert_eq!(
        refuse(Some(" \t ")).as_deref(),
        Some("A rule set needs a name.")
    );
    assert_eq!(
        refuse(Some(&"n".repeat(256))).as_deref(),
        Some("A rule set's name is at most 255 characters.")
    );
    assert_eq!(refuse(Some("ok")).as_deref(), Some("No file was uploaded."));
}

#[test]
fn a_file_past_its_ceiling_and_too_many_files_are_refused() {
    let big = UploadedFile {
        name: Some("big.yaml".into()),
        content: Some("x".repeat(MAX_FILE_BYTES + 1)),
    };
    assert_eq!(
        accept(&[big]).err().map(|e| e.to_string()).as_deref(),
        Some("\"big.yaml\" is 524289 bytes, over the 524288 limit for one file.")
    );
    let many = vec![UploadedFile::default(); MAX_FILES + 1];
    assert_eq!(
        accept(&many).err().map(|e| e.to_string()).as_deref(),
        Some("Too many files: 8001, the limit is 8000.")
    );
    let chunk = "x".repeat(MAX_FILE_BYTES);
    let total: Vec<UploadedFile> = (0..65)
        .map(|i| UploadedFile {
            name: Some(format!("f{i}.yaml")),
            content: Some(chunk.clone()),
        })
        .collect();
    assert_eq!(
        accept(&total).err().map(|e| e.to_string()).as_deref(),
        Some("The upload exceeds 33554432 bytes in total.")
    );
}

#[test]
fn the_bundled_rule_is_read_from_the_java_tree() {
    assert_eq!(bundled_rule_ids(), vec!["vectispire.python.eval-on-input"]);
}

#[test]
fn the_impact_counts_open_issues_of_the_rules_that_leave_and_spares_the_bundled_ones() {
    let open: BTreeMap<String, i64> = [
        ("vectispire.python.eval-on-input".to_owned(), 4),
        ("java.sqli".to_owned(), 3),
        ("java.xss".to_owned(), 2),
        ("dir.rule".to_owned(), 1),
    ]
    .into();
    let active = [file("- id: java.sqli\n- id: java.xss\n")];
    let candidate = [file("- id: java.sqli\n- id: go.new\n")];
    let impact = activation_impact(&candidate, Some(&active), &open);
    assert_eq!(impact.losing_issues, vec!["dir.rule", "java.xss"]);
    assert_eq!(impact.affected_issues, 3);
    assert_eq!((impact.added_rules, impact.removed_rules), (1, 1));
    let back = deactivation_impact(Some(&active), &open);
    assert_eq!(
        back.losing_issues,
        vec!["dir.rule", "java.sqli", "java.xss"]
    );
    assert_eq!(back.affected_issues, 6);
    assert_eq!(back.removed_rules, 2);
}

#[test]
fn a_loss_is_carried_out_only_against_its_exact_number() {
    let impact = TriageImpact {
        losing_issues: (0..12).map(|i| format!("r{i:02}")).collect(),
        affected_issues: 40,
        added_rules: 0,
        removed_rules: 12,
    };
    assert!(refuse_unless_accepted(&impact, Some(40), Gesture::Activation).is_ok());
    let none = refuse_unless_accepted(&impact, None, Gesture::Activation).err();
    assert_eq!(
        none.map(|e| e.message).as_deref(),
        Some(
            "Activating this rule set resolves 40 open issue(s) at the next scan, with their triage: 12 rule(s) holding them leave — r00, r01, r02, r03, r04, r05, r06, r07, r08, r09 and 2 more. Send acceptLosing: 40 to go ahead."
        )
    );
    let stale = refuse_unless_accepted(&impact, Some(41), Gesture::Deactivation).err();
    assert_eq!(
        stale.map(|e| e.message).as_deref(),
        Some(
            "Returning to the bundled rules resolves 40 open issue(s) at the next scan, with their triage: 12 rule(s) holding them leave — r00, r01, r02, r03, r04, r05, r06, r07, r08, r09 and 2 more. You accepted 41; the backlog reads 40 now. Send acceptLosing: 40 to go ahead."
        )
    );
    assert!(refuse_unless_accepted(&TriageImpact::default(), Some(7), Gesture::Activation).is_ok());
    assert_eq!(
        accepted_loss(&TriageImpact::default()),
        "No open issue resolves."
    );
}

#[test]
fn a_blank_note_is_absent_and_a_long_one_refused() {
    assert_eq!(activation_note(None), Ok(None));
    assert_eq!(activation_note(Some(" \u{2003} ")), Ok(None));
    assert_eq!(
        activation_note(Some("  shown 3  ")),
        Ok(Some("shown 3".to_owned()))
    );
    assert!(activation_note(Some(&"n".repeat(16_001))).is_err());
}

#[test]
fn coverage_says_unconfigured_partial_or_covered() {
    let bare = Coverage::assess(&[], &["pkg:maven/".to_owned()]);
    assert_eq!(bare.state, CoverageState::Unconfigured);
    assert!(bare.uncovered.is_empty());
    assert_eq!(bare.rule_files, 2);
    let java = StoredFile {
        path: "rule-0001.yaml".into(),
        original_name: Some("java/sqli.yaml".into()),
        content: Some(String::new()),
    };
    let partial = Coverage::assess(
        std::slice::from_ref(&java),
        &["pkg:maven/".into(), "pkg:npm/".into(), "pkg:deb/".into()],
    );
    assert_eq!(partial.state, CoverageState::Partial);
    assert_eq!(partial.uncovered, vec!["npm"]);
    assert_eq!(partial.languages_with_rules, vec!["java", "python"]);
    let covered = Coverage::assess(&[java], &["pkg:gradle/".into()]);
    assert_eq!(covered.state, CoverageState::Covered);
}
