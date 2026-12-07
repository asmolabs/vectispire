use super::*;

fn raw(name: &str, license: &str, repo: Option<i64>, container: Option<i64>) -> RawEntry {
    RawEntry {
        name: Some(name.to_owned()),
        raw_version: None,
        purl: None,
        license: license.to_owned(),
        repo_id: repo,
        container_id: container,
    }
}

#[test]
fn an_entry_is_judged_by_the_policy_and_named_after_its_target() {
    let names = TargetNames {
        repositories: [(7, "payments".to_owned())].into(),
        containers: [(3, "nginx:1.27".to_owned())].into(),
    };
    let entries = ordered(judged(
        vec![
            raw("gpl-lib", "GPL-3.0-only", Some(7), Some(3)),
            raw("mit-lib", "MIT", None, Some(3)),
            raw("loose", "Weird-1.0", None, None),
        ],
        &LicensePolicy::default(),
        &names,
    ));
    assert_eq!(
        entries
            .iter()
            .map(|e| e.target_name.as_str())
            .collect::<Vec<_>>(),
        vec!["nginx:1.27", "General", "payments"]
    );
    let gpl = &entries[2];
    assert_eq!(gpl.risk_category, LicenseRiskCategory::StrongCopyleft);
    assert!(!gpl.compliant);
    assert_eq!(
        gpl.violation_reason.as_deref(),
        Some("License GPL-3.0-only is forbidden under active compliance policy (STRONG_COPYLEFT)")
    );
    assert_eq!(gpl.package_version, "unknown");
    assert_eq!(entries[1].target(), None);

    let summary = LicenseSummary::from(entries.as_slice());
    assert_eq!(
        (
            summary.total_dependencies,
            summary.unique_licenses,
            summary.non_compliant_count
        ),
        (3, 3, 1)
    );
    assert_eq!(summary.breakdown_by_risk.len(), 5);
    let json = serde_json::to_value(&summary).unwrap_or_default();
    assert_eq!(json["breakdownByRisk"]["STRONG_COPYLEFT"], 1);
}

#[test]
fn a_conflict_depends_on_the_release_and_a_permissive_licence_is_none() {
    let entries = judged(
        vec![
            raw("gpl", "GPL-3.0-only", Some(1), None),
            raw("mit", "MIT", Some(1), None),
            raw("odd", "Weird-1.0", Some(1), None),
        ],
        &LicensePolicy::default(),
        &TargetNames::default(),
    );
    let verdicts = |proprietary| {
        entries
            .iter()
            .filter_map(|e| LicenseConflict::of(e, proprietary))
            .map(|c| (c.compatibility, c.verdict))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        verdicts(true),
        vec![
            (
                Compatibility::IncompatibleBlocking,
                ConflictVerdict::StrongCopyleftProprietary
            ),
            (Compatibility::Conditional, ConflictVerdict::UnknownLicence),
        ]
    );
    assert_eq!(
        verdicts(false)[0].1,
        ConflictVerdict::StrongCopyleftReciprocal
    );
    assert_eq!(matrix().len(), 9);
}

#[test]
fn a_policy_is_normalized_and_stored_as_java_stores_it() {
    let request: LicensePolicyRequest = serde_json::from_value(serde_json::json!({
        "disallowedCategories": ["FORBIDDEN", null, "STRONG_COPYLEFT"],
        "explicitlyAllowedLicenses": [" mit ", "", null, "Apache-2.0"],
    }))
    .unwrap_or_default();
    let policy = NewPolicy::try_from(&request).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        policy.columns(),
        (
            "STRONG_COPYLEFT,FORBIDDEN".to_owned(),
            "APACHE-2.0,MIT".to_owned(),
            String::new()
        )
    );
    assert_eq!(
        policy.audit_description(),
        "Updated open source license compliance policy (disallowed=[STRONG_COPYLEFT, FORBIDDEN])"
    );
    let comma = LicensePolicyRequest {
        explicitly_disallowed_licenses: Some(vec![Some("GPL-2.0,GPL-3.0".into())]),
        ..LicensePolicyRequest::default()
    };
    assert_eq!(
        NewPolicy::try_from(&comma).map_err(|e| e.0),
        Err("\"GPL-2.0,GPL-3.0\" contains a comma: list each disallowed licence as an entry of its own.".to_owned())
    );
    // The stored row reads back as the policy it was.
    let (categories, allowed, disallowed) = policy.columns();
    let read = LicensePolicy::stored(Some(&categories), Some(&allowed), Some(&disallowed));
    assert_eq!(
        LicensePolicyView::from(&read),
        LicensePolicyView::from(&policy)
    );
}
