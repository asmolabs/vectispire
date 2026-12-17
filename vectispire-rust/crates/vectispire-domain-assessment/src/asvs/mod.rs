//! Dedicated OWASP ASVS 5.0 project assessment — catalogue, curated deterministic CWE/ASVS mapping,
//! evaluator, and CSV/JSON export.

pub mod catalogue;
pub mod evaluate;
pub mod export;
pub mod mapping;

pub use catalogue::{CatalogueLang, Requirement, STANDARD_VERSION};
pub use evaluate::{
    AsvsError, EndpointFact, IssueFact, ProjectFacts, RepositoryFacts, StoredDecision,
    TestSuiteFact, ValidatedEntry, evaluate_project, overview_of, suite_asvs_ids,
};
pub use export::to_csv;
pub use mapping::{CWE_TO_ASVS, RULESET_LABEL, match_finding, ruleset_version};
pub use vectispire_contracts::asvs::*;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::issue::{FindingType, Severity};
    use crate::rules::Language;
    use std::collections::BTreeSet;
    use vectispire_kernel::instant::Instant;
    use vectispire_kernel::lenient::Lenient;

    fn now() -> Instant {
        Instant::utc(2026, 12, 17, 10, 0, 0).unwrap_or(Instant::EPOCH)
    }

    #[test]
    fn embedded_catalogue_matches_official_asvs_5_0_counts_in_both_languages() {
        assert_eq!(catalogue::all(CatalogueLang::En).len(), 345);
        assert_eq!(catalogue::all(CatalogueLang::Fr).len(), 345);
        assert_eq!(
            catalogue::for_level(CatalogueLang::En, AsvsLevel::L1).count(),
            70
        );
        assert_eq!(
            catalogue::for_level(CatalogueLang::En, AsvsLevel::L2).count(),
            253
        );
        assert_eq!(
            catalogue::for_level(CatalogueLang::En, AsvsLevel::L3).count(),
            345
        );
        assert_eq!(
            catalogue::for_level(CatalogueLang::Fr, AsvsLevel::L1).count(),
            70
        );
        assert!(catalogue::is_valid_req_id("V1.2.4"));
        assert!(!catalogue::is_valid_req_id("V99.9.9"));
    }

    #[test]
    fn every_cwe_mapping_target_exists_in_asvs_5_0_0() {
        for (cwe, reqs) in CWE_TO_ASVS {
            assert!(!reqs.is_empty(), "CWE-{cwe} maps to nothing");
            for req in *reqs {
                assert!(
                    catalogue::is_valid_req_id(req),
                    "CWE-{cwe} points to unknown ASVS 5.0.0 ID {req}"
                );
            }
        }
    }

    #[test]
    fn every_owasp_pack_asvs_tag_exists_in_asvs_5_0_0() {
        let files = [
            include_str!("../../../../rules/owasp-pack/csharp/owasp-csharp-2021.yaml"),
            include_str!("../../../../rules/owasp-pack/java/owasp-java-2021.yaml"),
            include_str!(
                "../../../../rules/owasp-pack/java/owasp-java-spring-properties-2021.yaml"
            ),
            include_str!("../../../../rules/owasp-pack/python/owasp-python-2021.yaml"),
            include_str!("../../../../rules/owasp-pack/rust/owasp-rust-2021.yaml"),
            include_str!("../../../../rules/owasp-pack/yaml/owasp-spring-config-2021.yaml"),
        ];
        let mut total_tags = 0usize;
        for content in files {
            for line in content.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("- V") {
                    let candidate = format!("V{rest}");
                    assert!(
                        catalogue::is_valid_req_id(&candidate),
                        "owasp-pack declares invalid ASVS 5.0.0 ID {candidate}"
                    );
                    total_tags += 1;
                }
            }
        }
        assert!(
            total_tags >= 60,
            "expected >= 60 ASVS tags in owasp-pack, got {total_tags}"
        );
    }

    #[test]
    fn open_findings_suggest_no_and_contradict_compliant_decisions() {
        let facts = ProjectFacts {
            project_id: 7,
            project_name: "Payments".to_owned(),
            solution_name: Some("Core".to_owned()),
            repositories: vec![RepositoryFacts {
                id: 11,
                name: "payments-api".to_owned(),
                has_sbom: true,
                purls: BTreeSet::from(["pkg:cargo/axum@0.8.0".to_owned()]),
                languages: BTreeSet::from([Language::Rust]),
                unauthenticated_endpoints: Vec::new(),
                excerpts: None,
            }],
            open_issues: vec![IssueFact {
                issue_id: 101,
                repository_id: 11,
                kind: FindingType::Sast,
                severity: Severity::High,
                kev: false,
                identifier: Some("vectispire.rust.owasp.a03.sqlx-formatted-query".to_owned()),
                file_path: Some("src/orders.rs".to_owned()),
                line: Some(42),
                tool: "semgrep".to_owned(),
                cwes: Some("CWE-89".to_owned()),
                asvs_refs: Some("V1.2.4".to_owned()),
            }],
            test_suites: vec![TestSuiteFact {
                repository_id: 11,
                suite_name: "security::asvs_v8_2_2_idor_returns_404".to_owned(),
                tests: 5,
                failures: 0,
                errors: 0,
                skipped: 0,
            }],
            decisions: vec![StoredDecision {
                req_id: "V1.2.4".to_owned(),
                status: Lenient::from(AsvsDecisionStatus::Compliant),
                comment: Some("We use sqlx".to_owned()),
                evidence_url: None,
                decided_by: "alice".to_owned(),
                decided_at: now(),
            }],
        };

        let view = evaluate_project(&facts, AsvsLevel::L2, CatalogueLang::Fr, now());
        assert_eq!(view.summary.total, 253);
        assert_eq!(view.summary.contradicted, 1);

        let sqli = view
            .requirements
            .iter()
            .find(|r| r.req_id == "V1.2.4")
            .expect("V1.2.4");
        assert_eq!(sqli.measured, AsvsMeasuredStatus::FailByFindings);
        assert_eq!(sqli.divergence, AsvsDivergence::Contradicted);
        assert_eq!(
            sqli.suggestion.as_ref().map(|s| (s.kind, s.supported)),
            Some((AsvsSuggestionKind::No, true))
        );

        let idor = view
            .requirements
            .iter()
            .find(|r| r.req_id == "V8.2.2")
            .expect("V8.2.2");
        assert_eq!(idor.measured, AsvsMeasuredStatus::PassByTests);
        assert_eq!(
            idor.suggestion.as_ref().map(|s| (s.kind, s.supported)),
            Some((AsvsSuggestionKind::Yes, true))
        );

        // V17 WebRTC is suggested NotApplicable (unsupported -> requires human confirmation)
        // because every repository has a complete SBOM + language census and no WebRTC dep.
        let webrtc = view
            .requirements
            .iter()
            .find(|r| r.chapter_id == "V17")
            .expect("V17");
        assert_eq!(
            webrtc.suggestion.as_ref().map(|s| (s.kind, s.supported)),
            Some((AsvsSuggestionKind::NotApplicable, false))
        );
    }

    #[test]
    fn incomplete_inventory_never_suggests_not_applicable() {
        let facts = ProjectFacts {
            project_id: 1,
            project_name: "Partial".to_owned(),
            repositories: vec![
                RepositoryFacts {
                    id: 1,
                    name: "a".to_owned(),
                    has_sbom: true,
                    purls: BTreeSet::new(),
                    languages: BTreeSet::from([Language::Rust]),
                    ..RepositoryFacts::default()
                },
                RepositoryFacts {
                    id: 2,
                    name: "b".to_owned(),
                    has_sbom: false,
                    purls: BTreeSet::new(),
                    languages: BTreeSet::new(),
                    ..RepositoryFacts::default()
                },
            ],
            ..ProjectFacts::default()
        };
        let view = evaluate_project(&facts, AsvsLevel::L2, CatalogueLang::En, now());
        assert!(
            view.requirements
                .iter()
                .all(|r| r.suggestion.as_ref().map(|s| s.kind)
                    != Some(AsvsSuggestionKind::NotApplicable))
        );
    }

    #[test]
    fn entry_validation_enforces_catalogue_id_na_justification_and_http_url() {
        assert!(matches!(
            ValidatedEntry::parse(
                "V99.1.1",
                &AsvsEntryRequest {
                    status: AsvsDecisionStatus::Compliant,
                    comment: None,
                    evidence_url: None,
                }
            ),
            Err(AsvsError::UnknownRequirement(_))
        ));
        assert!(matches!(
            ValidatedEntry::parse(
                "V17.1.1",
                &AsvsEntryRequest {
                    status: AsvsDecisionStatus::NotApplicable,
                    comment: Some("   ".to_owned()),
                    evidence_url: None,
                }
            ),
            Err(AsvsError::JustificationRequired)
        ));
        assert!(matches!(
            ValidatedEntry::parse(
                "V1.2.4",
                &AsvsEntryRequest {
                    status: AsvsDecisionStatus::Compliant,
                    comment: None,
                    evidence_url: Some("javascript:alert(1)".to_owned()),
                }
            ),
            Err(AsvsError::InvalidEvidenceUrl)
        ));
        let ok = ValidatedEntry::parse(
            "V1.2.4",
            &AsvsEntryRequest {
                status: AsvsDecisionStatus::Compliant,
                comment: Some("Verified".to_owned()),
                evidence_url: Some("https://wiki.example.com/asvs".to_owned()),
            },
        )
        .expect("valid");
        assert_eq!(ok.req_id, "V1.2.4");
    }

    #[test]
    fn csv_export_neutralises_spreadsheet_formulas() {
        let facts = ProjectFacts {
            project_id: 1,
            project_name: "=CMD()".to_owned(),
            ..ProjectFacts::default()
        };
        let view = evaluate_project(&facts, AsvsLevel::L1, CatalogueLang::En, now());
        let csv = to_csv(&view);
        assert!(csv.contains("\"'=CMD()\","));
    }
}
