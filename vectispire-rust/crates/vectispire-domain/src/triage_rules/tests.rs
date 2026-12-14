//! `PathGlobTest` and `TriageRuleTermsTest`, and what the Rust side adds: the stored match, the sentences.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::target::ScanTarget;
use vectispire_kernel::ids::RepositoryId;

fn now() -> Instant {
    Instant::parse("2026-12-04T10:00:00Z").unwrap()
}

fn glob(pattern: &str) -> PathGlob {
    PathGlob::parse(Some(pattern)).unwrap_or_else(|e| panic!("{pattern}: {e}"))
}

// ---- the glob ----

#[test]
fn a_glob_covers_what_it_names_and_nothing_else() {
    let cases = [
        ("src/test/**", "src/test/Fixtures.java", true),
        ("src/test/**", "src/test/a/b/c/key.json", true),
        ("src/test/**", "src/main/App.java", false),
        // A directory whose name merely starts like the literal is another directory.
        ("src/test/**", "src/tests/x.java", false),
        ("**/fixtures/**", "a/b/fixtures/c.json", true),
        ("**/fixtures/**", "fixtures/c.json", true),
        ("**/fixtures/**", "a/fixtures.json", false),
        ("**/__tests__/*.js", "web/__tests__/login.js", true),
        ("**/__tests__/*.js", "web/__tests__/deep/login.js", false),
        ("test/*.json", "test/a.json", true),
        ("test/*.json", "test/a.yaml", false),
        ("test/?.json", "test/a.json", true),
        ("test/?.json", "test/ab.json", false),
        // The repository's root, however a scanner spells it.
        ("src/test/**", "./src/test/x", true),
        ("src/test/**", "/src/test/x", true),
        // Case is the scanner's: a rule does not fold it.
        ("src/test/**", "src/Test/x", false),
        ("**", "anything/at/all.txt", true),
        // `**` at the end needs nothing after it; a literal at the end needs exactly it.
        ("src/test/**", "src/test", true),
        ("src/test", "src/test/x", false),
        ("src/**/x.json", "src/x.json", true),
        ("src/**/x.json", "src/a/b/x.json", true),
        ("src/**/**/x.json", "src/a/x.json", true),
    ];
    for (pattern, path, covered) in cases {
        assert_eq!(
            glob(pattern).matches(Some(path)),
            covered,
            "{pattern} over {path}"
        );
    }
}

#[test]
fn a_finding_with_no_path_is_covered_by_everything_alone() {
    assert!(glob("**").matches(None));
    assert!(glob("**").matches(Some("")));
    assert!(glob("**").matches(Some("  ")));
    assert!(!glob("*").matches(None));
    assert!(!glob("src/test/**").matches(None));
}

#[test]
fn whether_a_glob_names_a_directory() {
    let cases = [
        ("src/test/**", true),
        ("**/fixtures/**", true),
        ("**/fixtures/*.json", true),
        ("test/*.json", true),
        ("**", false),
        ("*", false),
        ("**/*.json", false),
        // A literal file name is not a directory.
        ("**/config.json", false),
        ("*/fixtures*/**", false),
        ("a?/b", false),
    ];
    for (pattern, directory) in cases {
        assert_eq!(glob(pattern).names_a_directory(), directory, "{pattern}");
    }
}

#[test]
fn a_pattern_the_matcher_does_not_read_is_refused_never_read_leniently() {
    for pattern in [
        " ",
        "/src/test/**",
        "src\\test\\**",
        "src/[ab]/**",
        "src/{a,b}/**",
        "src/a]/**",
        "src/a}/**",
        "src//test",
        "src/test/",
        "../secrets/**",
        "./src/**",
        "src/**test/x",
        "src/test**/x",
    ] {
        assert!(PathGlob::parse(Some(pattern)).is_err(), "{pattern:?}");
    }
    assert!(PathGlob::parse(None).is_err());
}

#[test]
fn the_refusals_say_what_to_write() {
    let refused = |p: &str| PathGlob::parse(Some(p)).unwrap_err().0;
    assert!(refused("/a").contains("relative to the repository"));
    assert!(refused("a\\b").contains("backslash"));
    assert!(refused("a/[b]").contains("\"[\""));
    assert!(refused("a//b").contains("empty segment"));
    assert!(refused("a/../b").contains(". or .."));
    assert!(refused("a/**b").contains("segment of its own"));
    assert!(PathGlob::parse(None).unwrap_err().0.contains("src/test/**"));
}

#[test]
fn an_overlong_pattern_is_refused_and_one_at_the_bound_is_read() {
    let refused = PathGlob::parse(Some(&format!("{}b", "a/".repeat(250)))).unwrap_err();
    assert!(refused.0.contains("500"), "{refused}");
    // 500 exactly: read.
    assert!(PathGlob::parse(Some(&format!("{}bb", "a/".repeat(249)))).is_ok());
}

#[test]
fn repeated_any_directories_collapse_and_the_pattern_is_kept_as_written() {
    let parsed = glob("  src/**/**/test/** ");
    assert_eq!(parsed.pattern(), "src/**/**/test/**");
    assert_eq!(parsed.to_string(), "src/**/**/test/**");
    assert_eq!(parsed.segments, ["src", "**", "test", "**"]);
}

/// The reason this is not a regular expression: a backtracking engine given `*a*a*a…*b` over a long run of
/// `a` takes exponential time. The table here is bounded by the product of the lengths.
#[test]
fn the_worst_input_a_scanner_could_write_costs_the_product_of_the_lengths() {
    let pattern = format!("**/{}*b/**/{}*b", "*a".repeat(40), "*a".repeat(40));
    let path = format!(
        "{}{}",
        format!("{}/", "a".repeat(400)).repeat(20),
        "a".repeat(400)
    );
    let started = std::time::Instant::now();
    assert!(!glob(&pattern).matches(Some(&path)));
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}

// ---- the terms ----

fn proposal(
    kind: &str,
    identifier: Option<&str>,
    path: &str,
    status: &str,
    justification: Option<&str>,
    days: i64,
) -> Proposal {
    Proposal {
        kind: Some(kind.into()),
        identifier: identifier.map(Into::into),
        path: Some(path.into()),
        tool: None,
        status: Some(status.into()),
        justification: justification.map(Into::into),
        comment: Some("Placeholders written for the tests".into()),
        expires_at: Some(now() + Duration::days(days)),
    }
}

fn secret(identifier: Option<&str>, path: &str, days: i64) -> Proposal {
    proposal(
        "secret",
        identifier,
        path,
        "not_affected",
        Some("component_not_present"),
        days,
    )
}

fn sast(status: &str, justification: Option<&str>, days: i64) -> Proposal {
    proposal("sast", None, "src/test/**", status, justification, days)
}

fn refusal(proposal: &Proposal) -> String {
    validate(proposal, now()).unwrap_err().0
}

fn candidate<'a>(
    kind: &'a str,
    identifier: Option<&'a str>,
    path: &'a str,
    tool: Option<&'a str>,
) -> Candidate<'a> {
    Candidate {
        kind,
        identifier,
        path: Some(path),
        tool,
    }
}

#[test]
fn a_narrow_secret_rule_passes_and_always_takes_two_people() {
    let terms = validate(&secret(Some("generic-api-key"), "src/test/**", 90), now()).unwrap();
    assert_eq!(
        terms.matching.identifier.as_deref(),
        Some("generic-api-key")
    );
    assert_eq!(terms.matching.kind, FindingType::Secret);
    assert_eq!(terms.matching.path.pattern(), "src/test/**");
    assert!(terms.always_takes_two_people());
    assert_eq!(terms.decision.status, TriageStatus::NotAffected);
    assert_eq!(
        terms.decision.justification,
        Some(VexJustification::ComponentNotPresent)
    );
    assert_eq!(terms.decision.comment, "Placeholders written for the tests");
}

#[test]
fn a_secret_rule_names_one_scanner_rule() {
    assert!(refusal(&secret(None, "src/test/**", 30)).contains("one scanner rule exactly"));
    assert!(refusal(&secret(Some("  "), "src/test/**", 30)).contains("one scanner rule exactly"));
    // Another type may cover every identifier.
    assert_eq!(
        validate(&sast("will_not_fix", None, 30), now())
            .unwrap()
            .matching
            .identifier,
        None
    );
}

#[test]
fn a_secret_rule_names_a_directory() {
    for everywhere in ["**", "*", "**/*.json", "**/config.json"] {
        assert!(
            refusal(&secret(Some("generic-api-key"), everywhere, 30)).contains("directory"),
            "{everywhere}"
        );
    }
    // Any other type may cover the whole scope.
    assert!(
        validate(
            &proposal("sast", None, "**", "will_not_fix", None, 30),
            now()
        )
        .is_ok()
    );
}

#[test]
fn a_secret_rule_is_reviewed_within_a_quarter_where_another_waits_a_year() {
    assert!(refusal(&secret(Some("generic-api-key"), "src/test/**", 91)).contains("90"));
    assert!(validate(&secret(Some("generic-api-key"), "src/test/**", 90), now()).is_ok());
    assert!(validate(&sast("will_not_fix", None, 91), now()).is_ok());
}

#[test]
fn a_secret_rule_matches_its_rule_id_exactly() {
    let matching = validate(&secret(Some("jwt"), "src/test/**", 30), now())
        .unwrap()
        .matching;
    assert!(matching.matches(&candidate("secret", Some("jwt"), "src/test/a.json", None)));
    assert!(!matching.matches(&candidate(
        "secret",
        Some("jwt-token"),
        "src/test/a.json",
        None
    )));
    assert!(!matching.matches(&candidate("secret", Some("JWT"), "src/test/a.json", None)));
    assert!(!matching.matches(&candidate("secret", None, "src/test/a.json", None)));
    assert!(!matching.matches(&candidate("secret", Some("jwt"), "src/main/a.json", None)));
    assert!(!matching.matches(&candidate("sast", Some("jwt"), "src/test/a.json", None)));
}

#[test]
fn a_rule_never_declares_fixed() {
    assert!(refusal(&sast("fixed", None, 30)).contains("cannot declare fixed"));
}

#[test]
fn a_rule_settles() {
    for status in [
        "affected",
        "under_review",
        "pending_approval",
        "nonsense",
        " ",
    ] {
        assert!(
            refusal(&sast(status, None, 30)).contains("not_affected or will_not_fix"),
            "{status}"
        );
    }
    let mut none = sast("will_not_fix", None, 30);
    none.status = None;
    assert!(refusal(&none).contains("not_affected or will_not_fix"));
}

#[test]
fn not_affected_carries_its_justification_and_will_not_fix_none() {
    assert!(refusal(&sast("not_affected", None, 30)).contains("justification is required"));
    assert!(
        refusal(&sast("will_not_fix", Some("component_not_present"), 30))
            .contains("carries no VEX justification")
    );
    assert!(
        refusal(&sast("not_affected", Some("made_up"), 30)).contains("Unknown VEX justification")
    );
    assert_eq!(
        validate(
            &sast("not_affected", Some("component_not_present"), 30),
            now()
        )
        .unwrap()
        .decision
        .justification,
        Some(VexJustification::ComponentNotPresent)
    );
}

#[test]
fn a_review_date_is_required_in_the_future_and_at_most_a_year_away() {
    let mut undated = sast("will_not_fix", None, 30);
    undated.expires_at = None;
    assert!(refusal(&undated).contains("review date"));
    assert!(refusal(&sast("will_not_fix", None, 0)).contains("in the future"));
    assert!(refusal(&sast("will_not_fix", None, -1)).contains("in the future"));
    assert!(refusal(&sast("will_not_fix", None, 366)).contains("365"));
    assert!(validate(&sast("will_not_fix", None, 365), now()).is_ok());
    // One second past the year is past it.
    let mut over = sast("will_not_fix", None, 365);
    over.expires_at = over.expires_at.map(|at| at + Duration::seconds(1));
    assert!(refusal(&over).contains("365"));
}

#[test]
fn the_comment_is_required_and_bounded() {
    let mut blank = sast("will_not_fix", None, 30);
    blank.comment = Some("  ".into());
    assert!(refusal(&blank).contains("comment is required"));
    blank.comment = Some("é".repeat(MAX_COMMENT_LENGTH + 1));
    assert!(refusal(&blank).contains("longer than"));
    blank.comment = Some("x".repeat(MAX_COMMENT_LENGTH));
    assert!(validate(&blank, now()).is_ok());
}

#[test]
fn a_tool_scoped_type_names_its_tool_and_no_other_type_may() {
    let mut plugin = proposal("plugin", Some("R1"), "src/**", "will_not_fix", None, 30);
    assert!(refusal(&plugin).contains("tool key"));
    let mut tooled = sast("will_not_fix", None, 30);
    tooled.tool = Some("plugin:x".into());
    assert!(refusal(&tooled).contains("narrows only"));
    plugin.tool = Some("t".repeat(MAX_TOOL_LENGTH + 1));
    assert!(refusal(&plugin).contains("tool key is longer"));

    plugin.tool = Some("plugin:lint".into());
    let matching = validate(&plugin, now()).unwrap().matching;
    assert!(matching.matches(&candidate(
        "plugin",
        Some("R1"),
        "src/a.c",
        Some("plugin:lint")
    )));
    assert!(!matching.matches(&candidate(
        "plugin",
        Some("R1"),
        "src/a.c",
        Some("plugin:other")
    )));
    assert!(!matching.matches(&candidate("plugin", Some("R1"), "src/a.c", None)));
}

#[test]
fn an_overlong_identifier_is_refused() {
    let long = "i".repeat(MAX_IDENTIFIER_LENGTH + 1);
    assert!(refusal(&secret(Some(&long), "src/test/**", 30)).contains("identifier is longer"));
    assert!(validate(&secret(Some(&long[1..]), "src/test/**", 30), now()).is_ok());
}

#[test]
fn only_secrets_always_take_two() {
    assert!(
        !validate(&sast("will_not_fix", None, 30), now())
            .unwrap()
            .always_takes_two_people()
    );
}

#[test]
fn an_unknown_type_is_refused_naming_the_known_ones() {
    let refused = refusal(&proposal(
        "everything",
        None,
        "**",
        "will_not_fix",
        None,
        30,
    ));
    assert!(
        refused.contains("one finding type") && refused.contains("secret"),
        "{refused}"
    );
}

#[test]
fn the_glob_is_checked_after_the_type_identifier_and_tool() {
    // Java's order of refusals: the type, the identifier, the tool, then the path, then the decision.
    let mut both = secret(None, "/bad", 400);
    assert!(refusal(&both).contains("one scanner rule"));
    both.identifier = Some("jwt".into());
    assert!(refusal(&both).contains("relative to the repository"));
    both.path = Some("src/test/**".into());
    assert!(refusal(&both).contains("90"));
}

// ---- the stored rule ----

fn view() -> TriageRuleView {
    TriageRuleView {
        id: 42,
        state: "active".into(),
        finding_type: "secret".into(),
        identifier: Some("generic-api-key".into()),
        path_glob: "src/test/**".into(),
        tool: None,
        repository_id: Some(3),
        project_id: None,
        status: "not_affected".into(),
        justification: Some("component_not_present".into()),
        comment: "Placeholders".into(),
        expires_at: Instant::parse("2027-03-01T00:00:00Z").unwrap(),
        proposed_by: "alice".into(),
        proposed_at: now(),
        approved_by: Some("bob".into()),
        approved_at: Some(now()),
        approval: Some("four_eyes".to_owned()),
        ended_by: None,
        ended_at: None,
        ended_reason: None,
    }
}

#[test]
fn a_rule_describes_itself_in_one_line() {
    assert_eq!(
        view().describe(),
        "on repository 3, secret generic-api-key at src/test/** -> not_affected (component_not_present), review on 2027-03-01"
    );
    let mut project = view();
    project.repository_id = None;
    project.project_id = Some(9);
    project.finding_type = "plugin".into();
    project.identifier = None;
    project.tool = Some("plugin:lint".into());
    project.status = "will_not_fix".into();
    project.justification = None;
    assert_eq!(
        project.describe(),
        "on project 9, plugin from plugin:lint at src/test/** -> will_not_fix, review on 2027-03-01"
    );
    assert_eq!(project.decision(), "will_not_fix");
    assert_eq!(view().decision(), "not_affected (component_not_present)");
    assert!(view().is_secret() && !project.is_secret());
    assert_eq!(project.scope(), Some(RuleScope::Project(9)));
}

#[test]
fn a_stored_rule_that_no_longer_reads_matches_nothing() {
    assert!(view().matching().is_some());
    let mut unknown = view();
    unknown.finding_type = "later".into();
    assert!(unknown.matching().is_none());
    let mut bad_glob = view();
    bad_glob.path_glob = "src/[x]/**".into();
    assert!(bad_glob.matching().is_none());
}

#[test]
fn only_an_active_rule_applies_and_an_unknown_state_decides_nothing() {
    let applying: Vec<_> = TriageRuleState::ALL
        .iter()
        .filter(|s| s.applies_to_new_issues())
        .collect();
    assert_eq!(applying, [&TriageRuleState::Active]);
    let mut later = view();
    later.state = "suspended".into();
    assert_eq!(later.known_state(), None);
    assert_eq!(view().known_state(), Some(TriageRuleState::Active));
}

#[test]
fn a_state_filter_is_one_state_or_every_one() {
    assert_eq!(TriageRuleState::filter(None), Ok(None));
    assert_eq!(TriageRuleState::filter(Some(" ")), Ok(None));
    assert_eq!(
        TriageRuleState::filter(Some(" active ")),
        Ok(Some(TriageRuleState::Active))
    );
    let refused = TriageRuleState::filter(Some("asleep")).unwrap_err().0;
    assert!(refused.contains("pending_approval, active, retired, revoked, lapsed, refused"));
}

#[test]
fn a_request_names_exactly_one_scope() {
    let mut request = ProposeTriageRuleRequest {
        repository_id: Some(1),
        ..ProposeTriageRuleRequest::default()
    };
    assert_eq!(request.scope(), Ok(RuleScope::Repository(1)));
    request.project_id = Some(2);
    assert!(request.scope().unwrap_err().0.contains("exactly one"));
    request.repository_id = None;
    assert_eq!(request.scope(), Ok(RuleScope::Project(2)));
    request.project_id = None;
    assert!(request.scope().is_err());
}

#[test]
fn the_request_reads_as_the_screen_writes_it() {
    let request: ProposeTriageRuleRequest = serde_json::from_str(
        r#"{"type":"secret","identifier":"jwt","path":"src/test/**","status":"not_affected",
            "justification":"component_not_present","comment":"why","expiresAt":"2027-01-01T00:00:00Z","repositoryId":4}"#,
    )
    .unwrap();
    let proposal = request.proposal();
    assert_eq!(proposal.kind.as_deref(), Some("secret"));
    assert_eq!(
        proposal.expires_at,
        Some(Instant::parse("2027-01-01T00:00:00Z").unwrap())
    );
    assert_eq!(request.scope(), Ok(RuleScope::Repository(4)));
}

#[test]
fn a_reason_is_optional_trimmed_and_bounded() {
    assert_eq!(bounded_reason(None), Ok(None));
    assert_eq!(bounded_reason(Some("  ")), Ok(None));
    assert_eq!(bounded_reason(Some(" stale ")), Ok(Some("stale".into())));
    assert!(bounded_reason(Some(&"x".repeat(MAX_COMMENT_LENGTH + 1))).is_err());
    assert_eq!(reason_suffix(Some("stale")), " (\"stale\")");
    assert_eq!(reason_suffix(None), "");
}

#[test]
fn the_refusals_carry_javas_codes() {
    assert_eq!(
        RuleRefusal::not_found().to_string(),
        "Triage rule not found."
    );
    assert_eq!(RuleRefusal::not_found().code(), "not-found");
    let state = RuleRefusal::state("Only an active rule can be retired.", "retired");
    assert_eq!(
        state.to_string(),
        "Only an active rule can be retired. This one is retired."
    );
    assert_eq!(state.code(), "triage-rule-state");
    assert_eq!(
        RuleRefusal::ChangedMeanwhile.code(),
        "triage-rule-changed-meanwhile"
    );
    assert_eq!(
        RuleRefusal::IssueChangedMeanwhile.code(),
        "issue-changed-meanwhile"
    );
    let independent = RuleRefusal::NotIndependent {
        requester: "alice".into(),
        gesture: AccountGesture::Created,
        window_days: 30,
    };
    assert_eq!(independent.code(), "approver-not-independent");
    assert!(
        independent
            .to_string()
            .starts_with("alice created your account within the last 30 days")
    );
    let other_way = RuleRefusal::AdministeredTheProposer {
        requester: "alice".into(),
        gesture: AccountGesture::RoleChanged,
        window_days: 7,
    };
    assert!(
        other_way
            .to_string()
            .starts_with("You changed the role of alice within the last 7 days")
    );
    assert_eq!(other_way.code(), "approver-not-independent");
}

#[test]
fn an_application_is_one_sentence_per_scan_and_rule() {
    let application = Application {
        rule_id: 42,
        identifier: Some("jwt".into()),
        decision: "not_affected (component_not_present)".into(),
        count: 3,
    };
    let target = ScanTarget::Repository(RepositoryId(7));
    assert_eq!(
        application.sentence(target, CreatedBy::Scan(11), now()),
        "Standing triage rule 42 settled 3 new issues as not_affected (component_not_present) on repository 7, created by scan 11 at 2026-12-04T10:00:00Z; each issue's history records it."
    );
    let one = Application {
        count: 1,
        ..application
    };
    assert_eq!(
        one.sentence(target, CreatedBy::Import("ci"), now()),
        "Standing triage rule 42 settled 1 new issue as not_affected (component_not_present) on repository 7, created by an import from ci at 2026-12-04T10:00:00Z; each issue's history records it."
    );
}

#[test]
fn the_queued_audit_is_written_as_jackson_writes_the_record() {
    let queued = audit_delivery::Queued {
        rule_id: 42,
        description: "Settled.".into(),
    };
    assert_eq!(
        serde_json::to_string(&queued).unwrap(),
        r#"{"ruleId":42,"description":"Settled."}"#
    );
    assert_eq!(
        queued.delivered_description("m-1"),
        "Settled. Delivery m-1."
    );
}
