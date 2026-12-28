//! The catalogue's selection and filters — Java's `RuleCatalogueTest` for what `e1df7550e` added — and the
//! same filters on an upload.

use super::*;

const COMMIT: &str = "f1d2b562b4140000000000000000000000000000";

fn entry(path: &str, content: &str) -> Entry {
    Entry {
        path: path.to_owned(),
        content: content.to_owned(),
    }
}

/// A vuln rule beside an audit rule, and a low-confidence one, in one file.
const MIXED: &str = "rules:
- id: py.vuln
  metadata:
    subcategory: [vuln]
    confidence: HIGH
    owasp: 'A03:2021 - Injection'
- id: py.audit
  metadata:
    subcategory: [audit]
- id: py.low
  metadata:
    confidence: LOW
";

fn catalogue() -> Contents {
    let entries = vec![
        entry("LICENSE", "the terms"),
        entry("python/mixed.yaml", MIXED),
        entry(
            "python/only-audit.yaml",
            "rules:\n- id: py.only\n  metadata:\n    subcategory: audit\n",
        ),
        entry("python/mixed.test.yaml", "rules:\n- id: fixture\n"),
        entry("java/plain.yml", "rules:\n- id: java.plain\n"),
        entry(
            "generic/secrets/gitleaks/aws.yaml",
            "rules:\n- id: aws\n  metadata:\n    confidence: LOW\n",
        ),
        entry(
            "generic/secrets/security/detected-private-key.yaml",
            "rules:\n- id: pk\n",
        ),
        entry(
            "generic/secrets/security/detected-bcrypt-hash.yaml",
            "rules:\n- id: bcrypt\n",
        ),
        entry("docs/sample.yaml", "rules:\n- id: doc\n"),
        entry("k8s/clusterrole.yaml", "rules:\n- apiGroups: ['']\n"),
    ];
    let licence = licence_of(&entries).expect("a licence");
    describe(entries, licence)
}

fn langs(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|&n| n.to_owned()).collect()
}

fn ids(files: &[UploadedFile]) -> Vec<String> {
    files
        .iter()
        .flat_map(|f| crate::rule_set::rule_ids_in(f.content.as_deref().unwrap_or_default()))
        .collect()
}

#[test]
fn the_preview_counts_files_by_language_and_rules_by_filter() {
    let contents = catalogue();
    assert_eq!(
        contents.languages,
        BTreeMap::from([
            ("generic".to_owned(), 3),
            ("java".to_owned(), 1),
            ("python".to_owned(), 2)
        ])
    );
    assert_eq!(contents.gitleaks_duplicates, 2);
    // Rules, not files; the gitleaks duplicates not counted.
    assert_eq!(
        contents.audit_rules,
        BTreeMap::from([("python".to_owned(), 2)])
    );
    assert_eq!(
        contents.low_confidence_rules,
        BTreeMap::from([("python".to_owned(), 1)])
    );
    assert_eq!(
        contents.categories.get("A03"),
        Some(&1),
        "{:?}",
        contents.categories
    );
    let preview = CataloguePreview::of(COMMIT, &contents);
    assert_eq!(preview.licence_sha256, licence_sha256("the terms"));
    let json = serde_json::to_value(&preview).expect("json");
    assert!(json.get("licence_sha256").is_some() && json.get("lowConfidenceRules").is_some());
}

#[test]
fn the_defaults_leave_out_audit_low_confidence_and_gitleaks_rule_by_rule() {
    let contents = catalogue();
    let files = select(
        &contents,
        &langs(&["python", "generic"]),
        Filters::default(),
    )
    .expect("selected");
    assert_eq!(ids(&files), ["bcrypt", "py.vuln"]);
    // The upstream path is the file's name; the only-audit file is dropped, the fixture never selected.
    assert_eq!(
        files
            .iter()
            .map(|f| f.name.as_deref().unwrap_or_default())
            .collect::<Vec<_>>(),
        [
            "generic/secrets/security/detected-bcrypt-hash.yaml",
            "python/mixed.yaml"
        ]
    );
}

#[test]
fn each_option_brings_its_rules_back_and_the_gitleaks_opt_in_brings_them_whole() {
    let contents = catalogue();
    let python = langs(&["python"]);
    let audit = Filters {
        include_audit_rules: true,
        ..Filters::default()
    };
    assert_eq!(
        ids(&select(&contents, &python, audit).expect("selected")),
        ["py.vuln", "py.audit", "py.only"]
    );
    let low = Filters {
        include_low_confidence_rules: true,
        ..Filters::default()
    };
    assert_eq!(
        ids(&select(&contents, &python, low).expect("selected")),
        ["py.vuln", "py.low"]
    );
    let everything = Filters {
        include_audit_rules: true,
        include_low_confidence_rules: true,
        include_gitleaks_duplicates: false,
    };
    let all = select(&contents, &python, everything).expect("selected");
    assert_eq!(
        all[0].content.as_deref(),
        Some(MIXED),
        "untouched when every rule passes"
    );
    let gitleaks = Filters {
        include_gitleaks_duplicates: true,
        ..Filters::default()
    };
    // Every port declares LOW: the opt-in would be cancelled if the confidence filter applied to it.
    assert_eq!(
        ids(&select(&contents, &langs(&["generic"]), gitleaks).expect("selected")),
        ["aws", "bcrypt", "pk"]
    );
}

#[test]
fn a_selection_is_refused_in_java_words() {
    let contents = catalogue();
    assert_eq!(
        select(&contents, &BTreeSet::new(), Filters::default())
            .expect_err("none")
            .0,
        "Choose at least one language: a rule set with no rules resolves the backlog."
    );
    assert_eq!(
        select(
            &contents,
            &langs(&["rust", "cobol", "java"]),
            Filters::default()
        )
        .expect_err("unknown")
        .0,
        "No such language in this tag: cobol, rust."
    );
    let only_audit = describe(
        vec![entry(
            "ruby/a.yaml",
            "rules:\n- id: r\n  metadata:\n    subcategory: [audit]\n",
        )],
        String::new(),
    );
    assert!(
        select(&only_audit, &langs(&["ruby"]), Filters::default())
            .expect_err("emptied")
            .0
            .starts_with("These languages hold no rule once")
    );
}

#[test]
fn the_counts_follow_the_chosen_languages_and_the_name_marks_each_exception() {
    let contents = catalogue();
    assert_eq!(audit_rules_in(&contents, &langs(&["java"])), 0);
    assert_eq!(audit_rules_in(&contents, &langs(&["java", "python"])), 2);
    assert_eq!(low_confidence_rules_in(&contents, &langs(&["python"])), 1);
    assert!(reaches_gitleaks_duplicates(&contents, &langs(&["generic"])));
    assert!(!reaches_gitleaks_duplicates(&contents, &langs(&["python"])));
    assert_eq!(
        name_for(COMMIT, &langs(&["python", "java"]), false, false, false),
        "opengrep/opengrep-rules@f1d2b562b414 (java, python)"
    );
    assert_eq!(
        name_for(COMMIT, &langs(&["python"]), true, true, true),
        "opengrep/opengrep-rules@f1d2b562b414 (python) with gitleaks duplicates, audit rules, low-confidence rules"
    );
    assert_eq!(filter_sentence(0, false, "audit rules"), "");
    assert_eq!(
        filter_sentence(3, false, "audit rules"),
        " 3 audit rules left out."
    );
    assert_eq!(
        filter_sentence(3, true, "audit rules"),
        " 3 audit rules included on request."
    );
}

#[test]
fn a_commit_is_forty_hexadecimal_characters_and_the_forbidden_upstream_is_refused() {
    assert_eq!(require_commit(Some(COMMIT)), Ok(COMMIT));
    assert_eq!(
        require_commit(Some(&COMMIT.to_uppercase())),
        Ok(COMMIT.to_uppercase().as_str())
    );
    assert_eq!(
        require_commit(Some("f1d2b56")).expect_err("short").0,
        "A full 40-character commit SHA is required, not \"f1d2b56\"."
    );
    assert!(
        require_commit(None)
            .expect_err("absent")
            .0
            .ends_with("not \"null\".")
    );
    assert!(require_allowed("semgrep/semgrep-rules").is_err());
    assert!(require_allowed(UPSTREAM).is_ok());
}

#[test]
fn the_licence_is_the_root_file_or_a_refusal() {
    assert!(
        licence_of(&[entry("docs/LICENSE", "x")])
            .expect_err("nested")
            .0
            .starts_with("No LICENSE file")
    );
    assert_eq!(
        licence_of(&[entry("license.md", "terms")]),
        Ok("terms".to_owned())
    );
    assert_ne!(licence_sha256("terms"), licence_sha256("terms "));
}

#[test]
fn an_upload_is_filtered_alike_and_says_what_it_left_out() {
    let upload = |name: &str, content: &str| UploadedFile {
        name: Some(name.to_owned()),
        content: Some(content.to_owned()),
    };
    let files = [
        upload("mixed.yaml", MIXED),
        upload("plain.yaml", "- id: legacy\n"),
    ];
    let filtered = filter_upload(&files, Filters::default()).expect("kept");
    assert_eq!(ids(&filtered.files), ["py.vuln", "legacy"]);
    assert_eq!(
        (filtered.audit_rules, filtered.low_confidence_rules),
        (1, 1)
    );
    let everything = Filters {
        include_audit_rules: true,
        include_low_confidence_rules: true,
        ..Filters::default()
    };
    assert_eq!(
        filter_upload(&files, everything).expect("kept").files,
        files
    );
    assert!(
        filter_upload(
            &[upload(
                "a.yaml",
                "rules:\n- id: a\n  metadata:\n    confidence: low\n"
            )],
            Filters::default()
        )
        .expect_err("emptied")
        .0
        .starts_with("These files hold no rule once")
    );
}
