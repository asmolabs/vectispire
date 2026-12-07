//! The tracker's outbound side against what the JVM computed (`java parity/Tickets.java`, JDK only): the grammar a
//! typed reference and the GitHub project are held to before they become a path segment in a request made with the
//! integration's token (`Tickets.referencePath`, `githubRepositoryPath`), and the ticket body's EPSS line
//! (`String.format(Locale.ROOT, "%.1f", epss * 100)` — rounded half up on the shortest decimal, which
//! `format!("{:.1}")` is not).

use vectispire_domain::tickets::TicketProvider;
use vectispire_domain::tickets::tracker::{
    github_repository_path, java_one_decimal, reference_path,
};

/// `(provider, reference, project, segment)`, from the JVM.
const REFERENCES: &[(&str, &str, &str, Option<&str>)] = &[
    ("gitlab", "42", "", Some("42")),
    ("gitlab", " #42 ", "", Some("42")),
    ("github", "#0012345678", "", Some("0012345678")),
    ("github", "12345678901", "", None),
    ("github", "42/comments", "", None),
    ("gitlab", "4 2", "", None),
    ("gitlab", "\u{0664}\u{0662}", "", None),
    ("jira", "SEC-12", "SEC", Some("SEC-12")),
    ("jira", "sec-12", "sec", Some("SEC-12")),
    ("jira", "OPS-12", "SEC", None),
    ("jira", "SEC-12", "", Some("SEC-12")),
    ("jira", "S_1-9", "  ", Some("S_1-9")),
    ("jira", "1SEC-1", "", None),
    ("jira", "SEC-", "", None),
    ("jira", "A-B-1", "", None),
    ("jira", "SEC-12/../x", "SEC", None),
    ("jira", "\u{017F}ec-1", "SEC", None),
    ("servicenow", "INC0012345", "", Some("INC0012345")),
    (
        "servicenow",
        "0123456789abcdef0123456789abcdef",
        "",
        Some("0123456789abcdef0123456789abcdef"),
    ),
    ("servicenow", "0123456789ABCDEF0123456789ABCDEF", "", None),
    ("servicenow", "I0012345", "", None),
    ("servicenow", "INCIDENTX0012345", "", None),
    (
        "servicenow",
        "../../../../api/now/table/sys_user?",
        "",
        None,
    ),
    ("none", "42", "", None),
];

/// `(project, path)`, from the JVM.
const GITHUB_PROJECTS: &[(&str, Option<&str>)] = &[
    ("acme/api", Some("acme/api")),
    (" acme/api.v2 ", Some("acme/api.v2")),
    ("acme/..", None),
    ("acme/.", None),
    ("acme/...", Some("acme/...")),
    ("acme/api/issues/12/comments#", None),
    ("ac_me/api", None),
    ("-/x", Some("-/x")),
    ("acme/ap i", None),
    ("acm\u{00E9}/api", None),
];

/// `(epss, String.format("%.1f", epss * 100))`, from the JVM.
const EPSS: &[(f64, &str)] = &[
    (0.0, "0.0"),
    (0.0625, "6.3"),
    (4.3E-4, "0.0"),
    (5.0E-4, "0.1"),
    (4.49E-4, "0.0"),
    (0.12345, "12.3"),
    (0.97531, "97.5"),
    (0.9995, "100.0"),
    (0.99949, "99.9"),
    (1.0, "100.0"),
    (0.001, "0.1"),
    (0.015, "1.5"),
    (0.025, "2.5"),
    (0.035, "3.5"),
    (0.045, "4.5"),
    (0.055, "5.5"),
    (0.065, "6.5"),
    (0.075, "7.5"),
    (0.085, "8.5"),
    (0.095, "9.5"),
    (0.105, "10.5"),
    (0.115, "11.5"),
    (0.125, "12.5"),
    (0.33333, "33.3"),
    (0.66666, "66.7"),
    (1.0E-9, "0.0"),
    (1.0E-5, "0.0"),
    (0.4445, "44.5"),
    (0.8885, "88.9"),
];

#[test]
fn a_reference_becomes_the_segment_the_jvm_makes_of_it() {
    for (provider, reference, project, jvm) in REFERENCES {
        let provider = TicketProvider::from_wire(provider).unwrap_or(TicketProvider::None);
        assert_eq!(
            reference_path(provider, reference, project).as_deref(),
            *jvm,
            "{provider:?} {reference:?} in {project:?}"
        );
    }
}

#[test]
fn a_github_project_is_held_to_owner_and_repository_as_the_jvm_holds_it() {
    for (project, jvm) in GITHUB_PROJECTS {
        assert_eq!(
            github_repository_path(project).as_deref(),
            *jvm,
            "{project:?}"
        );
    }
}

#[test]
fn the_epss_line_rounds_as_the_jvm_formats_it() {
    for (epss, jvm) in EPSS {
        assert_eq!(java_one_decimal(epss * 100.0), *jvm, "{epss}");
    }
}
