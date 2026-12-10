//! The tracker's outbound side against what the JVM computed (`java parity/Tickets.java`, JDK only, which writes
//! `golden/ticket_references.jsonl`, `github_projects.jsonl` and `epss_lines.jsonl`): the grammar a typed reference
//! and the GitHub project are held to before they become a path segment in a request made with the integration's
//! token (`Tickets.referencePath`, `githubRepositoryPath`), and the ticket body's EPSS line
//! (`String.format(Locale.ROOT, "%.1f", epss * 100)` — rounded half up on the shortest decimal, which
//! `format!("{:.1}")` is not).

mod golden;

use serde::Deserialize;
use vectispire_domain::ticket_provider::TicketProvider;
use vectispire_domain::tickets::tracker::{
    github_repository_path, java_one_decimal, reference_path,
};

/// `Tickets.referencePath(provider, reference, project)`: the path segment, or null.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reference {
    provider: String,
    reference: String,
    project: String,
    segment: Option<String>,
}

#[test]
fn a_reference_becomes_the_segment_the_jvm_makes_of_it() {
    let ran = golden::run(
        "ticket_references.jsonl",
        include_str!("golden/ticket_references.jsonl"),
        |case: &Reference, _, diffs| {
            let provider =
                TicketProvider::from_wire(&case.provider).unwrap_or(TicketProvider::None);
            diffs.eq(
                "segment",
                reference_path(provider, &case.reference, &case.project),
                case.segment.clone(),
            );
        },
    );
    assert_eq!(ran, 24);
}

/// `Tickets.githubRepositoryPath(project)`: owner and repository, or null.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Project {
    project: String,
    path: Option<String>,
}

#[test]
fn a_github_project_is_held_to_owner_and_repository_as_the_jvm_holds_it() {
    let ran = golden::run(
        "github_projects.jsonl",
        include_str!("golden/github_projects.jsonl"),
        |case: &Project, _, diffs| {
            diffs.eq(
                "path",
                github_repository_path(&case.project),
                case.path.clone(),
            );
        },
    );
    assert_eq!(ran, 10);
}

/// `String.format(Locale.ROOT, "%.1f", epss * 100)`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Epss {
    epss: f64,
    line: String,
}

#[test]
fn the_epss_line_rounds_as_the_jvm_formats_it() {
    let ran = golden::run(
        "epss_lines.jsonl",
        include_str!("golden/epss_lines.jsonl"),
        |case: &Epss, _, diffs| {
            diffs.eq(
                "line",
                java_one_decimal(case.epss * 100.0),
                case.line.clone(),
            );
        },
    );
    assert_eq!(ran, 29);
}
