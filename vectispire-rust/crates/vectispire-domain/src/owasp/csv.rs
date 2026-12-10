//! The grid as rows, for a register kept outside this product — Java's `OwaspGridCsv`, byte for byte
//! (`parity/Owasp.java`).
//!
//! **All ten categories, every time**: a category nothing here measures is the row an assessor most needs
//! in the file. The scope is repeated on every row, so a row pasted elsewhere still says what it covered.
//! **Every cell neutralised, then quoted**: a project's name and a declaration's justification are free
//! text, and quoting alone protects nothing — the spreadsheet strips the quotes and then evaluates.

use super::coverage::{CoverageLine, OwaspScope};
use super::words;
use crate::advisor::AdviceLanguage;
use crate::compliance::soa::Declaration;
use crate::exports::csv::neutralize;
use vectispire_kernel::instant::Instant;

const ROW_TERMINATOR: &str = "\r\n";

const HEADER: [&str; 19] = [
    "category",
    "title",
    "state",
    "findings",
    "reason_code",
    "reason",
    "declaration_applicability",
    "declaration_justification",
    "declaration_implementation",
    "declaration_evidence_source",
    "declaration_external_evidence",
    "declaration_owner",
    "declaration_decided_by",
    "declaration_decided_at",
    "declaration_review_due_at",
    "scope_kind",
    "scope_id",
    "scope_name",
    "scope_partial",
];

fn quote(value: Option<&str>) -> String {
    let safe = neutralize(value.unwrap_or(""));
    format!("\"{}\"", safe.replace('"', "\"\""))
}

/// The file's name: by the scope's kind and number, never its name — a header is not the place to find
/// out what a project's name can hold.
#[must_use]
pub fn file_name(scope: Option<&OwaspScope>) -> String {
    scope.map_or_else(
        || "vectispire-owasp-coverage.csv".to_owned(),
        |s| format!("vectispire-owasp-coverage-{}-{}.csv", s.kind, s.id),
    )
}

/// The header, then one row per line, each ending in CRLF. `declaration` finds a category's; a category
/// without one leaves its columns empty — "nothing declared", never a default.
#[must_use]
pub fn render<'d>(
    lines: &[CoverageLine],
    declaration: impl Fn(&str) -> Option<&'d Declaration>,
    scope: Option<&OwaspScope>,
    language: AdviceLanguage,
) -> String {
    let mut csv = HEADER.join(",");
    csv.push_str(ROW_TERMINATOR);
    let stamp = |at: Option<Instant>| at.map(Instant::java_string);
    for line in lines {
        let d = declaration(&line.id);
        let findings = line.findings.to_string();
        let reason = words::reason(&line.because, &line.reason, language);
        let cells: [Option<String>; 19] = [
            Some(line.id.clone()),
            Some(line.title.clone()),
            Some(line.state.wire_name().to_owned()),
            Some(findings),
            Some(line.reason.code.wire_name().to_owned()),
            Some(reason),
            d.map(|d| d.applicability.wire_name().to_owned()),
            d.and_then(|d| d.justification.clone()),
            d.and_then(|d| d.implementation.map(|i| i.wire_name().to_owned())),
            d.map(|d| d.evidence_source.wire_name().to_owned()),
            d.and_then(|d| d.external_evidence.clone()),
            d.and_then(|d| d.owner.clone()),
            d.and_then(|d| d.decided_by.clone()),
            d.and_then(|d| stamp(Some(d.decided_at))),
            d.and_then(|d| stamp(d.review_due_at)),
            Some(scope.map_or_else(|| "estate".to_owned(), |s| s.kind.clone())),
            scope.map(|s| s.id.to_string()),
            scope.map(|s| s.name.clone()),
            scope.map(|s| s.partial.to_string()),
        ];
        csv.push_str(
            &cells
                .iter()
                .map(|c| quote(c.as_deref()))
                .collect::<Vec<_>>()
                .join(","),
        );
        csv.push_str(ROW_TERMINATOR);
    }
    csv
}
