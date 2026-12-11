//! A target's backlog as a flat CSV, one row per issue — Java's `IssueCsv` and `SpreadsheetCells`, byte
//! for byte: RFC 4180 rows ending in CRLF (the last one too), minimal quoting, **and formula
//! neutralisation before the quoting**.
//!
//! **The content comes from outside the trust boundary** — a package name, a path, a rule identifier is
//! chosen by whoever can commit to the target, a triage comment by whoever can triage — and the reader
//! opens the file in a spreadsheet. A cell reading `=cmd|'/c calc'!A1` runs on open;
//! `=HYPERLINK(…&A1&B1)` sends the neighbouring cells away without a prompt. A leading apostrophe forces
//! text. Quoting does not protect — the spreadsheet strips the quotes before evaluating — so the
//! apostrophe goes first, inside them.

use super::exportable::ExportableIssue;
use crate::issue::{FindingType, IssueState};
use vectispire_kernel::instant::Instant;

/// One column: its header and its value, **declared together** so that the header row and a value row
/// cannot drift apart — a column inserted in one list and not the other shifts every later value into
/// the wrong header in a file that still looks well formed.
struct Column {
    header: &'static str,
    value: fn(&ExportableIssue) -> String,
}

fn text(value: Option<&String>) -> String {
    value.cloned().unwrap_or_default()
}

/// A score as people and spreadsheets read it: a whole one without its `.0`, any other as
/// `Double.toString` writes it.
fn number(value: Option<f64>) -> String {
    match value {
        None => String::new(),
        // `value == Math.floor(value) && !isInfinite` then `longValue()`, which saturates as `as` does.
        #[allow(clippy::cast_possible_truncation)]
        Some(value) if value.is_finite() && value == value.floor() => (value as i64).to_string(),
        Some(value) => vectispire_kernel::jackson_json::java_double_text(value),
    }
}

/// Canonical: a CSV compared byte for byte must not depend on the zone of the machine that wrote it.
fn instant(value: Option<Instant>) -> String {
    value.map(Instant::canonical_millis).unwrap_or_default()
}

const COLUMNS: &[Column] = &[
    Column {
        header: "id",
        value: |i| i.id.to_string(),
    },
    Column {
        header: "type",
        value: |i| {
            i.kind
                .map(FindingType::wire_name)
                .unwrap_or_default()
                .to_owned()
        },
    },
    Column {
        header: "identifier",
        value: |i| text(i.identifier.as_ref()),
    },
    Column {
        header: "severity",
        value: |i| i.severity.wire_name().to_owned(),
    },
    Column {
        header: "cvss_score",
        value: |i| number(i.cvss_score),
    },
    Column {
        header: "epss_score",
        value: |i| number(i.epss_score),
    },
    Column {
        header: "is_kev",
        value: |i| i.kev.to_string(),
    },
    Column {
        header: "package_name",
        value: |i| text(i.package_name.as_ref()),
    },
    Column {
        header: "package_version",
        value: |i| text(i.package_version.as_ref()),
    },
    Column {
        header: "purl",
        value: |i| text(i.purl.as_ref()),
    },
    Column {
        header: "dependency",
        value: |i| i.directness.label().to_owned(),
    },
    Column {
        header: "file_path",
        value: |i| text(i.file_path.as_ref()),
    },
    Column {
        header: "line",
        value: |i| {
            i.line
                .filter(|line| *line != 0)
                .map(|line| line.to_string())
                .unwrap_or_default()
        },
    },
    Column {
        header: "fix_state",
        value: |i| i.fix_state.wire_name().to_owned(),
    },
    Column {
        header: "fix_versions",
        value: |i| text(i.fix_versions.as_ref()),
    },
    Column {
        header: "state",
        value: |i| {
            if i.resolved {
                IssueState::Resolved
            } else {
                IssueState::Open
            }
            .wire_name()
            .to_owned()
        },
    },
    Column {
        header: "triage_status",
        value: |i| i.triage_status.wire_name().to_owned(),
    },
    Column {
        header: "triage_justification",
        value: |i| text(i.triage_justification.as_ref()),
    },
    Column {
        header: "triaged_by",
        value: |i| text(i.triaged_by.as_ref()),
    },
    Column {
        header: "triaged_at",
        value: |i| instant(i.triaged_at),
    },
    Column {
        header: "triage_expires_at",
        value: |i| instant(i.triage_expires_at),
    },
    Column {
        header: "first_seen_at",
        value: |i| instant(i.first_seen_at),
    },
    Column {
        header: "last_seen_at",
        value: |i| instant(i.last_seen_at),
    },
    Column {
        header: "times_seen",
        value: |i| i.times_seen_or_once().to_string(),
    },
    Column {
        header: "link",
        value: |i| text(i.link.as_ref()),
    },
];

/// RFC 4180; a bare newline is read by most tools, which is the trouble — the strict one that refuses it
/// is met long after anybody remembers this line.
const ROW_TERMINATOR: &str = "\r\n";

/// The value, forced to text when a spreadsheet would evaluate it: a leading `=`, `+`, `-`, `@`, tab or
/// carriage return — Excel skips the last two before parsing, so `\t=cmd|…` runs as `=cmd|…`.
#[must_use]
pub fn neutralize(value: &str) -> std::borrow::Cow<'_, str> {
    if value.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{value}").into()
    } else {
        value.into()
    }
}

/// Neutralised, then quoted only when it holds a quote, a comma or a line break.
pub(crate) fn cell(value: &str) -> String {
    let safe = neutralize(value);
    if safe.contains(['"', ',', '\r', '\n']) {
        format!("\"{}\"", safe.replace('"', "\"\""))
    } else {
        safe.into_owned()
    }
}

/// The header row, then one row per issue, every row ending in CRLF.
#[must_use]
pub fn build(issues: &[ExportableIssue]) -> String {
    let mut csv = COLUMNS
        .iter()
        .map(|column| column.header)
        .collect::<Vec<_>>()
        .join(",");
    csv.push_str(ROW_TERMINATOR);
    for issue in issues {
        let row: Vec<String> = COLUMNS
            .iter()
            .map(|column| cell(&(column.value)(issue)))
            .collect();
        csv.push_str(&row.join(","));
        csv.push_str(ROW_TERMINATOR);
    }
    csv
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::exports::exportable::Directness;

    fn named(package: &str) -> ExportableIssue {
        ExportableIssue {
            package_name: Some(package.to_owned()),
            ..ExportableIssue::default()
        }
    }

    #[test]
    fn a_package_a_spreadsheet_would_execute_is_neutralised() {
        // No comma, quote or newline: left bare, and the apostrophe is what disarms it.
        assert!(build(&[named("=cmd|'/c calc'!A1")]).contains(",'=cmd|'/c calc'!A1,"));
    }

    #[test]
    fn every_formula_prefix_is_neutralised() {
        for prefix in ["=", "+", "-", "@", "\t", "\r"] {
            let csv = build(&[named(&format!("{prefix}HYPERLINK(\"http://x\")"))]);
            assert!(csv.contains(&format!("'{prefix}HYPERLINK")), "{prefix:?}");
        }
    }

    #[test]
    fn quoting_does_not_stand_in_for_neutralisation() {
        let csv = build(&[named("=1+1,x")]);
        assert!(csv.contains("\"'=1+1,x\"") && !csv.contains("\"=1+1,x\""));
    }

    #[test]
    fn the_header_and_the_values_stay_aligned_and_rows_end_in_crlf() {
        let csv = build(&[ExportableIssue::default()]);
        let lines: Vec<&str> = csv.split("\r\n").collect();
        assert_eq!(lines[0].split(',').count(), COLUMNS.len());
        assert_eq!(lines[1].split(',').count(), COLUMNS.len());
        assert!(csv.ends_with("\r\n"));
    }

    #[test]
    fn an_unknown_dependency_is_empty_not_the_word_unknown() {
        let csv = build(&[ExportableIssue {
            directness: Directness::Unknown,
            ..ExportableIssue::default()
        }]);
        let lines: Vec<&str> = csv.split("\r\n").collect();
        let column = lines[0].split(',').position(|h| h == "dependency");
        let row: Vec<&str> = lines[1].split(',').collect();
        assert_eq!(column.map(|c| row[c]), Some(""));
    }

    #[test]
    fn a_whole_score_loses_its_fraction_and_another_reads_as_java_writes_it() {
        assert_eq!(number(Some(7.0)), "7");
        assert_eq!(number(Some(9.8)), "9.8");
        assert_eq!(number(Some(0.00043)), "4.3E-4");
        assert_eq!(number(Some(-0.0)), "0");
        assert_eq!(number(None), "");
    }
}
