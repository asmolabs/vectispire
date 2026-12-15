//! What a declared internal source deposits for a repository — a SARIF report, a coverage report, a
//! test report, a build's CycloneDX SBOM — and the rules that admit it (Java's `SarifImportService`,
//! `ReportImportService`, `SourceKind`, `SarifSourceView`, and the readers of `common.domain.sarif`,
//! `.reports`, `.sbom` and `.xml`). **CI/CD contracts**: the routes answer Java's records and sentences.
//!
//! **Every document here was written by somebody else**, and is read under guards before anything is
//! believed: a ceiling on the bytes, then the readers' own bounds — nesting, counts, an archive's
//! inflated size counted as it comes out — and nothing it names is ever fetched or expanded (no DTD, no
//! entity, no link). A document that reads but states nothing is refused rather than recorded: an empty
//! report would read as a clean repository (decision 0007).
//!
//! The pieces: [`source`] (who may deposit what, for which repository), [`sarif`] and [`sarif_paths`],
//! [`coverage`] and [`coverage_packages`], [`test_report`] with [`zip`], [`build_sbom`], the two
//! readers every format shares ([`strict_json`], [`safe_xml`]), and the records the routes answer
//! ([`views`]).

pub mod build_sbom;
pub mod coverage;
pub mod coverage_packages;
pub mod safe_xml;
pub mod sarif;
pub mod sarif_import;
pub mod sarif_paths;
pub mod source;
pub(crate) mod strict_json;
pub mod test_report;
pub mod views;
pub mod zip;

use vectispire_kernel::text::truncate_utf16;

/// The route ceilings, `vectispire.http.max-body.*` at their defaults — Spring's `DataSize`, so a
/// megabyte is 2²⁰ bytes. The route refuses a declared length past them before reading a byte, and the
/// service holds the same number where it reads the bytes.
pub mod ceilings {
    pub const SARIF: usize = 32 * 1024 * 1024;
    pub const COVERAGE: usize = 16 * 1024 * 1024;
    pub const TEST_REPORT: usize = 32 * 1024 * 1024;
    pub const SBOM: usize = 32 * 1024 * 1024;
}

/// How many imports a history answers when no page is asked for — the latest fifty, as before paging.
pub const HISTORY: u32 = 50;

/// A SARIF document refused, in words meant for whoever produced it — Java's `InvalidSarifException`,
/// a 400.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct InvalidSarif(pub String);

/// A coverage report, a test report or an SBOM refused — Java's `InvalidReportException` (and the
/// `InvalidInputException`s of the format and the pipeline's word), a 400.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct InvalidReport(pub String);

/// A workbook the zip reader refused is a checklist's invalid input, in the reader's words. Here rather than beside
/// the checklists, which sit in a crate above this one and could not implement it.
impl From<InvalidReport> for vectispire_contracts::checklists::Invalid {
    fn from(refused: InvalidReport) -> Self {
        Self(refused.0)
    }
}

impl InvalidReport {
    pub(crate) fn new(sentence: impl Into<String>) -> Self {
        Self(sentence.into())
    }
}

/// A document past its route's ceiling, found where its bytes are read — Java's `SarifTooLargeException`
/// and `ReportTooLargeException`, a 413.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct TooLarge(pub String);

impl TooLarge {
    /// `SarifImportService`'s sentence.
    #[must_use]
    pub fn sarif(ceiling: usize) -> Self {
        Self(format!(
            "The SARIF document is larger than the {ceiling} bytes accepted."
        ))
    }

    /// `ReportImportService.requireWithin`'s, naming the document as the pipeline knows it.
    #[must_use]
    pub fn report(what: &str, ceiling: usize) -> Self {
        Self(format!(
            "The {what} is larger than the {ceiling} bytes accepted."
        ))
    }
}

/// `Character.isISOControl`, one UTF-16 unit at a time: U+0000–U+001F and U+007F–U+009F. Only code
/// points below U+0100 can be one, so testing `char`s gives the same answer.
#[must_use]
pub(crate) fn is_iso_control(c: char) -> bool {
    matches!(c, '\u{0000}'..='\u{001F}' | '\u{007F}'..='\u{009F}')
}

pub(crate) fn has_iso_control(value: &str) -> bool {
    value.chars().any(is_iso_control)
}

/// `String.length()`: UTF-16 code units, which is how every bound here is stated in Java.
#[must_use]
pub(crate) fn utf16_len(value: &str) -> usize {
    value.chars().map(char::len_utf16).sum()
}

/// `BoundedText.clip` with an ellipsis, as the refusals quote a value back: at most `width` units,
/// `…` added when something was cut.
pub(crate) fn shorten(value: &str, width: usize) -> String {
    let kept = truncate_utf16(value, width);
    if kept.len() == value.len() {
        value.to_owned()
    } else {
        format!("{kept}…")
    }
}

/// The ASCII digits of a count, at most eighteen of them so that parsing never overflows — the
/// readers' `number`, `lenientCount` and lcov's `signed` all start from this.
pub(crate) fn digits18(value: &str) -> Option<i64> {
    let digits = vectispire_kernel::text::java_strip(value);
    (!digits.is_empty() && digits.len() <= 18 && digits.bytes().all(|b| b.is_ascii_digit()))
        .then(|| digits.parse().ok())
        .flatten()
}
