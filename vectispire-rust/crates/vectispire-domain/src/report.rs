//! The four documents that leave the server as PDFs — what each one says, in which order, in which type
//! and colour: Java's `PostureReport`, `ComplianceReportPdf`, `TriageHistoryReport` and `OwaspReportPdf`.
//!
//! **What, not where.** A document here is a list of [`Step`]s — Java's `ReportCursor` calls, one for one:
//! a line of text, a wrapped paragraph, a row of cells, a rule, a band. Where each lands on which page —
//! measuring, wrapping, the page break, the footer's "3 / 7" — is the layout's, in the server beside the
//! PDF library, which the domain does not carry (the interface builds this crate for wasm32, and the agent
//! links it). The words, the figures, their order and the rules that choose them are here, and are proven
//! against the JVM's own renderers by reading both PDFs back (`vectispire-server/tests/java_parity_pdf.rs`).
//!
//! **Every string is text, never markup**: a step carries what a reader sees; the layout turns it into
//! glyph indices, so nothing a repository, a model or an operator wrote is ever read as PDF syntax.

pub mod compliance;
pub mod history;
pub mod owasp;
pub mod posture;

use crate::instant::Instant;

/// A colour, as `java.awt.Color` gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rgb(pub u8, pub u8, pub u8);

impl Rgb {
    pub const BLACK: Self = Self(0, 0, 0);
    /// `Color.GRAY`, the footer's.
    pub const GRAY: Self = Self(128, 128, 128);
}

/// Java's Standard-14 faces. The layout draws them with an embedded face of the same metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Face {
    Regular,
    Bold,
}

/// A face and its size, so a step names both or neither — `ReportCursor.Font`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Font {
    pub face: Face,
    pub size: f32,
}

pub const BOLD_16: Font = Font {
    face: Face::Bold,
    size: 16.0,
};
pub const BOLD_12: Font = Font {
    face: Face::Bold,
    size: 12.0,
};
pub const BOLD_10: Font = Font {
    face: Face::Bold,
    size: 10.0,
};
pub const BOLD_9: Font = Font {
    face: Face::Bold,
    size: 9.0,
};
pub const REGULAR_10: Font = Font {
    face: Face::Regular,
    size: 10.0,
};
pub const REGULAR_9: Font = Font {
    face: Face::Regular,
    size: 9.0,
};

/// The height of a line, in points — `ReportCursor.LINE`; a band's height is given in it.
pub const LINE: f32 = 14.0;

/// One of `ReportCursor`'s calls.
#[derive(Debug, Clone, PartialEq)]
pub enum Step {
    /// One line at the margin, then down a line.
    Text {
        text: String,
        font: Font,
        color: Rgb,
    },
    /// Words wrapped to the width left after `indent`; nothing at all for a blank text.
    Paragraph {
        text: String,
        font: Font,
        indent: f32,
    },
    /// Cells at fixed offsets from the margin, each cut to its width in UTF-16 units.
    Row {
        cells: Vec<String>,
        columns: &'static [f32],
        widths: &'static [usize],
        font: Font,
    },
    /// A horizontal rule across the text's width.
    Rule(Rgb),
    /// A filled band behind what follows, `height` points high; the position does not move.
    Band { height: f32, color: Rgb },
    /// Half a line down.
    Gap,
    /// A line up: back onto the line just written, for a marker and its text.
    Up,
    /// Two columns wrapped independently, the right one starting `left_width + 16` points in.
    TableRow {
        left: String,
        right: String,
        left_width: f32,
        fonts: (Font, Font),
        colors: (Rgb, Rgb),
    },
    /// A wrapped text on a filled block with an accent bar on its left.
    Callout {
        text: String,
        font: Font,
        background: Rgb,
        accent: Rgb,
    },
}

/// A document: its steps, and the footer stamped on every page with its number, if it has one.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Document {
    pub steps: Vec<Step>,
    pub footer: Option<String>,
}

impl Document {
    fn text(&mut self, text: impl Into<String>, font: Font) {
        self.coloured(text, font, Rgb::BLACK);
    }

    fn coloured(&mut self, text: impl Into<String>, font: Font, color: Rgb) {
        self.steps.push(Step::Text {
            text: text.into(),
            font,
            color,
        });
    }

    fn paragraph(&mut self, text: impl Into<String>, font: Font, indent: f32) {
        self.steps.push(Step::Paragraph {
            text: text.into(),
            font,
            indent,
        });
    }

    fn row(
        &mut self,
        cells: Vec<String>,
        columns: &'static [f32],
        widths: &'static [usize],
        font: Font,
    ) {
        self.steps.push(Step::Row {
            cells,
            columns,
            widths,
            font,
        });
    }

    fn gap(&mut self) {
        self.steps.push(Step::Gap);
    }

    /// Every text the document draws, in order — what a reader reads, for a test.
    #[must_use]
    pub fn texts(&self) -> Vec<&str> {
        self.steps
            .iter()
            .flat_map(|step| match step {
                Step::Text { text, .. }
                | Step::Paragraph { text, .. }
                | Step::Callout { text, .. } => vec![text.as_str()],
                Step::Row { cells, .. } => cells.iter().map(String::as_str).collect(),
                Step::TableRow { left, right, .. } => vec![left.as_str(), right.as_str()],
                Step::Rule(_) | Step::Band { .. } | Step::Gap | Step::Up => Vec::new(),
            })
            .collect()
    }
}

/// The name a document states for this installation — `vectispire.branding.name`: trimmed as Java's
/// `String.trim` trims, and `Vectispire` when absent or blank.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Brand(String);

impl Brand {
    pub const DEFAULT: &'static str = "Vectispire";

    #[must_use]
    pub fn new(configured: Option<&str>) -> Self {
        let name = configured
            .map(crate::text::java_trim)
            .filter(|name| !crate::text::is_java_blank(name))
            .unwrap_or(Self::DEFAULT);
        Self(name.to_owned())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for Brand {
    fn default() -> Self {
        Self::new(None)
    }
}

/// `ReportCursor.truncate`: at most `width` UTF-16 units, else `width - 1` of them and an ellipsis.
#[must_use]
pub fn truncate(value: &str, width: usize) -> String {
    if value.encode_utf16().count() <= width {
        return value.to_owned();
    }
    format!(
        "{}…",
        crate::text::truncate_utf16(value, width.saturating_sub(1))
    )
}

/// `yyyy-MM-dd HH:mm 'UTC'`.
#[must_use]
pub fn stamp(instant: Instant) -> String {
    let seconds = instant.display_seconds();
    format!("{} UTC", &seconds[..seconds.len() - 3])
}

/// `yyyy-MM-dd`.
#[must_use]
pub fn day(instant: Instant) -> String {
    let seconds = instant.display_seconds();
    seconds[..seconds.len() - 9].to_owned()
}

/// `value == null || value.isBlank() ? fallback : value`.
fn or_blank<'a>(value: Option<&'a str>, fallback: &'a str) -> &'a str {
    value
        .filter(|v| !crate::text::is_java_blank(v))
        .unwrap_or(fallback)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_brand_is_trimmed_and_blank_is_the_product() {
        assert_eq!(Brand::new(None).as_str(), "Vectispire");
        assert_eq!(Brand::new(Some(" \t")).as_str(), "Vectispire");
        assert_eq!(Brand::new(Some(" Acme ")).as_str(), "Acme");
        // `String.trim` keeps a no-break space; `isBlank` does not count it as blank either.
        assert_eq!(Brand::new(Some("\u{a0}")).as_str(), "\u{a0}");
    }

    #[test]
    fn truncation_counts_utf16_units_and_ends_with_an_ellipsis() {
        assert_eq!(truncate("abcdef", 6), "abcdef");
        assert_eq!(truncate("abcdefg", 6), "abcde…");
        assert_eq!(truncate("ab😀cd", 4), "ab…");
        assert_eq!(truncate("", 3), "");
    }

    #[test]
    fn stamps_are_to_the_minute_and_days_to_the_day() {
        let instant = Instant::parse("2026-05-02T10:15:30.123Z").expect("instant");
        assert_eq!(stamp(instant), "2026-05-02 10:15 UTC");
        assert_eq!(day(instant), "2026-05-02");
    }
}
