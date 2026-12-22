//! Where each step lands — Java's `ReportCursor`, call for call and in `f32` as Java computes it, so a
//! line wraps and a page breaks exactly where Java's do (`tests/java_parity_pdf.rs` compares positions).
//!
//! **PDF drawing is at coordinates and does not know a line did not fit**: without a cursor holding the
//! vertical position, the tail of a long document is written off the page and the result looks complete.
//! Every drawing call here checks the room left first.

use super::font::drawable;
use super::helvetica::{A4_HEIGHT, A4_WIDTH};
use super::{MAX_PAGES, RenderError};
use vectispire_domain::report::{Face, Font, LINE, REGULAR_9, Rgb, Step, truncate};

const MARGIN: f32 = 50.0;
/// A4 minus both margins: the width a wrapped line has to fit into.
const CONTENT_WIDTH: f32 = A4_WIDTH - 2.0 * MARGIN;

/// One drawing operation, at its place on its page.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Op {
    /// `text` already as drawn: every character one the face holds, or `?`.
    Text {
        x: f32,
        y: f32,
        face: Face,
        size: f32,
        color: Rgb,
        text: String,
    },
    Line {
        from: (f32, f32),
        to: (f32, f32),
        width: f32,
        color: Rgb,
    },
    Fill {
        x: f32,
        y: f32,
        width: f32,
        height: f32,
        color: Rgb,
    },
}

pub(super) struct Layout {
    pages: Vec<Vec<Op>>,
    y: f32,
}

impl Layout {
    pub(super) fn new() -> Self {
        Self {
            pages: vec![Vec::new()],
            y: A4_HEIGHT - MARGIN,
        }
    }

    pub(super) const fn page_height() -> f32 {
        A4_HEIGHT
    }

    pub(super) const fn page_width() -> f32 {
        A4_WIDTH
    }

    fn new_page(&mut self) -> Result<(), RenderError> {
        if self.pages.len() >= MAX_PAGES {
            return Err(RenderError::TooLarge);
        }
        self.pages.push(Vec::new());
        self.y = A4_HEIGHT - MARGIN;
        Ok(())
    }

    fn draw(&mut self, op: Op) {
        // `pages` is never empty: it starts with one and only grows.
        if let Some(page) = self.pages.last_mut() {
            page.push(op);
        }
    }

    pub(super) fn step(&mut self, step: &Step) -> Result<(), RenderError> {
        match step {
            Step::Text { text, font, color } => self.text(text, *font, *color),
            Step::Paragraph { text, font, indent } => self.paragraph(text, *font, *indent),
            Step::Row {
                cells,
                columns,
                widths,
                font,
            } => self.row(cells, columns, widths, *font),
            Step::Rule(color) => self.rule(*color),
            Step::Band { height, color } => self.band(*height, *color),
            Step::Gap => {
                self.y -= LINE / 2.0;
                Ok(())
            }
            Step::Up => {
                self.y += LINE;
                Ok(())
            }
            Step::Room(height) => {
                if self.y - height < MARGIN + LINE {
                    self.new_page()?;
                }
                Ok(())
            }
            Step::TableRow {
                left,
                right,
                left_width,
                fonts,
                colors,
            } => self.table_row(left, right, *left_width, *fonts, *colors),
            Step::Callout {
                text,
                font,
                background,
                accent,
            } => self.callout(text, *font, *background, *accent),
        }
    }

    fn text(&mut self, value: &str, font: Font, color: Rgb) -> Result<(), RenderError> {
        self.write(MARGIN, value, font, color)?;
        self.y -= LINE;
        Ok(())
    }

    fn write(&mut self, x: f32, value: &str, font: Font, color: Rgb) -> Result<(), RenderError> {
        if self.y < MARGIN + LINE {
            self.new_page()?;
        }
        let (text, _) = drawable(value, font.face)?;
        let y = self.y;
        self.draw(Op::Text {
            x,
            y,
            face: font.face,
            size: font.size,
            color,
            text,
        });
        Ok(())
    }

    fn width(value: &str, font: Font) -> Result<f32, RenderError> {
        Ok(drawable(value, font.face)?.1 / 1000.0 * font.size)
    }

    /// A paragraph broken where it stops fitting, measured against the face: "iiii" and "MMMM" are the
    /// same count and four times the width.
    fn paragraph(&mut self, value: &str, font: Font, indent: f32) -> Result<(), RenderError> {
        if vectispire_kernel::text::is_java_blank(value) {
            return Ok(());
        }
        for line in wrap(value, font, CONTENT_WIDTH - indent)? {
            self.write(MARGIN + indent, &line, font, Rgb::BLACK)?;
            self.y -= LINE;
        }
        Ok(())
    }

    fn rule(&mut self, color: Rgb) -> Result<(), RenderError> {
        if self.y < MARGIN + LINE {
            self.new_page()?;
        }
        let y = self.y + LINE * 0.4;
        self.draw(Op::Line {
            from: (MARGIN, y),
            to: (MARGIN + CONTENT_WIDTH, y),
            width: 0.8,
            color,
        });
        self.y -= LINE * 0.6;
        Ok(())
    }

    /// Drawn before the text it sits behind, or it would cover it; the position does not move.
    fn band(&mut self, height: f32, color: Rgb) -> Result<(), RenderError> {
        if self.y < MARGIN + height + LINE {
            self.new_page()?;
        }
        let y = self.y - height + LINE * 0.75;
        self.draw(Op::Fill {
            x: MARGIN - 6.0,
            y,
            width: CONTENT_WIDTH + 12.0,
            height,
            color,
        });
        Ok(())
    }

    /// Cells at fixed offsets, each cut to its width — what keeps a long package name out of the next
    /// column.
    fn row(
        &mut self,
        cells: &[String],
        columns: &[f32],
        widths: &[usize],
        font: Font,
    ) -> Result<(), RenderError> {
        for ((cell, column), width) in cells.iter().zip(columns).zip(widths) {
            self.write(MARGIN + column, &truncate(cell, *width), font, Rgb::BLACK)?;
        }
        self.y -= LINE;
        Ok(())
    }

    #[expect(clippy::cast_precision_loss)]
    fn table_row(
        &mut self,
        left: &str,
        right: &str,
        left_width: f32,
        fonts: (Font, Font),
        colors: (Rgb, Rgb),
    ) -> Result<(), RenderError> {
        let right_width = CONTENT_WIDTH - left_width - 16.0;
        let left_lines = wrap(left, fonts.0, left_width)?;
        let right_lines = wrap(right, fonts.1, right_width)?;
        let count = left_lines.len().max(right_lines.len());
        if count == 0 {
            return Ok(());
        }
        // Java's `int` times `float`: a row is never more than a page of lines.
        let row_height = count as f32 * LINE;
        if self.y < MARGIN + row_height {
            self.new_page()?;
        }
        let start = self.y;
        for (index, line) in left_lines.iter().enumerate() {
            self.y = start - index as f32 * LINE;
            self.write(MARGIN, line, fonts.0, colors.0)?;
        }
        for (index, line) in right_lines.iter().enumerate() {
            self.y = start - index as f32 * LINE;
            self.write(MARGIN + left_width + 16.0, line, fonts.1, colors.1)?;
        }
        self.y = start - row_height - LINE * 0.25;
        Ok(())
    }

    #[expect(clippy::cast_precision_loss)]
    fn callout(
        &mut self,
        text: &str,
        font: Font,
        background: Rgb,
        accent: Rgb,
    ) -> Result<(), RenderError> {
        let lines = wrap(text, font, CONTENT_WIDTH - 24.0)?;
        if lines.is_empty() {
            return Ok(());
        }
        let block_height = lines.len() as f32 * LINE + LINE * 0.6;
        if self.y < MARGIN + block_height {
            self.new_page()?;
        }
        let y = self.y - block_height + LINE * 0.75;
        self.draw(Op::Fill {
            x: MARGIN,
            y,
            width: CONTENT_WIDTH,
            height: block_height,
            color: background,
        });
        self.draw(Op::Fill {
            x: MARGIN,
            y,
            width: 3.5,
            height: block_height,
            color: accent,
        });
        self.y -= LINE * 0.3;
        for line in &lines {
            self.write(MARGIN + 12.0, line, font, Rgb::BLACK)?;
            self.y -= LINE;
        }
        self.y -= LINE * 0.4;
        Ok(())
    }

    /// The pages, each stamped with the footer and its number when there is one: "3 / 7" is a fact only
    /// the finished document holds.
    pub(super) fn finish(mut self, footer: Option<&str>) -> Result<Vec<Vec<Op>>, RenderError> {
        if let Some(footer) = footer {
            let total = self.pages.len();
            let footer_font = Font {
                size: 8.0,
                ..REGULAR_9
            };
            for (index, page) in self.pages.iter_mut().enumerate() {
                let (text, _) = drawable(
                    &format!("{footer}  ·  {} / {total}", index + 1),
                    footer_font.face,
                )?;
                page.push(Op::Text {
                    x: MARGIN,
                    y: MARGIN * 0.6,
                    face: footer_font.face,
                    size: footer_font.size,
                    color: Rgb::GRAY,
                    text,
                });
            }
        }
        Ok(self.pages)
    }
}

/// Java's `\s+` after `String.trim`: the six ASCII separators, and one empty word for an empty text.
fn words(value: &str) -> Vec<&str> {
    let trimmed = vectispire_kernel::text::java_trim(value);
    if trimmed.is_empty() {
        return vec![""];
    }
    trimmed
        .split([' ', '\t', '\n', '\u{b}', '\u{c}', '\r'])
        .filter(|word| !word.is_empty())
        .collect()
}

/// `ReportCursor.wrap`: words added while they fit; a single word wider than the line is written over-wide
/// rather than looping for ever, which is visible and finite.
fn wrap(value: &str, font: Font, max_width: f32) -> Result<Vec<String>, RenderError> {
    if vectispire_kernel::text::is_java_blank(value) {
        return Ok(Vec::new());
    }
    let mut lines = Vec::new();
    let mut line = String::new();
    for word in words(value) {
        let candidate = if line.is_empty() {
            word.to_owned()
        } else {
            format!("{line} {word}")
        };
        if line.is_empty() || Layout::width(&candidate, font)? <= max_width {
            let over_wide = Layout::width(&candidate, font)? > max_width;
            line = candidate;
            if over_wide {
                lines.push(std::mem::take(&mut line));
            }
            continue;
        }
        lines.push(std::mem::replace(&mut line, word.to_owned()));
    }
    if !line.is_empty() {
        lines.push(line);
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vectispire_domain::report::REGULAR_10;

    #[test]
    fn a_long_paragraph_wraps_and_an_over_wide_word_stands_alone() {
        let long = "word ".repeat(80);
        let lines = wrap(&long, REGULAR_10, CONTENT_WIDTH).expect("faces");
        assert!(lines.len() > 1);
        assert!(
            lines
                .iter()
                .all(|l| Layout::width(l, REGULAR_10).expect("faces") <= CONTENT_WIDTH)
        );
        let wide = format!("a {} b", "x".repeat(200));
        let lines = wrap(&wide, REGULAR_10, CONTENT_WIDTH).expect("faces");
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0], "a");
        assert_eq!(lines[2], "b");
    }

    #[test]
    fn a_blank_paragraph_draws_nothing() {
        assert!(
            wrap(" \t\u{2003}", REGULAR_10, 100.0)
                .expect("faces")
                .is_empty()
        );
        // Not blank to Java (`isBlank`), empty once trimmed: one empty line, never drawn.
        assert_eq!(
            wrap("\u{0}", REGULAR_10, 100.0).expect("faces"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn the_page_count_is_bounded() {
        let mut layout = Layout::new();
        let result = (0..MAX_PAGES * 60).try_for_each(|_| {
            layout.step(&Step::Text {
                text: "x".to_owned(),
                font: REGULAR_10,
                color: Rgb::BLACK,
            })
        });
        assert_eq!(result, Err(RenderError::TooLarge));
    }
}
