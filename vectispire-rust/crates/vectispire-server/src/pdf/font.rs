//! The faces a document is drawn in, and how wide a text is.
//!
//! **Measured as Java measures, drawn with a face that can be embedded.** Java draws in PDFBox's
//! Standard-14 Helvetica — not embedded, WinAnsi only, every other character a `?`. Here every character
//! Java can encode is measured with the very widths PDFBox gives it ([`super::helvetica`], printed by the
//! JVM), so a line wraps where Java's wraps and a page breaks where Java's breaks; and it is drawn with
//! Liberation Sans 2.1.5, metric-compatible with Helvetica, embedded and subset — SIL Open Font License
//! 1.1, which allows embedding (its `fsType` is 0; the licence, the release and the hashes sit beside the
//! files, in `assets/fonts/NOTICE.md`). What Java writes as `?` and Liberation Sans can draw — Greek,
//! Cyrillic, the Latin letters beyond WinAnsi — is drawn here, measured by its own advance; what neither
//! can draw is a `?` per UTF-16 unit, as in Java.

use super::RenderError;
use super::helvetica::WIDTHS;
use skrifa::charmap::Charmap;
use skrifa::instance::{LocationRef, Size};
use skrifa::metrics::{GlyphMetrics, Metrics};
use skrifa::{FontRef, GlyphId, MetadataProvider};
use std::sync::LazyLock;
use vectispire_domain::report::Face;

const REGULAR: &[u8] = include_bytes!("../../assets/fonts/LiberationSans-Regular.ttf");
const BOLD: &[u8] = include_bytes!("../../assets/fonts/LiberationSans-Bold.ttf");

/// One embedded face, read once.
pub(super) struct Embedded {
    pub data: &'static [u8],
    charmap: Charmap<'static>,
    advances: GlyphMetrics<'static>,
    /// In font units: the size of the em, the box every glyph fits in, the ascent, descent and capitals.
    pub metrics: Metrics,
    /// The PostScript name, the base of the subset's name.
    pub name: &'static str,
}

impl Embedded {
    /// The face's glyph for `c`, if it has one other than `.notdef`.
    pub(super) fn glyph(&self, c: char) -> Option<u16> {
        self.charmap
            .map(c)
            .and_then(|glyph| u16::try_from(glyph.to_u32()).ok())
            .filter(|&glyph| glyph != 0)
    }

    /// A glyph's advance in thousandths of the size.
    pub(super) fn advance(&self, glyph: u16) -> f32 {
        let units = self
            .advances
            .advance_width(GlyphId::new(u32::from(glyph)))
            .unwrap_or(0.0);
        units * 1000.0 / f32::from(self.metrics.units_per_em)
    }

    /// A value in font units, in thousandths of the size.
    pub(super) fn scaled(&self, units: f32) -> f32 {
        units * 1000.0 / f32::from(self.metrics.units_per_em)
    }
}

static FACES: LazyLock<Option<(Embedded, Embedded)>> = LazyLock::new(|| {
    let parse = |data: &'static [u8], name| {
        let font = FontRef::new(data).ok()?;
        let metrics = font.metrics(Size::unscaled(), LocationRef::default());
        (metrics.units_per_em > 0).then(|| Embedded {
            data,
            charmap: font.charmap(),
            advances: font.glyph_metrics(Size::unscaled(), LocationRef::default()),
            metrics,
            name,
        })
    };
    Some((
        parse(REGULAR, "LiberationSans")?,
        parse(BOLD, "LiberationSans-Bold")?,
    ))
});

pub(super) fn embedded(face: Face) -> Result<&'static Embedded, RenderError> {
    let (regular, bold) = FACES.as_ref().ok_or(RenderError::Font)?;
    Ok(match face {
        Face::Regular => regular,
        Face::Bold => bold,
    })
}

/// Helvetica's width of one UTF-16 unit PDFBox can encode, in thousandths of the size.
fn helvetica(unit: u16, face: Face) -> Option<f32> {
    WIDTHS
        .binary_search_by_key(&unit, |&(u, _, _)| u)
        .ok()
        .map(|at| match face {
            Face::Regular => WIDTHS[at].1,
            Face::Bold => WIDTHS[at].2,
        })
}

const QUESTION: u16 = b'?' as u16;

/// `text` as it will be drawn — every character either one Java encodes, one the embedded face draws, or
/// `?` — and its width in thousandths of the size, summed in Java's order (`PDFont.getStringWidth`).
pub(super) fn drawable(text: &str, face: Face) -> Result<(String, f32), RenderError> {
    let embedded = embedded(face)?;
    let question = helvetica(QUESTION, face).unwrap_or(0.0);
    let mut drawn = String::with_capacity(text.len());
    let mut width = 0.0_f32;
    for c in text.chars() {
        let mut units = [0_u16; 2];
        let encoded = c.encode_utf16(&mut units);
        // `ReportCursor.canEncode`: nothing below a space, then what the font's encoding holds.
        if let [unit] = encoded
            && *unit >= 0x20
            && let Some(w) = helvetica(*unit, face)
        {
            drawn.push(c);
            width += w;
            continue;
        }
        if !c.is_control()
            && let Some(glyph) = embedded.glyph(c)
        {
            drawn.push(c);
            width += embedded.advance(glyph);
            continue;
        }
        for _ in 0..encoded.len() {
            drawn.push('?');
            width += question;
        }
    }
    Ok((drawn, width))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The faces are third-party bytes in the binary: their provenance is `assets/fonts/NOTICE.md`, and what
    /// is embedded must be what it describes — a face swapped without the notice moving fails here.
    #[test]
    fn the_embedded_faces_are_the_ones_their_notice_describes() {
        let notice = include_str!("../../assets/fonts/NOTICE.md");
        for (file, bytes) in [
            ("LiberationSans-Regular.ttf", REGULAR),
            ("LiberationSans-Bold.ttf", BOLD),
            (
                "LICENSE-LiberationSans",
                include_bytes!("../../assets/fonts/LICENSE-LiberationSans").as_slice(),
            ),
        ] {
            let row = format!(
                "| `{file}` | `{}` |",
                vectispire_kernel::digest::sha256_hex(bytes)
            );
            assert!(notice.contains(&row), "{file}: NOTICE.md lacks {row}");
        }
        assert_eq!(
            vectispire_kernel::digest::sha256_hex(REGULAR),
            "76d04c18ea243f426b7de1f3ad208e927008f961dc5945e5aad352d0dfde8ee8"
        );
        assert_eq!(
            vectispire_kernel::digest::sha256_hex(BOLD),
            "788abee4c806d660e8aee46689dd8540cd4bb98da03dcc9d171ce3efd99a9173"
        );
    }

    #[test]
    fn what_java_encodes_is_measured_with_javas_widths() {
        let (drawn, width) = drawable("Vectispire — é€", Face::Regular).expect("faces");
        assert_eq!(drawn, "Vectispire — é€");
        // V 667, e 556, c 500, t 278, i 222, s 500, p 556, i, r 333, e, two spaces of 278, the dash 1000, é and € 556.
        assert!((width - 7058.0).abs() < f32::EPSILON, "{width}");
    }

    #[test]
    fn controls_are_questions_and_beyond_winansi_the_face_draws_what_it_has() {
        let (drawn, _) = drawable("a\tb\u{7f}", Face::Bold).expect("faces");
        assert_eq!(drawn, "a?b?");
        // Cyrillic is in Liberation Sans; CJK and an emoji are not — a `?` per UTF-16 unit, as Java.
        let (drawn, _) = drawable("Жук 名😀", Face::Regular).expect("faces");
        assert_eq!(drawn, "Жук ???");
    }
}
