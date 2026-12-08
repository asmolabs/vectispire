//! The laid-out pages as a PDF file: A4 pages, their content streams compressed, the two faces embedded as
//! subsets (`Type0`/`CIDFontType2`, `Identity-H`) with a `ToUnicode` map, so the text can be searched,
//! copied and read back.
//!
//! **No text a caller wrote is ever PDF syntax**: a string becomes the two-byte indices of its glyphs, and
//! pdf-writer escapes every string it writes. The file carries no metadata, as Java's carries none.

use super::RenderError;
use super::font::{Embedded, embedded};
use super::layout::{Layout, Op};
use miniz_oxide::deflate::compress_to_vec_zlib;
use pdf_writer::types::{CidFontType, FontFlags, SystemInfo, UnicodeCmap};
use pdf_writer::{Content, Filter, Finish, Name, Pdf, Rect, Ref, Str};
use std::collections::BTreeMap;
use subsetter::GlyphRemapper;
use vectispire_domain::report::{Face, Rgb};

const SYSTEM_INFO: SystemInfo = SystemInfo {
    registry: Str(b"Adobe"),
    ordering: Str(b"Identity"),
    supplement: 0,
};

/// zlib's default level: these streams are text, written once.
const COMPRESSION: u8 = 6;

/// A face as one document uses it: the glyphs it draws, renumbered from 0, and the character each stands
/// for.
struct Used {
    embedded: &'static Embedded,
    remapper: GlyphRemapper,
    unicode: BTreeMap<u16, char>,
    resource: &'static [u8],
}

impl Used {
    fn new(face: Face) -> Result<Self, RenderError> {
        Ok(Self {
            embedded: embedded(face)?,
            remapper: GlyphRemapper::new(),
            unicode: BTreeMap::new(),
            resource: match face {
                Face::Regular => b"F1",
                Face::Bold => b"F2",
            },
        })
    }

    /// The text as the subset's glyph indices, two bytes each.
    fn encode(&mut self, text: &str) -> Vec<u8> {
        let mut codes = Vec::with_capacity(text.len() * 2);
        for c in text.chars() {
            let glyph = self
                .embedded
                .glyph(c)
                .or_else(|| self.embedded.glyph('?'))
                .unwrap_or(0);
            let code = self.remapper.remap(glyph);
            self.unicode.entry(code).or_insert(c);
            codes.extend_from_slice(&code.to_be_bytes());
        }
        codes
    }

    /// The subset's name: a tag of six capitals drawn from the glyphs it holds, as PDF asks of a subset.
    fn base_name(&self) -> Vec<u8> {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for glyph in self.remapper.remapped_gids() {
            for byte in glyph.to_be_bytes() {
                hash ^= u64::from(byte);
                hash = hash.wrapping_mul(0x0100_0000_01b3);
            }
        }
        let mut name: Vec<u8> = (0..6)
            .map(|i| {
                // `% 26` keeps it within a byte.
                #[allow(clippy::cast_possible_truncation)]
                let letter = ((hash >> (i * 8)) % 26) as u8;
                b'A' + letter
            })
            .collect();
        name.push(b'+');
        name.extend_from_slice(self.embedded.name.as_bytes());
        name
    }
}

fn rgb(color: Rgb) -> (f32, f32, f32) {
    let channel = |value: u8| f32::from(value) / 255.0;
    (channel(color.0), channel(color.1), channel(color.2))
}

pub(super) fn write(pages: &[Vec<Op>]) -> Result<Vec<u8>, RenderError> {
    let mut regular = Used::new(Face::Regular)?;
    let mut bold = Used::new(Face::Bold)?;
    let mut contents = Vec::with_capacity(pages.len());
    for page in pages {
        let mut content = Content::new();
        for op in page {
            match op {
                Op::Text {
                    x,
                    y,
                    face,
                    size,
                    color,
                    text,
                } => {
                    let used = match face {
                        Face::Regular => &mut regular,
                        Face::Bold => &mut bold,
                    };
                    let codes = used.encode(text);
                    let (r, g, b) = rgb(*color);
                    content.begin_text();
                    content.set_fill_rgb(r, g, b);
                    content.set_font(Name(used.resource), *size);
                    content.next_line(*x, *y);
                    content.show(Str(&codes));
                    content.end_text();
                }
                Op::Line {
                    from,
                    to,
                    width,
                    color,
                } => {
                    let (r, g, b) = rgb(*color);
                    content.set_stroke_rgb(r, g, b);
                    content.set_line_width(*width);
                    content.move_to(from.0, from.1);
                    content.line_to(to.0, to.1);
                    content.stroke();
                }
                Op::Fill {
                    x,
                    y,
                    width,
                    height,
                    color,
                } => {
                    let (r, g, b) = rgb(*color);
                    content.set_fill_rgb(r, g, b);
                    content.rect(*x, *y, *width, *height);
                    content.fill_nonzero();
                }
            }
        }
        contents.push(compress_to_vec_zlib(&content.finish(), COMPRESSION));
    }

    let mut ids = Ref::new(1);
    let catalog = ids.bump();
    let tree = ids.bump();
    let mut pdf = Pdf::new();
    pdf.catalog(catalog).pages(tree);

    let page_ids: Vec<(Ref, Ref)> = pages.iter().map(|_| (ids.bump(), ids.bump())).collect();
    let font_ids = [(ids.bump(), &regular), (ids.bump(), &bold)];
    #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
    pdf.pages(tree)
        .kids(page_ids.iter().map(|(page, _)| *page))
        .count(page_ids.len() as i32);
    for ((page_id, content_id), content) in page_ids.iter().zip(&contents) {
        pdf.stream(*content_id, content).filter(Filter::FlateDecode);
        let mut page = pdf.page(*page_id);
        page.media_box(Rect::new(
            0.0,
            0.0,
            Layout::page_width(),
            Layout::page_height(),
        ))
        .parent(tree)
        .contents(*content_id);
        let mut resources = page.resources();
        let mut fonts = resources.fonts();
        for (font_id, used) in &font_ids {
            fonts.pair(Name(used.resource), *font_id);
        }
        fonts.finish();
        resources.finish();
        page.finish();
    }
    for (font_id, used) in font_ids {
        embed(&mut pdf, &mut ids, font_id, used)?;
    }
    Ok(pdf.finish())
}

/// One face, cut down to the glyphs the document draws.
fn embed(pdf: &mut Pdf, ids: &mut Ref, font_id: Ref, used: &Used) -> Result<(), RenderError> {
    let metrics = &used.embedded.metrics;
    let scale = |units: f32| used.embedded.scaled(units);
    let cid_id = ids.bump();
    let descriptor_id = ids.bump();
    let file_id = ids.bump();
    let cmap_id = ids.bump();
    let base = used.base_name();

    pdf.type0_font(font_id)
        .base_font(Name(&base))
        .encoding_predefined(Name(b"Identity-H"))
        .descendant_font(cid_id)
        .to_unicode(cmap_id);

    let widths: Vec<f32> = used
        .remapper
        .remapped_gids()
        .map(|glyph| used.embedded.advance(glyph))
        .collect();
    let mut cid = pdf.cid_font(cid_id);
    cid.subtype(CidFontType::Type2)
        .base_font(Name(&base))
        .system_info(SYSTEM_INFO)
        .font_descriptor(descriptor_id)
        .default_width(0.0)
        .cid_to_gid_map_predefined(Name(b"Identity"));
    cid.widths().consecutive(0, widths);
    cid.finish();

    let bounds = metrics.bounds.unwrap_or_default();
    pdf.font_descriptor(descriptor_id)
        .name(Name(&base))
        .flags(FontFlags::NON_SYMBOLIC)
        .bbox(Rect::new(
            scale(bounds.x_min),
            scale(bounds.y_min),
            scale(bounds.x_max),
            scale(bounds.y_max),
        ))
        .italic_angle(0.0)
        .ascent(scale(metrics.ascent))
        .descent(scale(metrics.descent))
        .cap_height(scale(metrics.cap_height.unwrap_or(metrics.ascent)))
        .stem_v(80.0)
        .font_file2(file_id);

    let subset =
        subsetter::subset(used.embedded.data, 0, &used.remapper).map_err(|_| RenderError::Font)?;
    let length = i32::try_from(subset.len()).map_err(|_| RenderError::Font)?;
    pdf.stream(file_id, &compress_to_vec_zlib(&subset, COMPRESSION))
        .filter(Filter::FlateDecode)
        .pair(Name(b"Length1"), length);

    let mut cmap = UnicodeCmap::new(Name(b"Vectispire-UCS"), SYSTEM_INFO);
    for (code, c) in &used.unicode {
        cmap.pair(*code, *c);
    }
    pdf.stream(cmap_id, &compress_to_vec_zlib(&cmap.finish(), COMPRESSION))
        .filter(Filter::FlateDecode);
    Ok(())
}
