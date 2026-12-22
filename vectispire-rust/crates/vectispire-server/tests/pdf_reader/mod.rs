//! A PDF read back as what a reader sees: per page, every string drawn — its text, position, size, weight
//! and colour — and every rule and filled block, in drawing order. Read with lopdf, the same reader for
//! Java's files (PDFBox: Standard-14 fonts, WinAnsi, object streams) and ours (an embedded face behind
//! `Identity-H` and its `ToUnicode` map), so a comparison is never our writer checked by our own parser.

#![allow(
    dead_code,
    unreachable_pub,
    clippy::expect_used,
    clippy::float_cmp,
    clippy::panic
)]

use lopdf::content::Content;
use lopdf::{Document, Object};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
pub enum Item {
    Text {
        x: f64,
        y: f64,
        size: f64,
        bold: bool,
        color: [f64; 3],
        text: String,
    },
    Line {
        from: (f64, f64),
        to: (f64, f64),
        color: [f64; 3],
    },
    Fill {
        x: f64,
        y: f64,
        width: f64,
        height: f64,
        color: [f64; 3],
    },
}

/// What one file says.
#[derive(Debug)]
pub struct Read {
    pub pages: Vec<Vec<Item>>,
    /// The `/Info` dictionary's keys, if the file has one.
    pub info: Option<Vec<String>>,
    pub media_box: Vec<f64>,
}

impl Read {
    /// Every string, in order, one per line — what a test searches.
    pub fn text(&self) -> String {
        self.pages
            .iter()
            .flatten()
            .filter_map(|item| match item {
                Item::Text { text, .. } => Some(text.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

#[expect(
    clippy::cast_precision_loss,
    reason = "a page coordinate, far below 2^52"
)]
fn number(object: &Object) -> f64 {
    match object {
        Object::Integer(i) => *i as f64,
        Object::Real(r) => *r,
        other => panic!("not a number: {other:?}"),
    }
}

fn rgb(operands: &[Object]) -> [f64; 3] {
    assert_eq!(operands.len(), 3, "an RGB colour: {operands:?}");
    [
        number(&operands[0]),
        number(&operands[1]),
        number(&operands[2]),
    ]
}

pub fn read(bytes: &[u8]) -> Read {
    let document = Document::load_mem(bytes).expect("a PDF lopdf reads");
    let info = document
        .trailer
        .get(b"Info")
        .ok()
        .and_then(|info| document.dereference(info).ok())
        .and_then(|(_, object)| object.as_dict().ok().cloned())
        .map(|dict| {
            dict.iter()
                .map(|(key, _)| String::from_utf8_lossy(key).into_owned())
                .collect()
        });
    let mut pages = Vec::new();
    let mut media_box = Vec::new();
    for (_, page_id) in document.get_pages() {
        let page = document.get_dictionary(page_id).expect("a page");
        media_box = page
            .get(b"MediaBox")
            .and_then(Object::as_array)
            .expect("a media box")
            .iter()
            .map(number)
            .collect();
        let fonts: BTreeMap<Vec<u8>, _> = document
            .get_page_fonts(page_id)
            .expect("the page's fonts")
            .into_iter()
            .map(|(name, font)| {
                let base = font
                    .get(b"BaseFont")
                    .and_then(Object::as_name)
                    .map(|n| String::from_utf8_lossy(n).into_owned())
                    .expect("a base font");
                let encoding = font.get_font_encoding(&document).expect("an encoding");
                (name, (base.contains("Bold"), encoding))
            })
            .collect();
        let content =
            Content::decode(&document.get_page_content(page_id)).expect("a content stream");
        let mut items = Vec::new();
        let (mut fill, mut stroke) = ([0.0; 3], [0.0; 3]);
        let mut font: Option<(&[u8], f64)> = None;
        let mut position = (0.0, 0.0);
        let mut path: Vec<(f64, f64)> = Vec::new();
        let mut rects: Vec<[f64; 4]> = Vec::new();
        for op in &content.operations {
            let o = &op.operands;
            match op.operator.as_str() {
                "rg" | "sc" | "scn" => fill = rgb(o),
                "RG" | "SC" | "SCN" => stroke = rgb(o),
                "BT" => position = (0.0, 0.0),
                "Tf" => {
                    let name = o[0].as_name().expect("a font name");
                    let key = fonts
                        .keys()
                        .find(|k| k.as_slice() == name)
                        .expect("a font of the page");
                    font = Some((key.as_slice(), number(&o[1])));
                }
                "Td" => position = (position.0 + number(&o[0]), position.1 + number(&o[1])),
                "Tj" => {
                    let (name, size) = font.expect("a font before the text");
                    let (bold, encoding) = &fonts[name];
                    let Object::String(bytes, _) = &o[0] else {
                        panic!("a string: {o:?}")
                    };
                    items.push(Item::Text {
                        x: position.0,
                        y: position.1,
                        size,
                        bold: *bold,
                        color: fill,
                        text: Document::decode_text(encoding, bytes).expect("decoded text"),
                    });
                }
                "TJ" => panic!("neither writer uses TJ"),
                "m" | "l" => path.push((number(&o[0]), number(&o[1]))),
                "S" => {
                    assert_eq!(path.len(), 2, "a rule is one segment");
                    items.push(Item::Line {
                        from: path[0],
                        to: path[1],
                        color: stroke,
                    });
                    path.clear();
                }
                "re" => rects.push([number(&o[0]), number(&o[1]), number(&o[2]), number(&o[3])]),
                "f" => {
                    for [x, y, width, height] in rects.drain(..) {
                        items.push(Item::Fill {
                            x,
                            y,
                            width,
                            height,
                            color: fill,
                        });
                    }
                }
                _ => {}
            }
        }
        pages.push(items);
    }
    Read {
        pages,
        info,
        media_box,
    }
}

/// Two numbers a reader cannot tell apart: both writers print `f32`s, in different spellings.
pub fn close(a: f64, b: f64) -> bool {
    (a - b).abs() < 0.01
}

fn close_rgb(a: [f64; 3], b: [f64; 3]) -> bool {
    a.iter().zip(b).all(|(a, b)| (a - b).abs() < 0.002)
}

/// The same item to a reader's eye.
pub fn same(a: &Item, b: &Item) -> bool {
    match (a, b) {
        (
            Item::Text {
                x,
                y,
                size,
                bold,
                color,
                text,
            },
            Item::Text {
                x: x2,
                y: y2,
                size: size2,
                bold: bold2,
                color: color2,
                text: text2,
            },
        ) => {
            close(*x, *x2)
                && close(*y, *y2)
                && close(*size, *size2)
                && bold == bold2
                && close_rgb(*color, *color2)
                && text == text2
        }
        (
            Item::Line { from, to, color },
            Item::Line {
                from: from2,
                to: to2,
                color: color2,
            },
        ) => {
            close(from.0, from2.0)
                && close(from.1, from2.1)
                && close(to.0, to2.0)
                && close(to.1, to2.1)
                && close_rgb(*color, *color2)
        }
        (
            Item::Fill {
                x,
                y,
                width,
                height,
                color,
            },
            Item::Fill {
                x: x2,
                y: y2,
                width: w2,
                height: h2,
                color: color2,
            },
        ) => {
            close(*x, *x2)
                && close(*y, *y2)
                && close(*width, *w2)
                && close(*height, *h2)
                && close_rgb(*color, *color2)
        }
        _ => false,
    }
}

/// Fails with the first difference, page and position named.
pub fn assert_same(name: &str, java: &Read, rust: &Read) {
    assert_eq!(
        java.pages.len(),
        rust.pages.len(),
        "{name}: page count — Java {} pages, Rust {}",
        java.pages.len(),
        rust.pages.len()
    );
    for (page, (j, r)) in java.pages.iter().zip(&rust.pages).enumerate() {
        for (index, (a, b)) in j.iter().zip(r).enumerate() {
            assert!(
                same(a, b),
                "{name}: page {} item {index}\n  Java: {a:?}\n  Rust: {b:?}",
                page + 1
            );
        }
        assert_eq!(
            j.len(),
            r.len(),
            "{name}: page {} — Java draws {} items, Rust {}",
            page + 1,
            j.len(),
            r.len()
        );
    }
    assert_eq!(java.media_box.len(), 4);
    for (a, b) in java.media_box.iter().zip(&rust.media_box) {
        assert!(
            close(*a, *b),
            "{name}: media box {:?} / {:?}",
            java.media_box,
            rust.media_box
        );
    }
    assert_eq!(java.info, rust.info, "{name}: metadata");
}
