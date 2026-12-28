#![allow(clippy::expect_used, clippy::unwrap_used)]

use super::*;
use crate::imports::zip::build::{Body, archive, spaces};

const MAIN: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
const REL: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";

/// A minimal workbook's parts, one sheet with `sheet_xml`; `extra` parts appended.
fn parts(sheet_xml: &str, extra: Vec<(String, Body)>) -> Vec<(String, Body)> {
    let mut parts = vec![
        (
            "[Content_Types].xml".to_owned(),
            Body::Deflated(format!(
                "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/xl/workbook.xml\" ContentType=\"{MAIN_SHEET}\"/></Types>"
            ).into_bytes()),
        ),
        (
            "_rels/.rels".to_owned(),
            Body::Deflated(format!(
                "<Relationships xmlns=\"x\"><Relationship Id=\"rId1\" Type=\"{REL}/officeDocument\" Target=\"xl/workbook.xml\"/></Relationships>"
            ).into_bytes()),
        ),
        (
            "xl/workbook.xml".to_owned(),
            Body::Deflated(format!(
                "<workbook xmlns=\"{MAIN}\" xmlns:r=\"{REL}\"><sheets><sheet name=\"Checklist\" sheetId=\"1\" r:id=\"rId1\"/></sheets></workbook>"
            ).into_bytes()),
        ),
        (
            "xl/_rels/workbook.xml.rels".to_owned(),
            Body::Deflated(format!(
                "<Relationships xmlns=\"x\"><Relationship Id=\"rId1\" Type=\"{REL}/worksheet\" Target=\"worksheets/sheet1.xml\"/></Relationships>"
            ).into_bytes()),
        ),
        (
            "xl/worksheets/sheet1.xml".to_owned(),
            Body::Deflated(sheet_xml.as_bytes().to_vec()),
        ),
    ];
    parts.extend(extra);
    parts
}

const SHEET: &str = "<worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"><sheetData><row r=\"1\"><c r=\"A1\" t=\"inlineStr\"><is><t>a &amp; b&#33;</t></is></c><c t=\"b\"><v>1</v></c></row></sheetData></worksheet>";

fn refused(file: &[u8]) -> String {
    Workbook::read(file, 10 * 1024 * 1024)
        .expect_err("refused")
        .0
}

#[test]
fn a_minimal_workbook_reads_its_cells_references_resolved() {
    let workbook =
        Workbook::read(&archive(&parts(SHEET, Vec::new())), 10 * 1024 * 1024).expect("read");
    let sheet = workbook.sheet("Checklist").expect("sheet");
    assert_eq!(sheet.text(CellRef::parse("A1").expect("a1")), "a & b!");
    // A cell placed by its order alone.
    assert_eq!(sheet.text(CellRef::parse("B1").expect("b1")), "TRUE");
}

#[test]
fn what_is_not_a_plain_xlsx_is_refused_before_a_cell_is_read() {
    assert_eq!(refused(b""), "The workbook is empty.");
    assert_eq!(refused(b"not a zip"), "The file is not an .xlsx workbook.");
    assert!(
        refused(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1, 0])
            .starts_with("This is a legacy .xls workbook")
    );
    let macros = archive(&parts(
        SHEET,
        vec![("xl/vbaProject.bin".to_owned(), Body::Stored(b"x".to_vec()))],
    ));
    assert!(refused(&macros).starts_with("This workbook carries macros"));
    let external = archive(&parts(SHEET, vec![(
        "xl/worksheets/_rels/sheet1.xml.rels".to_owned(),
        Body::Deflated(b"<Relationships xmlns=\"x\"><Relationship Id=\"r\" Type=\"t\" Target=\"http://169.254.169.254/\" TargetMode=\"External\"/></Relationships>".to_vec()),
    )]));
    assert!(
        refused(&external).contains("points outside the package"),
        "{}",
        refused(&external)
    );
    let doctype = archive(&parts(
        "<!DOCTYPE worksheet [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><worksheet/>",
        Vec::new(),
    ));
    let sentence = refused(&doctype);
    assert!(
        sentence.contains("DOCTYPE") && !sentence.contains("passwd"),
        "{sentence}"
    );
    let nested = archive(&parts(
        SHEET,
        vec![(
            "xl/embeddings/a.zip".to_owned(),
            Body::Stored(b"PK\x03\x04".to_vec()),
        )],
    ));
    assert!(refused(&nested).contains("an archive inside the workbook"));
    let disguised = archive(&parts(
        SHEET,
        vec![(
            "xl/media/a.bin".to_owned(),
            Body::Stored(b"PK\x03\x04rest".to_vec()),
        )],
    ));
    assert!(refused(&disguised).contains("an archive inside the workbook"));
    let twice = archive(&parts(
        SHEET,
        vec![("XL/workbook.xml".to_owned(), Body::Stored(b"<x/>".to_vec()))],
    ));
    assert!(refused(&twice).contains("twice"));
}

#[test]
fn a_zip_bomb_is_refused_as_it_inflates() {
    // 5 MiB of spaces deflated to some 30 KB: under every byte ceiling, far past 100 to one.
    let (stream, size, crc) = spaces(b"<x>", 5 * 1024 * 1024, b"</x>");
    let bomb = archive(&parts(
        SHEET,
        vec![("xl/bomb.xml".to_owned(), Body::Raw { stream, size, crc })],
    ));
    assert_eq!(
        refused(&bomb),
        "Entry xl/bomb.xml inflates more than 100 times its compressed size, as a zip bomb does."
    );
    let many: Vec<(String, Body)> = (0..200)
        .map(|i| (format!("xl/m{i}.txt"), Body::Stored(Vec::new())))
        .collect();
    assert_eq!(
        refused(&archive(&parts(SHEET, many))),
        "The workbook's zip holds more than 200 entries."
    );
}
