//! The OWASP ASVS 5.0.0 workbooks (decision 0051 §1) read by the Rust importer **as they are published**:
//! the bytes under `docs-site/assets/asvs/`, which Java's `AsvsWorkbooks` generates and the Rust release
//! attaches. Each one's proposal, then its items once the id and level columns are named, checked
//! against OWASP's own flat export of the standard (`security/asvs/asvs-5.0.0.en.json`) — never against
//! the workbook itself, so a requirement dropped, reworded or put at the wrong level fails here.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;
use vectispire_domain::checklists::items::{ItemKey, read_items};
use vectispire_domain::checklists::layout::AnswerWordsExt;
use vectispire_domain::checklists::layout::LayoutExt;
use vectispire_domain::checklists::layout::{AnswerWords, Column, Layout, Proposal};
use vectispire_domain::checklists::template::WORKBOOK_LIMIT;
use vectispire_domain::checklists::workbook::Workbook;

/// Requirements per workbook: ASVS levels are cumulative, L2 holds L1's and L3 everything.
const SIZES: [usize; 3] = [70, 253, 345];

fn repository() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn published(level: u8) -> Vec<u8> {
    let path = repository().join(format!("docs-site/assets/asvs/asvs-5.0.0-L{level}.xlsx"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

struct Requirement {
    id: String,
    chapter: String,
    section: String,
    description: String,
    level: u8,
}

/// OWASP's export, in its own order — the order the workbooks list the requirements in.
fn standard() -> Vec<Requirement> {
    let path = repository().join("vectispire-rust/security/asvs/asvs-5.0.0.en.json");
    let json: Value =
        serde_json::from_slice(&std::fs::read(&path).expect("the ASVS export")).expect("JSON");
    let text = |r: &Value, field: &str| r[field].as_str().expect(field).to_owned();
    json["requirements"]
        .as_array()
        .expect("requirements")
        .iter()
        .map(|r| Requirement {
            id: text(r, "req_id"),
            chapter: format!("{} {}", text(r, "chapter_id"), text(r, "chapter_name")),
            section: format!("{} {}", text(r, "section_id"), text(r, "section_name")),
            description: text(r, "req_description"),
            level: text(r, "L").parse().expect("a level"),
        })
        .collect()
}

fn read(level: u8) -> Workbook {
    Workbook::read(&published(level), WORKBOOK_LIMIT as u64)
        .unwrap_or_else(|refused| panic!("L{level} is refused: {}", refused.0))
}

fn letters(pairs: &[(Column, &str)]) -> BTreeMap<Column, String> {
    pairs.iter().map(|(c, l)| (*c, (*l).to_owned())).collect()
}

#[test]
fn the_standard_has_70_253_and_345_requirements_by_level() {
    let standard = standard();
    for (level, size) in (1..=3).zip(SIZES) {
        assert_eq!(standard.iter().filter(|r| r.level <= level).count(), size);
    }
}

#[test]
fn the_importer_proposes_chapter_section_requirement_answer_and_comment() {
    for (level, size) in (1_u8..=3).zip(SIZES) {
        let proposal = Proposal::of(&read(level));

        assert_eq!(proposal.sheet, format!("ASVS 5.0.0 L{level}"));
        assert_eq!(proposal.column_header_row, Some(1));
        assert_eq!(proposal.first_item_row, Some(2));
        assert_eq!(
            proposal.last_item_row,
            Some(u32::try_from(size + 1).unwrap())
        );
        // The id is stepped over and the level, right of the comment, not guessed at: the importer names
        // both. Nothing is proposed as a contact.
        assert_eq!(
            proposal.columns,
            letters(&[
                (Column::Domain, "B"),
                (Column::Objective, "C"),
                (Column::Control, "D"),
                (Column::Answer, "E"),
                (Column::Comment, "F"),
            ]),
            "L{level}"
        );
        assert_eq!(proposal.answer_values, ["Yes", "No", "Not applicable"]);
        assert!(proposal.header.is_empty());
    }
}

#[test]
fn once_the_id_and_level_are_named_every_requirement_is_an_item_keyed_by_its_asvs_id() {
    let standard = standard();
    for (level, size) in (1_u8..=3).zip(SIZES) {
        let workbook = read(level);
        let proposal = Proposal::of(&workbook);
        let mut columns: Vec<(Column, String)> = proposal
            .columns
            .iter()
            .map(|(c, l)| (*c, l.clone()))
            .collect();
        columns.push((Column::Id, "A".to_owned()));
        columns.push((Column::Kpi, "G".to_owned()));
        let layout = Layout::new(
            &proposal.sheet,
            &columns,
            i64::from(proposal.first_item_row.expect("a first row")),
            i64::from(proposal.last_item_row.expect("a last row")),
            &[],
            AnswerWords::new(Some("Yes"), Some("No"), Some("Not applicable")).expect("words"),
        )
        .expect("a layout");

        let items = read_items(&workbook, &layout)
            .unwrap_or_else(|refused| panic!("L{level}: {}", refused.0));

        let expected: Vec<&Requirement> = standard.iter().filter(|r| r.level <= level).collect();
        assert_eq!(items.len(), size, "L{level}");
        for (item, requirement) in items.iter().zip(expected) {
            let at = &requirement.id;
            assert_eq!(item.key, ItemKey::from_id(at).expect("a key"), "L{level}");
            // Written once per chapter and section, filled down by the reader.
            assert_eq!(item.domain, requirement.chapter, "L{level} {at}");
            assert_eq!(item.objective, requirement.section, "L{level} {at}");
            assert_eq!(item.control, requirement.description, "L{level} {at}");
            assert_eq!(
                item.kpi,
                format!("ASVS level {}", requirement.level),
                "L{level} {at}"
            );
            assert_eq!(item.contact, "", "L{level} {at}");
        }
    }
}
