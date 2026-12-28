//! The JSON a template version's row keeps — its confirmed layout, its pairs made by hand, the accounts
//! that wrote the draft — Java's `StoredForms`, read and written as Jackson does (the members by name, in
//! the record's order, `null` written).
//!
//! **Not the API's types.** The layout stored here is what the renderer reads to write answers into the
//! organisation's workbook, next year as well as today: a form of its own, tagged with its number, which
//! changes only on purpose. A row that does not read back is a defect, and says so.

use super::Invalid;
use super::cells::CellRef;
use super::items::ItemKey;
use super::layout::{AnswerWords, Column, HeaderCell, HeaderField, Layout};
use super::pairing::ManualPair;
use crate::checklists::cells::CellRefExt;
use crate::checklists::layout::AnswerWordsExt;
use crate::checklists::layout::LayoutExt;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Written into every stored layout; a new shape is a new number, and the old one still reads.
const LAYOUT_FORM: i64 = 1;

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct StoredCell {
    label: String,
    value: String,
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
struct StoredLayout {
    form: i64,
    sheet: String,
    columns: BTreeMap<String, String>,
    first_item_row: i64,
    last_item_row: i64,
    header: BTreeMap<String, StoredCell>,
    yes: String,
    no: String,
    not_applicable: Option<String>,
}

/// Somebody who wrote a draft: the account, and the name it had when it did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct DraftAuthor {
    pub account_id: i64,
    pub username: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct StoredPair {
    added: String,
    removed: String,
}

fn corrupt(what: &str) -> Invalid {
    Invalid(format!("A template version's stored {what} is unreadable."))
}

/// The layout as stored: the members in `StoredLayout`'s order, the columns and header entries in their
/// enums' declaration order (Java's `EnumMap`), `notApplicable` written `null` when there is none.
#[must_use]
pub fn write_layout(layout: &Layout) -> String {
    let columns: serde_json::Map<String, serde_json::Value> = layout
        .columns()
        .iter()
        .map(|(column, letters)| (column.wire_name().to_owned(), letters.clone().into()))
        .collect();
    let header: serde_json::Map<String, serde_json::Value> = layout
        .header()
        .iter()
        .map(|(field, cell)| {
            (
                field.wire_name().to_owned(),
                serde_json::json!({"label": cell.label.to_string(), "value": cell.value.to_string()}),
            )
        })
        .collect();
    serde_json::json!({
        "form": LAYOUT_FORM,
        "sheet": layout.sheet(),
        "columns": columns,
        "firstItemRow": layout.first_item_row(),
        "lastItemRow": layout.last_item_row(),
        "header": header,
        "yes": layout.answers().yes(),
        "no": layout.answers().no(),
        "notApplicable": layout.answers().not_applicable(),
    })
    .to_string()
}

/// A stored layout read back.
///
/// # Errors
/// [`Invalid`] for a row that does not read — a defect, not the caller's input.
pub fn read_layout(stored: &str) -> Result<Layout, Invalid> {
    let form: StoredLayout = serde_json::from_str(stored).map_err(|_| corrupt("layout"))?;
    if form.form != LAYOUT_FORM {
        return Err(Invalid(format!(
            "A stored layout is in form {}, which this version cannot read.",
            form.form
        )));
    }
    let mut columns = Vec::new();
    for (name, letters) in form.columns {
        let column = Column::from_wire(&name.to_lowercase()).ok_or_else(|| corrupt("layout"))?;
        columns.push((column, letters));
    }
    columns.sort_by_key(|(column, _)| *column);
    let mut header = Vec::new();
    for (name, cell) in form.header {
        let field =
            HeaderField::from_wire(&name.to_lowercase()).ok_or_else(|| corrupt("layout"))?;
        let label = CellRef::parse(&cell.label).ok_or_else(|| corrupt("layout"))?;
        let value = CellRef::parse(&cell.value).ok_or_else(|| corrupt("layout"))?;
        header.push((field, HeaderCell::new(label, value)?));
    }
    let answers = AnswerWords::new(
        Some(&form.yes),
        Some(&form.no),
        form.not_applicable.as_deref(),
    )?;
    Layout::new(
        &form.sheet,
        &columns,
        form.first_item_row,
        form.last_item_row,
        &header,
        answers,
    )
}

/// The pairs as stored: `None` for none, which is how a draft without pairs stores them.
#[must_use]
pub fn write_pairs(pairs: &[ManualPair]) -> Option<String> {
    if pairs.is_empty() {
        return None;
    }
    let stored: Vec<StoredPair> = pairs
        .iter()
        .map(|p| StoredPair {
            added: p.added.as_str().to_owned(),
            removed: p.removed.as_str().to_owned(),
        })
        .collect();
    serde_json::to_string(&stored).ok()
}

/// # Errors
/// [`Invalid`] for a row that does not read.
pub fn read_pairs(stored: Option<&str>) -> Result<Vec<ManualPair>, Invalid> {
    let Some(stored) = stored else {
        return Ok(Vec::new());
    };
    let pairs: Vec<StoredPair> = serde_json::from_str(stored).map_err(|_| corrupt("pairs"))?;
    pairs
        .into_iter()
        .map(|p| {
            Ok(ManualPair {
                added: ItemKey::stored(&p.added).ok_or_else(|| corrupt("pairs"))?,
                removed: ItemKey::stored(&p.removed).ok_or_else(|| corrupt("pairs"))?,
            })
        })
        .collect()
}

#[must_use]
pub fn write_authors(authors: &[DraftAuthor]) -> String {
    serde_json::to_string(authors).unwrap_or_else(|_| "[]".to_owned())
}

/// # Errors
/// [`Invalid`] for a row that does not read.
pub fn read_authors(stored: &str) -> Result<Vec<DraftAuthor>, Invalid> {
    serde_json::from_str(stored).map_err(|_| corrupt("authors"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_layout_reads_back_as_written() {
        let cell = |r: &str| CellRef::parse(r).expect("a cell");
        let layout = Layout::new(
            "Checklist",
            &[
                (Column::Domain, "a".to_owned()),
                (Column::Control, "C".to_owned()),
                (Column::Answer, "F".to_owned()),
                (Column::Comment, "G".to_owned()),
            ],
            5,
            9,
            &[(
                HeaderField::Product,
                HeaderCell::new(cell("A2"), cell("B2")).expect("a header"),
            )],
            AnswerWords::new(Some("Oui"), Some("Non"), None).expect("words"),
        )
        .expect("a layout");
        let stored = write_layout(&layout);
        assert_eq!(
            stored,
            r#"{"form":1,"sheet":"Checklist","columns":{"domain":"A","control":"C","answer":"F","comment":"G"},"firstItemRow":5,"lastItemRow":9,"header":{"product":{"label":"A2","value":"B2"}},"yes":"Oui","no":"Non","notApplicable":null}"#
        );
        assert_eq!(read_layout(&stored).expect("read back"), layout);
        assert!(read_layout(r#"{"form":2}"#).is_err());
        assert_eq!(write_pairs(&[]), None);
    }
}
