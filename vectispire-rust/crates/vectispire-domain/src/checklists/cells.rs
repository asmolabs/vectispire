//! A worksheet as the reader finds it: cells by reference, what each holds, its merged ranges and its
//! list validations — Java's `CellRef`, `CellRange`, `CellValue`, `Sheet` and `ListValidation`.

use super::Invalid;
use std::collections::BTreeMap;
use std::fmt;

/// The grid of the file format itself: column `XFD`, row 1,048,576.
pub const MAX_COLUMN: u32 = 16_384;
pub const MAX_ROW: u32 = 1_048_576;

/// A cell, by row then column, both from 1 — `B12` is row 12, column 2. Ordered row by row, then left
/// to right: the order a sheet is read in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CellRef {
    row: u32,
    column: u32,
}

impl CellRef {
    /// # Errors
    /// [`Invalid`] outside the grid.
    pub fn new(column: u32, row: u32) -> Result<Self, Invalid> {
        if !(1..=MAX_COLUMN).contains(&column) || !(1..=MAX_ROW).contains(&row) {
            return Err(Invalid(format!(
                "Column {column}, row {row} is outside a sheet."
            )));
        }
        Ok(Self { row, column })
    }

    #[must_use]
    pub const fn row(self) -> u32 {
        self.row
    }

    #[must_use]
    pub const fn column(self) -> u32 {
        self.column
    }

    /// `B12`, `$B$12`; `None` for anything else, a whole column or row included.
    #[must_use]
    pub fn parse(reference: &str) -> Option<Self> {
        let text: String = vectispire_kernel::text::java_strip(reference)
            .chars()
            .filter(|c| *c != '$')
            .collect();
        let split = text.bytes().take_while(u8::is_ascii_alphabetic).count();
        if split == 0 || split > 3 || split == text.len() || text.len() - split > 7 {
            return None;
        }
        let digits = &text[split..];
        if !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let row: u32 = digits.parse().ok()?;
        let column = column_index(&text[..split]);
        if !(1..=MAX_ROW).contains(&row) || column > MAX_COLUMN {
            return None;
        }
        Some(Self { row, column })
    }

    #[must_use]
    pub fn column_letters(self) -> String {
        letters(self.column)
    }
}

impl fmt::Display for CellRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", letters(self.column), self.row)
    }
}

/// A column's letters as a person types them (`"f"` or `"F"`); `None` for anything else.
#[must_use]
pub fn column(letters: &str) -> Option<u32> {
    let text = vectispire_kernel::text::java_strip(letters);
    if text.is_empty() || text.len() > 3 || !text.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    Some(column_index(text)).filter(|c| *c <= MAX_COLUMN)
}

/// Column 28 is `AB`.
#[must_use]
pub fn letters(column: u32) -> String {
    let mut out = Vec::new();
    let mut n = column;
    while n > 0 {
        let digit = u8::try_from((n - 1) % 26).unwrap_or(0);
        out.push(char::from(b'A' + digit));
        n = (n - 1) / 26;
    }
    out.iter().rev().collect()
}

fn column_index(letters: &str) -> u32 {
    letters.bytes().fold(0, |column, b| {
        column * 26 + u32::from(b.to_ascii_uppercase() - b'A') + 1
    })
}

/// A rectangle of cells, its corners included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CellRange {
    pub first: CellRef,
    pub last: CellRef,
}

impl CellRange {
    /// The rectangle two corners span, whichever way round they were written.
    #[must_use]
    pub fn new(a: CellRef, b: CellRef) -> Self {
        Self {
            first: CellRef {
                row: a.row.min(b.row),
                column: a.column.min(b.column),
            },
            last: CellRef {
                row: a.row.max(b.row),
                column: a.column.max(b.column),
            },
        }
    }

    /// `A1:G1`, or a single cell as a range of one; `None` for anything else.
    #[must_use]
    pub fn parse(reference: &str) -> Option<Self> {
        let corners: Vec<&str> = vectispire_kernel::text::java_strip(reference)
            .split(':')
            .collect();
        match corners.as_slice() {
            [one] => CellRef::parse(one).map(|cell| Self::new(cell, cell)),
            [a, b] => Some(Self::new(CellRef::parse(a)?, CellRef::parse(b)?)),
            _ => None,
        }
    }

    /// A space-separated list of ranges, as a validation's `sqref` holds them; unreadable ones left out.
    #[must_use]
    pub fn parse_list(references: &str) -> Vec<Self> {
        references
            .split_whitespace()
            .filter_map(Self::parse)
            .collect()
    }

    #[must_use]
    pub const fn contains(self, cell: CellRef) -> bool {
        cell.column >= self.first.column
            && cell.column <= self.last.column
            && cell.row >= self.first.row
            && cell.row <= self.last.row
    }

    #[must_use]
    pub const fn width(self) -> u32 {
        self.last.column - self.first.column + 1
    }

    #[must_use]
    pub const fn height(self) -> u32 {
        self.last.row - self.first.row + 1
    }
}

impl fmt::Display for CellRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.first == self.last {
            write!(f, "{}", self.first)
        } else {
            write!(f, "{}:{}", self.first, self.last)
        }
    }
}

/// What a cell holds, as the file states it. **A formula is a formula**: read as its expression and the
/// value the last program to save the file cached beside it, never evaluated (decision 0032 §11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CellValue {
    Text(String),
    /// A number as written in the file — a date too, as the serial the sheet stores. Never parsed.
    Number(String),
    Bool(bool),
    /// An error value the sheet stored, `#N/A` or `#REF!`.
    Error(String),
    /// The expression without its `=` (empty for a cell sharing another's), and the cached result.
    Formula {
        expression: String,
        cached: Option<String>,
    },
}

impl CellValue {
    /// The value as a person reading the sheet sees it; a formula shows its cached result, or nothing.
    #[must_use]
    pub fn text(&self) -> &str {
        match self {
            Self::Text(text) | Self::Number(text) | Self::Error(text) => text,
            Self::Bool(true) => "TRUE",
            Self::Bool(false) => "FALSE",
            Self::Formula { cached, .. } => cached.as_deref().unwrap_or(""),
        }
    }

    #[must_use]
    pub const fn is_formula(&self) -> bool {
        matches!(self, Self::Formula { .. })
    }
}

/// A list data validation: the cells it covers, and the formula naming the allowed values (without a
/// leading `=`); `from_extension` when read from the `x14` extension, where Excel writes a list pointing
/// at another sheet and where a mainstream reader drops it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListValidation {
    pub ranges: Vec<CellRange>,
    pub source: String,
    pub from_extension: bool,
}

impl ListValidation {
    /// Whether it covers exactly one column — the answer column's shape.
    #[must_use]
    pub fn single_column(&self) -> bool {
        let Some(first) = self.ranges.first() else {
            return false;
        };
        self.ranges
            .iter()
            .all(|r| r.width() == 1 && r.first.column == first.first.column)
    }

    #[must_use]
    pub fn cell_count(&self) -> u64 {
        self.ranges
            .iter()
            .map(|r| u64::from(r.width()) * u64::from(r.height()))
            .sum()
    }
}

/// One worksheet: the cells that hold something (a styled empty cell holds nothing to read), the merged
/// ranges, the list validations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sheet {
    pub name: String,
    pub cells: BTreeMap<CellRef, CellValue>,
    pub merged: Vec<CellRange>,
    pub validations: Vec<ListValidation>,
    /// The cells holding a formula other cells depend on — the master of a shared formula, or an array
    /// formula — with its kind (`shared`, `array`) and the range it spans: what a sign-off may not write
    /// over.
    pub depended_on: BTreeMap<CellRef, (String, String)>,
}

impl Sheet {
    #[must_use]
    pub fn value(&self, cell: CellRef) -> Option<&CellValue> {
        self.cells.get(&cell)
    }

    /// The cell's text as a reader sees it; the empty string for a blank cell.
    #[must_use]
    pub fn text(&self, cell: CellRef) -> &str {
        self.cells.get(&cell).map_or("", CellValue::text)
    }

    /// Blank: no text, and no formula either (`String.isBlank`).
    #[must_use]
    pub fn blank(&self, cell: CellRef) -> bool {
        self.text(cell)
            .trim_matches(vectispire_kernel::text::is_java_whitespace)
            .is_empty()
            && !self.cells.get(&cell).is_some_and(CellValue::is_formula)
    }

    /// The cells of one row, left to right.
    pub fn row(&self, row: u32) -> impl Iterator<Item = (&CellRef, &CellValue)> {
        self.cells.range(
            CellRef { row, column: 1 }..=CellRef {
                row,
                column: MAX_COLUMN,
            },
        )
    }

    /// The merged range a cell lies in, when it lies in one.
    #[must_use]
    pub fn merged_at(&self, cell: CellRef) -> Option<CellRange> {
        self.merged.iter().copied().find(|r| r.contains(cell))
    }

    /// The cells it holds inside a range, walked over the cells held rather than the range's grid:
    /// `A1:A1048576` is a legal list.
    pub fn within(&self, area: CellRange) -> impl Iterator<Item = (&CellRef, &CellValue)> {
        self.cells
            .range(area.first..=area.last)
            .filter(move |(cell, _)| area.contains(**cell))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn references_read_as_a_sheet_writes_them() {
        let b12 = CellRef::parse("$B$12").expect("a cell");
        assert_eq!((b12.column(), b12.row()), (2, 12));
        assert_eq!(b12.to_string(), "B12");
        assert_eq!(
            CellRef::parse("xfd1048576")
                .map(|c| c.to_string())
                .as_deref(),
            Some("XFD1048576")
        );
        assert_eq!(CellRef::parse("XFE1"), None);
        assert_eq!(CellRef::parse("A0"), None);
        assert_eq!(CellRef::parse("A"), None);
        assert_eq!(CellRef::parse("12"), None);
        assert_eq!(letters(28), "AB");
        assert_eq!(column(" f "), Some(6));
        assert_eq!(
            CellRange::parse("G3:A1").map(|r| r.to_string()).as_deref(),
            Some("A1:G3")
        );
        assert_eq!(CellRange::parse_list("A1:A3  C2 nope").len(), 2);
    }
}
