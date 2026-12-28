//! The wire side of the domain's `checklists::cells`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::checklists::cells`.

use std::fmt;

pub const MAX_ROW: u32 = 1_048_576;

/// A cell, by row then column, both from 1 — `B12` is row 12, column 2. Ordered row by row, then left
/// to right: the order a sheet is read in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub struct CellRef {
    pub row: u32,
    pub column: u32,
}

impl CellRef {
    /// Constructs a `CellRef` from already-validated coordinates (e.g. a range bound).
    #[must_use]
    pub const fn from_parts(row: u32, column: u32) -> Self {
        Self { row, column }
    }
    #[must_use]
    pub const fn row(self) -> u32 {
        self.row
    }

    #[must_use]
    pub const fn column(self) -> u32 {
        self.column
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
