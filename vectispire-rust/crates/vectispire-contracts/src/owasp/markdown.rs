//! The wire side of the domain's `owasp::markdown`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::owasp::markdown`.

use vectispire_kernel::wire_enum;

use serde::Deserialize;
use serde::Serialize;

wire_enum! {
    /// What a block is. Deliberately few: this is a report, not a document format.
    pub enum Kind {
        Heading => "HEADING",
        /// A heading naming one of the Top 10.
        Category => "CATEGORY",
        Paragraph => "PARAGRAPH",
        Bullet => "BULLET",
        Numbered => "NUMBERED",
        Blockquote => "BLOCKQUOTE",
        Table => "TABLE",
    }
}

/// One block of the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Block {
    pub kind: Kind,
    /// 1 to 4 for a heading, 0 otherwise.
    pub level: u8,
    /// The number of a numbered item.
    pub marker: Option<String>,
    pub text: String,
    pub headers: Option<Vec<String>>,
    pub rows: Option<Vec<Vec<String>>>,
    /// The Top 10 code a category heading names; `null` on every other block.
    pub category: Option<String>,
}

impl Block {
    pub fn simple(kind: Kind, marker: Option<String>, text: String) -> Self {
        Self {
            kind,
            level: 0,
            marker,
            text,
            headers: None,
            rows: None,
            category: None,
        }
    }
}
