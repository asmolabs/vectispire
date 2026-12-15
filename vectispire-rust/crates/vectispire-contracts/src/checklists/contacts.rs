//! The wire side of the domain's `checklists::contacts`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::checklists::contacts`.

use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::wire_enum;

wire_enum! {
    /// Why the account linked to a profile would not be reminded.
    pub enum Gap {
        AccountGone => "account_gone",
        AccountInactive => "account_inactive",
        CannotFill => "cannot_fill",
        NoEmail => "no_email",
    }
}

/// What a caller who may not relink the account is told of any gap.
pub const NOT_REMINDED: &str = "not_reminded";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ContactView {
    pub profile: String,
    pub label: String,
    pub open_lines: usize,
    pub account_id: Option<i64>,
    pub account_name: Option<String>,
    pub warning: Option<String>,
    /// Whether the account linked is the caller's — an API key's owner as a session's: the lines a screen
    /// offers as "mine" are this profile's, those the weekly reminder names to the caller.
    pub mine: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ContactsView {
    pub project_id: i64,
    /// The newest revision, whose version named the profiles; `None` while the project has none.
    pub revision: Option<i64>,
    pub draft: bool,
    pub profiles: Vec<ContactView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Candidate {
    pub account_id: i64,
    pub name: Option<String>,
}
