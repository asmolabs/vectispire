//! The wire side of the domain's `account_requests`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::account_requests`.

use crate::role::Role;
use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::wire_enum;

wire_enum! {
    /// `t_account_request.kind`.
    pub enum RequestKind {
        Create => "create",
        Change => "change",
    }
}

/// A request as the screen shows it — **never the password hash it carries**, only whether it carries
/// one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AccountRequestView {
    pub id: i64,
    pub kind: RequestKind,
    /// The account a change is about; `None` for a creation.
    pub account_id: Option<i64>,
    pub username: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    /// The role the account held when the change was filed; `None` for a creation.
    pub held_role: Option<Role>,
    /// The role asked for; `None` for a change that keeps the role.
    pub requested_role: Option<Role>,
    /// Whether it sets a password the requester typed — a reset, or a creation's.
    pub password_reset: bool,
    pub requested_by_id: i64,
    pub requested_by: String,
    pub requested_at: Instant,
}

/// `GET /api/v1/account-requests`: a page of the requests waiting, oldest first, and how many wait.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AccountRequestListing {
    pub requests: Vec<AccountRequestView>,
    pub total: u64,
}
