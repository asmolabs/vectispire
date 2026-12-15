//! The wire side of the domain's `scope`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::scope`.

use vectispire_kernel::wire_enum;

wire_enum! {
    /// What a scope is; its wire name is what a response carries in `kind` (and a scorecard in `targetKind`).
    pub enum ScopeKind {
        Project => "project",
        Solution => "solution",
    }
}
