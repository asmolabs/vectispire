//! The wire side of the domain's `checklists::items`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::checklists::items`.

use vectispire_kernel::wire_enum;

wire_enum! {
    /// What proof a "yes" on a line needs before its checklist can be submitted.
    pub enum EvidenceKind {
        None => "none",
        LinkOrFile => "link_or_file",
        File => "file",
    }
}
