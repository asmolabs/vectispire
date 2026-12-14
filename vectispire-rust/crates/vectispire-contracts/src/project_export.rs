//! The wire side of the domain's `project_export`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::project_export`.

/// Write accounts and auditors (decision 0035, answer 4); the platform governor, who acts on nothing, is
/// the one role left out.
#[must_use]
pub fn may_export(role: crate::role::Role) -> bool {
    role.can_cause_effects() || role == crate::role::Role::Auditor
}
