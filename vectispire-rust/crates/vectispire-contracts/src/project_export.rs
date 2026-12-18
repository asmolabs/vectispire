//! The wire side of the domain's `project_export`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::project_export`.

/// Write accounts, the plain account and auditors (decision 0035, answer 4); the platform governor, who acts
/// on nothing, is the one role left out. An export is a read of what the account already sees, so the plain
/// account kept it when it stopped causing effects (`Role::User`).
#[must_use]
pub fn may_export(role: crate::role::Role) -> bool {
    use crate::role::Role;
    role.can_cause_effects() || matches!(role, Role::User | Role::Auditor)
}
