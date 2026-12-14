//! Roles, and what each may do — Java's `Role`, written once for the server and the interface.
//!
//! The interface used to keep its own lists of role names and one of them compared against a
//! lowercase `'admin'`, so always false. A duplicated role comparison is a duplicated access
//! control: here the browser calls these same methods.

pub use vectispire_contracts::role::Role;

#[cfg(test)]
mod tests {
    use super::*;

    /// The table of `Role.java`, column for column, so a change on either side shows here — and the audit
    /// reader, Vectispire 2's own, holding none of Java's columns.
    #[test]
    fn matches_the_java_table() {
        let table = [
            (Role::Superuser, [true, true, false, true, false, true]),
            (Role::Admin, [true, true, true, true, true, false]),
            (Role::Ciso, [false, true, true, true, true, false]),
            (
                Role::SecurityChampion,
                [false, false, true, false, true, false],
            ),
            (Role::Auditor, [false, true, false, false, false, false]),
            (Role::User, [false, false, false, false, true, false]),
            (Role::AuditReader, [false; 6]),
        ];
        for (role, row) in table {
            let actual = [
                role.is_administrative(),
                role.has_global_security_scope(),
                role.can_approve_triage(),
                role.can_write_governance(),
                role.can_cause_effects(),
                role.governs_platform(),
            ];
            assert_eq!(actual, row, "{role}");
        }
    }

    #[test]
    fn the_audit_reader_reads_the_trail_and_nothing_else() {
        for role in Role::ALL.iter().copied() {
            assert_eq!(
                role.can_read_audit_log(),
                role.can_read_governance() || role == Role::AuditReader,
                "{role}"
            );
            assert_eq!(
                role.is_confined_to_audit_log(),
                role == Role::AuditReader,
                "{role}"
            );
        }
        assert!(!Role::AuditReader.can_read_governance());
        // Every account's actions: never handed over on an identity provider's claim.
        assert!(Role::AuditReader.is_privileged());
        assert!(!Role::User.is_privileged());
    }
}
