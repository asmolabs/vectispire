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
            // Vectispire 2's own (18/12/2026): Java's `USER` caused effects; here the developer does, and the
            // plain account reads.
            (Role::Developer, [false, false, false, false, true, false]),
            (Role::User, [false; 6]),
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

    /// The plain account's one write: a project checklist — beside every role that causes effects, and
    /// nobody else. The governor, the auditor and the audit reader fill nothing in.
    #[test]
    fn checklists_are_filled_in_by_who_acts_and_by_the_plain_account() {
        for role in Role::ALL.iter().copied() {
            assert_eq!(
                role.can_fill_checklists(),
                role.can_cause_effects() || role == Role::User,
                "{role}"
            );
        }
        assert!(Role::User.can_fill_checklists() && !Role::User.can_cause_effects());
        assert!(Role::Developer.can_cause_effects() && !Role::Developer.can_approve_triage());
        for role in [Role::Superuser, Role::Auditor, Role::AuditReader] {
            assert!(!role.can_fill_checklists(), "{role}");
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
