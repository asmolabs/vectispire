//! Roles, and what each may do — Java's `Role`, written once for the server and the interface.
//!
//! The interface used to keep its own lists of role names and one of them compared against a
//! lowercase `'admin'`, so always false. A duplicated role comparison is a duplicated access
//! control: here the browser calls these same methods.

use vectispire_kernel::wire_enum;

wire_enum! {
    pub enum Role {
        /// Governs the platform without acting on it.
        Superuser => "SUPERUSER",
        Admin => "ADMIN",
        Ciso => "CISO",
        SecurityChampion => "SECURITY_CHAMPION",
        /// Comes to look: reads governance, causes nothing.
        Auditor => "AUDITOR",
        User => "USER",
        /// Reads the audit trail and verifies its chain — and nothing else: no target, no governance, no
        /// effect. Vectispire 2's own: whoever checks the administrators' actions need not see the estate
        /// they administer.
        AuditReader => "AUDIT_READER",
    }
}

impl Role {
    #[must_use]
    pub const fn is_administrative(self) -> bool {
        matches!(self, Self::Superuser | Self::Admin)
    }

    /// Sees every target without a grant.
    #[must_use]
    pub const fn has_global_security_scope(self) -> bool {
        matches!(
            self,
            Self::Superuser | Self::Admin | Self::Ciso | Self::Auditor
        )
    }

    /// A triage decision settles instead of queueing. **Not the superuser**: the account that can
    /// lift the four-eyes rule must not also decide under it.
    #[must_use]
    pub const fn can_approve_triage(self) -> bool {
        matches!(self, Self::Admin | Self::Ciso | Self::SecurityChampion)
    }

    #[must_use]
    pub const fn can_write_governance(self) -> bool {
        matches!(self, Self::Superuser | Self::Admin | Self::Ciso)
    }

    #[must_use]
    pub const fn can_read_governance(self) -> bool {
        self.can_write_governance() || matches!(self, Self::Auditor)
    }

    /// May *do* something — triage, open a ticket, run a review.
    #[must_use]
    pub const fn can_cause_effects(self) -> bool {
        matches!(
            self,
            Self::Admin | Self::Ciso | Self::SecurityChampion | Self::User
        )
    }

    /// Reads the audit trail and runs its verification: the governance readers, and the audit reader.
    #[must_use]
    pub const fn can_read_audit_log(self) -> bool {
        self.can_read_governance() || matches!(self, Self::AuditReader)
    }

    /// Reaches nothing but the audit trail and its own account: every other route is answered as if it did
    /// not exist.
    #[must_use]
    pub const fn is_confined_to_audit_log(self) -> bool {
        matches!(self, Self::AuditReader)
    }

    #[must_use]
    pub const fn governs_platform(self) -> bool {
        matches!(self, Self::Superuser)
    }

    #[must_use]
    pub const fn approves(self) -> bool {
        self.can_approve_triage() || self.is_administrative()
    }

    /// Too much to hand over on an identity provider's claim — `ExternalIdentityService.privileged`:
    /// **everything but a plain account**. A CISO rewrites the gate policy, an auditor reads every
    /// account's actions, a security champion's dismissals settle: none is bound by name to whoever
    /// claims it, by single sign-on or by SCIM, unless the operator allows privileged linking.
    #[must_use]
    pub const fn is_privileged(self) -> bool {
        self.is_administrative()
            || self.governs_platform()
            || self.has_global_security_scope()
            || self.can_write_governance()
            || self.can_approve_triage()
            || self.can_read_audit_log()
    }
}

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
