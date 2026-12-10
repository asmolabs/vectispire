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
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The table of `Role.java`, column for column, so a change on either side shows here.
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
}
