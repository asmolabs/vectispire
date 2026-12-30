//! The wire side of the domain's `role`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::role`.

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
        /// Works on the code the findings are about: triages, opens tickets, proposes standing rules — and
        /// settles nothing alone, since no decision of its own is an approval. Vectispire 2's own
        /// (18/12/2026): Java's `USER` did all of this, which left no role for somebody who only reads.
        Developer => "DEVELOPER",
        /// Reads what it is granted, and fills project checklists in ([`Role::can_fill_checklists`]) —
        /// nothing else. The role of a new account, and of every account that held it before
        /// [`Role::Developer`] existed: an upgrade hands nobody a right, an administrator does.
        User => "USER",
        /// Reads the audit trail, verifies its chain, exports the period's audit dossier
        /// (`GET /api/v1/audit-log/dossier.zip`), and reads scan coverage dates and forge inventory
        /// without seeing individual findings or acting on the estate. Vectispire 2's own: whoever checks
        /// the administrators' actions and control coverage need not mutate targets or triage findings.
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

    /// May *do* something — triage, open a ticket, run a review. **Not the plain account**, which reads:
    /// what it still writes is a project checklist ([`Self::can_fill_checklists`]).
    #[must_use]
    pub const fn can_cause_effects(self) -> bool {
        matches!(
            self,
            Self::Admin | Self::Ciso | Self::SecurityChampion | Self::Developer
        )
    }

    /// May fill a project checklist in — open it, answer, prove, confirm, submit: whoever causes effects,
    /// and the plain account. A checklist is answered by the people who know the project, who are not all
    /// developers; what they write is a statement an approver signs off, never a decision about a finding.
    #[must_use]
    pub const fn can_fill_checklists(self) -> bool {
        self.can_cause_effects() || matches!(self, Self::User)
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

    /// Opens on the simplified view until the account chooses otherwise ([`crate::view::ViewMode::of`]):
    /// the two roles held by people who are not security specialists. **A default of the interface, never a
    /// right** — no guard reads it.
    #[must_use]
    pub const fn starts_simplified(self) -> bool {
        matches!(self, Self::User | Self::Developer)
    }

    #[must_use]
    pub const fn governs_platform(self) -> bool {
        matches!(self, Self::Superuser)
    }

    #[must_use]
    pub const fn approves(self) -> bool {
        self.can_approve_triage() || self.is_administrative()
    }

    /// **Signs in with a second factor, or does nothing** (ASVS V6.3.3): every role but a plain account.
    /// It was the two administrative roles only, and the others held as much that a stolen password
    /// should not open: a CISO rewrites the gate policy and reads every target, a governor declares who
    /// deposits reports, an auditor and an audit reader read every account's actions, a security
    /// champion's approvals settle. **And a developer** (RC 1 review, S-7): no decision of its own settles,
    /// but it writes — triage requests, tickets, standing-rule proposals, repositories registered for
    /// cloning — under its name, which a stolen password should not put there. So this is
    /// [`Self::is_privileged`] plus a developer: linking by an identity provider's claim stays refused for the
    /// privileged alone, since a developer's account bound on a claim still owes the provider's second factor
    /// at every sign-on.
    #[must_use]
    pub const fn owes_second_factor(self) -> bool {
        self.is_privileged() || matches!(self, Self::Developer)
    }

    /// Too much to hand over on an identity provider's claim — `ExternalIdentityService.privileged`:
    /// **everything but a plain account and a developer**, whose settling decisions all wait for somebody
    /// else. A CISO rewrites the gate policy, an auditor reads every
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
