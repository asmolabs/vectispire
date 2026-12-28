//! Who may make which gesture on a standing rule, decided from what was read — the four-eyes rule, the
//! champion's scope, the approver's independence and the review date, with no database and no request.
//!
//! **These were lines of the HTTP handlers** (A-3): a security decision could then be exercised only through
//! a request against a database, and the order of its refusals was nobody's to test. The service
//! (`vectispire_server::triage_rules_service`) holds the reads and the writes around these; each function
//! here is one refusal, in the order the service asks them.

use super::{
    InvalidRule, RuleRefusal, TriageRuleState, TriageRuleView, TriageRuleViewExt, reason_suffix,
};
use crate::account_admin::AccountGesture;
use crate::role::Role;
use crate::triage::{ChampionScope, FourEyes};
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_kernel::text::{java_equals_ignore_case, java_trim};

/// Who makes the gesture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Person<'a> {
    pub id: i64,
    pub username: &'a str,
    pub role: Role,
}

/// Whether `person` proposed the rule: by id when the row has one, by name otherwise — trimmed and
/// case-folded, as Java compares them. A row older than the id column would otherwise let its proposer
/// approve it under the same name.
#[must_use]
pub fn is_proposer(
    rule: &TriageRuleView,
    proposed_by_id: Option<i64>,
    person: &Person<'_>,
) -> bool {
    proposed_by_id == Some(person.id)
        || java_equals_ignore_case(java_trim(&rule.proposed_by), java_trim(person.username))
}

/// 403 before anything is read: approving takes a role that approves triage, whatever the rule.
pub fn require_approver_role(role: Role) -> Result<(), RuleRefusal> {
    if role.can_approve_triage() {
        Ok(())
    } else {
        Err(RuleRefusal::Forbidden(
            "Approving a standing triage rule takes a role that approves triage.".to_owned(),
        ))
    }
}

/// 409 [`super::STATE`] unless the rule is in `expected`.
pub fn require_state(
    rule: &TriageRuleView,
    expected: TriageRuleState,
    sentence: &str,
) -> Result<(), RuleRefusal> {
    if rule.state.is(expected) {
        Ok(())
    } else {
        Err(RuleRefusal::state(sentence, &rule.state))
    }
}

/// An approval's first two refusals, from the rule alone: it waits for approval (409), and its approver is
/// not its proposer (400) — **under every setting**: a rule's proposer never approves it.
pub fn require_approvable(
    rule: &TriageRuleView,
    proposed_by_id: Option<i64>,
    approver: &Person<'_>,
) -> Result<(), RuleRefusal> {
    require_state(
        rule,
        TriageRuleState::PendingApproval,
        "Only a rule waiting for approval can be approved.",
    )?;
    if is_proposer(rule, proposed_by_id, approver) {
        return Err(RuleRefusal::Invalid(InvalidRule(format!(
            "Four-eyes approval: this rule was proposed by {}, so it has to be approved by somebody else.",
            rule.proposed_by
        ))));
    }
    Ok(())
}

/// What the champion's scope says of an approver before the proposer's role is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeAnswer {
    /// No scope holds this approver back: the proposer's role need not be read.
    Admitted,
    /// The answer depends on the role the proposer holds now ([`require_within_scope`]).
    AsksTheProposersRole,
}

/// The champion's scope (`four_eyes_champion_approves`), as far as the approver's role decides it: a rule is
/// an exception standing for every issue it will settle, so two champions approving each other's rules would
/// be the same peer approval by another door — and a champion who only endorses approves no rule at all
/// (409 `approver-out-of-scope`).
pub fn scope_of_approver(scope: ChampionScope, approver: Role) -> Result<ScopeAnswer, RuleRefusal> {
    if scope.endorses(approver) {
        return Err(RuleRefusal::RuleReservedToSeniors);
    }
    Ok(if scope.admits(approver, None) {
        ScopeAnswer::Admitted
    } else {
        ScopeAnswer::AsksTheProposersRole
    })
}

/// The champion's scope once the proposer's role was read — `None`: no such account today, which is
/// refused as nobody a champion can vouch for.
pub fn require_within_scope(
    scope: ChampionScope,
    approver: Role,
    rule: &TriageRuleView,
    proposer: Option<Role>,
) -> Result<(), RuleRefusal> {
    if scope.admits(approver, proposer) {
        return Ok(());
    }
    Err(RuleRefusal::ApproverOutOfScope {
        requester: rule.proposed_by.clone(),
        known: proposer.is_some(),
    })
}

/// Since when neither of the two people may have administered the other's account, or `None` when the
/// independence is not asked: under four-eyes for every rule; **whatever the setting for a secret one**,
/// which nobody activates alone; never with a window of zero days.
#[must_use]
pub fn independence_since(
    four_eyes: FourEyes,
    rule: &TriageRuleView,
    now: Instant,
) -> Option<Instant> {
    if !four_eyes.required && !rule.is_secret() {
        return None;
    }
    (four_eyes.independence_days > 0).then(|| now - Duration::days(four_eyes.independence_days))
}

/// `ApproverIndependence`, **asked both ways**: `by_proposer` is what the proposer did to the approver's
/// account within the window, `by_approver` what the approver did to the proposer's. An approver the
/// proposer administered is refused, and so is an approver who created the proposer's account or reset its
/// password — the administrator who proposes under a developer's account and approves under their own is
/// one person. The proposer's gesture is named first, as it was read first.
pub fn require_independent(
    rule: &TriageRuleView,
    window_days: i64,
    by_proposer: Option<AccountGesture>,
    by_approver: Option<AccountGesture>,
) -> Result<(), RuleRefusal> {
    if let Some(gesture) = by_proposer {
        return Err(RuleRefusal::NotIndependent {
            requester: rule.proposed_by.clone(),
            gesture,
            window_days,
        });
    }
    if let Some(gesture) = by_approver {
        return Err(RuleRefusal::AdministeredTheProposer {
            requester: rule.proposed_by.clone(),
            gesture,
            window_days,
        });
    }
    Ok(())
}

/// 409: a rule whose review date has passed is not approved — the expiry is about to take it.
pub fn require_not_lapsed(rule: &TriageRuleView, now: Instant) -> Result<(), RuleRefusal> {
    if rule.expires_at <= now {
        return Err(RuleRefusal::State(
            "This rule's review date has passed: it can no longer be approved. Propose it again with a new date."
                .to_owned(),
        ));
    }
    Ok(())
}

/// A refusal's two conditions: the rule waits (409), and whoever turns it down approves triage or is its
/// proposer withdrawing it (403).
pub fn require_refusable(
    rule: &TriageRuleView,
    proposed_by_id: Option<i64>,
    person: &Person<'_>,
) -> Result<(), RuleRefusal> {
    require_state(
        rule,
        TriageRuleState::PendingApproval,
        "Only a rule waiting for approval can be refused.",
    )?;
    if !person.role.can_approve_triage() && !is_proposer(rule, proposed_by_id, person) {
        return Err(RuleRefusal::Forbidden(
            "Refusing a standing triage rule takes a role that approves triage, or being its proposer."
                .to_owned(),
        ));
    }
    Ok(())
}

/// 409 unless the rule is active: only what settles issues can stop settling them.
pub fn require_retirable(rule: &TriageRuleView) -> Result<(), RuleRefusal> {
    require_state(
        rule,
        TriageRuleState::Active,
        "Only an active rule can be retired.",
    )
}

/// 409 unless the rule is active or retired: those are the two states whose issues still carry its decision.
pub fn require_revocable(rule: &TriageRuleView) -> Result<(), RuleRefusal> {
    if matches!(
        rule.known_state(),
        Some(TriageRuleState::Active | TriageRuleState::Retired)
    ) {
        return Ok(());
    }
    Err(RuleRefusal::State(format!(
        "Only an active or a retired rule can be revoked: this one is {}.",
        rule.state
    )))
}

/// The history entry each issue a revoked rule had settled goes back under review with.
#[must_use]
pub fn revocation_comment(rule: i64, why: Option<&str>) -> String {
    format!("Standing rule {rule} revoked{}", reason_suffix(why))
}

/// The audit trail's sentence for each gesture, of the rule as the gesture left it.
pub mod sentence {
    use super::{TriageRuleView, TriageRuleViewExt, reason_suffix};

    #[must_use]
    pub fn proposed(rule: &TriageRuleView) -> String {
        format!(
            "Standing triage rule {} proposed: {} — waiting for a second person",
            rule.id,
            rule.describe(),
        )
    }

    #[must_use]
    pub fn approved(rule: &TriageRuleView) -> String {
        format!(
            "Standing triage rule {} approved as proposed by {}: {}",
            rule.id,
            rule.proposed_by,
            rule.describe()
        )
    }

    #[must_use]
    pub fn refused(rule: &TriageRuleView, why: Option<&str>) -> String {
        format!(
            "Standing triage rule {} refused{}: {}",
            rule.id,
            reason_suffix(why),
            rule.describe()
        )
    }

    #[must_use]
    pub fn retired(rule: &TriageRuleView, why: Option<&str>) -> String {
        format!(
            "Standing triage rule {} retired{}; the issues it settled keep their decision until their review date: {}",
            rule.id,
            reason_suffix(why),
            rule.describe()
        )
    }

    #[must_use]
    pub fn revoked(rule: &TriageRuleView, why: Option<&str>, returned: usize) -> String {
        format!(
            "Standing triage rule {} revoked{}; {returned} issue{} back under review: {}",
            rule.id,
            reason_suffix(why),
            if returned == 1 { "" } else { "s" },
            rule.describe()
        )
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    fn now() -> Instant {
        Instant::parse("2026-12-04T10:00:00Z").unwrap()
    }

    fn rule(state: TriageRuleState, kind: &str) -> TriageRuleView {
        TriageRuleView {
            id: 42,
            state: state.wire_name().to_owned().into(),
            finding_type: kind.to_owned(),
            identifier: Some("CVE-2026-0001".to_owned()),
            path_glob: "**".to_owned(),
            tool: None,
            repository_id: Some(7),
            project_id: None,
            status: "not_affected".to_owned().into(),
            justification: Some("component_not_present".to_owned()),
            comment: "not shipped".to_owned(),
            expires_at: now() + Duration::days(30),
            proposed_by: "dev".to_owned(),
            proposed_at: now() - Duration::days(1),
            approved_by: None,
            approved_at: None,
            approval: None,
            ended_by: None,
            ended_at: None,
            ended_reason: None,
        }
    }

    fn waiting() -> TriageRuleView {
        rule(TriageRuleState::PendingApproval, "vulnerability")
    }

    const fn person(id: i64, username: &str, role: Role) -> Person<'_> {
        Person { id, username, role }
    }

    fn four_eyes(required: bool, days: i64) -> FourEyes {
        FourEyes {
            required,
            independence_days: days,
            champion_approves: ChampionScope::AnyRequest,
        }
    }

    #[test]
    fn only_a_role_that_approves_triage_approves_a_rule() {
        for role in Role::ALL.iter().copied() {
            assert_eq!(
                require_approver_role(role).is_ok(),
                role.can_approve_triage(),
                "{role}"
            );
        }
        assert!(matches!(
            require_approver_role(Role::Developer),
            Err(RuleRefusal::Forbidden(_))
        ));
    }

    #[test]
    fn the_proposer_is_known_by_id_and_by_name_as_java_compares_them() {
        let rule = waiting();
        // The id decides, whatever the account is called now.
        assert!(is_proposer(
            &rule,
            Some(3),
            &person(3, "renamed", Role::Admin)
        ));
        // A row older than the id column: the name, trimmed and case-folded.
        assert!(is_proposer(&rule, None, &person(9, " DEV ", Role::Admin)));
        // Another id under the proposer's name is still the proposer: the name is what the rule shows.
        assert!(is_proposer(&rule, Some(3), &person(9, "dev", Role::Admin)));
        assert!(!is_proposer(
            &rule,
            Some(3),
            &person(9, "ciso", Role::Admin)
        ));
    }

    #[test]
    fn a_rule_is_approved_while_it_waits_and_never_by_its_proposer() {
        let admin = person(9, "admin", Role::Admin);
        assert_eq!(require_approvable(&waiting(), Some(3), &admin), Ok(()));
        for state in [
            TriageRuleState::Active,
            TriageRuleState::Retired,
            TriageRuleState::Revoked,
            TriageRuleState::Lapsed,
            TriageRuleState::Refused,
        ] {
            let refusal = require_approvable(&rule(state, "vulnerability"), Some(3), &admin)
                .expect_err("not waiting");
            assert_eq!(refusal.code(), super::super::STATE, "{state:?}");
        }
        // An administrator who proposed approves nothing of their own: the state is asked first, then this.
        let own = require_approvable(&waiting(), Some(9), &admin).expect_err("its proposer");
        assert_eq!(
            own.to_string(),
            "Four-eyes approval: this rule was proposed by dev, so it has to be approved by somebody else."
        );
        assert!(matches!(own, RuleRefusal::Invalid(_)));
    }

    #[test]
    fn the_champion_s_scope_reads_the_proposer_s_role_only_when_it_decides() {
        use ChampionScope::{AnyRequest, DevelopersEndorsed, DevelopersOnly};
        // No scope holds an administrator or a CISO back, and none holds a champion under `any_request`.
        for scope in [AnyRequest, DevelopersOnly, DevelopersEndorsed] {
            assert_eq!(
                scope_of_approver(scope, Role::Admin),
                Ok(ScopeAnswer::Admitted)
            );
        }
        assert_eq!(
            scope_of_approver(AnyRequest, Role::SecurityChampion),
            Ok(ScopeAnswer::Admitted)
        );
        // Held to developers' requests: the proposer's role decides.
        assert_eq!(
            scope_of_approver(DevelopersOnly, Role::SecurityChampion),
            Ok(ScopeAnswer::AsksTheProposersRole)
        );
        // A champion who only endorses approves no rule, whoever proposed it.
        assert_eq!(
            scope_of_approver(DevelopersEndorsed, Role::SecurityChampion),
            Err(RuleRefusal::RuleReservedToSeniors)
        );

        let rule = waiting();
        assert_eq!(
            require_within_scope(
                DevelopersOnly,
                Role::SecurityChampion,
                &rule,
                Some(Role::Developer)
            ),
            Ok(())
        );
        // A peer's rule, and a proposer no account answers for: both refused, the second said unknown.
        assert_eq!(
            require_within_scope(
                DevelopersOnly,
                Role::SecurityChampion,
                &rule,
                Some(Role::SecurityChampion)
            ),
            Err(RuleRefusal::ApproverOutOfScope {
                requester: "dev".to_owned(),
                known: true
            })
        );
        assert_eq!(
            require_within_scope(DevelopersOnly, Role::SecurityChampion, &rule, None),
            Err(RuleRefusal::ApproverOutOfScope {
                requester: "dev".to_owned(),
                known: false
            })
        );
    }

    #[test]
    fn independence_is_asked_under_four_eyes_and_always_for_a_secret_rule() {
        let cve = waiting();
        let secret = rule(TriageRuleState::PendingApproval, "secret");
        let since = Some(now() - Duration::days(30));
        assert_eq!(independence_since(four_eyes(true, 30), &cve, now()), since);
        // Four-eyes off: an ordinary rule asks nothing, a secret one still does.
        assert_eq!(independence_since(four_eyes(false, 30), &cve, now()), None);
        assert_eq!(
            independence_since(four_eyes(false, 30), &secret, now()),
            since
        );
        // A window of zero days is the check switched off, for a secret rule too.
        assert_eq!(independence_since(four_eyes(true, 0), &cve, now()), None);
        assert_eq!(independence_since(four_eyes(true, 0), &secret, now()), None);
    }

    #[test]
    fn independence_is_refused_both_ways_and_names_the_proposer_s_gesture_first() {
        let rule = waiting();
        assert_eq!(require_independent(&rule, 30, None, None), Ok(()));
        let by_proposer = require_independent(&rule, 30, Some(AccountGesture::Created), None)
            .expect_err("refused");
        assert_eq!(
            by_proposer,
            RuleRefusal::NotIndependent {
                requester: "dev".to_owned(),
                gesture: AccountGesture::Created,
                window_days: 30
            }
        );
        let by_approver = require_independent(&rule, 30, None, Some(AccountGesture::PasswordReset))
            .expect_err("refused");
        assert_eq!(
            by_approver,
            RuleRefusal::AdministeredTheProposer {
                requester: "dev".to_owned(),
                gesture: AccountGesture::PasswordReset,
                window_days: 30
            }
        );
        assert_eq!(by_proposer.code(), "approver-not-independent");
        assert_eq!(by_approver.code(), "approver-not-independent");
        // Both at once: the proposer's gesture is the one answered.
        assert!(matches!(
            require_independent(
                &rule,
                30,
                Some(AccountGesture::RoleChanged),
                Some(AccountGesture::Created)
            ),
            Err(RuleRefusal::NotIndependent { .. })
        ));
    }

    #[test]
    fn a_rule_at_or_past_its_review_date_is_no_longer_approved() {
        let mut rule = waiting();
        assert_eq!(require_not_lapsed(&rule, now()), Ok(()));
        // The date itself is past: the expiry takes a rule whose date is now.
        rule.expires_at = now();
        assert!(matches!(
            require_not_lapsed(&rule, now()),
            Err(RuleRefusal::State(_))
        ));
        rule.expires_at = now() - Duration::days(1);
        assert_eq!(
            require_not_lapsed(&rule, now()).expect_err("lapsed").code(),
            super::super::STATE
        );
    }

    #[test]
    fn a_waiting_rule_is_refused_by_an_approver_or_withdrawn_by_its_proposer() {
        let rule = waiting();
        assert_eq!(
            require_refusable(
                &rule,
                Some(3),
                &person(9, "champion", Role::SecurityChampion)
            ),
            Ok(())
        );
        assert_eq!(
            require_refusable(&rule, Some(3), &person(3, "dev", Role::Developer)),
            Ok(())
        );
        assert!(matches!(
            require_refusable(&rule, Some(3), &person(8, "other", Role::Developer)),
            Err(RuleRefusal::Forbidden(_))
        ));
        // The state is answered before the role: somebody who may not refuse learns nothing else of it.
        let active = self::rule(TriageRuleState::Active, "vulnerability");
        assert_eq!(
            require_refusable(&active, Some(3), &person(8, "other", Role::Developer))
                .expect_err("active")
                .code(),
            super::super::STATE
        );
    }

    #[test]
    fn only_an_active_rule_retires_and_only_an_active_or_retired_one_is_revoked() {
        for state in TriageRuleState::ALL.iter().copied() {
            let rule = rule(state, "vulnerability");
            assert_eq!(
                require_retirable(&rule).is_ok(),
                state == TriageRuleState::Active,
                "{state:?}"
            );
            assert_eq!(
                require_revocable(&rule).is_ok(),
                matches!(state, TriageRuleState::Active | TriageRuleState::Retired),
                "{state:?}"
            );
        }
        // A state this version does not know decides nothing.
        let mut unknown = waiting();
        unknown.state = "asleep".to_owned().into();
        assert_eq!(
            require_revocable(&unknown)
                .expect_err("unknown")
                .to_string(),
            "Only an active or a retired rule can be revoked: this one is asleep."
        );
    }

    #[test]
    fn the_sentences_name_the_rule_its_reason_and_its_issues() {
        let rule = waiting();
        assert_eq!(revocation_comment(42, None), "Standing rule 42 revoked");
        assert!(
            sentence::proposed(&rule)
                .starts_with("Standing triage rule 42 proposed: on repository 7, ")
        );
        assert!(sentence::proposed(&rule).ends_with(" — waiting for a second person"));
        assert!(
            sentence::approved(&rule)
                .starts_with("Standing triage rule 42 approved as proposed by dev: ")
        );
        assert!(sentence::revoked(&rule, None, 1).contains("; 1 issue back under review: "));
        assert!(sentence::revoked(&rule, None, 2).contains("; 2 issues back under review: "));
        let why = reason_suffix(Some("superseded"));
        assert!(sentence::refused(&rule, Some("superseded")).contains(&format!("refused{why}: ")));
        assert!(sentence::retired(&rule, Some("superseded")).contains(&format!("retired{why}; ")));
    }
}
