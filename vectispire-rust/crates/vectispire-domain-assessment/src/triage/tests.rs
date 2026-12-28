#![allow(clippy::expect_used)]

use super::*;
use crate::role::Role;
use vectispire_kernel::lenient::Lenient;

fn now() -> Instant {
    Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant")
}

fn request(status: &str) -> TriageRequest {
    TriageRequest {
        status: Some(status.to_owned()),
        ..TriageRequest::default()
    }
}

fn decide(request: &TriageRequest) -> Result<Decision, InvalidTriage> {
    Decision::decide(request, "alice", now())
}

#[test]
fn a_status_is_required_and_spelled_exactly() {
    assert_eq!(
        decide(&TriageRequest::default()),
        Err(InvalidTriage::NoStatus)
    );
    assert_eq!(decide(&request("  ")), Err(InvalidTriage::NoStatus));
    assert_eq!(
        decide(&request("dismissed")),
        Err(InvalidTriage::UnknownStatus("dismissed".to_owned()))
    );
    let long = "x".repeat(500);
    assert!(
        matches!(decide(&request(&long)), Err(InvalidTriage::UnknownStatus(v)) if v.len() == 64)
    );
    let decision = decide(&request("affected")).expect("affected");
    assert_eq!(decision.status, TriageStatus::Affected);
    assert_eq!(decision.triaged_by, "alice");
    assert_eq!(decision.triaged_at, now());
}

#[test]
fn vex_rules_as_java_states_them() {
    assert_eq!(
        decide(&request("not_affected")),
        Err(InvalidTriage::JustificationRequired)
    );
    assert_eq!(
        decide(&request("pending_approval")),
        Err(InvalidTriage::JustificationRequired)
    );
    let justified = TriageRequest {
        justification: Some("component_not_present".into()),
        ..request("not_affected")
    };
    assert_eq!(
        decide(&justified).expect("justified").justification,
        Some(VexJustification::ComponentNotPresent)
    );
    let unknown = TriageRequest {
        justification: Some("because".into()),
        ..request("not_affected")
    };
    assert_eq!(
        decide(&unknown),
        Err(InvalidTriage::UnknownJustification("because".into()))
    );
    // An accepted risk: no justification, a review date.
    let accepted = TriageRequest {
        justification: Some("component_not_present".into()),
        expires_in_days: Some(30),
        ..request("will_not_fix")
    };
    assert_eq!(decide(&accepted), Err(InvalidTriage::AcceptanceJustified));
    assert_eq!(
        decide(&request("will_not_fix")),
        Err(InvalidTriage::AcceptanceUndated)
    );
    let dated = TriageRequest {
        expires_in_days: Some(30),
        ..request("will_not_fix")
    };
    assert_eq!(
        decide(&dated).expect("dated").expires_at,
        Some(now() + Duration::days(30))
    );
}

#[test]
fn the_review_delay_is_one_day_to_ten_years_and_nothing_under_review() {
    let with = |status: &str, days| TriageRequest {
        expires_in_days: Some(days),
        ..request(status)
    };
    assert_eq!(
        decide(&with("affected", 0)),
        Err(InvalidTriage::DelayTooShort)
    );
    assert_eq!(
        decide(&with("affected", -3)),
        Err(InvalidTriage::DelayTooShort)
    );
    assert_eq!(
        decide(&with("affected", 3651)),
        Err(InvalidTriage::DelayTooLong)
    );
    assert_eq!(
        decide(&with("affected", 3650))
            .expect("ten years")
            .expires_at,
        Some(now() + Duration::days(3650))
    );
    // Under review clears the date, whatever was sent — even a delay that would be refused elsewhere.
    assert_eq!(
        decide(&with("under_review", -3))
            .expect("under review")
            .expires_at,
        None
    );
}

#[test]
fn a_comment_is_kept_as_typed_blank_is_none_and_it_is_bounded() {
    let commented = |c: &str| TriageRequest {
        comment: Some(c.to_owned()),
        ..request("affected")
    };
    assert_eq!(decide(&commented(" \t")).expect("blank").comment, None);
    assert_eq!(
        decide(&commented("  why "))
            .expect("kept")
            .comment
            .as_deref(),
        Some("  why ")
    );
    assert!(decide(&commented(&"é".repeat(MAX_COMMENT_LENGTH))).is_ok());
    assert_eq!(
        decide(&commented(&"é".repeat(MAX_COMMENT_LENGTH + 1))),
        Err(InvalidTriage::CommentTooLong)
    );
}

fn current(status: &str, requested: Option<&str>) -> Current {
    Current {
        status: Lenient::read(status),
        requested_status: requested.map(Lenient::read),
        requested_by: requested.map(|_| "alice".to_owned()),
        requested_at: requested.map(|_| now()),
    }
}

const APPROVER: Authority = Authority {
    settles_alone: true,
    approves: true,
};
const NO_FOUR_EYES_USER: Authority = Authority {
    settles_alone: true,
    approves: false,
};

#[test]
fn a_non_approver_s_settling_decision_is_queued_with_what_it_asked() {
    for status in ["not_affected", "will_not_fix", "fixed"] {
        let asked = TriageRequest {
            justification: (status == "not_affected").then(|| "component_not_present".to_owned()),
            expires_in_days: Some(10),
            ..request(status)
        };
        let decision = decide(&asked).expect(status);
        let queued = decision
            .clone()
            .queued_on(&current("under_review", None), Authority::REQUEST_ONLY);
        assert_eq!(queued.decision.status, TriageStatus::PendingApproval);
        assert_eq!(queued.requested.map(TriageStatus::wire_name), Some(status));
        assert_eq!(queued.decision.expires_at, decision.expires_at);
    }
    // Nothing settling, nothing queued.
    let affected = decide(&request("affected"))
        .expect("affected")
        .queued_on(&current("under_review", None), Authority::REQUEST_ONLY);
    assert_eq!(
        (affected.decision.status, affected.requested),
        (TriageStatus::Affected, None)
    );
}

/// Lot I §4: an accepted risk always names two people. An approver's own exception and anybody's with four-eyes
/// switched off wait for a second person; only the approval of a request waiting on the issue settles one.
#[test]
fn an_exception_never_settles_on_its_author_s_word_alone() {
    let accepted = TriageRequest {
        expires_in_days: Some(10),
        ..request("will_not_fix")
    };
    let cleared = TriageRequest {
        justification: Some("component_not_present".to_owned()),
        ..request("not_affected")
    };
    for asked in [accepted, cleared] {
        let decision = decide(&asked).expect("valid");
        for authority in [APPROVER, NO_FOUR_EYES_USER] {
            for status in [
                "under_review",
                "affected",
                "not_affected",
                "will_not_fix",
                "",
            ] {
                let queued = decision
                    .clone()
                    .queued_on(&current(status, None), authority);
                assert_eq!(
                    queued.decision.status,
                    TriageStatus::PendingApproval,
                    "{status}: an exception decided directly"
                );
                assert_eq!(queued.requested, Some(decision.status));
            }
        }
        // The approval: an approver answering a request waiting on the issue.
        let waiting = current("pending_approval", Some(decision.status.wire_name()));
        let approval = decision.clone().queued_on(&waiting, APPROVER);
        assert_eq!(
            (approval.decision.status, approval.requested),
            (decision.status, None)
        );
        // Somebody who may not approve re-asks rather than approves, even with four-eyes off.
        let again = decision.clone().queued_on(&waiting, NO_FOUR_EYES_USER);
        assert_eq!(again.decision.status, TriageStatus::PendingApproval);
    }
    // A fix stays under the setting: settled by whoever may settle alone.
    let fixed = decide(&request("fixed")).expect("fixed");
    assert_eq!(
        fixed
            .clone()
            .queued_on(&current("under_review", None), NO_FOUR_EYES_USER)
            .decision
            .status,
        TriageStatus::Fixed
    );
    assert_eq!(
        fixed
            .queued_on(&current("under_review", None), Authority::REQUEST_ONLY)
            .decision
            .status,
        TriageStatus::PendingApproval
    );
}

#[test]
fn the_acceptance_names_the_author_then_the_approver() {
    let asked = TriageRequest {
        expires_in_days: Some(10),
        ..request("will_not_fix")
    };
    let decision = decide(&asked).expect("valid");
    let under_review = current("under_review", None);
    let asking = Transition::of(
        &under_review,
        &decision.clone().queued_on(&under_review, APPROVER),
    );
    assert_eq!(
        asking.acceptance,
        Acceptance {
            requested_by: Some("alice".to_owned()),
            requested_at: Some(now()),
            ..Acceptance::default()
        }
    );
    let waiting = Current {
        requested_by: Some("bob".to_owned()),
        ..current("pending_approval", Some("will_not_fix"))
    };
    let later = now() + Duration::days(2);
    let approver = Decision {
        triaged_by: "carol".to_owned(),
        triaged_at: later,
        ..decision.clone()
    };
    let approval = Transition::of(&waiting, &approver.queued_on(&waiting, APPROVER));
    assert_eq!(approval.origin, TriageOrigin::Approval);
    assert_eq!(
        approval.acceptance,
        Acceptance {
            requested_by: Some("bob".to_owned()),
            requested_at: Some(now()),
            approved_by: Some("carol".to_owned()),
            approved_at: Some(later),
            approval: Some(Approval::FourEyes),
        }
    );
    // Turned down: the issue carries nothing any more, so neither request nor approval.
    let refusal = decide(&request("under_review")).expect("refusal");
    let refused = Transition::of(&waiting, &refusal.queued_on(&waiting, APPROVER));
    assert_eq!(refused.acceptance, Acceptance::default());
}

#[test]
fn four_eyes_reads_its_settings_as_java_does() {
    assert_eq!(
        FourEyes::from_settings(None, None, None),
        FourEyes {
            required: true,
            independence_days: 30,
            champion_approves: ChampionScope::AnyRequest,
        }
    );
    assert!(!FourEyes::from_settings(Some(""), None, None).required);
    assert!(!FourEyes::from_settings(Some("TRUE"), None, None).required);
    assert_eq!(
        FourEyes::from_settings(None, Some(" 7 "), None).independence_days,
        7
    );
    assert_eq!(
        FourEyes::from_settings(None, Some("soon"), None).independence_days,
        30
    );
    assert_eq!(
        FourEyes::from_settings(None, Some("99999"), None).independence_days,
        3650
    );
    assert_eq!(
        FourEyes::from_settings(None, Some("-4"), None).independence_days,
        0
    );
    let on = FourEyes::from_settings(None, None, None);
    assert!(on.can_approve(Role::SecurityChampion) && !on.can_approve(Role::Developer));
    assert!(FourEyes::from_settings(Some("false"), None, None).can_approve(Role::Developer));
    assert_eq!(on.independence_window(), Some(Duration::days(30)));
    assert_eq!(
        FourEyes::from_settings(None, Some("0"), None).independence_window(),
        None
    );
    assert_eq!(
        FourEyes::from_settings(Some("false"), None, None).independence_window(),
        None
    );
}

#[test]
fn an_approval_is_two_people_and_grants_what_was_asked() {
    assert_eq!(
        require_second_pair(Some(" Bob "), "bob"),
        Err(Refusal::SamePerson {
            requester: " Bob ".to_owned()
        })
    );
    assert_eq!(require_second_pair(Some("bob"), "carol"), Ok(()));
    assert_eq!(require_second_pair(None, "carol"), Ok(()));
    assert_eq!(require_second_pair(Some(" "), "carol"), Ok(()));

    let waiting = current("pending_approval", Some("will_not_fix"));
    assert_eq!(
        require_as_requested(&waiting, TriageStatus::NotAffected),
        Err(Refusal::ApprovalDiffers {
            requested: "will_not_fix".to_owned(),
            granted: TriageStatus::NotAffected
        })
    );
    assert_eq!(
        require_as_requested(&waiting, TriageStatus::WillNotFix),
        Ok(())
    );
    // Turned down: under review or affected settle nothing, and are no approval.
    assert_eq!(
        require_as_requested(&waiting, TriageStatus::Affected),
        Ok(())
    );
    // A request that recorded nothing is granted as the approver chooses.
    let unrecorded = Current {
        requested_status: None,
        ..waiting
    };
    assert_eq!(
        require_as_requested(&unrecorded, TriageStatus::Fixed),
        Ok(())
    );
}

#[test]
fn the_transition_names_its_origin_and_the_status_it_left() {
    let waiting = current("pending_approval", Some("fixed"));
    let fixed = decide(&request("fixed"))
        .expect("fixed")
        .queued_on(&waiting, APPROVER);
    let transition = Transition::of(&waiting, &fixed);
    assert_eq!(transition.origin, TriageOrigin::Approval);
    assert_eq!(transition.from_status, "pending_approval");
    assert_eq!(transition.requested, None);
    let blank = current("", None);
    let manual = Transition::of(&blank, &fixed);
    assert_eq!(
        (manual.origin, manual.from_status.as_str()),
        (TriageOrigin::Manual, "under_review")
    );
}

#[test]
fn expiry_spares_what_is_under_review_and_what_has_no_date() {
    let at = now();
    assert!(is_expired(Some(TriageStatus::NotAffected), Some(at), at));
    assert!(!is_expired(
        Some(TriageStatus::NotAffected),
        Some(at + Duration::seconds(1)),
        at
    ));
    assert!(!is_expired(Some(TriageStatus::UnderReview), Some(at), at));
    assert!(!is_expired(Some(TriageStatus::Fixed), None, at));
    // A status this version does not know still lapses: its date is what was promised.
    assert!(is_expired(None, Some(at), at));
}

#[test]
fn a_selection_is_one_to_five_hundred_ids_each_once() {
    assert_eq!(selection(&[]), Err(InvalidTriage::NoIssue));
    assert_eq!(selection(&[3, 1, 3, 2, 1]), Ok(vec![3, 1, 2]));
    assert_eq!(selection(&vec![1; 501]), Err(InvalidTriage::TooMany(501)));
    assert_eq!(selection(&vec![1; 500]), Ok(vec![1]));
}

#[test]
fn the_soc_hears_settlements_approvals_and_refusals() {
    use SecurityEventType as E;
    assert_eq!(
        signal(["under_review"], TriageStatus::NotAffected),
        Some(E::TriageSettled)
    );
    assert_eq!(
        signal(["affected", "pending_approval"], TriageStatus::Fixed),
        Some(E::TriageApproved)
    );
    assert_eq!(
        signal(["pending_approval"], TriageStatus::Affected),
        Some(E::TriageRefused)
    );
    assert_eq!(signal(["affected"], TriageStatus::UnderReview), None);
    assert_eq!(
        signal(["pending_approval"], TriageStatus::PendingApproval),
        None
    );
}

#[test]
fn the_audit_sentences_are_java_s() {
    assert_eq!(
        audit_description(
            TriageStatus::PendingApproval,
            Some(TriageStatus::NotAffected),
            Some(VexJustification::ComponentNotPresent)
        ),
        "Triage \"pending_approval\" asking for \"not_affected\" (component_not_present)"
    );
    assert_eq!(
        audit_description(TriageStatus::Affected, None, None),
        "Triage \"affected\""
    );
    assert_eq!(
        bulk_audit_description(TriageStatus::Fixed, 3, None),
        "Bulk triage \"fixed\" on 3 issues — per-issue transitions are in each issue's triage history"
    );
}

#[test]
fn the_refusals_read_as_java_s() {
    assert_eq!(
        Refusal::NotIndependent {
            requester: "dave".into(),
            gesture: AccountGesture::PasswordReset,
            window_days: 30
        }
        .to_string(),
        "dave reset the password of your account within the last 30 days, so you cannot approve what dave asked for: four-eyes needs an approver dave did not administer. Somebody else has to approve it."
    );
    assert_eq!(
        Refusal::ApprovalDiffers {
            requested: "will_not_fix".into(),
            granted: TriageStatus::NotAffected
        }
        .to_string(),
        "This request asks for will_not_fix: approve it as will_not_fix, or turn it down (under_review or affected) and record your own decision. It cannot be granted as not_affected."
    );
    assert_eq!(Refusal::ChangedMeanwhile.code(), "issue-changed-meanwhile");
}

#[test]
fn the_request_reads_camel_case_and_the_bulk_one_carries_its_ids() {
    let bulk: BulkTriageRequest = serde_json::from_value(serde_json::json!({
        "ids": [4, 5], "status": "fixed", "expiresInDays": 9
    }))
    .expect("bulk");
    assert_eq!(bulk.ids, vec![4, 5]);
    assert_eq!(bulk.decision.status.as_deref(), Some("fixed"));
    assert_eq!(bulk.decision.expires_in_days, Some(9));
}

#[test]
fn the_champion_s_scope_reads_no_row_as_any_request_and_a_stranger_as_the_narrower() {
    let scope = |stored| FourEyes::from_settings(None, None, stored).champion_approves;
    assert_eq!(scope(None), ChampionScope::AnyRequest);
    assert_eq!(scope(Some("any_request")), ChampionScope::AnyRequest);
    assert_eq!(
        scope(Some("developers_only")),
        ChampionScope::DevelopersOnly
    );
    assert_eq!(
        scope(Some("developers_endorsed")),
        ChampionScope::DevelopersEndorsed
    );
    // A cleared value, another case, a typo: none of them widens what a champion approves — each is read
    // as the narrowest scope there is.
    for strange in ["", "ANY_REQUEST", "any", " any_request", "developers"] {
        assert_eq!(
            scope(Some(strange)),
            ChampionScope::DevelopersEndorsed,
            "{strange:?}"
        );
    }
    // Read with four-eyes off too: an exception takes a second person whatever that switch says.
    assert_eq!(
        FourEyes::from_settings(Some("false"), None, Some("developers_only")).champion_approves,
        ChampionScope::DevelopersOnly
    );
    // The catalogue offers exactly the scope's spellings, in its order, and defaults to the first.
    let spelled: Vec<&str> = ChampionScope::ALL.iter().map(|s| s.wire_name()).collect();
    let setting = vectispire_contracts::settings::catalogue::Setting::FourEyesChampionApproves;
    assert_eq!(setting.choices(), Some(spelled.as_slice()));
    assert_eq!(setting.key(), CHAMPION_APPROVES);
    assert_eq!(
        ChampionScope::from_wire(setting.default_value()),
        Some(ChampionScope::AnyRequest)
    );
}

#[test]
fn any_request_leaves_every_approver_as_it_was() {
    let requesters = [
        None,
        Some(Role::Developer),
        Some(Role::SecurityChampion),
        Some(Role::Ciso),
        Some(Role::Admin),
    ];
    for approver in Role::ALL {
        for requester in requesters {
            assert_eq!(
                require_within_scope(ChampionScope::AnyRequest, *approver, Some("bob"), requester),
                Ok(()),
                "{approver:?} approving {requester:?}"
            );
        }
    }
}

#[test]
fn developers_only_keeps_a_champion_to_what_a_developer_asked_for() {
    let scope = ChampionScope::DevelopersOnly;
    let champion = Role::SecurityChampion;
    assert_eq!(
        require_within_scope(scope, champion, Some("dev"), Some(Role::Developer)),
        Ok(())
    );
    // Every other role the requester may hold today — a peer first, and the plain account, which asks for
    // nothing through triage — is somebody else's to approve.
    for requester in Role::ALL.iter().copied().filter(|r| *r != Role::Developer) {
        assert_eq!(
            require_within_scope(scope, champion, Some("bob"), Some(requester)),
            Err(Refusal::ApproverOutOfScope {
                requester: Some("bob".to_owned()),
                known: true
            }),
            "{requester:?}"
        );
    }
    // Unknown is not a developer: a tracker's name, a deleted account, a request that names nobody.
    assert_eq!(
        require_within_scope(scope, champion, Some("JIRA_webhook"), None),
        Err(Refusal::ApproverOutOfScope {
            requester: Some("JIRA_webhook".to_owned()),
            known: false
        })
    );
    assert_eq!(
        require_within_scope(scope, champion, None, None),
        Err(Refusal::ApproverOutOfScope {
            requester: None,
            known: false
        })
    );
    // The CISO and the administrator approve what the champion may not — the unknown included.
    for senior in [Role::Ciso, Role::Admin] {
        for requester in [
            None,
            Some(Role::Developer),
            Some(Role::SecurityChampion),
            Some(Role::Admin),
        ] {
            assert_eq!(
                require_within_scope(scope, senior, Some("bob"), requester),
                Ok(())
            );
        }
    }
}

#[test]
fn the_scope_refuses_an_approval_and_never_requeues_it() {
    // What the scope is asked about is an approval — an exception or a `fixed`, alike: the champion's
    // decision on a waiting issue stays an approval for the storage to refuse, whoever asked. Were it
    // re-queued instead, the champion would become the requester and the refusal would never be said.
    let champion = Authority::of(
        Role::SecurityChampion,
        FourEyes::from_settings(None, None, Some("developers_only")),
    );
    for asked in ["not_affected", "will_not_fix", "fixed"] {
        let waiting = current("pending_approval", Some(asked));
        let mut body = request(asked);
        match asked {
            "not_affected" => body.justification = Some("component_not_present".to_owned()),
            "will_not_fix" => body.expires_in_days = Some(30),
            _ => {}
        }
        let queued = decide(&body)
            .expect("decision")
            .queued_on(&waiting, champion);
        assert_eq!(queued.requested, None, "{asked}");
        assert_eq!(
            Transition::of(&waiting, &queued).origin,
            TriageOrigin::Approval,
            "{asked}"
        );
    }
    // Turning a request down is no approval: the scope is never asked, and a champion may always do it.
    let waiting = current("pending_approval", Some("not_affected"));
    let refusal = decide(&request("under_review"))
        .expect("refusal")
        .queued_on(&waiting, champion);
    assert_eq!(
        Transition::of(&waiting, &refusal).origin,
        TriageOrigin::Manual
    );
    // And a champion's own `fixed` on an issue that waits for nothing settles as it always has: the scope
    // limits what a champion approves, not what an approving role settles alone.
    let open = current("under_review", None);
    let fixed = decide(&request("fixed"))
        .expect("fixed")
        .queued_on(&open, champion);
    assert_eq!(
        (fixed.decision.status, fixed.requested),
        (TriageStatus::Fixed, None)
    );
}

#[test]
fn the_scope_s_refusal_says_who_asked_and_who_may_approve() {
    let known = Refusal::ApproverOutOfScope {
        requester: Some("bob".to_owned()),
        known: true,
    };
    assert_eq!(known.code(), "approver-out-of-scope");
    assert_eq!(
        known.to_string(),
        "Four-eyes approval: a security champion approves only what a developer asked for (setting four_eyes_champion_approves). This one was asked by bob, whose account is not a developer's, so a CISO or an administrator has to approve it. You may still turn it down."
    );
    let gone = Refusal::ApproverOutOfScope {
        requester: Some("JIRA_webhook".to_owned()),
        known: false,
    };
    assert!(
        gone.to_string()
            .contains("asked by JIRA_webhook, which is no account today"),
        "{gone}"
    );
    for nameless in [None, Some("  ".to_owned())] {
        let unnamed = Refusal::ApproverOutOfScope {
            requester: nameless,
            known: false,
        };
        assert!(
            unnamed
                .to_string()
                .contains("Nothing records who asked for this one"),
            "{unnamed}"
        );
    }
}

#[test]
fn developers_endorsed_keeps_a_champion_to_endorsing_developers_exceptions() {
    let scope = ChampionScope::DevelopersEndorsed;
    let champion = Role::SecurityChampion;
    // Whose requests: a developer's only, as under developers_only — the unknown refused.
    assert_eq!(
        require_within_scope(scope, champion, Some("dev"), Some(Role::Developer)),
        Ok(())
    );
    for requester in [
        None,
        Some(Role::SecurityChampion),
        Some(Role::Ciso),
        Some(Role::User),
    ] {
        assert!(
            require_within_scope(scope, champion, Some("bob"), requester).is_err(),
            "{requester:?}"
        );
    }
    // What the approval does: a champion's endorses; nobody else's does, under any scope.
    for role in Role::ALL.iter().copied() {
        assert_eq!(scope.endorses(role), role == champion, "{role:?}");
        for other in [ChampionScope::AnyRequest, ChampionScope::DevelopersOnly] {
            assert!(!other.endorses(role), "{other:?} {role:?}");
        }
    }
    // A standing rule: no champion approves one, a developer's included; the CISO and the administrator do.
    assert!(!scope.admits_rule(champion, Some(Role::Developer)));
    for senior in [Role::Ciso, Role::Admin] {
        assert!(scope.admits_rule(senior, None), "{senior:?}");
        assert!(scope.admits_rule(senior, Some(Role::SecurityChampion)));
    }
    // The two narrower scopes leave rules as they leave issues.
    assert!(ChampionScope::DevelopersOnly.admits_rule(champion, Some(Role::Developer)));
    assert!(!ChampionScope::DevelopersOnly.admits_rule(champion, Some(Role::SecurityChampion)));
    assert!(ChampionScope::AnyRequest.admits_rule(champion, Some(Role::SecurityChampion)));
}

#[test]
fn an_endorsement_refusal_and_its_record_say_what_waits_for_whom() {
    let refusal = Refusal::AlreadyEndorsed {
        endorser: "champ".to_owned(),
    };
    assert_eq!(refusal.code(), "exception-already-endorsed");
    assert_eq!(
        refusal.to_string(),
        "champ has endorsed this request already: a CISO or an administrator grants it now (setting four_eyes_champion_approves). You may still turn it down."
    );
    assert_eq!(
        endorsement_description(TriageStatus::NotAffected),
        "Endorsed the request for \"not_affected\" — it waits for a CISO or an administrator to grant it"
    );
    // Not a security event: nothing was settled, nothing turned down.
    assert_eq!(
        signal(["pending_approval"], TriageStatus::PendingApproval),
        None
    );
}

#[test]
fn an_entry_says_an_endorsement_as_one_and_any_other_decision_as_itself() {
    // Endorsed: the request is named, never the status the issue still holds.
    assert_eq!(
        decided_description(
            TriageStatus::PendingApproval,
            Some(TriageStatus::NotAffected),
            Some(VexJustification::ComponentNotPresent),
            true
        ),
        endorsement_description(TriageStatus::NotAffected)
    );
    // A request queued, not endorsed: the decision's own sentence.
    assert_eq!(
        decided_description(
            TriageStatus::PendingApproval,
            Some(TriageStatus::NotAffected),
            None,
            false
        ),
        "Triage \"pending_approval\" asking for \"not_affected\""
    );
    // Nothing was asked for, so nothing was endorsed whatever the flag says.
    assert_eq!(
        decided_description(TriageStatus::Affected, None, None, true),
        "Triage \"affected\""
    );
}

#[test]
fn a_bulk_entry_counts_what_was_only_endorsed() {
    assert_eq!(
        bulk_decided_description(TriageStatus::Fixed, 3, None, 0),
        bulk_audit_description(TriageStatus::Fixed, 3, None)
    );
    assert_eq!(
        bulk_decided_description(TriageStatus::NotAffected, 3, None, 2),
        "Bulk triage \"not_affected\" on 3 issues — per-issue transitions are in each issue's triage history; 2 endorsed, waiting for a CISO or an administrator to grant them"
    );
}
