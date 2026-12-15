use super::*;
use vectispire_kernel::instant::Instant;

fn at() -> Instant {
    Instant::parse("2026-11-02T09:00:00Z").expect("instant")
}

fn revision(id: i64, number: i64, status: ChecklistStatus, edition: i64) -> ChecklistRow {
    ChecklistRow {
        id,
        project_id: 7,
        template_version_id: 40,
        revision: number,
        status: status.into(),
        edition,
        author_id: 1,
        author: "alice".to_owned(),
        opened_at: at(),
        opened_by: "alice".to_owned(),
        supersedes_id: None,
        submitted_at: None,
        submitted_by: Some("bob".to_owned()),
        submitted_by_id: Some(2),
        returned_at: None,
        returned_by: None,
        return_reason: None,
        signed_off_at: None,
        signed_off_by: None,
        signed_off_by_id: None,
        sign_off_four_eyes: None,
        superseded_at: None,
        superseded_by: None,
    }
}

fn line(id: i64, position: i64, evidence: &str) -> ItemRow {
    ItemRow {
        id,
        version_id: 40,
        item_key: format!("k{id}"),
        position,
        domain: String::new(),
        objective: String::new(),
        control: String::new(),
        contact: String::new(),
        kpi: String::new(),
        content_digest: String::new(),
        sheet_row: position + 1,
        evidence_kind: evidence.to_owned(),
        evidence_validity_months: None,
        bound_rule: None,
    }
}

fn answer(id: i64, item: i64, value: ChecklistAnswer, comment: Option<&str>) -> AnswerRow {
    AnswerRow {
        id,
        checklist_id: 1,
        item_id: item,
        value: value.into(),
        comment: comment.map(str::to_owned),
        answered_by: "alice".to_owned(),
        answered_by_id: Some(1),
        answered_by_kind: super::super::answers::AnswerAuthor::Person.into(),
        answered_at: at(),
        measurement_id: None,
        suggestion_id: None,
        carried_from_id: None,
        carried_by: None,
        carried_by_id: None,
        carried_at: None,
        needs_confirmation: false,
        withdrawn: false,
        edition: 1,
    }
}

fn author(id: i64, name: &str) -> Author {
    Author {
        account_id: id,
        username: name.to_owned(),
    }
}

fn measured(position: u32, outcome: &str, before: Option<&str>) -> MeasuredLine {
    MeasuredLine {
        item_id: i64::from(position) * 10,
        position,
        answer: Some("yes".to_owned()),
        outcome: outcome.to_owned(),
        reason: None,
        submitted_outcome: before.map(str::to_owned),
        submitted_reason: None,
    }
}

#[test]
fn only_an_approver_signs_off_and_the_governor_is_told_why() {
    assert_eq!(may_sign_off(Role::Ciso), Ok(()));
    assert_eq!(may_sign_off(Role::Admin), Ok(()));
    let Err(Refusal::Forbidden(governor)) = may_sign_off(Role::Superuser) else {
        panic!("the governor takes no approval");
    };
    assert!(governor.contains("platform governor"));
    for role in [Role::User, Role::Auditor] {
        assert_eq!(
            may_sign_off(role),
            Err(Refusal::Forbidden(
                "Signing a checklist off is an approval, which this role may not give.".to_owned()
            )),
            "{role:?}"
        );
    }
}

#[test]
fn four_eyes_refuses_an_author_by_account_or_by_name_and_nobody_when_off() {
    let authors = [author(1, "alice"), author(2, "Bob")];
    assert_eq!(
        require_another_signer(true, (3, "carol"), &authors, 4),
        Ok(())
    );
    assert_eq!(
        require_another_signer(false, (1, "alice"), &authors, 4),
        Ok(())
    );
    let refused = require_another_signer(true, (9, " bob "), &authors, 4).expect_err("an author");
    assert_eq!(
        refused.audited,
        "four-eyes is on and the signer is one of its authors (alice, Bob)."
    );
    let Refusal::Conflict(conflict) = refused.refusal else {
        panic!("a conflict");
    };
    assert_eq!(conflict.cause, Cause::FourEyes);
    assert_eq!(
        conflict.detail,
        "Four-eyes approval: revision 4 was written by alice, Bob, so it is signed off by somebody else."
    );
    assert!(require_another_signer(true, (1, "someone"), &authors, 4).is_err());
}

#[test]
fn a_measurement_is_unchanged_on_its_outcome_reason_and_rule_not_its_evidence() {
    let stored = MeasurementRow {
        id: 1,
        checklist_id: 1,
        item_id: 10,
        purpose: "submission".to_owned(),
        rule_kind: "k".to_owned(),
        rule_digest: "rule-a".to_owned(),
        bound_rule: String::new(),
        outcome: "pass".to_owned(),
        reason: None,
        as_of: None,
        computed_at: at(),
        computed_by: "bob".to_owned(),
        answer_id: None,
        answer_value: None,
        reconciliation: None,
        evidence_digest: "old-evidence".to_owned(),
        evidence: String::new(),
    };
    let pass = MeasurementOutcome::Pass;
    assert!(unchanged_since_submission(
        Some(&stored),
        pass,
        None,
        "rule-a"
    ));
    assert!(!unchanged_since_submission(
        Some(&stored),
        MeasurementOutcome::Fail,
        None,
        "rule-a"
    ));
    assert!(!unchanged_since_submission(
        Some(&stored),
        pass,
        None,
        "rule-b"
    ));
    assert!(!unchanged_since_submission(
        Some(&stored),
        pass,
        Some(NoDataReason::NeverExamined),
        "rule-a"
    ));
    assert!(!unchanged_since_submission(None, pass, None, "rule-a"));
}

#[test]
fn the_changed_measurements_are_named_line_by_line() {
    let refused = measurements_changed(
        3,
        vec![measured(2, "fail", Some("pass")), measured(5, "pass", None)],
    );
    assert_eq!(
        refused.audited,
        "a measurement changed since the submission — line 2 was pass, now fail; line 5 measured nothing at the submission, now pass"
    );
    let Refusal::Conflict(conflict) = refused.refusal else {
        panic!("a conflict");
    };
    assert_eq!(conflict.cause, Cause::MeasurementChanged);
    assert!(
        conflict
            .detail
            .starts_with("Revision 3 cannot be signed off: a measurement changed")
    );
    assert!(matches!(conflict.members, Members::Measured(ref lines) if lines.len() == 2));
}

#[test]
fn the_judgement_keeps_what_the_submission_refuses() {
    let items = [line(1, 1, "none"), line(2, 2, "none"), line(3, 3, "none")];
    let answers_rows = [
        answer(1, 1, ChecklistAnswer::Yes, None),
        answer(2, 2, ChecklistAnswer::No, None),
    ];
    let today = time::Date::from_calendar_date(2026, time::Month::November, 2).expect("date");
    let measured = BTreeMap::from([(1, MeasurementOutcome::Fail)]);
    let judged = judged(&items, &answers_rows, &[], today, &measured);
    assert_eq!(
        judged,
        vec![
            (1, 1, vec![LineProblem::MeasurementContradicted]),
            (2, 2, vec![LineProblem::CommentRequired]),
            (3, 3, vec![LineProblem::Unanswered]),
        ]
    );
    assert_eq!(contradicted_ids(&judged), vec![1]);
}

#[test]
fn the_one_act_answer_leaves_alone_what_is_not_a_shown_pass() {
    let pass = MeasurementOutcome::Pass;
    assert_eq!(left_alone(false, Some("d"), "d", pass), None);
    assert_eq!(
        left_alone(true, Some("d"), "d", pass),
        Some(LeftAlone::AlreadyAnswered)
    );
    assert_eq!(
        left_alone(false, Some("x"), "d", pass),
        Some(LeftAlone::MeasurementChanged)
    );
    assert_eq!(
        left_alone(false, None, "d", pass),
        Some(LeftAlone::NotShown)
    );
    assert_eq!(
        left_alone(false, Some("d"), "d", MeasurementOutcome::Fail),
        Some(LeftAlone::NeedsComment)
    );
    assert_eq!(
        left_alone(false, None, "d", MeasurementOutcome::NoData),
        Some(LeftAlone::NoData)
    );
}

#[test]
fn an_opening_follows_the_edition_read() {
    let latest = revision(5, 2, ChecklistStatus::SignedOff, 6);
    assert_eq!(require_openable(None, None, 40, 1, "s"), Ok(()));
    assert_eq!(require_openable(Some(&latest), Some(6), 41, 2, "s"), Ok(()));
    assert_eq!(
        require_openable(None, Some(3), 40, 1, "s").map_err(|c| c.cause),
        Err(Cause::Changed)
    );
    assert_eq!(
        require_openable(Some(&latest), None, 41, 2, "s").map_err(|c| c.cause),
        Err(Cause::Changed)
    );
    assert_eq!(
        require_openable(Some(&latest), Some(5), 41, 2, "s").map_err(|c| c.cause),
        Err(Cause::Changed)
    );
    let same = require_openable(Some(&latest), Some(6), 40, 1, "s").expect_err("same version");
    assert_eq!(same.cause, Cause::SameVersion);
    assert!(
        same.detail
            .ends_with(": reopen it for a new revision on the same version.")
    );
}

#[test]
fn only_the_newest_signed_off_revision_is_reopened() {
    let signed = revision(5, 2, ChecklistStatus::SignedOff, 6);
    assert_eq!(require_reopenable(&signed, Some(&signed), 6), Ok(()));
    let draft = revision(5, 2, ChecklistStatus::Draft, 6);
    assert_eq!(
        require_reopenable(&draft, Some(&draft), 6).map_err(|c| c.cause),
        Err(Cause::NotSignedOff)
    );
    let newer = revision(6, 3, ChecklistStatus::Draft, 1);
    assert_eq!(
        require_reopenable(&signed, Some(&newer), 6).map_err(|c| c.cause),
        Err(Cause::NotLatest)
    );
    assert_eq!(
        require_reopenable(&signed, Some(&signed), 5).map_err(|c| c.cause),
        Err(Cause::Changed)
    );
}

#[test]
fn the_signed_off_row_is_the_one_the_transaction_writes() {
    let submitted = revision(5, 2, ChecklistStatus::Submitted, 6);
    let signed = as_signed_off(&submitted, (3, "carol"), true, at());
    assert_eq!(signed.status.as_str(), "signed_off");
    assert_eq!(signed.edition, 7);
    assert_eq!(signed.signed_off_by.as_deref(), Some("carol"));
    assert_eq!(signed.signed_off_by_id, Some(3));
    assert_eq!(signed.sign_off_four_eyes, Some(true));
    assert_eq!(signed.signed_off_at, Some(at()));
    assert_eq!(signed.submitted_by, submitted.submitted_by);
}

#[test]
fn tallies_and_path_numbers_read_as_before() {
    assert_eq!(tally(&[]), "");
    assert_eq!(
        tally(&[MeasurementOutcome::Pass]),
        "; 1 measured line: 1 pass"
    );
    assert_eq!(
        tally(&[
            MeasurementOutcome::NoData,
            MeasurementOutcome::Pass,
            MeasurementOutcome::Pass
        ]),
        "; 3 measured lines: 2 pass, 1 no data"
    );
    assert_eq!(revision_number("3"), Ok(3));
    assert_eq!(
        revision_number("x").map_err(|e| e.0),
        Err("Invalid revision: \"x\".".to_owned())
    );
    assert_eq!(
        path_id("abc", "line").map_err(|e| e.0),
        Err("Invalid line id: \"abc\".".to_owned())
    );
}
