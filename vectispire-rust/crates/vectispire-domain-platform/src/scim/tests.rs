#![allow(clippy::expect_used, clippy::too_many_lines, clippy::type_complexity)]

use super::document::{GroupDocument, PatchDocument, PatchOperation, Unreadable, UserDocument};
use super::groups::{GroupName, GroupStep, MemberRef, group_steps, unquoted};
use super::provisioning::{
    NewProvisionedAccount, ProvisionedAccount, Refused, ReplacementOutcome, UserAttributes,
    grantable, patch, replace,
};
use super::wire::{Error, Group, ListResponse, User};
use super::{Page, Protected, ScimRefusal};
use crate::account::Username;
use crate::role::Role;
use serde_json::{Value, json};
use vectispire_kernel::instant::Instant;

fn user(body: &str) -> Result<UserDocument, Unreadable> {
    UserDocument::read(body.as_bytes())
}

/// What `attributesOf` read, as the measurement printed it.
fn read(body: &str) -> Option<(Option<String>, Option<bool>, Option<String>, Option<String>)> {
    user(body)
        .ok()
        .map(|d| (d.user_name, d.active, d.first_email, d.first_role))
}

fn s(text: &str) -> Option<String> {
    Some(text.to_owned())
}

/// Measured on Jackson 3.1.5 with Spring Boot 4.1's mapper settings (`FAIL_ON_UNKNOWN_PROPERTIES` and
/// `DEFAULT_VIEW_INCLUSION` off), reading `ScimUserDto` and the controller's `attributesOf` on each body.
#[test]
fn a_user_document_is_read_as_jackson_3_reads_it() {
    // Scalars into a text.
    assert_eq!(
        read(r#"{"userName":42}"#),
        Some((s("42"), None, None, None))
    );
    assert_eq!(
        read(r#"{"userName":true}"#),
        Some((s("true"), None, None, None))
    );
    assert_eq!(read(r#"{"userName":null}"#), Some((None, None, None, None)));
    assert_eq!(read(r#"{"userName":{}}"#), None);
    assert_eq!(read(r#"{"userName":["a"]}"#), None);
    // The last of a duplicated member; nothing after the document; names exact.
    assert_eq!(
        read(r#"{"userName":"a","userName":"b"}"#),
        Some((s("b"), None, None, None))
    );
    assert_eq!(read(r#"{"userName":"a"} trailing"#), None);
    assert_eq!(read(r#"{"userName":"a"} {}"#), None);
    assert_eq!(
        read("{\"userName\":\"a\"}   \n"),
        Some((s("a"), None, None, None))
    );
    assert_eq!(read(r#"{"UserName":"a"}"#), Some((None, None, None, None)));
    assert_eq!(read(r#"{"userName":"a", }"#), None);
    assert_eq!(read(r#"{'userName':'a'}"#), None);
    for body in ["", "null", "[]", "\"x\""] {
        assert_eq!(read(body), None, "{body:?}");
    }
    // `active`, a `Boolean`.
    for (value, expected) in [
        ("\"true\"", Some(Some(true))),
        ("\"false\"", Some(Some(false))),
        ("\"TRUE\"", Some(Some(true))),
        ("\"True\"", Some(Some(true))),
        ("\" true \"", Some(Some(true))),
        ("\"yes\"", None),
        ("\"1\"", None),
        ("\"0\"", None),
        ("1", Some(Some(true))),
        ("0", Some(Some(false))),
        ("2", Some(Some(true))),
        ("-1", Some(Some(true))),
        ("null", Some(None)),
        ("\"\"", Some(None)),
        ("\" \"", Some(None)),
        ("\"null\"", Some(None)),
        ("1.0", None),
    ] {
        let body = format!(r#"{{"userName":"a","active":{value}}}"#);
        assert_eq!(read(&body).map(|r| r.1), expected, "active: {value}");
    }
    // The lists: an array of records; a null first element is Java's NullPointerException.
    assert_eq!(
        read(r#"{"userName":"a","emails":[]}"#).map(|r| r.2),
        Some(None)
    );
    assert_eq!(read(r#"{"userName":"a","emails":[null]}"#), None);
    assert_eq!(read(r#"{"userName":"a","emails":{"value":"x@y"}}"#), None);
    assert_eq!(read(r#"{"userName":"a","emails":"x@y"}"#), None);
    assert_eq!(read(r#"{"userName":"a","emails":["x@y"]}"#), None);
    assert_eq!(
        read(r#"{"userName":"a","emails":[{"value":7}]}"#).map(|r| r.2),
        Some(s("7"))
    );
    assert_eq!(
        read(r#"{"userName":"a","emails":null}"#).map(|r| r.2),
        Some(None)
    );
    assert_eq!(
        read(r#"{"userName":"a","emails":[{"value":"x@y","primary":"yes"}]}"#),
        None
    );
    assert_eq!(
        read(r#"{"userName":"a","emails":[{"value":"x@y","type":5}]}"#).map(|r| r.2),
        Some(s("x@y"))
    );
    assert_eq!(
        read(r#"{"userName":"a","roles":[{"value":"user"}]}"#).map(|r| r.3),
        Some(s("user"))
    );
    assert_eq!(read(r#"{"userName":"a","roles":["USER"]}"#), None);
    assert_eq!(
        read(r#"{"userName":"a","roles":[{}]}"#).map(|r| r.3),
        Some(None)
    );
    assert_eq!(read(r#"{"userName":"a","roles":[null]}"#), None);
    // The declared records, even unread.
    assert_eq!(
        user(r#"{"userName":"a","name":{"formatted":"F"}}"#).map(|d| d.formatted_name),
        Ok(s("F"))
    );
    assert_eq!(read(r#"{"userName":"a","name":"F"}"#), None);
    assert_eq!(read(r#"{"userName":"a","name":[]}"#), None);
    assert_eq!(
        read(r#"{"userName":"a","name":null}"#),
        Some((s("a"), None, None, None))
    );
    assert_eq!(read(r#"{"userName":"a","schemas":"x"}"#), None);
    assert_eq!(
        user(r#"{"userName":"a","externalId":123}"#).map(|d| d.external_id),
        Ok(s("123"))
    );
    assert_eq!(
        read(r#"{"userName":"a","active":true,"meta":{"x":1}}"#).map(|r| r.1),
        Some(Some(true))
    );
    // Entra ID's enterprise extension, and anything else unknown: ignored.
    assert!(user(r#"{"userName":"a","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"department":"x"}}"#).is_ok());
}

#[test]
fn a_group_and_a_patch_document_are_read_as_jackson_3_reads_them() {
    let members = |body: &str| GroupDocument::read(body.as_bytes()).map(|d| d.member_values);
    assert_eq!(
        members(r#"{"displayName":"G","members":[{"value":5}]}"#),
        Ok(Some(vec![s("5")]))
    );
    assert_eq!(
        members(r#"{"displayName":"G","members":[{"value":"5","$ref":"x"}]}"#),
        Ok(Some(vec![s("5")]))
    );
    assert_eq!(
        members(r#"{"displayName":"G","members":[null]}"#),
        Err(Unreadable)
    );
    assert_eq!(
        members(r#"{"displayName":"G","members":[{}]}"#),
        Ok(Some(vec![None]))
    );
    assert_eq!(
        members(r#"{"displayName":"G","members":["5"]}"#),
        Err(Unreadable)
    );
    assert_eq!(
        members(r#"{"displayName":"G","members":{"value":"5"}}"#),
        Err(Unreadable)
    );
    assert_eq!(
        members(r#"{"displayName":"G","members":[{"value":{"a":1}}]}"#),
        Err(Unreadable)
    );
    assert_eq!(
        members(r#"{"displayName":"G","members":[{"value":true}]}"#),
        Ok(Some(vec![s("true")]))
    );
    assert_eq!(members(r#"{"displayName":"G","members":null}"#), Ok(None));
    assert_eq!(
        GroupDocument::read(br#"{"displayName":7}"#).map(|d| d.display_name),
        Ok(s("7"))
    );

    let operations = |body: &str| PatchDocument::read(body.as_bytes()).map(|d| d.operations);
    assert_eq!(
        operations(r#"{"Operations":[{"op":"replace","path":"active","value":false}]}"#),
        Ok(vec![PatchOperation {
            op: s("replace"),
            path: s("active"),
            value: Some(json!(false))
        }])
    );
    // `operations` is an unknown member: nothing to do.
    assert_eq!(
        operations(r#"{"operations":[{"op":"replace","path":"active","value":false}]}"#),
        Ok(vec![])
    );
    assert_eq!(
        operations(r#"{"Operations":[{"op":1,"path":2,"value":null}]}"#),
        Ok(vec![PatchOperation {
            op: s("1"),
            path: s("2"),
            value: None
        }])
    );
    assert_eq!(operations(r#"{"Operations":[null]}"#), Err(Unreadable));
    assert_eq!(operations(r#"{"Operations":{}}"#), Err(Unreadable));
    assert_eq!(operations(r#"{"Operations":null}"#), Ok(vec![]));
    assert_eq!(operations("{}"), Ok(vec![]));
    assert_eq!(
        operations(r#"{"Operations":[{"op":{},"path":"x"}]}"#),
        Err(Unreadable)
    );
    assert_eq!(
        operations(r#"{"Operations":[{"op":"x","value":[1,{"a":null}]}]}"#)
            .map(|o| o[0].value.clone()),
        Ok(Some(json!([1, {"a": null}])))
    );
}

fn account(role: Role) -> ProvisionedAccount {
    let at = Instant::utc(2026, 1, 2, 3, 4, 5).expect("instant");
    ProvisionedAccount {
        id: 7,
        username: "scim-person".to_owned(),
        email: None,
        display_name: Some("Before".to_owned()),
        role,
        active: true,
        external_id: None,
        mfa_enabled: false,
        lowered_from: None,
        created_at: at,
        updated_at: at,
    }
}

fn attributes(json: Value) -> UserAttributes {
    UserAttributes::from(UserDocument::read(json.to_string().as_bytes()).expect("readable"))
}

#[test]
fn the_directory_grants_no_privileged_role() {
    for role in Role::ALL {
        let granted = grantable(Some(role.wire_name()), Role::User);
        // Written out, not `!role.is_privileged()`: the rule is that the directory makes plain accounts
        // only, and a role added later must be put on one side here by hand.
        // The developer is put with the plain account: it raises requests and approves none, so two
        // accounts the directory controls still cannot request and approve an exception between them.
        assert_eq!(
            granted.is_ok(),
            matches!(role, Role::User | Role::Developer),
            "{role}"
        );
    }
    // An approver is not the directory's to make: four-eyes holds that grant for a second administrator.
    assert_eq!(
        grantable(Some("SECURITY_CHAMPION"), Role::User),
        Err(ScimRefusal::Ungrantable(Role::SecurityChampion))
    );
    // Lowering one is.
    assert_eq!(
        grantable(Some("USER"), Role::SecurityChampion),
        Ok(Role::User)
    );
    assert_eq!(
        grantable(Some("ciso"), Role::User).map_err(|e| e.to_string()),
        Err("SCIM cannot grant the CISO role: roles that administer, approve or see the whole estate are granted in Vectispire.".to_owned())
    );
    // The role an account holds is no grant; an unknown or absent one keeps what it has.
    assert_eq!(grantable(Some("AUDITOR"), Role::Auditor), Ok(Role::Auditor));
    assert_eq!(grantable(Some("ROOT"), Role::Ciso), Ok(Role::Ciso));
    assert_eq!(grantable(None, Role::Ciso), Ok(Role::Ciso));
}

#[test]
fn a_creation_is_held_to_its_columns_in_javas_order() {
    let name = Username::try_from("someone").expect("name");
    let created =
        NewProvisionedAccount::new(name.clone(), &attributes(json!({"userName": "someone"})))
            .expect("accepted");
    assert_eq!((created.active, created.role), (true, Role::User));
    let refused = |json: Value| NewProvisionedAccount::new(name.clone(), &attributes(json)).err();
    // The display name is checked before the address, which is before the subject, which is before the role.
    assert_eq!(
        refused(
            json!({"displayName": "d".repeat(256), "emails": [{"value": "e".repeat(256)}], "roles": [{"value": "ADMIN"}]})
        ),
        Some(ScimRefusal::TooLong {
            attribute: "displayName",
            max: 255
        })
    );
    assert_eq!(
        refused(json!({"emails": [{"value": "e".repeat(256)}], "externalId": "x".repeat(256)})),
        Some(ScimRefusal::TooLong {
            attribute: "emails",
            max: 255
        })
    );
    assert_eq!(
        refused(json!({"externalId": "x".repeat(256), "roles": [{"value": "ADMIN"}]})),
        Some(ScimRefusal::TooLong {
            attribute: "externalId",
            max: 255
        })
    );
    assert_eq!(
        refused(json!({"roles": [{"value": "admin"}]})),
        Some(ScimRefusal::Ungrantable(Role::Admin))
    );
}

#[test]
fn a_replacement_follows_scim_provisioning_service() {
    // An administrative account is not the directory's.
    for role in [Role::Admin, Role::Superuser] {
        assert_eq!(
            replace(&account(role), &attributes(json!({})), None, false),
            Err(Refused::Protected(Protected("scim-person".to_owned())))
        );
    }
    assert_eq!(
        Protected("scim-admin".to_owned()).to_string(),
        "The account \"scim-admin\" holds an administrative role and is administered in Vectispire, not through SCIM."
    );
    // No role sent: kept; no display name sent: cleared; absent `active`: active.
    let plain = replace(
        &account(Role::Ciso),
        &attributes(json!({"userName": "x"})),
        None,
        false,
    )
    .expect("written");
    assert_eq!(
        (plain.role, plain.display_name.as_deref(), plain.active),
        (Role::Ciso, None, true)
    );
    assert_eq!(plain.outcome, ReplacementOutcome::Updated);
    assert!(!plain.outcome.closes_sessions());

    // A role change on an active account closes its sessions, and says so.
    // The directory's one role change is a lowering: it makes no approver (`grantable`).
    let lowered = replace(
        &account(Role::SecurityChampion),
        &attributes(json!({"roles": [{"value": "USER"}]})),
        None,
        false,
    )
    .expect("written");
    assert_eq!(
        lowered.outcome,
        ReplacementOutcome::RoleChanged {
            from: Role::SecurityChampion,
            to: Role::User
        }
    );
    assert_eq!(
        lowered.outcome.described("bob"),
        "SCIM changed the role of bob from SECURITY_CHAMPION to USER and revoked its sessions"
    );
    // A deactivation too; a role change that also deactivates is told as a deactivation.
    let left = replace(
        &account(Role::SecurityChampion),
        &attributes(json!({"active": false, "roles": [{"value": "USER"}]})),
        None,
        false,
    )
    .expect("written");
    assert_eq!(left.outcome, ReplacementOutcome::Deactivated);
    assert_eq!(
        left.outcome.described("bob"),
        "SCIM deactivated account and revoked all active sessions for bob"
    );
    // An inactive account changed again: no sessions to close.
    let mut inactive = account(Role::SecurityChampion);
    inactive.active = false;
    let still = replace(
        &inactive,
        &attributes(json!({"active": false, "roles": [{"value": "USER"}]})),
        None,
        false,
    )
    .expect("written");
    assert_eq!(still.outcome, ReplacementOutcome::Updated);
}

#[test]
fn the_subject_is_bound_once_and_never_to_an_account_that_holds_something() {
    let bind = |current: &ProvisionedAccount, holder: Option<i64>, link: bool| {
        replace(
            current,
            &attributes(json!({"externalId": "subject-1"})),
            holder,
            link,
        )
    };
    // A first binding of a plain account.
    assert_eq!(
        bind(&account(Role::User), None, false).map(|r| r.external_id),
        Ok(s("subject-1"))
    );
    // Another account holds it: uniqueness — unless this one already has it.
    assert_eq!(
        bind(&account(Role::User), Some(8), false),
        Err(Refused::ExternalIdTaken)
    );
    assert_eq!(
        bind(&account(Role::User), Some(7), false).map(|r| r.external_id),
        Ok(s("subject-1"))
    );
    let mut bound = account(Role::User);
    bound.external_id = s("subject-1");
    assert!(
        bind(&bound, Some(7), false).is_ok(),
        "the same subject again"
    );
    bound.external_id = s("subject-0");
    assert_eq!(
        bind(&bound, None, false),
        Err(Refused::Input(ScimRefusal::AlreadyBound))
    );
    // Already bound to another subject: the holder check does not apply, the immutability does.
    assert_eq!(
        bind(&bound, Some(8), false),
        Err(Refused::Input(ScimRefusal::AlreadyBound))
    );
    // A second factor, never; a privileged role, unless the operator allows it.
    let mut second_factor = account(Role::User);
    second_factor.mfa_enabled = true;
    assert_eq!(
        bind(&second_factor, None, true),
        Err(Refused::Input(ScimRefusal::SecondFactor))
    );
    for role in [Role::Ciso, Role::Auditor, Role::SecurityChampion] {
        assert_eq!(
            bind(&account(role), None, false),
            Err(Refused::Input(ScimRefusal::Privileged)),
            "{role}"
        );
        assert!(
            bind(&account(role), None, true).is_ok(),
            "{role}, linking allowed"
        );
    }
    assert!(
        ScimRefusal::Privileged
            .to_string()
            .contains("Provision a new account")
    );
    assert!(
        ScimRefusal::Privileged
            .to_string()
            .contains("link-privileged-accounts")
    );
    assert!(
        ScimRefusal::SecondFactor
            .to_string()
            .contains("turns the second factor off")
    );
    // Lowered, then bound by the next request: refused, and the lowering remembered once.
    let lowered = replace(
        &account(Role::Ciso),
        &attributes(json!({"roles": [{"value": "USER"}]})),
        None,
        false,
    )
    .expect("lowering is the directory's");
    assert_eq!(
        (lowered.role, lowered.lowered_from.as_deref()),
        (Role::User, Some("CISO"))
    );
    let mut after = account(Role::User);
    after.lowered_from = s("CISO");
    assert_eq!(
        bind(&after, None, false),
        Err(Refused::Input(ScimRefusal::Lowered("CISO".to_owned())))
    );
    assert!(bind(&after, None, true).is_ok());
    // Lowered and bound in one request: bound, nothing remembered.
    let both = replace(
        &account(Role::Ciso),
        &attributes(json!({"roles": [{"value": "USER"}], "externalId": "s"})),
        None,
        true,
    )
    .expect("allowed");
    assert_eq!(both.lowered_from, None);
}

#[test]
fn a_patch_reads_active_and_the_display_name_whatever_its_op() {
    let ops = |json: Value| {
        PatchDocument::read(json.to_string().as_bytes())
            .expect("readable")
            .operations
    };
    let patched = patch(
        &account(Role::User),
        &ops(json!({"Operations": [{"op": "remove", "path": "ACTIVE", "value": false}]})),
    )
    .expect("written");
    assert!(patched.deactivated && !patched.active);
    assert_eq!(
        patched.described("bob"),
        "SCIM deactivated account and revoked active sessions for bob"
    );
    let renamed = patch(&account(Role::User), &ops(json!({"Operations": [{"op": "replace", "value": {"displayName": "After", "active": true}}]}))).expect("written");
    assert_eq!(
        (renamed.display_name.as_deref(), renamed.deactivated),
        (Some("After"), false)
    );
    // Not a boolean, not a text: ignored.
    let ignored = patch(&account(Role::User), &ops(json!({"Operations": [{"path": "active", "value": "false"}, {"value": {"displayName": 42}}]}))).expect("written");
    assert_eq!(
        (ignored.active, ignored.display_name.as_deref()),
        (true, Some("Before"))
    );
    assert_eq!(
        patch(
            &account(Role::User),
            &ops(
                json!({"Operations": [{"op": "replace", "value": {"displayName": "d".repeat(256)}}]})
            )
        ),
        Err(Refused::Input(ScimRefusal::TooLong {
            attribute: "displayName",
            max: 255
        }))
    );
    assert!(matches!(
        patch(&account(Role::Admin), &[]),
        Err(Refused::Protected(_))
    ));
}

#[test]
fn a_page_is_cut_as_rfc_7644_says_never_refused() {
    let rows: Vec<i32> = (0..700).collect();
    let page = Page::of(rows.len(), Some(101), Some(1000));
    assert_eq!((page.cut(&rows).len(), page.cut(&rows)[0]), (500, 100));
    assert_eq!(Page::of(700, None, None).cut(&rows).len(), 700);
    assert!(
        Page::of(700, Some(i32::MAX), Some(i32::MAX))
            .cut(&rows)
            .is_empty()
    );
    let five: Vec<i32> = (1..=5).collect();
    assert_eq!(Page::of(5, Some(2), Some(2)).cut(&five), &[2, 3]);
    assert_eq!(Page::of(5, Some(4), None).cut(&five), &[4, 5]);
    let past = Page::of(5, Some(9), Some(2));
    assert_eq!((past.start_index, past.cut(&five).len()), (9, 0));
    for (start, count, interpreted, size) in [
        (Some(0), Some(1), 1, 1),
        (Some(-5), Some(1), 1, 1),
        (None, Some(0), 1, 0),
        (None, Some(-1), 1, 0),
    ] {
        let page = Page::of(3, start, count);
        assert_eq!(
            (page.start_index, page.cut(&five[..3]).len()),
            (interpreted, size),
            "{start:?} {count:?}"
        );
    }
}

fn steps(json: Value) -> Vec<Result<GroupStep, ScimRefusal>> {
    group_steps(
        &PatchDocument::read(json.to_string().as_bytes())
            .expect("readable")
            .operations,
    )
}

fn named(name: &str) -> GroupName {
    GroupName::try_from(Some(name)).expect("a name")
}

fn id(id: i64) -> MemberRef {
    MemberRef::Id(id)
}

#[test]
fn a_group_patch_is_read_into_its_steps_in_order() {
    // A rename in either form a directory sends.
    assert_eq!(
        steps(json!({"Operations": [{"op": "replace", "path": "displayName", "value": "P"}]})),
        vec![Ok(GroupStep::Rename(named("P")))]
    );
    assert_eq!(
        steps(json!({"Operations": [{"op": "Replace", "value": {"displayName": "P"}}]})),
        vec![Ok(GroupStep::Rename(named("P")))]
    );
    // An add renames too, and adds what its value lists, whatever its path.
    assert_eq!(
        steps(
            json!({"Operations": [{"op": "add", "path": "members", "value": [{"value": "5"}, {"value": {"id": "1"}}, {"value": ["1"]}, "6", null, {"value": null}]}]})
        ),
        vec![Ok(GroupStep::AddMembers(vec![id(5)]))]
    );
    // A replace of the members replaces them; not a list is refused, and stops the patch there.
    assert_eq!(
        steps(json!({"Operations": [{"op": "replace", "path": "members", "value": []}]})),
        vec![Ok(GroupStep::ReplaceMembers(vec![]))]
    );
    assert_eq!(
        steps(json!({"Operations": [{"op": "replace", "value": {"members": [{"value": "7"}]}}]})),
        vec![Ok(GroupStep::ReplaceMembers(vec![id(7)]))]
    );
    assert_eq!(
        steps(
            json!({"Operations": [{"op": "replace", "path": "members", "value": "nobody"}, {"op": "remove", "path": "members"}]})
        ),
        vec![Err(ScimRefusal::MembersNotList)]
    );
    assert_eq!(
        steps(
            json!({"Operations": [{"op": "replace", "value": {"displayName": "Free", "members": null}}]})
        ),
        vec![
            Ok(GroupStep::Rename(named("Free"))),
            Err(ScimRefusal::MembersNotList)
        ]
    );
    assert_eq!(
        steps(json!({"Operations": [{"op": "replace", "path": "displayName", "value": 42}]})),
        vec![Err(ScimRefusal::GroupNameNotText)]
    );
    assert_eq!(
        steps(json!({"Operations": [{"op": "add", "value": {"displayName": null}}]})),
        vec![Err(ScimRefusal::GroupNameNotText)]
    );
    assert_eq!(
        steps(
            json!({"Operations": [{"op": "replace", "path": "displayName", "value": "g".repeat(101)}]})
        ),
        vec![Err(ScimRefusal::TooLong {
            attribute: "displayName",
            max: 100
        })]
    );
    // An add of a value's members that are not a list adds nobody, without a refusal.
    assert_eq!(
        steps(json!({"Operations": [{"op": "add", "value": {"members": "x"}}]})),
        vec![]
    );
    // A removal of one, of every one; any other op does nothing.
    assert_eq!(
        steps(
            json!({"Operations": [{"op": "remove", "path": "members[value eq \"5\"]"}, {"op": "REMOVE", "path": "Members"}, {"op": "move", "path": "members"}]})
        ),
        vec![
            Ok(GroupStep::RemoveMember(id(5))),
            Ok(GroupStep::RemoveEvery)
        ]
    );
}

/// `replaceAll("^\"|\"$", "")` on what remains of a removal path, as the JVM rewrote it (`parity/Scim.java`'s
/// removal section, before the value is resolved).
#[test]
fn a_removal_value_is_unquoted_as_the_jvm_unquotes_it() {
    for (rest, jvm) in [
        ("\"5\"", "5"),
        ("5", "5"),
        ("\"5\"\n", "5\n"),
        ("\"5\"\r\n", "5\r\n"),
        ("\"5\"\n", "5\n"),
        ("\"\"5\"\"", "\"5\""),
        ("\"5\" ", "5\" "),
        ("\" 5 \"", " 5 "),
        ("\"", ""),
    ] {
        assert_eq!(unquoted(rest), jvm, "{rest:?}");
    }
}

#[test]
fn the_answers_are_the_records_as_jackson_writes_them() {
    let mut ada = account(Role::User);
    ada.email = s("ada@example.org");
    ada.external_id = s("subject");
    ada.created_at = Instant::parse("2026-01-01T00:00:00.123400Z").expect("instant");
    assert_eq!(
        serde_json::to_string(&User::from(&ada)).expect("json"),
        concat!(
            r#"{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"id":"7","externalId":"subject","userName":"scim-person","#,
            r#""name":{"formatted":"Before"},"displayName":"Before","emails":[{"value":"ada@example.org","type":"work","primary":true}],"#,
            r#""roles":[{"value":"USER","primary":true}],"active":true,"meta":{"resourceType":"User","created":"2026-01-01T00:00:00.123400Z","#,
            r#""lastModified":"2026-01-02T03:04:05Z","location":"/scim/v2/Users/7"}}"#
        )
    );
    // No display name: `name` is `{}`, `displayName` left out; a blank address: no `emails` entry.
    let mut bare = account(Role::User);
    bare.display_name = None;
    bare.email = s("  ");
    let json = serde_json::to_value(User::from(&bare)).expect("json");
    assert_eq!(
        (
            json["name"].clone(),
            json.get("displayName"),
            json["emails"].clone()
        ),
        (json!({}), None, json!([]))
    );
    assert_eq!(json.get("externalId"), None);

    let group = super::ProvisionedGroup {
        id: 3,
        name: "Platform".to_owned(),
        created_at: Instant::parse("2026-01-01T00:00:00Z").expect("instant"),
        members: vec![
            super::GroupMember {
                user_id: 9,
                username: s("ada"),
            },
            super::GroupMember {
                user_id: 10,
                username: None,
            },
        ],
    };
    assert_eq!(
        serde_json::to_string(&Group::from(&group)).expect("json"),
        concat!(
            r#"{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"id":"3","displayName":"Platform","#,
            r#""members":[{"value":"9","display":"ada","ref":"/scim/v2/Users/9"},{"value":"10","display":"10","ref":"/scim/v2/Users/10"}],"#,
            r#""meta":{"resourceType":"Group","created":"2026-01-01T00:00:00Z","location":"/scim/v2/Groups/3"}}"#
        )
    );
    assert_eq!(
        serde_json::to_string(&ListResponse::<User>::page(vec![], 5, 9)).expect("json"),
        r#"{"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"totalResults":5,"startIndex":9,"itemsPerPage":0,"Resources":[]}"#
    );
    assert_eq!(
        serde_json::to_string(&Error::of(404, None, "User 9 not found.")).expect("json"),
        r#"{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":"404","detail":"User 9 not found."}"#
    );
    assert_eq!(
        serde_json::to_value(Error::of(409, Some(super::wire::UNIQUENESS), "x")).expect("json")["scimType"],
        "uniqueness"
    );
}

#[test]
fn an_unsupported_filter_is_named_clipped_to_200_units() {
    let long = format!("{} co \"x\"", "a".repeat(199) + "\u{1f600}");
    let refused = super::UserFilter::parse(Some(&long))
        .err()
        .map(|e| e.to_string());
    assert_eq!(
        refused,
        Some(format!(
            "Unsupported filter \"{}\": only userName eq \"…\" and externalId eq \"…\" are evaluated.",
            "a".repeat(199)
        ))
    );
}

#[test]
fn a_page_s_bounds_are_its_first_and_last_resources() {
    let rows: Vec<usize> = (1..=10).collect();
    // The last resource alone, then just past it.
    assert_eq!(Page::of(10, Some(10), Some(5)).cut(&rows), &[10]);
    assert!(Page::of(10, Some(11), Some(5)).cut(&rows).is_empty());
    // A count reaching the end exactly, and one past it.
    assert_eq!(Page::of(10, Some(6), Some(5)).cut(&rows), &[6, 7, 8, 9, 10]);
    assert_eq!(Page::of(10, Some(6), Some(6)).cut(&rows).len(), 5);
    // Nothing to page.
    let none: [usize; 0] = [];
    let empty = Page::of(0, Some(1), Some(10));
    assert_eq!((empty.start_index, empty.cut(&none).len()), (1, 0));
    // The extremes of an `i32` are read, never refused nor overflowed.
    let lowest = Page::of(10, Some(i32::MIN), Some(i32::MIN));
    assert_eq!((lowest.start_index, lowest.cut(&rows).len()), (1, 0));
}

#[test]
fn a_count_is_held_to_the_ceiling_every_list_pages_by() {
    let max = usize::try_from(super::MAX_COUNT).expect("a count");
    let rows: Vec<usize> = (0..max + 5).collect();
    let at = i32::try_from(super::MAX_COUNT).expect("a count");
    assert_eq!(
        Page::of(rows.len(), None, Some(at - 1)).cut(&rows).len(),
        max - 1
    );
    assert_eq!(Page::of(rows.len(), None, Some(at)).cut(&rows).len(), max);
    assert_eq!(
        Page::of(rows.len(), None, Some(at + 1)).cut(&rows).len(),
        max
    );
    // Asked no count, every resource: the ceiling is a count's, not the list's.
    assert_eq!(Page::of(rows.len(), None, None).cut(&rows).len(), max + 5);
}

#[test]
fn the_directory_changes_no_administrative_account() {
    for role in [
        Role::Ciso,
        Role::SecurityChampion,
        Role::Auditor,
        Role::User,
        Role::AuditReader,
    ] {
        assert_eq!(
            super::require_provisionable("someone", role),
            Ok(()),
            "{role:?}"
        );
    }
    for role in [Role::Admin, Role::Superuser] {
        assert_eq!(
            super::require_provisionable("root", role).map_err(|e| e.to_string()),
            Err("The account \"root\" holds an administrative role and is administered in Vectispire, not through SCIM.".to_owned()),
            "{role:?}"
        );
    }
}

#[test]
fn the_refusals_are_the_sentences_a_directory_logs() {
    assert_eq!(
        ScimRefusal::TooLong {
            attribute: "emails",
            max: 255
        }
        .to_string(),
        "The SCIM attribute emails is longer than 255 characters."
    );
    assert_eq!(
        ScimRefusal::Ungrantable(Role::Admin).to_string(),
        format!(
            "SCIM cannot grant the {} role: roles that administer, approve or see the whole estate are granted in Vectispire.",
            Role::Admin
        )
    );
    assert_eq!(
        ScimRefusal::Lowered("CISO".to_owned()).to_string(),
        "This account held the CISO role until the directory lowered it, so the directory does not bind it to an identity-provider subject until an administrator sets its role in Vectispire."
    );
    assert_eq!(
        ScimRefusal::GroupNameBlank.to_string(),
        "Group displayName cannot be blank."
    );
}
