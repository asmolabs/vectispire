//! SCIM provisioning's string rules against values the JVM computed — `parity/Scim.java`, run on OpenJDK 25
//! (`java vectispire-rust/parity/Scim.java`), its output pasted below. Never derived from the Rust: the username
//! a creation stores, the display name, the column bound in UTF-16 units, a team's name, the role a directory
//! names, the account a filter, a member value or a removal path names are what `ScimProvisioningService` and
//! `ScimUsersController` compute on the same input — `String.trim` against `String.isBlank`,
//! `toLowerCase(Locale.ROOT)`, Java's `\s`, `(?i)` and `.`, `Long.parseLong`, `replaceAll("^\"|\"$", "")`.

#![allow(clippy::expect_used, clippy::too_many_lines)]

use vectispire_domain::account::Username;
use vectispire_domain::role::Role;
use vectispire_domain::scim::{
    GroupName, GroupStep, MemberRef, NewProvisionedAccount, PatchOperation, ScimRefusal,
    UserAttributes, UserDocument, UserFilter, grantable, group_steps, replacement_name, username,
};

#[test]
fn the_username_a_creation_stores_is_the_jvms() {
    let cases: &[(Option<&str>, Result<&str, &str>)] = &[
        (Some("Alice"), Ok("alice")),
        (Some("  BOB  "), Ok("bob")),
        (Some("\u{212a}elvin"), Ok("kelvin")),
        (
            Some("\u{130}stanbul"),
            Err("Invalid username: 2 to 64 characters, letters, digits, \". _ -\"."),
        ),
        (
            Some("a"),
            Err("Invalid username: 2 to 64 characters, letters, digits, \". _ -\"."),
        ),
        (Some(""), Err("A username is required.")),
        (None, Err("A username is required.")),
        (Some(" \u{9}"), Err("A username is required.")),
        (
            Some("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"),
            Ok("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"),
        ),
        (
            Some("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"),
            Err("Invalid username: 2 to 64 characters, letters, digits, \". _ -\"."),
        ),
        (
            Some("ali\u{ad}ce"),
            Err("Invalid username: 2 to 64 characters, letters, digits, \". _ -\"."),
        ),
        (
            Some("\u{a0}alice"),
            Err("Invalid username: 2 to 64 characters, letters, digits, \". _ -\"."),
        ),
        (Some("alice\u{1f}"), Ok("alice")),
        (
            Some("\u{2003}alice"),
            Err("Invalid username: 2 to 64 characters, letters, digits, \". _ -\"."),
        ),
        (
            Some("o'brien"),
            Err("Invalid username: 2 to 64 characters, letters, digits, \". _ -\"."),
        ),
        (Some("jean.dupont_2-x"), Ok("jean.dupont_2-x")),
        (
            Some("\u{c9}LISE"),
            Err("Invalid username: 2 to 64 characters, letters, digits, \". _ -\"."),
        ),
        (
            Some("\u{df}-user"),
            Err("Invalid username: 2 to 64 characters, letters, digits, \". _ -\"."),
        ),
        (
            Some("\u{1c5}ungla"),
            Err("Invalid username: 2 to 64 characters, letters, digits, \". _ -\"."),
        ),
        (
            Some("\u{3a3}\u{3a3}"),
            Err("Invalid username: 2 to 64 characters, letters, digits, \". _ -\"."),
        ),
    ];
    for (typed, expected) in cases {
        let actual = username(*typed);
        assert_eq!(
            actual
                .as_ref()
                .map(Username::as_str)
                .map_err(ToString::to_string),
            expected.map_err(str::to_owned),
            "{typed:?}"
        );
    }
}

#[test]
fn the_display_name_is_the_jvms() {
    let cases: &[(Option<&str>, Option<&str>, Option<&str>)] = &[
        (Some("Ada"), Some("Formatted"), Some("Ada")),
        (Some("  Ada  "), None, Some("Ada")),
        (Some(" "), Some("  Formatted "), Some("Formatted")),
        (Some("\u{2003}"), Some("F"), Some("F")),
        (Some("\u{a0}"), Some("F"), Some("\u{a0}")),
        (None, None, None),
        (Some(""), Some(""), None),
        (Some("\u{1f}x\u{1f}"), None, Some("x")),
        (None, Some("\u{3000}"), None),
    ];
    for (flat, formatted, expected) in cases {
        let attributes = UserAttributes::from(UserDocument {
            display_name: flat.map(str::to_owned),
            formatted_name: formatted.map(str::to_owned),
            ..UserDocument::default()
        });
        assert_eq!(
            attributes.display_name.as_deref(),
            *expected,
            "{flat:?} {formatted:?}"
        );
    }
}

#[test]
fn the_column_bound_counts_utf16_units_as_the_jvm() {
    let values = [
        "d".repeat(255),
        "d".repeat(256),
        format!("{}d", "\u{1f600}".repeat(127)),
        "\u{1f600}".repeat(128),
        "\u{e9}".repeat(255),
        "\u{e9}".repeat(256),
        String::new(),
    ];
    let jvm: &[(usize, bool)] = &[
        // 255 code points, 255 units
        (255, false),
        // 256 code points, 256 units
        (256, true),
        // 128 code points, 255 units
        (255, false),
        // 128 code points, 256 units
        (256, true),
        // 255 code points, 255 units
        (255, false),
        // 256 code points, 256 units
        (256, true),
        // 0 code points, 0 units
        (0, false),
    ];
    let user = Username::try_from("bounded").expect("name");
    for (value, (units, refused)) in values.iter().zip(jvm) {
        assert_eq!(value.encode_utf16().count(), *units);
        let attributes = UserAttributes {
            display_name: Some(value.clone()),
            ..UserAttributes::default()
        };
        let outcome = NewProvisionedAccount::new(user.clone(), &attributes);
        assert_eq!(outcome.is_err(), *refused, "{units} units");
        if *refused {
            assert_eq!(
                outcome.err().map(|e| e.to_string()).as_deref(),
                Some("The SCIM attribute displayName is longer than 255 characters.")
            );
        }
    }
}

#[test]
fn a_team_name_is_the_jvms() {
    let cases: &[(Option<&str>, Result<&str, &str>, bool)] = &[
        (Some("Platform"), Ok("Platform"), false),
        (Some("  Payments  "), Ok("Payments"), false),
        (Some(" "), Err("Group displayName cannot be blank."), true),
        (Some(""), Err("Group displayName cannot be blank."), true),
        (None, Err("Group displayName cannot be blank."), true),
        (Some("\u{2003}"), Ok("\u{2003}"), true),
        (Some("\u{a0}"), Ok("\u{a0}"), false),
        (
            Some(
                "gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg",
            ),
            Ok(
                "gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg",
            ),
            false,
        ),
        (
            Some(
                "ggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg",
            ),
            Err("The SCIM attribute displayName is longer than 100 characters."),
            false,
        ),
        (
            Some(
                "\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}",
            ),
            Ok(
                "\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}",
            ),
            false,
        ),
        (
            Some(
                "\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}g",
            ),
            Err("The SCIM attribute displayName is longer than 100 characters."),
            false,
        ),
        (Some("\u{1f}Team"), Ok("Team"), false),
    ];
    for (typed, expected, blank_for_replace) in cases {
        let actual = GroupName::try_from(*typed);
        assert_eq!(
            actual
                .as_ref()
                .map(GroupName::as_str)
                .map_err(ToString::to_string),
            expected.map_err(str::to_owned),
            "{typed:?}"
        );
        let replacement = replacement_name(*typed);
        assert_eq!(
            matches!(replacement, Ok(None)),
            *blank_for_replace,
            "{typed:?}: a replacement's name"
        );
    }
}

#[test]
fn the_role_a_directory_names_is_read_as_the_jvm() {
    let cases: &[(Option<&str>, Option<&str>)] = &[
        (Some("user"), Some("USER")),
        (Some(" User "), Some("USER")),
        (Some("security_champion"), Some("SECURITY_CHAMPION")),
        (Some("\u{17f}ecurity_champion"), Some("SECURITY_CHAMPION")),
        (Some("admin"), Some("ADMIN")),
        (Some("ciso"), Some("CISO")),
        (Some("auditor"), Some("AUDITOR")),
        (Some("superuser"), Some("SUPERUSER")),
        (Some("SECURITY CHAMPION"), None),
        (Some(""), None),
        (Some("\u{a0}USER"), None),
        (Some("USER\u{1f}"), Some("USER")),
        (Some("user"), Some("USER")),
        (Some("\u{131}ser"), None),
    ];
    for (typed, known) in cases {
        // Asked of an account already holding the role named, so no grant rule interferes: a known role is
        // kept as named, an unknown one leaves the account's.
        let named = known.and_then(Role::from_wire);
        let unchanged = named.unwrap_or(Role::User);
        let read = grantable(*typed, unchanged).map(|role| role == unchanged);
        assert_eq!(read, Ok(true), "{typed:?}");
        if named.is_none() {
            // Unknown: an account holding SECURITY_CHAMPION keeps it.
            assert_eq!(
                grantable(*typed, Role::SecurityChampion),
                Ok(Role::SecurityChampion),
                "{typed:?}"
            );
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Filtered {
    Blank,
    Refused,
    UserName(&'static str),
    ExternalId(&'static str),
}
use Filtered::{Blank, ExternalId, Refused, UserName};

#[test]
fn the_filter_is_matched_as_the_jvms_pattern() {
    let cases: &[(Option<&str>, Filtered)] = &[
        (Some("userName eq \"alice\""), UserName("alice")),
        (Some("USERNAME EQ \"Alice\""), UserName("alice")),
        (
            Some("externalId eq \"subject \\\"quoted\\\"\""),
            ExternalId("subject \"quoted\""),
        ),
        (Some("  userName eq \"bob\"  "), UserName("bob")),
        (Some("userName\u{9}eq\u{9}\"tab\""), UserName("tab")),
        (Some("userName\u{b}eq\u{b}\"vt\""), UserName("vt")),
        (Some("userName\u{a0}eq \"nbsp\""), Refused),
        (Some("userName\u{2003}eq \"em\""), Refused),
        (Some("userName eq \"a\\\\b\""), UserName("a\\b")),
        (Some("userName eq \"a\\nb\""), UserName("anb")),
        (
            Some("userName eq \"line\u{a}break\""),
            UserName("line\u{a}break"),
        ),
        (Some("userName eq \"esc\\\u{a}ape\""), Refused),
        (Some("userName eq \"\""), UserName("")),
        (Some("userName eq scim"), Refused),
        (Some("userName eq \"a\" and active eq true"), Refused),
        (Some("(userName eq \"a\")"), Refused),
        (Some("emails[value eq \"a@example.org\"]"), Refused),
        (Some("displayName eq \"x\""), Refused),
        (Some("userName co \"x\""), Refused),
        (Some("userName eq \"unterminated"), Refused),
        (Some("userName eq \"trailing\\\\\""), UserName("trailing\\")),
        (Some("userName eq \"dangling\\\""), Refused),
        (Some("externalid eq \"lower\""), ExternalId("lower")),
        (Some("userName  eq  \"spaces\""), UserName("spaces")),
        (
            Some("userName eq \"\u{e9}l\u{e8}ve\""),
            UserName("\u{e9}l\u{e8}ve"),
        ),
        (Some("u\u{17f}ername eq \"long s\""), Refused),
        (Some(" "), Blank),
        (Some("\u{2003}"), Blank),
        (Some("\u{1f}userName eq \"x\""), UserName("x")),
    ];
    for (typed, expected) in cases {
        let actual = match UserFilter::parse(*typed) {
            Ok(None) => Blank,
            Err(_) => Refused,
            Ok(Some(UserFilter::UserName(value))) => UserName(Box::leak(value.into_boxed_str())),
            Ok(Some(UserFilter::ExternalId(value))) => {
                ExternalId(Box::leak(value.into_boxed_str()))
            }
        };
        assert_eq!(&actual, expected, "{typed:?}");
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Resolved {
    Nobody,
    Id(i64),
    Name(&'static str),
}
use Resolved::{Id, Name, Nobody};

/// Declared in ARCHITECTURE.md's differences: `Long.parseLong` reads every Unicode decimal digit
/// (`Character.digit`); the value is read here as ASCII digits only, so `٤٢` is looked up as a name, which no
/// account can hold — nobody, where Java names account 42. No directory writes an id in Arabic-Indic digits.
const STRICTER_THAN_THE_JVM: &[&str] = &["\u{664}\u{662}"];

#[test]
fn the_account_a_member_value_names_is_the_jvms() {
    let cases: &[(Option<&str>, Resolved)] = &[
        (Some("42"), Id(42)),
        (Some(" 42 "), Id(42)),
        (Some("+42"), Id(42)),
        (Some("-1"), Id(-1)),
        (Some("0042"), Id(42)),
        (Some("\u{664}\u{662}"), Id(42)),
        (Some("42 "), Id(42)),
        (Some("4_2"), Name("4_2")),
        (Some("0x2a"), Name("0x2a")),
        (Some("99999999999999999999"), Name("99999999999999999999")),
        (Some("Alice"), Name("alice")),
        (Some(" Bob "), Name("bob")),
        (Some(""), Nobody),
        (Some("  "), Nobody),
        (None, Nobody),
        (Some("\u{2003}"), Nobody),
        (Some("true"), Name("true")),
        (Some("1.5"), Name("1.5")),
    ];
    for (typed, expected) in cases {
        let actual = MemberRef::parse(*typed);
        if typed.is_some_and(|t| STRICTER_THAN_THE_JVM.contains(&t)) {
            assert_eq!(actual, None, "{typed:?}");
            continue;
        }
        let expected = match expected {
            Nobody => None,
            Id(id) => Some(MemberRef::Id(*id)),
            Name(name) => Some(MemberRef::Name(Username::try_from(*name).expect("a name"))),
        };
        assert_eq!(actual, expected, "{typed:?}");
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Removal {
    One(&'static str),
    Every,
    Nothing,
}
use Removal::{Every, Nothing, One};

#[test]
fn a_removal_path_names_what_the_jvm_names() {
    let cases: &[(Option<&str>, Removal)] = &[
        (Some("members[value eq \"5\"]"), One("5")),
        (Some("members[value eq 5]"), One("5")),
        (Some("members[value eq \"alice\"]"), One("alice")),
        (Some("members[value eq \"5\"]\u{a}"), One("5\u{a}")),
        (Some("members[value eq \"5\"\u{a}]"), One("5\u{a}")),
        (Some("members[value eq \"\"5\"\"]"), One("\"5\"")),
        (Some("members[value eq \"a]b\"]"), One("ab")),
        (Some("members[value eq members[value eq \"7\"]]"), One("7")),
        (Some("Members[value eq \"5\"]"), Nothing),
        (Some("members"), Every),
        (Some("MEMBERS"), Every),
        (Some(" members"), Nothing),
        (Some("members[value eq \"5\"] "), One("5\" ")),
        (Some("displayName"), Nothing),
        (Some(""), Nothing),
        (None, Nothing),
        (
            Some("members[value eq \"5\"]\u{d}\u{a}"),
            One("5\u{d}\u{a}"),
        ),
        (Some("members[value eq \" 5 \"]"), One(" 5 ")),
    ];
    for (typed, expected) in cases {
        let steps = group_steps(&[PatchOperation {
            op: Some("remove".to_owned()),
            path: typed.map(str::to_owned),
            value: None,
        }]);
        let expected: Vec<Result<GroupStep, ScimRefusal>> = match expected {
            // The value Java resolves, resolved by the same reading: the account it names, or no step.
            One(value) => MemberRef::parse(Some(value))
                .map(|member| Ok(GroupStep::RemoveMember(member)))
                .into_iter()
                .collect(),
            Every => vec![Ok(GroupStep::RemoveEvery)],
            Nothing => vec![],
        };
        assert_eq!(steps, expected, "{typed:?}");
    }
}

/// The bearer ceiling's audit sentence names its window as `Duration.toString()` writes it.
#[test]
fn the_ceilings_window_is_written_as_the_jvm_writes_a_duration() {
    let cases: &[(i64, &str)] = &[
        (300000, "PT5M"),
        (60000, "PT1M"),
        (3600000, "PT1H"),
        (5400000, "PT1H30M"),
        (30000, "PT30S"),
        (90000, "PT1M30S"),
        (500, "PT0.5S"),
        (1500, "PT1.5S"),
        (172800000, "PT48H"),
        (86400001, "PT24H0.001S"),
        (1, "PT0.001S"),
    ];
    for (millis, jvm) in cases {
        assert_eq!(
            vectispire_domain::bearer_ceiling::java_duration(
                vectispire_kernel::instant::Duration::milliseconds(*millis)
            ),
            *jvm
        );
    }
}
