//! Single sign-on's string rules against the values the JVM computed — `parity/Oidc.java`, run with
//! `java vectispire-rust/parity/Oidc.java` (JDK 25). Every expected value below is the JVM's output, pasted:
//! `ExternalIdentityService.nameToMatch` and its lookup's name check, `FederatedSecondFactorPolicy`, `ReturnPath`
//! with `SignOnReturn.loginRedirect`, and what Spring Security sends the provider (the nonce's hash, the
//! `client_secret_basic` header — checked in `vectispire-crypto` and the server, from the same output).

#![allow(clippy::expect_used, clippy::type_complexity)]

use vectispire_domain::oidc::{Claimed, LinkClaim, SecondFactorPolicy};
use vectispire_domain::return_path::ReturnPath;

/// (preferred_username, email, email_verified, the name looked up or `!refusal`)
const NAMES: &[(Option<&str>, Option<&str>, bool, Option<&str>)] = &[
    (Some("Alice"), None, false, Some("alice")),
    (Some("  BOB  "), None, false, Some("bob")),
    (
        Some("\u{a0}carl\u{a0}"),
        None,
        false,
        Some("\u{a0}carl\u{a0}"),
    ),
    (Some("\u{1f}dave\u{1f}"), None, false, Some("dave")),
    (Some("\u{130}stanbul"), None, false, Some("i\u{307}stanbul")),
    (
        Some("\u{39f}\u{394}\u{39f}\u{3a3}"),
        None,
        false,
        Some("\u{3bf}\u{3b4}\u{3bf}\u{3c2}"),
    ),
    (Some("Kelvin"), None, false, Some("kelvin")),
    (Some("\u{1c5}ungla"), None, false, Some("\u{1c6}ungla")),
    (Some("\u{df}-user"), None, false, Some("\u{df}-user")),
    (
        Some(""),
        Some("Alice@Example.com"),
        true,
        Some("alice@example.com"),
    ),
    (
        Some("   "),
        Some(" alice@example.com "),
        true,
        Some("alice@example.com"),
    ),
    (
        None,
        Some("alice@example.com"),
        false,
        Some("!unverified_email"),
    ),
    (None, None, true, Some("!no_username")),
    (Some(" "), Some(" "), true, Some("!no_username")),
    (None, Some(""), false, Some("!no_username")),
    (Some("x"), Some("alice@example.com"), false, Some("x")),
    (Some("\u{2003}em"), None, false, Some("\u{2003}em")),
];

/// (the account's name, the name sought, whether the lookup keeps it)
const SAME_NAME: &[(Option<&str>, Option<&str>, bool)] = &[
    (Some("alice"), Some("alice"), true),
    (Some("Alice"), Some("alice"), true),
    (Some("ALICE"), Some("alice"), true),
    (Some("\u{e1}lice"), Some("alice"), false),
    (Some("alice"), Some("\u{e1}lice"), false),
    (Some("KELVIN"), Some("kelvin"), true),
    (Some("\u{212a}elvin"), Some("kelvin"), true),
    (Some("\u{130}stanbul"), Some("i\u{307}stanbul"), true),
    (Some("\u{130}stanbul"), Some("istanbul"), false),
    (Some("alice@example.com"), Some("alice@example.com"), true),
    (Some("Alice.Martin"), Some("alice.martin"), true),
];

/// (required, mfa-amr, mfa-acr, amr, acr, the audit's words or `!refusal`)
const SECOND_FACTORS: &[(
    bool,
    Option<&str>,
    Option<&str>,
    Option<&[&str]>,
    Option<&str>,
    Option<&str>,
)] = &[
    (
        false,
        Some("mfa,otp,hwk,fido"),
        Some(""),
        Some(&["pwd", "otp"]),
        None,
        Some("second factor stated by the provider (amr=pwd,otp)"),
    ),
    (
        false,
        Some("mfa,otp,hwk,fido"),
        Some(""),
        Some(&["pwd"]),
        Some("1"),
        Some("no second factor stated by the provider"),
    ),
    (
        false,
        Some("mfa,otp,hwk,fido"),
        Some(""),
        None,
        None,
        Some("no second factor stated by the provider"),
    ),
    (
        true,
        Some("mfa,otp,hwk,fido"),
        Some(""),
        Some(&["pwd"]),
        Some("1"),
        Some("!mfa_required"),
    ),
    (
        true,
        Some("mfa,otp,hwk,fido"),
        Some(""),
        Some(&["pwd", "hwk"]),
        None,
        Some("second factor stated by the provider (amr=pwd,hwk)"),
    ),
    (
        true,
        Some("mfa,otp,hwk,fido"),
        Some("gold"),
        Some(&["pwd"]),
        Some("GOLD"),
        Some("second factor stated by the provider (acr=GOLD)"),
    ),
    (
        true,
        Some("mfa,otp,hwk,fido"),
        Some("gold"),
        Some(&["pwd"]),
        Some(" Gold "),
        Some("second factor stated by the provider (acr= Gold )"),
    ),
    (
        true,
        Some("mfa,otp,hwk,fido"),
        Some(" Gold , silver,, "),
        Some(&[]),
        Some("silver"),
        Some("second factor stated by the provider (acr=silver)"),
    ),
    (
        true,
        Some(" MFA ,OTP"),
        Some(""),
        Some(&[" OTP "]),
        None,
        Some("second factor stated by the provider (amr= OTP )"),
    ),
    (
        true,
        Some("mfa,otp,hwk,fido"),
        Some(""),
        Some(&["OTP", "pwd"]),
        Some("gold"),
        Some("second factor stated by the provider (amr=OTP,pwd)"),
    ),
    (
        true,
        Some("mfa,otp,hwk,fido"),
        Some("gold"),
        Some(&["otp"]),
        Some("gold"),
        Some("second factor stated by the provider (amr=otp)"),
    ),
    (
        true,
        Some(""),
        Some(""),
        Some(&["otp"]),
        None,
        Some("!mfa_required"),
    ),
    (
        false,
        Some("mfa,otp,hwk,fido"),
        Some(""),
        Some(&[]),
        None,
        Some("no second factor stated by the provider"),
    ),
    (
        true,
        Some("mfa,otp,hwk,fido"),
        Some(""),
        Some(&["\u{130}"]),
        None,
        Some("!mfa_required"),
    ),
    (
        true,
        Some("i\u{307}"),
        Some(""),
        Some(&["\u{130}"]),
        None,
        Some("second factor stated by the provider (amr=\u{130})"),
    ),
    (
        true,
        Some("mfa,otp,hwk,fido"),
        Some(""),
        Some(&["\u{a0}otp"]),
        None,
        Some("!mfa_required"),
    ),
];

/// (the page remembered, the sign-in screen's address after a sign-on)
const RETURN_PATHS: &[(Option<&str>, Option<&str>)] = &[
    (
        Some("/projects/1/checklist?tab=open"),
        Some("/login?sso=complete&returnUrl=%2Fprojects%2F1%2Fchecklist%3Ftab%3Dopen"),
    ),
    (
        Some("/issues"),
        Some("/login?sso=complete&returnUrl=%2Fissues"),
    ),
    (
        Some("/dashboard"),
        Some("/login?sso=complete&returnUrl=%2Fdashboard"),
    ),
    (
        Some("/a/b#frag"),
        Some("/login?sso=complete&returnUrl=%2Fa%2Fb%23frag"),
    ),
    (
        Some("/x*y-z_.~!$&'()+,;=:@"),
        Some("/login?sso=complete&returnUrl=%2Fx*y-z_.%7E%21%24%26%27%28%29%2B%2C%3B%3D%3A%40"),
    ),
    (
        Some("/search?q=a%20b"),
        Some("/login?sso=complete&returnUrl=%2Fsearch%3Fq%3Da%2520b"),
    ),
    (Some("/%41"), Some("/login?sso=complete&returnUrl=%2F%2541")),
    (
        Some("/%2541"),
        Some("/login?sso=complete&returnUrl=%2F%252541"),
    ),
    (
        Some("/%252541"),
        Some("/login?sso=complete&returnUrl=%2F%25252541"),
    ),
    (Some("/%25252541"), Some("/login?sso=complete")),
    (Some("/a%"), Some("/login?sso=complete")),
    (Some("/a%4"), Some("/login?sso=complete")),
    (Some("/a%zz"), Some("/login?sso=complete")),
    (Some("//evil.example"), Some("/login?sso=complete")),
    (Some("/\\evil.example"), Some("/login?sso=complete")),
    (Some("https://evil.example"), Some("/login?sso=complete")),
    (Some("%2F%2Fevil.example"), Some("/login?sso=complete")),
    (Some("/%2F%2Fevil.example"), Some("/login?sso=complete")),
    (Some("/\u{9}/evil.example"), Some("/login?sso=complete")),
    (Some("/login"), Some("/login?sso=complete")),
    (Some("/login/x"), Some("/login?sso=complete")),
    (Some("/login?x"), Some("/login?sso=complete")),
    (
        Some("/loginx"),
        Some("/login?sso=complete&returnUrl=%2Floginx"),
    ),
    (Some("/"), Some("/login?sso=complete")),
    (Some("/a/../b"), Some("/login?sso=complete")),
    (Some("/a/./b"), Some("/login?sso=complete")),
    (Some("/a/%2e%2e/b"), Some("/login?sso=complete")),
    (Some("/%2e%2e"), Some("/login?sso=complete")),
    (Some("/\u{e9}"), Some("/login?sso=complete")),
    (Some("/a b"), Some("/login?sso=complete")),
    (Some(""), Some("/login?sso=complete")),
    (None, Some("/login?sso=complete")),
    (
        Some(
            "/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ),
        Some(
            "/login?sso=complete&returnUrl=%2Faaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ),
    ),
    (
        Some(
            "/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ),
        Some("/login?sso=complete"),
    ),
    (
        Some("/a?x=/../"),
        Some("/login?sso=complete&returnUrl=%2Fa%3Fx%3D%2F..%2F"),
    ),
    (
        Some("/a#/.."),
        Some("/login?sso=complete&returnUrl=%2Fa%23%2F.."),
    ),
    (Some("/%5Cevil"), Some("/login?sso=complete")),
    (Some("/%2F"), Some("/login?sso=complete")),
    (Some("/%0a"), Some("/login?sso=complete")),
    (Some("/%7f"), Some("/login?sso=complete")),
];

const REFUSED_WITH_PATH: Option<&str> =
    Some("/login?sso=refused&reason=no_account&returnUrl=%2Fissues");

#[test]
fn the_name_looked_up_is_the_jvms() {
    for (username, email, verified, expected) in NAMES {
        let claimed = Claimed {
            username: username.map(str::to_owned),
            email: email.map(str::to_owned),
            email_verified: *verified,
        };
        let got = match claimed.name_to_match(LinkClaim::Username) {
            Ok(name) => name.as_str().to_owned(),
            Err(refused) => format!("!{}", refused.code().wire_name()),
        };
        assert_eq!(
            Some(got.as_str()),
            *expected,
            "{username:?} {email:?} {verified}"
        );
    }
}

#[test]
fn the_collations_answer_is_checked_as_the_jvm_checks_it() {
    for (found, sought, same) in SAME_NAME {
        let claimed = Claimed {
            username: sought.map(str::to_owned),
            ..Claimed::default()
        };
        let name = claimed.name_to_match(LinkClaim::Username).expect("a name");
        assert_eq!(name.as_str(), sought.expect("sought"), "already lowered");
        assert_eq!(
            name.is_name_of(found.expect("found")),
            *same,
            "{found:?} {sought:?}"
        );
    }
}

#[test]
fn the_second_factor_is_read_as_the_jvm_reads_it() {
    for (required, amr_setting, acr_setting, amr, acr, expected) in SECOND_FACTORS {
        let policy = SecondFactorPolicy::new(
            *required,
            amr_setting.expect("setting"),
            acr_setting.expect("setting"),
        );
        let amr: Option<Vec<String>> = amr.map(|a| a.iter().map(|&v| v.to_owned()).collect());
        let got = match policy.require(amr.as_deref(), *acr) {
            Ok(words) => words,
            Err(refused) => format!("!{}", refused.code().wire_name()),
        };
        assert_eq!(
            Some(got.as_str()),
            *expected,
            "{required} {amr_setting:?} {acr_setting:?} {amr:?} {acr:?}"
        );
    }
}

#[test]
fn the_page_remembered_is_the_jvms() {
    for (candidate, expected) in RETURN_PATHS {
        let path = candidate.and_then(ReturnPath::parse);
        assert_eq!(
            Some(ReturnPath::login_redirect(path.as_ref(), "sso=complete").as_str()),
            *expected,
            "{candidate:?}"
        );
    }
    let issues = ReturnPath::parse("/issues");
    assert_eq!(
        Some(ReturnPath::login_redirect(issues.as_ref(), "sso=refused&reason=no_account").as_str()),
        REFUSED_WITH_PATH
    );
}
