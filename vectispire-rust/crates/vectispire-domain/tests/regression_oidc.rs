//! Single sign-on's string rules against the values the JVM computed — `java vectispire-rust/parity/Oidc.java`
//! (JDK 25), which writes `golden/oidc_names.jsonl`, `oidc_same_names.jsonl`, `oidc_second_factors.jsonl` and
//! `return_paths.jsonl`: `ExternalIdentityService.nameToMatch` and its lookup's name check,
//! `FederatedSecondFactorPolicy`, `ReturnPath` with `SignOnReturn.loginRedirect`. What Spring Security sends the
//! provider (the nonce's hash, the `client_secret_basic` header) is checked in `vectispire-crypto` and the server,
//! from the same driver.

#![allow(clippy::expect_used, clippy::panic)]

mod golden;

use serde::Deserialize;
use vectispire_domain::oidc::{Claimed, LinkClaim, SecondFactorPolicy};
use vectispire_domain::return_path::ReturnPath;

/// A value, or the refusal's code, as two optional members of a line.
fn outcome(value: Option<&String>, refusal: Option<&String>) -> Result<String, String> {
    match (value, refusal) {
        (Some(value), None) => Ok(value.clone()),
        (None, Some(code)) => Err(code.clone()),
        _ => panic!("a value or a refusal"),
    }
}

/// `nameToMatch(preferred_username, email, email_verified)`: the name looked up, or the refusal's code.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Names {
    preferred_username: Option<String>,
    email: Option<String>,
    email_verified: bool,
    name: Option<String>,
    refusal: Option<String>,
}

#[test]
fn the_name_looked_up_is_the_jvms() {
    let ran = golden::run(
        "oidc_names.jsonl",
        include_str!("golden/oidc_names.jsonl"),
        |case: &Names, _, diffs| {
            let claimed = Claimed {
                username: case.preferred_username.clone(),
                email: case.email.clone(),
                email_verified: case.email_verified,
            };
            let found = claimed
                .name_to_match(LinkClaim::Username)
                .map(|name| name.as_str().to_owned())
                .map_err(|refused| refused.code().wire_name().to_owned());
            diffs.eq(
                "name",
                found,
                outcome(case.name.as_ref(), case.refusal.as_ref()),
            );
        },
    );
    assert_eq!(ran, 17);
}

/// The lookup's second check: the collation found an account; its name, lowered, must be the one sought.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SameName {
    found: String,
    sought: String,
    same: bool,
}

#[test]
fn the_collations_answer_is_checked_as_the_jvm_checks_it() {
    let ran = golden::run(
        "oidc_same_names.jsonl",
        include_str!("golden/oidc_same_names.jsonl"),
        |case: &SameName, _, diffs| {
            let claimed = Claimed {
                username: Some(case.sought.clone()),
                ..Claimed::default()
            };
            let name = claimed.name_to_match(LinkClaim::Username).expect("a name");
            diffs.eq(
                "sought, already lowered",
                name.as_str(),
                case.sought.as_str(),
            );
            diffs.eq("same", name.is_name_of(&case.found), case.same);
        },
    );
    assert_eq!(ran, 11);
}

/// `FederatedSecondFactorPolicy(required, mfa-amr, mfa-acr).require(amr, acr)`: the audit's words, or the refusal.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SecondFactor {
    required: bool,
    mfa_amr: String,
    mfa_acr: String,
    amr: Option<Vec<String>>,
    acr: Option<String>,
    audit: Option<String>,
    refusal: Option<String>,
}

#[test]
fn the_second_factor_is_read_as_the_jvm_reads_it() {
    let ran = golden::run(
        "oidc_second_factors.jsonl",
        include_str!("golden/oidc_second_factors.jsonl"),
        |case: &SecondFactor, _, diffs| {
            let policy = SecondFactorPolicy::new(case.required, &case.mfa_amr, &case.mfa_acr);
            let found = policy
                .require(case.amr.as_deref(), case.acr.as_deref())
                .map_err(|refused| refused.code().wire_name().to_owned());
            diffs.eq(
                "audit",
                found,
                outcome(case.audit.as_ref(), case.refusal.as_ref()),
            );
        },
    );
    assert_eq!(ran, 16);
}

/// `SignOnReturn.loginRedirect(remembered, query)`: the sign-in screen's address after a sign-on.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReturnTo {
    remembered: Option<String>,
    query: String,
    redirect: String,
}

#[test]
fn the_page_remembered_is_the_jvms() {
    let ran = golden::run(
        "return_paths.jsonl",
        include_str!("golden/return_paths.jsonl"),
        |case: &ReturnTo, _, diffs| {
            let path = case.remembered.as_deref().and_then(ReturnPath::parse);
            diffs.eq(
                "redirect",
                ReturnPath::login_redirect(path.as_ref(), &case.query),
                case.redirect.clone(),
            );
        },
    );
    assert_eq!(ran, 41);
}
