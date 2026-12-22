//! `vectispire migrate` from one engine to the other — MySQL → PostgreSQL and PostgreSQL → MySQL — on the
//! two servers `VECTISPIRE_TEST_DB_URL` and `VECTISPIRE_TEST_SECOND_DB_URL` name, one of each engine:
//! `scripts/test-databases.sh cross` starts both and runs this. Compiled with the `cross-engine-tests`
//! feature only, so the single-server campaign does not need a second server; without either URL it fails,
//! never skips.

#![expect(clippy::expect_used)]

mod switch;

use switch::{assert_converted, convert, empty_target, java_installation, server_url};

fn second_url() -> String {
    std::env::var("VECTISPIRE_TEST_SECOND_DB_URL").expect(
        "VECTISPIRE_TEST_SECOND_DB_URL is not set: this suite converts between two servers (scripts/test-databases.sh cross)",
    )
}

async fn across(from: &str, to: &str, case: &str) {
    let source = java_installation(from, &format!("vectispire_rust_cross_{case}_java")).await;
    let (target, target_url) =
        empty_target(to, &format!("vectispire_rust_cross_{case}_rust")).await;
    assert_ne!(source.db.engine(), target.engine(), "two engines");
    let (outcome, log) = convert(&source.url, &target_url).await;
    outcome.unwrap_or_else(|e| panic!("{e}\n{}", log.join("\n")));
    assert_converted(&source, &target).await;
}

#[tokio::test]
async fn a_java_installation_on_one_engine_becomes_a_rust_one_on_the_other() {
    across(&server_url(), &second_url(), "forth").await;
}

#[tokio::test]
async fn and_back() {
    across(&second_url(), &server_url(), "back").await;
}

/// **MySQL → PostgreSQL: what an exact comparison changes is said.** The copy leaves every row as it is,
/// and PostgreSQL reads them differently: `carol` signed in as `Carol` on MySQL, and her name recorded as
/// `carol` beside a triage rule joined her account. The account is renamed `Carol`, as an administrator
/// could have; the conversion names the account, and each column whose recorded name no longer joins it.
#[tokio::test]
async fn what_postgresql_compares_differently_is_named() {
    let (mysql, postgres) = if server_url().starts_with("mysql") {
        (server_url(), second_url())
    } else {
        (second_url(), server_url())
    };
    let source = java_installation(&mysql, "vectispire_rust_cross_case_java").await;
    vectispire_storage::fixtures::execute(
        &source.db,
        &format!(
            "update t_user set username = 'Carol' where id = {}",
            source.mfa_account
        ),
    )
    .await
    .expect("renamed");
    let (_target, target_url) = empty_target(&postgres, "vectispire_rust_cross_case_rust").await;
    let (outcome, log) = convert(&source.url, &target_url).await;
    outcome.unwrap_or_else(|e| panic!("{e}\n{}", log.join("\n")));
    assert!(
        log.iter()
            .any(|l| l.starts_with("engines: MySQL compared names")
                && l.ends_with("capital letter: Carol")),
        "{log:#?}"
    );
    let recorded = log
        .iter()
        .find(|l| l.starts_with("engines: names recorded beside a decision"))
        .unwrap_or_else(|| panic!("the recorded names are listed: {log:#?}"));
    assert!(
        recorded.contains("t_triage_rule.proposed_by \"carol\" (account Carol)")
            && recorded.contains("t_checklist.opened_by \"carol\" (account Carol)")
            && !recorded.contains("admin"),
        "{recorded}"
    );
}
