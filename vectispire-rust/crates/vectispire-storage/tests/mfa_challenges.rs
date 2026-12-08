//! The challenges waiting between a password and its code, against a real server (`VECTISPIRE_TEST_DB_URL`):
//! one account keeps at most `CHALLENGES_PER_ACCOUNT` of them, so it cannot fill the ceiling every account
//! shares. Fails without the URL: a suite that skips itself reports green having checked nothing.

#![allow(clippy::expect_used)]

use vectispire_domain::instant::{Duration, Instant};
use vectispire_domain::mfa::CHALLENGES_PER_ACCOUNT;
use vectispire_domain::role::Role;
use vectispire_storage::mfa::{self, ChallengeOrigin};
use vectispire_storage::{Database, fixtures, users};

fn now() -> Instant {
    Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant")
}

async fn migrated(name: &str) -> Database {
    let url = std::env::var("VECTISPIRE_TEST_DB_URL")
        .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
    fixtures::migrated_database(&url, &format!("vectispire_rust_mfa_{name}"))
        .await
        .expect("a fresh database")
}

const ORIGIN: ChallengeOrigin<'static> = ChallengeOrigin {
    user_agent: None,
    ip_address: Some("10.0.0.9"),
};

/// The ceiling is four here; one account signs in six times, a second after it. Bounded only in total, the
/// fifth sign-in of the first account and the second account's were both refused.
#[tokio::test]
async fn one_account_cannot_fill_the_ceiling() {
    const CEILING: i64 = 4;
    let db = migrated("per_account").await;
    let looping = users::insert(&db, "looping", None, Role::User, "x", false, now())
        .await
        .expect("account");
    let other = users::insert(&db, "other", None, Role::User, "x", false, now())
        .await
        .expect("account");

    // A second apart, so the newest is known: each challenge lives five minutes from its sign-in.
    for n in 0..6_i64 {
        let issued = now() + Duration::seconds(n);
        assert!(
            mfa::remember_challenge(
                &db,
                &format!("looping-{n}"),
                looping,
                issued + Duration::minutes(5),
                ORIGIN,
                CEILING,
                issued,
            )
            .await
            .expect("stored"),
            "sign-in {n} of one account"
        );
    }
    let kept = fixtures::texts(
        &db,
        &format!(
            "select token_hash from t_mfa_challenge where user_id = {looping} order by token_hash"
        ),
    )
    .await
    .expect("rows");
    assert_eq!(
        kept,
        ["looping-3", "looping-4", "looping-5"],
        "the newest three"
    );
    assert_eq!(kept.len(), CHALLENGES_PER_ACCOUNT);

    let later = now() + Duration::seconds(10);
    assert!(
        mfa::remember_challenge(
            &db,
            "other-0",
            other,
            later + Duration::minutes(5),
            ORIGIN,
            CEILING,
            later,
        )
        .await
        .expect("stored"),
        "another account still gets its challenge"
    );
    assert!(
        mfa::challenge(&db, "looping-5")
            .await
            .expect("read")
            .is_some(),
        "the latest challenge of the first account still answers its code"
    );
    assert!(
        mfa::challenge(&db, "looping-0")
            .await
            .expect("read")
            .is_none()
    );
}
