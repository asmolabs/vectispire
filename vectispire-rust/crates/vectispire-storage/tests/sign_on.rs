//! A single sign-on's transaction against a real server (`VECTISPIRE_TEST_DB_URL`): what no HTTP test reaches —
//! a hand-off that fails to open leaves no binding and no team behind (`FederatedSignInTest.isAtomic`), and two
//! first sign-ons at once are decided under the account's lock. Fails without the URL: a suite that skips
//! itself reports green having checked nothing.

#![allow(clippy::expect_used)]

use vectispire_domain::oidc::{Claimed, LinkClaim, LinkRules, SignOnRefused, Subject};
use vectispire_domain::role::Role;
use vectispire_domain::session::Assurance;
use vectispire_kernel::ids::SessionId;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_storage::sessions::Origin;
use vectispire_storage::sign_on::{self, NewHandoff, SignOn};
use vectispire_storage::{Database, fixtures, users};

fn now() -> Instant {
    Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant")
}

async fn migrated(name: &str) -> Database {
    let url = std::env::var("VECTISPIRE_TEST_DB_URL")
        .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
    fixtures::migrated_database(&url, &format!("vectispire_rust_sign_on_{name}"))
        .await
        .expect("a fresh database")
}

fn subject(s: &str) -> Subject {
    Subject::parse(Some(s), Some("https://idp.example/realms/v")).expect("a subject")
}

fn claimed(name: &str) -> Claimed {
    Claimed {
        username: Some(name.to_owned()),
        ..Claimed::default()
    }
}

fn handoff(hash: &str, assurance: Assurance) -> NewHandoff {
    let digest = vectispire_kernel::digest::sha256(&[hash.as_bytes()]);
    let mut id = [0_u8; 16];
    id.copy_from_slice(&digest[..16]);
    NewHandoff {
        token_hash: hash.to_owned(),
        id: SessionId::from_random(id),
        opened_at: now(),
        expires_at: now() + Duration::seconds(60),
        assurance,
    }
}

async fn attempt(
    db: &Database,
    sub: &Subject,
    who: &Claimed,
    groups: Option<&[String]>,
    hash: String,
) -> vectispire_storage::Result<Result<String, SignOnRefused>> {
    attempt_with(db, sub, who, groups, hash, Assurance::Password).await
}

async fn attempt_with(
    db: &Database,
    sub: &Subject,
    who: &Claimed,
    groups: Option<&[String]>,
    hash: String,
    assurance: Assurance,
) -> vectispire_storage::Result<Result<String, SignOnRefused>> {
    sign_on::sign_on(
        db,
        SignOn {
            subject: sub,
            claimed: who,
            // Linked by the username these cases claim: the realm's usernames trusted.
            rules: LinkRules {
                claim: LinkClaim::Username,
                ..LinkRules::default()
            },
            groups,
            handoff: &handoff(&hash, assurance),
            origin: Origin {
                user_agent: Some("browser"),
                ip_address: Some("198.51.100.7"),
            },
        },
    )
    .await
    .map(|outcome| outcome.map(|account| account.username))
}

async fn account(db: &Database, name: &str) -> i64 {
    users::insert(db, name, None, Role::User, "unused", false, now())
        .await
        .expect("account")
}

/// `FederatedSignInTest.isAtomic`: the hand-off's insert refused — here by a hash already taken — leaves the
/// subject unbound and the teams as they were.
#[tokio::test]
async fn a_handoff_that_fails_to_open_leaves_nothing_behind() {
    let db = migrated("atomic").await;
    let alice = account(&db, "alice").await;
    fixtures::team(&db, "red", now()).await.expect("team");
    let groups = ["red".to_owned()];
    assert_eq!(
        attempt(
            &db,
            &subject("subject-bob"),
            &claimed("alice"),
            None,
            "taken".to_owned()
        )
        .await
        .expect("signed on"),
        Ok("alice".to_owned()),
        "a first sign-on, whose hand-off takes the hash"
    );
    fixtures::execute(
        &db,
        &format!("update t_user set keycloak_id = null where id = {alice}"),
    )
    .await
    .expect("unbound");

    let failed = attempt(
        &db,
        &subject("subject-alice"),
        &claimed("alice"),
        Some(&groups),
        "taken".to_owned(),
    )
    .await;
    assert!(
        failed.is_err(),
        "the duplicate hand-off fails the transaction: {failed:?}"
    );
    assert_eq!(
        fixtures::texts(
            &db,
            &format!("select coalesce(keycloak_id, '-') from t_user where id = {alice}")
        )
        .await
        .expect("row"),
        ["-"]
    );
    assert_eq!(
        fixtures::scalar(
            &db,
            &format!("select count(*) from t_team_member where user_id = {alice}")
        )
        .await
        .expect("count"),
        0
    );
    assert_eq!(
        fixtures::scalar(&db, "select count(*) from t_session")
            .await
            .expect("count"),
        1
    );
}

/// Two first sign-ons of one identity at once: both get in, bound once — the second reads, under the lock,
/// the binding the first wrote. Two identities claiming one name at once: one is bound, the other refused as
/// already linked — never both, never a storage failure.
#[tokio::test]
async fn concurrent_first_sign_ons_are_decided_under_the_lock() {
    let db = migrated("race").await;
    for round in 0..5 {
        let name = format!("same{round}");
        account(&db, &name).await;
        let sub = subject(&format!("subject-{round}"));
        let who = claimed(&name);
        let (left, right) = tokio::join!(
            attempt(&db, &sub, &who, None, format!("same-left-{round}")),
            attempt(&db, &sub, &who, None, format!("same-right-{round}")),
        );
        assert_eq!(left.expect("no failure"), Ok(name.clone()));
        assert_eq!(right.expect("no failure"), Ok(name.clone()));

        let contested = format!("contested{round}");
        account(&db, &contested).await;
        let who = claimed(&contested);
        let (first, second) = (
            subject(&format!("one-{round}")),
            subject(&format!("two-{round}")),
        );
        let (left, right) = tokio::join!(
            attempt(&db, &first, &who, None, format!("contested-left-{round}")),
            attempt(&db, &second, &who, None, format!("contested-right-{round}")),
        );
        let outcomes = [left.expect("no failure"), right.expect("no failure")];
        assert_eq!(
            outcomes.iter().filter(|o| o.is_ok()).count(),
            1,
            "{outcomes:?}"
        );
        assert!(
            outcomes.contains(&Err(SignOnRefused::AlreadyLinked)),
            "{outcomes:?}"
        );
    }
}

/// An administrator signs on with the provider's second factor or not at all (ASVS V6.3.3): without one the
/// sign-on is refused before anything is written — no binding, no hand-off —, bound already or not; with
/// one, the hand-off carries it to the session it is traded for.
#[tokio::test]
async fn an_administrator_signs_on_with_the_providers_second_factor() {
    let db = migrated("administrator").await;
    let root = users::insert(&db, "root", None, Role::Admin, "unused", false, now())
        .await
        .expect("account");
    let trusting = |sub: &Subject, hash: &str, assurance| {
        let db = db.clone();
        let sub = sub.clone();
        let hash = hash.to_owned();
        async move {
            sign_on::sign_on(
                &db,
                SignOn {
                    subject: &sub,
                    claimed: &claimed("root"),
                    // Privileged accounts linked by the realm's usernames: only the second factor refuses.
                    rules: LinkRules {
                        claim: LinkClaim::Username,
                        privileged: true,
                        ..LinkRules::default()
                    },
                    groups: None,
                    handoff: &handoff(&hash, assurance),
                    origin: Origin {
                        user_agent: None,
                        ip_address: None,
                    },
                },
            )
            .await
            .expect("decided")
            .map(|account| account.username)
        }
    };
    let bound = || async {
        fixtures::texts(
            &db,
            &format!("select coalesce(keycloak_id, '-') from t_user where id = {root}"),
        )
        .await
        .expect("row")
    };
    let rows = || async {
        fixtures::scalar(&db, "select count(*) from t_session")
            .await
            .expect("count")
    };
    let sub = subject("subject-root");

    assert_eq!(
        trusting(&sub, "first", Assurance::Password).await,
        Err(SignOnRefused::AdministratorWithoutSecondFactor)
    );
    assert_eq!(bound().await, ["-"], "nothing bound on the way out");
    assert_eq!(rows().await, 0, "no hand-off");

    assert_eq!(
        trusting(&sub, "second", Assurance::SecondFactor).await,
        Ok("root".to_owned())
    );
    assert_eq!(bound().await, ["subject-root"]);
    assert_eq!(
        fixtures::scalar(
            &db,
            "select count(*) from t_session where token_hash = 'second' and second_factor = true"
        )
        .await
        .expect("count"),
        1,
        "the hand-off carries the provider's second factor"
    );

    // Bound now: still refused without it.
    assert_eq!(
        trusting(&sub, "third", Assurance::Password).await,
        Err(SignOnRefused::AdministratorWithoutSecondFactor)
    );
    assert_eq!(rows().await, 1);
}
