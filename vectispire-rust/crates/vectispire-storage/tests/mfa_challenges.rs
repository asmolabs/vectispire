//! The challenges waiting between a password and its code, against a real server (`VECTISPIRE_TEST_DB_URL`):
//! one account keeps at most `CHALLENGES_PER_ACCOUNT` of them, so it cannot fill the ceiling every account
//! shares; and a factor's replacement, written only over the factor that was proved. Fails without the URL: a
//! suite that skips itself reports green having checked nothing.

#![expect(clippy::expect_used)]

use vectispire_domain::mfa::CHALLENGES_PER_ACCOUNT;
use vectispire_domain::role::Role;
use vectispire_domain::session::Assurance;
use vectispire_kernel::ids::{SessionId, UserId};
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_storage::mfa::{self, ChallengeOrigin, ProvedBy, Replace};
use vectispire_storage::sessions::{self, Origin, Session};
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

async fn session(db: &Database, user: i64, hash: &str, n: u8) {
    sessions::insert(
        db,
        &Session {
            token_hash: hash.to_owned(),
            id: SessionId::from_random([n; 16]),
            user_id: user,
            created_at: now(),
            last_seen_at: now(),
            expires_at: now() + Duration::hours(1),
            assurance: Assurance::SecondFactor,
        },
        Origin {
            user_agent: None,
            ip_address: None,
        },
    )
    .await
    .expect("session");
}

async fn hashes(db: &Database) -> Vec<String> {
    fixtures::texts(db, "select token_hash from t_session order by token_hash")
        .await
        .expect("sessions")
}

/// A replacement writes over the factor that was proved and nothing else: a factor changed since — another
/// replacement, a removal — is left as it stands, with its sessions and challenges; written, it replaces the
/// secret, the codes and the step at once, ends the account's other sessions and drops its challenges, and
/// touches no other account.
#[tokio::test]
async fn a_replacement_writes_only_over_the_proved_factor() {
    let db = migrated("replace").await;
    let ada = users::insert(&db, "ada", None, Role::User, "x", false, now())
        .await
        .expect("account");
    let bea = users::insert(&db, "bea", None, Role::User, "x", false, now())
        .await
        .expect("account");
    for (user, secret) in [(ada, "sealed-old"), (bea, "sealed-bea")] {
        assert!(
            mfa::enable(&db, UserId(user), secret, "codes-old", 10, now())
                .await
                .expect("enabled")
        );
    }
    for (n, (user, hash)) in [(ada, "ada-this"), (ada, "ada-other"), (bea, "bea-one")]
        .into_iter()
        .enumerate()
    {
        session(&db, user, hash, u8::try_from(n).expect("small")).await;
    }
    for (user, hash) in [(ada, "ada-challenge"), (bea, "bea-challenge")] {
        assert!(
            mfa::remember_challenge(
                &db,
                hash,
                user,
                now() + Duration::minutes(5),
                ORIGIN,
                100,
                now(),
            )
            .await
            .expect("stored")
        );
    }
    let change = |proved: Option<&'static str>| Replace {
        proved_secret: proved,
        proved_by: ProvedBy::TimeStep(11),
        sealed_secret: "sealed-new",
        sealed_codes: "codes-new",
        proved_step: 42,
        keep_session: "ada-this",
    };

    // Proved against a secret the row no longer holds, or against none while it holds one: nothing moves.
    for stale in [Some("sealed-elsewhere"), None] {
        assert_eq!(
            mfa::replace(&db, UserId(ada), change(stale), now())
                .await
                .expect("ran"),
            None
        );
    }
    let untouched = mfa::factor(&db, UserId(ada))
        .await
        .expect("read")
        .expect("row");
    assert_eq!(
        (
            untouched.secret.as_deref(),
            untouched.backup_codes.as_deref()
        ),
        (Some("sealed-old"), Some("codes-old"))
    );
    assert_eq!(hashes(&db).await, ["ada-other", "ada-this", "bea-one"]);

    let at = now() + Duration::seconds(5);
    assert_eq!(
        mfa::replace(&db, UserId(ada), change(Some("sealed-old")), at)
            .await
            .expect("ran"),
        Some(1)
    );
    let replaced = mfa::factor(&db, UserId(ada))
        .await
        .expect("read")
        .expect("row");
    assert!(replaced.enabled);
    assert_eq!(
        (replaced.secret.as_deref(), replaced.backup_codes.as_deref()),
        (Some("sealed-new"), Some("codes-new"))
    );
    assert_eq!(
        fixtures::scalar(
            &db,
            &format!("select totp_last_step from t_user where id = {ada}")
        )
        .await
        .expect("step"),
        42
    );
    assert_eq!(
        hashes(&db).await,
        ["ada-this", "bea-one"],
        "her other session ended, nobody else's"
    );
    assert!(
        mfa::challenge(&db, "ada-challenge")
            .await
            .expect("read")
            .is_none()
    );
    assert!(
        mfa::challenge(&db, "bea-challenge")
            .await
            .expect("read")
            .is_some()
    );
    let other = mfa::factor(&db, UserId(bea))
        .await
        .expect("read")
        .expect("row");
    assert_eq!(other.secret.as_deref(), Some("sealed-bea"));

    // Proved twice against the same old factor: the second finds it replaced.
    assert_eq!(
        mfa::replace(&db, UserId(ada), change(Some("sealed-old")), at)
            .await
            .expect("ran"),
        None
    );
    // A factor removed meanwhile is not brought back.
    mfa::disable(&db, UserId(ada), at).await.expect("disabled");
    assert_eq!(
        mfa::replace(&db, UserId(ada), change(None), at)
            .await
            .expect("ran"),
        None
    );
    let removed = mfa::factor(&db, UserId(ada))
        .await
        .expect("read")
        .expect("row");
    assert!(!removed.enabled && removed.secret.is_none());
    // A factor holding backup codes only (its secret lost) is replaced through the `is null` branch.
    fixtures::execute_bound(
        &db,
        &format!(
            "update t_user set mfa_enabled = true, totp_secret = null, mfa_backup_codes = ? where id = {ada}"
        ),
        &["codes-only"],
    )
    .await
    .expect("codes only");
    assert_eq!(
        mfa::replace(&db, UserId(ada), change(None), at)
            .await
            .expect("ran"),
        Some(0)
    );
    assert_eq!(
        mfa::factor(&db, UserId(ada))
            .await
            .expect("read")
            .expect("row")
            .secret
            .as_deref(),
        Some("sealed-new")
    );
}

/// The current factor's proof is spent by the replacement's own statement, or not at all: a backup code read from
/// a set another sign-in has since changed, a time code whose step was used meanwhile, a factor changed since —
/// each refuses the swap **and leaves the codes as they were**. Spent in a write of its own beforehand, the backup
/// code was gone even when the swap then answered 409.
#[tokio::test]
async fn the_proof_is_spent_by_the_swap_or_not_at_all() {
    let db = migrated("replace_proof").await;
    let ada = users::insert(&db, "ada", None, Role::User, "x", false, now())
        .await
        .expect("account");
    assert!(
        mfa::enable(&db, UserId(ada), "sealed-old", "codes-old", 10, now())
            .await
            .expect("enabled")
    );
    session(&db, ada, "ada-this", 0).await;
    let change = |secret: Option<&'static str>, proved_by: ProvedBy<'static>| Replace {
        proved_secret: secret,
        proved_by,
        sealed_secret: "sealed-new",
        sealed_codes: "codes-new",
        proved_step: 42,
        keep_session: "ada-this",
    };
    let codes = |db: Database| async move {
        mfa::factor(&db, UserId(ada))
            .await
            .expect("read")
            .expect("row")
            .backup_codes
    };

    for (secret, proved_by, why) in [
        (
            Some("sealed-old"),
            ProvedBy::BackupCodes("codes-read-before-a-sign-in-spent-one"),
            "the set changed since it was read",
        ),
        (
            Some("sealed-elsewhere"),
            ProvedBy::BackupCodes("codes-old"),
            "the factor changed since the code was checked",
        ),
        (
            Some("sealed-old"),
            ProvedBy::TimeStep(10),
            "the step was used meanwhile: a replay",
        ),
    ] {
        assert_eq!(
            mfa::replace(&db, UserId(ada), change(secret, proved_by), now())
                .await
                .expect("ran"),
            None,
            "{why}"
        );
        assert_eq!(
            codes(db.clone()).await.as_deref(),
            Some("codes-old"),
            "{why}: nothing spent"
        );
    }

    // The set as read, the secret as read: swapped, and the old set — the code with it — gone.
    assert_eq!(
        mfa::replace(
            &db,
            UserId(ada),
            change(Some("sealed-old"), ProvedBy::BackupCodes("codes-old")),
            now()
        )
        .await
        .expect("ran"),
        Some(0)
    );
    assert_eq!(codes(db.clone()).await.as_deref(), Some("codes-new"));
    // The same backup code again: its set is no longer there.
    assert_eq!(
        mfa::replace(
            &db,
            UserId(ada),
            change(Some("sealed-new"), ProvedBy::BackupCodes("codes-old")),
            now()
        )
        .await
        .expect("ran"),
        None
    );
    // A time code past the last step used — the new one's 42 — swaps.
    assert_eq!(
        mfa::replace(
            &db,
            UserId(ada),
            change(Some("sealed-new"), ProvedBy::TimeStep(43)),
            now()
        )
        .await
        .expect("ran"),
        Some(0)
    );
}

/// A try given back when the code was never compared — the key custody could not open the secret — and never
/// below zero.
#[tokio::test]
async fn a_try_is_given_back_and_never_below_zero() {
    let db = migrated("uncount").await;
    let ada = users::insert(&db, "ada", None, Role::User, "x", false, now())
        .await
        .expect("account");
    assert!(
        mfa::remember_challenge(
            &db,
            "ada-challenge",
            ada,
            now() + Duration::minutes(5),
            ORIGIN,
            100,
            now(),
        )
        .await
        .expect("stored")
    );
    for expected in [1, 2] {
        assert_eq!(
            mfa::count_attempt(&db, "ada-challenge")
                .await
                .expect("counted"),
            Some(expected)
        );
    }
    mfa::uncount_attempt(&db, "ada-challenge")
        .await
        .expect("given back");
    let attempts = || async {
        mfa::challenge(&db, "ada-challenge")
            .await
            .expect("read")
            .expect("challenge")
            .attempts
    };
    assert_eq!(attempts().await, 1);
    for _ in 0..3 {
        mfa::uncount_attempt(&db, "ada-challenge")
            .await
            .expect("given back");
    }
    assert_eq!(attempts().await, 0);
}

#[tokio::test]
async fn concurrent_count_attempts_are_monotonic_and_distinct() {
    let db = migrated("concurrent_attempts").await;
    let ada = users::insert(&db, "ada", None, Role::User, "x", false, now())
        .await
        .expect("account");
    assert!(
        mfa::remember_challenge(
            &db,
            "ada-concurrent",
            ada,
            now() + Duration::minutes(5),
            ORIGIN,
            100,
            now(),
        )
        .await
        .expect("stored")
    );
    let mut handles = Vec::new();
    for _ in 0..8 {
        let db = db.clone();
        handles.push(tokio::spawn(async move {
            mfa::count_attempt(&db, "ada-concurrent")
                .await
                .expect("counted")
                .expect("challenge present")
        }));
    }
    let mut counts = Vec::new();
    for handle in handles {
        counts.push(handle.await.expect("join"));
    }
    counts.sort_unstable();
    assert_eq!(counts, vec![1, 2, 3, 4, 5, 6, 7, 8]);
}

async fn challenges(db: &Database) -> Vec<String> {
    fixtures::texts(
        db,
        "select token_hash from t_mfa_challenge order by token_hash",
    )
    .await
    .expect("challenges")
}

async fn waiting(db: &Database, token: &str, account: i64) {
    assert!(
        mfa::remember_challenge(
            db,
            token,
            account,
            now() + Duration::minutes(5),
            ORIGIN,
            100,
            now(),
        )
        .await
        .expect("stored")
    );
}

/// A sign-in that proved the password and waits for its code does not outlive what shuts its holder out: the
/// owner's password change, an administrator's reset or deactivation, the directory's deactivation. Each
/// drops the account's challenges in its own transaction and leaves another account's alone — kept, the
/// challenge opened a second-factor session minutes after the password it had proved was gone.
#[tokio::test]
async fn a_challenge_does_not_outlive_what_shuts_its_holder_out() {
    use vectispire_domain::account_admin::{DecidedChange, EmailOutcome};
    use vectispire_domain::scim::Patched;
    use vectispire_storage::accounts::{self, Locked};
    use vectispire_storage::scim;
    use vectispire_storage::scim::AccountWrite;

    let db = migrated("shut_out").await;
    let mut ids = Vec::new();
    for name in ["root", "own", "reset", "off", "directory", "bystander"] {
        let role = if name == "root" {
            Role::Admin
        } else {
            Role::User
        };
        ids.push(
            users::insert(&db, name, None, role, "x", false, now())
                .await
                .expect("account"),
        );
    }
    let [root, own, reset, off, directory, bystander] = ids[..] else {
        unreachable!("six accounts")
    };
    for (token, account) in [
        ("c-own", own),
        ("c-reset", reset),
        ("c-off", off),
        ("c-directory", directory),
        ("c-bystander", bystander),
    ] {
        waiting(&db, token, account).await;
    }

    users::change_own_password(&db, UserId(own), "argon2id-new", now(), None)
        .await
        .expect("own change");
    assert_eq!(
        challenges(&db).await,
        ["c-bystander", "c-directory", "c-off", "c-reset"]
    );

    let reset_password =
        |before: &vectispire_domain::account_admin::AdministeredAccount,
         _others: vectispire_domain::account_admin::Remaining| {
            Ok::<_, std::convert::Infallible>(DecidedChange {
                role: before.role,
                role_sent: false,
                active: true,
                password_hash: Some("argon2id-reset".to_owned()),
                email: EmailOutcome::Kept,
            })
        };
    assert!(matches!(
        accounts::change(&db, reset, root, now(), reset_password, |_| Vec::new())
            .await
            .expect("reset"),
        Locked::Done(_)
    ));
    assert_eq!(
        challenges(&db).await,
        ["c-bystander", "c-directory", "c-off"]
    );

    let deactivate = |before: &vectispire_domain::account_admin::AdministeredAccount,
                      _others: vectispire_domain::account_admin::Remaining| {
        Ok::<_, std::convert::Infallible>(DecidedChange {
            role: before.role,
            role_sent: false,
            active: false,
            password_hash: None,
            email: EmailOutcome::Kept,
        })
    };
    assert!(matches!(
        accounts::change(&db, off, root, now(), deactivate, |_| Vec::new())
            .await
            .expect("deactivation"),
        Locked::Done(_)
    ));
    assert_eq!(challenges(&db).await, ["c-bystander", "c-directory"]);

    let by_directory = |_: &vectispire_domain::scim::ProvisionedAccount,
                        _: vectispire_domain::account_admin::Remaining| {
        Ok::<_, std::convert::Infallible>(AccountWrite::Patch(Patched {
            active: false,
            display_name: None,
            deactivated: true,
        }))
    };
    assert!(matches!(
        scim::change(&db, directory, now(), by_directory)
            .await
            .expect("directory"),
        Locked::Done(_)
    ));
    assert_eq!(challenges(&db).await, ["c-bystander"]);
}
