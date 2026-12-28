//! `vectispire reset-second-factor`, the binary run as an operator runs it (`VECTISPIRE_TEST_DB_URL`, MySQL or
//! PostgreSQL): a lone administrator's factor cleared and sessions closed, the entry in the chain and in the
//! mirror naming the operator; the screen's way preferred while another administrator can take it, `--force`
//! past it; and every refusal changing nothing. Fails without the URL: a suite that skips itself checks
//! nothing.

#![expect(clippy::expect_used)]

use std::path::PathBuf;
use std::process::{Command, Output};
use vectispire_domain::audit::verify_chain;
use vectispire_domain::role::Role;
use vectispire_domain::session::Assurance;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_storage::audit::{self, StoredEntry};
use vectispire_storage::sessions::{self, Origin, Session};
use vectispire_storage::{Database, fixtures, users};

fn server_url() -> String {
    std::env::var("VECTISPIRE_TEST_DB_URL").expect(
        "VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one",
    )
}

fn name(case: &str) -> String {
    format!("vectispire_rust_mfa_reset_{case}")
}

struct Installation {
    db: Database,
    url: String,
    mirror: PathBuf,
}

impl Installation {
    async fn new(case: &str) -> Self {
        let server = server_url();
        let db = fixtures::migrated_database(&server, &name(case))
            .await
            .expect("a fresh database");
        let url = fixtures::database_url(&server, &name(case)).expect("url");
        let mirror = std::env::temp_dir().join(format!(
            "vectispire-mfa-reset-{}-{case}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&mirror);
        Self { db, url, mirror }
    }

    /// An account of `role` holding a second factor (`factor`) and a live session.
    async fn account(&self, username: &str, role: Role, factor: bool) -> i64 {
        let hash = vectispire_crypto::hash_password_with("a long enough passphrase", 64, 1, 1)
            .expect("hash");
        let id = users::insert(&self.db, username, None, role, &hash, false, Instant::now())
            .await
            .expect("account");
        if factor {
            fixtures::execute(
                &self.db,
                &format!(
                    "update t_user set mfa_enabled = true, totp_secret = 'sealed', mfa_backup_codes = 'sealed', totp_last_step = 7 where id = {id}"
                ),
            )
            .await
            .expect("the factor");
        }
        let issued = vectispire_crypto::issue_session_token().expect("token");
        let now = Instant::now();
        sessions::insert(
            &self.db,
            &Session {
                token_hash: issued.hash.clone(),
                id: vectispire_crypto::issue_session_id().expect("id"),
                user_id: id,
                created_at: now,
                last_seen_at: now,
                expires_at: now + Duration::hours(1),
                assurance: Assurance::SecondFactor,
            },
            Origin {
                user_agent: None,
                ip_address: None,
            },
        )
        .await
        .expect("session");
        id
    }

    /// The binary with only the variables given: nothing of the machine's `VECTISPIRE_*` reaches it.
    fn run(&self, arguments: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_vectispire"))
            .arg("reset-second-factor")
            .args(arguments)
            .env_clear()
            .env("VECTISPIRE_DB_URL", &self.url)
            .env("VECTISPIRE_AUDIT_MIRROR", &self.mirror)
            .env("USER", "operator")
            .env("HOSTNAME", "vectispire-0")
            .output()
            .expect("the binary runs")
    }

    async fn factor(&self, id: i64) -> bool {
        fixtures::scalar(
            &self.db,
            &format!("select count(*) from t_user where id = {id} and mfa_enabled = true and totp_secret is not null"),
        )
        .await
        .expect("read")
            == 1
    }

    async fn sessions(&self, id: i64) -> i64 {
        fixtures::scalar(
            &self.db,
            &format!("select count(*) from t_session where user_id = {id}"),
        )
        .await
        .expect("read")
    }

    async fn entries(&self) -> Vec<StoredEntry> {
        audit::all_in_chain_order(&self.db).await.expect("audit")
    }

    fn mirrored(&self) -> usize {
        std::fs::read_to_string(&self.mirror)
            .map(|text| text.lines().count())
            .unwrap_or(0)
    }
}

fn said(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[tokio::test]
async fn a_lone_administrators_factor_is_reset_audited_and_mirrored() {
    let app = Installation::new("lone").await;
    let root = app.account("root", Role::Admin, true).await;
    // A plain account with a factor is not an administrator able to reset.
    app.account("carol", Role::User, true).await;

    let run = app.run(&["root", "--confirm", "root"]);
    assert_eq!(run.status.code(), Some(0), "{run:?}");
    assert!(
        said(&run).contains("the second factor of root is reset"),
        "{}",
        said(&run)
    );
    assert!(!app.factor(root).await, "the factor is cleared");
    assert_eq!(app.sessions(root).await, 0, "the sessions are closed");

    let entries = app.entries().await;
    let entry = entries.last().expect("an entry");
    assert_eq!(entry.operation_type, "USER_UPDATED");
    assert_eq!(entry.resource_id, root.to_string());
    assert_eq!(
        entry.user_id.as_deref(),
        Some("operator on vectispire-0 (command line)")
    );
    assert_eq!(
        entry.description,
        "Account root: second factor reset from the command line (vectispire reset-second-factor), sessions closed and API keys revoked"
    );
    let verifiable: Vec<_> = entries.iter().map(StoredEntry::verifiable).collect();
    assert_eq!(verify_chain(&verifiable).broken, None, "the chain holds");
    assert_eq!(app.mirrored(), 1, "the entry is in the mirror");

    // Nothing left to reset: said, nothing written.
    let again = app.run(&["root", "--confirm", "root"]);
    assert_eq!(again.status.code(), Some(0), "{again:?}");
    assert!(
        said(&again).contains("root holds no second factor"),
        "{}",
        said(&again)
    );
    assert_eq!(app.entries().await.len(), entries.len());
}

#[tokio::test]
async fn another_administrator_with_a_factor_is_the_way_unless_forced() {
    let app = Installation::new("others").await;
    let root = app.account("root", Role::Admin, true).await;
    app.account("alice", Role::Superuser, true).await;

    let refused = app.run(&["root", "--confirm", "root"]);
    assert_eq!(refused.status.code(), Some(2), "{refused:?}");
    assert!(
        said(&refused).contains("1 other active administrator(s) hold a second factor"),
        "{}",
        said(&refused)
    );
    assert!(app.factor(root).await, "nothing changed");
    assert_eq!(app.sessions(root).await, 1);
    assert!(app.entries().await.is_empty(), "nothing audited");

    let forced = app.run(&["--force", "root", "--confirm", "root"]);
    assert_eq!(forced.status.code(), Some(0), "{forced:?}");
    assert!(!app.factor(root).await);
    let entries = app.entries().await;
    assert_eq!(entries.len(), 1);
    assert!(
        entries[0]
            .description
            .contains("reset-second-factor --force"),
        "{}",
        entries[0].description
    );
}

#[tokio::test]
async fn an_administrator_unable_to_reset_does_not_count() {
    let app = Installation::new("unable").await;
    let root = app.account("root", Role::Admin, true).await;
    // Without a factor, or deactivated: neither can reset from the screen.
    app.account("bob", Role::Admin, false).await;
    let dave = app.account("dave", Role::Admin, true).await;
    fixtures::execute(
        &app.db,
        &format!("update t_user set is_active = false where id = {dave}"),
    )
    .await
    .expect("deactivated");

    let run = app.run(&["root", "--confirm", "root"]);
    assert_eq!(run.status.code(), Some(0), "{run:?}");
    assert!(!app.factor(root).await);
}

#[tokio::test]
async fn every_refusal_changes_nothing() {
    let app = Installation::new("refused").await;
    let root = app.account("root", Role::Admin, true).await;
    let gone = app.account("gone", Role::Admin, true).await;
    fixtures::execute(
        &app.db,
        &format!("update t_user set is_active = false where id = {gone}"),
    )
    .await
    .expect("deactivated");

    for (arguments, code, sentence) in [
        (&["root"][..], 2, "--confirm <username> is missing"),
        (
            &["root", "--confirm", "rot"],
            2,
            "the name given to --confirm is not the account's",
        ),
        (
            &["root", "--confirm", "root", "--yes"],
            2,
            "\"--yes\" is not understood",
        ),
        (
            &["nobody", "--confirm", "nobody"],
            2,
            "no account is named \"nobody\"",
        ),
        (&["gone", "--confirm", "gone"], 2, "\"gone\" is deactivated"),
    ] {
        let run = app.run(arguments);
        assert_eq!(run.status.code(), Some(code), "{arguments:?}: {run:?}");
        assert!(
            said(&run).contains(sentence),
            "{arguments:?}: {}",
            said(&run)
        );
        assert!(
            said(&run).contains("nothing was done"),
            "{arguments:?}: {}",
            said(&run)
        );
    }
    assert!(app.factor(root).await && app.factor(gone).await);
    assert_eq!(app.sessions(root).await, 1);
    assert!(app.entries().await.is_empty());
}
