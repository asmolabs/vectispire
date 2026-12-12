//! A rotation of `ENCRYPTION_KEY` carried out end to end with `vectispire reseal-secrets`, the binary run as an
//! operator runs it (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL): values sealed under the old key — a setting,
//! a second factor — moved under the new one, after which the new key alone opens them; a value no key opens
//! left byte for byte and said apart by the exit code; `--check` writing nothing; a second run finding nothing to
//! do and auditing nothing; no current key refused. Fails without the URL: a suite that skips itself checks
//! nothing.

#![allow(clippy::expect_used)]

use base64::Engine as _;
use std::process::{Command, Output};
use vectispire_crypto::{Context, EncryptionKey, Keyring, SecretState};
use vectispire_domain::role::Role;
use vectispire_domain::settings::Setting;
use vectispire_kernel::instant::Instant;
use vectispire_storage::{Database, audit, fixtures, settings, users};

fn server_url() -> String {
    std::env::var("VECTISPIRE_TEST_DB_URL").expect(
        "VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one",
    )
}

fn material(seed: u8) -> String {
    base64::engine::general_purpose::STANDARD.encode([seed; 32])
}

fn key(seed: u8) -> EncryptionKey {
    EncryptionKey::derive(&material(seed)).expect("key")
}

struct Installation {
    db: Database,
    url: String,
}

impl Installation {
    async fn new(case: &str) -> Self {
        let server = server_url();
        let name = format!("vectispire_rust_key_rotation_{case}");
        let db = fixtures::migrated_database(&server, &name)
            .await
            .expect("a fresh database");
        let url = fixtures::database_url(&server, &name).expect("url");
        Self { db, url }
    }

    /// The binary with only the variables given: nothing of the machine's `VECTISPIRE_*` reaches it.
    fn run(&self, keys: &[(&str, String)], arguments: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_vectispire"))
            .arg("reseal-secrets")
            .args(arguments)
            .env_clear()
            .env("VECTISPIRE_DB_URL", &self.url)
            .envs(keys.iter().map(|(name, value)| (*name, value)))
            .env("USER", "operator")
            .env("HOSTNAME", "vectispire-0")
            .output()
            .expect("the binary runs")
    }

    async fn setting(&self, setting: Setting) -> String {
        settings::get(&self.db, setting.key())
            .await
            .expect("read")
            .expect("a row")
    }
}

fn said(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[tokio::test]
async fn a_rotation_moves_every_value_under_the_new_key_and_leaves_what_no_key_opens() {
    let app = Installation::new("full").await;
    let old = Keyring::from(key(1));
    // A setting and a second factor under the old key, a setting already under the new one, and one under a key
    // nobody configured.
    let token = old
        .seal("tracker-token", &Context::ticket_token())
        .expect("seal");
    settings::put(&app.db, Setting::TicketToken.key(), &token)
        .await
        .expect("token");
    let current = Keyring::from(key(2))
        .seal("signing-secret", &Context::notification_webhook_secret())
        .expect("seal");
    settings::put(&app.db, Setting::NotificationWebhookSecret.key(), &current)
        .await
        .expect("secret");
    let lost = Keyring::from(key(3))
        .seal("openai", &Context::openai_key())
        .expect("seal");
    settings::put(&app.db, Setting::AiReviewOpenaiKey.key(), &lost)
        .await
        .expect("lost");
    let hash =
        vectispire_crypto::hash_password_with("a long enough passphrase", 64, 1, 1).expect("hash");
    let carol = users::insert(
        &app.db,
        "carol",
        None,
        Role::User,
        &hash,
        false,
        Instant::now(),
    )
    .await
    .expect("account");
    let secret = old
        .seal("JBSWY3DPEHPK3PXP", &Context::totp_secret(carol))
        .expect("seal");
    let codes = old
        .seal("12345678", &Context::mfa_backup_codes(carol))
        .expect("seal");
    vectispire_storage::mfa::enable(&app.db, carol, &secret, &codes, 0, Instant::now())
        .await
        .expect("enable");

    let rotating = [
        ("ENCRYPTION_KEY", material(2)),
        ("VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS", material(1)),
    ];

    // Counted, nothing written.
    let check = app.run(&rotating, &["--check"]);
    assert_eq!(check.status.code(), Some(1), "{check:?}");
    assert!(
        said(&check).contains("3 value(s) remain under a previous key"),
        "{}",
        said(&check)
    );
    assert_eq!(app.setting(Setting::TicketToken).await, token);

    let run = app.run(&rotating, &[]);
    assert_eq!(run.status.code(), Some(3), "unreadable value left: {run:?}");
    let out = said(&run);
    assert!(out.contains("Tracker access token: 1 re-sealed"), "{out}");
    assert!(out.contains("TOTP secrets: 1 re-sealed"), "{out}");
    assert!(out.contains("TOTP backup codes: 1 re-sealed"), "{out}");
    assert!(out.contains("OpenAI API key: 0 re-sealed, 0 saved again meanwhile and left as saved, 1 no configured key opens"), "{out}");
    assert!(
        out.contains("VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS can be removed"),
        "{out}"
    );

    // The new key alone opens what moved; the rest is as it was.
    let new_only = Keyring::from(key(2));
    let moved = app.setting(Setting::TicketToken).await;
    let opened = new_only.open(&moved, &Context::ticket_token());
    assert_eq!(opened.state(), SecretState::Current);
    assert_eq!(
        opened.plain().map(|p| p.expose().to_owned()).as_deref(),
        Some("tracker-token")
    );
    let factor = fixtures::texts(
        &app.db,
        &format!("select totp_secret from t_user where id = {carol}"),
    )
    .await
    .expect("read");
    assert_eq!(
        new_only
            .open(&factor[0], &Context::totp_secret(carol))
            .state(),
        SecretState::Current
    );
    assert_eq!(
        app.setting(Setting::NotificationWebhookSecret).await,
        current
    );
    assert_eq!(
        app.setting(Setting::AiReviewOpenaiKey).await,
        lost,
        "never deleted"
    );

    let entries = audit::all_in_chain_order(&app.db).await.expect("audit");
    let entry = entries.last().expect("an entry");
    assert_eq!(entry.operation_type, "SETTING_UPDATED");
    assert_eq!(
        entry.description,
        "3 sealed value(s) re-sealed under the current ENCRYPTION_KEY from the command line (vectispire reseal-secrets)"
    );
    assert_eq!(
        entry.user_id.as_deref(),
        Some("operator on vectispire-0 (command line)")
    );

    // Again: nothing left to move, nothing audited; the old key gone changes nothing.
    let again = app.run(&[("ENCRYPTION_KEY", material(2))], &[]);
    assert_eq!(again.status.code(), Some(3), "{again:?}");
    // Every store says "0 re-sealed" — the value no key opens is named again, and moves no more than before.
    let again_said = said(&again);
    assert!(
        again_said
            .lines()
            .filter(|line| line.contains(" re-sealed,"))
            .all(|line| line.contains(": 0 re-sealed,")),
        "{again_said}"
    );
    assert_eq!(
        audit::all_in_chain_order(&app.db)
            .await
            .expect("audit")
            .len(),
        entries.len()
    );
}

#[tokio::test]
async fn without_a_current_key_nothing_is_written() {
    let app = Installation::new("no_key").await;
    let token = Keyring::from(key(1))
        .seal("tracker-token", &Context::ticket_token())
        .expect("seal");
    settings::put(&app.db, Setting::TicketToken.key(), &token)
        .await
        .expect("token");
    let refused = app.run(&[("VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS", material(1))], &[]);
    assert_eq!(refused.status.code(), Some(2), "{refused:?}");
    assert!(
        said(&refused).contains("ENCRYPTION_KEY is not set"),
        "{}",
        said(&refused)
    );
    assert_eq!(app.setting(Setting::TicketToken).await, token);

    let unknown = app.run(&[("ENCRYPTION_KEY", material(2))], &["--all"]);
    assert_eq!(unknown.status.code(), Some(2), "{unknown:?}");

    // Counting needs no current key.
    let counted = app.run(
        &[("VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS", material(1))],
        &["--check"],
    );
    assert_eq!(counted.status.code(), Some(1), "{counted:?}");
}
