//! A rotation of `ENCRYPTION_KEY` carried out end to end with `vectispire reseal-secrets`, the binary run as an
//! operator runs it (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL): values sealed under the old key — a setting,
//! a second factor — moved under the new one, after which the new key alone opens them; a value no key opens
//! left byte for byte and said apart by the exit code; `--check` writing nothing; a second run finding nothing to
//! do and auditing nothing; no current key refused. Fails without the URL: a suite that skips itself checks
//! nothing.

#![expect(clippy::expect_used)]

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
    vectispire_storage::mfa::enable(
        &app.db,
        vectispire_kernel::ids::UserId(carol),
        &secret,
        &codes,
        0,
        Instant::now(),
    )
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

/// An HTTPS token sealed for its row alone — a database converted from Java, or written before the host was
/// part of the place (decision 0022, amended) — is not opened where a token is used, is left alone by a routine
/// pass, which says what to run, and is sealed for its row and host by the pass asked to. After that, a row whose
/// host was rewritten opens nothing: the hand on the database that renamed the host was sent the token.
#[tokio::test]
async fn a_token_sealed_before_its_host_was_bound_is_carried_over_by_the_pass_asked_to() {
    let app = Installation::new("bind_hosts").await;
    let keys = Keyring::from(key(1));
    let id = "33333333-3333-4333-8333-333333333333";
    let earlier = keys
        .seal("glpat-before", &Context::git_token_without_host(id))
        .expect("seal");
    fixtures::execute(
        &app.db,
        &format!(
            "insert into t_git_token (id, name, host, token, created_at)
             values ('{id}', 'ci', 'git.example.org', '{earlier}', '2026-10-01 10:00:00')"
        ),
    )
    .await
    .expect("token");
    let stored = || async {
        fixtures::texts(
            &app.db,
            &format!("select token from t_git_token where id = '{id}'"),
        )
        .await
        .expect("token")
        .remove(0)
    };
    let opens = |sealed: &str, context: &Context| keys.open(sealed, context).state();
    let bound = Context::git_token(id, "git.example.org");
    let env = [("ENCRYPTION_KEY", material(1))];

    // Counted with what no key opens; a routine pass writes nothing and names the command.
    let check = app.run(&env, &["--check"]);
    assert_eq!(check.status.code(), Some(3), "{check:?}");
    let routine = app.run(&env, &[]);
    assert_eq!(routine.status.code(), Some(3), "{routine:?}");
    assert!(
        said(&routine).contains("1 HTTPS token(s) are sealed for their row alone")
            && said(&routine).contains("vectispire reseal-secrets --bind-git-token-hosts"),
        "{}",
        said(&routine)
    );
    assert_eq!(stored().await, earlier, "a routine pass binds nothing");
    assert!(
        audit::all_in_chain_order(&app.db)
            .await
            .expect("audit")
            .is_empty()
    );

    let asked = app.run(&env, &["--bind-git-token-hosts"]);
    assert_eq!(asked.status.code(), Some(0), "{asked:?}");
    let now = stored().await;
    assert_ne!(now, earlier);
    assert_eq!(opens(&now, &bound), SecretState::Current);
    assert_eq!(
        opens(&now, &Context::git_token_without_host(id)),
        SecretState::Unreadable,
        "no longer for its row alone"
    );
    let entries = audit::all_in_chain_order(&app.db).await.expect("audit");
    assert_eq!(entries.len(), 1, "the pass is audited");
    // Asked again: nothing left to bind, nothing written.
    let again = app.run(&env, &["--bind-git-token-hosts"]);
    assert_eq!(again.status.code(), Some(0), "{again:?}");
    assert_eq!(stored().await, now);

    // The host rewritten by hand: the token opens nothing, and no pass brings it back.
    fixtures::execute(
        &app.db,
        &format!("update t_git_token set host = 'evil.example' where id = '{id}'"),
    )
    .await
    .expect("rewritten");
    for arguments in [&["--check"][..], &["--bind-git-token-hosts"][..]] {
        let refused = app.run(&env, arguments);
        assert_eq!(refused.status.code(), Some(3), "{arguments:?}: {refused:?}");
    }
    assert_eq!(stored().await, now, "never re-sealed for the new host");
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

/// Starts a minimal in-process Vault Transit HTTP server bound on `127.0.0.1:0`, addressed by callers through the
/// DNS hostname `http://localhost:<port>` rather than an IP literal.
async fn fake_vault_on_localhost() -> (String, tokio::task::JoinHandle<()>) {
    use axum::extract::Json;
    use axum::http::StatusCode;
    use axum::routing::{get, post};
    use serde_json::{Value, json};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    let store: Arc<Mutex<HashMap<(String, String), String>>> = Arc::default();
    let enc_store = Arc::clone(&store);
    let dec_store = store;
    let router = axum::Router::new()
        .route(
            "/v1/transit/keys/vectispire",
            get(|| async { Json(json!({ "data": { "derived": true, "latest_version": 1 } })) }),
        )
        .route(
            "/v1/transit/encrypt/vectispire",
            post(move |Json(body): Json<Value>| {
                let store = Arc::clone(&enc_store);
                async move {
                    let pt = body["plaintext"].as_str().expect("plaintext").to_owned();
                    let ctx = body["context"].as_str().expect("context").to_owned();
                    let wrapped = format!(
                        "vault:v1:{}",
                        base64::engine::general_purpose::STANDARD
                            .encode(uuid::Uuid::new_v4().as_bytes())
                    );
                    store
                        .lock()
                        .expect("lock")
                        .insert((wrapped.clone(), ctx), pt);
                    Json(json!({ "data": { "ciphertext": wrapped } }))
                }
            }),
        )
        .route(
            "/v1/transit/decrypt/vectispire",
            post(move |Json(body): Json<Value>| {
                let store = Arc::clone(&dec_store);
                async move {
                    let ct = body["ciphertext"].as_str().expect("ciphertext").to_owned();
                    let ctx = body["context"].as_str().expect("context").to_owned();
                    match store.lock().expect("lock").get(&(ct, ctx)).cloned() {
                        Some(pt) => (StatusCode::OK, Json(json!({ "data": { "plaintext": pt } }))),
                        None => (
                            StatusCode::BAD_REQUEST,
                            Json(json!({ "errors": ["invalid ciphertext or context"] })),
                        ),
                    }
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://localhost:{port}"), handle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reseal_and_migrate_resolve_dns_hostname_vault_and_refuse_reserved_database_endpoints() {
    let (vault_url, vault_task) = fake_vault_on_localhost().await;
    let app = Installation::new("vault_dns").await;
    let local_sealed = Keyring::from(key(1))
        .seal("tracker-token", &Context::ticket_token())
        .expect("seal");
    settings::put(&app.db, Setting::TicketToken.key(), &local_sealed)
        .await
        .expect("token");

    // 1. `vectispire reseal-secrets` succeeds against `http://localhost:<port>` and moves the value into Vault.
    let moved = app.run(
        &[
            ("ENCRYPTION_KEY", material(1)),
            ("VECTISPIRE_ENCRYPTION_KMS_TYPE", "vault".to_owned()),
            ("VECTISPIRE_ENCRYPTION_VAULT_ENDPOINT", vault_url.clone()),
            (
                "VECTISPIRE_ENCRYPTION_VAULT_TOKEN",
                "hvs.fake-root-token".to_owned(),
            ),
        ],
        &[],
    );
    assert_eq!(moved.status.code(), Some(0), "{}", said(&moved));
    let stored = app.setting(Setting::TicketToken).await;
    assert!(stored.starts_with("vault:v1:"), "{stored}");

    // Pointing Vault at the reserved database port is refused even via `localhost`.
    let parsed_db = reqwest::Url::parse(&app.url).expect("db url");
    let db_port = parsed_db.port().unwrap_or(3306);
    let reserved_vault = format!("http://localhost:{db_port}");
    let refused_reseal = app.run(
        &[
            ("VECTISPIRE_ENCRYPTION_KMS_TYPE", "vault".to_owned()),
            (
                "VECTISPIRE_ENCRYPTION_VAULT_ENDPOINT",
                reserved_vault.clone(),
            ),
            (
                "VECTISPIRE_ENCRYPTION_VAULT_TOKEN",
                "hvs.fake-root-token".to_owned(),
            ),
        ],
        &["--check"],
    );
    assert_eq!(refused_reseal.status.code(), Some(1), "{refused_reseal:?}");
    assert!(
        said(&refused_reseal).contains("is the database, which no setting may send requests to."),
        "{}",
        said(&refused_reseal)
    );

    // 2. `vectispire migrate` succeeds against `http://localhost:<port>` and refuses the reserved DB endpoint.
    let server = server_url();
    let java_name = "vectispire_rust_key_rotation_mig_from";
    let rust_name = "vectispire_rust_key_rotation_mig_to";
    let _java_db = fixtures::java_database(&server, java_name)
        .await
        .expect("java db");
    let rust_db = fixtures::fresh_database(&server, rust_name)
        .await
        .expect("empty target");
    let from_full = fixtures::database_url(&server, java_name).expect("from url");
    let to_full = fixtures::database_url(&server, rust_name).expect("to url");

    let strip_creds = |raw: &str| {
        let mut u = reqwest::Url::parse(raw).expect("url");
        let decode = |value: &str| {
            reqwest::Url::parse(&format!("http://x/?v={value}"))
                .ok()
                .and_then(|q| q.query_pairs().next().map(|(_, v)| v.into_owned()))
                .unwrap_or_else(|| value.to_owned())
        };
        let user = decode(u.username());
        let pass = decode(u.password().unwrap_or_default());
        u.set_username("").expect("clear user");
        u.set_password(None).expect("clear pass");
        (u.to_string(), user, pass)
    };
    let (from_clean, from_user, from_pass) = strip_creds(&from_full);
    let (to_clean, to_user, to_pass) = strip_creds(&to_full);

    let refused_migrate = Command::new(env!("CARGO_BIN_EXE_vectispire"))
        .args(["migrate", "--from", &from_clean, "--to", &to_clean])
        .env_clear()
        .env("VECTISPIRE_MIGRATE_FROM_USER", &from_user)
        .env("VECTISPIRE_MIGRATE_FROM_PASSWORD", &from_pass)
        .env("VECTISPIRE_MIGRATE_TO_USER", &to_user)
        .env("VECTISPIRE_MIGRATE_TO_PASSWORD", &to_pass)
        .env("VECTISPIRE_ENCRYPTION_KMS_TYPE", "vault")
        .env("VECTISPIRE_ENCRYPTION_VAULT_ENDPOINT", &reserved_vault)
        .env("VECTISPIRE_ENCRYPTION_VAULT_TOKEN", "hvs.fake-root-token")
        .output()
        .expect("migrate runs");
    assert_eq!(
        refused_migrate.status.code(),
        Some(2),
        "{}",
        said(&refused_migrate)
    );
    assert!(
        said(&refused_migrate).contains("is the database, which no setting may send requests to."),
        "{}",
        said(&refused_migrate)
    );
    assert_eq!(
        vectispire_storage::migrate::count_tables(&rust_db)
            .await
            .expect("count"),
        0,
        "refused before writing anything to target"
    );

    let ok_migrate = Command::new(env!("CARGO_BIN_EXE_vectispire"))
        .args(["migrate", "--from", &from_clean, "--to", &to_clean])
        .env_clear()
        .env("VECTISPIRE_MIGRATE_FROM_USER", &from_user)
        .env("VECTISPIRE_MIGRATE_FROM_PASSWORD", &from_pass)
        .env("VECTISPIRE_MIGRATE_TO_USER", &to_user)
        .env("VECTISPIRE_MIGRATE_TO_PASSWORD", &to_pass)
        .env("VECTISPIRE_ENCRYPTION_KMS_TYPE", "vault")
        .env("VECTISPIRE_ENCRYPTION_VAULT_ENDPOINT", &vault_url)
        .env("VECTISPIRE_ENCRYPTION_VAULT_TOKEN", "hvs.fake-root-token")
        .output()
        .expect("migrate runs");
    assert_eq!(ok_migrate.status.code(), Some(0), "{}", said(&ok_migrate));

    vault_task.abort();
}

#[tokio::test]
async fn a_rotation_reseals_every_store_in_the_census() {
    use vectispire_domain::encryption_census::Store;
    use vectispire_storage::signing::{self, Row};

    let app = Installation::new("all_fourteen_stores").await;
    let old = Keyring::from(key(1));
    let now = Instant::utc(2026, 10, 1, 10, 0, 0).expect("instant");

    // 1-4: Place::Column (SshKeys, GitTokens, ForgeConnections, SiemAuthorization)
    let ssh_id = "11111111-1111-4111-8111-111111111111";
    let ssh_sealed = old
        .seal("ssh-private-key", &Context::ssh_private_key(ssh_id))
        .expect("seal ssh");
    fixtures::execute(
        &app.db,
        &format!(
            "insert into t_ssh_key (id, name, private_key, created_at)
             values ('{ssh_id}', 'deploy', '{ssh_sealed}', '2026-10-01 10:00:00')"
        ),
    )
    .await
    .expect("ssh key");

    let git_id = "22222222-2222-4222-8222-222222222222";
    let git_sealed = old
        .seal("git-pat", &Context::git_token(git_id, "github.com"))
        .expect("seal git");
    fixtures::execute(
        &app.db,
        &format!(
            "insert into t_git_token (id, name, host, token, created_at)
             values ('{git_id}', 'ci', 'github.com', '{git_sealed}', '2026-10-01 10:00:00')"
        ),
    )
    .await
    .expect("git token");

    let forge_id = "33333333-3333-4333-8333-333333333333";
    let forge_sealed = old
        .seal("forge-pat", &Context::forge_connection(forge_id))
        .expect("seal forge");
    fixtures::execute(
        &app.db,
        &format!(
            "insert into t_forge_connection (id, name, kind, edition, base_url, internal_network, token, credential_kind, probed_at, created_at, created_by, updated_at, updated_by)
             values ('{forge_id}', 'gh', 'github', 'cloud', 'https://api.github.com', false, '{forge_sealed}', 'pat', '2026-10-01 10:00:00', '2026-10-01 10:00:00', 'admin', '2026-10-01 10:00:00', 'admin')"
        ),
    )
    .await
    .expect("forge connection");

    let siem_sealed = old
        .seal("Bearer siem-secret", &Context::siem_auth_header())
        .expect("seal siem");
    fixtures::execute(&app.db, "delete from t_siem_config")
        .await
        .expect("clear siem");
    fixtures::execute(
        &app.db,
        &format!(
            "insert into t_siem_config (id, enabled, protocol, auth_header, min_severity, created_at, updated_at)
             values (1, false, 'WEBHOOK', '{siem_sealed}', 'HIGH', '2026-10-01 10:00:00', '2026-10-01 10:00:00')"
        ),
    )
    .await
    .expect("siem config");

    // 5-6: Place::Mfa (TotpSecrets, TotpBackupCodes)
    let hash =
        vectispire_crypto::hash_password_with("a long enough passphrase", 64, 1, 1).expect("hash");
    let alice = users::insert(&app.db, "alice", None, Role::User, &hash, false, now)
        .await
        .expect("alice");
    let totp_sealed = old
        .seal("JBSWY3DPEHPK3PXP", &Context::totp_secret(alice))
        .expect("seal totp");
    let codes_sealed = old
        .seal("12345678", &Context::mfa_backup_codes(alice))
        .expect("seal codes");
    vectispire_storage::mfa::enable(
        &app.db,
        vectispire_kernel::ids::UserId(alice),
        &totp_sealed,
        &codes_sealed,
        0,
        now,
    )
    .await
    .expect("enable mfa");

    // 7-10: Place::Setting (TrackerToken, TrackerWebhookSecret, NotificationSigningSecret, OpenaiKey)
    for (setting, plain, ctx) in [
        (Setting::TicketToken, "t-tok", Context::ticket_token()),
        (
            Setting::TicketWebhookSecret,
            "t-wh",
            Context::ticket_webhook_secret(),
        ),
        (
            Setting::NotificationWebhookSecret,
            "n-wh",
            Context::notification_webhook_secret(),
        ),
        (Setting::AiReviewOpenaiKey, "sk-test", Context::openai_key()),
    ] {
        let sealed = old.seal(plain, &ctx).expect("seal setting");
        settings::put(&app.db, setting.key(), &sealed)
            .await
            .expect("put setting");
    }

    // 11-12: Place::Signing (DocumentSigningKey, PublishedSigningKeys)
    let signing_key = old
        .seal("ed25519-priv", &Context::document_signing_key())
        .expect("seal signing key");
    signing::store_if_absent(&app.db, Row::StoredKey, &signing_key)
        .await
        .expect("store signing key");
    let published_keys = old
        .seal("[\"ed25519-pub\"]", &Context::document_signing_keys())
        .expect("seal published keys");
    signing::store_if_absent(&app.db, Row::SealedRecord, &published_keys)
        .await
        .expect("store published keys");

    // 13-14: Place::Suggestion (AsvsExcerpts, SuggestionExchanges)
    let scan_id = 42_i64;
    let excerpts_sealed = old
        .seal("{\"excerpts\":[]}", &Context::scan_excerpts(scan_id))
        .expect("seal excerpts");
    fixtures::execute(
        &app.db,
        &format!(
            "insert into t_scan_asvs_excerpts (scan_id, repository_id, chapters, size_bytes, truncated, sha256, sealed, created_at)
             values ({scan_id}, 1, 'V2', 15, false, '0000000000000000000000000000000000000000000000000000000000000000', '{excerpts_sealed}', '2026-10-01 10:00:00')"
        ),
    )
    .await
    .expect("excerpts");

    let request_id = 77_i64;
    let chapter = "V2";
    let exchange_sealed = old
        .seal(
            "{\"prompt\":\"hi\"}",
            &Context::suggestion_exchange(request_id, chapter),
        )
        .expect("seal exchange");
    fixtures::execute(
        &app.db,
        &format!(
            "insert into t_checklist_suggestion_exchange (request_id, chapter, sha256, sealed, created_at)
             values ({request_id}, '{chapter}', '1111111111111111111111111111111111111111111111111111111111111111', '{exchange_sealed}', '2026-10-01 10:00:00')"
        ),
    )
    .await
    .expect("exchange");

    let rotating = [
        ("ENCRYPTION_KEY", material(2)),
        ("VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS", material(1)),
    ];
    let check = app.run(&rotating, &["--check"]);
    assert_eq!(check.status.code(), Some(1), "{}", said(&check));
    assert!(
        said(&check).contains("14 value(s) remain under a previous key"),
        "{}",
        said(&check)
    );

    let run = app.run(&rotating, &[]);
    assert_eq!(run.status.code(), Some(0), "{}", said(&run));
    let out = said(&run);
    for store in Store::ALL {
        let expected = format!("{}: 1 re-sealed", store.wire_name());
        assert!(out.contains(&expected), "missing `{expected}` in:\n{out}");
    }

    let after = app.run(&[("ENCRYPTION_KEY", material(2))], &["--check"]);
    assert_eq!(after.status.code(), Some(0), "{}", said(&after));
}
